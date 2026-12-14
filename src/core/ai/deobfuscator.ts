import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { createTwoFilesPatch } from 'diff';
import { collectFilesRecursive } from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { CommandCancelledError, isCancelledError } from '../process/streaming-runner.js';

export type AiProviderKind = 'ollama' | 'openai-compatible';

export interface AiDeobfConfig {
  provider: AiProviderKind;
  model: string;
  endpoint?: string;
  apiKey?: string;
  timeoutMs?: number;
}

export interface DetectedObfuscatedSymbol {
  kind: 'class' | 'method' | 'field';
  name: string;
  context: string;
}

export interface ObfuscatedFileCandidate {
  filePath: string;
  relativePath: string;
  packageName: string;
  className: string;
  symbols: DetectedObfuscatedSymbol[];
  score: number;
}

export interface RenameProposal {
  kind: 'class' | 'method' | 'field';
  fileRelativePath: string;
  packageName: string;
  ownerClass: string;
  originalName: string;
  suggestedName: string;
  confidence: number;
  reason: string;
}

export interface FileRenameDiff {
  originalRelativePath: string;
  newRelativePath: string;
  unifiedDiff: string;
  originalContent: string;
  newContent: string;
}

export interface AiDeobfPreview {
  candidates: ObfuscatedFileCandidate[];
  proposals: RenameProposal[];
  rejectedProposals: Array<{ proposal: Partial<RenameProposal>; reason: string }>;
  diffs: FileRenameDiff[];
}

export interface AiDeobfApplyResult {
  appliedCount: number;
  filesModified: string[];
  filesRenamed: Array<{ from: string; to: string }>;
  backupPath: string;
}

export interface AiBackupSnapshot {
  createdAt: string;
  files: Array<{ relativePath: string; content: string }>;
  createdFiles: string[];
}

const JAVA_KEYWORDS = new Set([
  'abstract', 'assert', 'boolean', 'break', 'byte', 'case', 'catch', 'char', 'class',
  'const', 'continue', 'default', 'do', 'double', 'else', 'enum', 'extends', 'final',
  'finally', 'float', 'for', 'goto', 'if', 'implements', 'import', 'instanceof', 'int',
  'interface', 'long', 'native', 'new', 'package', 'private', 'protected', 'public',
  'return', 'short', 'static', 'strictfp', 'super', 'switch', 'synchronized', 'this',
  'throw', 'throws', 'transient', 'try', 'void', 'volatile', 'while', 'true', 'false',
  'null', 'var', 'record', 'sealed', 'permits', 'yield',
]);

const PROTECTED_SYMBOLS = new Set([
  'R', 'BuildConfig', 'MainActivity', 'BehaviorSuite', 'main', 'runAll',
  'onCreate', 'onStart', 'onResume', 'onPause', 'onStop', 'onDestroy',
  'onReceive', 'onBind', 'onClick', 'toString', 'equals', 'hashCode', 'compare',
]);

export function isValidJavaIdentifier(name: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) && !JAVA_KEYWORDS.has(name);
}

export function isLikelyObfuscatedName(name: string, kind: 'class' | 'method' | 'field'): boolean {
  if (PROTECTED_SYMBOLS.has(name)) return false;
  if (/^[a-z]{1,2}$/.test(name)) return true;
  if (kind === 'class' && /^C\d+[a-z]{1,2}$/.test(name)) return true;
  if (/^[a-z]\d{1,2}$/.test(name)) return true;
  return false;
}

export function detectObfuscatedSymbolsInJava(
  javaSource: string,
  filePath: string,
  relativePath: string
): ObfuscatedFileCandidate | null {
  const packageName = javaSource.match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m)?.[1] ?? '';
  const classMatch = javaSource.match(
    /\b(?:public\s+)?(?:final\s+|abstract\s+)?(?:class|interface|enum)\s+([A-Za-z0-9_$]+)/
  );
  const className = classMatch?.[1] ?? path.basename(filePath, '.java');
  const symbols: DetectedObfuscatedSymbol[] = [];
  const seen = new Set<string>();

  if (isLikelyObfuscatedName(className, 'class')) {
    seen.add(`class:${className}`);
    symbols.push({ kind: 'class', name: className, context: `class ${className}` });
  }

  // Detect obfuscated fields
  for (const m of javaSource.matchAll(
    /(?:^|[;{}])\s*(?:private|protected|public)\s+(?:static\s+)?(?:final\s+)?[A-Za-z0-9_$.<>[\]]+\s+([A-Za-z0-9_$]+)\s*(?:=|;)/gm
  )) {
    const fieldName = m[1];
    if (isLikelyObfuscatedName(fieldName, 'field') && !seen.has(`field:${fieldName}`)) {
      seen.add(`field:${fieldName}`);
      symbols.push({ kind: 'field', name: fieldName, context: m[0].replace(/^[;{}]\s*/, '').trim() });
    }
  }

  // Detect obfuscated methods (requires return type, so constructors like `public a(...)` are excluded naturally)
  for (const m of javaSource.matchAll(
    /(?:^|[;{}])\s*(?:public|protected|private)\s+(?:static\s+)?(?:final\s+)?(?:synchronized\s+)?[A-Za-z0-9_$.<>[\]]+\s+([A-Za-z0-9_$]+)\s*\([^)]*\)/gm
  )) {
    const methodName = m[1];
    if (
      isLikelyObfuscatedName(methodName, 'method') &&
      !seen.has(`method:${methodName}`)
    ) {
      seen.add(`method:${methodName}`);
      symbols.push({ kind: 'method', name: methodName, context: m[0].replace(/^[;{}]\s*/, '').trim() });
    }
  }

  if (symbols.length === 0) return null;

  const score = Math.min(1, symbols.length / 4);
  return {
    filePath,
    relativePath,
    packageName,
    className,
    symbols,
    score,
  };
}

export async function scanObfuscatedProject(
  projectDir: string,
  options: { preferredPackage?: string; maxScanFiles?: number; signal?: AbortSignal } = {}
): Promise<ObfuscatedFileCandidate[]> {
  const javaDir = path.join(path.resolve(projectDir), 'app', 'src', 'main', 'java');
  let files = await collectFilesRecursive(javaDir, '.java');

  // On huge APKs (20k+ files), prioritize the app's own package directory first and bound scan count
  if (options.preferredPackage) {
    const pkgPrefix = path.join(javaDir, ...options.preferredPackage.split('.')) + path.sep;
    files.sort((a, b) => {
      const aOwn = a.startsWith(pkgPrefix) ? 0 : 1;
      const bOwn = b.startsWith(pkgPrefix) ? 0 : 1;
      return aOwn - bOwn || a.localeCompare(b);
    });
  }

  const maxScan = options.maxScanFiles ?? 2500;
  if (files.length > maxScan) {
    files = files.slice(0, maxScan);
  }

  const candidates: ObfuscatedFileCandidate[] = [];

  for (const filePath of files) {
    if (options.signal?.aborted) {
      throw new CommandCancelledError('AI obfuscation scan cancelled');
    }
    const content = await fs.readFile(filePath, 'utf8');
    const rel = path.relative(projectDir, filePath).replace(/\\/g, '/');
    const candidate = detectObfuscatedSymbolsInJava(content, filePath, rel);
    if (candidate) candidates.push(candidate);
  }

  candidates.sort((a, b) => b.score - a.score || a.relativePath.localeCompare(b.relativePath));
  return candidates;
}

/**
 * Extracts JSON object/array from an LLM response (handles ```json fences, raw JSON,
 * or partially truncated `"renames": [...]` arrays when a model hits its token limit).
 */
export function extractJsonFromLlmText(rawText: string): unknown {
  const trimmed = rawText.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : trimmed;

  try {
    return JSON.parse(candidate);
  } catch {
    const objStart = candidate.indexOf('{');
    const objEnd = candidate.lastIndexOf('}');
    if (objStart >= 0 && objEnd > objStart) {
      try {
        return JSON.parse(candidate.slice(objStart, objEnd + 1));
      } catch {
        // Fall through to truncated renames salvage below
      }
    }

    // Salvage complete objects from a truncated `"renames": [ {...}, {...` array
    const arrMatch = candidate.match(/"renames"\s*:\s*\[([\s\S]*)/);
    if (arrMatch) {
      const salvaged: unknown[] = [];
      const body = arrMatch[1];
      let depth = 0;
      let inStr = false;
      let esc = false;
      let start = -1;
      for (let i = 0; i < body.length; i++) {
        const ch = body[i];
        if (inStr) {
          if (esc) {
            esc = false;
          } else if (ch === '\\') {
            esc = true;
          } else if (ch === '"') {
            inStr = false;
          }
          continue;
        }
        if (ch === '"') {
          inStr = true;
        } else if (ch === '{') {
          if (depth === 0) start = i;
          depth++;
        } else if (ch === '}') {
          depth--;
          if (depth === 0 && start >= 0) {
            try {
              salvaged.push(JSON.parse(body.slice(start, i + 1)));
            } catch {
              // Skip malformed object
            }
            start = -1;
          }
        }
      }
      if (salvaged.length > 0) {
        return { renames: salvaged };
      }
    }

    throw new Error(`LLM returned non-JSON rename payload: ${candidate.slice(0, 160)}`);
  }
}

export function validateRenameProposals(
  rawProposals: Array<Partial<RenameProposal>>,
  candidate: ObfuscatedFileCandidate,
  fileContent: string
): {
  accepted: RenameProposal[];
  rejected: Array<{ proposal: Partial<RenameProposal>; reason: string }>;
} {
  const accepted: RenameProposal[] = [];
  const rejected: Array<{ proposal: Partial<RenameProposal>; reason: string }> = [];
  const usedTargets = new Set<string>();
  const validSourceSet = new Set(candidate.symbols.map((s) => `${s.kind}:${s.name}`));

  const codeWithoutStringsOrComments = fileContent
    .replace(/\/\/[^\n]*/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''");

  for (const raw of rawProposals) {
    const kind = raw.kind;
    const originalName = String(raw.originalName ?? '').trim();
    const suggestedName = String(raw.suggestedName ?? '').trim();

    if (kind !== 'class' && kind !== 'method' && kind !== 'field') {
      rejected.push({ proposal: raw, reason: 'Invalid symbol kind' });
      continue;
    }
    if (!validSourceSet.has(`${kind}:${originalName}`)) {
      rejected.push({ proposal: raw, reason: `Symbol ${kind}:${originalName} not in obfuscated target list` });
      continue;
    }
    if (PROTECTED_SYMBOLS.has(originalName)) {
      rejected.push({ proposal: raw, reason: `Symbol ${originalName} is protected` });
      continue;
    }
    if (!isValidJavaIdentifier(suggestedName)) {
      rejected.push({ proposal: raw, reason: `Suggested name "${suggestedName}" is not a valid Java identifier` });
      continue;
    }
    if (suggestedName === originalName) {
      rejected.push({ proposal: raw, reason: 'Suggested name equals original name' });
      continue;
    }
    if (kind === 'class' && !/^[A-Z]/.test(suggestedName)) {
      rejected.push({ proposal: raw, reason: `Class name "${suggestedName}" must be PascalCase` });
      continue;
    }
    if ((kind === 'method' || kind === 'field') && !/^[a-z]/.test(suggestedName)) {
      rejected.push({ proposal: raw, reason: `${kind} name "${suggestedName}" must be camelCase` });
      continue;
    }
    if (usedTargets.has(`${kind}:${suggestedName}`)) {
      rejected.push({ proposal: raw, reason: `Duplicate target name "${suggestedName}"` });
      continue;
    }
    // Check collision with existing code identifier in the same file (ignoring string literals/comments)
    const existingPattern = new RegExp(`\\b${suggestedName}\\b`);
    if (existingPattern.test(codeWithoutStringsOrComments)) {
      rejected.push({ proposal: raw, reason: `Identifier "${suggestedName}" already exists in file` });
      continue;
    }

    usedTargets.add(`${kind}:${suggestedName}`);
    accepted.push({
      kind,
      fileRelativePath: candidate.relativePath,
      packageName: candidate.packageName,
      ownerClass: candidate.className,
      originalName,
      suggestedName,
      confidence: typeof raw.confidence === 'number' ? Math.max(0, Math.min(1, raw.confidence)) : 0.75,
      reason: String(raw.reason ?? 'Semantic inference from code context'),
    });
  }

  return { accepted, rejected };
}

/**
 * Replaces Java identifier tokens while strictly preserving string literals, char literals,
 * line comments, and block comments.
 */
export function replaceJavaIdentifierTokens(
  source: string,
  replacer: (ident: string, prevNonWsChar: string, nextNonWsChar: string) => string | undefined
): string {
  let out = '';
  let i = 0;
  const n = source.length;

  const findPrevNonWs = (idx: number): string => {
    for (let k = idx - 1; k >= 0; k--) {
      if (!/\s/.test(source[k])) return source[k];
    }
    return '';
  };

  const findNextNonWs = (idx: number): string => {
    for (let k = idx; k < n; k++) {
      if (!/\s/.test(source[k])) return source[k];
    }
    return '';
  };

  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : '';

    // Line comment
    if (ch === '/' && next === '/') {
      const end = source.indexOf('\n', i);
      if (end === -1) {
        out += source.slice(i);
        break;
      }
      out += source.slice(i, end + 1);
      i = end + 1;
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      if (end === -1) {
        out += source.slice(i);
        break;
      }
      out += source.slice(i, end + 2);
      i = end + 2;
      continue;
    }

    // String or char literal
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < n) {
        if (source[j] === '\\') {
          j += 2;
          continue;
        }
        if (source[j] === quote) {
          j++;
          break;
        }
        j++;
      }
      out += source.slice(i, j);
      i = j;
      continue;
    }

    // Identifier token
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(source[j])) j++;
      const ident = source.slice(i, j);
      const prevChar = findPrevNonWs(i);
      const nextChar = findNextNonWs(j);
      const replacement = replacer(ident, prevChar, nextChar);
      out += replacement ?? ident;
      i = j;
      continue;
    }

    out += ch;
    i++;
  }

  return out;
}

/**
 * Unloads any models currently cached in local Ollama (`keep_alive: 0`) so heavy JVM stages
 * (JADX / Apktool / Ghidra) get maximum available unified RAM/VRAM before running.
 * Safe no-op if Ollama is not running or has no loaded models.
 */
export async function unloadIdleOllamaModels(
  endpoint = process.env.OLLAMA_HOST ?? 'http://127.0.0.1:11434'
): Promise<string[]> {
  const base = endpoint.replace(/\/+$/, '');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 2000);
  try {
    const psRes = await fetch(`${base}/api/ps`, { signal: ctrl.signal });
    if (!psRes.ok) return [];
    const psData = (await psRes.json()) as { models?: Array<{ name?: string; model?: string }> };
    const loaded = (psData.models ?? [])
      .map((m) => m.name ?? m.model ?? '')
      .filter((n) => n.length > 0);
    if (loaded.length === 0) return [];

    await Promise.all(
      loaded.map(async (modelName) => {
        const uCtrl = new AbortController();
        const uTimer = setTimeout(() => uCtrl.abort(), 3000);
        try {
          await fetch(`${base}/api/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            signal: uCtrl.signal,
            body: JSON.stringify({ model: modelName, keep_alive: 0 }),
          });
        } catch {
          // Best-effort unload
        } finally {
          clearTimeout(uTimer);
        }
      })
    );
    return loaded;
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

const ollamaThinkingCache = new Map<string, boolean>();

/**
 * Checks whether an Ollama model declares the `thinking` capability via `/api/show`.
 * Non-thinking models reject `think: false` with HTTP 400 on Ollama, so we only pass
 * `think: false` for reasoning/thinking models (e.g., gemma4, qwen3, deepseek-r1).
 */
async function ollamaModelSupportsThinking(
  endpoint: string,
  model: string,
  externalSignal?: AbortSignal
): Promise<boolean> {
  const key = `${endpoint}::${model}`;
  const cached = ollamaThinkingCache.get(key);
  if (cached !== undefined) return cached;

  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort();
  externalSignal?.addEventListener('abort', onAbort, { once: true });
  const timer = setTimeout(() => ctrl.abort(), 3000);
  try {
    const res = await fetch(`${endpoint}/api/show`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: ctrl.signal,
      body: JSON.stringify({ model }),
    });
    if (!res.ok) {
      ollamaThinkingCache.set(key, false);
      return false;
    }
    const data = (await res.json()) as { capabilities?: unknown };
    const supports =
      Array.isArray(data.capabilities) &&
      data.capabilities.some((c) => typeof c === 'string' && c.toLowerCase() === 'thinking');
    ollamaThinkingCache.set(key, supports);
    return supports;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', onAbort);
  }
}

export async function requestLlmRenameProposals(
  candidate: ObfuscatedFileCandidate,
  javaSource: string,
  config: AiDeobfConfig,
  externalSignal?: AbortSignal
): Promise<Array<Partial<RenameProposal>>> {
  if (externalSignal?.aborted) {
    throw new CommandCancelledError('AI rename request cancelled');
  }

  const symbolList = candidate.symbols
    .map((s) => `- ${s.kind}: "${s.name}" (${s.context})`)
    .join('\n');

  const systemPrompt =
    'You are an Android Java reverse-engineering assistant. Suggest clean, semantic Java names ONLY for the listed obfuscated symbols. Respond strictly as compact JSON: {"renames":[{"kind":"class|method|field","originalName":"...","suggestedName":"...","confidence":0.9,"reason":"3-5 words"}]}. Use PascalCase for class names and camelCase for methods and fields. Never use Java keywords. Keep reasons very brief (3-5 words).';

  const userPrompt = `File: ${candidate.relativePath}
Package: ${candidate.packageName}
Obfuscated symbols to rename:
${symbolList}

Java source:
\`\`\`java
${javaSource.slice(0, 6000)}
\`\`\`
Return ONLY JSON.`;

  const timeoutMs = config.timeoutMs ?? 150000;
  let timedOut = false;
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort();
  externalSignal?.addEventListener('abort', onExternalAbort, { once: true });
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    let rawContent = '';
    if (config.provider === 'ollama') {
      const endpoint = (config.endpoint ?? process.env.OLLAMA_HOST ?? 'http://127.0.0.1:11434').replace(
        /\/+$/,
        ''
      );
      const supportsThinking = await ollamaModelSupportsThinking(
        endpoint,
        config.model,
        externalSignal
      );
      const buildOllamaPayload = (includeDisableThink: boolean): Record<string, unknown> => ({
        model: config.model,
        stream: false,
        ...(includeDisableThink ? { think: false } : {}),
        format: 'json',
        options: { temperature: 0.1, num_ctx: 4096, num_predict: 1024 },
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: userPrompt },
        ],
      });

      let res = await fetch(`${endpoint}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify(buildOllamaPayload(supportsThinking)),
      });
      if (!res.ok && supportsThinking && res.status === 400) {
        const errBody = await res.text().catch(() => '');
        if (/thinking/i.test(errBody)) {
          ollamaThinkingCache.set(`${endpoint}::${config.model}`, false);
          res = await fetch(`${endpoint}/api/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            signal: controller.signal,
            body: JSON.stringify(buildOllamaPayload(false)),
          });
        } else {
          throw new Error(`Ollama API failed: HTTP ${res.status} ${res.statusText} ${errBody}`.trim());
        }
      }
      if (!res.ok) {
        throw new Error(`Ollama API failed: HTTP ${res.status} ${res.statusText}`);
      }
      const data = (await res.json()) as { message?: { content?: string } };
      rawContent = data.message?.content ?? '';
    } else {
      const endpoint = (config.endpoint ?? 'https://api.openai.com').replace(/\/+$/, '');
      const url = endpoint.endsWith('/v1/chat/completions')
        ? endpoint
        : `${endpoint}/v1/chat/completions`;
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (config.apiKey) {
        headers.Authorization = `Bearer ${config.apiKey}`;
      }
      const res = await fetch(url, {
        method: 'POST',
        headers,
        signal: controller.signal,
        body: JSON.stringify({
          model: config.model,
          temperature: 0.1,
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
        }),
      });
      if (!res.ok) {
        throw new Error(`OpenAI-compatible API failed: HTTP ${res.status} ${res.statusText}`);
      }
      const data = (await res.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      rawContent = data.choices?.[0]?.message?.content ?? '';
    }

    const parsed = extractJsonFromLlmText(rawContent) as
      | { renames?: Array<Partial<RenameProposal>> }
      | Array<Partial<RenameProposal>>;
    return Array.isArray(parsed) ? parsed : parsed.renames ?? [];
  } catch (err) {
    if (externalSignal?.aborted) {
      throw new CommandCancelledError('AI rename request cancelled');
    }
    if (timedOut) {
      throw new Error(
        `AI request timed out after ${Math.round(timeoutMs / 1000)}s (${config.provider}/${config.model})`
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', onExternalAbort);
  }
}

export async function buildRenameDiffPreview(
  projectDir: string,
  proposals: RenameProposal[]
): Promise<FileRenameDiff[]> {
  if (proposals.length === 0) return [];
  const resolvedRoot = path.resolve(projectDir);
  const javaDir = path.join(resolvedRoot, 'app', 'src', 'main', 'java');
  const allJavaFiles = await collectFilesRecursive(javaDir, '.java');

  const classRenames = proposals.filter((p) => p.kind === 'class');
  const methodRenames = proposals.filter((p) => p.kind === 'method');
  const fieldRenames = proposals.filter((p) => p.kind === 'field');

  const diffs: FileRenameDiff[] = [];

  for (const filePath of allJavaFiles) {
    const origRel = path.relative(resolvedRoot, filePath).replace(/\\/g, '/');
    const origContent = await fs.readFile(filePath, 'utf8');
    const filePkg = origContent.match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m)?.[1] ?? '';

    let newContent = origContent;
    let newRel = origRel;

    // 1. Apply cross-file method call renames BEFORE class name changes (so ownerClass matches original var types!)
    for (const mProp of methodRenames) {
      if (mProp.fileRelativePath === origRel) continue;
      if (
        filePkg !== mProp.packageName &&
        !origContent.includes(`import ${mProp.packageName}.${mProp.ownerClass};`)
      ) {
        continue;
      }
      const varNames = new Set<string>();
      const varRe = new RegExp(`\\b${mProp.ownerClass}\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\b`, 'g');
      for (const vm of newContent.matchAll(varRe)) {
        varNames.add(vm[1]);
      }
      for (const varName of varNames) {
        const callRe = new RegExp(`\\b${varName}\\s*\\.\\s*${mProp.originalName}(\\s*\\()`, 'g');
        newContent = newContent.replace(callRe, `${varName}.${mProp.suggestedName}$1`);
      }
      // Also handle inline constructor chains (`new a(...).b(...)`) and static calls (`a.b(...)`)
      const inlineCtorCallRe = new RegExp(
        `(\\bnew\\s+${mProp.ownerClass}\\s*\\([^)]*\\)\\s*\\.\\s*)${mProp.originalName}(\\s*\\()`,
        'g'
      );
      newContent = newContent.replace(inlineCtorCallRe, `$1${mProp.suggestedName}$2`);
      const staticCallRe = new RegExp(
        `\\b${mProp.ownerClass}\\s*\\.\\s*${mProp.originalName}(\\s*\\()`,
        'g'
      );
      newContent = newContent.replace(staticCallRe, `${mProp.ownerClass}.${mProp.suggestedName}$1`);
    }

    // 2. Apply class renames (declarations, constructors, `new X(`, type refs, imports)
    // Done BEFORE local method renames so `public a(...)` constructors become `public Invoice(...)`
    // and never collide with a same-named method `public int a(...)`!
    for (const cProp of classRenames) {
      const samePkg = filePkg === cProp.packageName;
      const hasImport = origContent.includes(`import ${cProp.packageName}.${cProp.originalName};`);
      if (!samePkg && !hasImport && cProp.fileRelativePath !== origRel) continue;

      if (cProp.fileRelativePath === origRel) {
        // Rename constructor declarations explicitly (`public a(` -> `public Invoice(`)
        const ctorRe = new RegExp(
          `^(\\s*(?:public|protected|private)\\s+)${cProp.originalName}(\\s*\\()`,
          'gm'
        );
        newContent = newContent.replace(ctorRe, `$1${cProp.suggestedName}$2`);
      }

      // Rename `new a(` -> `new Invoice(`
      const newExprRe = new RegExp(`\\bnew\\s+${cProp.originalName}(\\s*\\()`, 'g');
      newContent = newContent.replace(newExprRe, `new ${cProp.suggestedName}$1`);

      // Rename non-call identifier occurrences (class decl, type annotations, imports, `.class`)
      newContent = replaceJavaIdentifierTokens(newContent, (ident, prev, next) => {
        if (ident !== cProp.originalName) return undefined;
        // Skip method calls (`foo(` or `.foo(`) and field accesses (`this.a`)
        if (next === '(') return undefined;
        if (prev === '.' && !samePkg && !hasImport) return undefined;
        if (prev === '.' && next !== ';') return undefined; // keep `this.a`, rename `import pkg.a;`
        return cProp.suggestedName;
      });

      if (cProp.fileRelativePath === origRel) {
        const dirName = path.posix.dirname(origRel);
        newRel = `${dirName}/${cProp.suggestedName}.java`;
      }
    }

    // 3. Apply member (method/field) renames in their declaring file
    const localMethods = new Map(
      methodRenames
        .filter((p) => p.fileRelativePath === origRel)
        .map((p) => [p.originalName, p.suggestedName])
    );
    const localFields = new Map(
      fieldRenames
        .filter((p) => p.fileRelativePath === origRel)
        .map((p) => [p.originalName, p.suggestedName])
    );

    if (localMethods.size > 0 || localFields.size > 0) {
      newContent = replaceJavaIdentifierTokens(newContent, (ident, prev, next) => {
        if (localMethods.has(ident) && next === '(' && prev !== 'w') {
          return localMethods.get(ident);
        }
        if (localFields.has(ident) && next !== '(' && prev === '.') {
          return localFields.get(ident);
        }
        return undefined;
      });
      for (const [oldField, newField] of localFields) {
        const declRe = new RegExp(
          `^(\\s*(?:private|protected|public)\\s+(?:static\\s+)?(?:final\\s+)?[A-Za-z0-9_$.<>\\[\\]]+\\s+)${oldField}(\\s*(?:=|;))`,
          'gm'
        );
        newContent = newContent.replace(declRe, `$1${newField}$2`);
      }
    }

    if (newContent !== origContent || newRel !== origRel) {
      const unifiedDiff = createTwoFilesPatch(origRel, newRel, origContent, newContent);
      diffs.push({
        originalRelativePath: origRel,
        newRelativePath: newRel,
        unifiedDiff,
        originalContent: origContent,
        newContent,
      });
    }
  }

  return diffs;
}

export async function planAiDeobfuscation(options: {
  projectDir: string;
  config: AiDeobfConfig;
  maxFiles?: number;
  preferredPackage?: string;
  signal?: AbortSignal;
  callbackUrl?: string;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}): Promise<AiDeobfPreview> {
  if (options.signal?.aborted) {
    throw new CommandCancelledError('AI deobfuscation cancelled before start');
  }

  const log = options.onLog ?? (() => {});
  const onSubProgress = options.onSubProgress ?? (() => {});
  onSubProgress(0.05, 'Scanning for obfuscated symbols...');
  const candidates = await scanObfuscatedProject(options.projectDir, {
    preferredPackage: options.preferredPackage,
    signal: options.signal,
  });
  const limited = candidates.slice(0, options.maxFiles ?? 10);

  const proposals: RenameProposal[] = [];
  const rejectedProposals: Array<{ proposal: Partial<RenameProposal>; reason: string }> = [];
  let consecutiveFailures = 0;

  for (let i = 0; i < limited.length; i++) {
    if (options.signal?.aborted) {
      throw new CommandCancelledError('AI deobfuscation cancelled');
    }
    const candidate = limited[i];
    const label = `AI analyzing ${i + 1}/${limited.length}: ${path.basename(candidate.relativePath)}`;
    onSubProgress(0.1 + (i / Math.max(1, limited.length)) * 0.75, label);
    log(`Requesting AI rename proposals for ${candidate.relativePath} via ${options.config.provider}/${options.config.model}...`);
    const content = await fs.readFile(candidate.filePath, 'utf8');
    try {
      const raw = await requestLlmRenameProposals(candidate, content, options.config, options.signal);
      const { accepted, rejected } = validateRenameProposals(raw, candidate, content);
      proposals.push(...accepted);
      rejectedProposals.push(...rejected);
      consecutiveFailures = 0;
    } catch (err) {
      if (isCancelledError(err) || options.signal?.aborted) {
        throw err instanceof CommandCancelledError
          ? err
          : new CommandCancelledError('AI deobfuscation cancelled');
      }
      consecutiveFailures += 1;
      const msg = err instanceof Error ? err.message : String(err);
      log(`[AI] Warning: skipping ${candidate.relativePath} (${msg})`);
      if (consecutiveFailures >= 2) {
        log('[AI] Stopping AI pass early after 2 consecutive provider errors — deterministic sources remain intact.');
        break;
      }
    }
  }

  onSubProgress(0.9, 'Building verified cross-file rename diffs...');
  const diffs = await buildRenameDiffPreview(options.projectDir, proposals);
  onSubProgress(1, `AI deobfuscation planned (${proposals.length} renames across ${diffs.length} files)`);

  await emitPipelineCallback(
    'pipeline:ai_deobf',
    {
      stage: 'ai_deobf',
      provider: options.config.provider,
      model: options.config.model,
      candidatesFound: candidates.length,
      proposalsAccepted: proposals.length,
      proposalsRejected: rejectedProposals.length,
      filesWithDiffs: diffs.length,
    },
    { callbackUrl: options.callbackUrl }
  );

  return {
    candidates,
    proposals,
    rejectedProposals,
    diffs,
  };
}

export async function applyAiDeobfuscationPreview(
  projectDir: string,
  preview: AiDeobfPreview
): Promise<AiDeobfApplyResult> {
  const resolvedRoot = path.resolve(projectDir);
  const backupDir = path.join(resolvedRoot, '.autoreverse-backup');
  const backupPath = path.join(backupDir, 'ai-snapshot.json');
  await fs.mkdir(backupDir, { recursive: true });

  const snapshot: AiBackupSnapshot = {
    createdAt: new Date().toISOString(),
    files: [],
    createdFiles: [],
  };

  const filesModified: string[] = [];
  const filesRenamed: Array<{ from: string; to: string }> = [];

  for (const diff of preview.diffs) {
    const origAbs = path.join(resolvedRoot, diff.originalRelativePath);
    const newAbs = path.join(resolvedRoot, diff.newRelativePath);

    snapshot.files.push({
      relativePath: diff.originalRelativePath,
      content: diff.originalContent,
    });

    await fs.mkdir(path.dirname(newAbs), { recursive: true });
    await fs.writeFile(newAbs, diff.newContent, 'utf8');
    filesModified.push(diff.newRelativePath);

    if (diff.newRelativePath !== diff.originalRelativePath) {
      snapshot.createdFiles.push(diff.newRelativePath);
      await fs.rm(origAbs, { force: true });
      filesRenamed.push({ from: diff.originalRelativePath, to: diff.newRelativePath });
    }
  }

  await fs.writeFile(backupPath, JSON.stringify(snapshot, null, 2), 'utf8');

  return {
    appliedCount: preview.proposals.length,
    filesModified,
    filesRenamed,
    backupPath,
  };
}

export async function rollbackAiDeobfuscation(projectDir: string): Promise<{
  restoredFiles: string[];
  removedFiles: string[];
}> {
  const resolvedRoot = path.resolve(projectDir);
  const backupPath = path.join(resolvedRoot, '.autoreverse-backup', 'ai-snapshot.json');
  if (!fsSync.existsSync(backupPath)) {
    throw new Error(`No AI rollback snapshot found at ${backupPath}`);
  }

  const snapshot = JSON.parse(await fs.readFile(backupPath, 'utf8')) as AiBackupSnapshot;
  const removedFiles: string[] = [];
  const restoredFiles: string[] = [];

  for (const created of snapshot.createdFiles) {
    const abs = path.join(resolvedRoot, created);
    await fs.rm(abs, { force: true });
    removedFiles.push(created);
  }

  for (const entry of snapshot.files) {
    const abs = path.join(resolvedRoot, entry.relativePath);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, entry.content, 'utf8');
    restoredFiles.push(entry.relativePath);
  }

  await fs.rm(backupPath, { force: true });

  return { restoredFiles, removedFiles };
}
