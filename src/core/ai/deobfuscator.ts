import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { createTwoFilesPatch } from 'diff';
import { collectFilesRecursive } from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { CommandCancelledError, isCancelledError } from '../process/streaming-runner.js';

export type AiProviderKind = 'ollama' | 'openai-compatible';
export type AiSourceLanguage = 'java' | 'c' | 'js';

export interface AiDeobfConfig {
  provider: AiProviderKind;
  model: string;
  endpoint?: string;
  apiKey?: string;
  timeoutMs?: number;
}

export interface DetectedObfuscatedSymbol {
  kind: 'class' | 'method' | 'field' | 'function' | 'variable';
  name: string;
  context: string;
}

export interface ObfuscatedFileCandidate {
  filePath: string;
  relativePath: string;
  packageName: string;
  className: string;
  language?: AiSourceLanguage;
  symbols: DetectedObfuscatedSymbol[];
  score: number;
}

export interface RenameProposal {
  kind: 'class' | 'method' | 'field' | 'function' | 'variable';
  language?: AiSourceLanguage;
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
  'DllMain', 'WinMain', 'wWinMain', 'JNI_OnLoad', 'JNI_OnUnload',
]);

const C_CPP_KEYWORDS = new Set([
  'alignas', 'alignof', 'auto', 'bool', 'break', 'case', 'catch', 'char', 'class',
  'const', 'constexpr', 'continue', 'default', 'delete', 'do', 'double', 'else',
  'enum', 'explicit', 'extern', 'false', 'float', 'for', 'friend', 'goto', 'if',
  'inline', 'int', 'long', 'mutable', 'namespace', 'new', 'noexcept', 'nullptr',
  'operator', 'private', 'protected', 'public', 'register', 'reinterpret_cast',
  'restrict', 'return', 'short', 'signed', 'sizeof', 'static', 'static_cast',
  'struct', 'switch', 'template', 'this', 'throw', 'true', 'try', 'typedef',
  'typeid', 'typename', 'union', 'unsigned', 'using', 'virtual', 'void', 'volatile',
  'while', 'NULL', 'size_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t',
  'int8_t', 'int16_t', 'int32_t', 'int64_t',
]);

const JS_TS_KEYWORDS = new Set([
  'await', 'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger',
  'default', 'delete', 'do', 'else', 'enum', 'export', 'extends', 'false',
  'finally', 'for', 'function', 'if', 'implements', 'import', 'in', 'instanceof',
  'interface', 'let', 'new', 'null', 'package', 'private', 'protected', 'public',
  'return', 'static', 'super', 'switch', 'this', 'throw', 'true', 'try', 'typeof',
  'undefined', 'var', 'void', 'while', 'with', 'yield', 'async', 'of',
]);

export function isValidJavaIdentifier(name: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) && !JAVA_KEYWORDS.has(name);
}

export function isValidCIdentifier(name: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && !C_CPP_KEYWORDS.has(name);
}

export function isValidJsIdentifier(name: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) && !JS_TS_KEYWORDS.has(name);
}

export function isLikelyObfuscatedName(
  name: string,
  kind: 'class' | 'method' | 'field' | 'function' | 'variable'
): boolean {
  if (PROTECTED_SYMBOLS.has(name)) return false;
  if (/^[a-z]{1,2}$/.test(name)) return true;
  if (kind === 'class' && /^C\d+[a-z]{1,2}$/.test(name)) return true;
  if (/^[a-z]\d{1,2}$/.test(name)) return true;
  return false;
}

export function isLikelyObfuscatedCName(name: string): boolean {
  if (PROTECTED_SYMBOLS.has(name) || C_CPP_KEYWORDS.has(name)) return false;
  if (/^(?:FUN|DAT|LAB)_[0-9a-fA-F]{4,16}$/.test(name)) return true;
  if (/^(?:param|local|auStack|unaff)_[0-9a-zA-Z]+$/.test(name)) return true;
  if (/^(?:[iupcsbl]Var|pp[a-z]Var|p[a-z]Var)\d+$/.test(name)) return true;
  return false;
}

export function isLikelyObfuscatedJsName(name: string, isFunctionDecl = false): boolean {
  if (PROTECTED_SYMBOLS.has(name) || JS_TS_KEYWORDS.has(name)) return false;
  if (/^_0x[0-9a-fA-F]{2,}$/.test(name)) return true;
  if (isFunctionDecl && /^[a-z_$][0-9a-z]?$/.test(name) && !['fn', 'cb', 'ok'].includes(name)) {
    return true;
  }
  if (/^_[a-z]\d+$/.test(name)) return true;
  return false;
}

export function detectObfuscatedSymbolsInC(
  cSource: string,
  filePath: string,
  relativePath: string
): ObfuscatedFileCandidate | null {
  const symbols: DetectedObfuscatedSymbol[] = [];
  const seen = new Set<string>();

  // Detect obfuscated function definitions (e.g. `uint32_t FUN_00401000(...) {`)
  for (const m of cSource.matchAll(
    /(?:^|\n)\s*(?:static\s+)?(?:inline\s+)?[A-Za-z_][A-Za-z0-9_*\s]*?\b(FUN_[0-9a-fA-F]{4,16}|[a-z]{1,2}\d?)\s*\([^;{}]*\)\s*\{/g
  )) {
    const fnName = m[1];
    if (
      (isLikelyObfuscatedCName(fnName) || (/^[a-z]{1,2}\d?$/.test(fnName) && !C_CPP_KEYWORDS.has(fnName))) &&
      !seen.has(`function:${fnName}`)
    ) {
      seen.add(`function:${fnName}`);
      symbols.push({ kind: 'function', name: fnName, context: m[0].trim().slice(0, 100) });
    }
  }

  // Detect Ghidra obfuscated variables/globals (`DAT_*`, `param_*`, `local_*`, `iVar1`, `uVar2`)
  const withoutCommentsOrStrings = cSource
    .replace(/\/\/[^\n]*/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/"(?:\\.|[^"\\])*"/g, '""');

  for (const m of withoutCommentsOrStrings.matchAll(
    /\b(DAT_[0-9a-fA-F]{4,16}|param_\d+|local_[0-9a-fA-F]+|(?:[iupcsbl]Var|p[a-z]Var)\d+)\b/g
  )) {
    const varName = m[1];
    if (!seen.has(`variable:${varName}`) && !seen.has(`function:${varName}`)) {
      seen.add(`variable:${varName}`);
      symbols.push({ kind: 'variable', name: varName, context: `symbol ${varName}` });
      if (symbols.length >= 20) break;
    }
  }

  if (symbols.length === 0) return null;

  return {
    filePath,
    relativePath,
    packageName: '',
    className: path.basename(filePath),
    language: 'c',
    symbols,
    score: Math.min(1, symbols.length / 4),
  };
}

export function detectObfuscatedSymbolsInJs(
  jsSource: string,
  filePath: string,
  relativePath: string
): ObfuscatedFileCandidate | null {
  const symbols: DetectedObfuscatedSymbol[] = [];
  const seen = new Set<string>();

  // Function declarations: `function _0x1234(...)` or `function a(...)`
  for (const m of jsSource.matchAll(
    /\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)/g
  )) {
    const name = m[1];
    if (isLikelyObfuscatedJsName(name, true) && !seen.has(`function:${name}`)) {
      seen.add(`function:${name}`);
      symbols.push({ kind: 'function', name, context: m[0].trim().slice(0, 100) });
    }
  }

  // Variable / arrow function declarations: `const _0x12ab = ...`
  for (const m of jsSource.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/g
  )) {
    const name = m[1];
    const after = jsSource.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 40).trimStart();
    const isArrowFn = /^(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>|^function\b/.test(after);
    const kind: 'function' | 'variable' = isArrowFn ? 'function' : 'variable';
    if (isLikelyObfuscatedJsName(name, isArrowFn) && !seen.has(`${kind}:${name}`) && !seen.has(`function:${name}`)) {
      seen.add(`${kind}:${name}`);
      symbols.push({ kind, name, context: m[0].trim() });
      if (symbols.length >= 20) break;
    }
  }

  if (symbols.length === 0) return null;

  return {
    filePath,
    relativePath,
    packageName: '',
    className: path.basename(filePath),
    language: 'js',
    symbols,
    score: Math.min(1, symbols.length / 4),
  };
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
  const resolvedRoot = path.resolve(projectDir);
  const javaDir = path.join(resolvedRoot, 'app', 'src', 'main', 'java');
  let javaFiles = await collectFilesRecursive(javaDir, '.java');

  // On huge APKs (20k+ files), prioritize the app's own package directory first and bound scan count
  if (options.preferredPackage) {
    const pkgPrefix = path.join(javaDir, ...options.preferredPackage.split('.')) + path.sep;
    javaFiles.sort((a, b) => {
      const aOwn = a.startsWith(pkgPrefix) ? 0 : 1;
      const bOwn = b.startsWith(pkgPrefix) ? 0 : 1;
      return aOwn - bOwn || a.localeCompare(b);
    });
  }

  const maxScan = options.maxScanFiles ?? 2500;
  if (javaFiles.length > maxScan) {
    javaFiles = javaFiles.slice(0, maxScan);
  }

  const candidates: ObfuscatedFileCandidate[] = [];

  for (const filePath of javaFiles) {
    if (options.signal?.aborted) {
      throw new CommandCancelledError('AI obfuscation scan cancelled');
    }
    const content = await fs.readFile(filePath, 'utf8');
    const rel = path.relative(resolvedRoot, filePath).replace(/\\/g, '/');
    const candidate = detectObfuscatedSymbolsInJava(content, filePath, rel);
    if (candidate) {
      candidate.language = 'java';
      candidates.push(candidate);
    }
  }

  // Scan C/C++ sources (desktop native + Android JNI cpp)
  const cDirs = [
    path.join(resolvedRoot, 'src', 'native'),
    path.join(resolvedRoot, 'app', 'src', 'main', 'cpp'),
  ];
  for (const cDir of cDirs) {
    if (!fsSync.existsSync(cDir)) continue;
    const cFiles = [
      ...(await collectFilesRecursive(cDir, '.c')),
      ...(await collectFilesRecursive(cDir, '.cpp')),
      ...(await collectFilesRecursive(cDir, '.h')),
    ].slice(0, 200);
    for (const filePath of cFiles) {
      if (options.signal?.aborted) {
        throw new CommandCancelledError('AI obfuscation scan cancelled');
      }
      const stat = await fs.stat(filePath);
      if (stat.size > 256 * 1024) continue;
      const content = await fs.readFile(filePath, 'utf8');
      const rel = path.relative(resolvedRoot, filePath).replace(/\\/g, '/');
      const candidate = detectObfuscatedSymbolsInC(content, filePath, rel);
      if (candidate) candidates.push(candidate);
    }
  }

  // Scan Electron JS/TS sources
  const jsDir = path.join(resolvedRoot, 'src', 'electron');
  if (fsSync.existsSync(jsDir)) {
    const jsFiles = [
      ...(await collectFilesRecursive(jsDir, '.js')),
      ...(await collectFilesRecursive(jsDir, '.mjs')),
      ...(await collectFilesRecursive(jsDir, '.cjs')),
      ...(await collectFilesRecursive(jsDir, '.ts')),
    ]
      .filter((f) => !f.includes(`${path.sep}node_modules${path.sep}`))
      .slice(0, 200);
    for (const filePath of jsFiles) {
      if (options.signal?.aborted) {
        throw new CommandCancelledError('AI obfuscation scan cancelled');
      }
      const stat = await fs.stat(filePath);
      if (stat.size > 256 * 1024) continue;
      const content = await fs.readFile(filePath, 'utf8');
      const rel = path.relative(resolvedRoot, filePath).replace(/\\/g, '/');
      const candidate = detectObfuscatedSymbolsInJs(content, filePath, rel);
      if (candidate) candidates.push(candidate);
    }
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

  const lang: AiSourceLanguage = candidate.language ?? 'java';

  for (const raw of rawProposals) {
    const kind = raw.kind;
    const originalName = String(raw.originalName ?? '').trim();
    const suggestedName = String(raw.suggestedName ?? '').trim();

    if (lang === 'java') {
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
    } else if (lang === 'c') {
      if (kind !== 'function' && kind !== 'variable') {
        rejected.push({ proposal: raw, reason: 'Invalid C/C++ symbol kind (expected function or variable)' });
        continue;
      }
      if (!validSourceSet.has(`${kind}:${originalName}`)) {
        rejected.push({ proposal: raw, reason: `Symbol ${kind}:${originalName} not in obfuscated C target list` });
        continue;
      }
      if (PROTECTED_SYMBOLS.has(originalName)) {
        rejected.push({ proposal: raw, reason: `Symbol ${originalName} is protected` });
        continue;
      }
      if (!isValidCIdentifier(suggestedName)) {
        rejected.push({ proposal: raw, reason: `Suggested name "${suggestedName}" is not a valid C/C++ identifier` });
        continue;
      }
      if (suggestedName === originalName) {
        rejected.push({ proposal: raw, reason: 'Suggested name equals original name' });
        continue;
      }
    } else {
      // JS / TS
      if (kind !== 'function' && kind !== 'variable' && kind !== 'class') {
        rejected.push({ proposal: raw, reason: 'Invalid JS/TS symbol kind (expected function, variable, or class)' });
        continue;
      }
      if (!validSourceSet.has(`${kind}:${originalName}`)) {
        rejected.push({ proposal: raw, reason: `Symbol ${kind}:${originalName} not in obfuscated JS target list` });
        continue;
      }
      if (PROTECTED_SYMBOLS.has(originalName)) {
        rejected.push({ proposal: raw, reason: `Symbol ${originalName} is protected` });
        continue;
      }
      if (!isValidJsIdentifier(suggestedName)) {
        rejected.push({ proposal: raw, reason: `Suggested name "${suggestedName}" is not a valid JS/TS identifier` });
        continue;
      }
      if (suggestedName === originalName) {
        rejected.push({ proposal: raw, reason: 'Suggested name equals original name' });
        continue;
      }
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
      language: lang,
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

    // String, char, or JS template literal
    if (ch === '"' || ch === "'" || ch === '`') {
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

  const lang: AiSourceLanguage = candidate.language ?? 'java';
  const systemPrompt =
    lang === 'c'
      ? 'You are a C/C++ reverse-engineering assistant. Suggest clean, semantic C identifiers ONLY for the listed obfuscated symbols. Respond strictly as compact JSON: {"renames":[{"kind":"function|variable","originalName":"...","suggestedName":"...","confidence":0.9,"reason":"3-5 words"}]}. Use snake_case for C functions and variables. Never use C/C++ keywords. Keep reasons very brief (3-5 words).'
      : lang === 'js'
        ? 'You are a JavaScript/Electron reverse-engineering assistant. Suggest clean, semantic JavaScript identifiers ONLY for the listed obfuscated symbols. Respond strictly as compact JSON: {"renames":[{"kind":"function|variable|class","originalName":"...","suggestedName":"...","confidence":0.9,"reason":"3-5 words"}]}. Use camelCase for functions/variables and PascalCase for classes. Never use JS keywords. Keep reasons very brief (3-5 words).'
        : 'You are an Android Java reverse-engineering assistant. Suggest clean, semantic Java names ONLY for the listed obfuscated symbols. Respond strictly as compact JSON: {"renames":[{"kind":"class|method|field","originalName":"...","suggestedName":"...","confidence":0.9,"reason":"3-5 words"}]}. Use PascalCase for class names and camelCase for methods and fields. Never use Java keywords. Keep reasons very brief (3-5 words).';

  const codeFenceLang = lang === 'c' ? 'c' : lang === 'js' ? 'javascript' : 'java';
  const userPrompt = `File: ${candidate.relativePath}
${candidate.packageName ? `Package: ${candidate.packageName}\n` : ''}Obfuscated symbols to rename:
${symbolList}

Source:
\`\`\`${codeFenceLang}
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
  const diffs: FileRenameDiff[] = [];

  const javaProposals = proposals.filter((p) => (p.language ?? 'java') === 'java');
  const cProposals = proposals.filter((p) => p.language === 'c');
  const jsProposals = proposals.filter((p) => p.language === 'js');

  // --- Java cross-file renames ---
  if (javaProposals.length > 0) {
    const javaDir = path.join(resolvedRoot, 'app', 'src', 'main', 'java');
    const allJavaFiles = await collectFilesRecursive(javaDir, '.java');

    const classRenames = javaProposals.filter((p) => p.kind === 'class');
    const methodRenames = javaProposals.filter((p) => p.kind === 'method');
    const fieldRenames = javaProposals.filter((p) => p.kind === 'field');

    for (const filePath of allJavaFiles) {
      const origRel = path.relative(resolvedRoot, filePath).replace(/\\/g, '/');
      const origContent = await fs.readFile(filePath, 'utf8');
      const filePkg = origContent.match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m)?.[1] ?? '';

      let newContent = origContent;
      let newRel = origRel;

      // 1. Apply cross-file method call renames BEFORE class name changes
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

      // 2. Apply class renames
      for (const cProp of classRenames) {
        const samePkg = filePkg === cProp.packageName;
        const hasImport = origContent.includes(`import ${cProp.packageName}.${cProp.originalName};`);
        if (!samePkg && !hasImport && cProp.fileRelativePath !== origRel) continue;

        if (cProp.fileRelativePath === origRel) {
          const ctorRe = new RegExp(
            `^(\\s*(?:public|protected|private)\\s+)${cProp.originalName}(\\s*\\()`,
            'gm'
          );
          newContent = newContent.replace(ctorRe, `$1${cProp.suggestedName}$2`);
        }

        const newExprRe = new RegExp(`\\bnew\\s+${cProp.originalName}(\\s*\\()`, 'g');
        newContent = newContent.replace(newExprRe, `new ${cProp.suggestedName}$1`);

        newContent = replaceJavaIdentifierTokens(newContent, (ident, prev, next) => {
          if (ident !== cProp.originalName) return undefined;
          if (next === '(') return undefined;
          if (prev === '.' && !samePkg && !hasImport) return undefined;
          if (prev === '.' && next !== ';') return undefined;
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
  }

  // --- C/C++ cross-file (source + headers) renames ---
  if (cProposals.length > 0) {
    const cRoots = [
      path.join(resolvedRoot, 'src', 'native'),
      path.join(resolvedRoot, 'include'),
      path.join(resolvedRoot, 'app', 'src', 'main', 'cpp'),
    ];
    const allCFiles: string[] = [];
    for (const r of cRoots) {
      if (!fsSync.existsSync(r)) continue;
      allCFiles.push(
        ...(await collectFilesRecursive(r, '.c')),
        ...(await collectFilesRecursive(r, '.cpp')),
        ...(await collectFilesRecursive(r, '.h'))
      );
    }

    const globalCFuncMap = new Map(
      cProposals.filter((p) => p.kind === 'function').map((p) => [p.originalName, p.suggestedName])
    );

    for (const filePath of allCFiles) {
      const origRel = path.relative(resolvedRoot, filePath).replace(/\\/g, '/');
      const origContent = await fs.readFile(filePath, 'utf8');
      const localCVars = new Map(
        cProposals
          .filter((p) => p.kind === 'variable' && p.fileRelativePath === origRel)
          .map((p) => [p.originalName, p.suggestedName])
      );

      if (globalCFuncMap.size === 0 && localCVars.size === 0) continue;

      const newContent = replaceJavaIdentifierTokens(origContent, (ident, prev) => {
        // Avoid renaming struct fields after `.` or `->`
        if (prev === '.' || prev === '>') return undefined;
        if (globalCFuncMap.has(ident)) return globalCFuncMap.get(ident);
        if (localCVars.has(ident)) return localCVars.get(ident);
        return undefined;
      });

      if (newContent !== origContent) {
        diffs.push({
          originalRelativePath: origRel,
          newRelativePath: origRel,
          unifiedDiff: createTwoFilesPatch(origRel, origRel, origContent, newContent),
          originalContent: origContent,
          newContent,
        });
      }
    }
  }

  // --- JS/TS renames ---
  if (jsProposals.length > 0) {
    const byFile = new Map<string, RenameProposal[]>();
    for (const prop of jsProposals) {
      const list = byFile.get(prop.fileRelativePath) ?? [];
      list.push(prop);
      byFile.set(prop.fileRelativePath, list);
    }

    for (const [origRel, fileProps] of byFile) {
      const absPath = path.join(resolvedRoot, origRel);
      if (!fsSync.existsSync(absPath)) continue;
      const origContent = await fs.readFile(absPath, 'utf8');
      const renameMap = new Map(fileProps.map((p) => [p.originalName, p.suggestedName]));

      const newContent = replaceJavaIdentifierTokens(origContent, (ident, prev) => {
        if (prev === '.') return undefined; // Preserve property accesses (`obj.a`)
        return renameMap.get(ident);
      });

      if (newContent !== origContent) {
        diffs.push({
          originalRelativePath: origRel,
          newRelativePath: origRel,
          unifiedDiff: createTwoFilesPatch(origRel, origRel, origContent, newContent),
          originalContent: origContent,
          newContent,
        });
      }
    }
  }

  return diffs;
}

export async function planAiDeobfuscation(options: {
  projectDir: string;
  config: AiDeobfConfig;
  maxFiles?: number;
  maxFunctions?: number;
  useCallStackAst?: boolean;
  preferredPackage?: string;
  signal?: AbortSignal;
  callbackUrl?: string;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}): Promise<AiDeobfPreview> {
  if (options.signal?.aborted) {
    throw new CommandCancelledError('AI deobfuscation cancelled before start');
  }

  if (options.useCallStackAst) {
    const { planCallStackDeobfuscation } = await import('../ast/callstack-deobf.js');
    const csRes = await planCallStackDeobfuscation({
      projectDir: options.projectDir,
      config: options.config,
      maxFunctions: options.maxFunctions ?? (options.maxFiles ? options.maxFiles * 3 : 20),
      signal: options.signal,
      callbackUrl: options.callbackUrl,
      onLog: options.onLog,
      onSubProgress: options.onSubProgress,
    });
    return csRes.preview;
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

  const languages = Array.from(new Set(candidates.map((c) => c.language ?? 'java')));
  const hasDesktopLangs = languages.some((l) => l === 'c' || l === 'js');

  await emitPipelineCallback(
    'pipeline:ai_deobf',
    {
      stage: 'ai_deobf',
      provider: options.config.provider,
      model: options.config.model,
      languages,
      candidatesFound: candidates.length,
      proposalsAccepted: proposals.length,
      proposalsRejected: rejectedProposals.length,
      filesWithDiffs: diffs.length,
    },
    { callbackUrl: options.callbackUrl }
  );

  if (hasDesktopLangs) {
    await emitPipelineCallback(
      'desktop:ai_deobf',
      {
        stage: 'desktop_ai_deobf',
        provider: options.config.provider,
        model: options.config.model,
        languages,
        candidatesFound: candidates.length,
        proposalsAccepted: proposals.length,
        proposalsRejected: rejectedProposals.length,
        filesWithDiffs: diffs.length,
      },
      { callbackUrl: options.callbackUrl }
    );
  }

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

  // Snapshot existing AST symbol-table metadata files so 1-click rollback restores them byte-for-byte
  for (const metaRel of ['.autoreverse/symbol-table.json', '.autoreverse/SYMBOL_MAP.md']) {
    const metaAbs = path.join(resolvedRoot, metaRel);
    if (fsSync.existsSync(metaAbs)) {
      snapshot.files.push({
        relativePath: metaRel,
        content: await fs.readFile(metaAbs, 'utf8'),
      });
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
