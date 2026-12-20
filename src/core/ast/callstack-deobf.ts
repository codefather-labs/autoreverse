import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { createTwoFilesPatch } from 'diff';
import {
  applyAiDeobfuscationPreview,
  extractJsonFromLlmText,
  isValidCIdentifier,
  isValidJavaIdentifier,
  isValidJsIdentifier,
  replaceJavaIdentifierTokens,
  type AiDeobfApplyResult,
  type AiDeobfConfig,
  type AiDeobfPreview,
  type AiSourceLanguage,
  type FileRenameDiff,
  type RenameProposal,
} from '../ai/deobfuscator.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { CommandCancelledError, isCancelledError } from '../process/streaming-runner.js';
import {
  buildWorkspaceSymbolTable,
  expandSymbolSource,
  formatCallStackContext,
  loadWorkspaceSymbolTable,
  rebuildTableIndexesAndStats,
  saveWorkspaceSymbolTable,
  type SymbolEntry,
  type SymbolHashTable,
} from './symbol-table.js';
import type { AstLanguage } from './tree-sitter-loader.js';

export interface CallStackRenameEntry {
  hash: string;
  kind: 'function' | 'variable' | 'param';
  originalName: string;
  suggestedName: string;
  fileRelativePath: string;
  parentFnHash?: string;
  confidence: number;
  reason: string;
}

export interface CallStackDeobfResult {
  table: SymbolHashTable;
  processedOrder: string[];
  renames: CallStackRenameEntry[];
  rejected: Array<{ proposal: Record<string, unknown>; reason: string }>;
  diffs: FileRenameDiff[];
  preview: AiDeobfPreview;
  promptCharsTotal: number;
  rawSourceCharsTotal: number;
}

const PROTECTED_NAMES = new Set([
  'main',
  'WinMain',
  'wWinMain',
  'DllMain',
  'JNI_OnLoad',
  'JNI_OnUnload',
  'entry',
  'R',
  'BuildConfig',
  'MainActivity',
  'onCreate',
  'onDestroy',
  'toString',
  'equals',
  'hashCode',
]);

function mapAstLangToAiLang(lang: AstLanguage): AiSourceLanguage {
  if (lang === 'java' || lang === 'kotlin' || lang === 'csharp') return 'java';
  if (lang === 'js' || lang === 'ts') return 'js';
  return 'c';
}

function isValidIdentifierForAstLang(name: string, lang: AstLanguage): boolean {
  const aiLang = mapAstLangToAiLang(lang);
  if (aiLang === 'java') return isValidJavaIdentifier(name);
  if (aiLang === 'js') return isValidJsIdentifier(name);
  return isValidCIdentifier(name);
}

export function isObfuscatedSymbolEntry(sym: SymbolEntry): boolean {
  const name = sym.canonicalName;
  if (PROTECTED_NAMES.has(name)) return false;
  if (/^(?:FUN|DAT|LAB|sub)_[0-9a-fA-F]{4,16}$/.test(name)) return true;
  if (/^(?:param|local|auStack|uStack|unaff)_[0-9a-zA-Z]+$/.test(name)) return true;
  if (/^(?:[iupcsbl]Var|pp[a-z]Var|p[a-z]Var)\d+$/.test(name)) return true;
  if (/^arg\d+$/.test(name)) return true;
  if (/^_0x[0-9a-fA-F]{2,}$/.test(name)) return true;
  if ((sym.language === 'java' || sym.language === 'js' || sym.language === 'ts') && /^[a-z]{1,2}\d?$/.test(name)) {
    return true;
  }
  return false;
}

/**
 * Computes a deterministic bottom-up processing order (leaf functions first -> callers next)
 * over the given function hashes using Tarjan's Strongly Connected Components algorithm.
 * Handles mutual recursion and cycles cleanly without infinite loops.
 */
export function computeBottomUpCallOrder(
  table: SymbolHashTable,
  targetFnHashes: string[]
): { order: string[]; sccs: string[][] } {
  const allowed = new Set(targetFnHashes);
  let indexCounter = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const sccs: string[][] = [];

  const sortedNodes = [...targetFnHashes].sort((a, b) => {
    const sa = table.symbols[a];
    const sb = table.symbols[b];
    if (!sa || !sb) return a.localeCompare(b);
    return sa.filePath.localeCompare(sb.filePath) || sa.startLine - sb.startLine;
  });

  const strongConnect = (v: string) => {
    indices.set(v, indexCounter);
    lowlink.set(v, indexCounter);
    indexCounter += 1;
    stack.push(v);
    onStack.add(v);

    const sym = table.symbols[v];
    const callees = (sym?.callees ?? []).filter((c) => allowed.has(c) && c !== v);
    for (const w of callees) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const component: string[] = [];
      while (stack.length > 0) {
        const w = stack.pop()!;
        onStack.delete(w);
        component.push(w);
        if (w === v) break;
      }
      // Tarjan naturally emits leaf SCCs (zero outgoing deps) FIRST -> callers AFTER!
      sccs.push(component);
    }
  };

  for (const node of sortedNodes) {
    if (!indices.has(node)) {
      strongConnect(node);
    }
  }

  return { order: sccs.flat(), sccs };
}

/**
 * Collects a function and all its reachable internal callees up to `depth`.
 */
export function collectReachableCallStack(
  table: SymbolHashTable,
  rootFnHash: string,
  depth = 3
): string[] {
  if (!table.symbols[rootFnHash]) return [];
  const visited = new Set<string>([rootFnHash]);
  const queue: Array<{ hash: string; d: number }> = [{ hash: rootFnHash, d: 0 }];

  while (queue.length > 0) {
    const { hash, d } = queue.shift()!;
    if (d >= depth) continue;
    const sym = table.symbols[hash];
    if (!sym) continue;
    for (const callee of sym.callees) {
      if (table.symbols[callee] && !visited.has(callee)) {
        visited.add(callee);
        queue.push({ hash: callee, d: d + 1 });
      }
    }
  }

  return Array.from(visited);
}

function substituteKnownRenamesInSnippet(
  snippet: string,
  renameMap: Map<string, string>
): string {
  if (renameMap.size === 0) return snippet;
  return replaceJavaIdentifierTokens(snippet, (ident, prev) => {
    if (prev === '.' || prev === '>') return undefined;
    return renameMap.get(ident);
  });
}

async function callLlmForFunctionHashSlice(
  systemPrompt: string,
  userPrompt: string,
  config: AiDeobfConfig,
  externalSignal?: AbortSignal
): Promise<Array<Record<string, unknown>>> {
  if (externalSignal?.aborted) {
    throw new CommandCancelledError('Call-stack AI deobfuscation cancelled');
  }

  const timeoutMs = config.timeoutMs ?? 120000;
  let timedOut = false;
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  externalSignal?.addEventListener('abort', onAbort, { once: true });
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
      const res = await fetch(`${endpoint}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model: config.model,
          stream: false,
          format: 'json',
          options: { temperature: 0.1, num_ctx: 4096, num_predict: 1024 },
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
        }),
      });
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
      if (config.apiKey) headers.Authorization = `Bearer ${config.apiKey}`;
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
      | { renames?: Array<Record<string, unknown>> }
      | Array<Record<string, unknown>>;
    return Array.isArray(parsed) ? parsed : parsed.renames ?? [];
  } catch (err) {
    if (externalSignal?.aborted) {
      throw new CommandCancelledError('Call-stack AI deobfuscation cancelled');
    }
    if (timedOut) {
      throw new Error(
        `AI request timed out after ${Math.round(timeoutMs / 1000)}s (${config.provider}/${config.model})`
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', onAbort);
  }
}

/**
 * Applies scoped local variable/param renames (within a function's exact AST line range)
 * AND global/function renames across all connected source/header files in the workspace.
 */
async function buildPropagatedCallStackDiffs(
  workspaceDir: string,
  table: SymbolHashTable,
  renames: CallStackRenameEntry[]
): Promise<FileRenameDiff[]> {
  if (renames.length === 0) return [];
  const resolvedRoot = path.resolve(workspaceDir);

  // Global/function renames propagate across all connected source + header files
  const globalMap = new Map<string, string>();
  // Scoped local/param renames apply ONLY inside their enclosing function's line span
  const scopedByFile = new Map<
    string,
    Array<{ startLine: number; endLine: number; originalName: string; suggestedName: string }>
  >();

  for (const r of renames) {
    if (!r.parentFnHash) {
      globalMap.set(r.originalName, r.suggestedName);
    } else {
      const parent = table.symbols[r.parentFnHash];
      if (!parent) continue;
      const list = scopedByFile.get(parent.filePath) ?? [];
      list.push({
        startLine: parent.startLine,
        endLine: parent.endLine,
        originalName: r.originalName,
        suggestedName: r.suggestedName,
      });
      scopedByFile.set(parent.filePath, list);
    }
  }

  // Collect all unique workspace files referenced in the Symbol Hash Table (includes headers!)
  const workspaceFiles = new Set<string>();
  for (const s of Object.values(table.symbols)) {
    workspaceFiles.add(s.filePath);
  }
  // Also include any C/C++ headers in include/ or src/native/ that may hold forward declarations
  const headerDirs = [
    path.join(resolvedRoot, 'include'),
    path.join(resolvedRoot, 'src', 'native'),
  ];
  for (const hDir of headerDirs) {
    if (!fsSync.existsSync(hDir)) continue;
    const entries = await fs.readdir(hDir, { withFileTypes: true });
    for (const e of entries) {
      if (!e.isDirectory() && /\.(h|hpp)$/i.test(e.name)) {
        const rel = path.relative(resolvedRoot, path.join(hDir, e.name)).replace(/\\/g, '/');
        workspaceFiles.add(rel);
      }
    }
  }

  const diffs: FileRenameDiff[] = [];

  for (const relPath of Array.from(workspaceFiles).sort()) {
    const absPath = path.join(resolvedRoot, relPath);
    if (!fsSync.existsSync(absPath)) continue;
    const origContent = await fs.readFile(absPath, 'utf8');
    const lines = origContent.split('\n');

    // 1. Apply function-scoped param/local renames strictly inside each function's line range
    const scopedRules = scopedByFile.get(relPath) ?? [];
    if (scopedRules.length > 0) {
      // Group rules by function span
      const bySpan = new Map<string, { start: number; end: number; map: Map<string, string> }>();
      for (const rule of scopedRules) {
        const key = `${rule.startLine}:${rule.endLine}`;
        let group = bySpan.get(key);
        if (!group) {
          group = { start: rule.startLine, end: rule.endLine, map: new Map() };
          bySpan.set(key, group);
        }
        group.map.set(rule.originalName, rule.suggestedName);
      }
      for (const group of bySpan.values()) {
        const startIdx = Math.max(0, group.start - 1);
        const endIdx = Math.min(lines.length, group.end);
        const fnChunk = lines.slice(startIdx, endIdx).join('\n');
        const updatedChunk = replaceJavaIdentifierTokens(fnChunk, (ident, prev) => {
          if (prev === '.' || prev === '>') return undefined;
          return group.map.get(ident);
        });
        const updatedLines = updatedChunk.split('\n');
        lines.splice(startIdx, endIdx - startIdx, ...updatedLines);
      }
    }

    // 2. Apply cross-edge global & function renames across the full file
    let newContent = lines.join('\n');
    if (globalMap.size > 0) {
      newContent = replaceJavaIdentifierTokens(newContent, (ident, prev) => {
        if (prev === '.' || prev === '>') return undefined;
        return globalMap.get(ident);
      });
    }

    if (newContent !== origContent) {
      diffs.push({
        originalRelativePath: relPath,
        newRelativePath: relPath,
        unifiedDiff: createTwoFilesPatch(relPath, relPath, origContent, newContent),
        originalContent: origContent,
        newContent,
      });
    }
  }

  return diffs;
}

/**
 * Core call-stack deobfuscation runner: decomposes target functions bottom-up (leaf -> caller),
 * feeds compact hash-table slices to the LLM, updates the Symbol Hash Table immediately after
 * each function so callers see clean callee/variable names, and builds propagated diffs.
 */
async function executeCallStackDeobfuscation(options: {
  projectDir: string;
  config: AiDeobfConfig;
  targetFnHashes?: string[];
  maxFunctions?: number;
  depth?: number;
  persistTable?: boolean;
  signal?: AbortSignal;
  callbackUrl?: string;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}): Promise<CallStackDeobfResult> {
  if (options.signal?.aborted) {
    throw new CommandCancelledError('Call-stack AI deobfuscation cancelled');
  }

  const log = options.onLog ?? (() => {});
  const onSubProgress = options.onSubProgress ?? (() => {});
  const resolvedRoot = path.resolve(options.projectDir);

  onSubProgress(0.05, 'Loading AST Symbol Hash Table...');
  const table =
    (await loadWorkspaceSymbolTable(resolvedRoot)) ??
    (await buildWorkspaceSymbolTable(resolvedRoot, {
      persist: options.persistTable !== false,
      signal: options.signal,
      onLog: log,
    }));

  // Determine candidate function hashes
  let candidateHashes: string[];
  if (options.targetFnHashes && options.targetFnHashes.length > 0) {
    candidateHashes = options.targetFnHashes.filter((h) => Boolean(table.symbols[h]));
  } else {
    candidateHashes = Object.values(table.symbols)
      .filter((s) => {
        if (s.kind !== 'function' && s.kind !== 'method') return false;
        if (isObfuscatedSymbolEntry(s)) return true;
        // Also include functions that own obfuscated params/locals or reference obfuscated globals
        return s.varRefs.some((vh) => {
          const v = table.symbols[vh];
          return v ? isObfuscatedSymbolEntry(v) : false;
        });
      })
      .map((s) => s.hash);
  }

  // Bottom-up topological ordering (leaf functions first -> callers next)
  const { order } = computeBottomUpCallOrder(table, candidateHashes);
  const limitedOrder = order.slice(0, options.maxFunctions ?? 20);

  const acceptedRenames: CallStackRenameEntry[] = [];
  const rejected: Array<{ proposal: Record<string, unknown>; reason: string }> = [];
  const globalLiveRenameMap = new Map<string, string>();
  const usedGlobalNames = new Set<string>(
    Object.values(table.symbols)
      .filter((s) => !s.parentHash || s.kind === 'function' || s.kind === 'method')
      .map((s) => s.canonicalName)
  );

  let promptCharsTotal = 0;
  let consecutiveFailures = 0;
  const processedOrder: string[] = [];

  for (let i = 0; i < limitedOrder.length; i++) {
    if (options.signal?.aborted) {
      throw new CommandCancelledError('Call-stack AI deobfuscation cancelled');
    }

    const fnHash = limitedOrder[i];
    const fnSym = table.symbols[fnHash];
    if (!fnSym) continue;

    // Collect obfuscated targets for THIS function (function itself + its params/locals + obfuscated globals)
    const targetEntries: SymbolEntry[] = [];
    if (isObfuscatedSymbolEntry(fnSym)) {
      targetEntries.push(fnSym);
    }
    for (const v of Object.values(table.symbols)) {
      if (v.parentHash === fnHash && (v.kind === 'param' || v.kind === 'variable') && isObfuscatedSymbolEntry(v)) {
        targetEntries.push(v);
      }
    }
    for (const vh of fnSym.varRefs) {
      const g = table.symbols[vh];
      if (g && !g.parentHash && isObfuscatedSymbolEntry(g) && !targetEntries.some((t) => t.hash === g.hash)) {
        targetEntries.push(g);
      }
    }

    if (targetEntries.length === 0) continue;

    onSubProgress(
      0.1 + (i / Math.max(1, limitedOrder.length)) * 0.75,
      `Call-stack AI (${i + 1}/${limitedOrder.length}): ${fnSym.hash} ${fnSym.canonicalName}`
    );

    const hashContext = formatCallStackContext(table, fnHash, { depth: options.depth ?? 2 });
    const expanded = await expandSymbolSource(resolvedRoot, table, fnHash, 90);
    const liveBody = expanded
      ? substituteKnownRenamesInSnippet(expanded.source.slice(0, 3200), globalLiveRenameMap)
      : fnSym.signature;

    const targetList = targetEntries
      .map((e) => `- ${e.hash} (${e.kind}): "${e.canonicalName}"`)
      .join('\n');

    const aiLang = mapAstLangToAiLang(fnSym.language);
    const namingConvention =
      aiLang === 'c'
        ? 'Use snake_case for C/C++/Rust/Zig functions and variables.'
        : 'Use camelCase for functions/variables and PascalCase for classes.';

    const systemPrompt =
      `You are a reverse-engineering assistant working bottom-up on one function's AST call stack. ` +
      `Suggest semantic names ONLY for the listed hashed symbols. ${namingConvention} ` +
      `Respond strictly as compact JSON: {"renames":[{"hash":"fn#... or var#...","originalName":"...","suggestedName":"...","confidence":0.9,"reason":"3-5 words"}]}.`;

    const userPrompt = `${hashContext}\n\nSymbols to rename:\n${targetList}\n\nFunction slice:\n\`\`\`${fnSym.language}\n${liveBody}\n\`\`\`\nReturn ONLY JSON.`;
    promptCharsTotal += systemPrompt.length + userPrompt.length;

    log(`Call-stack AI analyzing ${fnSym.hash} (${fnSym.canonicalName}) [${i + 1}/${limitedOrder.length}]...`);
    processedOrder.push(fnHash);

    try {
      const rawProposals = await callLlmForFunctionHashSlice(
        systemPrompt,
        userPrompt,
        options.config,
        options.signal
      );
      consecutiveFailures = 0;

      const byHash = new Map(targetEntries.map((t) => [t.hash, t]));
      const byName = new Map(targetEntries.map((t) => [t.canonicalName, t]));
      const localUsed = new Set<string>(
        Object.values(table.symbols)
          .filter((s) => s.parentHash === fnHash)
          .map((s) => s.canonicalName)
      );

      for (const raw of rawProposals) {
        const rawHash = String(raw.hash ?? '').trim();
        const rawOrig = String(raw.originalName ?? '').trim();
        const suggestedName = String(raw.suggestedName ?? '').trim();

        const target = (rawHash && byHash.get(rawHash)) || (rawOrig && byName.get(rawOrig));
        if (!target) {
          rejected.push({ proposal: raw, reason: `Target ${rawHash || rawOrig} not in call-stack target list` });
          continue;
        }
        if (PROTECTED_NAMES.has(target.originalName) || PROTECTED_NAMES.has(suggestedName)) {
          rejected.push({ proposal: raw, reason: `Protected symbol "${suggestedName}"` });
          continue;
        }
        if (!isValidIdentifierForAstLang(suggestedName, target.language)) {
          rejected.push({ proposal: raw, reason: `Invalid ${target.language} identifier "${suggestedName}"` });
          continue;
        }
        if (suggestedName === target.canonicalName) {
          rejected.push({ proposal: raw, reason: 'Suggested name equals current name' });
          continue;
        }

        const isScopedLocal = Boolean(target.parentHash) && (target.kind === 'param' || target.kind === 'variable');
        if (isScopedLocal) {
          if (localUsed.has(suggestedName)) {
            rejected.push({ proposal: raw, reason: `Local identifier "${suggestedName}" already used in function` });
            continue;
          }
          localUsed.add(suggestedName);
        } else {
          if (usedGlobalNames.has(suggestedName)) {
            rejected.push({ proposal: raw, reason: `Global/function identifier "${suggestedName}" already exists` });
            continue;
          }
          usedGlobalNames.add(suggestedName);
          globalLiveRenameMap.set(target.originalName, suggestedName);
        }

        // Immediately write back into the Symbol Hash Table so callers up the stack see it!
        if (!target.aliases.includes(target.canonicalName)) {
          target.aliases.push(target.canonicalName);
        }
        target.canonicalName = suggestedName;
        rebuildTableIndexesAndStats(table);

        acceptedRenames.push({
          hash: target.hash,
          kind: target.kind === 'param' ? 'param' : target.kind === 'variable' ? 'variable' : 'function',
          originalName: target.originalName,
          suggestedName,
          fileRelativePath: target.filePath,
          parentFnHash: isScopedLocal ? fnHash : undefined,
          confidence:
            typeof raw.confidence === 'number' ? Math.max(0, Math.min(1, raw.confidence)) : 0.85,
          reason: String(raw.reason ?? 'Inferred from AST call-stack context'),
        });
      }
    } catch (err) {
      if (isCancelledError(err) || options.signal?.aborted) {
        throw err instanceof CommandCancelledError
          ? err
          : new CommandCancelledError('Call-stack AI deobfuscation cancelled');
      }
      consecutiveFailures += 1;
      log(`[AI-CallStack] Warning: skipping ${fnSym.hash} (${err instanceof Error ? err.message : String(err)})`);
      if (consecutiveFailures >= 2) {
        log('[AI-CallStack] Stopping early after 2 consecutive provider errors.');
        break;
      }
    }
  }

  onSubProgress(0.9, 'Propagating renames across call-graph edges and building diffs...');
  const diffs = await buildPropagatedCallStackDiffs(resolvedRoot, table, acceptedRenames);

  if (options.persistTable === true && acceptedRenames.length > 0) {
    await saveWorkspaceSymbolTable(resolvedRoot, table);
  }

  const proposals: RenameProposal[] = acceptedRenames.map((r) => ({
    kind: r.kind === 'function' ? 'function' : 'variable',
    language: mapAstLangToAiLang(table.symbols[r.hash]?.language ?? 'c'),
    fileRelativePath: r.fileRelativePath,
    packageName: '',
    ownerClass: path.basename(r.fileRelativePath),
    originalName: r.originalName,
    suggestedName: r.suggestedName,
    confidence: r.confidence,
    reason: r.reason,
  }));

  const preview: AiDeobfPreview = {
    candidates: [],
    proposals,
    rejectedProposals: rejected.map((r) => ({
      proposal: r.proposal as Partial<RenameProposal>,
      reason: r.reason,
    })),
    diffs,
  };

  onSubProgress(
    1,
    `Call-stack deobfuscation complete (${acceptedRenames.length} symbols renamed across ${diffs.length} files)`
  );

  await emitPipelineCallback(
    'ast:callstack_deobf_complete',
    {
      stage: 'ast_callstack_deobf_complete',
      provider: options.config.provider,
      model: options.config.model,
      functionsProcessed: processedOrder.length,
      symbolsRenamed: acceptedRenames.length,
      rejectedCount: rejected.length,
      filesWithDiffs: diffs.length,
      promptCharsTotal,
      rawSourceCharsTotal: table.totalSourceBytes,
    },
    { callbackUrl: options.callbackUrl }
  );

  return {
    table,
    processedOrder,
    renames: acceptedRenames,
    rejected,
    diffs,
    preview,
    promptCharsTotal,
    rawSourceCharsTotal: table.totalSourceBytes,
  };
}

/**
 * Full workspace bottom-up call-stack deobfuscation using the AST Symbol Hash Table.
 */
export async function planCallStackDeobfuscation(options: {
  projectDir: string;
  config: AiDeobfConfig;
  maxFunctions?: number;
  depth?: number;
  persistTable?: boolean;
  signal?: AbortSignal;
  callbackUrl?: string;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}): Promise<CallStackDeobfResult> {
  return executeCallStackDeobfuscation(options);
}

/**
 * Targeted single-function call-stack deobfuscation: decomposes ONLY `fnHash` + its reachable
 * callees up to `depth` in bottom-up order and propagates renames across all connected edges.
 */
export async function planSingleFunctionCallStackDeobf(options: {
  projectDir: string;
  fnHash: string;
  config: AiDeobfConfig;
  depth?: number;
  persistTable?: boolean;
  signal?: AbortSignal;
  callbackUrl?: string;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}): Promise<CallStackDeobfResult> {
  const resolvedRoot = path.resolve(options.projectDir);
  const table =
    (await loadWorkspaceSymbolTable(resolvedRoot)) ??
    (await buildWorkspaceSymbolTable(resolvedRoot, {
      persist: options.persistTable !== false,
      signal: options.signal,
    }));

  const stackHashes = collectReachableCallStack(table, options.fnHash, options.depth ?? 3);
  if (stackHashes.length === 0) {
    throw new Error(`Function hash not found in Symbol Hash Table: ${options.fnHash}`);
  }

  return executeCallStackDeobfuscation({
    ...options,
    targetFnHashes: stackHashes,
    maxFunctions: stackHashes.length,
  });
}

/**
 * Applies planned call-stack diffs with 1-click rollback snapshot (including pre-edit symbol table)
 * and persists the updated Symbol Hash Table (JSON, Markdown, SQLite).
 */
export async function applyCallStackDeobfuscation(
  projectDir: string,
  result: CallStackDeobfResult
): Promise<AiDeobfApplyResult> {
  const applied = await applyAiDeobfuscationPreview(projectDir, result.preview);
  await saveWorkspaceSymbolTable(projectDir, result.table);
  return applied;
}
