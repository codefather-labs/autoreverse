import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import type Parser from 'web-tree-sitter';
import {
  withTreeSitterAst,
  type AstLanguage,
} from '../src/core/ast/tree-sitter-loader.js';
import { emitPipelineCallback } from '../src/core/debug/callback-client.js';

export interface BranchBreakdown {
  ifCount: number;
  switchCount: number;
  caseCount: number;
  loopCount: number;
  ternaryCount: number;
  total: number;
}

export interface SourceStructureMetrics {
  language: AstLanguage;
  linesOfCode: number;
  functions: number;
  types: number;
  callExpressions: number;
  branches: BranchBreakdown;
  maxNestingDepth: number;
  numericConstants: string[];
  stringLiterals: string[];
}

export interface SimilarityMetrics {
  dicePct: number;
  jaccardPct: number;
  originalTokenCount: number;
  reversedTokenCount: number;
}

export interface BehavioralEquivalenceInput {
  recompiled: boolean;
  compileCommand?: string;
  compileError?: string;
  recompilationNotes?: string;
  originalStdout: string;
  recompiledStdout?: string;
}

export interface BehavioralEquivalenceSummary extends BehavioralEquivalenceInput {
  byteForByteMatch: boolean;
  matchedLines: number;
  totalLines: number;
}

export interface CodeSnippetPair {
  title: string;
  originalExcerpt: string;
  reversedExcerpt: string;
}

export interface TargetEvaluationInput {
  id: string;
  name: string;
  compiler: string;
  decompiler: string;
  originalLanguage: AstLanguage;
  reversedLanguage: AstLanguage;
  originalSource: string;
  reversedSource: string;
  binarySizeBytes?: number;
  reverseDurationMs?: number;
  symbolTableStats?: {
    totalSymbols: number;
    functions: number;
    variables: number;
    types: number;
    callEdges: number;
  };
  behavior: BehavioralEquivalenceInput;
  snippets?: CodeSnippetPair[];
  findings?: string[];
}

export interface TargetComparisonMetrics {
  id: string;
  name: string;
  compiler: string;
  decompiler: string;
  originalLanguage: AstLanguage;
  reversedLanguage: AstLanguage;
  binarySizeBytes?: number;
  reverseDurationMs?: number;
  symbolTableStats?: TargetEvaluationInput['symbolTableStats'];
  original: SourceStructureMetrics;
  reversed: SourceStructureMetrics;
  lexicalSimilarity: SimilarityMetrics;
  structuralSimilarity: SimilarityMetrics;
  constantPreservationPct: number;
  matchedConstants: string[];
  totalOriginalConstants: number;
  stringPreservationPct: number;
  matchedStrings: string[];
  totalOriginalStrings: number;
  behavior: BehavioralEquivalenceSummary;
  snippets: CodeSnippetPair[];
  findings: string[];
}

export interface Windows1to1BenchmarkReport {
  generatedAt: string;
  hostLabel: string;
  autoReverseVersion: string;
  targets: TargetComparisonMetrics[];
}

const FUNCTION_NODE_TYPES = new Set([
  'function_definition',
  'method_declaration',
  'constructor_declaration',
  'destructor_declaration',
  'local_function_statement',
  'operator_declaration',
]);

const TYPE_NODE_TYPES = new Set([
  'struct_specifier',
  'class_specifier',
  'enum_specifier',
  'struct_declaration',
  'class_declaration',
  'interface_declaration',
  'enum_declaration',
  'record_declaration',
]);

const CALL_NODE_TYPES = new Set([
  'call_expression',
  'invocation_expression',
]);

const IF_NODE_TYPES = new Set(['if_statement']);
const SWITCH_NODE_TYPES = new Set(['switch_statement', 'switch_expression']);
const CASE_NODE_TYPES = new Set(['case_statement', 'switch_section', 'case_switch_label']);
const LOOP_NODE_TYPES = new Set([
  'for_statement',
  'for_range_loop',
  'foreach_statement',
  'while_statement',
  'do_statement',
]);
const TERNARY_NODE_TYPES = new Set(['conditional_expression']);

const CONTROL_NESTING_TYPES = new Set([
  ...IF_NODE_TYPES,
  ...SWITCH_NODE_TYPES,
  ...LOOP_NODE_TYPES,
]);

const CODE_KEYWORDS = new Set([
  'auto', 'break', 'case', 'catch', 'char', 'class', 'const', 'continue', 'default',
  'delegate', 'do', 'double', 'else', 'enum', 'explicit', 'extern', 'false', 'float',
  'for', 'foreach', 'goto', 'if', 'in', 'int', 'interface', 'internal', 'long', 'namespace',
  'new', 'null', 'nullptr', 'out', 'override', 'private', 'protected', 'public', 'readonly',
  'ref', 'return', 'sealed', 'short', 'signed', 'sizeof', 'static', 'string', 'struct',
  'switch', 'this', 'throw', 'true', 'try', 'typedef', 'uint', 'uint8_t', 'uint16_t',
  'uint32_t', 'uint64_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t', 'size_t', 'ulong',
  'unsigned', 'using', 'var', 'virtual', 'void', 'while', 'bool', 'byte', 'abstract',
  'sealed', 'override', 'std',
]);

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function normalizeNumericLiteral(raw: string): string | null {
  const cleaned = raw.trim().replace(/^[+-]/, '').replace(/[uUlLfFdDmM]+$/g, '').replace(/_/g, '');
  if (!cleaned) return null;
  let val: bigint;
  try {
    if (/^0x[0-9a-f]+$/i.test(cleaned)) {
      val = BigInt(cleaned);
    } else if (/^\d+$/.test(cleaned)) {
      val = BigInt(cleaned);
    } else {
      return null;
    }
  } catch {
    return null;
  }
  // Ignore trivial tiny constants (0..9) and tiny loop bounds
  if (val < 10n) return null;
  return val.toString(10);
}

function normalizeStringLiteral(raw: string): string | null {
  const stripped = raw.replace(/^[uUL@]+/, '').trim();
  if (stripped.length < 2) return null;
  if (
    (stripped.startsWith('"') && stripped.endsWith('"')) ||
    (stripped.startsWith("'") && stripped.endsWith("'"))
  ) {
    const inner = stripped.slice(1, -1).trim();
    if (inner.length < 3) return null;
    // Skip printf format-only noise and compiler include strings
    if (/^[\s%0-9a-zA-Z.:=\\/-]+$/.test(inner) && !/[A-Za-z]{2,}/.test(inner)) {
      return null;
    }
    return inner;
  }
  return null;
}

export async function analyzeSourceStructure(
  source: string,
  language: AstLanguage
): Promise<SourceStructureMetrics> {
  const linesOfCode = source
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('//') && !l.startsWith('/*') && !l.startsWith('*'))
    .length;

  const numericSet = new Set<string>();
  const stringSet = new Set<string>();

  const stats = await withTreeSitterAst(source, language, (root) => {
    let functions = 0;
    let types = 0;
    let callExpressions = 0;
    const branches: BranchBreakdown = {
      ifCount: 0,
      switchCount: 0,
      caseCount: 0,
      loopCount: 0,
      ternaryCount: 0,
      total: 0,
    };
    let maxNestingDepth = 0;

    function visit(node: Parser.SyntaxNode, nesting: number): void {
      const t = node.type;

      if (FUNCTION_NODE_TYPES.has(t)) {
        functions++;
      }
      if (TYPE_NODE_TYPES.has(t)) {
        // Avoid counting bare forward-ref type mentions in C/C++ without a body
        const hasBody = node.children.some(
          (c) =>
            c.type === 'field_declaration_list' ||
            c.type === 'enumerator_list' ||
            c.type === 'declaration_list' ||
            c.type === 'enum_member_declaration_list'
        );
        if (hasBody) types++;
      }
      if (CALL_NODE_TYPES.has(t)) {
        callExpressions++;
      }
      if (IF_NODE_TYPES.has(t)) branches.ifCount++;
      if (SWITCH_NODE_TYPES.has(t)) branches.switchCount++;
      if (CASE_NODE_TYPES.has(t)) branches.caseCount++;
      if (LOOP_NODE_TYPES.has(t)) branches.loopCount++;
      if (TERNARY_NODE_TYPES.has(t)) branches.ternaryCount++;

      if (t === 'number_literal' || t === 'integer_literal') {
        const norm = normalizeNumericLiteral(node.text);
        if (norm) numericSet.add(norm);
      }
      if (t === 'string_literal' || t === 'verbatim_string_literal') {
        const norm = normalizeStringLiteral(node.text);
        if (norm) stringSet.add(norm);
      }

      const nextNesting = CONTROL_NESTING_TYPES.has(t) ? nesting + 1 : nesting;
      if (nextNesting > maxNestingDepth) {
        maxNestingDepth = nextNesting;
      }

      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child) visit(child, nextNesting);
      }
    }

    visit(root, 0);
    branches.total =
      branches.ifCount +
      branches.switchCount +
      branches.caseCount +
      branches.loopCount +
      branches.ternaryCount;

    return { functions, types, callExpressions, branches, maxNestingDepth };
  });

  return {
    language,
    linesOfCode,
    functions: stats.functions,
    types: stats.types,
    callExpressions: stats.callExpressions,
    branches: stats.branches,
    maxNestingDepth: stats.maxNestingDepth,
    numericConstants: Array.from(numericSet).sort(),
    stringLiterals: Array.from(stringSet).sort(),
  };
}

export function stripCommentsAndPreproc(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/^\s*#\s*(?:include|pragma|define|ifndef|ifdef|endif)[^\n]*$/gm, ' ');
}

export function tokenizeSource(
  source: string,
  options: { normalizeIdentifiers?: boolean } = {}
): string[] {
  const cleaned = stripCommentsAndPreproc(source);
  const raw =
    cleaned.match(
      /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|0x[0-9a-fA-F]+[uUlL]*|\d+(?:\.\d+)?[uUlLfF]*|[A-Za-z_][A-Za-z0-9_]*|[{}()[\];,.<>:=!+\-*/%&|^~?]+/g
    ) ?? [];

  if (!options.normalizeIdentifiers) {
    return raw.map((tok) => {
      const num = normalizeNumericLiteral(tok);
      return num ?? tok;
    });
  }

  return raw.map((tok) => {
    const num = normalizeNumericLiteral(tok);
    if (num) return `NUM:${num}`;
    if (tok.startsWith('"') || tok.startsWith("'")) return 'STR';
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(tok)) {
      return CODE_KEYWORDS.has(tok) ? tok : 'ID';
    }
    return tok;
  });
}

export function computeDiceAndJaccard(
  originalTokens: string[],
  reversedTokens: string[]
): SimilarityMetrics {
  if (originalTokens.length === 0 && reversedTokens.length === 0) {
    return { dicePct: 100, jaccardPct: 100, originalTokenCount: 0, reversedTokenCount: 0 };
  }
  if (originalTokens.length === 0 || reversedTokens.length === 0) {
    return {
      dicePct: 0,
      jaccardPct: 0,
      originalTokenCount: originalTokens.length,
      reversedTokenCount: reversedTokens.length,
    };
  }

  // Multiset Dice coefficient
  const freqA = new Map<string, number>();
  for (const t of originalTokens) freqA.set(t, (freqA.get(t) ?? 0) + 1);
  let multisetOverlap = 0;
  for (const t of reversedTokens) {
    const c = freqA.get(t) ?? 0;
    if (c > 0) {
      multisetOverlap++;
      freqA.set(t, c - 1);
    }
  }
  const dicePct = round2(((2 * multisetOverlap) / (originalTokens.length + reversedTokens.length)) * 100);

  // Set Jaccard coefficient (unique token vocabulary overlap)
  const setA = new Set(originalTokens);
  const setB = new Set(reversedTokens);
  let setIntersection = 0;
  for (const t of setA) {
    if (setB.has(t)) setIntersection++;
  }
  const setUnion = setA.size + setB.size - setIntersection;
  const jaccardPct = round2(setUnion === 0 ? 100 : (setIntersection / setUnion) * 100);

  return {
    dicePct,
    jaccardPct,
    originalTokenCount: originalTokens.length,
    reversedTokenCount: reversedTokens.length,
  };
}

function evaluateBehavior(input: BehavioralEquivalenceInput): BehavioralEquivalenceSummary {
  const normOrig = input.originalStdout.replace(/\r\n/g, '\n').trimEnd();
  const origLines = normOrig ? normOrig.split('\n') : [];
  if (!input.recompiled || input.recompiledStdout === undefined) {
    return {
      ...input,
      byteForByteMatch: false,
      matchedLines: 0,
      totalLines: origLines.length,
    };
  }
  const normRev = input.recompiledStdout.replace(/\r\n/g, '\n').trimEnd();
  const revLines = normRev ? normRev.split('\n') : [];
  let matchedLines = 0;
  for (let i = 0; i < Math.min(origLines.length, revLines.length); i++) {
    if (origLines[i] === revLines[i]) matchedLines++;
  }
  return {
    ...input,
    byteForByteMatch: normOrig === normRev && origLines.length > 0,
    matchedLines,
    totalLines: origLines.length,
  };
}

export async function compareOriginalVsReversed(
  input: TargetEvaluationInput
): Promise<TargetComparisonMetrics> {
  const [original, reversed] = await Promise.all([
    analyzeSourceStructure(input.originalSource, input.originalLanguage),
    analyzeSourceStructure(input.reversedSource, input.reversedLanguage),
  ]);

  const lexicalSimilarity = computeDiceAndJaccard(
    tokenizeSource(input.originalSource, { normalizeIdentifiers: false }),
    tokenizeSource(input.reversedSource, { normalizeIdentifiers: false })
  );
  const structuralSimilarity = computeDiceAndJaccard(
    tokenizeSource(input.originalSource, { normalizeIdentifiers: true }),
    tokenizeSource(input.reversedSource, { normalizeIdentifiers: true })
  );

  // Constant preservation: check both AST numeric constants and signed-32-bit equivalents (Ghidra prints 0x85ebca6b as -0x7a143595 or decimal)
  const revNumSet = new Set(reversed.numericConstants);
  const revLower = input.reversedSource.toLowerCase();
  const matchedConstants: string[] = [];
  for (const c of original.numericConstants) {
    if (revNumSet.has(c)) {
      matchedConstants.push(c);
      continue;
    }
    const big = BigInt(c);
    if (big > 0x7fffffffn && big <= 0xffffffffn) {
      // Signed two's-complement magnitude Ghidra often emits as `-0x...` or `-decimal`
      const signedVal = 0x100000000n - big;
      const signedDec = signedVal.toString(10);
      const signedHex = `0x${signedVal.toString(16)}`;
      if (revNumSet.has(signedDec) || revLower.includes(signedDec) || revLower.includes(signedHex)) {
        matchedConstants.push(c);
        continue;
      }
    }
    const hexLower = `0x${big.toString(16)}`;
    if (revLower.includes(hexLower)) {
      matchedConstants.push(c);
    }
  }
  const constantPreservationPct =
    original.numericConstants.length === 0
      ? 100
      : round2((matchedConstants.length / original.numericConstants.length) * 100);

  // Key string literal preservation
  const matchedStrings: string[] = [];
  for (const s of original.stringLiterals) {
    if (reversed.stringLiterals.includes(s) || input.reversedSource.includes(s)) {
      matchedStrings.push(s);
    }
  }
  const stringPreservationPct =
    original.stringLiterals.length === 0
      ? 100
      : round2((matchedStrings.length / original.stringLiterals.length) * 100);

  const behavior = evaluateBehavior(input.behavior);

  return {
    id: input.id,
    name: input.name,
    compiler: input.compiler,
    decompiler: input.decompiler,
    originalLanguage: input.originalLanguage,
    reversedLanguage: input.reversedLanguage,
    binarySizeBytes: input.binarySizeBytes,
    reverseDurationMs: input.reverseDurationMs,
    symbolTableStats: input.symbolTableStats,
    original,
    reversed,
    lexicalSimilarity,
    structuralSimilarity,
    constantPreservationPct,
    matchedConstants,
    totalOriginalConstants: original.numericConstants.length,
    stringPreservationPct,
    matchedStrings,
    totalOriginalStrings: original.stringLiterals.length,
    behavior,
    snippets: input.snippets ?? [],
    findings: input.findings ?? [],
  };
}

export function formatWindows1to1Markdown(report: Windows1to1BenchmarkReport): string {
  const lines: string[] = [];
  lines.push('# Windows 11 Native 1:1 Reverse-Engineering Benchmark (C / C++ / C#)');
  lines.push('');
  lines.push(
    `> Generated at \`${report.generatedAt}\` on **${report.hostLabel}** using **AutoReverse v${report.autoReverseVersion}** (AI strictly **OFF**, 100% deterministic pipeline).`
  );
  lines.push('');
  lines.push('## Summary Scorecard');
  lines.push('');
  lines.push(
    '| Target | Compiler -> Decompiler | Orig / Rev Functions | Orig / Rev Branches | Orig / Rev Calls | Lexical Dice / Jaccard | Structural (ID-Norm) Dice / Jaccard | Constants Retained | Strings Retained | Round-Trip Recompile & 1:1 Stdout |'
  );
  lines.push(
    '|---|---|---:|---:|---:|---:|---:|---:|---:|---|'
  );

  for (const t of report.targets) {
    const rtCell = t.behavior.recompiled
      ? t.behavior.byteForByteMatch
        ? `**PASS** (${t.behavior.matchedLines}/${t.behavior.totalLines} lines exact)`
        : `**DIFF** (${t.behavior.matchedLines}/${t.behavior.totalLines} lines)`
      : `**NO** (${t.behavior.recompilationNotes ?? 'Direct compile failed'})`;
    lines.push(
      `| \`${t.id}\` (${t.name}) | ${t.compiler} -> ${t.decompiler} | ${t.original.functions} / ${t.reversed.functions} | ${t.original.branches.total} / ${t.reversed.branches.total} | ${t.original.callExpressions} / ${t.reversed.callExpressions} | **${t.lexicalSimilarity.dicePct.toFixed(1)}%** / ${t.lexicalSimilarity.jaccardPct.toFixed(1)}% | **${t.structuralSimilarity.dicePct.toFixed(1)}%** / ${t.structuralSimilarity.jaccardPct.toFixed(1)}% | **${t.constantPreservationPct.toFixed(1)}%** (${t.matchedConstants.length}/${t.totalOriginalConstants}) | **${t.stringPreservationPct.toFixed(1)}%** (${t.matchedStrings.length}/${t.totalOriginalStrings}) | ${rtCell} |`
    );
  }
  lines.push('');

  for (const t of report.targets) {
    lines.push(`## ${t.name} (\`${t.id}\`)`);
    lines.push('');
    lines.push(`- **Compiler:** ${t.compiler}`);
    lines.push(`- **Decompiler:** ${t.decompiler}`);
    if (t.binarySizeBytes !== undefined) {
      lines.push(`- **Compiled PE Size:** ${t.binarySizeBytes.toLocaleString('en-US')} bytes`);
    }
    if (t.reverseDurationMs !== undefined) {
      lines.push(`- **Native Windows AutoReverse Time:** ${(t.reverseDurationMs / 1000).toFixed(2)}s`);
    }
    if (t.symbolTableStats) {
      lines.push(
        `- **AutoReverse AST Symbol Hash Table:** ${t.symbolTableStats.totalSymbols} symbols (${t.symbolTableStats.functions} fn, ${t.symbolTableStats.variables} var, ${t.symbolTableStats.types} types, ${t.symbolTableStats.callEdges} call-edges)`
      );
    }
    lines.push(
      `- **AST Control-Flow Breakdown (Original -> Reversed):** ` +
        `if=${t.original.branches.ifCount}->${t.reversed.branches.ifCount}, ` +
        `switch=${t.original.branches.switchCount}->${t.reversed.branches.switchCount}, ` +
        `case=${t.original.branches.caseCount}->${t.reversed.branches.caseCount}, ` +
        `loops=${t.original.branches.loopCount}->${t.reversed.branches.loopCount}, ` +
        `ternary=${t.original.branches.ternaryCount}->${t.reversed.branches.ternaryCount}, ` +
        `maxNesting=${t.original.maxNestingDepth}->${t.reversed.maxNestingDepth}`
    );
    lines.push(
      `- **Round-Trip Recompilation:** ${t.behavior.recompiled ? 'Compiled' : 'Not directly compilable'}` +
        (t.behavior.recompilationNotes ? ` — ${t.behavior.recompilationNotes}` : '')
    );
    lines.push(
      `- **1:1 Behavioral Output Check:** ${t.behavior.byteForByteMatch ? `PASS (${t.behavior.matchedLines}/${t.behavior.totalLines} lines byte-for-byte identical)` : `Not matched (${t.behavior.matchedLines}/${t.behavior.totalLines})`}`
    );
    lines.push('');

    if (t.behavior.originalStdout.trim()) {
      lines.push('### Deterministic Ground-Truth Output (Original Windows `.exe`)');
      lines.push('```text');
      lines.push(t.behavior.originalStdout.trimEnd());
      lines.push('```');
      lines.push('');
    }

    if (t.behavior.compileError) {
      lines.push('### Direct Recompilation Diagnostic');
      lines.push('```text');
      lines.push(t.behavior.compileError.trimEnd());
      lines.push('```');
      lines.push('');
    }

    if (t.findings.length > 0) {
      lines.push('### Honest Engineering Audit');
      for (const f of t.findings) {
        lines.push(`- ${f}`);
      }
      lines.push('');
    }

    for (const snip of t.snippets) {
      lines.push(`### Side-by-Side Code Comparison: ${snip.title}`);
      lines.push('');
      lines.push('**Before (Original Source):**');
      lines.push(`\`\`\`${t.originalLanguage}`);
      lines.push(snip.originalExcerpt.trimEnd());
      lines.push('```');
      lines.push('');
      lines.push('**After (AutoReverse Native Windows Output):**');
      lines.push(`\`\`\`${t.reversedLanguage}`);
      lines.push(snip.reversedExcerpt.trimEnd());
      lines.push('```');
      lines.push('');
    }
  }

  return lines.join('\n');
}

export interface BenchmarkManifest {
  hostLabel: string;
  autoReverseVersion: string;
  targets: Array<{
    id: string;
    name: string;
    compiler: string;
    decompiler: string;
    originalLanguage: AstLanguage;
    reversedLanguage: AstLanguage;
    originalFilePath: string;
    reversedFilePaths: string[];
    binarySizeBytes?: number;
    reverseDurationMs?: number;
    symbolTablePath?: string;
    behavior: BehavioralEquivalenceInput;
    snippets?: CodeSnippetPair[];
    findings?: string[];
  }>;
}

export async function runWindows1to1EvaluationFromManifest(
  manifestPath: string,
  options: {
    outputMarkdownPath?: string;
    outputJsonPath?: string;
    callbackUrl?: string;
  } = {}
): Promise<Windows1to1BenchmarkReport> {
  const raw = JSON.parse(await fs.readFile(manifestPath, 'utf8')) as BenchmarkManifest;
  const results: TargetComparisonMetrics[] = [];

  for (const item of raw.targets) {
    const originalSource = await fs.readFile(item.originalFilePath, 'utf8');
    const reversedParts: string[] = [];
    for (const p of item.reversedFilePaths) {
      if (fsSync.existsSync(p)) {
        reversedParts.push(await fs.readFile(p, 'utf8'));
      }
    }
    const reversedSource = reversedParts.join('\n\n');

    let symbolTableStats: TargetEvaluationInput['symbolTableStats'];
    if (item.symbolTablePath && fsSync.existsSync(item.symbolTablePath)) {
      const st = JSON.parse(await fs.readFile(item.symbolTablePath, 'utf8')) as {
        stats?: TargetEvaluationInput['symbolTableStats'];
      };
      symbolTableStats = st.stats;
    }

    results.push(
      await compareOriginalVsReversed({
        id: item.id,
        name: item.name,
        compiler: item.compiler,
        decompiler: item.decompiler,
        originalLanguage: item.originalLanguage,
        reversedLanguage: item.reversedLanguage,
        originalSource,
        reversedSource,
        binarySizeBytes: item.binarySizeBytes,
        reverseDurationMs: item.reverseDurationMs,
        symbolTableStats,
        behavior: item.behavior,
        snippets: item.snippets,
        findings: item.findings,
      })
    );
  }

  const report: Windows1to1BenchmarkReport = {
    generatedAt: new Date().toISOString(),
    hostLabel: raw.hostLabel,
    autoReverseVersion: raw.autoReverseVersion,
    targets: results,
  };

  if (options.outputMarkdownPath) {
    await fs.mkdir(path.dirname(options.outputMarkdownPath), { recursive: true });
    await fs.writeFile(options.outputMarkdownPath, formatWindows1to1Markdown(report), 'utf8');
  }
  if (options.outputJsonPath) {
    await fs.mkdir(path.dirname(options.outputJsonPath), { recursive: true });
    await fs.writeFile(options.outputJsonPath, JSON.stringify(report, null, 2), 'utf8');
  }

  await emitPipelineCallback(
    'benchmark:windows_1to1_complete',
    {
      stage: 'benchmark_windows_1to1_complete',
      hostLabel: report.hostLabel,
      targets: results.map((r) => ({
        id: r.id,
        lexicalDicePct: r.lexicalSimilarity.dicePct,
        structuralDicePct: r.structuralSimilarity.dicePct,
        constantPreservationPct: r.constantPreservationPct,
        stringPreservationPct: r.stringPreservationPct,
        recompiled: r.behavior.recompiled,
        byteForByteMatch: r.behavior.byteForByteMatch,
      })),
    },
    { callbackUrl: options.callbackUrl }
  );

  return report;
}

function isDirectCliRun(): boolean {
  if (process.env.VITEST) return false;
  const entry = process.argv[1] ?? '';
  return /evaluate-windows-1to1\.(ts|js|mjs|cjs)$/i.test(entry);
}

if (isDirectCliRun()) {
  const manifestPath =
    process.argv[2] ??
    path.resolve(process.cwd(), '.autoreverse-tmp', 'win-1to1-bench', 'manifest.json');
  const outMd =
    process.argv[3] ?? path.resolve(process.cwd(), 'docs', 'windows-1to1-benchmark.md');
  const outJson = path.resolve(path.dirname(manifestPath), 'report.json');
  const callbackUrl = process.env.AUTOREVERSE_CALLBACK_URL;

  runWindows1to1EvaluationFromManifest(manifestPath, {
    outputMarkdownPath: outMd,
    outputJsonPath: outJson,
    callbackUrl,
  })
    .then((rep) => {
      console.log(
        `Evaluated ${rep.targets.length} Windows targets -> ${outMd} & ${outJson}`
      );
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
