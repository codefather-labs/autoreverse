import fs from 'node:fs/promises';
import path from 'node:path';

export interface SplitCResult {
  split: boolean;
  headerRelPath?: string;
  /** All written modular `.c` files (exports + user parts + quarantined CRT) */
  sourceRelPaths: string[];
  /** Primary user `.c` files (`exports.c` + `part_*.c`), excluding quarantined `crt_runtime*.c` */
  userSourceRelPaths: string[];
  /** Quarantined static CRT/runtime `.c` files (`crt_runtime*.c`) */
  crtSourceRelPaths: string[];
  chunkCount: number;
  totalFunctions: number;
  crtFunctionsCount: number;
  skippedHeaderDeclsCount: number;
}

interface ParsedCUnit {
  preambleComment: string;
  recoveredStructs: string[];
  forwardDecls: string[];
  functions: Array<{
    name: string;
    headerLine: string;
    isExportOrJni: boolean;
    isCrt: boolean;
    body: string;
  }>;
}

const CRT_FALLBACK_NAME_RE =
  /^(?:Unwind_|FID_conflict_|_acrt_|_vcrt_|__crt_|_o_|_Cxx|operator\b|_CreateFrameInfo$|GetUnwindTryBlock$|SetUnwindTryBlock$|ExFilterRethrowFH4$|_CallSettingFrame|_configthreadlocale$|_register_onexit_function$|_set_new_handler$)/;

const KNOWN_C_AND_COMPAT_TYPES = new Set([
  // Standard C keywords & qualifiers
  'void', 'char', 'short', 'int', 'long', 'float', 'double', 'signed', 'unsigned',
  'const', 'volatile', 'restrict', 'static', 'extern', 'inline', 'struct', 'union', 'enum',
  'bool', '_Bool', 'size_t', 'ssize_t', 'ptrdiff_t', 'intptr_t', 'uintptr_t', 'wchar_t',
  // stdint.h fixed-width types
  'int8_t', 'int16_t', 'int32_t', 'int64_t',
  'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t',
  // ghidra_types.h types & calling conventions
  'undefined', 'undefined1', 'undefined2', 'undefined4', 'undefined8',
  'byte', 'sbyte', 'ushort', 'uint', 'ulong', 'longlong', 'ulonglong', 'code',
  'processEntry', '__cdecl', '__stdcall', '__fastcall',
  // ghidra_types.h Win32 fallbacks
  'LPVOID', 'LPCVOID', 'HANDLE', 'SC_HANDLE', 'HMODULE', 'HWND', 'LPCRITICAL_SECTION',
  'BOOL', 'DWORD', 'WORD', 'LPCSTR', 'LPSTR', 'LPCWSTR', 'LPWSTR', 'SIZE_T', 'ULONG_PTR',
]);

/**
 * Validates that a forward declaration emitted into `include/<baseName>.h` is strictly
 * valid, self-contained ISO C syntax — rejecting MSVC C++ templates (`<...>`), namespaces (`::`),
 * backtick-quoted deleting destructors, `@`/`$` mangled tokens, `operator` methods, and
 * references to undefined private UCRT/Win32 typedefs (e.g. `__acrt_ptd`, `LARGE_INTEGER`).
 */
export function isValidCForwardDecl(
  decl: string,
  knownCustomTypes: ReadonlySet<string> = new Set()
): boolean {
  const trimmed = decl.trim();
  if (!trimmed || !trimmed.includes('(') || !trimmed.includes(')')) return false;
  if (/[<>`@$]|::|\boperator\s*[\W(]/.test(trimmed)) return false;

  // Reject unbalanced parentheses
  let depth = 0;
  for (let i = 0; i < trimmed.length; i++) {
    if (trimmed[i] === '(') depth++;
    else if (trimmed[i] === ')') {
      depth--;
      if (depth < 0) return false;
    }
  }
  if (depth !== 0) return false;

  // Reject Ghidra non-C modifiers or function-pointer/array parameter edge cases that fail strict C
  if (/\b(?:class\s+|namespace\s+|template\s*<)/.test(trimmed)) {
    return false;
  }

  const openIdx = trimmed.indexOf('(');
  const closeIdx = trimmed.lastIndexOf(')');
  const retAndName = trimmed.slice(0, openIdx).trim();
  const paramsRaw = trimmed.slice(openIdx + 1, closeIdx).trim();

  // Extract return type tokens (everything before the function identifier)
  const nameMatch = retAndName.match(/^(.*?)([A-Za-z_][A-Za-z0-9_]*)$/);
  if (!nameMatch) return false;
  const retTypePart = nameMatch[1].trim();
  if (!retTypePart) return false;

  const isTypeClauseSafe = (clause: string): boolean => {
    // Strip pointer stars and array sizes
    const cleaned = clause.replace(/\[[^\]]*\]/g, ' ').replace(/\*/g, ' ').trim();
    if (!cleaned) return false;
    const tokens = cleaned.split(/\s+/).filter(Boolean);
    let afterStructOrEnum = false;
    for (const tok of tokens) {
      if (afterStructOrEnum) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(tok)) return false;
        afterStructOrEnum = false;
        continue;
      }
      if (tok === 'struct' || tok === 'union' || tok === 'enum') {
        afterStructOrEnum = true;
        continue;
      }
      if (!KNOWN_C_AND_COMPAT_TYPES.has(tok) && !knownCustomTypes.has(tok)) {
        return false;
      }
    }
    return true;
  };

  if (!isTypeClauseSafe(retTypePart)) return false;

  if (paramsRaw && paramsRaw !== 'void') {
    const params = paramsRaw.split(',');
    for (const rawParam of params) {
      const p = rawParam.trim();
      if (!p) return false;
      if (p === '...') continue;
      // Reject complex nested function-pointer or array-pointer declarators inside header prototypes
      if (p.includes('(') || p.includes(')')) return false;
      // Strip optional trailing parameter identifier (e.g. `uint32_t arg1` or `uint8_t *arg1`)
      const noArray = p.replace(/\[[^\]]*\]/g, '').trim();
      const paramParts = noArray.match(/^(.*?)([A-Za-z_][A-Za-z0-9_]*)$/);
      let typePart = noArray;
      if (paramParts && paramParts[1].trim().length > 0) {
        const maybeIdent = paramParts[2];
        // If trailing token isn't itself a known type, treat it as the parameter name
        if (!KNOWN_C_AND_COMPAT_TYPES.has(maybeIdent) && !knownCustomTypes.has(maybeIdent)) {
          typePart = paramParts[1].trim();
        }
      }
      if (!isTypeClauseSafe(typePart)) return false;
    }
  }

  return true;
}

function extractDeclFunctionName(decl: string): string | null {
  const parenIdx = decl.indexOf('(');
  if (parenIdx <= 0) return null;
  const before = decl.slice(0, parenIdx).trim();
  const m = before.match(/([A-Za-z_][A-Za-z0-9_]*)$/);
  return m ? m[1] : null;
}

function parseGhidraCFile(code: string): ParsedCUnit | null {
  const fnMarkerRe = /^\/\* Function: ([^\s@]+) @ .+ \*\/$/gm;
  const matches = Array.from(code.matchAll(fnMarkerRe));
  if (matches.length === 0) return null;

  const firstFnIdx = matches[0].index ?? 0;
  const headerPart = code.slice(0, firstFnIdx);

  const preambleLine =
    headerPart.split(/\r?\n/).find((l) => l.startsWith('/* AutoReverse')) ??
    '/* AutoReverse — Modular Decompiled C Unit */';

  const recoveredStructs: string[] = [];
  const structMarker = '/* Recovered Struct Definitions */';
  const fwdMarker = '/* Forward Declarations */';
  const structIdx = headerPart.indexOf(structMarker);
  const fwdIdx = headerPart.indexOf(fwdMarker);

  if (structIdx >= 0) {
    const endIdx = fwdIdx > structIdx ? fwdIdx : headerPart.length;
    const rawStructs = headerPart.slice(structIdx + structMarker.length, endIdx).trim();
    if (rawStructs) {
      recoveredStructs.push(rawStructs);
    }
  }

  const forwardDecls: string[] = [];
  if (fwdIdx >= 0) {
    const fwdSection = headerPart.slice(fwdIdx + fwdMarker.length);
    for (const line of fwdSection.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith('/*') && !trimmed.startsWith('#include')) {
        forwardDecls.push(trimmed);
      }
    }
  }

  const functions: ParsedCUnit['functions'] = [];
  for (let i = 0; i < matches.length; i++) {
    const start = matches[i].index ?? 0;
    const end = i + 1 < matches.length ? (matches[i + 1].index ?? code.length) : code.length;
    const headerLine = matches[i][0];
    const name = matches[i][1] ?? '';
    const body = code.slice(start, end).trim();
    const isExportOrJni = /\[(EXPORT|JNI)\]/.test(headerLine);
    const isCrt =
      !isExportOrJni &&
      (/\[CRT\]/.test(headerLine) ||
        CRT_FALLBACK_NAME_RE.test(name) ||
        /[<>`@$]|::/.test(name) ||
        body.includes('Library Function -'));
    functions.push({ name, headerLine, isExportOrJni, isCrt, body });
  }

  return { preambleComment: preambleLine, recoveredStructs, forwardDecls, functions };
}

/**
 * Splits a large monolithic Ghidra C file (> 100 functions or > 150 KB) into clean modular
 * `.c` translation units (`~60` functions / `<= 110 KB` each) plus a strictly C-valid shared
 * header `include/<baseName>.h`. Static CRT/STL/Unwind stubs (`[CRT]`) are quarantined into
 * `crt_runtime*.c` and excluded from `include/<baseName>.h` and primary user CMake targets.
 */
export async function splitLargeCFileIfNeeded(options: {
  outputDir: string;
  cFilePath: string;
  baseName: string;
  minFunctionsToSplit?: number;
  minBytesToSplit?: number;
  maxFuncsPerChunk?: number;
  maxBytesPerChunk?: number;
}): Promise<SplitCResult> {
  const resolvedOut = path.resolve(options.outputDir);
  const resolvedC = path.resolve(options.cFilePath);
  const code = await fs.readFile(resolvedC, 'utf8');
  const sizeBytes = Buffer.byteLength(code, 'utf8');

  const parsed = parseGhidraCFile(code);
  const origRel = path.relative(resolvedOut, resolvedC).replace(/\\/g, '/');

  if (!parsed) {
    return {
      split: false,
      sourceRelPaths: [origRel],
      userSourceRelPaths: [origRel],
      crtSourceRelPaths: [],
      chunkCount: 1,
      totalFunctions: 0,
      crtFunctionsCount: 0,
      skippedHeaderDeclsCount: 0,
    };
  }

  const minFuncs = options.minFunctionsToSplit ?? 100;
  const minBytes = options.minBytesToSplit ?? 150 * 1024;
  if (parsed.functions.length <= minFuncs && sizeBytes <= minBytes) {
    return {
      split: false,
      sourceRelPaths: [origRel],
      userSourceRelPaths: [origRel],
      crtSourceRelPaths: [],
      chunkCount: 1,
      totalFunctions: parsed.functions.length,
      crtFunctionsCount: parsed.functions.filter((f) => f.isCrt).length,
      skippedHeaderDeclsCount: 0,
    };
  }

  const maxFuncsPerChunk = options.maxFuncsPerChunk ?? 60;
  const maxBytesPerChunk = options.maxBytesPerChunk ?? 110 * 1024;

  // Build set of quarantined CRT function names so their prototypes never pollute include/<baseName>.h
  const crtNames = new Set(parsed.functions.filter((f) => f.isCrt).map((f) => f.name));

  // Collect recovered typedef struct names emitted in the header so valid decls referencing them pass
  const knownCustomTypes = new Set<string>();
  for (const block of parsed.recoveredStructs) {
    for (const m of block.matchAll(/\btypedef\s+struct\s+([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
      knownCustomTypes.add(m[1]);
    }
  }

  // Filter & sanitize forward declarations for strictly self-contained valid C header syntax
  const safeForwardDecls: string[] = [];
  const referencedStructTags = new Set<string>();
  let skippedHeaderDeclsCount = 0;

  for (const rawDecl of parsed.forwardDecls) {
    const fnName = extractDeclFunctionName(rawDecl);
    if (fnName && (crtNames.has(fnName) || CRT_FALLBACK_NAME_RE.test(fnName))) {
      skippedHeaderDeclsCount++;
      continue;
    }
    if (!isValidCForwardDecl(rawDecl, knownCustomTypes)) {
      skippedHeaderDeclsCount++;
      continue;
    }
    // Collect any `struct Foo *` forward struct tags not already defined in recoveredStructs
    for (const sm of rawDecl.matchAll(/\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
      if (!knownCustomTypes.has(sm[1])) {
        referencedStructTags.add(sm[1]);
      }
    }
    safeForwardDecls.push(rawDecl);
  }

  // 1. Write strictly valid C shared header in include/<baseName>.h
  const includeDir = path.join(resolvedOut, 'include');
  await fs.mkdir(includeDir, { recursive: true });
  const headerFileName = `${options.baseName}.h`;
  const headerPath = path.join(includeDir, headerFileName);
  const headerRelPath = path.relative(resolvedOut, headerPath).replace(/\\/g, '/');

  const headerLines: string[] = [
    parsed.preambleComment,
    '#pragma once',
    '#include "ghidra_types.h"',
    '',
  ];

  if (parsed.recoveredStructs.length > 0) {
    headerLines.push('/* Recovered Struct Definitions */', ...parsed.recoveredStructs, '');
  }

  if (referencedStructTags.size > 0) {
    headerLines.push('/* Forward Struct Tags */');
    for (const tag of Array.from(referencedStructTags).sort()) {
      headerLines.push(`struct ${tag};`);
    }
    headerLines.push('');
  }

  headerLines.push(
    `/* Shared Forward Declarations (${safeForwardDecls.length} valid C; ${skippedHeaderDeclsCount} C++/CRT skipped) */`,
    ...safeForwardDecls,
    ''
  );
  await fs.writeFile(headerPath, headerLines.join('\n'), 'utf8');

  // 2. Partition functions into exports/JNI, user internal, and quarantined [CRT] runtime
  const moduleDir = path.join(path.dirname(resolvedC), options.baseName);
  await fs.mkdir(moduleDir, { recursive: true });

  const exportsFns = parsed.functions.filter((f) => f.isExportOrJni);
  const userInternalFns = parsed.functions.filter((f) => !f.isExportOrJni && !f.isCrt);
  const crtFns = parsed.functions.filter((f) => f.isCrt);

  const chunks: Array<{ fileName: string; isCrt: boolean; funcs: ParsedCUnit['functions'] }> = [];

  const packGroup = (prefix: string, list: ParsedCUnit['functions'], isCrtGroup: boolean) => {
    let current: ParsedCUnit['functions'] = [];
    let currentBytes = 0;
    let partIdx = 1;
    const flush = () => {
      if (current.length === 0) return;
      let fname: string;
      if (prefix === 'exports' && partIdx === 1 && list.length <= maxFuncsPerChunk) {
        fname = 'exports.c';
      } else if (prefix === 'crt_runtime' && partIdx === 1 && list.length <= maxFuncsPerChunk && currentBytes <= maxBytesPerChunk) {
        fname = 'crt_runtime.c';
      } else {
        fname = `${prefix}_${String(partIdx).padStart(3, '0')}.c`;
      }
      chunks.push({ fileName: fname, isCrt: isCrtGroup, funcs: current });
      partIdx += 1;
      current = [];
      currentBytes = 0;
    };

    for (const fn of list) {
      const fnBytes = Buffer.byteLength(fn.body, 'utf8') + 2;
      if (
        current.length > 0 &&
        (current.length >= maxFuncsPerChunk || currentBytes + fnBytes > maxBytesPerChunk)
      ) {
        flush();
      }
      current.push(fn);
      currentBytes += fnBytes;
    }
    flush();
  };

  if (exportsFns.length > 0) {
    packGroup('exports', exportsFns, false);
  }
  if (userInternalFns.length > 0) {
    packGroup('part', userInternalFns, false);
  }
  if (crtFns.length > 0) {
    packGroup('crt_runtime', crtFns, true);
  }

  const sourceRelPaths: string[] = [];
  const userSourceRelPaths: string[] = [];
  const crtSourceRelPaths: string[] = [];

  for (const ch of chunks) {
    const chunkPath = path.join(moduleDir, ch.fileName);
    const content = [
      parsed.preambleComment,
      ch.isCrt
        ? `/* Quarantined Static CRT / Runtime Helpers (${ch.funcs.length} functions; excluded from primary CMake target) */`
        : `#include "${headerFileName}"`,
      '',
      ...ch.funcs.map((f) => `${f.body}\n`),
    ].join('\n');
    await fs.writeFile(chunkPath, content, 'utf8');
    const rel = path.relative(resolvedOut, chunkPath).replace(/\\/g, '/');
    sourceRelPaths.push(rel);
    if (ch.isCrt) {
      crtSourceRelPaths.push(rel);
    } else {
      userSourceRelPaths.push(rel);
    }
  }

  // Remove monolithic file once modular chunks are written cleanly
  await fs.rm(resolvedC, { force: true });

  return {
    split: true,
    headerRelPath,
    sourceRelPaths,
    userSourceRelPaths,
    crtSourceRelPaths,
    chunkCount: chunks.length,
    totalFunctions: parsed.functions.length,
    crtFunctionsCount: crtFns.length,
    skippedHeaderDeclsCount,
  };
}
