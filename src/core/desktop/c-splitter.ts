import fs from 'node:fs/promises';
import path from 'node:path';

export interface SplitCResult {
  split: boolean;
  headerRelPath?: string;
  sourceRelPaths: string[];
  chunkCount: number;
  totalFunctions: number;
}

interface ParsedCUnit {
  preambleComment: string;
  forwardDecls: string[];
  functions: Array<{
    headerLine: string;
    isExportOrJni: boolean;
    body: string;
  }>;
}

function parseGhidraCFile(code: string): ParsedCUnit | null {
  const fnMarkerRe = /^\/\* Function: .+ \*\/$/gm;
  const matches = Array.from(code.matchAll(fnMarkerRe));
  if (matches.length === 0) return null;

  const firstFnIdx = matches[0].index ?? 0;
  const headerPart = code.slice(0, firstFnIdx);

  const preambleLine =
    headerPart.split(/\r?\n/).find((l) => l.startsWith('/* AutoReverse')) ??
    '/* AutoReverse — Modular Decompiled C Unit */';

  const forwardDecls: string[] = [];
  const fwdIdx = headerPart.indexOf('/* Forward Declarations */');
  if (fwdIdx >= 0) {
    const fwdSection = headerPart.slice(fwdIdx + '/* Forward Declarations */'.length);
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
    const body = code.slice(start, end).trim();
    const isExportOrJni = /\[(EXPORT|JNI)\]/.test(headerLine);
    functions.push({ headerLine, isExportOrJni, body });
  }

  return { preambleComment: preambleLine, forwardDecls, functions };
}

/**
 * Splits a large monolithic Ghidra C file (> 100 functions or > 150 KB) into clean modular
 * `.c` translation units (`~60` functions / `<= 110 KB` each) plus a shared header
 * `include/<baseName>.h` so FTS5 search, Monaco preview, Tree-sitter AST, and AI scanning
 * stay fast and never hit single-file size caps. Small binaries stay single-file.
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
    return { split: false, sourceRelPaths: [origRel], chunkCount: 1, totalFunctions: 0 };
  }

  const minFuncs = options.minFunctionsToSplit ?? 100;
  const minBytes = options.minBytesToSplit ?? 150 * 1024;
  if (parsed.functions.length <= minFuncs && sizeBytes <= minBytes) {
    return {
      split: false,
      sourceRelPaths: [origRel],
      chunkCount: 1,
      totalFunctions: parsed.functions.length,
    };
  }

  const maxFuncsPerChunk = options.maxFuncsPerChunk ?? 60;
  const maxBytesPerChunk = options.maxBytesPerChunk ?? 110 * 1024;

  // 1. Write shared header in include/<baseName>.h
  const includeDir = path.join(resolvedOut, 'include');
  await fs.mkdir(includeDir, { recursive: true });
  const headerFileName = `${options.baseName}.h`;
  const headerPath = path.join(includeDir, headerFileName);
  const headerRelPath = path.relative(resolvedOut, headerPath).replace(/\\/g, '/');
  const headerContent = [
    parsed.preambleComment,
    '#pragma once',
    '#include "ghidra_types.h"',
    '',
    '/* Shared Forward Declarations */',
    ...parsed.forwardDecls,
    '',
  ].join('\n');
  await fs.writeFile(headerPath, headerContent, 'utf8');

  // 2. Group exports/JNI first, then chunk remaining functions by count & byte budget
  const moduleDir = path.join(path.dirname(resolvedC), options.baseName);
  await fs.mkdir(moduleDir, { recursive: true });

  const exportsFns = parsed.functions.filter((f) => f.isExportOrJni);
  const internalFns = parsed.functions.filter((f) => !f.isExportOrJni);

  const chunks: Array<{ fileName: string; funcs: ParsedCUnit['functions'] }> = [];

  const packGroup = (prefix: string, list: ParsedCUnit['functions']) => {
    let current: ParsedCUnit['functions'] = [];
    let currentBytes = 0;
    let partIdx = 1;
    const flush = () => {
      if (current.length === 0) return;
      const fname =
        prefix === 'exports' && partIdx === 1 && list.length <= maxFuncsPerChunk
          ? 'exports.c'
          : `${prefix}_${String(partIdx).padStart(3, '0')}.c`;
      chunks.push({ fileName: fname, funcs: current });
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
    packGroup('exports', exportsFns);
  }
  packGroup('part', internalFns);

  const sourceRelPaths: string[] = [];
  for (const ch of chunks) {
    const chunkPath = path.join(moduleDir, ch.fileName);
    const content = [
      parsed.preambleComment,
      `#include "${headerFileName}"`,
      '',
      ...ch.funcs.map((f) => `${f.body}\n`),
    ].join('\n');
    await fs.writeFile(chunkPath, content, 'utf8');
    sourceRelPaths.push(path.relative(resolvedOut, chunkPath).replace(/\\/g, '/'));
  }

  // Remove monolithic file once modular chunks are written cleanly
  await fs.rm(resolvedC, { force: true });

  return {
    split: true,
    headerRelPath,
    sourceRelPaths,
    chunkCount: chunks.length,
    totalFunctions: parsed.functions.length,
  };
}
