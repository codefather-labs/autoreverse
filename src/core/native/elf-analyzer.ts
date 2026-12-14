import fs from 'node:fs/promises';
import path from 'node:path';
import {
  defaultCommandRunner,
  type CommandRunner,
} from '../benchmark/apk-builder.js';

export interface JniMethodBinding {
  rawSymbol: string;
  javaClass: string;
  javaMethod: string;
  overloadSignature?: string;
}

export interface ElfSymbol {
  name: string;
  type: string;
  address?: string;
  isJni: boolean;
}

export interface NativeElfReport {
  soPath: string;
  fileName: string;
  libName: string;
  abi: string;
  sizeBytes: number;
  elfClass?: string;
  machine?: string;
  soname?: string;
  neededLibs: string[];
  exportedSymbols: ElfSymbol[];
  jniBindings: JniMethodBinding[];
  hasJniOnLoad: boolean;
  sampleStrings: string[];
}

export interface AnalyzeElfOptions {
  abi?: string;
  readelfPath?: string;
  nmPath?: string;
  runner?: CommandRunner;
}

/**
 * Decodes standard JNI exported symbol names:
 * `Java_com_example_foo_Bar_bazMethod` -> `{ javaClass: 'com.example.foo.Bar', javaMethod: 'bazMethod' }`
 * Handles JNI escape sequences (`_1` -> `_`, `_2` -> `;`, `_3` -> `[`) and `__` overload suffixes.
 */
export function demangleJniSymbol(rawSymbol: string): JniMethodBinding | null {
  if (!rawSymbol.startsWith('Java_')) return null;

  const withoutPrefix = rawSymbol.slice('Java_'.length);
  const overloadIdx = withoutPrefix.indexOf('__');
  const mainPart = overloadIdx >= 0 ? withoutPrefix.slice(0, overloadIdx) : withoutPrefix;
  const overloadSignature = overloadIdx >= 0 ? withoutPrefix.slice(overloadIdx + 2) : undefined;

  // Replace JNI escape sequences with placeholders before splitting on '_'
  const placeholder = '\u0000';
  const escaped = mainPart
    .replace(/_1/g, `${placeholder}UNDERSCORE${placeholder}`)
    .replace(/_2/g, `${placeholder}SEMI${placeholder}`)
    .replace(/_3/g, `${placeholder}BRACKET${placeholder}`);

  const segments = escaped.split('_').map((seg) =>
    seg
      .replace(new RegExp(`${placeholder}UNDERSCORE${placeholder}`, 'g'), '_')
      .replace(new RegExp(`${placeholder}SEMI${placeholder}`, 'g'), ';')
      .replace(new RegExp(`${placeholder}BRACKET${placeholder}`, 'g'), '[')
  );

  if (segments.length < 2) return null;

  const javaMethod = segments[segments.length - 1];
  const javaClass = segments.slice(0, -1).join('.');

  return {
    rawSymbol,
    javaClass,
    javaMethod,
    overloadSignature,
  };
}

export function parseReadelfHeader(stdout: string): { elfClass?: string; machine?: string } {
  const elfClass = stdout.match(/Class:\s+(.+)/)?.[1]?.trim();
  const machine = stdout.match(/Machine:\s+(.+)/)?.[1]?.trim();
  return { elfClass, machine };
}

export function parseReadelfDynamic(stdout: string): { soname?: string; neededLibs: string[] } {
  const soname = stdout.match(/\(SONAME\).*?\[([^\]]+)\]/)?.[1]?.trim();
  const neededLibs: string[] = [];
  for (const match of stdout.matchAll(/\(NEEDED\).*?\[([^\]]+)\]/g)) {
    const lib = match[1].trim();
    if (lib && !neededLibs.includes(lib)) {
      neededLibs.push(lib);
    }
  }
  return { soname, neededLibs };
}

export function parseNmDynamicSymbols(stdout: string): ElfSymbol[] {
  const symbols: ElfSymbol[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // Standard nm output: "0000000000001120 T Java_com_foo_Bar_baz" or "U malloc"
    const match = trimmed.match(/^(?:([0-9a-fA-F]+)\s+)?([A-Za-z?])\s+(\S+)$/);
    if (!match) continue;
    const [, address, type, rawName] = match;
    // Strip symbol versioning suffix like "@@GLIBC_2.2.5"
    const name = rawName.split('@')[0];
    symbols.push({
      name,
      type,
      address,
      isJni: name.startsWith('Java_') || name === 'JNI_OnLoad' || name === 'JNI_OnUnload',
    });
  }
  return symbols;
}

export function extractPrintableStrings(
  buffer: Buffer,
  minLen = 6,
  maxCount = 80
): string[] {
  const results: string[] = [];
  const seen = new Set<string>();
  let current = '';

  for (let i = 0; i < buffer.length; i++) {
    const byte = buffer[i];
    if (byte >= 0x20 && byte <= 0x7e) {
      current += String.fromCharCode(byte);
    } else {
      if (current.length >= minLen && !seen.has(current)) {
        seen.add(current);
        results.push(current);
        if (results.length >= maxCount) break;
      }
      current = '';
    }
  }
  if (current.length >= minLen && results.length < maxCount && !seen.has(current)) {
    results.push(current);
  }
  return results;
}

export function stripLibPrefixAndExt(fileName: string): string {
  return fileName.replace(/^lib/, '').replace(/\.so$/, '');
}

export async function analyzeNativeElf(
  soPath: string,
  options: AnalyzeElfOptions = {}
): Promise<NativeElfReport> {
  const runner = options.runner ?? defaultCommandRunner;
  const resolved = path.resolve(soPath);
  const fileName = path.basename(resolved);
  const abi = options.abi ?? path.basename(path.dirname(resolved));
  const rawBuffer = await fs.readFile(resolved);

  let elfClass: string | undefined;
  let machine: string | undefined;
  let soname: string | undefined;
  let neededLibs: string[] = [];
  let exportedSymbols: ElfSymbol[] = [];

  try {
    const hdr = await runner(options.readelfPath ?? 'readelf', ['-h', resolved], { timeoutMs: 10000 });
    const parsed = parseReadelfHeader(hdr.stdout);
    elfClass = parsed.elfClass;
    machine = parsed.machine;
  } catch {
    // Graceful fallback if readelf unavailable
  }

  try {
    const dyn = await runner(options.readelfPath ?? 'readelf', ['-d', resolved], { timeoutMs: 10000 });
    const parsed = parseReadelfDynamic(dyn.stdout);
    soname = parsed.soname;
    neededLibs = parsed.neededLibs;
  } catch {
    // Graceful fallback
  }

  try {
    const nmOut = await runner(
      options.nmPath ?? 'nm',
      ['-D', '--defined-only', resolved],
      { timeoutMs: 10000 }
    );
    exportedSymbols = parseNmDynamicSymbols(nmOut.stdout);
  } catch {
    // Graceful fallback
  }

  const jniBindings: JniMethodBinding[] = [];
  let hasJniOnLoad = false;
  for (const sym of exportedSymbols) {
    if (sym.name === 'JNI_OnLoad') hasJniOnLoad = true;
    const binding = demangleJniSymbol(sym.name);
    if (binding) jniBindings.push(binding);
  }

  return {
    soPath: resolved,
    fileName,
    libName: stripLibPrefixAndExt(fileName),
    abi,
    sizeBytes: rawBuffer.length,
    elfClass,
    machine,
    soname,
    neededLibs,
    exportedSymbols,
    jniBindings,
    hasJniOnLoad,
    sampleStrings: extractPrintableStrings(rawBuffer),
  };
}
