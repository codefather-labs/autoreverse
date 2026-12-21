export interface CDeobfuscationRename {
  from: string;
  to: string;
  reason: string;
}

export interface CDeobfuscationResult {
  code: string;
  typesNormalized: number;
  functionsRenamed: CDeobfuscationRename[];
  paramsCleaned: number;
  changed: boolean;
}

const C_KEYWORDS = new Set([
  'auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do',
  'double', 'else', 'enum', 'extern', 'float', 'for', 'goto', 'if',
  'inline', 'int', 'long', 'register', 'restrict', 'return', 'short',
  'signed', 'sizeof', 'static', 'struct', 'switch', 'typedef', 'union',
  'unsigned', 'void', 'volatile', 'while', '_Bool', '_Complex', '_Imaginary',
  'bool', 'true', 'false', 'NULL', 'main',
]);

const GHIDRA_TYPE_MAP: Record<string, string> = {
  undefined8: 'uint64_t',
  undefined4: 'uint32_t',
  undefined2: 'uint16_t',
  undefined1: 'uint8_t',
  undefined: 'uint8_t',
  ulonglong: 'uint64_t',
  longlong: 'int64_t',
  ushort: 'uint16_t',
  uint: 'uint32_t',
  byte: 'uint8_t',
  sbyte: 'int8_t',
};

const API_HEURISTICS: Array<{ pattern: RegExp; prefix: string; reason: string }> = [
  {
    pattern:
      /\b(OpenSCManager[AW]?|OpenService[AW]?|CreateService[AW]?|ChangeServiceConfig2?[AW]?|StartServiceCtrlDispatcher[AW]?|RegisterServiceCtrlHandlerEx?[AW]?|SetServiceStatus|StartService[AW]?|ControlService|DeleteService)\b/,
    prefix: 'win_service',
    reason: 'calls Windows Service Control Manager API',
  },
  {
    pattern:
      /\b(CreateJobObject[AW]?|SetInformationJobObject|AssignProcessToJobObject|CreateProcessAsUser[AW]?|CreateProcess[AW]?)\b/,
    prefix: 'win_process',
    reason: 'calls Windows process/job management API',
  },
  {
    pattern:
      /\b(WTSEnumerateSessions[AW]?|WTSQueryUserToken(?:_exref)?|DuplicateTokenEx|GetTokenInformation|EqualSid|ConvertSecurityDescriptorToStringSecurityDescriptor[AW]?|ConvertStringSecurityDescriptorToSecurityDescriptor[AW]?|QueryServiceObjectSecurity|SetServiceObjectSecurity)\b/,
    prefix: 'win_security',
    reason: 'calls Windows WTS/security token/ACL API',
  },
  {
    pattern: /\b(socket|connect|send|recv|WSAStartup|InternetOpen|HttpSendRequest|curl_easy_perform)\b/,
    prefix: 'net_io',
    reason: 'calls networking API',
  },
  {
    pattern: /\b(SHA256|SHA1|MD5|EVP_Encrypt|EVP_Decrypt|AES_|CryptEncrypt|BCryptEncrypt)\b/,
    prefix: 'crypto_op',
    reason: 'calls cryptographic API',
  },
  {
    pattern: /\b(CreateFile[AW]?|ReadFile|WriteFile|fopen|fread|fwrite|open|read|write)\b/,
    prefix: 'file_io',
    reason: 'calls file I/O API',
  },
  {
    pattern: /\b(RegOpenKey|RegQueryValue|RegSetValue)\b/,
    prefix: 'registry_op',
    reason: 'calls Windows Registry API',
  },
  {
    pattern: /\b(objc_msgSend|objc_retain|objc_release|NSLog)\b/,
    prefix: 'objc_call',
    reason: 'invokes Objective-C runtime',
  },
  {
    pattern: /\b(printf|fprintf|puts|snprintf|WriteConsole[AW]?|MessageBox[AW]?)\b/,
    prefix: 'print_output',
    reason: 'writes formatted output or dialog',
  },
  {
    pattern: /\b(malloc|calloc|realloc|HeapAlloc|VirtualAlloc)\b/,
    prefix: 'alloc_mem',
    reason: 'allocates heap memory',
  },
  {
    pattern: /\b(strcmp|strncmp|strlen|strcpy|strncpy|memcpy|memcmp)\b/,
    prefix: 'str_util',
    reason: 'performs string/memory manipulation',
  },
];

/**
 * Replaces identifier tokens outside string literals, char literals, and C comments.
 */
function replaceCTokensOutsideLiterals(
  source: string,
  replacer: (ident: string, isTypedefLine: boolean) => string | null
): { output: string; count: number } {
  let out = '';
  let count = 0;
  let i = 0;
  const len = source.length;
  let lineStart = 0;

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    if (ch === '\n') {
      out += ch;
      i += 1;
      lineStart = i;
      continue;
    }

    // Single-line comment
    if (ch === '/' && next === '/') {
      const end = source.indexOf('\n', i);
      const slice = end === -1 ? source.slice(i) : source.slice(i, end);
      out += slice;
      i += slice.length;
      continue;
    }

    // Multi-line comment
    if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      const slice = end === -1 ? source.slice(i) : source.slice(i, end + 2);
      out += slice;
      i += slice.length;
      continue;
    }

    // String or char literal
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        if (source[j] === '\\') {
          j += 2;
          continue;
        }
        if (source[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      out += source.slice(i, j);
      i = j;
      continue;
    }

    // Identifier
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_]/.test(source[j])) {
        j += 1;
      }
      const ident = source.slice(i, j);
      const linePrefix = source.slice(lineStart, i).trimStart();
      const isTypedefLine = linePrefix.startsWith('typedef ') || linePrefix.startsWith('#include');
      const replaced = replacer(ident, isTypedefLine);
      if (replaced !== null && replaced !== ident) {
        out += replaced;
        count += 1;
      } else {
        out += ident;
      }
      i = j;
      continue;
    }

    out += ch;
    i += 1;
  }

  return { output: out, count };
}

function sanitizeCue(raw: string): string | null {
  const words = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((w) => w.length >= 3 && w.length <= 16 && !/^\d+$/.test(w));

  if (words.length === 0) return null;
  const candidate = words.slice(0, 2).join('_');
  if (!/^[a-z][a-z0-9_]{2,28}$/.test(candidate)) return null;
  if (C_KEYWORDS.has(candidate)) return null;
  return candidate;
}

function extractFunctionBody(source: string, openBraceIdx: number): string {
  let depth = 0;
  let i = openBraceIdx;
  const len = source.length;
  while (i < len) {
    const ch = source[i];
    if (ch === '"' || ch === "'") {
      const q = ch;
      i += 1;
      while (i < len) {
        if (source[i] === '\\') {
          i += 2;
          continue;
        }
        if (source[i] === q) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return source.slice(openBraceIdx, i + 1);
    }
    i += 1;
  }
  return source.slice(openBraceIdx, Math.min(len, openBraceIdx + 2000));
}

function isCleanAsciiStringLiteral(raw: string): boolean {
  if (!raw || raw.length < 3 || raw.length > 64) return false;
  // Reject Ghidra-misinterpreted binary/UTF-16 sequences containing hex/unicode escapes
  if (/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\[0-7]{3}/.test(raw)) return false;
  let printable = 0;
  let asciiLetters = 0;
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code >= 32 && code <= 126) printable++;
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) asciiLetters++;
  }
  return printable / raw.length >= 0.9 && asciiLetters >= 3;
}

function inferSemanticNameForFun(
  funName: string,
  body: string,
  usedNames: Set<string>
): { newName: string; reason: string } | null {
  const shortHex = funName.replace(/^FUN_/i, '').slice(-4).toLowerCase();

  // 1. Check meaningful clean ASCII string literals inside the function body
  const rawStrMatches = Array.from(body.matchAll(/"((?:\\.|[^"\\]){3,64})"/g)).map((m) => m[1]);
  for (const rawLit of rawStrMatches) {
    if (!isCleanAsciiStringLiteral(rawLit)) continue;
    const literal = rawLit
      .replace(/\\[nrt0"\\]/g, ' ')
      .replace(/%[0-9.*-]*[a-zA-Z]+/g, ' ')
      .trim();
    // Skip pure punctuation / format strings
    if (!literal || /^[%\s\d.,:\-/\\]+$/.test(literal)) continue;
    const cue = sanitizeCue(literal);
    if (cue) {
      let candidate = `fn_${cue}`;
      if (usedNames.has(candidate)) {
        candidate = `fn_${cue}_${shortHex}`;
      }
      if (!usedNames.has(candidate) && !C_KEYWORDS.has(candidate)) {
        return {
          newName: candidate,
          reason: `inferred from string literal "${literal.slice(0, 32)}"`,
        };
      }
    }
  }

  // 2. Check Win32 / POSIX / ObjC API calls inside the function body
  for (const rule of API_HEURISTICS) {
    if (rule.pattern.test(body)) {
      let candidate = `${rule.prefix}_${shortHex}`;
      let suffix = 1;
      while (usedNames.has(candidate)) {
        candidate = `${rule.prefix}_${shortHex}_${suffix++}`;
      }
      return { newName: candidate, reason: rule.reason };
    }
  }

  return null;
}

/**
 * Deterministic C/C++ deobfuscator for Ghidra Headless output (AI strictly OFF).
 * - Normalizes Ghidra pseudo-types (`undefined4`, `undefined8`, `uint`, `byte`) to `<stdint.h>` types.
 * - Infers semantic names for `FUN_<hex>` functions from strings and system APIs.
 * - Cleans `param_1..N` parameter names to `arg1..N` where collision-free.
 * - Injects `#include "ghidra_types.h"` cleanly.
 */
export function deobfuscateCSource(source: string): CDeobfuscationResult {
  let code = source;

  // Replace Ghidra inline typedef block with unified #include "ghidra_types.h" when present
  const inlineTypedefBlockRe =
    /#include <stdint\.h>\r?\n#include <stdbool\.h>\r?\n#include <stddef\.h>\r?\n\r?\n(?:typedef [^\n]+\r?\n)+/;
  if (inlineTypedefBlockRe.test(code)) {
    code = code.replace(inlineTypedefBlockRe, '#include "ghidra_types.h"\n');
  } else if (!code.includes('ghidra_types.h')) {
    code = `#include "ghidra_types.h"\n${code}`;
  }

  // 1. Collect all existing identifiers to prevent collisions
  const existingIdents = new Set<string>();
  for (const m of code.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\b/g)) {
    existingIdents.add(m[0]);
  }

  // 2. Normalize Ghidra pseudo-types outside literals/comments/typedefs
  const typeStep = replaceCTokensOutsideLiterals(code, (ident, isTypedefLine) => {
    if (isTypedefLine) return null;
    return GHIDRA_TYPE_MAP[ident] ?? null;
  });
  code = typeStep.output;
  const typesNormalized = typeStep.count;

  // 3. Infer semantic names for FUN_<hex> function definitions
  const functionsRenamed: CDeobfuscationRename[] = [];
  const funRenameMap = new Map<string, string>();
  const usedNames = new Set(existingIdents);

  const funDefRegex = /\b(FUN_[0-9a-fA-F]{4,16})\s*\([^;{}]*\)\s*\{/g;
  for (const match of code.matchAll(funDefRegex)) {
    const funName = match[1];
    if (funRenameMap.has(funName)) continue;
    const braceIdx = (match.index ?? 0) + match[0].length - 1;
    const body = extractFunctionBody(code, braceIdx);
    const inferred = inferSemanticNameForFun(funName, body, usedNames);
    if (inferred) {
      funRenameMap.set(funName, inferred.newName);
      usedNames.add(inferred.newName);
      functionsRenamed.push({
        from: funName,
        to: inferred.newName,
        reason: inferred.reason,
      });
    }
  }

  if (funRenameMap.size > 0) {
    const funStep = replaceCTokensOutsideLiterals(code, (ident) => funRenameMap.get(ident) ?? null);
    code = funStep.output;
  }

  // 4. Clean `param_1..N` -> `arg1..N` where `argN` does not already exist in the file
  const paramRenameMap = new Map<string, string>();
  for (const ident of existingIdents) {
    const m = ident.match(/^param_(\d+)$/);
    if (m) {
      const candidate = `arg${m[1]}`;
      if (!usedNames.has(candidate)) {
        paramRenameMap.set(ident, candidate);
        usedNames.add(candidate);
      }
    }
  }

  let paramsCleaned = 0;
  if (paramRenameMap.size > 0) {
    const paramStep = replaceCTokensOutsideLiterals(
      code,
      (ident) => paramRenameMap.get(ident) ?? null
    );
    code = paramStep.output;
    paramsCleaned = paramStep.count;
  }

  // 5. Neutralize non-portable Ghidra stack-canary dereferences (`*(long *)(in_FS_OFFSET + 0x28)`)
  // so recompiled C never dereferences an uninitialized local `in_FS_OFFSET` variable.
  code = code.replace(
    /\*\(\s*(?:unsigned\s+long|long|ulong|uint64_t|int64_t|uint32_t|int)\s*\*\s*\)\(\s*in_[FG]S_OFFSET\s*\+\s*0x(?:28|14)\s*\)/g,
    '0L /* stack canary */'
  );
  code = code.replace(
    /\b((?:unsigned\s+long|long|ulong|uint64_t|int64_t)\s+in_[FG]S_OFFSET)\s*;/g,
    '$1 = 0;'
  );

  // 6. Ensure recovered `main` uses standard C `int` return type
  code = code.replace(
    /^(\s*)(?:uint64_t|uint32_t|int64_t|ulong|long)\s+(main\s*\()/gm,
    '$1int $2'
  );

  return {
    code,
    typesNormalized,
    functionsRenamed,
    paramsCleaned,
    changed: code !== source,
  };
}

/**
 * Generates `include/ghidra_types.h` so Ghidra-decompiled C sources compile cleanly
 * with standard GCC/Clang toolchains.
 */
export function generateGhidraTypesHeader(): string {
  return `/* AutoReverse — Standard Compatibility Header for Ghidra Decompiled C */
#ifndef AUTOREVERSE_GHIDRA_TYPES_H
#define AUTOREVERSE_GHIDRA_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t  undefined;
typedef uint8_t  undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined3;
typedef uint32_t undefined4;
typedef uint64_t undefined5;
typedef uint64_t undefined6;
typedef uint64_t undefined7;
typedef uint64_t undefined8;
typedef uint8_t  byte;
typedef int8_t   sbyte;
typedef uint16_t ushort;
typedef uint32_t uint;
typedef unsigned long ulong;
typedef int64_t  longlong;
typedef uint64_t ulonglong;
typedef void (*code)(void);

/* Portable Win32 scalar/handle fallbacks when <windows.h> is not included */
#ifndef _WINDEF_
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef void *HANDLE;
typedef void *SC_HANDLE;
typedef void *HMODULE;
typedef void *HWND;
typedef void *LPCRITICAL_SECTION;
typedef int BOOL;
typedef uint32_t DWORD;
typedef uint16_t WORD;
typedef const char *LPCSTR;
typedef char *LPSTR;
typedef const uint16_t *LPCWSTR;
typedef uint16_t *LPWSTR;
typedef size_t SIZE_T;
typedef uintptr_t ULONG_PTR;
#endif

/* Ghidra calling convention annotations */
#ifndef processEntry
#define processEntry
#endif
#ifndef __cdecl
#define __cdecl
#endif
#ifndef __stdcall
#define __stdcall
#endif
#ifndef __fastcall
#define __fastcall
#endif

#define CONCAT44(hi, lo) ((((uint64_t)(uint32_t)(hi)) << 32) | ((uint64_t)(uint32_t)(lo)))
#define CONCAT31(hi, lo) ((((uint32_t)(hi)) << 8) | ((uint32_t)(uint8_t)(lo)))
#define CONCAT22(hi, lo) ((((uint32_t)(uint16_t)(hi)) << 16) | ((uint32_t)(uint16_t)(lo)))
#define CONCAT17(hi, lo) ((((uint64_t)(uint8_t)(hi)) << 56) | (((uint64_t)(lo)) & 0x00ffffffffffffffULL))
#define SUB84(val, off)  ((uint32_t)(((uint64_t)(val)) >> ((off) * 8)))
#define SUB81(val, off)  ((uint8_t)(((uint64_t)(val)) >> ((off) * 8)))
#define SUB42(val, off)  ((uint16_t)(((uint32_t)(val)) >> ((off) * 8)))
#define SUB41(val, off)  ((uint8_t)(((uint32_t)(val)) >> ((off) * 8)))
#define ZEXT48(val)      ((uint64_t)(uint32_t)(val))
#define SEXT48(val)      ((int64_t)(int32_t)(val))
#define CARRY4(a, b)     (((uint32_t)(a) + (uint32_t)(b)) < (uint32_t)(a))
#define CARRY8(a, b)     (((uint64_t)(a) + (uint64_t)(b)) < (uint64_t)(a))
#define SCARRY4(a, b)    ((((int32_t)(a) > 0) && ((int32_t)(b) > 0) && ((int32_t)((uint32_t)(a) + (uint32_t)(b)) < 0)) || (((int32_t)(a) < 0) && ((int32_t)(b) < 0) && ((int32_t)((uint32_t)(a) + (uint32_t)(b)) >= 0)))
#define SBORROW4(a, b)   ((((int32_t)(a) >= 0) && ((int32_t)(b) < 0) && ((int32_t)((uint32_t)(a) - (uint32_t)(b)) < 0)) || (((int32_t)(a) < 0) && ((int32_t)(b) >= 0) && ((int32_t)((uint32_t)(a) - (uint32_t)(b)) >= 0)))

#if defined(__GLIBC__)
extern void __stack_chk_fail(void);
#else
static inline void __stack_chk_fail(void) { abort(); }
#endif

#endif /* AUTOREVERSE_GHIDRA_TYPES_H */
`;
}

/**
 * Generates a clean CMakeLists.txt for reconstructed native desktop targets.
 */
export function generateDesktopCMakeLists(params: {
  projectName: string;
  targets: Array<{ name: string; sourcePath?: string; sourcePaths?: string[]; isLibrary: boolean }>;
}): string {
  const safeProject = params.projectName.replace(/[^A-Za-z0-9_]/g, '_') || 'autoreverse_desktop';
  const lines = [
    '# Reconstructed by AutoReverse (Multi-Platform Desktop Pipeline)',
    'cmake_minimum_required(VERSION 3.20)',
    `project("${safeProject}" C)`,
    '',
    'set(CMAKE_C_STANDARD 11)',
    'include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)',
    'if(MSVC)',
    '  add_compile_options(/wd4047 /wd4024 /wd4133 /wd4142 /wd4013)',
    'else()',
    '  add_compile_options(-Wno-int-conversion -Wno-incompatible-pointer-types -Wno-implicit-function-declaration -Wno-builtin-declaration-mismatch)',
    'endif()',
    '',
  ];

  for (const target of params.targets) {
    const safeTarget = target.name.replace(/[^A-Za-z0-9_]/g, '_') || 'reconstructed_target';
    const srcList =
      target.sourcePaths && target.sourcePaths.length > 0
        ? target.sourcePaths
        : target.sourcePath
          ? [target.sourcePath]
          : [];
    if (srcList.length <= 1) {
      const src = srcList[0] ?? '';
      if (target.isLibrary) {
        lines.push(`add_library(${safeTarget} SHARED ${src})`);
      } else {
        lines.push(`add_executable(${safeTarget} ${src})`);
      }
    } else {
      const joined = srcList.join('\n  ');
      if (target.isLibrary) {
        lines.push(`add_library(${safeTarget} SHARED\n  ${joined}\n)`);
      } else {
        lines.push(`add_executable(${safeTarget}\n  ${joined}\n)`);
      }
    }
    lines.push('');
  }

  return lines.join('\n');
}
