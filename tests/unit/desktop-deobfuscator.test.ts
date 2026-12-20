import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  deobfuscateCSource,
  generateDesktopCMakeLists,
  generateGhidraTypesHeader,
} from '../../src/core/desktop/c-deobfuscator.js';
import { deobfuscateJsSource } from '../../src/core/desktop/js-deobfuscator.js';

describe('Deterministic C/C++ & JS Deobfuscators (Task 15)', () => {
  it('normalizes Ghidra C types, renames FUN_* from strings/APIs, cleans param_*, and preserves literals', () => {
    const rawGhidraC = `/* AutoReverse — Decompiled by Ghidra Headless */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

typedef uint8_t undefined;
typedef uint8_t undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined4;
typedef uint64_t undefined8;
typedef unsigned int uint;
typedef unsigned long ulong;

undefined4 FUN_00401000(undefined8 param_1, uint param_2);
undefined4 FUN_00401080(byte *param_1);

undefined4 FUN_00401000(undefined8 param_1, uint param_2) {
  printf("config loader ready: %u\\n", param_2);
  /* keep comment undefined4 FUN_00401000 intact */
  return (undefined4)(param_1 + param_2);
}

undefined4 FUN_00401080(byte *param_1) {
  FILE *fp = fopen((char *)param_1, "rb");
  if (fp == NULL) return 0;
  return FUN_00401000(1, 2);
}
`;

    const res = deobfuscateCSource(rawGhidraC);
    expect(res.changed).toBe(true);
    expect(res.typesNormalized).toBeGreaterThanOrEqual(5);
    expect(res.paramsCleaned).toBeGreaterThanOrEqual(4);
    expect(res.functionsRenamed).toHaveLength(2);

    // Header replaced with #include "ghidra_types.h"
    expect(res.code).toContain('#include "ghidra_types.h"');
    // Types normalized in code
    expect(res.code).toContain('uint32_t fn_config_loader(uint64_t arg1, uint32_t arg2)');
    expect(res.code).toContain('uint32_t file_io_1080(uint8_t *arg1)');
    // Call site inside FUN_00401080 updated consistently
    expect(res.code).toContain('return fn_config_loader(1, 2);');
    // Comment untouched
    expect(res.code).toContain('/* keep comment undefined4 FUN_00401000 intact */');

    const header = generateGhidraTypesHeader();
    expect(header).toContain('CONCAT44');
    expect(header).toContain('typedef uint32_t undefined4;');

    const cmake = generateDesktopCMakeLists({
      projectName: 'DemoApp',
      targets: [
        { name: 'demo_cli', sourcePath: 'src/native/demo_cli.c', isLibrary: false },
        { name: 'demo_lib', sourcePath: 'src/native/demo_lib.c', isLibrary: true },
      ],
    });
    expect(cmake).toContain('add_executable(demo_cli src/native/demo_cli.c)');
    expect(cmake).toContain('add_library(demo_lib SHARED src/native/demo_lib.c)');
  });

  it('deobfuscates hex/unicode JS strings, static string arrays, concatenations, bracket props, and preserves behavior', () => {
    const obfuscated =
      `const _0x1a2b=['\\x68\\x65\\x6c\\x6c\\x6f','\\x77\\x6f\\x72\\x6c\\x64','\\u006a\\u006f\\u0069\\u006e'];` +
      `function run(arr){const greeting=_0x1a2b[0]+' '+'\\x77'+'or'+'ld';const keep='\\\\x41';` +
      `return [greeting,arr[_0x1a2b[2]]('-'),keep]['join']('|');}result=run(['a','b']);`;

    const res = deobfuscateJsSource(obfuscated, { forceFormat: true });
    expect(res.changed).toBe(true);
    expect(res.escapesDecoded).toBeGreaterThanOrEqual(8);
    expect(res.stringArraysResolved).toBeGreaterThanOrEqual(2);
    expect(res.concatenationsFolded).toBeGreaterThanOrEqual(2);
    expect(res.bracketsNormalized).toBeGreaterThanOrEqual(1);
    expect(res.formatted).toBe(true);

    // Readable output
    expect(res.code).toContain("'hello world'");
    expect(res.code).toContain(".join('|')");
    // Escaped backslash `\\x41` must NOT be corrupted into `'A'`
    expect(res.code).toContain("'\\\\x41'");

    // 1:1 Behavioral equivalence check via VM execution
    const origCtx: Record<string, unknown> = { result: '' };
    const deobfCtx: Record<string, unknown> = { result: '' };
    vm.runInNewContext(obfuscated, origCtx);
    vm.runInNewContext(res.code, deobfCtx);
    expect(deobfCtx.result).toBe('hello world|a-b|\\x41');
    expect(deobfCtx.result).toBe(origCtx.result);
  });

  it('does not inline mutated string arrays in JS deobfuscation', () => {
    const mutated = `const _0x99 = ['a', 'b']; _0x99.push('c'); const x = _0x99[0];`;
    const res = deobfuscateJsSource(mutated);
    expect(res.stringArraysResolved).toBe(0);
    expect(res.code).toContain('_0x99[0]');
  });
});
