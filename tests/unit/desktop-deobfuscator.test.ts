import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  deobfuscateCSource,
  generateDesktopCMakeLists,
  generateGhidraTypesHeader,
} from '../../src/core/desktop/c-deobfuscator.js';
import { splitLargeCFileIfNeeded } from '../../src/core/desktop/c-splitter.js';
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

  it('rejects garbled UTF-16/hex binary strings, names Win32 Service/Job/WTS APIs, and splits large C files into modular chunks', async () => {
    const winC = `/* AutoReverse — Decompiled by Ghidra Headless */
#include "ghidra_types.h"

void FUN_1400053e0(void) {
  const char *garbage = "襉䣐Ƌ譈ࡑ襈\\xe9c1펞";
  const char *g2 = "㘰䀃\\x01";
  (void)garbage; (void)g2;
}

uint64_t FUN_140003b40(void *arg1) {
  void *h = CreateJobObjectW(0, 0);
  AssignProcessToJobObject(h, arg1);
  return 1;
}

uint64_t FUN_140005d00(void) {
  void *s = OpenSCManagerW(0, 0, 0xf003f);
  return (uint64_t)s;
}
`;
    const deobf = deobfuscateCSource(winC);
    expect(deobf.code).not.toContain('fn_xe9c1');
    expect(deobf.code).not.toContain('fn_x01');
    expect(deobf.code).toContain('win_process_3b40');
    expect(deobf.code).toContain('win_service_5d00');

    // Test modular C splitter on a synthetic 120-function file
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ar-csplit-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'src', 'native'), { recursive: true });
      const bigCPath = path.join(tmpDir, 'src', 'native', 'big_win.c');
      const decls: string[] = [];
      const bodies: string[] = [];
      for (let i = 0; i < 120; i++) {
        const tag = i < 3 ? '[EXPORT]' : '[INTERNAL]';
        decls.push(`int fn_${i}(int x);`);
        bodies.push(`/* Function: fn_${i} @ ${i.toString(16)} ${tag} */\nint fn_${i}(int x) { return x + ${i}; }\n`);
      }
      await fs.writeFile(
        bigCPath,
        `/* AutoReverse — Decompiled */\n#include "ghidra_types.h"\n\n/* Forward Declarations */\n${decls.join('\n')}\n\n${bodies.join('\n')}`,
        'utf8'
      );

      const split = await splitLargeCFileIfNeeded({
        outputDir: tmpDir,
        cFilePath: bigCPath,
        baseName: 'big_win',
      });
      expect(split.split).toBe(true);
      expect(split.headerRelPath).toBe('include/big_win.h');
      expect(split.sourceRelPaths).toContain('src/native/big_win/exports.c');
      expect(split.chunkCount).toBeGreaterThanOrEqual(3);
      const headerTxt = await fs.readFile(path.join(tmpDir, 'include', 'big_win.h'), 'utf8');
      expect(headerTxt).toContain('int fn_119(int x);');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('preserves main(), neutralizes in_FS_OFFSET stack canary derefs, and emits cross-compiler CMake compat flags', () => {
    const rawC = `/* AutoReverse — Decompiled */
#include "ghidra_types.h"

undefined8 main(void);

undefined8 main(void) {
  long in_FS_OFFSET;
  long local_40;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  printf("hello world\\n");
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
  __stack_chk_fail();
}
`;
    const res = deobfuscateCSource(rawC);
    expect(res.code).toContain('int main(void);');
    expect(res.code).toContain('int main(void) {');
    expect(res.code).not.toContain('*(long *)(in_FS_OFFSET + 0x28)');
    expect(res.code).toContain('long in_FS_OFFSET = 0;');
    expect(res.code).toContain('0L /* stack canary */');

    const header = generateGhidraTypesHeader();
    expect(header).toContain('__stack_chk_fail');
    expect(header).toContain('CONCAT17');
    expect(header).toContain('CARRY4');

    const cmake = generateDesktopCMakeLists({
      projectName: 'FsmTest',
      targets: [{ name: 'fsm_engine', sourcePath: 'src/native/fsm_engine.c', isLibrary: false }],
    });
    expect(cmake).toContain('-Wno-int-conversion');
    expect(cmake).toContain('/wd4047');
  });
});
