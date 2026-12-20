import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildWorkspaceSymbolTable,
  extractMsvcRttiClasses,
  formatCompactSymbolTable,
} from '../../src/core/ast/symbol-table.js';
import {
  deobfuscateCSource,
  generateGhidraTypesHeader,
} from '../../src/core/desktop/c-deobfuscator.js';
import {
  isValidCForwardDecl,
  splitLargeCFileIfNeeded,
} from '../../src/core/desktop/c-splitter.js';

const tempDirs: string[] = [];

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true }))
  );
});

describe('MSVC/PE C/C++ fidelity: CRT quarantine, C header sanitization, sbyte & RTTI AST indexing', () => {
  it('validates strict C forward declarations and rejects C++ CRT/template/backtick prototypes', () => {
    expect(isValidCForwardDecl('uint32_t FUN_140001230(uint32_t arg1, uint32_t arg2);')).toBe(true);
    expect(isValidCForwardDecl('void fn_init(int arg1, struct auto_struct_1 *ctx);')).toBe(true);
    expect(
      isValidCForwardDecl('void FUN_1400012c0(astruct_3 *arg1, astruct_4 *arg2);', new Set(['astruct_3', 'astruct_4']))
    ).toBe(true);

    expect(isValidCForwardDecl('void __crt_seh_guarded_call<int>::operator()(void);')).toBe(false);
    expect(isValidCForwardDecl('void * std::bad_alloc::`vector deleting destructor\'(uint32_t);')).toBe(false);
    expect(isValidCForwardDecl('void MRECmpImpl::run(void);')).toBe(false);
    expect(isValidCForwardDecl('void _ctrlfp$filt$0(void *arg1);')).toBe(false);
    expect(isValidCForwardDecl('void foo@bar(int x);')).toBe(false);
    expect(isValidCForwardDecl('uint64_t FUN_1400027b0(PEXCEPTION_RECORD arg1, PVOID arg2);')).toBe(false);
    expect(isValidCForwardDecl('void FUN_140003000(__acrt_ptd *arg1, LARGE_INTEGER arg2);')).toBe(false);
  });

  it('quarantines [CRT] functions into crt_runtime.c and emits strictly C-valid include/<bin>.h', async () => {
    const outDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ar-csplit-crt-'));
    tempDirs.push(outDir);
    const nativeDir = path.join(outDir, 'src', 'native');
    await fs.mkdir(nativeDir, { recursive: true });
    const cPath = path.join(nativeDir, 'demo.c');

    const monolithic = [
      '/* AutoReverse — Decompiled by Ghidra Headless from demo.exe (PE) */',
      '#include <stdint.h>',
      '',
      '/* Recovered Struct Definitions */',
      'typedef struct auto_struct_1 {',
      '    uint32_t state;',
      '    uint32_t key;',
      '} auto_struct_1;',
      '',
      '/* Forward Declarations */',
      'int entry(void);',
      'uint32_t FUN_140001230(struct auto_struct_1 *ctx, uint32_t x);',
      'void __crt_seh_guarded_call<int>::operator()(void);',
      'void * std::bad_alloc::`vector deleting destructor\'(uint32_t);',
      'void Unwind_140002be0(void);',
      '',
      '/* Function: entry @ 140001000 [EXPORT] */',
      'int entry(void) { return 0; }',
      '',
      '/* Function: FUN_140001230 @ 140001230 [INTERNAL] */',
      'uint32_t FUN_140001230(struct auto_struct_1 *ctx, uint32_t x) { return x ^ ctx->key; }',
      '',
      '/* Function: Unwind_140002be0 @ 140002be0 [CRT] */',
      'void Unwind_140002be0(void) { return; }',
      '',
      '/* Function: _CreateFrameInfo @ 140002c00 [CRT] */',
      'void _CreateFrameInfo(void) { return; }',
      '',
    ].join('\n');

    await fs.writeFile(cPath, monolithic, 'utf8');

    const res = await splitLargeCFileIfNeeded({
      outputDir: outDir,
      cFilePath: cPath,
      baseName: 'demo',
      minFunctionsToSplit: 2,
      minBytesToSplit: 100,
    });

    expect(res.split).toBe(true);
    expect(res.crtFunctionsCount).toBe(2);
    expect(res.skippedHeaderDeclsCount).toBe(3);
    expect(res.userSourceRelPaths).toEqual([
      'src/native/demo/exports.c',
      'src/native/demo/part_001.c',
    ]);
    expect(res.crtSourceRelPaths).toEqual(['src/native/demo/crt_runtime.c']);

    const hdr = await fs.readFile(path.join(outDir, res.headerRelPath!), 'utf8');
    expect(hdr).toContain('typedef struct auto_struct_1');
    expect(hdr).toContain('uint32_t FUN_140001230(struct auto_struct_1 *ctx, uint32_t x);');
    expect(hdr).not.toContain('__crt_seh_guarded_call');
    expect(hdr).not.toContain('deleting destructor');
    expect(hdr).not.toContain('Unwind_140002be0');
  });

  it('normalizes sbyte to int8_t and includes portable Win32 + sbyte typedefs in ghidra_types.h', () => {
    const res = deobfuscateCSource('uint32_t mix(uint32_t a) { sbyte s = (sbyte)a; return a << s; }');
    expect(res.code).toContain('int8_t s = (int8_t)a;');

    const gh = generateGhidraTypesHeader();
    expect(gh).toContain('typedef int8_t   sbyte;');
    expect(gh).toContain('typedef void (*code)(void);');
    expect(gh).toContain('typedef void *LPVOID;');
    expect(gh).toContain('#define CONCAT31');
  });

  it('extracts MSVC RTTI ::vftable C++ classes into AST Symbol Hash Table and attaches rtti cues', async () => {
    const sample = `
      uint64_t * FUN_140001c5c(uint64_t *arg1) {
        *arg1 = CompositeAndRule::vftable;
        arg1[1] = ThresholdRule::vftable;
        arg1[2] = RangeRule::vftable;
        arg1[3] = std::bad_alloc::vftable;
        return arg1;
      }
    `;

    const extracted = extractMsvcRttiClasses(sample).map((r) => r.className);
    expect(extracted).toEqual(['CompositeAndRule', 'ThresholdRule', 'RangeRule']);
    expect(extracted).not.toContain('std::bad_alloc');

    const ws = await fs.mkdtemp(path.join(os.tmpdir(), 'ar-rtti-ast-'));
    tempDirs.push(ws);
    await fs.mkdir(path.join(ws, 'src', 'native', 'graph'), { recursive: true });
    await fs.writeFile(path.join(ws, 'src', 'native', 'graph', 'part_001.c'), sample, 'utf8');

    const table = await buildWorkspaceSymbolTable(ws, { persist: false });
    const classes = Object.values(table.symbols).filter((s) => s.kind === 'class');
    expect(classes.map((c) => c.canonicalName)).toEqual(
      expect.arrayContaining(['CompositeAndRule', 'ThresholdRule', 'RangeRule'])
    );

    const fn = Object.values(table.symbols).find((s) => s.canonicalName === 'FUN_140001c5c')!;
    expect(fn.apiCalls).toEqual(
      expect.arrayContaining(['rtti:CompositeAndRule', 'rtti:ThresholdRule', 'rtti:RangeRule'])
    );

    const compactTypes = formatCompactSymbolTable(table, { kind: 'type' });
    expect(compactTypes).toContain('ThresholdRule');
    expect(compactTypes).toContain('CompositeAndRule');
    const compactFn = formatCompactSymbolTable(table, { query: 'ThresholdRule', kind: 'fn' });
    expect(compactFn).toContain('FUN_140001c5c');
    expect(compactFn).toContain('rtti=[CompositeAndRule,ThresholdRule,RangeRule]');
  });
});
