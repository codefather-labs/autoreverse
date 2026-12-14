import { describe, expect, it } from 'vitest';
import {
  buildGhidraHeadlessArgs,
  generateCMakeLists,
  selectPreferredAbiLibraries,
} from '../../src/core/native/ghidra-runner.js';

describe('GhidraRunner unit tests', () => {
  it('selects one preferred ABI per shared library', () => {
    const selected = selectPreferredAbiLibraries([
      '/jni/armeabi-v7a/libcalc.so',
      '/jni/x86_64/libcalc.so',
      '/jni/arm64-v8a/libcalc.so',
      '/jni/arm64-v8a/libextra.so',
    ]);
    expect(selected).toEqual(['/jni/arm64-v8a/libextra.so', '/jni/x86_64/libcalc.so']);
  });

  it('builds deterministic analyzeHeadless CLI args with -deleteProject', () => {
    const args = buildGhidraHeadlessArgs({
      projectDir: '/tmp/proj',
      projectName: 'ar_calc',
      soPath: '/in/libcalc.so',
      scriptDir: '/scripts/ghidra',
      outputCPath: '/out/libcalc.c',
      outputMetaJsonPath: '/out/libcalc.json',
    });
    expect(args).toEqual([
      '/tmp/proj',
      'ar_calc',
      '-import',
      '/in/libcalc.so',
      '-overwrite',
      '-scriptPath',
      '/scripts/ghidra',
      '-postScript',
      'ExportDecompiledC.java',
      '/out/libcalc.c',
      '/out/libcalc.json',
      '-deleteProject',
    ]);
  });

  it('generates valid CMakeLists.txt for recovered C libraries', () => {
    const cmake = generateCMakeLists([
      { libName: 'nativecalc', cFileName: 'libnativecalc.c' },
    ]);
    expect(cmake).toContain('cmake_minimum_required(VERSION 3.22.1)');
    expect(cmake).toContain('add_library(nativecalc SHARED libnativecalc.c)');
  });
});
