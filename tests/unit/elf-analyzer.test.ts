import { describe, expect, it } from 'vitest';
import {
  demangleJniSymbol,
  extractPrintableStrings,
  parseNmDynamicSymbols,
  parseReadelfDynamic,
  parseReadelfHeader,
  stripLibPrefixAndExt,
} from '../../src/core/native/elf-analyzer.js';

describe('NativeElfAnalyzer unit tests', () => {
  it('demangles standard and escaped JNI symbol names', () => {
    expect(
      demangleJniSymbol('Java_com_autoreverse_nativejni_NativeBridge_computeChecksum')
    ).toEqual({
      rawSymbol: 'Java_com_autoreverse_nativejni_NativeBridge_computeChecksum',
      javaClass: 'com.autoreverse.nativejni.NativeBridge',
      javaMethod: 'computeChecksum',
      overloadSignature: undefined,
    });

    expect(demangleJniSymbol('Java_com_foo_my_1pkg_My_1Class_do_1work__II')).toEqual({
      rawSymbol: 'Java_com_foo_my_1pkg_My_1Class_do_1work__II',
      javaClass: 'com.foo.my_pkg.My_Class',
      javaMethod: 'do_work',
      overloadSignature: 'II',
    });

    expect(demangleJniSymbol('regular_c_func')).toBeNull();
  });

  it('parses readelf header, dynamic section, and nm dynamic symbols', () => {
    const hdr = parseReadelfHeader(`ELF Header:
  Class:                             ELF64
  Machine:                           Advanced Micro Devices X86-64`);
    expect(hdr).toEqual({
      elfClass: 'ELF64',
      machine: 'Advanced Micro Devices X86-64',
    });

    const dyn = parseReadelfDynamic(`
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [libm.so.6]
 0x000000000000000e (SONAME)             Library soname: [libnativecalc.so]
`);
    expect(dyn).toEqual({
      soname: 'libnativecalc.so',
      neededLibs: ['libc.so.6', 'libm.so.6'],
    });

    const syms = parseNmDynamicSymbols(`
0000000000001120 T Java_com_autoreverse_nativejni_NativeBridge_computeChecksum
0000000000001190 T JNI_OnLoad
0000000000001200 T helper_fn@@VERS_1
`);
    expect(syms).toHaveLength(3);
    expect(syms[0].isJni).toBe(true);
    expect(syms[1].isJni).toBe(true);
    expect(syms[2]).toMatchObject({ name: 'helper_fn', isJni: false });
  });

  it('extracts printable ASCII strings and strips lib prefix/.so suffix', () => {
    const buf = Buffer.from('\0\0hello_world_123\0\x01\x02short\0JNI_checksum_engine\0');
    expect(extractPrintableStrings(buf, 6)).toEqual(['hello_world_123', 'JNI_checksum_engine']);
    expect(stripLibPrefixAndExt('libnativecalc.so')).toBe('nativecalc');
  });
});
