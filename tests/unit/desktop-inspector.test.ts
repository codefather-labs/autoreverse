import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import AdmZip from 'adm-zip';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSafeExtractPath,
  buildAsarBuffer,
  extractAsar,
  inspectAsar,
  isAsarBuffer,
} from '../../src/core/desktop/asar-unpacker.js';
import {
  extractZipSafely,
  unpackDesktopContainer,
} from '../../src/core/desktop/container-unpacker.js';
import {
  inspectDesktopTarget,
  isMachOBuffer,
  parseElfBuffer,
  parseInfoPlist,
  parseMachOBuffer,
  parsePeBuffer,
} from '../../src/core/desktop/inspector.js';

const tmpDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Synthetic Binary Builders (100% deterministic, zero host compiler deps)
// ---------------------------------------------------------------------------

function buildSyntheticPe64(opts: {
  isDll?: boolean;
  isDotNet?: boolean;
  importDll?: string;
  importFuncs?: string[];
  exportDll?: string;
  exportFuncs?: string[];
}): Buffer {
  const buf = Buffer.alloc(0x1000, 0);
  // DOS header
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew = 0x80

  // PE Signature
  buf.write('PE\0\0', 0x80, 'ascii');

  // COFF Header at 0x84 (20 bytes)
  buf.writeUInt16LE(0x8664, 0x84); // Machine = AMD64
  buf.writeUInt16LE(2, 0x86); // NumberOfSections = 2 (.text, .rdata)
  buf.writeUInt32LE(0x65a00000, 0x88); // TimeDateStamp
  buf.writeUInt16LE(0xf0, 0x94); // SizeOfOptionalHeader = 240 (PE32+)
  buf.writeUInt16LE(opts.isDll ? 0x2022 : 0x0022, 0x96); // Characteristics

  // Optional Header PE32+ at 0x98 (240 bytes -> ends at 0x188)
  const opt = 0x98;
  buf.writeUInt16LE(0x020b, opt); // PE32+
  buf.writeUInt32LE(0x1000, opt + 16); // AddressOfEntryPoint
  buf.writeBigUInt64LE(0x140000000n, opt + 24); // ImageBase
  buf.writeUInt16LE(3, opt + 68); // Subsystem = WINDOWS_CUI
  buf.writeUInt32LE(16, opt + 108); // NumberOfRvaAndSizes = 16

  const dataDirBase = opt + 112; // 0x108

  // Section Table at 0x188 (2 sections * 40 bytes)
  // Section 0: .text (VA=0x1000, Raw=0x400, Size=0x200)
  const sec0 = 0x188;
  buf.write('.text', sec0, 'ascii');
  buf.writeUInt32LE(0x200, sec0 + 8);
  buf.writeUInt32LE(0x1000, sec0 + 12);
  buf.writeUInt32LE(0x200, sec0 + 16);
  buf.writeUInt32LE(0x400, sec0 + 20);
  buf.writeUInt32LE(0x60000020, sec0 + 36); // CODE | EXEC | READ

  // Section 1: .rdata (VA=0x2000, Raw=0x600, Size=0x800)
  const sec1 = sec0 + 40;
  buf.write('.rdata', sec1, 'ascii');
  buf.writeUInt32LE(0x800, sec1 + 8);
  buf.writeUInt32LE(0x2000, sec1 + 12);
  buf.writeUInt32LE(0x800, sec1 + 16);
  buf.writeUInt32LE(0x600, sec1 + 20);
  buf.writeUInt32LE(0x40000040, sec1 + 36); // INITIALIZED_DATA | READ

  // Minimal x86_64 code in .text (xor eax, eax; ret)
  buf[0x400] = 0x31;
  buf[0x401] = 0xc0;
  buf[0x402] = 0xc3;

  // Layout inside .rdata (file offset 0x600 == RVA 0x2000)
  const rvaToOff = (rva: number) => 0x600 + (rva - 0x2000);
  let nextRva = 0x2000;
  const allocRva = (size: number) => {
    const cur = nextRva;
    nextRva += Math.ceil(size / 16) * 16;
    return cur;
  };

  // Import Directory (DataDir #1)
  if (opts.importDll && opts.importFuncs && opts.importFuncs.length > 0) {
    const impDescRva = allocRva(40); // 1 descriptor + null terminator
    const iltRva = allocRva((opts.importFuncs.length + 1) * 8);
    const dllNameRva = allocRva(opts.importDll.length + 1);
    buf.write(opts.importDll + '\0', rvaToOff(dllNameRva), 'ascii');

    opts.importFuncs.forEach((fn, idx) => {
      const hintNameRva = allocRva(2 + fn.length + 1);
      buf.writeUInt16LE(idx, rvaToOff(hintNameRva));
      buf.write(fn + '\0', rvaToOff(hintNameRva) + 2, 'ascii');
      buf.writeBigUInt64LE(BigInt(hintNameRva), rvaToOff(iltRva) + idx * 8);
    });

    const descOff = rvaToOff(impDescRva);
    buf.writeUInt32LE(iltRva, descOff); // OriginalFirstThunk
    buf.writeUInt32LE(dllNameRva, descOff + 12); // Name
    buf.writeUInt32LE(iltRva, descOff + 16); // FirstThunk

    buf.writeUInt32LE(impDescRva, dataDirBase + 1 * 8);
    buf.writeUInt32LE(40, dataDirBase + 1 * 8 + 4);
  }

  // Export Directory (DataDir #0)
  if (opts.exportDll && opts.exportFuncs && opts.exportFuncs.length > 0) {
    const expDirRva = allocRva(40);
    const dllNameRva = allocRva(opts.exportDll.length + 1);
    buf.write(opts.exportDll + '\0', rvaToOff(dllNameRva), 'ascii');

    const funcsRva = allocRva(opts.exportFuncs.length * 4);
    const namesRva = allocRva(opts.exportFuncs.length * 4);
    const ordsRva = allocRva(opts.exportFuncs.length * 2);

    opts.exportFuncs.forEach((fn, idx) => {
      const fnNameRva = allocRva(fn.length + 1);
      buf.write(fn + '\0', rvaToOff(fnNameRva), 'ascii');
      buf.writeUInt32LE(0x1000 + idx * 16, rvaToOff(funcsRva) + idx * 4);
      buf.writeUInt32LE(fnNameRva, rvaToOff(namesRva) + idx * 4);
      buf.writeUInt16LE(idx, rvaToOff(ordsRva) + idx * 2);
    });

    const expOff = rvaToOff(expDirRva);
    buf.writeUInt32LE(dllNameRva, expOff + 12);
    buf.writeUInt32LE(1, expOff + 16); // Base
    buf.writeUInt32LE(opts.exportFuncs.length, expOff + 20);
    buf.writeUInt32LE(opts.exportFuncs.length, expOff + 24);
    buf.writeUInt32LE(funcsRva, expOff + 28);
    buf.writeUInt32LE(namesRva, expOff + 32);
    buf.writeUInt32LE(ordsRva, expOff + 36);

    buf.writeUInt32LE(expDirRva, dataDirBase);
    buf.writeUInt32LE(40, dataDirBase + 4);
  }

  // CLR / .NET Runtime Header (DataDir #14)
  if (opts.isDotNet) {
    const clrRva = allocRva(72);
    const clrOff = rvaToOff(clrRva);
    buf.writeUInt32LE(72, clrOff); // cb
    buf.writeUInt16LE(2, clrOff + 4); // MajorRuntimeVersion
    buf.writeUInt16LE(5, clrOff + 6); // MinorRuntimeVersion
    buf.writeUInt32LE(0x00000001, clrOff + 16); // COMIMAGE_FLAGS_ILONLY

    buf.writeUInt32LE(clrRva, dataDirBase + 14 * 8);
    buf.writeUInt32LE(72, dataDirBase + 14 * 8 + 4);
  }

  return buf;
}

function buildSyntheticMachO64(opts: {
  cpuType: number;
  fileType?: number;
  dylibs?: string[];
  withObjC?: boolean;
  withSwift?: boolean;
  withCodeSign?: boolean;
}): Buffer {
  const cmds: Buffer[] = [];

  // LC_SEGMENT_64 (__TEXT + sections)
  const sectNames: string[] = ['__text'];
  if (opts.withObjC) sectNames.push('__objc_methname');
  if (opts.withSwift) sectNames.push('__swift5_types');

  const segCmdSize = 72 + sectNames.length * 80;
  const segBuf = Buffer.alloc(segCmdSize, 0);
  segBuf.writeUInt32LE(0x19, 0); // LC_SEGMENT_64
  segBuf.writeUInt32LE(segCmdSize, 4);
  segBuf.write('__TEXT', 8, 'ascii');
  segBuf.writeUInt32LE(sectNames.length, 64);
  sectNames.forEach((sn, idx) => {
    const off = 72 + idx * 80;
    segBuf.write(sn, off, 'ascii');
    segBuf.write('__TEXT', off + 16, 'ascii');
  });
  cmds.push(segBuf);

  // LC_LOAD_DYLIB commands
  for (const dylib of opts.dylibs ?? ['/usr/lib/libSystem.B.dylib']) {
    const nameBytes = Buffer.from(dylib + '\0', 'utf8');
    const cmdSize = Math.ceil((24 + nameBytes.length) / 8) * 8;
    const dBuf = Buffer.alloc(cmdSize, 0);
    dBuf.writeUInt32LE(0x0c, 0); // LC_LOAD_DYLIB
    dBuf.writeUInt32LE(cmdSize, 4);
    dBuf.writeUInt32LE(24, 8); // lc_str offset
    nameBytes.copy(dBuf, 24);
    cmds.push(dBuf);
  }

  // LC_MAIN
  const mainBuf = Buffer.alloc(24, 0);
  mainBuf.writeUInt32LE(0x80000028, 0);
  mainBuf.writeUInt32LE(24, 4);
  mainBuf.writeBigUInt64LE(0x1200n, 8);
  cmds.push(mainBuf);

  if (opts.withCodeSign) {
    const csBuf = Buffer.alloc(16, 0);
    csBuf.writeUInt32LE(0x1d, 0);
    csBuf.writeUInt32LE(16, 4);
    cmds.push(csBuf);
  }

  const allCmds = Buffer.concat(cmds);
  const header = Buffer.alloc(32, 0);
  header.writeUInt32BE(0xcffaedfe, 0); // MH_MAGIC_64 (LE)
  header.writeUInt32LE(opts.cpuType, 4);
  header.writeUInt32LE(3, 8); // cpusubtype
  header.writeUInt32LE(opts.fileType ?? 2, 12); // MH_EXECUTE
  header.writeUInt32LE(cmds.length, 16);
  header.writeUInt32LE(allCmds.length, 20);
  header.writeUInt32LE(0x00200085, 24);

  return Buffer.concat([header, allCmds]);
}

function buildSyntheticUniversalFat(slices: Array<{ cpuType: number; data: Buffer }>): Buffer {
  const headerSize = 8 + slices.length * 20;
  let offset = Math.ceil(headerSize / 16) * 16;
  const fatHeader = Buffer.alloc(offset, 0);
  fatHeader.writeUInt32BE(0xcafebabe, 0);
  fatHeader.writeUInt32BE(slices.length, 4);

  const chunks: Buffer[] = [fatHeader];
  slices.forEach((s, idx) => {
    const entryOff = 8 + idx * 20;
    fatHeader.writeUInt32BE(s.cpuType >>> 0, entryOff);
    fatHeader.writeUInt32BE(0, entryOff + 4);
    fatHeader.writeUInt32BE(offset, entryOff + 8);
    fatHeader.writeUInt32BE(s.data.length, entryOff + 12);
    fatHeader.writeUInt32BE(12, entryOff + 16);
    chunks.push(s.data);
    offset += s.data.length;
  });

  return Buffer.concat(chunks);
}

function buildSyntheticElf64(opts: {
  eType?: number;
  neededLib?: string;
  soname?: string;
  symbolName?: string;
  includeSymtab?: boolean;
  appImageMagic?: boolean;
}): Buffer {
  const buf = Buffer.alloc(0x800, 0);
  // ELF64 LE header (64 bytes)
  buf[0] = 0x7f;
  buf.write('ELF', 1, 'ascii');
  buf[4] = 2; // ELF64
  buf[5] = 1; // Little-endian
  buf[6] = 1; // EV_CURRENT
  if (opts.appImageMagic) {
    buf[8] = 0x41; // 'A'
    buf[9] = 0x49; // 'I'
    buf[10] = 0x02; // Type 2
  }
  buf.writeUInt16LE(opts.eType ?? 2, 16); // ET_EXEC
  buf.writeUInt16LE(0x3e, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeUInt16LE(64, 52); // e_ehsize

  // Build section string table (.shstrtab) at 0x100
  const shstrOff = 0x100;
  const shstrNames = ['', '.shstrtab', '.dynstr', '.dynamic', '.dynsym'];
  if (opts.includeSymtab) shstrNames.push('.symtab');
  let cursor = shstrOff;
  const nameOffsets: number[] = [];
  for (const name of shstrNames) {
    nameOffsets.push(cursor - shstrOff);
    buf.write(name + '\0', cursor, 'ascii');
    cursor += name.length + 1;
  }
  const shstrSize = cursor - shstrOff;

  // Build .dynstr at 0x180
  const dynstrOff = 0x180;
  let dCursor = dynstrOff + 1; // index 0 is null
  const neededNameIdx = dCursor - dynstrOff;
  const neededLib = opts.neededLib ?? 'libc.so.6';
  buf.write(neededLib + '\0', dCursor, 'ascii');
  dCursor += neededLib.length + 1;

  const sonameIdx = dCursor - dynstrOff;
  const soname = opts.soname ?? '';
  if (soname) {
    buf.write(soname + '\0', dCursor, 'ascii');
    dCursor += soname.length + 1;
  }

  const symNameIdx = dCursor - dynstrOff;
  const symName = opts.symbolName ?? 'calc_sum';
  buf.write(symName + '\0', dCursor, 'ascii');
  dCursor += symName.length + 1;
  const dynstrSize = dCursor - dynstrOff;

  // Build .dynamic at 0x200 (16 bytes per entry)
  const dynamicOff = 0x200;
  let dynPos = dynamicOff;
  buf.writeBigUInt64LE(1n, dynPos); // DT_NEEDED
  buf.writeBigUInt64LE(BigInt(neededNameIdx), dynPos + 8);
  dynPos += 16;
  if (soname) {
    buf.writeBigUInt64LE(14n, dynPos); // DT_SONAME
    buf.writeBigUInt64LE(BigInt(sonameIdx), dynPos + 8);
    dynPos += 16;
  }
  buf.writeBigUInt64LE(0n, dynPos); // DT_NULL
  dynPos += 16;
  const dynamicSize = dynPos - dynamicOff;

  // Build .dynsym at 0x280 (24 bytes per entry: null sym + 1 exported func)
  const dynsymOff = 0x280;
  const sym1 = dynsymOff + 24;
  buf.writeUInt32LE(symNameIdx, sym1); // st_name
  buf[sym1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
  buf.writeUInt16LE(1, sym1 + 6); // st_shndx != 0 (defined)
  const dynsymSize = 48;

  // Section Headers at 0x300 (64 bytes each)
  const shoff = 0x300;
  const shnum = shstrNames.length;
  buf.writeBigUInt64LE(BigInt(shoff), 40);
  buf.writeUInt16LE(64, 58); // e_shentsize
  buf.writeUInt16LE(shnum, 60); // e_shnum
  buf.writeUInt16LE(1, 62); // e_shstrndx = section 1 (.shstrtab)

  const writeSh = (
    idx: number,
    nameOff: number,
    type: number,
    offset: number,
    size: number,
    link = 0,
    entsize = 0
  ) => {
    const off = shoff + idx * 64;
    buf.writeUInt32LE(nameOff, off);
    buf.writeUInt32LE(type, off + 4);
    buf.writeBigUInt64LE(BigInt(offset), off + 24);
    buf.writeBigUInt64LE(BigInt(size), off + 32);
    buf.writeUInt32LE(link, off + 40);
    buf.writeBigUInt64LE(BigInt(entsize), off + 56);
  };

  // 0: SHT_NULL
  writeSh(1, nameOffsets[1], 3, shstrOff, shstrSize); // .shstrtab (SHT_STRTAB)
  writeSh(2, nameOffsets[2], 3, dynstrOff, dynstrSize); // .dynstr (SHT_STRTAB)
  writeSh(3, nameOffsets[3], 6, dynamicOff, dynamicSize, 2, 16); // .dynamic (SHT_DYNAMIC, link=.dynstr)
  writeSh(4, nameOffsets[4], 11, dynsymOff, dynsymSize, 2, 24); // .dynsym (SHT_DYNSYM, link=.dynstr)
  if (opts.includeSymtab) {
    writeSh(5, nameOffsets[5], 2, dynsymOff, dynsymSize, 2, 24); // .symtab
  }

  return buf;
}

function buildArArchive(members: Array<{ name: string; data: Buffer }>): Buffer {
  const parts: Buffer[] = [Buffer.from('!<arch>\n', 'ascii')];
  for (const m of members) {
    const header = Buffer.alloc(60, 0x20); // space-padded
    header.write(m.name.slice(0, 16), 0, 'ascii');
    header.write('0', 16, 'ascii');
    header.write('0', 28, 'ascii');
    header.write('0', 34, 'ascii');
    header.write('100644', 40, 'ascii');
    header.write(String(m.data.length), 48, 'ascii');
    header.write('`\n', 58, 'ascii');
    parts.push(header, m.data);
    if (m.data.length % 2 === 1) {
      parts.push(Buffer.from('\n', 'ascii'));
    }
  }
  return Buffer.concat(parts);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('Desktop Binary Inspector & Container Unpacker (Task 14)', () => {
  it('parses Windows PE64 imports, exports, sections, and .NET CLR DataDirectory #14', async () => {
    const dir = await makeTempDir('ar-pe-');

    const peExe = buildSyntheticPe64({
      isDll: false,
      importDll: 'KERNEL32.dll',
      importFuncs: ['ExitProcess', 'WriteFile'],
      exportDll: 'demo.exe',
      exportFuncs: ['add_numbers', 'mul_numbers'],
    });
    const exePath = path.join(dir, 'demo.exe');
    await fs.writeFile(exePath, peExe);

    const parsed = parsePeBuffer(peExe);
    expect(parsed.isPePlus).toBe(true);
    expect(parsed.architecture).toBe('x86_64');
    expect(parsed.subsystem).toBe('WINDOWS_CUI');
    expect(parsed.isDll).toBe(false);
    expect(parsed.isDotNet).toBe(false);
    expect(parsed.sections.map((s) => s.name)).toEqual(['.text', '.rdata']);
    expect(parsed.imports).toEqual([
      { dllName: 'KERNEL32.dll', functions: ['ExitProcess', 'WriteFile'] },
    ]);
    expect(parsed.exports.map((e) => e.name)).toEqual(['add_numbers', 'mul_numbers']);

    const report = await inspectDesktopTarget(exePath);
    expect(report.platform).toBe('windows');
    expect(report.format).toBe('pe-exe');
    expect(report.isDotNet).toBe(false);
    expect(report.architectures).toEqual(['x86_64']);

    // .NET managed PE assembly
    const dotnetPe = buildSyntheticPe64({
      isDll: true,
      isDotNet: true,
      importDll: 'mscoree.dll',
      importFuncs: ['_CorDllMain'],
    });
    const dotnetPath = path.join(dir, 'ManagedLib.dll');
    await fs.writeFile(dotnetPath, dotnetPe);
    const dotnetReport = await inspectDesktopTarget(dotnetPath);
    expect(dotnetReport.platform).toBe('windows');
    expect(dotnetReport.format).toBe('dotnet-pe');
    expect(dotnetReport.isDotNet).toBe(true);
    expect(dotnetReport.pe?.clrRuntimeVersion).toBe('2.5');
  });

  it('parses macOS Mach-O 64, Universal Fat (x86_64 + arm64), and rejects Java .class false positive', async () => {
    const dir = await makeTempDir('ar-macho-');

    const x64Slice = buildSyntheticMachO64({
      cpuType: 0x01000007,
      dylibs: ['/usr/lib/libSystem.B.dylib', '@rpath/Electron Framework.framework/Electron Framework'],
      withObjC: true,
      withSwift: true,
      withCodeSign: true,
    });
    const arm64Slice = buildSyntheticMachO64({
      cpuType: 0x0100000c,
      dylibs: ['/usr/lib/libSystem.B.dylib'],
    });

    const singleParsed = parseMachOBuffer(x64Slice);
    expect(singleParsed.isUniversalFat).toBe(false);
    expect(singleParsed.architectures).toEqual(['x86_64']);
    expect(singleParsed.slices[0].hasObjC).toBe(true);
    expect(singleParsed.slices[0].hasSwift).toBe(true);
    expect(singleParsed.slices[0].hasCodeSignature).toBe(true);
    expect(singleParsed.slices[0].linkedDylibs).toContain('/usr/lib/libSystem.B.dylib');
    expect(singleParsed.slices[0].entryOffset).toBe('0x1200');

    const fatBuf = buildSyntheticUniversalFat([
      { cpuType: 0x01000007, data: x64Slice },
      { cpuType: 0x0100000c, data: arm64Slice },
    ]);
    const fatPath = path.join(dir, 'UniversalTool');
    await fs.writeFile(fatPath, fatBuf);

    const fatReport = await inspectDesktopTarget(fatPath);
    expect(fatReport.platform).toBe('macos');
    expect(fatReport.format).toBe('macho-fat');
    expect(fatReport.architectures).toEqual(['x86_64', 'arm64']);
    expect(fatReport.macho?.isUniversalFat).toBe(true);
    expect(fatReport.macho?.slices).toHaveLength(2);

    // Ensure Java .class (0xCAFEBABE + minor=0, major=52) is NOT treated as Mach-O Fat
    const javaClassBuf = Buffer.alloc(64, 0);
    javaClassBuf.writeUInt32BE(0xcafebabe, 0);
    javaClassBuf.writeUInt16BE(0, 4); // minor
    javaClassBuf.writeUInt16BE(52, 6); // major = Java 8
    expect(isMachOBuffer(javaClassBuf)).toBe(false);
  });

  it('parses Linux ELF64 (DT_NEEDED, DT_SONAME, exported symbols, stripped check) and AppImage', async () => {
    const dir = await makeTempDir('ar-elf-');

    const elfStripped = buildSyntheticElf64({
      eType: 3, // ET_DYN
      neededLib: 'libc.so.6',
      soname: 'libcalc.so.1',
      symbolName: 'compute_hash',
      includeSymtab: false,
    });
    const soPath = path.join(dir, 'libcalc.so');
    await fs.writeFile(soPath, elfStripped);

    const elfInfo = parseElfBuffer(elfStripped, 'libcalc.so');
    expect(elfInfo.elfClass).toBe('ELF64');
    expect(elfInfo.architecture).toBe('x86_64');
    expect(elfInfo.neededLibs).toEqual(['libc.so.6']);
    expect(elfInfo.soname).toBe('libcalc.so.1');
    expect(elfInfo.exportedSymbols).toContain('compute_hash');
    expect(elfInfo.isStripped).toBe(true);

    const soReport = await inspectDesktopTarget(soPath);
    expect(soReport.platform).toBe('linux');
    expect(soReport.format).toBe('elf-so');

    const appImageBuf = buildSyntheticElf64({ appImageMagic: true, includeSymtab: true });
    const appImgPath = path.join(dir, 'Demo-x86_64.AppImage');
    await fs.writeFile(appImgPath, appImageBuf);
    const appImgReport = await inspectDesktopTarget(appImgPath);
    expect(appImgReport.platform).toBe('linux');
    expect(appImgReport.format).toBe('appimage');
    expect(appImgReport.elf?.isAppImage).toBe(true);
    expect(appImgReport.elf?.isStripped).toBe(false);
  });

  it('packs, inspects, and extracts Electron .asar archives and blocks path traversal', async () => {
    const dir = await makeTempDir('ar-asar-');
    const asarBuf = buildAsarBuffer([
      {
        relativePath: 'package.json',
        content: JSON.stringify({ name: 'demo-electron-app', version: '1.2.3', main: 'src/main.js' }),
      },
      {
        relativePath: 'src/main.js',
        content: 'const msg = "\\x48\\x65\\x6c\\x6c\\x6f"; console.log(msg);',
      },
    ]);

    expect(isAsarBuffer(asarBuf)).toBe(true);
    const asarPath = path.join(dir, 'app.asar');
    await fs.writeFile(asarPath, asarBuf);

    const inspected = await inspectAsar(asarPath);
    expect(inspected.totalFiles).toBe(2);
    expect(inspected.jsFilesCount).toBe(1);
    expect(inspected.packageJson?.name).toBe('demo-electron-app');
    expect(inspected.packageJson?.main).toBe('src/main.js');

    const targetReport = await inspectDesktopTarget(asarPath);
    expect(targetReport.platform).toBe('electron');
    expect(targetReport.format).toBe('asar');
    expect(targetReport.isElectron).toBe(true);

    const outDir = path.join(dir, 'extracted');
    const extracted = await extractAsar(asarPath, outDir);
    expect(extracted.extractedFiles.sort()).toEqual(['package.json', 'src/main.js']);
    const mainContent = await fs.readFile(path.join(outDir, 'src/main.js'), 'utf8');
    expect(mainContent).toContain('\\x48\\x65');

    // Path traversal rejection in assertSafeExtractPath and extractAsar
    expect(() => assertSafeExtractPath(outDir, '../escaped.txt')).toThrow(/path traversal/i);
    expect(() => assertSafeExtractPath(outDir, '/etc/passwd')).toThrow(/absolute path/i);

    const maliciousAsar = buildAsarBuffer(
      [{ relativePath: '../evil.js', content: 'pwn()' }],
      { allowUnsafePathsForTest: true }
    );
    const evilPath = path.join(dir, 'evil.asar');
    await fs.writeFile(evilPath, maliciousAsar);
    await expect(extractAsar(evilPath, path.join(dir, 'evil-out'))).rejects.toThrow(/path traversal/i);
  });

  it('inspects and unpacks macOS .app bundles (.app dir and .app.zip) with Info.plist and embedded app.asar', async () => {
    const dir = await makeTempDir('ar-macos-app-');
    const appDir = path.join(dir, 'DemoStudio.app');
    await fs.mkdir(path.join(appDir, 'Contents', 'MacOS'), { recursive: true });
    await fs.mkdir(path.join(appDir, 'Contents', 'Resources'), { recursive: true });
    await fs.mkdir(path.join(appDir, 'Contents', 'Frameworks'), { recursive: true });

    const plistXml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>dev.codefather.demostudio</string>
  <key>CFBundleName</key>
  <string>DemoStudio</string>
  <key>CFBundleExecutable</key>
  <string>DemoStudio</string>
  <key>CFBundleShortVersionString</key>
  <string>2.0.1</string>
</dict>
</plist>`;
    await fs.writeFile(path.join(appDir, 'Contents', 'Info.plist'), plistXml, 'utf8');
    expect(parseInfoPlist(Buffer.from(plistXml)).bundleIdentifier).toBe('dev.codefather.demostudio');

    const machoBin = buildSyntheticMachO64({ cpuType: 0x0100000c, withObjC: true });
    await fs.writeFile(path.join(appDir, 'Contents', 'MacOS', 'DemoStudio'), machoBin);

    const asarBuf = buildAsarBuffer([
      { relativePath: 'package.json', content: '{"name":"demostudio","main":"index.js"}' },
      { relativePath: 'index.js', content: 'module.exports = 42;' },
    ]);
    await fs.writeFile(path.join(appDir, 'Contents', 'Resources', 'app.asar'), asarBuf);

    const appReport = await inspectDesktopTarget(appDir);
    expect(appReport.platform).toBe('macos');
    expect(appReport.format).toBe('macos-app');
    expect(appReport.isElectron).toBe(true);
    expect(appReport.macosApp?.plist?.bundleIdentifier).toBe('dev.codefather.demostudio');
    expect(appReport.architectures).toEqual(['arm64']);

    const unpackOut = path.join(dir, 'unpack-app');
    const unpacked = await unpackDesktopContainer(appDir, unpackOut);
    expect(unpacked.nativeBinaries).toHaveLength(1);
    expect(unpacked.nativeBinaries[0].platform).toBe('macos');
    expect(unpacked.asarExtractions).toHaveLength(1);
    expect(await fs.readFile(path.join(unpacked.electronSourceDir!, 'index.js'), 'utf8')).toBe(
      'module.exports = 42;'
    );

    // Also test .app.zip safe unpacking & ZIP traversal guard
    const zip = new AdmZip();
    zip.addLocalFolder(appDir, 'DemoStudio.app');
    const appZipPath = path.join(dir, 'DemoStudio.app.zip');
    zip.writeZip(appZipPath);

    const zipReport = await inspectDesktopTarget(appZipPath);
    expect(zipReport.platform).toBe('macos');
    expect(zipReport.format).toBe('macos-app');
    expect(zipReport.isElectron).toBe(true);

    const zipUnpacked = await unpackDesktopContainer(appZipPath, path.join(dir, 'unpack-zip'));
    expect(zipUnpacked.nativeBinaries.length).toBeGreaterThanOrEqual(1);
    expect(zipUnpacked.asarExtractions).toHaveLength(1);

    // Malicious zip traversal rejection (patch raw ZIP filename bytes to bypass AdmZip.addFile sanitization)
    const evilZip = new AdmZip();
    evilZip.addFile('aa/bb/escape.txt', Buffer.from('nope'));
    const evilZipBuf = evilZip.toBuffer();
    // Replace all occurrences of "aa/bb/escape.txt" with "../../escape.txt" (same byte length = 16)
    const needle = Buffer.from('aa/bb/escape.txt', 'ascii');
    const replacement = Buffer.from('../../escape.txt', 'ascii');
    let idx = evilZipBuf.indexOf(needle);
    while (idx !== -1) {
      replacement.copy(evilZipBuf, idx);
      idx = evilZipBuf.indexOf(needle, idx + needle.length);
    }
    const evilZipPath = path.join(dir, 'evil.zip');
    await fs.writeFile(evilZipPath, evilZipBuf);
    await expect(extractZipSafely(evilZipPath, path.join(dir, 'evil-zip-out'))).rejects.toThrow(
      /path traversal/i
    );
  });

  it('inspects and unpacks a Linux .deb package containing an ELF binary', async () => {
    const dir = await makeTempDir('ar-deb-');
    const payloadRoot = path.join(dir, 'payload');
    await fs.mkdir(path.join(payloadRoot, 'usr', 'bin'), { recursive: true });
    await fs.writeFile(
      path.join(payloadRoot, 'usr', 'bin', 'sample-cli'),
      buildSyntheticElf64({ symbolName: 'main_entry' })
    );

    const dataTarPath = path.join(dir, 'data.tar.gz');
    execFileSync('tar', ['-czf', dataTarPath, '-C', payloadRoot, '.']);
    const dataTarBuf = await fs.readFile(dataTarPath);

    const debBuf = buildArArchive([
      { name: 'debian-binary', data: Buffer.from('2.0\n') },
      { name: 'data.tar.gz', data: dataTarBuf },
    ]);
    const debPath = path.join(dir, 'sample-cli_1.0_amd64.deb');
    await fs.writeFile(debPath, debBuf);

    const debReport = await inspectDesktopTarget(debPath);
    expect(debReport.platform).toBe('linux');
    expect(debReport.format).toBe('deb');
    expect(debReport.deb?.hasDataArchive).toBe(true);

    const unpacked = await unpackDesktopContainer(debPath, path.join(dir, 'deb-out'));
    expect(unpacked.nativeBinaries).toHaveLength(1);
    expect(unpacked.nativeBinaries[0].fileName).toBe('sample-cli');
    expect(unpacked.nativeBinaries[0].platform).toBe('linux');
  });

  it('emits structured desktop:inspect callback when callbackUrl is provided', async () => {
    const dir = await makeTempDir('ar-cb-');
    const received: Array<{ label: string; text: string }> = [];

    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const parsed = JSON.parse(body);
        received.push({ label: parsed.label, text: parsed.text });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    try {
      const pePath = path.join(dir, 'cb-test.exe');
      await fs.writeFile(pePath, buildSyntheticPe64({ importDll: 'USER32.dll', importFuncs: ['MessageBoxW'] }));

      await inspectDesktopTarget(pePath, {
        callbackUrl: `http://127.0.0.1:${port}/callback`,
      });

      expect(received).toHaveLength(1);
      expect(received[0].label).toBe('desktop:inspect');
      const payload = JSON.parse(received[0].text);
      expect(payload.stage).toBe('desktop_inspect');
      expect(payload.platform).toBe('windows');
      expect(payload.format).toBe('pe-exe');
    } finally {
      server.close();
    }
  });
});
