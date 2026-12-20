import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { extractPrintableStrings } from '../native/elf-analyzer.js';
import { inspectAsar, isAsarBuffer, type AsarInspectionResult } from './asar-unpacker.js';

export type TargetPlatform = 'android' | 'linux' | 'windows' | 'macos' | 'electron';

export type TargetFormat =
  | 'apk'
  | 'elf-exe'
  | 'elf-so'
  | 'deb'
  | 'appimage'
  | 'pe-exe'
  | 'pe-dll'
  | 'dotnet-pe'
  | 'macho'
  | 'macho-fat'
  | 'macos-app'
  | 'macos-dylib'
  | 'asar'
  | 'zip-bundle'
  | 'directory'
  | 'unknown';

export interface PeSectionInfo {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawOffset: number;
  characteristics: number;
  isExecutable: boolean;
  isWritable: boolean;
}

export interface PeImportDll {
  dllName: string;
  functions: string[];
}

export interface PeExportEntry {
  name: string;
  ordinal: number;
  rva: number;
}

export interface PeInspectionInfo {
  isPePlus: boolean;
  architecture: string;
  subsystem: string;
  isDll: boolean;
  entryPointRva: number;
  imageBase: string;
  timestamp: number;
  sections: PeSectionInfo[];
  imports: PeImportDll[];
  exports: PeExportEntry[];
  exportDllName?: string;
  isDotNet: boolean;
  clrRuntimeVersion?: string;
  clrFlags?: number;
}

export interface MachOSliceInfo {
  is64Bit: boolean;
  isLittleEndian: boolean;
  architecture: string;
  fileType: string;
  offset: number;
  size: number;
  segments: string[];
  sections: string[];
  linkedDylibs: string[];
  installName?: string;
  hasObjC: boolean;
  hasSwift: boolean;
  hasCodeSignature: boolean;
  entryOffset?: string;
}

export interface MachOInspectionInfo {
  isUniversalFat: boolean;
  architectures: string[];
  slices: MachOSliceInfo[];
}

export interface MacOsPlistInfo {
  bundleIdentifier?: string;
  bundleName?: string;
  displayName?: string;
  executable?: string;
  shortVersion?: string;
  bundleVersion?: string;
  minimumSystemVersion?: string;
  isBinaryPlist: boolean;
  rawKeys: Record<string, string>;
}

export interface MacOsAppInfo {
  bundlePath: string;
  plist?: MacOsPlistInfo;
  mainExecutablePath?: string;
  mainBinary?: MachOInspectionInfo;
  frameworks: string[];
  asarPath?: string;
  isElectronApp: boolean;
}

export interface ElfInspectionInfo {
  elfClass: 'ELF32' | 'ELF64';
  endianness: 'little' | 'big';
  type: 'ET_REL' | 'ET_EXEC' | 'ET_DYN' | 'ET_CORE' | 'UNKNOWN';
  architecture: string;
  sections: string[];
  neededLibs: string[];
  soname?: string;
  exportedSymbols: string[];
  isStripped: boolean;
  isAppImage: boolean;
}

export interface DebPackageInfo {
  members: string[];
  hasControlArchive: boolean;
  hasDataArchive: boolean;
  dataArchiveName?: string;
  controlArchiveName?: string;
}

export interface DesktopInspectionReport {
  targetPath: string;
  fileName: string;
  displayName: string;
  platform: TargetPlatform;
  format: TargetFormat;
  isDirectory: boolean;
  sizeBytes: number;
  sha256: string;
  architectures: string[];
  isElectron: boolean;
  isDotNet: boolean;
  hasNativeBinaries: boolean;
  pe?: PeInspectionInfo;
  macho?: MachOInspectionInfo;
  macosApp?: MacOsAppInfo;
  elf?: ElfInspectionInfo;
  deb?: DebPackageInfo;
  asar?: AsarInspectionResult;
  embeddedAsarPaths: string[];
  discoveredBinaries: string[];
  sampleStrings: string[];
  warnings: string[];
}

export interface InspectDesktopOptions {
  callbackUrl?: string;
}

function readCString(buf: Buffer, offset: number, maxLen = 512): string {
  if (offset < 0 || offset >= buf.length) return '';
  const endLimit = Math.min(buf.length, offset + maxLen);
  let end = offset;
  while (end < endLimit && buf[end] !== 0) {
    end += 1;
  }
  return buf.subarray(offset, end).toString('utf8');
}

function readNullPaddedAscii(buf: Buffer, offset: number, len: number): string {
  if (offset < 0 || offset + len > buf.length) return '';
  let end = offset;
  const limit = offset + len;
  while (end < limit && buf[end] !== 0) {
    end += 1;
  }
  return buf.subarray(offset, end).toString('ascii');
}

async function computeFileSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = fsSync.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

async function computeDirectoryFingerprint(dirPath: string): Promise<{ sha256: string; sizeBytes: number }> {
  const hash = createHash('sha256');
  let sizeBytes = 0;
  let count = 0;

  async function walk(current: string, depth: number): Promise<void> {
    if (depth > 4 || count > 400) return;
    const entries = await fs.readdir(current, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      const rel = path.relative(dirPath, full).replace(/\\/g, '/');
      count += 1;
      if (entry.isDirectory()) {
        hash.update(`d:${rel}\n`);
        await walk(full, depth + 1);
      } else if (entry.isFile()) {
        const stat = await fs.stat(full);
        sizeBytes += stat.size;
        hash.update(`f:${rel}:${stat.size}\n`);
      }
    }
  }

  await walk(dirPath, 0);
  return { sha256: hash.digest('hex'), sizeBytes };
}

// ---------------------------------------------------------------------------
// 1. Windows PE32 / PE32+ / .NET Parser (Pure TypeScript)
// ---------------------------------------------------------------------------

function mapPeMachine(machine: number): string {
  switch (machine) {
    case 0x014c:
      return 'x86';
    case 0x8664:
      return 'x86_64';
    case 0xaa64:
      return 'arm64';
    case 0x01c0:
    case 0x01c4:
      return 'arm';
    case 0x0200:
      return 'ia64';
    default:
      return `unknown(0x${machine.toString(16)})`;
  }
}

function mapPeSubsystem(subsystem: number): string {
  switch (subsystem) {
    case 1:
      return 'NATIVE';
    case 2:
      return 'WINDOWS_GUI';
    case 3:
      return 'WINDOWS_CUI';
    case 5:
      return 'OS2_CUI';
    case 7:
      return 'POSIX_CUI';
    case 9:
      return 'WINDOWS_CE_GUI';
    case 10:
      return 'EFI_APPLICATION';
    case 14:
      return 'XBOX';
    default:
      return `SUBSYSTEM_${subsystem}`;
  }
}

function rvaToFileOffset(rva: number, sections: PeSectionInfo[]): number | null {
  if (rva === 0) return null;
  for (const sec of sections) {
    const span = Math.max(sec.virtualSize, sec.rawSize);
    if (rva >= sec.virtualAddress && rva < sec.virtualAddress + span) {
      const delta = rva - sec.virtualAddress;
      if (delta < sec.rawSize) {
        return sec.rawOffset + delta;
      }
      return null;
    }
  }
  const minVa = sections.reduce((min, s) => Math.min(min, s.virtualAddress), Number.MAX_SAFE_INTEGER);
  if (rva < minVa) {
    return rva;
  }
  return null;
}

export function isPeBuffer(buf: Buffer): boolean {
  if (buf.length < 0x40) return false;
  if (buf[0] !== 0x4d || buf[1] !== 0x5a) return false; // "MZ"
  const peOffset = buf.readUInt32LE(0x3c);
  if (peOffset < 0x40 || peOffset + 24 > buf.length) return false;
  return (
    buf[peOffset] === 0x50 &&
    buf[peOffset + 1] === 0x45 &&
    buf[peOffset + 2] === 0x00 &&
    buf[peOffset + 3] === 0x00
  );
}

export function parsePeBuffer(buf: Buffer): PeInspectionInfo {
  if (!isPeBuffer(buf)) {
    throw new Error('Buffer is not a valid Windows PE32/PE32+ binary');
  }

  const peOffset = buf.readUInt32LE(0x3c);
  const coffOff = peOffset + 4;
  const machine = buf.readUInt16LE(coffOff);
  const numSections = buf.readUInt16LE(coffOff + 2);
  const timestamp = buf.readUInt32LE(coffOff + 4);
  const sizeOfOptionalHeader = buf.readUInt16LE(coffOff + 16);
  const characteristics = buf.readUInt16LE(coffOff + 18);
  const isDll = (characteristics & 0x2000) !== 0;

  const optOff = coffOff + 20;
  if (optOff + 2 > buf.length) {
    throw new Error('Truncated PE optional header');
  }

  const optMagic = buf.readUInt16LE(optOff);
  const isPePlus = optMagic === 0x020b;
  if (optMagic !== 0x010b && optMagic !== 0x020b) {
    throw new Error(`Unsupported PE optional header magic: 0x${optMagic.toString(16)}`);
  }

  const entryPointRva = optOff + 20 <= buf.length ? buf.readUInt32LE(optOff + 16) : 0;
  let imageBase = '0x0';
  if (isPePlus && optOff + 32 <= buf.length) {
    imageBase = `0x${buf.readBigUInt64LE(optOff + 24).toString(16)}`;
  } else if (!isPePlus && optOff + 32 <= buf.length) {
    imageBase = `0x${buf.readUInt32LE(optOff + 28).toString(16)}`;
  }

  const subsystemVal = optOff + 70 <= buf.length ? buf.readUInt16LE(optOff + 68) : 0;
  const numRvaOff = isPePlus ? optOff + 108 : optOff + 92;
  const dataDirOff = isPePlus ? optOff + 112 : optOff + 96;
  const numRvaAndSizes =
    numRvaOff + 4 <= buf.length ? Math.min(buf.readUInt32LE(numRvaOff), 16) : 0;

  const getDataDir = (index: number): { rva: number; size: number } => {
    if (index >= numRvaAndSizes) return { rva: 0, size: 0 };
    const off = dataDirOff + index * 8;
    if (off + 8 > buf.length) return { rva: 0, size: 0 };
    return {
      rva: buf.readUInt32LE(off),
      size: buf.readUInt32LE(off + 4),
    };
  };

  // Sections
  const sections: PeSectionInfo[] = [];
  const secTableOff = optOff + sizeOfOptionalHeader;
  const safeNumSections = Math.min(numSections, 128);
  for (let i = 0; i < safeNumSections; i++) {
    const off = secTableOff + i * 40;
    if (off + 40 > buf.length) break;
    const secChars = buf.readUInt32LE(off + 36);
    sections.push({
      name: readNullPaddedAscii(buf, off, 8),
      virtualSize: buf.readUInt32LE(off + 8),
      virtualAddress: buf.readUInt32LE(off + 12),
      rawSize: buf.readUInt32LE(off + 16),
      rawOffset: buf.readUInt32LE(off + 20),
      characteristics: secChars,
      isExecutable: (secChars & 0x20000000) !== 0,
      isWritable: (secChars & 0x80000000) !== 0,
    });
  }

  // Export Directory (DataDirectory #0)
  const exports: PeExportEntry[] = [];
  let exportDllName: string | undefined;
  const exportDir = getDataDir(0);
  if (exportDir.rva > 0) {
    const expOff = rvaToFileOffset(exportDir.rva, sections);
    if (expOff !== null && expOff + 40 <= buf.length) {
      const nameRva = buf.readUInt32LE(expOff + 12);
      const ordinalBase = buf.readUInt32LE(expOff + 16);
      const numberOfFunctions = Math.min(buf.readUInt32LE(expOff + 20), 4096);
      const numberOfNames = Math.min(buf.readUInt32LE(expOff + 24), 4096);
      const addrFuncsRva = buf.readUInt32LE(expOff + 28);
      const addrNamesRva = buf.readUInt32LE(expOff + 32);
      const addrOrdsRva = buf.readUInt32LE(expOff + 36);

      const nameFileOff = rvaToFileOffset(nameRva, sections);
      if (nameFileOff !== null) {
        const parsedName = readCString(buf, nameFileOff);
        if (parsedName) exportDllName = parsedName;
      }

      const funcsOff = rvaToFileOffset(addrFuncsRva, sections);
      const namesOff = rvaToFileOffset(addrNamesRva, sections);
      const ordsOff = rvaToFileOffset(addrOrdsRva, sections);

      if (namesOff !== null && ordsOff !== null) {
        for (let i = 0; i < numberOfNames; i++) {
          if (namesOff + (i + 1) * 4 > buf.length || ordsOff + (i + 1) * 2 > buf.length) break;
          const fnNameRva = buf.readUInt32LE(namesOff + i * 4);
          const ordIndex = buf.readUInt16LE(ordsOff + i * 2);
          const fnNameOff = rvaToFileOffset(fnNameRva, sections);
          const fnName = fnNameOff !== null ? readCString(buf, fnNameOff) : `ord_${ordinalBase + ordIndex}`;
          let fnRva = 0;
          if (funcsOff !== null && ordIndex < numberOfFunctions && funcsOff + (ordIndex + 1) * 4 <= buf.length) {
            fnRva = buf.readUInt32LE(funcsOff + ordIndex * 4);
          }
          exports.push({
            name: fnName,
            ordinal: ordinalBase + ordIndex,
            rva: fnRva,
          });
        }
      }
    }
  }

  // Import Directory (DataDirectory #1)
  const imports: PeImportDll[] = [];
  const importDir = getDataDir(1);
  if (importDir.rva > 0) {
    const impOff = rvaToFileOffset(importDir.rva, sections);
    if (impOff !== null) {
      for (let i = 0; i < 256; i++) {
        const descOff = impOff + i * 20;
        if (descOff + 20 > buf.length) break;
        const originalFirstThunk = buf.readUInt32LE(descOff);
        const nameRva = buf.readUInt32LE(descOff + 12);
        const firstThunk = buf.readUInt32LE(descOff + 16);

        if (originalFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;

        const dllNameOff = rvaToFileOffset(nameRva, sections);
        const dllName = dllNameOff !== null ? readCString(buf, dllNameOff) : '';
        if (!dllName) continue;

        const functions: string[] = [];
        const thunkRva = originalFirstThunk !== 0 ? originalFirstThunk : firstThunk;
        const thunkOff = rvaToFileOffset(thunkRva, sections);

        if (thunkOff !== null) {
          const entrySize = isPePlus ? 8 : 4;
          for (let j = 0; j < 2048; j++) {
            const cur = thunkOff + j * entrySize;
            if (cur + entrySize > buf.length) break;
            if (isPePlus) {
              const val = buf.readBigUInt64LE(cur);
              if (val === 0n) break;
              if ((val & 0x8000000000000000n) !== 0n) {
                functions.push(`Ordinal#${Number(val & 0xffffn)}`);
              } else {
                const hintNameOff = rvaToFileOffset(Number(val & 0xffffffffn), sections);
                if (hintNameOff !== null && hintNameOff + 2 < buf.length) {
                  const fn = readCString(buf, hintNameOff + 2);
                  if (fn) functions.push(fn);
                }
              }
            } else {
              const val = buf.readUInt32LE(cur);
              if (val === 0) break;
              if ((val & 0x80000000) !== 0) {
                functions.push(`Ordinal#${val & 0xffff}`);
              } else {
                const hintNameOff = rvaToFileOffset(val, sections);
                if (hintNameOff !== null && hintNameOff + 2 < buf.length) {
                  const fn = readCString(buf, hintNameOff + 2);
                  if (fn) functions.push(fn);
                }
              }
            }
          }
        }

        imports.push({ dllName, functions });
      }
    }
  }

  // CLR / .NET Runtime Header (DataDirectory #14)
  const clrDir = getDataDir(14);
  const isDotNet = clrDir.rva > 0 && clrDir.size > 0;
  let clrRuntimeVersion: string | undefined;
  let clrFlags: number | undefined;
  if (isDotNet) {
    const clrOff = rvaToFileOffset(clrDir.rva, sections);
    if (clrOff !== null && clrOff + 20 <= buf.length) {
      const major = buf.readUInt16LE(clrOff + 4);
      const minor = buf.readUInt16LE(clrOff + 6);
      clrRuntimeVersion = `${major}.${minor}`;
      clrFlags = buf.readUInt32LE(clrOff + 16);
    }
  }

  return {
    isPePlus,
    architecture: mapPeMachine(machine),
    subsystem: mapPeSubsystem(subsystemVal),
    isDll,
    entryPointRva,
    imageBase,
    timestamp,
    sections,
    imports,
    exports,
    exportDllName,
    isDotNet,
    clrRuntimeVersion,
    clrFlags,
  };
}

// ---------------------------------------------------------------------------
// 2. macOS Mach-O 32/64 & Universal Fat Parser (Pure TypeScript)
// ---------------------------------------------------------------------------

function mapMachOCpuType(cpuType: number): string {
  switch (cpuType >>> 0) {
    case 0x01000007:
      return 'x86_64';
    case 0x0100000c:
      return 'arm64';
    case 0x0200000c:
      return 'arm64_32';
    case 0x00000007:
      return 'i386';
    case 0x0000000c:
      return 'arm';
    case 0x00000012:
      return 'ppc';
    case 0x01000012:
      return 'ppc64';
    default:
      return `cpu(0x${(cpuType >>> 0).toString(16)})`;
  }
}

function mapMachOFileType(fileType: number): string {
  switch (fileType) {
    case 1:
      return 'MH_OBJECT';
    case 2:
      return 'MH_EXECUTE';
    case 6:
      return 'MH_DYLIB';
    case 7:
      return 'MH_DYLINKER';
    case 8:
      return 'MH_BUNDLE';
    case 9:
      return 'MH_DYLIB_STUB';
    case 10:
      return 'MH_DSYM';
    default:
      return `MH_TYPE_${fileType}`;
  }
}

export function isMachOBuffer(buf: Buffer): boolean {
  if (buf.length < 28) return false;
  const magicBE = buf.readUInt32BE(0);
  if (
    magicBE === 0xfeedface ||
    magicBE === 0xcefaedfe ||
    magicBE === 0xfeedfacf ||
    magicBE === 0xcffaedfe
  ) {
    return true;
  }
  // Universal Fat binary: disambiguate from Java .class (0xCAFEBABE with major version >= 45)
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    const nfat = buf.readUInt32BE(4);
    const entrySize = magicBE === 0xcafebabf ? 32 : 20;
    return nfat >= 1 && nfat <= 32 && 8 + nfat * entrySize <= buf.length;
  }
  return false;
}

function parseSingleMachOSlice(buf: Buffer, sliceOffset: number, sliceSize: number): MachOSliceInfo {
  const slice = buf.subarray(sliceOffset, sliceOffset + sliceSize);
  if (slice.length < 28) {
    throw new Error('Truncated Mach-O slice header');
  }

  const magicBE = slice.readUInt32BE(0);
  let is64Bit = false;
  let isLittleEndian = true;
  if (magicBE === 0xfeedface) {
    is64Bit = false;
    isLittleEndian = false;
  } else if (magicBE === 0xcefaedfe) {
    is64Bit = false;
    isLittleEndian = true;
  } else if (magicBE === 0xfeedfacf) {
    is64Bit = true;
    isLittleEndian = false;
  } else if (magicBE === 0xcffaedfe) {
    is64Bit = true;
    isLittleEndian = true;
  } else {
    throw new Error(`Invalid Mach-O slice magic: 0x${magicBE.toString(16)}`);
  }

  const readU32 = (off: number) => (isLittleEndian ? slice.readUInt32LE(off) : slice.readUInt32BE(off));
  const readU64 = (off: number) => (isLittleEndian ? slice.readBigUInt64LE(off) : slice.readBigUInt64BE(off));

  const cpuType = readU32(4);
  const fileType = readU32(12);
  const ncmds = Math.min(readU32(16), 2048);

  const segments: string[] = [];
  const sections: string[] = [];
  const linkedDylibs: string[] = [];
  let installName: string | undefined;
  let hasObjC = false;
  let hasSwift = false;
  let hasCodeSignature = false;
  let entryOffset: string | undefined;

  let cursor = is64Bit ? 32 : 28;
  for (let i = 0; i < ncmds; i++) {
    if (cursor + 8 > slice.length) break;
    const cmd = readU32(cursor);
    const cmdsize = readU32(cursor + 4);
    if (cmdsize < 8 || cursor + cmdsize > slice.length) break;

    if (cmd === 0x1 && cmdsize >= 56) {
      // LC_SEGMENT (32-bit)
      const segName = readNullPaddedAscii(slice, cursor + 8, 16);
      if (segName) {
        segments.push(segName);
        if (segName === '__OBJC') hasObjC = true;
      }
      const nsects = Math.min(readU32(cursor + 48), 256);
      let sectOff = cursor + 56;
      for (let s = 0; s < nsects; s++) {
        if (sectOff + 68 > cursor + cmdsize) break;
        const sectName = readNullPaddedAscii(slice, sectOff, 16);
        const sectSeg = readNullPaddedAscii(slice, sectOff + 16, 16);
        if (sectName) {
          sections.push(`${sectSeg},${sectName}`);
          if (sectName.startsWith('__objc_')) hasObjC = true;
          if (sectName.startsWith('__swift5_')) hasSwift = true;
        }
        sectOff += 68;
      }
    } else if (cmd === 0x19 && cmdsize >= 72) {
      // LC_SEGMENT_64
      const segName = readNullPaddedAscii(slice, cursor + 8, 16);
      if (segName) {
        segments.push(segName);
        if (segName === '__OBJC') hasObjC = true;
      }
      const nsects = Math.min(readU32(cursor + 64), 256);
      let sectOff = cursor + 72;
      for (let s = 0; s < nsects; s++) {
        if (sectOff + 80 > cursor + cmdsize) break;
        const sectName = readNullPaddedAscii(slice, sectOff, 16);
        const sectSeg = readNullPaddedAscii(slice, sectOff + 16, 16);
        if (sectName) {
          sections.push(`${sectSeg},${sectName}`);
          if (sectName.startsWith('__objc_')) hasObjC = true;
          if (sectName.startsWith('__swift5_')) hasSwift = true;
        }
        sectOff += 80;
      }
    } else if (
      cmd === 0x0c || // LC_LOAD_DYLIB
      cmd === 0x0d || // LC_ID_DYLIB
      cmd === 0x80000018 || // LC_LOAD_WEAK_DYLIB
      cmd === 0x8000001f || // LC_REEXPORT_DYLIB
      cmd === 0x20 // LC_LAZY_LOAD_DYLIB
    ) {
      if (cmdsize >= 16) {
        const strOffset = readU32(cursor + 8);
        if (strOffset < cmdsize) {
          const dylibName = readCString(slice, cursor + strOffset, cmdsize - strOffset);
          if (dylibName) {
            if (cmd === 0x0d) {
              installName = dylibName;
            } else if (!linkedDylibs.includes(dylibName)) {
              linkedDylibs.push(dylibName);
            }
          }
        }
      }
    } else if (cmd === 0x80000028 && cmdsize >= 24) {
      // LC_MAIN
      entryOffset = `0x${readU64(cursor + 8).toString(16)}`;
    } else if (cmd === 0x1d) {
      // LC_CODE_SIGNATURE
      hasCodeSignature = true;
    }

    cursor += cmdsize;
  }

  return {
    is64Bit,
    isLittleEndian,
    architecture: mapMachOCpuType(cpuType),
    fileType: mapMachOFileType(fileType),
    offset: sliceOffset,
    size: sliceSize,
    segments,
    sections,
    linkedDylibs,
    installName,
    hasObjC,
    hasSwift,
    hasCodeSignature,
    entryOffset,
  };
}

export function parseMachOBuffer(buf: Buffer): MachOInspectionInfo {
  if (!isMachOBuffer(buf)) {
    throw new Error('Buffer is not a valid macOS Mach-O or Universal Fat binary');
  }

  const magicBE = buf.readUInt32BE(0);
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    const isFat64 = magicBE === 0xcafebabf;
    const nfat = buf.readUInt32BE(4);
    const entrySize = isFat64 ? 32 : 20;
    const slices: MachOSliceInfo[] = [];

    for (let i = 0; i < nfat; i++) {
      const off = 8 + i * entrySize;
      if (off + entrySize > buf.length) break;
      const sliceOffset = isFat64 ? Number(buf.readBigUInt64BE(off + 8)) : buf.readUInt32BE(off + 8);
      const sliceSize = isFat64 ? Number(buf.readBigUInt64BE(off + 16)) : buf.readUInt32BE(off + 12);
      if (sliceOffset + sliceSize <= buf.length && sliceSize >= 28) {
        slices.push(parseSingleMachOSlice(buf, sliceOffset, sliceSize));
      }
    }

    const architectures = Array.from(new Set(slices.map((s) => s.architecture)));
    return {
      isUniversalFat: true,
      architectures,
      slices,
    };
  }

  const slice = parseSingleMachOSlice(buf, 0, buf.length);
  return {
    isUniversalFat: false,
    architectures: [slice.architecture],
    slices: [slice],
  };
}

/**
 * Parses a macOS XML `Info.plist` string (or detects binary `bplist00` plist).
 */
export function parseInfoPlist(content: Buffer): MacOsPlistInfo {
  if (content.length >= 8 && content.subarray(0, 8).toString('ascii') === 'bplist00') {
    return {
      isBinaryPlist: true,
      rawKeys: {},
    };
  }

  const xml = content.toString('utf8');
  const rawKeys: Record<string, string> = {};
  const pairRegex = /<key>\s*([^<]+?)\s*<\/key>\s*(?:<string>([^<]*)<\/string>|<integer>([^<]*)<\/integer>|<(true|false)\s*\/>)/g;
  for (const match of xml.matchAll(pairRegex)) {
    const key = match[1].trim();
    const val = match[2] ?? match[3] ?? match[4] ?? '';
    if (key && !(key in rawKeys)) {
      rawKeys[key] = val.trim();
    }
  }

  return {
    bundleIdentifier: rawKeys.CFBundleIdentifier,
    bundleName: rawKeys.CFBundleName,
    displayName: rawKeys.CFBundleDisplayName,
    executable: rawKeys.CFBundleExecutable,
    shortVersion: rawKeys.CFBundleShortVersionString,
    bundleVersion: rawKeys.CFBundleVersion,
    minimumSystemVersion: rawKeys.LSMinimumSystemVersion,
    isBinaryPlist: false,
    rawKeys,
  };
}

// ---------------------------------------------------------------------------
// 3. Linux ELF + .deb + AppImage Parser (Pure TypeScript)
// ---------------------------------------------------------------------------

function mapElfMachine(eMachine: number): string {
  switch (eMachine) {
    case 0x03:
      return 'x86';
    case 0x28:
      return 'arm';
    case 0x3e:
      return 'x86_64';
    case 0xb7:
      return 'arm64';
    case 0xf3:
      return 'riscv';
    default:
      return `elf_machine(0x${eMachine.toString(16)})`;
  }
}

function mapElfType(eType: number): ElfInspectionInfo['type'] {
  switch (eType) {
    case 1:
      return 'ET_REL';
    case 2:
      return 'ET_EXEC';
    case 3:
      return 'ET_DYN';
    case 4:
      return 'ET_CORE';
    default:
      return 'UNKNOWN';
  }
}

export function isElfBuffer(buf: Buffer): boolean {
  return buf.length >= 52 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
}

export function parseElfBuffer(buf: Buffer, fileName = ''): ElfInspectionInfo {
  if (!isElfBuffer(buf)) {
    throw new Error('Buffer is not a valid ELF binary');
  }

  const is64 = buf[4] === 2;
  const isLE = buf[5] === 1;
  const readU16 = (off: number) => (isLE ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const readU32 = (off: number) => (isLE ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const readU64 = (off: number) => (isLE ? Number(buf.readBigUInt64LE(off)) : Number(buf.readBigUInt64BE(off)));

  const eType = readU16(16);
  const eMachine = readU16(18);

  // Detect AppImage Type 2 magic ("AI\x02") at offset 8 or extension
  const hasAppImageMagic = buf[8] === 0x41 && buf[9] === 0x49 && (buf[10] === 0x02 || buf[10] === 0x01);
  const isAppImage = hasAppImageMagic || fileName.toLowerCase().endsWith('.appimage');

  const shoff = is64 ? (buf.length >= 64 ? readU64(40) : 0) : readU32(32);
  const shentsize = is64 ? (buf.length >= 64 ? readU16(58) : 0) : readU16(46);
  const shnum = is64 ? (buf.length >= 64 ? readU16(60) : 0) : readU16(48);
  const shstrndx = is64 ? (buf.length >= 64 ? readU16(62) : 0) : readU16(50);

  interface RawSec {
    nameIdx: number;
    type: number;
    offset: number;
    size: number;
    link: number;
    entsize: number;
  }

  const rawSecs: RawSec[] = [];
  if (shoff > 0 && shentsize >= (is64 ? 64 : 40) && shnum > 0 && shnum < 1024) {
    for (let i = 0; i < shnum; i++) {
      const off = shoff + i * shentsize;
      if (off + shentsize > buf.length) break;
      if (is64) {
        rawSecs.push({
          nameIdx: readU32(off),
          type: readU32(off + 4),
          offset: readU64(off + 24),
          size: readU64(off + 32),
          link: readU32(off + 40),
          entsize: readU64(off + 56),
        });
      } else {
        rawSecs.push({
          nameIdx: readU32(off),
          type: readU32(off + 4),
          offset: readU32(off + 16),
          size: readU32(off + 20),
          link: readU32(off + 24),
          entsize: readU32(off + 36),
        });
      }
    }
  }

  const shstrSec = shstrndx < rawSecs.length ? rawSecs[shstrndx] : undefined;
  const sections: string[] = [];
  for (const sec of rawSecs) {
    if (shstrSec && shstrSec.offset + sec.nameIdx < buf.length) {
      const name = readCString(buf, shstrSec.offset + sec.nameIdx, 128);
      if (name) sections.push(name);
    }
  }

  const neededLibs: string[] = [];
  let soname: string | undefined;
  const exportedSymbols: string[] = [];
  const seenSyms = new Set<string>();

  for (const sec of rawSecs) {
    // SHT_DYNAMIC (6)
    if (sec.type === 6 && sec.link < rawSecs.length) {
      const strSec = rawSecs[sec.link];
      const entrySize = is64 ? 16 : 8;
      const count = Math.min(Math.floor(sec.size / entrySize), 1024);
      for (let i = 0; i < count; i++) {
        const entryOff = sec.offset + i * entrySize;
        if (entryOff + entrySize > buf.length) break;
        const dTag = is64 ? readU64(entryOff) : readU32(entryOff);
        const dVal = is64 ? readU64(entryOff + 8) : readU32(entryOff + 4);
        if (dTag === 0) break; // DT_NULL
        if ((dTag === 1 || dTag === 14) && strSec.offset + dVal < buf.length) {
          const str = readCString(buf, strSec.offset + dVal);
          if (dTag === 1 && str && !neededLibs.includes(str)) {
            neededLibs.push(str);
          } else if (dTag === 14 && str) {
            soname = str;
          }
        }
      }
    }

    // SHT_DYNSYM (11) or SHT_SYMTAB (2)
    if ((sec.type === 11 || sec.type === 2) && sec.link < rawSecs.length) {
      const strSec = rawSecs[sec.link];
      const entrySize = sec.entsize || (is64 ? 24 : 16);
      const count = Math.min(Math.floor(sec.size / entrySize), 2048);
      for (let i = 0; i < count; i++) {
        const symOff = sec.offset + i * entrySize;
        if (symOff + entrySize > buf.length) break;
        const stName = readU32(symOff);
        const stInfo = is64 ? buf[symOff + 4] : buf[symOff + 12];
        const stShndx = is64 ? readU16(symOff + 6) : readU16(symOff + 14);
        const bind = stInfo >> 4;
        const symType = stInfo & 0x0f;
        // Defined global/weak function or object symbol
        if (stShndx !== 0 && (bind === 1 || bind === 2) && (symType === 2 || symType === 1 || symType === 0)) {
          if (stName > 0 && strSec.offset + stName < buf.length) {
            const symName = readCString(buf, strSec.offset + stName, 256);
            if (symName && !seenSyms.has(symName)) {
              seenSyms.add(symName);
              exportedSymbols.push(symName);
            }
          }
        }
      }
    }
  }

  const isStripped = rawSecs.length > 0 && !sections.includes('.symtab');

  return {
    elfClass: is64 ? 'ELF64' : 'ELF32',
    endianness: isLE ? 'little' : 'big',
    type: mapElfType(eType),
    architecture: mapElfMachine(eMachine),
    sections,
    neededLibs,
    soname,
    exportedSymbols,
    isStripped,
    isAppImage,
  };
}

export function isArArchiveBuffer(buf: Buffer): boolean {
  return buf.length >= 8 && buf.subarray(0, 8).toString('ascii') === '!<arch>\n';
}

export function parseDebHeaderFromBuffer(buf: Buffer): DebPackageInfo {
  if (!isArArchiveBuffer(buf)) {
    throw new Error('Buffer is not a valid ar/.deb archive');
  }
  const members: string[] = [];
  let cursor = 8;
  while (cursor + 60 <= buf.length) {
    const rawName = buf.subarray(cursor, cursor + 16).toString('ascii').trim().replace(/\/$/, '');
    const sizeStr = buf.subarray(cursor + 48, cursor + 58).toString('ascii').trim();
    const size = parseInt(sizeStr, 10);
    if (!Number.isFinite(size) || size < 0) break;
    if (rawName) members.push(rawName);
    cursor += 60 + size + (size % 2);
    if (members.length > 128) break;
  }

  const controlArchiveName = members.find((m) => m.startsWith('control.tar'));
  const dataArchiveName = members.find((m) => m.startsWith('data.tar'));

  return {
    members,
    hasControlArchive: Boolean(controlArchiveName),
    hasDataArchive: Boolean(dataArchiveName),
    controlArchiveName,
    dataArchiveName,
  };
}

// ---------------------------------------------------------------------------
// 4. Unified Target Classifier & Inspector (`inspectDesktopTarget`)
// ---------------------------------------------------------------------------

async function inspectMacOsAppDirectory(appDir: string): Promise<MacOsAppInfo> {
  const contentsDir = path.join(appDir, 'Contents');
  const plistPath = path.join(contentsDir, 'Info.plist');
  let plist: MacOsPlistInfo | undefined;
  try {
    const rawPlist = await fs.readFile(plistPath);
    plist = parseInfoPlist(rawPlist);
  } catch {
    // Missing Info.plist
  }

  let mainExecutablePath: string | undefined;
  let mainBinary: MachOInspectionInfo | undefined;
  const macosDir = path.join(contentsDir, 'MacOS');
  if (plist?.executable) {
    const candidate = path.join(macosDir, plist.executable);
    try {
      const stat = await fs.stat(candidate);
      if (stat.isFile()) {
        mainExecutablePath = candidate;
      }
    } catch {
      // Fallback scan below
    }
  }

  if (!mainExecutablePath) {
    try {
      const entries = await fs.readdir(macosDir, { withFileTypes: true });
      const firstFile = entries.find((e) => e.isFile());
      if (firstFile) {
        mainExecutablePath = path.join(macosDir, firstFile.name);
      }
    } catch {
      // No Contents/MacOS directory
    }
  }

  if (mainExecutablePath) {
    try {
      const buf = await fs.readFile(mainExecutablePath);
      if (isMachOBuffer(buf)) {
        mainBinary = parseMachOBuffer(buf);
      }
    } catch {
      // Non-fatal
    }
  }

  const frameworks: string[] = [];
  try {
    const fwEntries = await fs.readdir(path.join(contentsDir, 'Frameworks'));
    frameworks.push(...fwEntries.sort());
  } catch {
    // No Frameworks dir
  }

  let asarPath: string | undefined;
  const resourcesDir = path.join(contentsDir, 'Resources');
  try {
    const resEntries = await fs.readdir(resourcesDir);
    const asarFile = resEntries.find((f) => f.toLowerCase().endsWith('.asar'));
    if (asarFile) {
      asarPath = path.join(resourcesDir, asarFile);
    }
  } catch {
    // No Resources dir
  }

  const isElectronApp =
    Boolean(asarPath) ||
    frameworks.some((f) => f.toLowerCase().includes('electron'));

  return {
    bundlePath: appDir,
    plist,
    mainExecutablePath,
    mainBinary,
    frameworks,
    asarPath,
    isElectronApp,
  };
}

async function discoverEmbeddedAssetsInDirectory(
  rootDir: string,
  maxDepth = 4
): Promise<{ asarPaths: string[]; binaryPaths: string[] }> {
  const asarPaths: string[] = [];
  const binaryPaths: string[] = [];

  async function walk(current: string, depth: number): Promise<void> {
    if (depth > maxDepth || asarPaths.length + binaryPaths.length > 200) return;
    let entries;
    try {
      entries = await fs.readdir(current, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        await walk(full, depth + 1);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (lower.endsWith('.asar')) {
          asarPaths.push(full);
          continue;
        }
        if (
          lower.endsWith('.exe') ||
          lower.endsWith('.dll') ||
          lower.endsWith('.so') ||
          lower.endsWith('.dylib')
        ) {
          binaryPaths.push(full);
          continue;
        }
        // Check extensionless executable files inside bin/ or Contents/MacOS/
        if (!entry.name.includes('.')) {
          try {
            const fh = await fs.open(full, 'r');
            const magic = Buffer.alloc(4);
            const { bytesRead } = await fh.read(magic, 0, 4, 0);
            await fh.close();
            if (bytesRead === 4) {
              const isElf = magic[0] === 0x7f && magic[1] === 0x45 && magic[2] === 0x4c && magic[3] === 0x46;
              const m = magic.readUInt32BE(0);
              const isMacho =
                m === 0xfeedface ||
                m === 0xcefaedfe ||
                m === 0xfeedfacf ||
                m === 0xcffaedfe ||
                m === 0xcafebabe;
              if (isElf || isMacho) {
                binaryPaths.push(full);
              }
            }
          } catch {
            // Skip unreadable
          }
        }
      }
    }
  }

  await walk(rootDir, 0);
  return { asarPaths, binaryPaths };
}

/**
 * Classifies and inspects any supported target (Android `.apk`, Linux ELF/`.so`/`.deb`/`.AppImage`,
 * Windows PE32/PE32+/`.NET`, macOS Mach-O/Universal Fat/`.app`/`.dylib`, Electron `.asar`, or bundle directory).
 */
export async function inspectDesktopTarget(
  targetPath: string,
  options: InspectDesktopOptions = {}
): Promise<DesktopInspectionReport> {
  const resolved = path.resolve(targetPath);
  const stat = await fs.stat(resolved);
  const fileName = path.basename(resolved);
  const lowerName = fileName.toLowerCase();
  const warnings: string[] = [];

  let report: DesktopInspectionReport;

  if (stat.isDirectory()) {
    const { sha256, sizeBytes } = await computeDirectoryFingerprint(resolved);
    const hasContentsPlist = fsSync.existsSync(path.join(resolved, 'Contents', 'Info.plist')) ||
      fsSync.existsSync(path.join(resolved, 'Contents', 'MacOS'));

    if (lowerName.endsWith('.app') || hasContentsPlist) {
      const macosApp = await inspectMacOsAppDirectory(resolved);
      let asar: AsarInspectionResult | undefined;
      if (macosApp.asarPath) {
        try {
          asar = await inspectAsar(macosApp.asarPath);
        } catch (err) {
          warnings.push(`Failed to inspect embedded ASAR: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      report = {
        targetPath: resolved,
        fileName,
        displayName: macosApp.plist?.displayName || macosApp.plist?.bundleName || fileName,
        platform: 'macos',
        format: 'macos-app',
        isDirectory: true,
        sizeBytes,
        sha256,
        architectures: macosApp.mainBinary?.architectures ?? [],
        isElectron: macosApp.isElectronApp,
        isDotNet: false,
        hasNativeBinaries: Boolean(macosApp.mainBinary),
        macho: macosApp.mainBinary,
        macosApp,
        asar,
        embeddedAsarPaths: macosApp.asarPath ? [macosApp.asarPath] : [],
        discoveredBinaries: macosApp.mainExecutablePath ? [macosApp.mainExecutablePath] : [],
        sampleStrings: [],
        warnings,
      };
    } else {
      const discovered = await discoverEmbeddedAssetsInDirectory(resolved);
      let asar: AsarInspectionResult | undefined;
      if (discovered.asarPaths.length > 0) {
        try {
          asar = await inspectAsar(discovered.asarPaths[0]);
        } catch (err) {
          warnings.push(`ASAR inspection error: ${err instanceof Error ? err.message : String(err)}`);
        }
      }

      let platform: TargetPlatform = discovered.asarPaths.length > 0 ? 'electron' : 'linux';
      if (discovered.binaryPaths.some((b) => b.toLowerCase().endsWith('.exe') || b.toLowerCase().endsWith('.dll'))) {
        platform = 'windows';
      } else if (discovered.binaryPaths.some((b) => b.toLowerCase().endsWith('.dylib'))) {
        platform = 'macos';
      }

      report = {
        targetPath: resolved,
        fileName,
        displayName: asar?.packageJson?.name || fileName,
        platform,
        format: 'directory',
        isDirectory: true,
        sizeBytes,
        sha256,
        architectures: [],
        isElectron: discovered.asarPaths.length > 0,
        isDotNet: false,
        hasNativeBinaries: discovered.binaryPaths.length > 0,
        asar,
        embeddedAsarPaths: discovered.asarPaths,
        discoveredBinaries: discovered.binaryPaths,
        sampleStrings: [],
        warnings,
      };
    }
  } else {
    const sha256 = await computeFileSha256(resolved);
    const sizeBytes = stat.size;
    // Read up to 64 MiB for binary header/table parsing (larger files read header slice + targeted reads)
    const maxReadBytes = Math.min(sizeBytes, 64 * 1024 * 1024);
    const fh = await fs.open(resolved, 'r');
    const buf = Buffer.alloc(maxReadBytes);
    try {
      await fh.read(buf, 0, maxReadBytes, 0);
    } finally {
      await fh.close();
    }

    const sampleStrings = extractPrintableStrings(buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024)), 6, 80);

    if (isPeBuffer(buf)) {
      const pe = parsePeBuffer(buf);
      const format: TargetFormat = pe.isDotNet ? 'dotnet-pe' : pe.isDll ? 'pe-dll' : 'pe-exe';
      report = {
        targetPath: resolved,
        fileName,
        displayName: pe.exportDllName || fileName,
        platform: 'windows',
        format,
        isDirectory: false,
        sizeBytes,
        sha256,
        architectures: [pe.architecture],
        isElectron: false,
        isDotNet: pe.isDotNet,
        hasNativeBinaries: true,
        pe,
        embeddedAsarPaths: [],
        discoveredBinaries: [resolved],
        sampleStrings,
        warnings,
      };
    } else if (isMachOBuffer(buf)) {
      const macho = parseMachOBuffer(buf);
      const isDylib =
        lowerName.endsWith('.dylib') ||
        macho.slices.some((s) => s.fileType === 'MH_DYLIB');
      const format: TargetFormat = macho.isUniversalFat
        ? 'macho-fat'
        : isDylib
          ? 'macos-dylib'
          : 'macho';
      report = {
        targetPath: resolved,
        fileName,
        displayName: fileName,
        platform: 'macos',
        format,
        isDirectory: false,
        sizeBytes,
        sha256,
        architectures: macho.architectures,
        isElectron: false,
        isDotNet: false,
        hasNativeBinaries: true,
        macho,
        embeddedAsarPaths: [],
        discoveredBinaries: [resolved],
        sampleStrings,
        warnings,
      };
    } else if (isElfBuffer(buf)) {
      const elf = parseElfBuffer(buf, fileName);
      const isSo = lowerName.endsWith('.so') || /\.so\.\d+/.test(lowerName);
      const format: TargetFormat = elf.isAppImage ? 'appimage' : isSo ? 'elf-so' : 'elf-exe';
      report = {
        targetPath: resolved,
        fileName,
        displayName: elf.soname || fileName,
        platform: 'linux',
        format,
        isDirectory: false,
        sizeBytes,
        sha256,
        architectures: [elf.architecture],
        isElectron: false,
        isDotNet: false,
        hasNativeBinaries: true,
        elf,
        embeddedAsarPaths: [],
        discoveredBinaries: [resolved],
        sampleStrings,
        warnings,
      };
    } else if (isArArchiveBuffer(buf) && (lowerName.endsWith('.deb') || buf.subarray(8, 24).toString('ascii').includes('debian-binary'))) {
      const deb = parseDebHeaderFromBuffer(buf);
      report = {
        targetPath: resolved,
        fileName,
        displayName: fileName,
        platform: 'linux',
        format: 'deb',
        isDirectory: false,
        sizeBytes,
        sha256,
        architectures: [],
        isElectron: false,
        isDotNet: false,
        hasNativeBinaries: false,
        deb,
        embeddedAsarPaths: [],
        discoveredBinaries: [],
        sampleStrings: [],
        warnings,
      };
    } else if (lowerName.endsWith('.asar') || isAsarBuffer(buf)) {
      const asar = await inspectAsar(resolved);
      report = {
        targetPath: resolved,
        fileName,
        displayName: asar.packageJson?.name || fileName,
        platform: 'electron',
        format: 'asar',
        isDirectory: false,
        sizeBytes,
        sha256,
        architectures: ['js'],
        isElectron: true,
        isDotNet: false,
        hasNativeBinaries: false,
        asar,
        embeddedAsarPaths: [resolved],
        discoveredBinaries: [],
        sampleStrings: [],
        warnings,
      };
    } else if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05)) {
      // ZIP container: distinguish Android APK vs macOS .app.zip vs generic desktop zip bundle
      const zip = new AdmZip(resolved);
      const entryNames = zip.getEntries().map((e) => e.entryName);
      const hasAndroidManifest = entryNames.includes('AndroidManifest.xml');
      const hasDex = entryNames.some((e) => /^classes\d*\.dex$/.test(e));
      const hasMacOsPlist = entryNames.some((e) => /\.app\/Contents\/Info\.plist$/i.test(e));
      const hasAsar = entryNames.some((e) => e.toLowerCase().endsWith('.asar'));
      const hasPe = entryNames.some((e) => e.toLowerCase().endsWith('.exe') || e.toLowerCase().endsWith('.dll'));

      if (lowerName.endsWith('.apk') || (hasAndroidManifest && hasDex)) {
        report = {
          targetPath: resolved,
          fileName,
          displayName: fileName,
          platform: 'android',
          format: 'apk',
          isDirectory: false,
          sizeBytes,
          sha256,
          architectures: [],
          isElectron: false,
          isDotNet: false,
          hasNativeBinaries: entryNames.some((e) => e.startsWith('lib/') && e.endsWith('.so')),
          embeddedAsarPaths: [],
          discoveredBinaries: [],
          sampleStrings: [],
          warnings,
        };
      } else if (hasMacOsPlist) {
        const plistEntryName = entryNames.find((e) => /\.app\/Contents\/Info\.plist$/i.test(e));
        let plist: MacOsPlistInfo | undefined;
        if (plistEntryName) {
          const entry = zip.getEntry(plistEntryName);
          if (entry) {
            plist = parseInfoPlist(entry.getData());
          }
        }
        report = {
          targetPath: resolved,
          fileName,
          displayName: plist?.displayName || plist?.bundleName || fileName,
          platform: 'macos',
          format: 'macos-app',
          isDirectory: false,
          sizeBytes,
          sha256,
          architectures: [],
          isElectron: hasAsar,
          isDotNet: false,
          hasNativeBinaries: true,
          macosApp: {
            bundlePath: resolved,
            plist,
            frameworks: [],
            isElectronApp: hasAsar,
          },
          embeddedAsarPaths: entryNames.filter((e) => e.toLowerCase().endsWith('.asar')),
          discoveredBinaries: [],
          sampleStrings: [],
          warnings,
        };
      } else {
        const platform: TargetPlatform = hasAsar
          ? 'electron'
          : hasPe
            ? 'windows'
            : 'linux';
        report = {
          targetPath: resolved,
          fileName,
          displayName: fileName,
          platform,
          format: 'zip-bundle',
          isDirectory: false,
          sizeBytes,
          sha256,
          architectures: [],
          isElectron: hasAsar,
          isDotNet: false,
          hasNativeBinaries: hasPe,
          embeddedAsarPaths: entryNames.filter((e) => e.toLowerCase().endsWith('.asar')),
          discoveredBinaries: [],
          sampleStrings: [],
          warnings,
        };
      }
    } else {
      warnings.push('Unrecognized binary magic bytes; falling back to unknown format');
      report = {
        targetPath: resolved,
        fileName,
        displayName: fileName,
        platform: 'linux',
        format: 'unknown',
        isDirectory: false,
        sizeBytes,
        sha256,
        architectures: [],
        isElectron: false,
        isDotNet: false,
        hasNativeBinaries: false,
        embeddedAsarPaths: [],
        discoveredBinaries: [],
        sampleStrings,
        warnings,
      };
    }
  }

  await emitPipelineCallback(
    'desktop:inspect',
    {
      stage: 'desktop_inspect',
      fileName: report.fileName,
      platform: report.platform,
      format: report.format,
      architectures: report.architectures,
      isElectron: report.isElectron,
      isDotNet: report.isDotNet,
      hasNativeBinaries: report.hasNativeBinaries,
    },
    { callbackUrl: options.callbackUrl }
  );

  return report;
}
