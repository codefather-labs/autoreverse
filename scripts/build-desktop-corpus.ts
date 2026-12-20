import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { buildAsarBuffer } from '../src/core/desktop/asar-unpacker.js';

/**
 * Builds a valid Windows PE64 (.exe) binary with real x86_64 machine code in `.text`,
 * a valid Import Directory (`KERNEL32.dll`), and a valid Export Directory (`add_two`, `mul_two`)
 * so both AutoReverse's PE parser AND real Ghidra Headless analyze and decompile it cleanly.
 */
function buildSyntheticWindowsPe64(): Buffer {
  const buf = Buffer.alloc(0x1000, 0);
  // DOS header
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c);

  // NT Header
  buf.write('PE\0\0', 0x80, 'ascii');
  buf.writeUInt16LE(0x8664, 0x84); // AMD64
  buf.writeUInt16LE(2, 0x86); // 2 sections (.text, .rdata)
  buf.writeUInt32LE(0x67650000, 0x88);
  buf.writeUInt16LE(0xf0, 0x94); // SizeOfOptionalHeader = 240
  buf.writeUInt16LE(0x0022, 0x96); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // Optional Header PE32+
  const opt = 0x98;
  buf.writeUInt16LE(0x020b, opt); // PE32+
  buf.writeUInt32LE(0x200, opt + 4); // SizeOfCode
  buf.writeUInt32LE(0x1000, opt + 16); // AddressOfEntryPoint
  buf.writeUInt32LE(0x1000, opt + 20); // BaseOfCode
  buf.writeBigUInt64LE(0x140000000n, opt + 24); // ImageBase
  buf.writeUInt32LE(0x1000, opt + 32); // SectionAlignment
  buf.writeUInt32LE(0x200, opt + 36); // FileAlignment
  buf.writeUInt16LE(6, opt + 40); // MajorOSVersion
  buf.writeUInt16LE(6, opt + 48); // MajorSubsystemVersion
  buf.writeUInt32LE(0x3000, opt + 56); // SizeOfImage
  buf.writeUInt32LE(0x400, opt + 60); // SizeOfHeaders
  buf.writeUInt16LE(3, opt + 68); // WINDOWS_CUI
  buf.writeUInt32LE(16, opt + 108); // NumberOfRvaAndSizes

  const dataDirBase = opt + 112;

  // Section 0: .text (VA 0x1000, Raw 0x400, Size 0x200)
  const sec0 = 0x188;
  buf.write('.text', sec0, 'ascii');
  buf.writeUInt32LE(0x200, sec0 + 8);
  buf.writeUInt32LE(0x1000, sec0 + 12);
  buf.writeUInt32LE(0x200, sec0 + 16);
  buf.writeUInt32LE(0x400, sec0 + 20);
  buf.writeUInt32LE(0x60000020, sec0 + 36);

  // Section 1: .rdata (VA 0x2000, Raw 0x600, Size 0x800)
  const sec1 = sec0 + 40;
  buf.write('.rdata', sec1, 'ascii');
  buf.writeUInt32LE(0x800, sec1 + 8);
  buf.writeUInt32LE(0x2000, sec1 + 12);
  buf.writeUInt32LE(0x800, sec1 + 16);
  buf.writeUInt32LE(0x600, sec1 + 20);
  buf.writeUInt32LE(0x40000040, sec1 + 36);

  // Real x86_64 functions in .text (Microsoft x64 ABI: rcx=arg1, rdx=arg2, return in eax):
  // 0x1000 (entry / add_two): lea eax, [rcx + rdx]; ret  -> 8d 04 11 c3
  Buffer.from([0x8d, 0x04, 0x11, 0xc3]).copy(buf, 0x400);
  // 0x1010 (mul_two): mov eax, ecx; imul eax, edx; ret  -> 89 c8 0f af c2 c3
  Buffer.from([0x89, 0xc8, 0x0f, 0xaf, 0xc2, 0xc3]).copy(buf, 0x410);

  // .rdata helpers
  const rvaToOff = (rva: number) => 0x600 + (rva - 0x2000);
  let nextRva = 0x2000;
  const allocRva = (size: number) => {
    const cur = nextRva;
    nextRva += Math.ceil(size / 16) * 16;
    return cur;
  };

  // Import Directory (KERNEL32.dll -> ExitProcess, WriteFile)
  const impDescRva = allocRva(40);
  const iltRva = allocRva(3 * 8);
  const dllNameRva = allocRva(16);
  buf.write('KERNEL32.dll\0', rvaToOff(dllNameRva), 'ascii');
  const impFuncs = ['ExitProcess', 'WriteFile'];
  impFuncs.forEach((fn, idx) => {
    const hnRva = allocRva(2 + fn.length + 1);
    buf.writeUInt16LE(idx, rvaToOff(hnRva));
    buf.write(fn + '\0', rvaToOff(hnRva) + 2, 'ascii');
    buf.writeBigUInt64LE(BigInt(hnRva), rvaToOff(iltRva) + idx * 8);
  });
  const descOff = rvaToOff(impDescRva);
  buf.writeUInt32LE(iltRva, descOff);
  buf.writeUInt32LE(dllNameRva, descOff + 12);
  buf.writeUInt32LE(iltRva, descOff + 16);
  buf.writeUInt32LE(impDescRva, dataDirBase + 1 * 8);
  buf.writeUInt32LE(40, dataDirBase + 1 * 8 + 4);

  // Export Directory (add_two @ 0x1000, mul_two @ 0x1010)
  const expDirRva = allocRva(40);
  const expDllRva = allocRva(24);
  buf.write('02-windows-pe.exe\0', rvaToOff(expDllRva), 'ascii');
  const funcsRva = allocRva(8);
  const namesRva = allocRva(8);
  const ordsRva = allocRva(4);
  const exportsList = [
    { name: 'add_two', rva: 0x1000 },
    { name: 'mul_two', rva: 0x1010 },
  ];
  exportsList.forEach((ex, idx) => {
    const nRva = allocRva(ex.name.length + 1);
    buf.write(ex.name + '\0', rvaToOff(nRva), 'ascii');
    buf.writeUInt32LE(ex.rva, rvaToOff(funcsRva) + idx * 4);
    buf.writeUInt32LE(nRva, rvaToOff(namesRva) + idx * 4);
    buf.writeUInt16LE(idx, rvaToOff(ordsRva) + idx * 2);
  });
  const expOff = rvaToOff(expDirRva);
  buf.writeUInt32LE(expDllRva, expOff + 12);
  buf.writeUInt32LE(1, expOff + 16);
  buf.writeUInt32LE(2, expOff + 20);
  buf.writeUInt32LE(2, expOff + 24);
  buf.writeUInt32LE(funcsRva, expOff + 28);
  buf.writeUInt32LE(namesRva, expOff + 32);
  buf.writeUInt32LE(ordsRva, expOff + 36);
  buf.writeUInt32LE(expDirRva, dataDirBase);
  buf.writeUInt32LE(40, dataDirBase + 4);

  return buf;
}

/**
 * Builds a valid 64-bit x86_64 macOS Mach-O executable with `__TEXT,__text` real machine code,
 * `LC_LOAD_DYLIB`, and `LC_MAIN` so both AutoReverse's Mach-O parser AND real Ghidra Headless load it.
 */
function buildSyntheticMacOsMachO64(): Buffer {
  const fileSize = 0x2000;
  const buf = Buffer.alloc(fileSize, 0);

  // __TEXT segment (fileoff=0, filesize=0x2000, vmaddr=0x100000000, vmsize=0x2000)
  // with 1 section: __text at fileoff=0x1000, addr=0x100001000, size=0x40
  const segCmdSize = 72 + 80;
  const seg = Buffer.alloc(segCmdSize, 0);
  seg.writeUInt32LE(0x19, 0); // LC_SEGMENT_64
  seg.writeUInt32LE(segCmdSize, 4);
  seg.write('__TEXT', 8, 'ascii');
  seg.writeBigUInt64LE(0x100000000n, 24); // vmaddr
  seg.writeBigUInt64LE(BigInt(fileSize), 32); // vmsize
  seg.writeBigUInt64LE(0n, 40); // fileoff
  seg.writeBigUInt64LE(BigInt(fileSize), 48); // filesize
  seg.writeUInt32LE(7, 56); // maxprot (rwx)
  seg.writeUInt32LE(5, 60); // initprot (r-x)
  seg.writeUInt32LE(1, 64); // nsects

  // Section 0: __text
  const sectOff = 72;
  seg.write('__text', sectOff, 'ascii');
  seg.write('__TEXT', sectOff + 16, 'ascii');
  seg.writeBigUInt64LE(0x100001000n, sectOff + 32); // addr
  seg.writeBigUInt64LE(0x40n, sectOff + 40); // size
  seg.writeUInt32LE(0x1000, sectOff + 48); // offset
  seg.writeUInt32LE(4, sectOff + 52); // align (2^4)
  seg.writeUInt32LE(0x80000400, sectOff + 64); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS

  // LC_LOAD_DYLIB (/usr/lib/libSystem.B.dylib)
  const dylibStr = Buffer.from('/usr/lib/libSystem.B.dylib\0', 'utf8');
  const dylibCmdSize = Math.ceil((24 + dylibStr.length) / 8) * 8;
  const dylibCmd = Buffer.alloc(dylibCmdSize, 0);
  dylibCmd.writeUInt32LE(0x0c, 0);
  dylibCmd.writeUInt32LE(dylibCmdSize, 4);
  dylibCmd.writeUInt32LE(24, 8);
  dylibStr.copy(dylibCmd, 24);

  // LC_MAIN (entryoff = 0x1000)
  const mainCmd = Buffer.alloc(24, 0);
  mainCmd.writeUInt32LE(0x80000028, 0);
  mainCmd.writeUInt32LE(24, 4);
  mainCmd.writeBigUInt64LE(0x1000n, 8);

  const allCmds = Buffer.concat([seg, dylibCmd, mainCmd]);

  // Mach-O 64-bit Header (32 bytes)
  buf.writeUInt32BE(0xcffaedfe, 0); // MH_MAGIC_64 LE
  buf.writeUInt32LE(0x01000007, 4); // CPU_TYPE_X86_64
  buf.writeUInt32LE(3, 8); // CPU_SUBTYPE_X86_64_ALL
  buf.writeUInt32LE(2, 12); // MH_EXECUTE
  buf.writeUInt32LE(3, 16); // ncmds
  buf.writeUInt32LE(allCmds.length, 20); // sizeofcmds
  buf.writeUInt32LE(0x00200085, 24); // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
  allCmds.copy(buf, 32);

  // Real x86_64 code at file offset 0x1000:
  // entry: mov eax, 42; ret  -> b8 2a 00 00 00 c3
  Buffer.from([0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]).copy(buf, 0x1000);

  return buf;
}

async function main() {
  const root = path.resolve(process.cwd(), 'test-corpus-desktop');
  const distDir = path.join(root, 'dist');
  await fs.mkdir(distDir, { recursive: true });

  // 1. 01-linux-calc: real compiled + stripped x86_64 Linux ELF
  const calcC = path.join(root, '01-linux-calc', 'calc.c');
  const calcOut = path.join(distDir, '01-linux-calc');
  execFileSync('gcc', ['-O1', '-fno-inline', calcC, '-o', calcOut]);
  execFileSync('strip', ['--strip-all', calcOut]);
  console.log(`Built 01-linux-calc (stripped x86_64 ELF): ${calcOut}`);

  // 2. 02-windows-pe: valid PE64 .exe with x86_64 code, Imports, Exports
  const winPeOut = path.join(distDir, '02-windows-pe.exe');
  await fs.writeFile(winPeOut, buildSyntheticWindowsPe64());
  console.log(`Built 02-windows-pe (PE64 .exe): ${winPeOut}`);

  // 3. 03-macos-app: valid DemoTool.app bundle (Info.plist + Mach-O 64 + embedded app.asar)
  const macAppDir = path.join(distDir, 'DemoTool.app');
  await fs.rm(macAppDir, { recursive: true, force: true });
  await fs.mkdir(path.join(macAppDir, 'Contents', 'MacOS'), { recursive: true });
  await fs.mkdir(path.join(macAppDir, 'Contents', 'Resources'), { recursive: true });
  await fs.mkdir(path.join(macAppDir, 'Contents', 'Frameworks'), { recursive: true });

  const infoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>dev.codefather.demotool</string>
  <key>CFBundleName</key>
  <string>DemoTool</string>
  <key>CFBundleDisplayName</key>
  <string>DemoTool Desktop</string>
  <key>CFBundleExecutable</key>
  <string>DemoTool</string>
  <key>CFBundleShortVersionString</key>
  <string>0.2.0</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
</dict>
</plist>
`;
  await fs.writeFile(path.join(macAppDir, 'Contents', 'Info.plist'), infoPlist, 'utf8');
  const macBinPath = path.join(macAppDir, 'Contents', 'MacOS', 'DemoTool');
  await fs.writeFile(macBinPath, buildSyntheticMacOsMachO64());
  await fs.chmod(macBinPath, 0o755);

  const macAsar = buildAsarBuffer([
    {
      relativePath: 'package.json',
      content: JSON.stringify({ name: 'demotool-macos', version: '0.2.0', main: 'main.js' }, null, 2),
    },
    {
      relativePath: 'main.js',
      content:
        `const _0xa1=['\\x44\\x65\\x6d\\x6f\\x54\\x6f\\x6f\\x6c','\\x72\\x65\\x61\\x64\\x79'];` +
        `function boot(){return _0xa1[0]+':'+_0xa1[1];}module['exports']={boot};`,
    },
  ]);
  await fs.writeFile(path.join(macAppDir, 'Contents', 'Resources', 'app.asar'), macAsar);
  console.log(`Built 03-macos-app (.app bundle + Mach-O 64 + ASAR): ${macAppDir}`);

  // 4. 04-electron-asar: standalone hex/unicode obfuscated Electron ASAR
  const electronAsarOut = path.join(distDir, '04-electron-app.asar');
  const electronJs =
    `const _0x5e=['\\x41\\x75\\x74\\x6f','\\x52\\x65\\x76\\x65\\x72\\x73\\x65','\\u0076\\u0030\\u002e\\u0032'];` +
    `function computeBanner(n){const tag=_0x5e[0]+_0x5e[1]+'-'+_0x5e[2];return [tag,String(n*2)]['join']('#');}` +
    `module['exports']={computeBanner};`;
  await fs.writeFile(
    electronAsarOut,
    buildAsarBuffer([
      {
        relativePath: 'package.json',
        content: JSON.stringify({ name: 'electron-synth-app', version: '0.2.0', main: 'index.js' }, null, 2),
      },
      { relativePath: 'index.js', content: electronJs },
    ])
  );
  console.log(`Built 04-electron-asar (.asar): ${electronAsarOut}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
