import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import vm from 'node:vm';
import { runDesktopReversePipeline } from '../src/core/desktop/desktop-pipeline.js';

async function main() {
  const distDir = path.resolve(process.cwd(), 'test-corpus-desktop', 'dist');
  const outRoot = path.resolve(process.cwd(), '.autoreverse-tmp', 'desktop-corpus-verified');
  await fs.rm(outRoot, { recursive: true, force: true });
  await fs.mkdir(outRoot, { recursive: true });

  // 1. 01-linux-calc (Stripped ELF64 -> Real Ghidra 12.1.4 -> C Deobf -> gcc Recompile -> 1:1 Runtime Output!)
  const linuxBin = path.join(distDir, '01-linux-calc');
  const origStdout = execFileSync(linuxBin, [], { encoding: 'utf8' });
  const linuxOut = path.join(outRoot, '01-linux-calc');
  const linuxReport = await runDesktopReversePipeline({
    targetPath: linuxBin,
    outputDir: linuxOut,
    onLog: (l) => console.log(`[linux] ${l}`),
  });
  console.log(
    `[1/4 Linux ELF] platform=${linuxReport.platform} format=${linuxReport.format} ghidraUsed=${linuxReport.nativeResults[0]?.ghidraUsed} funcs=${linuxReport.nativeResults[0]?.decompiledFunctions.length} cTypesNorm=${linuxReport.deobf.cTypesNormalized}`
  );
  if (!linuxReport.nativeResults[0]?.ghidraUsed || !linuxReport.nativeResults[0]?.decompiledCPath) {
    throw new Error('01-linux-calc Ghidra decompilation failed!');
  }

  // Recompile the Ghidra-decompiled & C-deobfuscated C source back into a native Linux ELF and verify 1:1 output!
  // Note: Stripped ELF has main() named by Ghidra (e.g. `fn_add_fib` or `FUN_*`) and prints the exact 3 lines.
  // Wrap a thin harness calling the recovered entry function if `main` was stripped, or compile directly if `main` exists.
  let recoveredC = await fs.readFile(linuxReport.nativeResults[0].decompiledCPath, 'utf8');
  const hasMain = /\bint\s+main\s*\(/.test(recoveredC);
  const recompileCPath = path.join(linuxOut, 'recompile_driver.c');
  if (!hasMain) {
    // Find the decompiled function containing printf("ADD=...") and invoke it from main()
    const printfFnMatch = recoveredC.match(
      /(?:int|uint32_t|uint64_t|void|long)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{[^}]*ADD=/s
    );
    if (!printfFnMatch) {
      throw new Error('Could not locate recovered main/printf function in Ghidra C output');
    }
    const entryFn = printfFnMatch[1];
    recoveredC += `\nint main(void) { ${entryFn}(); return 0; }\n`;
  }
  await fs.writeFile(recompileCPath, recoveredC, 'utf8');
  const rebuiltBin = path.join(linuxOut, '01-linux-calc-rebuilt');
  execFileSync('gcc', [
    '-std=c11',
    '-Wno-implicit-function-declaration',
    '-Wno-int-conversion',
    '-I',
    path.join(linuxOut, 'include'),
    recompileCPath,
    '-o',
    rebuiltBin,
  ]);
  const rebuiltStdout = execFileSync(rebuiltBin, [], { encoding: 'utf8' });
  console.log(`[1/4 Linux ELF 1:1 Check]\nOriginal:\n${origStdout.trim()}\nRebuilt:\n${rebuiltStdout.trim()}`);
  if (origStdout !== rebuiltStdout) {
    throw new Error(`1:1 output mismatch!\nExpected:\n${origStdout}\nActual:\n${rebuiltStdout}`);
  }
  console.log('[1/4 Linux ELF] 1:1 RECOMPILATION EQUIVALENCE PASS!');

  // 2. 02-windows-pe (PE64 .exe -> PE Inspector + Real Ghidra 12.1.4)
  const winPe = path.join(distDir, '02-windows-pe.exe');
  const winOut = path.join(outRoot, '02-windows-pe');
  const winReport = await runDesktopReversePipeline({
    targetPath: winPe,
    outputDir: winOut,
    onLog: (l) => console.log(`[windows] ${l}`),
  });
  console.log(
    `[2/4 Windows PE64] platform=${winReport.platform} format=${winReport.format} imports=${winReport.inspection.pe?.imports.length} exports=${winReport.inspection.pe?.exports.length} ghidraUsed=${winReport.nativeResults[0]?.ghidraUsed} funcs=${winReport.nativeResults[0]?.decompiledFunctions.length}`
  );
  if (winReport.platform !== 'windows' || !winReport.nativeResults[0]?.ghidraUsed) {
    throw new Error('02-windows-pe Ghidra verification failed!');
  }

  // 3. 03-macos-app (DemoTool.app -> Info.plist + Mach-O 64 Ghidra + ASAR + JS deobf)
  const macApp = path.join(distDir, 'DemoTool.app');
  const macOut = path.join(outRoot, '03-macos-app');
  const macReport = await runDesktopReversePipeline({
    targetPath: macApp,
    outputDir: macOut,
    onLog: (l) => console.log(`[macos] ${l}`),
  });
  const macJs = await fs.readFile(path.join(macOut, 'src', 'electron', 'main.js'), 'utf8');
  console.log(
    `[3/4 macOS .app] platform=${macReport.platform} format=${macReport.format} bundleId=${macReport.inspection.macosApp?.plist?.bundleIdentifier} ghidraUsed=${macReport.nativeResults[0]?.ghidraUsed} funcs=${macReport.nativeResults[0]?.decompiledFunctions.length} jsDecoded=${macReport.deobf.jsEscapesDecoded}`
  );
  if (macReport.platform !== 'macos' || !macReport.nativeResults[0]?.ghidraUsed || !macJs.includes("'DemoTool:ready'")) {
    throw new Error(`03-macos-app verification failed! js=${macJs}`);
  }

  // 4. 04-electron-asar (Standalone .asar -> Unpack + JS Deobf + 1:1 VM Behavior Check)
  const electronAsar = path.join(distDir, '04-electron-app.asar');
  const electronOut = path.join(outRoot, '04-electron-asar');
  const electronReport = await runDesktopReversePipeline({
    targetPath: electronAsar,
    outputDir: electronOut,
    onLog: (l) => console.log(`[electron] ${l}`),
  });
  const electronJs = await fs.readFile(path.join(electronOut, 'src', 'electron', 'index.js'), 'utf8');
  const modCtx: { module: { exports: { computeBanner?: (n: number) => string } } } = {
    module: { exports: {} },
  };
  vm.runInNewContext(electronJs, modCtx);
  const banner = modCtx.module.exports.computeBanner?.(21);
  console.log(
    `[4/4 Electron ASAR] platform=${electronReport.platform} decoded=${electronReport.deobf.jsEscapesDecoded} arrays=${electronReport.deobf.jsStringArraysResolved} runtime=${banner}`
  );
  if (banner !== 'AutoReverse-v0.2#42') {
    throw new Error(`04-electron-asar runtime mismatch: got ${banner}`);
  }

  console.log('\nALL 4/4 MULTI-PLATFORM DESKTOP CORPUS TARGETS VERIFIED END-TO-END WITH REAL GHIDRA 12.1.4!');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
