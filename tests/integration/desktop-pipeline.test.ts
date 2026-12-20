import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner } from '../../src/core/benchmark/apk-builder.js';
import { buildAsarBuffer } from '../../src/core/desktop/asar-unpacker.js';
import { runDesktopReversePipeline } from '../../src/core/desktop/desktop-pipeline.js';
import { CommandCancelledError } from '../../src/core/process/streaming-runner.js';
import { WorkspaceIndexDb } from '../../src/core/storage/sqlite-store.js';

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

function buildMinimalElf64(): Buffer {
  const buf = Buffer.alloc(128, 0);
  buf[0] = 0x7f;
  buf.write('ELF', 1, 'ascii');
  buf[4] = 2;
  buf[5] = 1;
  buf[6] = 1;
  buf.writeUInt16LE(2, 16); // ET_EXEC
  buf.writeUInt16LE(0x3e, 18); // x86_64
  return buf;
}

function buildMinimalPe64(isDotNet: boolean): Buffer {
  const buf = Buffer.alloc(0x400, 0);
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write('PE\0\0', 0x80, 'ascii');
  buf.writeUInt16LE(0x8664, 0x84);
  buf.writeUInt16LE(1, 0x86);
  buf.writeUInt16LE(0xf0, 0x94);
  buf.writeUInt16LE(0x0022, 0x96);
  const opt = 0x98;
  buf.writeUInt16LE(0x020b, opt);
  buf.writeUInt16LE(3, opt + 68);
  buf.writeUInt32LE(16, opt + 108);
  if (isDotNet) {
    buf.writeUInt32LE(0x1000, opt + 112 + 14 * 8);
    buf.writeUInt32LE(72, opt + 112 + 14 * 8 + 4);
  }
  return buf;
}

function buildMinimalMachO64(): Buffer {
  const buf = Buffer.alloc(64, 0);
  buf.writeUInt32BE(0xcffaedfe, 0); // MH_MAGIC_64 LE
  buf.writeUInt32LE(0x0100000c, 4); // arm64
  buf.writeUInt32LE(2, 12); // MH_EXECUTE
  buf.writeUInt32LE(0, 16); // ncmds
  return buf;
}

function createMockDesktopRunner(): CommandRunner {
  return async (cmd, args) => {
    if (cmd.includes('analyzeHeadless')) {
      const postIdx = args.indexOf('ExportDecompiledC.java');
      const outputCPath = args[postIdx + 1];
      const outputJsonPath = args[postIdx + 2];

      const mockC = `/* AutoReverse — Decompiled by Ghidra Headless */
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

undefined4 FUN_00401100(uint param_1, uint param_2) {
  printf("calc result: %u\\n", param_1 + param_2);
  return param_1 + param_2;
}
`;
      await fs.writeFile(outputCPath, mockC, 'utf8');
      await fs.writeFile(
        outputJsonPath,
        JSON.stringify({
          libraryName: path.basename(outputCPath, '.c'),
          executableFormat: 'MockFormat',
          language: 'x86:LE:64:default',
          functionCount: 1,
          functions: [
            {
              name: 'FUN_00401100',
              address: '00401100',
              isJni: false,
              isExported: true,
              signature: 'undefined4 FUN_00401100(uint param_1, uint param_2)',
            },
          ],
        }),
        'utf8'
      );
      return { stdout: 'INFO AutoReverse: Exported 1 functions', stderr: '', exitCode: 0 };
    }

    if (cmd.includes('ilspycmd')) {
      const outIdx = args.indexOf('-o');
      const dotnetOutDir = args[outIdx + 1];
      await fs.mkdir(dotnetOutDir, { recursive: true });
      await fs.writeFile(
        path.join(dotnetOutDir, 'Program.cs'),
        'namespace DemoDotNet { public class Program { public static int Add(int a, int b) => a + b; } }\n',
        'utf8'
      );
      return { stdout: 'Decompiled successfully', stderr: '', exitCode: 0 };
    }

    return { stdout: '', stderr: '', exitCode: 0 };
  };
}

describe('Desktop Reverse Pipeline Integration (Task 15)', () => {
  it('reverses a Linux ELF end-to-end with ordered callbacks, C deobf, CMake, and SQLite FTS5 index', async () => {
    const dir = await makeTempDir('ar-desk-elf-');
    const elfPath = path.join(dir, 'calc_cli');
    await fs.writeFile(elfPath, buildMinimalElf64());
    const outDir = path.join(dir, 'out');

    const receivedLabels: string[] = [];
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body);
        receivedLabels.push(parsed.label);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;

    const percents: number[] = [];
    const pausedStages: string[] = [];

    try {
      const report = await runDesktopReversePipeline({
        targetPath: elfPath,
        outputDir: outDir,
        ghidraHeadlessPath: '/mock/analyzeHeadless',
        runner: createMockDesktopRunner(),
        callbackUrl: `http://127.0.0.1:${port}/callback`,
        onProgress: (ev) => percents.push(ev.percent),
        stepPause: async (stage) => {
          pausedStages.push(stage);
        },
      });

      expect(report.platform).toBe('linux');
      expect(report.format).toBe('elf-exe');
      expect(report.nativeResults).toHaveLength(1);
      expect(report.nativeResults[0].ghidraUsed).toBe(true);
      expect(report.deobf.cFilesProcessed).toBe(1);
      expect(report.deobf.cFunctionsRenamed.length).toBe(1);
      expect(report.cmakePath).toBe(path.join(outDir, 'CMakeLists.txt'));
      expect(report.ghidraTypesHeaderPath).toBe(path.join(outDir, 'include', 'ghidra_types.h'));

      const deobfC = await fs.readFile(path.join(outDir, 'src', 'native', 'calc_cli.c'), 'utf8');
      expect(deobfC).toContain('#include "ghidra_types.h"');
      expect(deobfC).toContain('fn_calc_result');
      expect(deobfC).toContain('uint32_t arg1');

      // Monotonic progress ending at 100
      expect(percents[percents.length - 1]).toBe(100);
      for (let i = 1; i < percents.length; i++) {
        expect(percents[i]).toBeGreaterThanOrEqual(percents[i - 1]);
      }

      // Ordered callbacks verified (including automatic AST Symbol Table & modular index)
      expect(receivedLabels).toEqual([
        'desktop:inspect',
        'desktop:unpack',
        'desktop:decompile',
        'desktop:deobf',
        'ast:symbol_table_built',
        'desktop:modular_ast_indexed',
        'desktop:reconstruct',
      ]);
      expect(pausedStages).toEqual(['inspect', 'unpack', 'decompile', 'deobf']);

      // SQLite FTS5 index & AST Symbol Table searchable
      const wsDb = new WorkspaceIndexDb(outDir);
      expect(wsDb.exists()).toBe(true);
      const hits = wsDb.searchText('fn_calc_result');
      expect(hits.some((h) => h.relativePath === 'src/native/calc_cli.c')).toBe(true);
      expect(report.symbolTableStats?.functions).toBeGreaterThanOrEqual(1);
      const symHits = wsDb.querySymbols({ query: 'fn_calc_result', kind: 'function' });
      expect(symHits).toHaveLength(1);
    } finally {
      server.close();
    }
  });

  it('handles Windows .NET PE with ilspycmd and graceful fallback when ilspycmd is absent', async () => {
    const dir = await makeTempDir('ar-desk-pe-');
    const dotnetPath = path.join(dir, 'AppManaged.exe');
    await fs.writeFile(dotnetPath, buildMinimalPe64(true));

    // With mocked ilspycmd
    const out1 = path.join(dir, 'out-with-ilspy');
    const rep1 = await runDesktopReversePipeline({
      targetPath: dotnetPath,
      outputDir: out1,
      ghidraHeadlessPath: '/mock/analyzeHeadless',
      ilspycmdPath: '/mock/ilspycmd',
      runner: createMockDesktopRunner(),
    });
    expect(rep1.platform).toBe('windows');
    expect(rep1.format).toBe('dotnet-pe');
    expect(rep1.dotnetResults).toHaveLength(1);
    expect(rep1.dotnetResults[0].ilspyUsed).toBe(true);
    expect(rep1.dotnetResults[0].csFilesCount).toBe(1);
    expect(await fs.readFile(path.join(out1, 'src/dotnet/AppManaged/Program.cs'), 'utf8')).toContain(
      'DemoDotNet'
    );

    // Without ilspycmd (graceful fallback)
    const out2 = path.join(dir, 'out-no-ilspy');
    const rep2 = await runDesktopReversePipeline({
      targetPath: dotnetPath,
      outputDir: out2,
      ghidraHeadlessPath: '/mock/analyzeHeadless',
      ilspycmdPath: '',
      runner: createMockDesktopRunner(),
    });
    expect(rep2.dotnetResults).toHaveLength(1);
    expect(rep2.dotnetResults[0].ilspyUsed).toBe(false);
    expect(rep2.warnings.some((w) => w.includes('ilspycmd'))).toBe(true);
  });

  it('reverses a macOS .app bundle with Mach-O binary, Info.plist, and obfuscated Electron app.asar', async () => {
    const dir = await makeTempDir('ar-desk-macos-');
    const appDir = path.join(dir, 'SynthApp.app');
    await fs.mkdir(path.join(appDir, 'Contents', 'MacOS'), { recursive: true });
    await fs.mkdir(path.join(appDir, 'Contents', 'Resources'), { recursive: true });

    await fs.writeFile(
      path.join(appDir, 'Contents', 'Info.plist'),
      `<plist><dict><key>CFBundleName</key><string>SynthApp</string><key>CFBundleExecutable</key><string>SynthApp</string></dict></plist>`,
      'utf8'
    );
    await fs.writeFile(path.join(appDir, 'Contents', 'MacOS', 'SynthApp'), buildMinimalMachO64());

    const obfJs = `const _0x1=['\\x61\\x75\\x74\\x6f','\\x72\\x65\\x76'];console['log'](_0x1[0]+_0x1[1]);`;
    await fs.writeFile(
      path.join(appDir, 'Contents', 'Resources', 'app.asar'),
      buildAsarBuffer([
        { relativePath: 'package.json', content: '{"name":"synth-app","main":"main.js"}' },
        { relativePath: 'main.js', content: obfJs },
      ])
    );

    const outDir = path.join(dir, 'out-macos');
    const report = await runDesktopReversePipeline({
      targetPath: appDir,
      outputDir: outDir,
      ghidraHeadlessPath: '/mock/analyzeHeadless',
      runner: createMockDesktopRunner(),
    });

    expect(report.platform).toBe('macos');
    expect(report.format).toBe('macos-app');
    expect(report.electronFilesCount).toBe(2);
    expect(report.deobf.jsFilesProcessed).toBe(1);
    expect(report.deobf.jsEscapesDecoded).toBeGreaterThanOrEqual(7);
    expect(report.unpack.hasInfoPlist).toBe(true);

    const cleanJs = await fs.readFile(path.join(outDir, 'src/electron/main.js'), 'utf8');
    expect(cleanJs).toContain("console.log('autorev')");
    expect(await fs.readFile(path.join(outDir, 'metadata/Info.plist'), 'utf8')).toContain('SynthApp');
  });

  it('aborts cleanly with CommandCancelledError when AbortSignal is triggered', async () => {
    const dir = await makeTempDir('ar-desk-cancel-');
    const elfPath = path.join(dir, 'cancel_me');
    await fs.writeFile(elfPath, buildMinimalElf64());

    const controller = new AbortController();
    controller.abort();

    await expect(
      runDesktopReversePipeline({
        targetPath: elfPath,
        outputDir: path.join(dir, 'out-cancel'),
        signal: controller.signal,
        runner: createMockDesktopRunner(),
      })
    ).rejects.toThrow(CommandCancelledError);
  });
});
