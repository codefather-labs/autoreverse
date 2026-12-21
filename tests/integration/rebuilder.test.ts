import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli/index.js';
import type { CommandRunner } from '../../src/core/benchmark/apk-builder.js';
import {
  extractAsar,
  inspectAsar,
} from '../../src/core/desktop/asar-unpacker.js';
import {
  detectRebuildTargets,
  packDirectoryToAsar,
  rebuildReversedWorkspace,
} from '../../src/core/desktop/rebuilder.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('Cross-platform AutoReverse Rebuilder Engine & CLI (Task 46)', () => {
  it('auto-detects cmake, dotnet, and electron-asar targets and packs a valid round-trip .asar archive', async () => {
    const ws = await makeTempDir('ar-rebuild-detect-');
    await fs.writeFile(path.join(ws, 'CMakeLists.txt'), 'project(Demo C)\n', 'utf8');
    await fs.mkdir(path.join(ws, 'src', 'dotnet', 'OrderEngine'), { recursive: true });
    await fs.writeFile(
      path.join(ws, 'src', 'dotnet', 'OrderEngine', 'OrderEngine.csproj'),
      '<Project Sdk="Microsoft.NET.Sdk"></Project>\n',
      'utf8'
    );
    await fs.mkdir(path.join(ws, 'src', 'electron', 'renderer'), { recursive: true });
    await fs.writeFile(
      path.join(ws, 'src', 'electron', 'package.json'),
      JSON.stringify({ name: 'demo-electron', version: '1.0.0', main: 'main.js' }),
      'utf8'
    );
    await fs.writeFile(
      path.join(ws, 'src', 'electron', 'main.js'),
      'console.log("rebuilt-electron");\n',
      'utf8'
    );
    await fs.writeFile(
      path.join(ws, 'src', 'electron', 'renderer', 'index.js'),
      'export const ok = 42;\n',
      'utf8'
    );

    const targets = await detectRebuildTargets(ws);
    expect(targets.map((t) => t.kind)).toEqual(['cmake', 'dotnet', 'electron-asar']);

    const outAsar = path.join(ws, 'rebuilt', 'app.asar');
    const packed = await packDirectoryToAsar(path.join(ws, 'src', 'electron'), outAsar);
    expect(packed.filesPacked).toBe(3);
    expect(packed.sizeBytes).toBeGreaterThan(64);

    const inspected = await inspectAsar(outAsar);
    expect(inspected.totalFiles).toBe(3);
    expect(inspected.packageJson?.name).toBe('demo-electron');

    const extractedDir = path.join(ws, 'extracted-back');
    const extracted = await extractAsar(outAsar, extractedDir);
    expect(extracted.extractedFiles).toHaveLength(3);
    const roundTripMain = await fs.readFile(path.join(extractedDir, 'main.js'), 'utf8');
    expect(roundTripMain).toContain('rebuilt-electron');
  });

  it('runs mocked CMake + dotnet rebuilds, falls back honestly to syntax-only when linking fails, and emits rebuild:engine_verified callback', async () => {
    const ws = await makeTempDir('ar-rebuild-mock-');
    const fakeBin = await makeTempDir('ar-rebuild-bin-');
    const isWin = process.platform === 'win32';

    // Create stub executables on a controlled PATH so whichBinary finds cmake, gcc, dotnet
    for (const tool of isWin ? ['cmake.exe', 'cl.exe', 'dotnet.exe'] : ['cmake', 'gcc', 'dotnet']) {
      const p = path.join(fakeBin, tool);
      await fs.writeFile(p, '#!/bin/sh\nexit 0\n', 'utf8');
      if (!isWin) await fs.chmod(p, 0o755);
    }

    await fs.mkdir(path.join(ws, 'include'), { recursive: true });
    await fs.mkdir(path.join(ws, 'src', 'native'), { recursive: true });
    await fs.mkdir(path.join(ws, 'src', 'dotnet', 'App'), { recursive: true });
    await fs.writeFile(path.join(ws, 'CMakeLists.txt'), 'project(BigApp C)\n', 'utf8');
    await fs.writeFile(path.join(ws, 'include', 'ghidra_types.h'), '#include <stdint.h>\n', 'utf8');
    await fs.writeFile(path.join(ws, 'include', 'BigApp.h'), 'int add(int a, int b);\n', 'utf8');
    await fs.writeFile(path.join(ws, 'src', 'native', 'BigApp.c'), 'int add(int a, int b) { return a + b; }\n', 'utf8');
    await fs.writeFile(
      path.join(ws, 'src', 'dotnet', 'App', 'App.csproj'),
      '<Project Sdk="Microsoft.NET.Sdk"></Project>\n',
      'utf8'
    );

    const receivedCallbacks: Array<{ label: string; text: string }> = [];
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        try {
          const parsed = JSON.parse(body) as { label: string; text: string };
          receivedCallbacks.push(parsed);
        } catch {
          // ignore
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ result: 'handled' }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;
    const cbUrl = `http://127.0.0.1:${port}/callback/test`;

    try {
      const invoked: Array<{ cmd: string; args: string[] }> = [];
      const mockRunner: CommandRunner = async (cmd, args) => {
        invoked.push({ cmd: path.basename(cmd), args });
        if (path.basename(cmd).startsWith('cmake') && args.includes('--build')) {
          throw new Error('undefined reference to Qt6::QApplication');
        }
        if (path.basename(cmd).startsWith('dotnet')) {
          const outIdx = args.indexOf('-o');
          const outDir = outIdx >= 0 ? args[outIdx + 1] : '';
          await fs.mkdir(outDir, { recursive: true });
          await fs.writeFile(path.join(outDir, 'App.dll'), Buffer.from('MZ-stub'));
        }
        return { stdout: 'ok', stderr: '' };
      };

      const report = await rebuildReversedWorkspace({
        workspaceDir: ws,
        runner: mockRunner,
        env: { PATH: fakeBin },
        callbackUrl: cbUrl,
      });

      expect(report.overallStatus).toBe('partial');
      const cmakeTarget = report.targets.find((t) => t.kind === 'cmake');
      const dotnetTarget = report.targets.find((t) => t.kind === 'dotnet');

      expect(cmakeTarget?.status).toBe('syntax-only');
      expect(cmakeTarget?.syntaxUnits?.length).toBe(2);
      expect(cmakeTarget?.syntaxUnits?.every((u) => u.ok)).toBe(true);
      expect(cmakeTarget?.error).toContain('Qt6::QApplication');

      expect(dotnetTarget?.status).toBe('built');
      expect(dotnetTarget?.artifacts.some((a) => a.endsWith('App.dll'))).toBe(true);

      expect(fsSync.existsSync(report.reportPath)).toBe(true);
      expect(receivedCallbacks.some((c) => c.label === 'rebuild:engine_verified')).toBe(true);
      expect(invoked.some((i) => i.cmd.startsWith('cmake'))).toBe(true);
      expect(invoked.some((i) => i.cmd.startsWith('dotnet'))).toBe(true);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('executes runCli rebuild --json cleanly on an Electron workspace', async () => {
    const ws = await makeTempDir('ar-rebuild-cli-');
    await fs.mkdir(path.join(ws, 'src', 'electron'), { recursive: true });
    await fs.writeFile(
      path.join(ws, 'src', 'electron', 'package.json'),
      JSON.stringify({ name: 'cli-electron-test', main: 'index.js' }),
      'utf8'
    );
    await fs.writeFile(path.join(ws, 'src', 'electron', 'index.js'), 'module.exports = 1;\n', 'utf8');

    const lines: string[] = [];
    const code = await runCli(['rebuild', ws, '--json'], {
      log: (l) => lines.push(l),
      error: (l) => lines.push(l),
    });

    expect(code).toBe(0);
    const parsed = JSON.parse(lines.join('\n')) as {
      overallStatus: string;
      artifacts: string[];
    };
    expect(parsed.overallStatus).toBe('built');
    expect(parsed.artifacts).toHaveLength(1);
    expect(parsed.artifacts[0].endsWith('app.asar')).toBe(true);
  });
});
