import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CLI_VERSION, extractCliArgs, runCli } from '../src/cli/index.js';

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('standalone packaged CLI + GUI dispatch and multi-OS packaging config', () => {
  it('distinguishes packaged GUI launch from packaged CLI subcommands', () => {
    expect(extractCliArgs(['C:\\Apps\\AutoReverse.exe'], { isPackaged: true })).toBeNull();
    expect(
      extractCliArgs(['C:\\Apps\\AutoReverse.exe', '--no-sandbox'], { isPackaged: true })
    ).toBeNull();
    expect(
      extractCliArgs(['C:\\Apps\\AutoReverse.exe', 'tools', '--json'], { isPackaged: true })
    ).toEqual(['tools', '--json']);
    expect(
      extractCliArgs(
        ['C:\\Apps\\AutoReverse.exe', '--no-sandbox', 'reverse', 'C:\\bin\\demo.exe', '-o', 'C:\\out'],
        { isPackaged: true }
      )
    ).toEqual(['reverse', 'C:\\bin\\demo.exe', '-o', 'C:\\out']);
    expect(
      extractCliArgs(['C:\\Apps\\AutoReverse.exe', '--cli', 'symbols', 'C:\\ws'], {
        isPackaged: true,
      })
    ).toEqual(['symbols', 'C:\\ws']);
    expect(
      extractCliArgs(['node', 'dist-electron/cli/index.js', 'tools', '--json'], {
        isPackaged: false,
      })
    ).toEqual(['tools', '--json']);
  });

  it('executes runCli tools --json and writes optional --log-file cleanly', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ar-cli-tools-'));
    tempDirs.push(tmp);
    const logPath = path.join(tmp, 'tools.log');

    const lines: string[] = [];
    const code = await runCli(['tools', '--json', '--log-file', logPath], {
      log: (l) => lines.push(l),
      error: (l) => lines.push(l),
    });

    expect(code).toBe(0);
    const parsed = JSON.parse(lines.join('\n')) as {
      version: string;
      platform: string;
      toolsDir: string;
      ghidra: { name: string };
      java: { name: string };
    };
    expect(parsed.version).toBe(CLI_VERSION);
    expect(parsed.platform).toBe(process.platform);
    expect(parsed.toolsDir).toBeTruthy();
    expect(parsed.ghidra.name).toBe('ghidra');
    expect(parsed.java.name).toBe('java');

    const logged = await fs.readFile(logPath, 'utf8');
    expect(logged).toContain('"ghidra"');
  });

  it('executes runCli symbols --json on a workspace directory', async () => {
    const ws = await fs.mkdtemp(path.join(os.tmpdir(), 'ar-cli-syms-'));
    tempDirs.push(ws);
    await fs.mkdir(path.join(ws, 'src', 'native'), { recursive: true });
    await fs.writeFile(
      path.join(ws, 'src', 'native', 'sample.c'),
      'int add_numbers(int a, int b) { return a + b; }\n',
      'utf8'
    );

    const lines: string[] = [];
    const code = await runCli(['symbols', ws, '--query', 'add_numbers', '--json'], {
      log: (l) => lines.push(l),
      error: (l) => lines.push(l),
    });

    expect(code).toBe(0);
    const parsed = JSON.parse(lines.join('\n')) as {
      stats: { functions: number };
      symbols: Array<{ canonicalName: string }>;
    };
    expect(parsed.stats.functions).toBeGreaterThanOrEqual(1);
    expect(parsed.symbols.some((s) => s.canonicalName === 'add_numbers')).toBe(true);
  });

  it('bundles valid multi-resolution Windows ICO, macOS ICNS, and multi-OS electron-builder targets', async () => {
    const repoRoot = path.resolve(process.cwd());
    const ico = await fs.readFile(path.join(repoRoot, 'assets', 'autoreverse-icon.ico'));
    // ICO header: reserved=0x0000, type=0x0001, count>=4
    expect(ico.readUInt16LE(0)).toBe(0);
    expect(ico.readUInt16LE(2)).toBe(1);
    expect(ico.readUInt16LE(4)).toBeGreaterThanOrEqual(4);

    const icns = await fs.readFile(path.join(repoRoot, 'assets', 'autoreverse-icon.icns'));
    expect(icns.subarray(0, 4).toString('ascii')).toBe('icns');
    expect(icns.length).toBeGreaterThan(10_000);

    const pkg = JSON.parse(await fs.readFile(path.join(repoRoot, 'package.json'), 'utf8')) as {
      version?: string;
      scripts?: Record<string, string>;
      build?: {
        afterPack?: string;
        extraResources?: Array<{ from: string; to: string; filter?: string[] }>;
        win?: { icon?: string; target?: Array<{ target: string }> };
        mac?: { icon?: string; target?: Array<{ target: string }> };
        nsis?: { oneClick?: boolean };
      };
    };

    expect(pkg.version).toBe('0.6.0');
    expect(pkg.build?.afterPack).toBe('scripts/mac/after-pack.cjs');
    const ghidraRes = pkg.build?.extraResources?.find((r) => r.from === 'scripts/ghidra');
    expect(ghidraRes?.filter).toEqual(
      expect.arrayContaining([
        'ExportDecompiledC.java',
        'ConfigureFastAnalysis.java',
        'ConfigureAccurateAnalysis.java',
      ])
    );
    expect(
      extractCliArgs(['/app/AutoReverse', 'rebuild', '/tmp/ws', '--json'], { isPackaged: true })
    ).toEqual(['rebuild', '/tmp/ws', '--json']);
    const req = createRequire(import.meta.url);
    const afterPackFn = req('../scripts/mac/after-pack.cjs') as (ctx: {
      electronPlatformName: string;
    }) => Promise<void>;
    await expect(afterPackFn({ electronPlatformName: 'linux' })).resolves.toBeUndefined();
    expect(pkg.scripts?.['package:win']).toContain('--win');
    expect(pkg.scripts?.['package:mac']).toContain('--mac');
    expect(pkg.build?.win?.icon).toBe('assets/autoreverse-icon.ico');
    expect(pkg.build?.win?.target?.map((t) => t.target)).toEqual(
      expect.arrayContaining(['nsis', 'zip'])
    );
    expect(pkg.build?.nsis?.oneClick).toBe(false);
    expect(pkg.build?.mac?.icon).toBe('assets/autoreverse-icon.icns');
    expect(pkg.build?.mac?.target?.map((t) => t.target)).toEqual(
      expect.arrayContaining(['dmg', 'zip'])
    );
  });
});
