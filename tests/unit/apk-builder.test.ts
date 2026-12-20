import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ensureDebugKeystore,
  resolveAndroidProjectPaths,
  type CommandRunner,
} from '../../src/core/benchmark/apk-builder.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('ApkBuilder unit tests', () => {
  it('resolves canonical Android project paths', () => {
    const base = path.resolve('/work/sample');
    const p = resolveAndroidProjectPaths('/work/sample');
    expect(p.manifestPath).toBe(path.join(base, 'app', 'src', 'main', 'AndroidManifest.xml'));
    expect(p.resDir).toBe(path.join(base, 'app', 'src', 'main', 'res'));
    expect(p.javaDir).toBe(path.join(base, 'app', 'src', 'main', 'java'));
    expect(p.assetsDir).toBe(path.join(base, 'app', 'src', 'main', 'assets'));
  });

  it('creates debug keystore via keytool only when absent', async () => {
    const dir = await makeTempDir('autoreverse-ks-');
    const ksPath = path.join(dir, 'debug.keystore');
    const calls: Array<{ cmd: string; args: string[] }> = [];

    const mockRunner: CommandRunner = async (cmd, args) => {
      calls.push({ cmd, args });
      await fs.writeFile(ksPath, 'fake-keystore');
      return { stdout: '', stderr: '' };
    };

    await ensureDebugKeystore(ksPath, '/usr/bin/keytool', mockRunner);
    expect(calls).toHaveLength(1);
    expect(calls[0].cmd).toBe('/usr/bin/keytool');
    expect(calls[0].args).toContain('-genkeypair');

    // Second call skips keytool since keystore already exists
    await ensureDebugKeystore(ksPath, '/usr/bin/keytool', mockRunner);
    expect(calls).toHaveLength(1);
  });
});
