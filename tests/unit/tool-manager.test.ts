import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { PINNED_TOOLS, ToolManager } from '../../src/core/tools/tool-manager.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('ToolManager', () => {
  it('computes pinned managed paths under custom toolsDir', () => {
    const customDir = path.join(os.tmpdir(), 'custom-tools');
    const manager = new ToolManager({ toolsDir: customDir });
    const jadxBin = process.platform === 'win32' ? 'jadx.bat' : 'jadx';
    expect(manager.getManagedJadxBinPath()).toBe(
      path.join(customDir, `jadx-${PINNED_TOOLS.jadx.version}`, 'bin', jadxBin)
    );
    expect(manager.getManagedApktoolJarPath()).toBe(
      path.join(customDir, 'apktool', `apktool_${PINNED_TOOLS.apktool.version}.jar`)
    );
  });

  it('detects synthetic Android SDK with highest build-tools and platform versions', async () => {
    const sdkRoot = await makeTempDir('autoreverse-sdk-');
    const btOld = path.join(sdkRoot, 'build-tools', '34.0.0');
    const btNew = path.join(sdkRoot, 'build-tools', '36.0.0');
    const plat35 = path.join(sdkRoot, 'platforms', 'android-35');
    const plat37 = path.join(sdkRoot, 'platforms', 'android-37.0');

    await fs.mkdir(btOld, { recursive: true });
    await fs.mkdir(btNew, { recursive: true });
    await fs.mkdir(plat35, { recursive: true });
    await fs.mkdir(plat37, { recursive: true });

    for (const tool of ['aapt2', 'd8', 'apksigner', 'zipalign']) {
      await fs.writeFile(path.join(btNew, tool), '#!/bin/sh\n');
    }
    await fs.writeFile(path.join(plat35, 'android.jar'), 'jar');
    await fs.writeFile(path.join(plat37, 'android.jar'), 'jar');

    const manager = new ToolManager({ androidSdkRoot: sdkRoot });
    const sdk = await manager.detectAndroidSdk();

    expect(sdk.available).toBe(true);
    expect(sdk.buildToolsVersion).toBe('36.0.0');
    expect(sdk.platformVersion).toBe('android-37.0');
    expect(sdk.aapt2Path).toBe(path.join(btNew, 'aapt2'));
    expect(sdk.d8Path).toBe(path.join(btNew, 'd8'));
    expect(sdk.androidJarPath).toBe(path.join(plat37, 'android.jar'));
  });

  it('detects synthetic Ghidra installation via ghidraInstallDir', async () => {
    const root = await makeTempDir('autoreverse-ghidra-');
    const ghidraDir = path.join(root, 'ghidra_12.1.4_PUBLIC');
    const supportDir = path.join(ghidraDir, 'support');
    await fs.mkdir(supportDir, { recursive: true });
    await fs.writeFile(path.join(supportDir, 'analyzeHeadless'), '#!/bin/sh\n');

    const manager = new ToolManager({ ghidraInstallDir: ghidraDir });
    const status = await manager.detectGhidra();

    expect(status.available).toBe(true);
    expect(status.version).toBe('12.1.4');
    expect(status.path).toBe(path.join(supportDir, 'analyzeHeadless'));
    expect(status.source).toBe('env');
  });

  it('reports unreachable Ollama endpoint cleanly without throwing', async () => {
    const manager = new ToolManager({ ollamaEndpoint: 'http://127.0.0.1:1' });
    const ollama = await manager.detectOllama();
    expect(ollama.running).toBe(false);
    expect(ollama.models).toEqual([]);
  });
});
