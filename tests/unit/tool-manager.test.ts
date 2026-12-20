import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  PINNED_TOOLS,
  ToolManager,
  isMacOsJavaRuntimeStubOutput,
} from '../../src/core/tools/tool-manager.js';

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

  it('recognizes Apple macOS /usr/bin/java stub output and rejects stub java binaries', async () => {
    expect(
      isMacOsJavaRuntimeStubOutput(
        'The operation couldn’t be completed. Unable to locate a Java Runtime.\nPlease visit http://www.java.com for information on installing Java.'
      )
    ).toBe(true);
    expect(isMacOsJavaRuntimeStubOutput('openjdk version "21.0.5" 2024-10-15')).toBe(false);

    if (process.platform === 'win32') return;

    const fakeBinDir = await makeTempDir('autoreverse-macos-stub-');
    const stubJava = path.join(fakeBinDir, 'java');
    await fs.writeFile(
      stubJava,
      '#!/bin/sh\necho "The operation couldn\'t be completed. Unable to locate a Java Runtime." >&2\nexit 1\n',
      { mode: 0o755 }
    );

    const manager = new ToolManager({
      platform: 'darwin',
      homeDir: fakeBinDir,
      env: { PATH: fakeBinDir },
    });
    const javaStatus = await manager.detectJavaTool('java', ['-version']);
    // Must not report the failing Apple stub as available (even if real Homebrew/Library JDK exists on a macOS host, path must not be stubJava).
    expect(javaStatus.path).not.toBe(stubJava);
    if (process.platform === 'linux') {
      expect(javaStatus.available).toBe(false);
      expect(javaStatus.source).toBe('missing');
    }
  });

  it('prefers working JAVA_HOME/bin/java over a broken stub on PATH and detects ~/Applications Ghidra on darwin', async () => {
    if (process.platform === 'win32') return;

    const root = await makeTempDir('autoreverse-macos-jdk-');
    const stubDir = path.join(root, 'stub-bin');
    const jdkBinDir = path.join(root, 'jdk-21', 'bin');
    const ghidraSupportDir = path.join(root, 'Applications', 'ghidra_12.2_PUBLIC', 'support');
    await fs.mkdir(stubDir, { recursive: true });
    await fs.mkdir(jdkBinDir, { recursive: true });
    await fs.mkdir(ghidraSupportDir, { recursive: true });

    await fs.writeFile(
      path.join(stubDir, 'java'),
      '#!/bin/sh\necho "Unable to locate a Java Runtime." >&2\nexit 1\n',
      { mode: 0o755 }
    );
    await fs.writeFile(
      path.join(jdkBinDir, 'java'),
      '#!/bin/sh\necho \'openjdk version "21.0.6"\' >&2\nexit 0\n',
      { mode: 0o755 }
    );
    await fs.writeFile(path.join(ghidraSupportDir, 'analyzeHeadless'), '#!/bin/sh\n', {
      mode: 0o755,
    });

    const manager = new ToolManager({
      platform: 'darwin',
      homeDir: root,
      env: {
        PATH: stubDir,
        JAVA_HOME: path.join(root, 'jdk-21'),
      },
    });

    const javaStatus = await manager.detectJavaTool('java', ['-version']);
    expect(javaStatus.available).toBe(true);
    expect(javaStatus.source).toBe('env');
    expect(javaStatus.path).toBe(path.join(jdkBinDir, 'java'));
    expect(javaStatus.version).toContain('21.0.6');

    const ghidraStatus = await manager.detectGhidra();
    expect(ghidraStatus.available).toBe(true);
    expect(ghidraStatus.version).toBe('12.2');
    expect(ghidraStatus.path).toBe(path.join(ghidraSupportDir, 'analyzeHeadless'));
  });
});
