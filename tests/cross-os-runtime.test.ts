import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  resolveGrammarWasmPath,
  resolveRuntimeWasmPath,
} from '../src/core/ast/tree-sitter-loader.js';
import { resolveDefaultGhidraScriptDir } from '../src/core/native/ghidra-runner.js';
import { parseDarwinVmStatAvailableMb } from '../src/core/process/memory-budget.js';
import {
  buildWindowsCmdCommandLine,
  resolveSpawnSpec,
} from '../src/core/process/streaming-runner.js';
import {
  getDefaultToolsDir,
  ToolManager,
  whichBinary,
} from '../src/core/tools/tool-manager.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  delete process.env.AUTOREVERSE_RESOURCES_PATH;
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('cross-OS process spawn & Windows .bat/.cmd handling', () => {
  it('wraps .bat and .cmd scripts on win32 via cmd.exe /d /s /c with safe quoting', () => {
    const bat = 'C:\\Users\\madwh\\ghidra 12.2\\support\\analyzeHeadless.bat';
    const args = ['C:\\Temp\\proj dir\\', 'ar_demo', '-import', 'C:\\My Apps\\multitool.exe'];
    const spec = resolveSpawnSpec(bat, args, 'win32', {
      ComSpec: 'C:\\Windows\\System32\\cmd.exe',
    });

    expect(spec.command).toBe('C:\\Windows\\System32\\cmd.exe');
    expect(spec.windowsVerbatimArguments).toBe(true);
    expect(spec.args.slice(0, 3)).toEqual(['/d', '/s', '/c']);
    expect(spec.args[3]).toBe(
      `"\"${bat}\" \"C:\\Temp\\proj dir\\\\\" ar_demo -import \"C:\\My Apps\\multitool.exe\""`
    );
  });

  it('spawns native .exe on win32 and POSIX scripts directly without cmd.exe', () => {
    const winExe = resolveSpawnSpec('C:\\Program Files\\Java\\bin\\java.exe', ['-version'], 'win32');
    expect(winExe.command).toBe('C:\\Program Files\\Java\\bin\\java.exe');
    expect(winExe.args).toEqual(['-version']);
    expect(winExe.windowsVerbatimArguments).toBe(false);

    const linuxScript = resolveSpawnSpec('/opt/ghidra/support/analyzeHeadless', ['-import', 'a.so'], 'linux');
    expect(linuxScript.command).toBe('/opt/ghidra/support/analyzeHeadless');
    expect(linuxScript.windowsVerbatimArguments).toBe(false);
  });

  it('rejects control characters in Windows cmd tokens', () => {
    expect(() => buildWindowsCmdCommandLine('tool.bat', ['ok', 'bad\nwhoami'])).toThrow(
      /control characters/i
    );
  });
});

describe('cross-OS ToolManager default dirs, PATHEXT & mocked OS layouts', () => {
  it('resolves OS-native default tools directory on win32, darwin, linux, and env override', () => {
    expect(
      getDefaultToolsDir('win32', { LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local' }, 'C:\\Users\\alice')
    ).toBe('C:\\Users\\alice\\AppData\\Local\\AutoReverse\\tools');

    expect(getDefaultToolsDir('win32', {}, 'C:\\Users\\alice')).toBe(
      'C:\\Users\\alice\\AppData\\Local\\AutoReverse\\tools'
    );

    expect(getDefaultToolsDir('darwin', {}, '/Users/alice')).toBe(
      '/Users/alice/Library/Application Support/AutoReverse/tools'
    );

    expect(getDefaultToolsDir('linux', {}, '/home/alice')).toBe(
      '/home/alice/.local/share/autoreverse/tools'
    );

    expect(
      getDefaultToolsDir('win32', { AUTOREVERSE_TOOLS_DIR: 'D:\\CustomTools' }, 'C:\\Users\\alice')
    ).toBe('D:\\CustomTools');
  });

  it('resolves Windows PATHEXT binaries (.exe / .bat) in whichBinary without Unix X_OK', async () => {
    const binDir = await makeTempDir('ar-win-path-');
    const javaExe = path.join(binDir, 'java.exe');
    const jadxBat = path.join(binDir, 'jadx.bat');
    await fs.writeFile(javaExe, 'MZ', 'utf8');
    await fs.writeFile(jadxBat, '@echo off', 'utf8');

    const env: NodeJS.ProcessEnv = {
      PATH: binDir,
      PATHEXT: '.EXE;.CMD;.BAT',
    };

    expect(await whichBinary('java', 'win32', env)).toBe(javaExe);
    expect(await whichBinary('jadx', 'win32', env)).toBe(jadxBat);
    expect(await whichBinary('nonexistent_tool_xyz', 'win32', env)).toBeUndefined();
  });

  it('auto-detects Windows Ghidra (analyzeHeadless.bat), managed jadx.bat, ilspycmd.exe, and Android SDK', async () => {
    const fakeHome = await makeTempDir('ar-win-home-');
    const fakeTools = path.join(fakeHome, 'AppData', 'Local', 'AutoReverse', 'tools');

    // Mock C:\Users\madwh\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat layout
    const ghidraSupport = path.join(fakeHome, 'ghidra_12.2_PUBLIC', 'support');
    await fs.mkdir(ghidraSupport, { recursive: true });
    const analyzeBat = path.join(ghidraSupport, 'analyzeHeadless.bat');
    await fs.writeFile(analyzeBat, '@echo off\r\n', 'utf8');

    // Mock managed JADX Windows bin/jadx.bat
    const jadxBinDir = path.join(fakeTools, 'jadx-1.5.7', 'bin');
    await fs.mkdir(jadxBinDir, { recursive: true });
    const jadxBat = path.join(jadxBinDir, 'jadx.bat');
    await fs.writeFile(jadxBat, '@echo off\r\n', 'utf8');

    // Mock .dotnet/tools/ilspycmd.exe
    const dotnetTools = path.join(fakeHome, '.dotnet', 'tools');
    await fs.mkdir(dotnetTools, { recursive: true });
    const ilspyExe = path.join(dotnetTools, 'ilspycmd.exe');
    await fs.writeFile(ilspyExe, 'MZ', 'utf8');

    // Mock %LOCALAPPDATA%\Android\Sdk
    const localAppData = path.join(fakeHome, 'AppData', 'Local');
    const sdkRoot = path.join(localAppData, 'Android', 'Sdk');
    const btDir = path.join(sdkRoot, 'build-tools', '35.0.0');
    const platDir = path.join(sdkRoot, 'platforms', 'android-35');
    await fs.mkdir(btDir, { recursive: true });
    await fs.mkdir(platDir, { recursive: true });
    await fs.writeFile(path.join(btDir, 'aapt2.exe'), 'MZ', 'utf8');
    await fs.writeFile(path.join(btDir, 'd8.bat'), '@echo off', 'utf8');
    await fs.writeFile(path.join(btDir, 'apksigner.bat'), '@echo off', 'utf8');
    await fs.writeFile(path.join(btDir, 'zipalign.exe'), 'MZ', 'utf8');
    await fs.writeFile(path.join(platDir, 'android.jar'), 'PK', 'utf8');

    const tm = new ToolManager({
      platform: 'win32',
      homeDir: fakeHome,
      toolsDir: fakeTools,
      env: {
        LOCALAPPDATA: localAppData,
        PATH: '',
      },
    });

    const ghidra = await tm.detectGhidra();
    expect(ghidra.available).toBe(true);
    expect(ghidra.path).toBe(analyzeBat);
    expect(ghidra.version).toBe('12.2');

    expect(tm.getManagedJadxBinPath()).toBe(jadxBat);
    const jadx = await tm.detectJadx();
    expect(jadx.available).toBe(true);
    expect(jadx.path).toBe(jadxBat);
    expect(jadx.source).toBe('managed');

    const ilspy = await tm.detectIlspy();
    expect(ilspy.available).toBe(true);
    expect(ilspy.path).toBe(ilspyExe);

    const sdk = await tm.detectAndroidSdk();
    expect(sdk.available).toBe(true);
    expect(sdk.sdkRoot).toBe(sdkRoot);
    expect(sdk.aapt2Path).toBe(path.join(btDir, 'aapt2.exe'));
    expect(sdk.d8Path).toBe(path.join(btDir, 'd8.bat'));
    expect(sdk.apksignerPath).toBe(path.join(btDir, 'apksigner.bat'));
    expect(sdk.zipalignPath).toBe(path.join(btDir, 'zipalign.exe'));
  });

  it('resolves Tree-sitter WASMs and Ghidra script dir from AUTOREVERSE_RESOURCES_PATH', async () => {
    const fakeRes = await makeTempDir('ar-resources-');
    const tsDir = path.join(fakeRes, 'tree-sitter');
    const grammarsDir = path.join(fakeRes, 'tree-sitter-wasms');
    const ghidraScriptDir = path.join(fakeRes, 'scripts', 'ghidra');
    await fs.mkdir(tsDir, { recursive: true });
    await fs.mkdir(grammarsDir, { recursive: true });
    await fs.mkdir(ghidraScriptDir, { recursive: true });
    await fs.writeFile(path.join(tsDir, 'tree-sitter.wasm'), Buffer.from([0x00, 0x61, 0x73, 0x6d]));
    await fs.writeFile(
      path.join(grammarsDir, 'tree-sitter-c.wasm'),
      Buffer.from([0x00, 0x61, 0x73, 0x6d])
    );
    await fs.writeFile(path.join(ghidraScriptDir, 'ExportDecompiledC.java'), '// mock');

    process.env.AUTOREVERSE_RESOURCES_PATH = fakeRes;

    expect(resolveRuntimeWasmPath()).toBe(path.join(tsDir, 'tree-sitter.wasm'));
    expect(resolveGrammarWasmPath('c')).toBe(path.join(grammarsDir, 'tree-sitter-c.wasm'));
    expect(resolveDefaultGhidraScriptDir()).toBe(ghidraScriptDir);
  });

  it('parses macOS Apple Silicon vm_stat reclaimable RAM (16384-byte pages)', () => {
    const sample = [
      'Mach Virtual Memory Statistics: (page size of 16384 bytes)',
      'Pages free:                              270002.',
      'Pages active:                            332385.',
      'Pages inactive:                          313689.',
      'Pages speculative:                        17796.',
      'Pages wired down:                         78804.',
      'Pages purgeable:                           1352.',
    ].join('\n');
    const availMb = parseDarwinVmStatAvailableMb(sample);
    // (270002 + 313689 + 17796 + 1352) * 16384 / (1024 * 1024) = 9419.35 MB
    expect(availMb).toBe(9419);
  });
});
