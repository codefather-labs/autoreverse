import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { resolveSpawnSpec } from '../process/streaming-runner.js';

export const PINNED_TOOLS = {
  jadx: {
    version: '1.5.7',
    url: 'https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip',
  },
  apktool: {
    version: '3.0.3',
    url: 'https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar',
  },
} as const;

export interface ToolStatus {
  name: string;
  available: boolean;
  path?: string;
  version?: string;
  source?: 'system' | 'managed' | 'env' | 'missing';
  error?: string;
}

export interface AndroidSdkInfo {
  available: boolean;
  sdkRoot?: string;
  buildToolsDir?: string;
  buildToolsVersion?: string;
  aapt2Path?: string;
  d8Path?: string;
  apksignerPath?: string;
  zipalignPath?: string;
  androidJarPath?: string;
  platformVersion?: string;
}

export interface OllamaStatus extends ToolStatus {
  endpoint: string;
  running: boolean;
  models: string[];
}

export interface ToolEnvironmentReport {
  toolsDir: string;
  java: ToolStatus;
  javac: ToolStatus;
  keytool: ToolStatus;
  jadx: ToolStatus;
  apktool: ToolStatus;
  androidSdk: AndroidSdkInfo;
  ghidra: ToolStatus;
  readelf: ToolStatus;
  nm: ToolStatus;
  objdump: ToolStatus;
  gcc: ToolStatus;
  ilspycmd: ToolStatus;
  ollama: OllamaStatus;
}

export interface ToolManagerOptions {
  toolsDir?: string;
  jadxVersion?: string;
  jadxUrl?: string;
  apktoolVersion?: string;
  apktoolUrl?: string;
  androidSdkRoot?: string;
  ghidraInstallDir?: string;
  ollamaEndpoint?: string;
  callbackUrl?: string;
  /** Override host platform (defaults to `process.platform`; useful for cross-OS tests). */
  platform?: NodeJS.Platform;
  /** Override home directory (defaults to `os.homedir()`). */
  homeDir?: string;
  /** Override environment variables (defaults to `process.env`). */
  env?: NodeJS.ProcessEnv;
}

export function getDefaultToolsDir(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
  homeDir: string = os.homedir()
): string {
  if (env.AUTOREVERSE_TOOLS_DIR) {
    return env.AUTOREVERSE_TOOLS_DIR;
  }
  const pathLib = platform === 'win32' ? path.win32 : path.posix;
  if (platform === 'win32') {
    const localAppData = env.LOCALAPPDATA || pathLib.join(homeDir, 'AppData', 'Local');
    return pathLib.join(localAppData, 'AutoReverse', 'tools');
  }
  if (platform === 'darwin') {
    return pathLib.join(homeDir, 'Library', 'Application Support', 'AutoReverse', 'tools');
  }
  return pathLib.join(homeDir, '.local', 'share', 'autoreverse', 'tools');
}

function isZipMagic(buf: Buffer): boolean {
  return buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04;
}

export async function whichBinary(
  name: string,
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env
): Promise<string | undefined> {
  const pathEnv = env.PATH || env.Path || '';
  const delimiter = platform === 'win32' ? ';' : ':';
  const accessMode = platform === 'win32' ? fsSync.constants.F_OK : fsSync.constants.X_OK;

  const candidateNames: string[] = [name];
  if (platform === 'win32') {
    const rawPathext = env.PATHEXT || '.EXE;.CMD;.BAT;.COM';
    const exts = rawPathext
      .split(';')
      .map((e) => e.trim())
      .filter((e) => e.startsWith('.'));
    const lowerName = name.toLowerCase();
    const alreadyHasExt = exts.some((e) => lowerName.endsWith(e.toLowerCase()));
    if (!alreadyHasExt) {
      const seen = new Set<string>([lowerName]);
      for (const ext of exts) {
        for (const variant of [ext.toLowerCase(), ext.toUpperCase()]) {
          const full = `${name}${variant}`;
          if (!seen.has(full)) {
            seen.add(full);
            candidateNames.push(full);
          }
        }
      }
    }
  }

  for (const dir of pathEnv.split(delimiter)) {
    const trimmedDir = dir.trim().replace(/^"(.*)"$/, '$1');
    if (!trimmedDir) continue;
    for (const candidateName of candidateNames) {
      const candidate = path.join(trimmedDir, candidateName);
      try {
        await fs.access(candidate, accessMode);
        const stat = await fs.stat(candidate);
        if (stat.isFile()) return candidate;
      } catch {
        // continue searching PATH
      }
    }
  }
  return undefined;
}

export interface VersionProbeResult {
  ok: boolean;
  code: number | null;
  line?: string;
  output: string;
}

export function isMacOsJavaRuntimeStubOutput(output: string): boolean {
  return /unable to locate a java runtime/i.test(output);
}

async function runVersionProbeDetailed(
  bin: string,
  args: string[],
  timeoutMs = 8000,
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env
): Promise<VersionProbeResult> {
  return new Promise((resolve) => {
    let settled = false;
    let out = '';
    const spec = resolveSpawnSpec(bin, args, platform, env);
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(spec.command, spec.args, {
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        windowsVerbatimArguments: spec.windowsVerbatimArguments,
      });
    } catch {
      resolve({ ok: false, code: null, output: '' });
      return;
    }

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill();
      } catch {
        // ignore
      }
      resolve({ ok: false, code: null, output: out });
    }, timeoutMs);
    timer.unref?.();

    const onData = (chunk: Buffer | string) => {
      if (out.length < 4096) {
        out += chunk.toString();
      }
    };
    child.stdout?.on('data', onData);
    child.stderr?.on('data', onData);
    child.on('error', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ok: false, code: null, output: out });
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const firstLine = out
        .trim()
        .split(/\r?\n/)
        .find((l) => l.trim().length > 0);
      resolve({
        ok: code === 0,
        code,
        line: firstLine?.trim(),
        output: out,
      });
    });
  });
}

async function runVersionProbe(
  bin: string,
  args: string[],
  timeoutMs = 8000,
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env
): Promise<string | undefined> {
  const res = await runVersionProbeDetailed(bin, args, timeoutMs, platform, env);
  if (isMacOsJavaRuntimeStubOutput(res.output)) {
    return undefined;
  }
  return res.line;
}

function compareSemverLike(a: string, b: string): number {
  const pa = a.replace(/^android-/, '').split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = b.replace(/^android-/, '').split(/[^0-9]+/).filter(Boolean).map(Number);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pb[i] ?? 0) - (pa[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return b.localeCompare(a);
}

export class ToolManager {
  readonly toolsDir: string;
  private readonly jadxVersion: string;
  private readonly jadxUrl: string;
  private readonly apktoolVersion: string;
  private readonly apktoolUrl: string;
  private readonly androidSdkRoot?: string;
  private readonly ghidraInstallDir?: string;
  private readonly ollamaEndpoint: string;
  private readonly callbackUrl?: string;
  private readonly platform: NodeJS.Platform;
  private readonly homeDir: string;
  private readonly env: NodeJS.ProcessEnv;

  constructor(options: ToolManagerOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.homeDir = options.homeDir ?? os.homedir();
    this.env = options.env ?? process.env;
    this.toolsDir = options.toolsDir ?? getDefaultToolsDir(this.platform, this.env, this.homeDir);
    this.jadxVersion = options.jadxVersion ?? PINNED_TOOLS.jadx.version;
    this.jadxUrl = options.jadxUrl ?? PINNED_TOOLS.jadx.url;
    this.apktoolVersion = options.apktoolVersion ?? PINNED_TOOLS.apktool.version;
    this.apktoolUrl = options.apktoolUrl ?? PINNED_TOOLS.apktool.url;
    this.androidSdkRoot = options.androidSdkRoot;
    this.ghidraInstallDir = options.ghidraInstallDir;
    this.ollamaEndpoint = (options.ollamaEndpoint ?? this.env.OLLAMA_HOST ?? 'http://127.0.0.1:11434').replace(/\/+$/, '');
    this.callbackUrl = options.callbackUrl;
  }

  getManagedJadxBinPath(): string {
    const binName = this.platform === 'win32' ? 'jadx.bat' : 'jadx';
    return path.join(this.toolsDir, `jadx-${this.jadxVersion}`, 'bin', binName);
  }

  getManagedApktoolJarPath(): string {
    return path.join(this.toolsDir, 'apktool', `apktool_${this.apktoolVersion}.jar`);
  }

  async detectBinary(name: string, versionArgs: string[] = ['--version']): Promise<ToolStatus> {
    const binPath = await whichBinary(name, this.platform, this.env);
    if (!binPath) {
      return { name, available: false, source: 'missing' };
    }
    const probe = await runVersionProbeDetailed(binPath, versionArgs, 8000, this.platform, this.env);
    if (isMacOsJavaRuntimeStubOutput(probe.output)) {
      return { name, available: false, source: 'missing' };
    }
    return {
      name,
      available: true,
      path: binPath,
      version: probe.line,
      source: 'system',
    };
  }

  private async collectDarwinJdkBinDirs(): Promise<string[]> {
    const binDirs: string[] = [];

    for (const optRoot of ['/opt/homebrew/opt', '/usr/local/opt']) {
      if (!fsSync.existsSync(optRoot)) continue;
      try {
        const entries = (await fs.readdir(optRoot, { withFileTypes: true }))
          .filter((e) => (e.isDirectory() || e.isSymbolicLink()) && /^openjdk(?:@[0-9]+)?$/i.test(e.name))
          .map((e) => e.name)
          .sort(compareSemverLike);
        for (const name of entries) {
          binDirs.push(path.join(optRoot, name, 'libexec', 'openjdk.jdk', 'Contents', 'Home', 'bin'));
          binDirs.push(path.join(optRoot, name, 'bin'));
        }
      } catch {
        // ignore unreadable dir
      }
    }

    for (const jvmRoot of [
      '/Library/Java/JavaVirtualMachines',
      path.join(this.homeDir, 'Library', 'Java', 'JavaVirtualMachines'),
    ]) {
      if (!fsSync.existsSync(jvmRoot)) continue;
      try {
        const entries = (await fs.readdir(jvmRoot, { withFileTypes: true }))
          .filter((e) => e.isDirectory())
          .map((e) => e.name)
          .sort(compareSemverLike);
        for (const name of entries) {
          binDirs.push(path.join(jvmRoot, name, 'Contents', 'Home', 'bin'));
        }
      } catch {
        // ignore unreadable dir
      }
    }

    return binDirs;
  }

  async detectJavaTool(
    name: 'java' | 'javac' | 'keytool',
    versionArgs: string[]
  ): Promise<ToolStatus> {
    const binName = this.platform === 'win32' ? `${name}.exe` : name;
    const candidates: Array<{ path: string; source: 'env' | 'system' }> = [];
    const seen = new Set<string>();
    const addCandidate = (p: string, source: 'env' | 'system') => {
      if (seen.has(p)) return;
      seen.add(p);
      candidates.push({ path: p, source });
    };

    if (this.env.JAVA_HOME) {
      addCandidate(path.join(this.env.JAVA_HOME, 'bin', binName), 'env');
    }

    const fromPath = await whichBinary(name, this.platform, this.env);
    if (fromPath) {
      addCandidate(fromPath, 'system');
    }

    if (this.platform === 'darwin') {
      const darwinDirs = await this.collectDarwinJdkBinDirs();
      for (const dir of darwinDirs) {
        addCandidate(path.join(dir, binName), 'system');
      }
    }

    const requireZeroExit = name !== 'keytool';

    for (const candidate of candidates) {
      if (!fsSync.existsSync(candidate.path)) continue;
      const probe = await runVersionProbeDetailed(
        candidate.path,
        versionArgs,
        8000,
        this.platform,
        this.env
      );
      if (isMacOsJavaRuntimeStubOutput(probe.output)) {
        continue;
      }
      if (requireZeroExit && !probe.ok) {
        continue;
      }
      if (!probe.ok && !probe.line) {
        continue;
      }
      return {
        name,
        available: true,
        path: candidate.path,
        version: probe.line,
        source: candidate.source,
      };
    }

    return { name, available: false, source: 'missing' };
  }

  async detectJadx(): Promise<ToolStatus> {
    const managedPath = this.getManagedJadxBinPath();
    if (fsSync.existsSync(managedPath)) {
      const version = await runVersionProbe(managedPath, ['--version'], 8000, this.platform, this.env);
      return {
        name: 'jadx',
        available: true,
        path: managedPath,
        version: version || this.jadxVersion,
        source: 'managed',
      };
    }

    const systemPath = await whichBinary('jadx', this.platform, this.env);
    if (systemPath) {
      const version = await runVersionProbe(systemPath, ['--version'], 8000, this.platform, this.env);
      return {
        name: 'jadx',
        available: true,
        path: systemPath,
        version,
        source: 'system',
      };
    }

    return { name: 'jadx', available: false, source: 'missing' };
  }

  async detectApktool(): Promise<ToolStatus> {
    const managedJar = this.getManagedApktoolJarPath();
    if (fsSync.existsSync(managedJar)) {
      const java = await this.detectJavaTool('java', ['-version']);
      const version = java.available && java.path
        ? await runVersionProbe(java.path, ['-jar', managedJar, '--version'], 8000, this.platform, this.env)
        : this.apktoolVersion;
      return {
        name: 'apktool',
        available: true,
        path: managedJar,
        version: version || this.apktoolVersion,
        source: 'managed',
      };
    }

    const systemPath = await whichBinary('apktool', this.platform, this.env);
    if (systemPath) {
      const version = await runVersionProbe(systemPath, ['--version'], 8000, this.platform, this.env);
      return {
        name: 'apktool',
        available: true,
        path: systemPath,
        version,
        source: 'system',
      };
    }

    return { name: 'apktool', available: false, source: 'missing' };
  }

  async detectAndroidSdk(): Promise<AndroidSdkInfo> {
    const localAppData = this.env.LOCALAPPDATA || path.join(this.homeDir, 'AppData', 'Local');
    const candidates = [
      this.androidSdkRoot,
      this.env.ANDROID_SDK_ROOT,
      this.env.ANDROID_HOME,
      ...(this.platform === 'win32'
        ? [path.join(localAppData, 'Android', 'Sdk')]
        : this.platform === 'darwin'
          ? [path.join(this.homeDir, 'Library', 'Android', 'sdk')]
          : []),
      path.join(this.homeDir, 'Android', 'Sdk'),
      ...(this.platform === 'linux' ? ['/usr/lib/android-sdk'] : []),
    ].filter((p): p is string => Boolean(p));

    for (const root of candidates) {
      if (!fsSync.existsSync(root)) continue;

      const buildToolsRoot = path.join(root, 'build-tools');
      let buildToolsVersion: string | undefined;
      let buildToolsDir: string | undefined;
      if (fsSync.existsSync(buildToolsRoot)) {
        const entries = (await fs.readdir(buildToolsRoot, { withFileTypes: true }))
          .filter((d) => d.isDirectory())
          .map((d) => d.name)
          .sort(compareSemverLike);
        if (entries.length > 0) {
          buildToolsVersion = entries[0];
          buildToolsDir = path.join(buildToolsRoot, buildToolsVersion);
        }
      }

      const platformsRoot = path.join(root, 'platforms');
      let platformVersion: string | undefined;
      let androidJarPath: string | undefined;
      if (fsSync.existsSync(platformsRoot)) {
        const entries = (await fs.readdir(platformsRoot, { withFileTypes: true }))
          .filter((d) => d.isDirectory() && d.name.startsWith('android-'))
          .map((d) => d.name)
          .sort(compareSemverLike);
        for (const entry of entries) {
          const jar = path.join(platformsRoot, entry, 'android.jar');
          if (fsSync.existsSync(jar)) {
            platformVersion = entry;
            androidJarPath = jar;
            break;
          }
        }
      }

      const pick = (names: string[]): string | undefined => {
        if (!buildToolsDir) return undefined;
        for (const name of names) {
          const p = path.join(buildToolsDir, name);
          if (fsSync.existsSync(p)) return p;
        }
        return undefined;
      };

      const aapt2Path = pick(this.platform === 'win32' ? ['aapt2.exe', 'aapt2'] : ['aapt2']);
      const d8Path = pick(this.platform === 'win32' ? ['d8.bat', 'd8.exe', 'd8'] : ['d8']);
      const apksignerPath = pick(
        this.platform === 'win32' ? ['apksigner.bat', 'apksigner.exe', 'apksigner'] : ['apksigner']
      );
      const zipalignPath = pick(
        this.platform === 'win32' ? ['zipalign.exe', 'zipalign'] : ['zipalign']
      );

      if (aapt2Path || androidJarPath) {
        return {
          available: Boolean(aapt2Path && d8Path && androidJarPath),
          sdkRoot: root,
          buildToolsDir,
          buildToolsVersion,
          aapt2Path,
          d8Path,
          apksignerPath,
          zipalignPath,
          androidJarPath,
          platformVersion,
        };
      }
    }

    return { available: false };
  }

  private async collectGhidraDirsInParent(parentDir: string): Promise<string[]> {
    if (!fsSync.existsSync(parentDir)) return [];
    try {
      const entries = await fs.readdir(parentDir, { withFileTypes: true });
      return entries
        .filter((e) => e.isDirectory() && e.name.toLowerCase().startsWith('ghidra_'))
        .map((e) => e.name)
        .sort(compareSemverLike)
        .map((name) => path.join(parentDir, name));
    } catch {
      return [];
    }
  }

  async detectGhidra(): Promise<ToolStatus> {
    const candidates: Array<{ dir: string; source: 'env' | 'system' }> = [];
    if (this.ghidraInstallDir) {
      candidates.push({ dir: this.ghidraInstallDir, source: 'env' });
    }
    if (this.env.GHIDRA_INSTALL_DIR) {
      candidates.push({ dir: this.env.GHIDRA_INSTALL_DIR, source: 'env' });
    }

    const scanParents: string[] = [this.homeDir];
    if (this.platform === 'win32') {
      const localAppData = this.env.LOCALAPPDATA || path.join(this.homeDir, 'AppData', 'Local');
      scanParents.push('C:\\', 'C:\\Program Files', 'C:\\Tools', path.join(localAppData, 'AutoReverse'));
    } else if (this.platform === 'darwin') {
      scanParents.push('/Applications', path.join(this.homeDir, 'Applications'), '/opt');
    } else {
      scanParents.push('/opt');
    }

    for (const parent of scanParents) {
      const found = await this.collectGhidraDirsInParent(parent);
      for (const dir of found) {
        candidates.push({ dir, source: 'system' });
      }
    }

    if (this.platform === 'win32') {
      candidates.push({ dir: 'C:\\ghidra', source: 'system' });
    } else if (this.platform === 'darwin') {
      for (const cellarRoot of ['/opt/homebrew/Cellar/ghidra', '/usr/local/Cellar/ghidra']) {
        if (fsSync.existsSync(cellarRoot)) {
          try {
            const versions = (await fs.readdir(cellarRoot, { withFileTypes: true }))
              .filter((e) => e.isDirectory())
              .map((e) => e.name)
              .sort(compareSemverLike);
            for (const ver of versions) {
              candidates.push({ dir: path.join(cellarRoot, ver, 'libexec'), source: 'system' });
            }
          } catch {
            // ignore
          }
        }
      }
      for (const caskRoot of ['/opt/homebrew/Caskroom/ghidra', '/usr/local/Caskroom/ghidra']) {
        if (fsSync.existsSync(caskRoot)) {
          try {
            const versions = (await fs.readdir(caskRoot, { withFileTypes: true }))
              .filter((e) => e.isDirectory())
              .map((e) => e.name)
              .sort(compareSemverLike);
            for (const ver of versions) {
              const found = await this.collectGhidraDirsInParent(path.join(caskRoot, ver));
              for (const dir of found) {
                candidates.push({ dir, source: 'system' });
              }
            }
          } catch {
            // ignore
          }
        }
      }
      candidates.push({ dir: '/opt/ghidra', source: 'system' });
    } else {
      candidates.push({ dir: '/opt/ghidra', source: 'system' });
    }

    const headlessNames =
      this.platform === 'win32'
        ? ['analyzeHeadless.bat', 'analyzeHeadless']
        : ['analyzeHeadless'];

    for (const candidate of candidates) {
      for (const headlessName of headlessNames) {
        const headless = path.join(candidate.dir, 'support', headlessName);
        if (fsSync.existsSync(headless)) {
          const baseName = path.basename(candidate.dir);
          const parentBase = path.basename(path.dirname(candidate.dir));
          const versionMatch =
            baseName.match(/ghidra[_-]([0-9]+(?:\.[0-9]+)*)/i) ||
            (baseName === 'libexec' ? parentBase.match(/^([0-9]+(?:\.[0-9]+)*)$/) : null);
          return {
            name: 'ghidra',
            available: true,
            path: headless,
            version: versionMatch ? versionMatch[1] : baseName,
            source: candidate.source,
          };
        }
      }
    }

    return { name: 'ghidra', available: false, source: 'missing' };
  }

  async detectIlspy(): Promise<ToolStatus> {
    const binName = this.platform === 'win32' ? 'ilspycmd.exe' : 'ilspycmd';
    const candidates: Array<{ path: string; source: 'env' | 'system' | 'managed' }> = [];
    if (this.env.ILSPYCMD_PATH) {
      candidates.push({ path: this.env.ILSPYCMD_PATH, source: 'env' });
    }
    const sysPath = await whichBinary('ilspycmd', this.platform, this.env);
    if (sysPath) {
      candidates.push({ path: sysPath, source: 'system' });
    }
    candidates.push(
      { path: path.join(this.homeDir, '.dotnet', 'tools', binName), source: 'system' },
      { path: path.join(this.toolsDir, 'ilspycmd', binName), source: 'managed' }
    );

    for (const candidate of candidates) {
      if (fsSync.existsSync(candidate.path)) {
        const version = await runVersionProbe(candidate.path, ['--version'], 8000, this.platform, this.env);
        return {
          name: 'ilspycmd',
          available: true,
          path: candidate.path,
          version: version || 'ilspycmd',
          source: candidate.source,
        };
      }
    }

    return { name: 'ilspycmd', available: false, source: 'missing' };
  }

  async detectOllama(): Promise<OllamaStatus> {
    const binStatus = await this.detectBinary('ollama', ['--version']);
    let running = false;
    let models: string[] = [];

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      const res = await fetch(`${this.ollamaEndpoint}/api/tags`, { signal: controller.signal });
      clearTimeout(timer);
      if (res.ok) {
        running = true;
        const json = (await res.json()) as { models?: Array<{ name?: string }> };
        models = (json.models || [])
          .map((m) => m.name)
          .filter((n): n is string => typeof n === 'string' && n.length > 0);
      }
    } catch {
      running = false;
    }

    return {
      ...binStatus,
      available: binStatus.available || running,
      endpoint: this.ollamaEndpoint,
      running,
      models,
    };
  }

  async detectAll(): Promise<ToolEnvironmentReport> {
    const [
      java,
      javac,
      keytool,
      jadx,
      apktool,
      androidSdk,
      ghidra,
      readelf,
      nm,
      objdump,
      gcc,
      ilspycmd,
      ollama,
    ] = await Promise.all([
      this.detectJavaTool('java', ['-version']),
      this.detectJavaTool('javac', ['-version']),
      this.detectJavaTool('keytool', ['-help']),
      this.detectJadx(),
      this.detectApktool(),
      this.detectAndroidSdk(),
      this.detectGhidra(),
      this.detectBinary('readelf', ['--version']),
      this.detectBinary('nm', ['--version']),
      this.detectBinary('objdump', ['--version']),
      this.detectBinary('gcc', ['--version']),
      this.detectIlspy(),
      this.detectOllama(),
    ]);

    return {
      toolsDir: this.toolsDir,
      java,
      javac,
      keytool,
      jadx,
      apktool,
      androidSdk,
      ghidra,
      readelf,
      nm,
      objdump,
      gcc,
      ilspycmd,
      ollama,
    };
  }

  private async downloadFile(url: string, destPath: string): Promise<Buffer> {
    await fs.mkdir(path.dirname(destPath), { recursive: true });
    const response = await fetch(url, { redirect: 'follow' });
    if (!response.ok) {
      throw new Error(`Failed to download ${url}: HTTP ${response.status} ${response.statusText}`);
    }
    const arrayBuffer = await response.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);
    if (buffer.length === 0) {
      throw new Error(`Downloaded empty file from ${url}`);
    }
    const partPath = `${destPath}.part`;
    await fs.writeFile(partPath, buffer);
    await fs.rename(partPath, destPath);
    return buffer;
  }

  async ensureJadx(options: { force?: boolean } = {}): Promise<ToolStatus> {
    const binPath = this.getManagedJadxBinPath();
    if (!options.force && fsSync.existsSync(binPath)) {
      const version = await runVersionProbe(binPath, ['--version'], 8000, this.platform, this.env);
      return {
        name: 'jadx',
        available: true,
        path: binPath,
        version: version || this.jadxVersion,
        source: 'managed',
      };
    }

    const extractDir = path.join(this.toolsDir, `jadx-${this.jadxVersion}`);
    const zipPath = path.join(this.toolsDir, `jadx-${this.jadxVersion}.zip`);
    const buffer = await this.downloadFile(this.jadxUrl, zipPath);
    if (!isZipMagic(buffer)) {
      await fs.rm(zipPath, { force: true });
      throw new Error(`Downloaded JADX archive is not a valid ZIP file (${this.jadxUrl})`);
    }

    await fs.rm(extractDir, { recursive: true, force: true });
    await fs.mkdir(extractDir, { recursive: true });

    const zip = new AdmZip(zipPath);
    zip.extractAllTo(extractDir, true);
    await fs.rm(zipPath, { force: true });

    if (!fsSync.existsSync(binPath)) {
      throw new Error(`Extracted JADX archive does not contain expected binary: ${binPath}`);
    }

    if (this.platform !== 'win32') {
      await fs.chmod(binPath, 0o755);
      const guiBin = path.join(extractDir, 'bin', 'jadx-gui');
      if (fsSync.existsSync(guiBin)) {
        await fs.chmod(guiBin, 0o755);
      }
    }

    const version = await runVersionProbe(binPath, ['--version'], 8000, this.platform, this.env);
    return {
      name: 'jadx',
      available: true,
      path: binPath,
      version: version || this.jadxVersion,
      source: 'managed',
    };
  }

  async ensureApktool(options: { force?: boolean } = {}): Promise<ToolStatus> {
    const jarPath = this.getManagedApktoolJarPath();
    if (!options.force && fsSync.existsSync(jarPath)) {
      const java = await this.detectJavaTool('java', ['-version']);
      const version = java.available && java.path
        ? await runVersionProbe(java.path, ['-jar', jarPath, '--version'], 8000, this.platform, this.env)
        : this.apktoolVersion;
      return {
        name: 'apktool',
        available: true,
        path: jarPath,
        version: version || this.apktoolVersion,
        source: 'managed',
      };
    }

    const buffer = await this.downloadFile(this.apktoolUrl, jarPath);
    if (!isZipMagic(buffer)) {
      await fs.rm(jarPath, { force: true });
      throw new Error(`Downloaded Apktool artifact is not a valid JAR/ZIP file (${this.apktoolUrl})`);
    }

    const java = await this.detectJavaTool('java', ['-version']);
    const version = java.available && java.path
      ? await runVersionProbe(java.path, ['-jar', jarPath, '--version'], 8000, this.platform, this.env)
      : this.apktoolVersion;

    return {
      name: 'apktool',
      available: true,
      path: jarPath,
      version: version || this.apktoolVersion,
      source: 'managed',
    };
  }

  async ensureManagedTools(options: { force?: boolean; callbackUrl?: string } = {}): Promise<{
    jadx: ToolStatus;
    apktool: ToolStatus;
  }> {
    const [jadx, apktool] = await Promise.all([
      this.ensureJadx({ force: options.force }),
      this.ensureApktool({ force: options.force }),
    ]);

    await emitPipelineCallback(
      'pipeline:tools_ready',
      {
        stage: 'tools_ready',
        toolsDir: this.toolsDir,
        jadx: { available: jadx.available, version: jadx.version, path: jadx.path },
        apktool: { available: apktool.available, version: apktool.version, path: apktool.path },
      },
      { callbackUrl: options.callbackUrl ?? this.callbackUrl }
    );

    return { jadx, apktool };
  }
}
