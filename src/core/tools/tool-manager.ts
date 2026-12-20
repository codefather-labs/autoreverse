import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import AdmZip from 'adm-zip';
import { emitPipelineCallback } from '../debug/callback-client.js';

const execFileAsync = promisify(execFile);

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
}

export function getDefaultToolsDir(): string {
  if (process.env.AUTOREVERSE_TOOLS_DIR) {
    return process.env.AUTOREVERSE_TOOLS_DIR;
  }
  return path.join(os.homedir(), '.local', 'share', 'autoreverse', 'tools');
}

function isZipMagic(buf: Buffer): boolean {
  return buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04;
}

async function whichBinary(name: string): Promise<string | undefined> {
  const pathEnv = process.env.PATH || '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    try {
      await fs.access(candidate, fsSync.constants.X_OK);
      const stat = await fs.stat(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // continue searching PATH
    }
  }
  return undefined;
}

async function runVersionProbe(
  bin: string,
  args: string[],
  timeoutMs = 8000
): Promise<string | undefined> {
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, { timeout: timeoutMs });
    const combined = `${stdout}\n${stderr}`.trim();
    const firstLine = combined.split(/\r?\n/).find((l) => l.trim().length > 0);
    return firstLine?.trim();
  } catch {
    return undefined;
  }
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

  constructor(options: ToolManagerOptions = {}) {
    this.toolsDir = options.toolsDir ?? getDefaultToolsDir();
    this.jadxVersion = options.jadxVersion ?? PINNED_TOOLS.jadx.version;
    this.jadxUrl = options.jadxUrl ?? PINNED_TOOLS.jadx.url;
    this.apktoolVersion = options.apktoolVersion ?? PINNED_TOOLS.apktool.version;
    this.apktoolUrl = options.apktoolUrl ?? PINNED_TOOLS.apktool.url;
    this.androidSdkRoot = options.androidSdkRoot;
    this.ghidraInstallDir = options.ghidraInstallDir;
    this.ollamaEndpoint = (options.ollamaEndpoint ?? process.env.OLLAMA_HOST ?? 'http://127.0.0.1:11434').replace(/\/+$/, '');
    this.callbackUrl = options.callbackUrl;
  }

  getManagedJadxBinPath(): string {
    return path.join(this.toolsDir, `jadx-${this.jadxVersion}`, 'bin', 'jadx');
  }

  getManagedApktoolJarPath(): string {
    return path.join(this.toolsDir, 'apktool', `apktool_${this.apktoolVersion}.jar`);
  }

  async detectBinary(name: string, versionArgs: string[] = ['--version']): Promise<ToolStatus> {
    const binPath = await whichBinary(name);
    if (!binPath) {
      return { name, available: false, source: 'missing' };
    }
    const version = await runVersionProbe(binPath, versionArgs);
    return {
      name,
      available: true,
      path: binPath,
      version,
      source: 'system',
    };
  }

  async detectJadx(): Promise<ToolStatus> {
    const managedPath = this.getManagedJadxBinPath();
    if (fsSync.existsSync(managedPath)) {
      const version = await runVersionProbe(managedPath, ['--version']);
      return {
        name: 'jadx',
        available: true,
        path: managedPath,
        version: version || this.jadxVersion,
        source: 'managed',
      };
    }

    const systemPath = await whichBinary('jadx');
    if (systemPath) {
      const version = await runVersionProbe(systemPath, ['--version']);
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
      const javaPath = await whichBinary('java');
      const version = javaPath
        ? await runVersionProbe(javaPath, ['-jar', managedJar, '--version'])
        : this.apktoolVersion;
      return {
        name: 'apktool',
        available: true,
        path: managedJar,
        version: version || this.apktoolVersion,
        source: 'managed',
      };
    }

    const systemPath = await whichBinary('apktool');
    if (systemPath) {
      const version = await runVersionProbe(systemPath, ['--version']);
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
    const candidates = [
      this.androidSdkRoot,
      process.env.ANDROID_SDK_ROOT,
      process.env.ANDROID_HOME,
      path.join(os.homedir(), 'Android', 'Sdk'),
      '/usr/lib/android-sdk',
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

      const pick = (name: string): string | undefined => {
        if (!buildToolsDir) return undefined;
        const p = path.join(buildToolsDir, name);
        return fsSync.existsSync(p) ? p : undefined;
      };

      const aapt2Path = pick('aapt2');
      const d8Path = pick('d8');
      const apksignerPath = pick('apksigner');
      const zipalignPath = pick('zipalign');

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

  async detectGhidra(): Promise<ToolStatus> {
    const candidates: Array<{ dir: string; source: 'env' | 'system' }> = [];
    if (this.ghidraInstallDir) {
      candidates.push({ dir: this.ghidraInstallDir, source: 'env' });
    }
    if (process.env.GHIDRA_INSTALL_DIR) {
      candidates.push({ dir: process.env.GHIDRA_INSTALL_DIR, source: 'env' });
    }

    try {
      const homeEntries = await fs.readdir(os.homedir(), { withFileTypes: true });
      for (const entry of homeEntries) {
        if (entry.isDirectory() && entry.name.toLowerCase().startsWith('ghidra_')) {
          candidates.push({ dir: path.join(os.homedir(), entry.name), source: 'system' });
        }
      }
    } catch {
      // ignore unreadable home dir
    }

    candidates.push({ dir: '/opt/ghidra', source: 'system' });

    for (const candidate of candidates) {
      const headless = path.join(candidate.dir, 'support', 'analyzeHeadless');
      if (fsSync.existsSync(headless)) {
        const versionMatch = path.basename(candidate.dir).match(/ghidra_([0-9.]+)/i);
        return {
          name: 'ghidra',
          available: true,
          path: headless,
          version: versionMatch ? versionMatch[1] : path.basename(candidate.dir),
          source: candidate.source,
        };
      }
    }

    return { name: 'ghidra', available: false, source: 'missing' };
  }

  async detectIlspy(): Promise<ToolStatus> {
    const candidates: Array<{ path: string; source: 'env' | 'system' | 'managed' }> = [];
    if (process.env.ILSPYCMD_PATH) {
      candidates.push({ path: process.env.ILSPYCMD_PATH, source: 'env' });
    }
    const sysPath = await whichBinary('ilspycmd');
    if (sysPath) {
      candidates.push({ path: sysPath, source: 'system' });
    }
    candidates.push(
      { path: path.join(os.homedir(), '.dotnet', 'tools', 'ilspycmd'), source: 'system' },
      { path: path.join(this.toolsDir, 'ilspycmd', 'ilspycmd'), source: 'managed' }
    );

    for (const candidate of candidates) {
      if (fsSync.existsSync(candidate.path)) {
        const version = await runVersionProbe(candidate.path, ['--version']);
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
      this.detectBinary('java', ['-version']),
      this.detectBinary('javac', ['-version']),
      this.detectBinary('keytool', ['-help']),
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
      const version = await runVersionProbe(binPath, ['--version']);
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

    await fs.chmod(binPath, 0o755);
    const guiBin = path.join(extractDir, 'bin', 'jadx-gui');
    if (fsSync.existsSync(guiBin)) {
      await fs.chmod(guiBin, 0o755);
    }

    const version = await runVersionProbe(binPath, ['--version']);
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
      const javaPath = await whichBinary('java');
      const version = javaPath
        ? await runVersionProbe(javaPath, ['-jar', jarPath, '--version'])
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

    const javaPath = await whichBinary('java');
    const version = javaPath
      ? await runVersionProbe(javaPath, ['-jar', jarPath, '--version'])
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
