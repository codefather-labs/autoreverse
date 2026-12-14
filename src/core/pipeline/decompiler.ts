import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import {
  defaultCommandRunner,
  type CommandRunner,
} from '../benchmark/apk-builder.js';
import { unloadIdleOllamaModels } from '../ai/deobfuscator.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { computeSafeMemoryLimits, readAvailableRamMb } from '../process/memory-budget.js';
import { CommandCancelledError, isCancelledError } from '../process/streaming-runner.js';
import { ToolManager } from '../tools/tool-manager.js';
import { parseApktoolProgressLine, parseJadxProgressLine } from './progress.js';

export interface DecompileOptions {
  apkPath: string;
  outputDir: string;
  jadxPath?: string;
  apktoolJarPath?: string;
  javaPath?: string;
  jadxDeobf?: boolean;
  includeSmali?: boolean;
  threads?: number;
  maxHeapMb?: number;
  timeoutMs?: number;
  keepWorkDirs?: boolean;
  signal?: AbortSignal;
  callbackUrl?: string;
  runner?: CommandRunner;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}

export interface DecompileResult {
  outputDir: string;
  javaDir: string;
  resDir: string;
  manifestPath: string;
  publicXmlPath?: string;
  assetsDir?: string;
  nativeLibsDir?: string;
  smaliDir?: string;
  javaFilesCount: number;
  resourceFilesCount: number;
  usedApktoolResources: boolean;
  jadxWarnings: string[];
}

export function buildJadxArgs(
  apkPath: string,
  jadxOutDir: string,
  options: { jadxDeobf?: boolean; threads?: number; noRes?: boolean } = {}
): string[] {
  const args = [
    '-d',
    jadxOutDir,
    '--show-bad-code',
    '--respect-bytecode-access-modifiers',
    '--deobf-res-name-source',
    'auto',
  ];
  if (options.noRes) {
    args.push('--no-res');
  }
  if (options.threads && options.threads > 0) {
    args.push('-j', String(options.threads));
  }
  if (options.jadxDeobf) {
    args.push('--deobf');
  }
  args.push(apkPath);
  return args;
}

export function buildApktoolArgs(
  apktoolJarPath: string,
  apkPath: string,
  apktoolOutDir: string,
  options: { includeSmali?: boolean; maxHeapMb?: number } = {}
): string[] {
  const args: string[] = [];
  if (options.maxHeapMb && options.maxHeapMb > 0) {
    args.push(`-Xmx${options.maxHeapMb}m`, '-XX:+UseG1GC');
  }
  args.push('-jar', apktoolJarPath, 'd', '-f', '-o', apktoolOutDir);
  if (!options.includeSmali) {
    args.push('-s');
  }
  args.push(apkPath);
  return args;
}

async function copyDirRecursive(src: string, dest: string): Promise<number> {
  if (!fsSync.existsSync(src)) return 0;
  await fs.mkdir(dest, { recursive: true });
  let count = 0;
  const entries = await fs.readdir(src, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      count += await copyDirRecursive(srcPath, destPath);
    } else {
      await fs.copyFile(srcPath, destPath);
      count++;
    }
  }
  return count;
}

async function countFilesRecursive(dir: string, ext?: string): Promise<number> {
  if (!fsSync.existsSync(dir)) return 0;
  let count = 0;
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      count += await countFilesRecursive(full, ext);
    } else if (!ext || entry.name.endsWith(ext)) {
      count++;
    }
  }
  return count;
}

export async function decompileAndMergeApk(options: DecompileOptions): Promise<DecompileResult> {
  if (options.signal?.aborted) {
    throw new CommandCancelledError('Decompile cancelled before start');
  }

  const runner = options.runner ?? defaultCommandRunner;
  const log = options.onLog ?? (() => {});
  const onSubProgress = options.onSubProgress ?? (() => {});

  // On live runs, release any idle Ollama models from unified RAM/VRAM before measuring budget & running JADX
  if (!options.runner) {
    const unloaded = await unloadIdleOllamaModels();
    if (unloaded.length > 0) {
      log(`Released idle Ollama model(s) from RAM before decompile: ${unloaded.join(', ')}`);
      await new Promise((r) => setTimeout(r, 400));
    }
  }

  const memLimits = computeSafeMemoryLimits();
  const jadxHeapMb = options.maxHeapMb ?? memLimits.jadxMaxHeapMb;
  const jadxThreads = options.threads ?? memLimits.jadxThreads;
  const jadxTimeoutMs = options.timeoutMs ?? 20 * 60 * 1000;
  const apktoolTimeoutMs = Math.min(jadxTimeoutMs, 10 * 60 * 1000);

  let jadxPath = options.jadxPath;
  let apktoolJarPath = options.apktoolJarPath;
  let javaPath = options.javaPath;

  if (!jadxPath || !apktoolJarPath || !javaPath) {
    const tm = new ToolManager();
    const [jadxStatus, apktoolStatus, javaStatus] = await Promise.all([
      tm.detectJadx(),
      tm.detectApktool(),
      tm.detectBinary('java', ['-version']),
    ]);
    jadxPath = jadxPath ?? jadxStatus.path;
    apktoolJarPath = apktoolJarPath ?? apktoolStatus.path;
    javaPath = javaPath ?? javaStatus.path ?? 'java';
  }

  if (!jadxPath) {
    throw new Error('JADX binary not found. Install it via ToolManager.ensureJadx().');
  }
  if (!apktoolJarPath) {
    throw new Error('Apktool jar not found. Install it via ToolManager.ensureApktool().');
  }

  const outputDir = path.resolve(options.outputDir);
  const workRoot = path.join(outputDir, '.work');
  const jadxOut = path.join(workRoot, 'jadx');
  const apktoolOut = path.join(workRoot, 'apktool');
  const metaDir = path.join(outputDir, '.autoreverse');

  const mainDir = path.join(outputDir, 'app', 'src', 'main');
  const javaDir = path.join(mainDir, 'java');
  const resDir = path.join(mainDir, 'res');
  const manifestPath = path.join(mainDir, 'AndroidManifest.xml');

  await fs.mkdir(workRoot, { recursive: true });
  await fs.mkdir(metaDir, { recursive: true });
  await fs.mkdir(javaDir, { recursive: true });
  await fs.mkdir(resDir, { recursive: true });

  // 1. Run JADX for Java source decompilation (0.00 -> 0.72 of decompile stage)
  log(
    `Running JADX on ${path.basename(options.apkPath)} (heap cap -Xmx${jadxHeapMb}m, threads=${jadxThreads})...`
  );
  onSubProgress(0.02, `Starting JADX (-Xmx${jadxHeapMb}m, ${jadxThreads} threads)...`);
  await fs.rm(jadxOut, { recursive: true, force: true });
  const jadxWarnings: string[] = [];
  let lastJadxRatio = 0;
  let sawJavaOom = false;

  const OOM_PATTERN = /OutOfMemoryError|Java heap space|GC overhead limit exceeded/i;

  const handleJadxLine = (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (OOM_PATTERN.test(trimmed)) {
      sawJavaOom = true;
    }
    if (/\b(WARN|ERROR)\b/i.test(trimmed) && jadxWarnings.length < 500) {
      jadxWarnings.push(trimmed);
    }
    const parsed = parseJadxProgressLine(trimmed);
    if (parsed) {
      lastJadxRatio = Math.max(lastJadxRatio, parsed.ratio);
      onSubProgress(0.02 + lastJadxRatio * 0.7, parsed.detail);
      log(parsed.detail);
    } else if (/^(INFO|WARN|ERROR)\b/i.test(trimmed) || OOM_PATTERN.test(trimmed)) {
      log(trimmed);
    }
  };

  const runJadxAttempt = async (heapMb: number, threads: number, noRes: boolean): Promise<void> => {
    const attemptArgs = buildJadxArgs(options.apkPath, jadxOut, {
      jadxDeobf: options.jadxDeobf,
      threads,
      noRes,
    });
    const jvmOpts = `-Xms128m -Xmx${heapMb}m -XX:+UseG1GC -XX:MaxGCPauseMillis=200`;
    const jadxRes = await runner(jadxPath, attemptArgs, {
      timeoutMs: jadxTimeoutMs,
      signal: options.signal,
      env: {
        JAVA_OPTS: jvmOpts,
        JADX_OPTS: jvmOpts,
      },
      onStdoutLine: handleJadxLine,
      onStderrLine: handleJadxLine,
    });
    for (const line of `${jadxRes.stdout}\n${jadxRes.stderr}`.split(/\r?\n/)) {
      if (/\b(WARN|ERROR)\b/i.test(line) && jadxWarnings.length < 500) {
        const t = line.trim();
        if (!jadxWarnings.includes(t)) jadxWarnings.push(t);
      }
    }
  };

  try {
    await runJadxAttempt(jadxHeapMb, jadxThreads, false);
  } catch (err) {
    if (isCancelledError(err) || options.signal?.aborted) {
      throw err instanceof CommandCancelledError ? err : new CommandCancelledError();
    }
    const errWithStreams = err as Error & { stdout?: string; stderr?: string };
    const msg = err instanceof Error ? err.message : String(err);
    const fullDiagnostic = `${msg}\n${errWithStreams?.stderr ?? ''}\n${errWithStreams?.stdout ?? ''}`;
    jadxWarnings.push(msg);

    const isJavaOom = sawJavaOom || OOM_PATTERN.test(fullDiagnostic);
    if (!fsSync.existsSync(path.join(jadxOut, 'sources')) && isJavaOom) {
      const freshRam = readAvailableRamMb();
      const safeCeiling = Math.min(6144, Math.max(2560, Math.floor(freshRam.availableRamMb * 0.6)));
      const retryHeapMb = Math.min(safeCeiling, Math.max(jadxHeapMb + 1536, 3584));
      log(
        `JADX hit Java heap OOM at -Xmx${jadxHeapMb}m; retrying in low-memory mode (--no-res, -j 1, -Xmx${retryHeapMb}m)...`
      );
      onSubProgress(0.05, `Retrying JADX in low-memory mode (--no-res, -j 1, -Xmx${retryHeapMb}m)...`);
      sawJavaOom = false;
      lastJadxRatio = 0;
      await fs.rm(jadxOut, { recursive: true, force: true });
      try {
        await runJadxAttempt(retryHeapMb, 1, true);
      } catch (retryErr) {
        if (isCancelledError(retryErr) || options.signal?.aborted) {
          throw retryErr instanceof CommandCancelledError ? retryErr : new CommandCancelledError();
        }
        const retryMsg = retryErr instanceof Error ? retryErr.message : String(retryErr);
        jadxWarnings.push(retryMsg);
        if (!fsSync.existsSync(path.join(jadxOut, 'sources'))) {
          throw new Error(`JADX decompilation failed without producing sources: ${retryMsg}`);
        }
      }
    } else if (!fsSync.existsSync(path.join(jadxOut, 'sources'))) {
      throw new Error(`JADX decompilation failed without producing sources: ${msg}`);
    }
  }

  if (options.signal?.aborted) {
    throw new CommandCancelledError('Decompile cancelled after JADX');
  }
  onSubProgress(0.72, 'JADX finished, starting Apktool resource decode...');

  // 2. Run Apktool for high-fidelity decoded AndroidManifest.xml, res/, assets/, lib/, optional smali/ (0.72 -> 0.92)
  log(`Running Apktool on ${path.basename(options.apkPath)} (heap cap -Xmx${memLimits.apktoolMaxHeapMb}m)...`);
  let usedApktoolResources = false;
  let lastApktoolRatio = 0;

  const handleApktoolLine = (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const parsed = parseApktoolProgressLine(trimmed);
    if (parsed) {
      lastApktoolRatio = Math.max(lastApktoolRatio, parsed.ratio);
      onSubProgress(0.72 + lastApktoolRatio * 0.2, parsed.detail);
      log(parsed.detail);
    } else if (/^[IWE]:\s/.test(trimmed)) {
      log(trimmed);
    }
  };

  try {
    const apktoolArgs = buildApktoolArgs(apktoolJarPath, options.apkPath, apktoolOut, {
      includeSmali: options.includeSmali,
      maxHeapMb: memLimits.apktoolMaxHeapMb,
    });
    await runner(javaPath, apktoolArgs, {
      timeoutMs: apktoolTimeoutMs,
      signal: options.signal,
      onStdoutLine: handleApktoolLine,
      onStderrLine: handleApktoolLine,
    });
    usedApktoolResources = fsSync.existsSync(path.join(apktoolOut, 'AndroidManifest.xml'));
  } catch (err) {
    if (isCancelledError(err) || options.signal?.aborted) {
      throw err instanceof CommandCancelledError ? err : new CommandCancelledError();
    }
    const msg = err instanceof Error ? err.message : String(err);
    jadxWarnings.push(`Apktool fallback triggered: ${msg}`);
  }

  if (options.signal?.aborted) {
    throw new CommandCancelledError('Decompile cancelled before merge');
  }

  // 3. Smart Merge: JADX Java sources + Apktool resources/manifest (with JADX fallback) (0.92 -> 1.00)
  log('Merging JADX Java sources with Apktool decoded resources...');
  onSubProgress(0.93, 'Merging Java sources with decoded XML resources...');
  const jadxSources = path.join(jadxOut, 'sources');
  if (fsSync.existsSync(jadxSources)) {
    await copyDirRecursive(jadxSources, javaDir);
  }

  const apktoolManifest = path.join(apktoolOut, 'AndroidManifest.xml');
  const jadxManifest = path.join(jadxOut, 'resources', 'AndroidManifest.xml');
  if (usedApktoolResources && fsSync.existsSync(apktoolManifest)) {
    await fs.copyFile(apktoolManifest, manifestPath);
  } else if (fsSync.existsSync(jadxManifest)) {
    await fs.copyFile(jadxManifest, manifestPath);
  }

  const apktoolRes = path.join(apktoolOut, 'res');
  const jadxRes = path.join(jadxOut, 'resources', 'res');
  if (usedApktoolResources && fsSync.existsSync(apktoolRes)) {
    await copyDirRecursive(apktoolRes, resDir);
  } else if (fsSync.existsSync(jadxRes)) {
    await copyDirRecursive(jadxRes, resDir);
  }

  // Relocate Apktool's values/public.xml out of res/ so aapt2 round-trip compilation succeeds
  let publicXmlPath: string | undefined;
  const resPublicXml = path.join(resDir, 'values', 'public.xml');
  if (fsSync.existsSync(resPublicXml)) {
    publicXmlPath = path.join(metaDir, 'public.xml');
    await fs.copyFile(resPublicXml, publicXmlPath);
    await fs.rm(resPublicXml, { force: true });
  }

  // Merge assets
  let assetsDir: string | undefined;
  const apktoolAssets = path.join(apktoolOut, 'assets');
  const jadxAssets = path.join(jadxOut, 'resources', 'assets');
  const srcAssets = fsSync.existsSync(apktoolAssets)
    ? apktoolAssets
    : fsSync.existsSync(jadxAssets)
      ? jadxAssets
      : undefined;
  if (srcAssets) {
    assetsDir = path.join(mainDir, 'assets');
    await copyDirRecursive(srcAssets, assetsDir);
  }

  // Merge native .so libraries into app/src/main/jniLibs
  let nativeLibsDir: string | undefined;
  const apktoolLib = path.join(apktoolOut, 'lib');
  const jadxLib = path.join(jadxOut, 'resources', 'lib');
  const srcLib = fsSync.existsSync(apktoolLib)
    ? apktoolLib
    : fsSync.existsSync(jadxLib)
      ? jadxLib
      : undefined;
  if (srcLib) {
    nativeLibsDir = path.join(mainDir, 'jniLibs');
    await copyDirRecursive(srcLib, nativeLibsDir);
  }

  // Optional Smali copy
  let smaliDir: string | undefined;
  if (options.includeSmali) {
    const apktoolEntries = fsSync.existsSync(apktoolOut)
      ? await fs.readdir(apktoolOut, { withFileTypes: true })
      : [];
    const smaliDirs = apktoolEntries.filter((e) => e.isDirectory() && e.name.startsWith('smali'));
    if (smaliDirs.length > 0) {
      smaliDir = path.join(mainDir, 'smali');
      for (const sd of smaliDirs) {
        await copyDirRecursive(path.join(apktoolOut, sd.name), path.join(smaliDir, sd.name));
      }
    }
  }

  // Also preserve apktool.yml if present (contains sdkInfo metadata!)
  const apktoolYml = path.join(apktoolOut, 'apktool.yml');
  if (fsSync.existsSync(apktoolYml)) {
    await fs.copyFile(apktoolYml, path.join(metaDir, 'apktool.yml'));
  }

  if (!options.keepWorkDirs) {
    await fs.rm(workRoot, { recursive: true, force: true });
  }

  const javaFilesCount = await countFilesRecursive(javaDir, '.java');
  const resourceFilesCount = await countFilesRecursive(resDir);

  const result: DecompileResult = {
    outputDir,
    javaDir,
    resDir,
    manifestPath,
    publicXmlPath,
    assetsDir,
    nativeLibsDir,
    smaliDir,
    javaFilesCount,
    resourceFilesCount,
    usedApktoolResources,
    jadxWarnings,
  };

  await emitPipelineCallback(
    'pipeline:decompile',
    {
      stage: 'decompile',
      javaFilesCount,
      resourceFilesCount,
      usedApktoolResources,
      hasNativeLibs: Boolean(nativeLibsDir),
      warningsCount: jadxWarnings.length,
    },
    { callbackUrl: options.callbackUrl }
  );

  return result;
}
