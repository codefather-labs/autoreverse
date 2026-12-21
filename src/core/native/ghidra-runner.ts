import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  collectFilesRecursive,
  defaultCommandRunner,
  type CommandRunner,
} from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { computeSafeMemoryLimits } from '../process/memory-budget.js';
import { CommandCancelledError, isCancelledError } from '../process/streaming-runner.js';
import { ToolManager } from '../tools/tool-manager.js';
import { analyzeNativeElf, type NativeElfReport } from './elf-analyzer.js';

export interface DecompiledNativeFunctionMeta {
  name: string;
  address: string;
  isJni: boolean;
  isExported: boolean;
  signature: string;
}

export interface NativeDecompiledLibraryResult {
  elf: NativeElfReport;
  decompiledCPath?: string;
  decompiledFunctions: DecompiledNativeFunctionMeta[];
  ghidraLanguage?: string;
  ghidraUsed: boolean;
  error?: string;
}

export interface NativePipelineResult {
  libraries: NativeDecompiledLibraryResult[];
  cppDir?: string;
  cmakePath?: string;
  totalJniFunctions: number;
  totalDecompiledFunctions: number;
}

export interface NativeDecompileOptions {
  jniLibsDir: string;
  outputDir: string;
  decompileWithGhidra?: boolean;
  ghidraHeadlessPath?: string;
  ghidraScriptDir?: string;
  readelfPath?: string;
  nmPath?: string;
  timeoutMs?: number;
  /** Cap Ghidra headless runs on large APKs with dozens of third-party .so libs (default: 5) */
  maxGhidraLibs?: number;
  signal?: AbortSignal;
  callbackUrl?: string;
  runner?: CommandRunner;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}

const ABI_PREFERENCE = ['x86_64', 'arm64-v8a', 'armeabi-v7a', 'x86'];

export function selectPreferredAbiLibraries(soFiles: string[]): string[] {
  const byFileName = new Map<string, string[]>();
  for (const soPath of soFiles) {
    const name = path.basename(soPath);
    const list = byFileName.get(name) ?? [];
    list.push(soPath);
    byFileName.set(name, list);
  }

  const selected: string[] = [];
  for (const [, paths] of byFileName) {
    paths.sort((a, b) => {
      const abiA = path.basename(path.dirname(a));
      const abiB = path.basename(path.dirname(b));
      const idxA = ABI_PREFERENCE.indexOf(abiA);
      const idxB = ABI_PREFERENCE.indexOf(abiB);
      const rankA = idxA === -1 ? 999 : idxA;
      const rankB = idxB === -1 ? 999 : idxB;
      return rankA - rankB;
    });
    selected.push(paths[0]);
  }
  return selected.sort();
}

export function buildGhidraHeadlessArgs(params: {
  projectDir: string;
  projectName: string;
  soPath: string;
  scriptDir: string;
  outputCPath: string;
  outputMetaJsonPath: string;
  preScript?: string;
  analysisTimeoutPerFileSec?: number;
  maxFunctions?: number;
  decompileTimeBudgetSec?: number;
}): string[] {
  const args = [
    params.projectDir,
    params.projectName,
    '-import',
    params.soPath,
    '-overwrite',
  ];
  if (params.analysisTimeoutPerFileSec && params.analysisTimeoutPerFileSec > 0) {
    args.push('-analysisTimeoutPerFile', String(params.analysisTimeoutPerFileSec));
  }
  args.push('-scriptPath', params.scriptDir);
  if (params.preScript) {
    args.push('-preScript', params.preScript);
  }
  args.push(
    '-postScript',
    'ExportDecompiledC.java',
    params.outputCPath,
    params.outputMetaJsonPath
  );
  if (params.maxFunctions && params.maxFunctions > 0) {
    args.push(String(params.maxFunctions));
    if (params.decompileTimeBudgetSec && params.decompileTimeBudgetSec > 0) {
      args.push(String(params.decompileTimeBudgetSec));
    }
  }
  args.push('-deleteProject');
  return args;
}

export function generateCMakeLists(
  targets: Array<{ libName: string; cFileName: string }>
): string {
  const lines = [
    '# Reconstructed by AutoReverse (Ghidra Headless Native Pipeline)',
    'cmake_minimum_required(VERSION 3.22.1)',
    'project("autoreverse_native" C)',
    '',
  ];

  for (const target of targets) {
    lines.push(`add_library(${target.libName} SHARED ${target.cFileName})`);
    lines.push(`target_link_libraries(${target.libName} log)`);
    lines.push('');
  }

  return lines.join('\n');
}

export function resolveGhidraDecompilerOsDir(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch
): { osDir: string; binaryName: string } | undefined {
  if (platform === 'darwin') {
    return {
      osDir: arch === 'arm64' ? 'mac_arm_64' : 'mac_x86_64',
      binaryName: 'decompile',
    };
  }
  if (platform === 'win32') {
    return {
      osDir: arch === 'arm64' ? 'win_arm_64' : 'win_x86_64',
      binaryName: 'decompile.exe',
    };
  }
  if (platform === 'linux') {
    return {
      osDir: arch === 'arm64' ? 'linux_arm_64' : 'linux_x86_64',
      binaryName: 'decompile',
    };
  }
  return undefined;
}

export interface MissingGhidraDecompilerDiagnostic {
  osDir: string;
  expectedPath: string;
  buildHint: string;
}

/**
 * Checks whether a Ghidra installation is missing its native C++ `decompile`
 * executable for the current OS/architecture (e.g. official NSA `ghidra_12.2_PUBLIC.zip`
 * ships `linux_x86_64` and `win_x86_64` but omits `mac_arm_64/decompile`).
 */
export function detectMissingGhidraDecompilerBinary(
  ghidraHeadlessPath?: string,
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
  existsFn: (p: string) => boolean = fsSync.existsSync
): MissingGhidraDecompilerDiagnostic | undefined {
  if (!ghidraHeadlessPath) return undefined;
  const spec = resolveGhidraDecompilerOsDir(platform, arch);
  if (!spec) return undefined;

  const pathLib = platform === 'win32' ? path.win32 : path.posix;
  const supportDir = pathLib.dirname(ghidraHeadlessPath);
  if (pathLib.basename(supportDir).toLowerCase() !== 'support') {
    return undefined;
  }
  const ghidraRoot = pathLib.dirname(supportDir);
  const decompilerDir = pathLib.join(ghidraRoot, 'Ghidra', 'Features', 'Decompiler');
  const osRoot = pathLib.join(decompilerDir, 'os');
  if (!existsFn(osRoot)) {
    return undefined;
  }
  const expectedPath = pathLib.join(osRoot, spec.osDir, spec.binaryName);
  if (existsFn(expectedPath)) {
    return undefined;
  }

  const cppDir = pathLib.join(decompilerDir, 'src', 'decompile', 'cpp');
  const buildHint =
    platform === 'darwin'
      ? `Build native ${spec.osDir}/decompile from Ghidra's C++ sources: cd "${cppDir}" && make -j8 ghidra_opt CXX="clang++ -std=c++11" ARCH_TYPE="-arch ${arch}" ADDITIONAL_FLAGS="-w" && mkdir -p "${pathLib.dirname(expectedPath)}" && cp ghidra_opt "${expectedPath}"`
      : `Ensure Ghidra native decompiler exists at "${expectedPath}" (run Ghidra's native decompiler build for ${spec.osDir}).`;

  return {
    osDir: spec.osDir,
    expectedPath,
    buildHint,
  };
}

export function buildGhidraJavaEnv(
  javaPath?: string,
  baseEnv: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform
): Record<string, string> {
  if (!javaPath) return {};
  const pathLib = platform === 'win32' ? path.win32 : path.posix;
  const binDir = pathLib.dirname(javaPath);
  const env: Record<string, string> = {};
  if (pathLib.basename(binDir).toLowerCase() === 'bin') {
    env.JAVA_HOME = pathLib.dirname(binDir);
  }
  const delimiter = platform === 'win32' ? ';' : ':';
  const existingPath = baseEnv.PATH || baseEnv.Path || '';
  const segments = existingPath.split(delimiter).filter(Boolean);
  if (segments[0] !== binDir) {
    env.PATH = existingPath ? `${binDir}${delimiter}${existingPath}` : binDir;
  }
  return env;
}

export function resolveDefaultGhidraScriptDir(): string {
  const candidates: string[] = [];
  if (process.env.AUTOREVERSE_RESOURCES_PATH) {
    candidates.push(path.resolve(process.env.AUTOREVERSE_RESOURCES_PATH, 'scripts', 'ghidra'));
  }
  const resourcesPath = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath;
  if (resourcesPath) {
    candidates.push(path.resolve(resourcesPath, 'scripts', 'ghidra'));
  }
  candidates.push(path.resolve(process.cwd(), 'scripts', 'ghidra'));
  if (typeof __dirname !== 'undefined') {
    candidates.push(
      path.resolve(__dirname, '../../../scripts/ghidra'),
      path.resolve(__dirname, '../../../../scripts/ghidra')
    );
  }
  for (const dir of candidates) {
    if (fsSync.existsSync(path.join(dir, 'ExportDecompiledC.java'))) {
      return dir;
    }
  }
  return candidates[0];
}

export async function runNativeAnalysisAndDecompile(
  options: NativeDecompileOptions
): Promise<NativePipelineResult> {
  if (options.signal?.aborted) {
    throw new CommandCancelledError('Native analysis cancelled before start');
  }

  const runner = options.runner ?? defaultCommandRunner;
  const log = options.onLog ?? (() => {});
  const onSubProgress = options.onSubProgress ?? (() => {});
  const maxGhidraLibs = options.maxGhidraLibs ?? 5;
  const memLimits = computeSafeMemoryLimits();

  const allSoFiles = await collectFilesRecursive(options.jniLibsDir, '.so');
  const selectedSoFiles = selectPreferredAbiLibraries(allSoFiles);

  if (selectedSoFiles.length === 0) {
    return {
      libraries: [],
      totalJniFunctions: 0,
      totalDecompiledFunctions: 0,
    };
  }

  let ghidraPath = options.ghidraHeadlessPath;
  let ghidraJavaEnv: Record<string, string> = {};
  if (options.decompileWithGhidra !== false) {
    const tm = new ToolManager();
    if (!ghidraPath) {
      const ghidraStatus = await tm.detectGhidra();
      ghidraPath = ghidraStatus.path;
    }
    if (ghidraPath) {
      const javaStatus = await tm.detectJavaTool('java', ['-version']);
      if (javaStatus.available && javaStatus.path) {
        ghidraJavaEnv = buildGhidraJavaEnv(javaStatus.path);
      }
    }
  }

  const cppDir = path.join(path.resolve(options.outputDir), 'app', 'src', 'main', 'cpp');
  const metaDir = path.join(path.resolve(options.outputDir), '.autoreverse');
  await fs.mkdir(cppDir, { recursive: true });
  await fs.mkdir(metaDir, { recursive: true });

  const scriptDir = options.ghidraScriptDir ?? resolveDefaultGhidraScriptDir();
  const libraries: NativeDecompiledLibraryResult[] = [];
  const cmakeTargets: Array<{ libName: string; cFileName: string }> = [];

  // Phase 1: Fast ELF/JNI inspection across all selected .so files
  const analyzed: Array<{ soPath: string; elf: NativeElfReport }> = [];
  for (let i = 0; i < selectedSoFiles.length; i++) {
    if (options.signal?.aborted) {
      throw new CommandCancelledError('Native ELF analysis cancelled');
    }
    const soPath = selectedSoFiles[i];
    log(`Analyzing native ELF library (${i + 1}/${selectedSoFiles.length}): ${path.basename(soPath)}`);
    onSubProgress(
      ((i + 1) / selectedSoFiles.length) * 0.25,
      `Inspecting ELF ${i + 1}/${selectedSoFiles.length}: ${path.basename(soPath)}`
    );
    const elf = await analyzeNativeElf(soPath, {
      readelfPath: options.readelfPath,
      nmPath: options.nmPath,
      runner,
    });
    analyzed.push({ soPath, elf });
  }

  // Prioritize libraries that actually export JNI bindings / JNI_OnLoad, then smaller libs first
  const ghidraEligible = new Set(
    [...analyzed]
      .sort((a, b) => {
        const jniScoreA = a.elf.jniBindings.length * 10 + (a.elf.hasJniOnLoad ? 5 : 0);
        const jniScoreB = b.elf.jniBindings.length * 10 + (b.elf.hasJniOnLoad ? 5 : 0);
        if (jniScoreB !== jniScoreA) return jniScoreB - jniScoreA;
        return a.elf.sizeBytes - b.elf.sizeBytes;
      })
      .slice(0, maxGhidraLibs)
      .map((item) => item.soPath)
  );

  if (options.decompileWithGhidra !== false && analyzed.length > maxGhidraLibs) {
    log(
      `APK contains ${analyzed.length} native .so libraries; running Ghidra headless on top ${maxGhidraLibs} JNI-prioritized libraries (all ${analyzed.length} ELF-analyzed).`
    );
  }

  // Phase 2: Ghidra headless C decompilation (capped & memory-limited)
  let ghidraCompleted = 0;
  const ghidraTargetCount =
    options.decompileWithGhidra !== false && ghidraPath ? ghidraEligible.size : 0;

  for (const { soPath, elf } of analyzed) {
    if (options.signal?.aborted) {
      throw new CommandCancelledError('Native Ghidra decompilation cancelled');
    }

    const libResult: NativeDecompiledLibraryResult = {
      elf,
      decompiledFunctions: [],
      ghidraUsed: false,
    };

    if (options.decompileWithGhidra !== false && ghidraPath && ghidraEligible.has(soPath)) {
      const cFileName = `${path.basename(soPath, '.so')}.c`;
      const outputCPath = path.join(cppDir, cFileName);
      const outputMetaJsonPath = path.join(metaDir, `${path.basename(soPath, '.so')}.ghidra.json`);
      const tempProjDir = await fs.mkdtemp(path.join(os.tmpdir(), 'autoreverse-ghidra-'));

      try {
        log(
          `Running Ghidra headless (${ghidraCompleted + 1}/${ghidraTargetCount}, heap ${memLimits.ghidraMaxHeapMb}M) on ${elf.fileName}...`
        );
        onSubProgress(
          0.25 + (ghidraCompleted / Math.max(1, ghidraTargetCount)) * 0.7,
          `Ghidra decompiling ${ghidraCompleted + 1}/${ghidraTargetCount}: ${elf.fileName}`
        );
        const args = buildGhidraHeadlessArgs({
          projectDir: tempProjDir,
          projectName: `ar_${elf.libName}`,
          soPath,
          scriptDir,
          outputCPath,
          outputMetaJsonPath,
        });
        await runner(ghidraPath, args, {
          timeoutMs: options.timeoutMs ?? 5 * 60 * 1000,
          signal: options.signal,
          env: {
            ...ghidraJavaEnv,
            GHIDRA_HEADLESS_MAXMEM: `${memLimits.ghidraMaxHeapMb}M`,
          },
          onStdoutLine: (line) => {
            if (/INFO\s+(AutoReverse|ANALYZING|IMPORTING|REPORT)/i.test(line)) {
              log(`[Ghidra] ${line.trim()}`);
            }
          },
        });

        if (fsSync.existsSync(outputCPath)) {
          libResult.decompiledCPath = outputCPath;
          libResult.ghidraUsed = true;
          cmakeTargets.push({ libName: elf.libName, cFileName });
        }

        if (fsSync.existsSync(outputMetaJsonPath)) {
          const meta = JSON.parse(await fs.readFile(outputMetaJsonPath, 'utf8')) as {
            language?: string;
            functions?: DecompiledNativeFunctionMeta[];
          };
          libResult.ghidraLanguage = meta.language;
          libResult.decompiledFunctions = meta.functions ?? [];
        }
      } catch (err) {
        if (isCancelledError(err) || options.signal?.aborted) {
          throw err instanceof CommandCancelledError ? err : new CommandCancelledError();
        }
        libResult.error = err instanceof Error ? err.message : String(err);
        log(`Ghidra headless warning for ${elf.fileName}: ${libResult.error}`);
      } finally {
        await fs.rm(tempProjDir, { recursive: true, force: true });
      }
      ghidraCompleted++;
      onSubProgress(
        0.25 + (ghidraCompleted / Math.max(1, ghidraTargetCount)) * 0.72,
        `Ghidra finished ${ghidraCompleted}/${ghidraTargetCount}: ${elf.fileName}`
      );
    }

    libraries.push(libResult);
  }
  onSubProgress(1, 'Native analysis complete');

  let cmakePath: string | undefined;
  if (cmakeTargets.length > 0) {
    cmakePath = path.join(cppDir, 'CMakeLists.txt');
    await fs.writeFile(cmakePath, generateCMakeLists(cmakeTargets), 'utf8');
  }

  const totalJniFunctions = libraries.reduce((sum, l) => sum + l.elf.jniBindings.length, 0);
  const totalDecompiledFunctions = libraries.reduce(
    (sum, l) => sum + l.decompiledFunctions.length,
    0
  );

  const report: NativePipelineResult = {
    libraries,
    cppDir,
    cmakePath,
    totalJniFunctions,
    totalDecompiledFunctions,
  };

  await fs.writeFile(
    path.join(metaDir, 'native-report.json'),
    JSON.stringify(report, null, 2),
    'utf8'
  );

  await emitPipelineCallback(
    'pipeline:native',
    {
      stage: 'native',
      librariesAnalyzed: libraries.length,
      totalJniFunctions,
      totalDecompiledFunctions,
      ghidraDecompiledCount: libraries.filter((l) => l.ghidraUsed).length,
    },
    { callbackUrl: options.callbackUrl }
  );

  return report;
}
