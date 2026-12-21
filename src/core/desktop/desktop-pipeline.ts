import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildWorkspaceSymbolTable,
  type SymbolHashTable,
} from '../ast/symbol-table.js';
import {
  collectFilesRecursive,
  defaultCommandRunner,
  type CommandRunner,
} from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import {
  buildGhidraHeadlessArgs,
  buildGhidraJavaEnv,
  detectMissingGhidraDecompilerBinary,
  resolveDefaultGhidraScriptDir,
  type DecompiledNativeFunctionMeta,
} from '../native/ghidra-runner.js';
import { computeSafeMemoryLimits } from '../process/memory-budget.js';
import { CommandCancelledError, isCancelledError } from '../process/streaming-runner.js';
import { WorkspaceIndexDb } from '../storage/sqlite-store.js';
import { ToolManager } from '../tools/tool-manager.js';
import { detectEditorLanguage } from '../workspace/language.js';
import { categorizeWorkspaceFile } from '../workspace/project-explorer.js';
import {
  deobfuscateCSource,
  generateDesktopCMakeLists,
  generateGhidraTypesHeader,
  type CDeobfuscationRename,
} from './c-deobfuscator.js';
import { splitLargeCFileIfNeeded } from './c-splitter.js';
import {
  unpackDesktopContainer,
  type DiscoveredNativeBinary,
} from './container-unpacker.js';
import {
  inspectDesktopTarget,
  type DesktopInspectionReport,
  type TargetFormat,
  type TargetPlatform,
} from './inspector.js';
import { deobfuscateJsSource } from './js-deobfuscator.js';

export type DesktopStageName =
  | 'inspect'
  | 'unpack'
  | 'decompile'
  | 'deobf'
  | 'reconstruct'
  | 'done';

export interface DesktopPipelineProgressEvent {
  stage: DesktopStageName;
  stageIndex: number;
  totalStages: number;
  percent: number;
  detail: string;
  elapsedMs: number;
}

export interface DesktopNativeDecompileItem {
  binary: DiscoveredNativeBinary;
  decompiledCPath?: string;
  decompiledCFiles?: string[];
  headerPath?: string;
  decompiledFunctions: DecompiledNativeFunctionMeta[];
  ghidraLanguage?: string;
  ghidraUsed: boolean;
  error?: string;
}

export interface DesktopDotNetDecompileItem {
  binary: DiscoveredNativeBinary;
  outputDir?: string;
  csFilesCount: number;
  ilspyUsed: boolean;
  error?: string;
}

export interface DesktopDeobfSummary {
  cFilesProcessed: number;
  cTypesNormalized: number;
  cFunctionsRenamed: CDeobfuscationRename[];
  cParamsCleaned: number;
  jsFilesProcessed: number;
  jsEscapesDecoded: number;
  jsStringArraysResolved: number;
  jsConcatenationsFolded: number;
  jsBracketsNormalized: number;
  jsFilesFormatted: number;
}

export interface DesktopPipelineReport {
  targetPath: string;
  outputDir: string;
  platform: TargetPlatform;
  format: TargetFormat;
  displayName: string;
  durationMs: number;
  inspection: DesktopInspectionReport;
  unpack: {
    nativeBinariesCount: number;
    asarArchivesCount: number;
    extractedFilesCount: number;
    hasInfoPlist: boolean;
  };
  nativeResults: DesktopNativeDecompileItem[];
  dotnetResults: DesktopDotNetDecompileItem[];
  electronFilesCount: number;
  deobf: DesktopDeobfSummary;
  sourceFilesCount: number;
  cmakePath?: string;
  ghidraTypesHeaderPath?: string;
  workspaceDbPath: string;
  symbolTableStats?: SymbolHashTable['stats'];
  warnings: string[];
}

export interface DesktopPipelineOptions {
  targetPath: string;
  outputDir: string;
  decompileWithGhidra?: boolean;
  ghidraHeadlessPath?: string;
  ghidraScriptDir?: string;
  ilspycmdPath?: string;
  maxNativeBinaries?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  callbackUrl?: string;
  runner?: CommandRunner;
  onLog?: (line: string) => void;
  onProgress?: (event: DesktopPipelineProgressEvent) => void;
  stepPause?: (stage: DesktopStageName, detail: string) => Promise<void>;
}

const TOTAL_STAGES = 5;

const SYSTEM_RUNTIME_LIB_PATTERN =
  /^(?:libswift.*|libc\+\+.*|libstdc\+\+.*|libclang_rt.*|libobjc.*|libsystem.*|vcruntime.*|msvcp.*|ucrtbase.*|api-ms-win-.*)$/i;

const HELPER_OR_UPDATER_PATTERN =
  /(?:^|[\s._-])(?:updater|sparkle|crashpad|squirrel|autoupdate|helper)(?:$|[\s._-])/i;

/**
 * Prioritizes discovered native binaries so the main application executable
 * (e.g. `Contents/MacOS/Telegram`) always ranks ahead of bundled runtime dylibs
 * (`Contents/Frameworks/libswift*.dylib`) and helper/updater binaries.
 */
export function prioritizeDesktopBinaries(
  binaries: DiscoveredNativeBinary[],
  inspection?: {
    displayName?: string;
    platform?: TargetPlatform;
    macosApp?: {
      mainExecutablePath?: string;
      plist?: { executable?: string };
    };
  }
): DiscoveredNativeBinary[] {
  const mainExecPath = inspection?.macosApp?.mainExecutablePath?.replace(/\\/g, '/').toLowerCase();
  const bundleExec = inspection?.macosApp?.plist?.executable?.trim().toLowerCase();
  const displayLower = inspection?.displayName?.trim().toLowerCase();

  const scoreBinary = (bin: DiscoveredNativeBinary): number => {
    const normalizedPath = bin.filePath.replace(/\\/g, '/');
    const lowerPath = normalizedPath.toLowerCase();
    const lowerName = bin.fileName.toLowerCase();
    const baseNoExt = lowerName.replace(/\.(exe|dll|so|dylib|appimage|bin)$/i, '');
    let score = 0;

    if (mainExecPath && lowerPath === mainExecPath) {
      score += 2000;
    }
    if (/\/Contents\/MacOS\/[^/]+$/i.test(normalizedPath)) {
      score += 1000;
    }
    if (bundleExec && (lowerName === bundleExec || baseNoExt === bundleExec)) {
      score += 600;
    } else if (displayLower && (lowerName === displayLower || baseNoExt === displayLower)) {
      score += 350;
    }

    if (bin.format === 'macho' || bin.format === 'pe-exe' || bin.format === 'elf-exe') {
      score += 200;
    } else if (bin.isDotNet) {
      score += 150;
    } else {
      score += 20;
    }

    if (SYSTEM_RUNTIME_LIB_PATTERN.test(lowerName)) {
      score -= 600;
    }
    if (/\/Contents\/(?:Frameworks|PlugIns|XPCServices)\//i.test(normalizedPath)) {
      score -= 180;
    }
    if (HELPER_OR_UPDATER_PATTERN.test(baseNoExt)) {
      score -= 220;
    }
    return score;
  };

  return [...binaries].sort((a, b) => {
    const diff = scoreBinary(b) - scoreBinary(a);
    if (diff !== 0) return diff;
    if (b.sizeBytes !== a.sizeBytes) return b.sizeBytes - a.sizeBytes;
    return a.filePath.localeCompare(b.filePath);
  });
}

function sanitizeTargetBaseName(fileName: string): string {
  const withoutExt = fileName.replace(/\.(exe|dll|so|dylib|appimage|bin)$/i, '');
  const cleaned = withoutExt.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
  return cleaned || 'native_target';
}

async function copyDirSkippingNodeModules(srcDir: string, destDir: string): Promise<number> {
  let count = 0;
  await fs.mkdir(destDir, { recursive: true });
  const entries = await fs.readdir(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const src = path.join(srcDir, entry.name);
    const dest = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      count += await copyDirSkippingNodeModules(src, dest);
    } else if (entry.isFile()) {
      await fs.copyFile(src, dest);
      count += 1;
    }
  }
  return count;
}

function buildDesktopReadme(report: Omit<DesktopPipelineReport, 'durationMs' | 'workspaceDbPath'>): string {
  const lines = [
    `# ${report.displayName} — Reconstructed by AutoReverse`,
    '',
    `- **Platform:** \`${report.platform}\``,
    `- **Format:** \`${report.format}\``,
    `- **Architectures:** ${report.inspection.architectures.length > 0 ? report.inspection.architectures.join(', ') : 'n/a'}`,
    `- **Electron / ASAR:** ${report.inspection.isElectron ? 'Yes' : 'No'}`,
    `- **.NET / CLR:** ${report.inspection.isDotNet ? 'Yes' : 'No'}`,
    `- **Reconstructed Source Files:** ${report.sourceFilesCount}`,
    '',
    '## Deobfuscation Summary (Deterministic, AI OFF)',
    `- C/C++ files cleaned: **${report.deobf.cFilesProcessed}** (types normalized: ${report.deobf.cTypesNormalized}, functions named: ${report.deobf.cFunctionsRenamed.length}, params cleaned: ${report.deobf.cParamsCleaned})`,
    `- JS/Electron files cleaned: **${report.deobf.jsFilesProcessed}** (escapes decoded: ${report.deobf.jsEscapesDecoded}, string arrays resolved: ${report.deobf.jsStringArraysResolved}, brackets normalized: ${report.deobf.jsBracketsNormalized}, formatted: ${report.deobf.jsFilesFormatted})`,
    '',
  ];

  if (report.inspection.pe) {
    lines.push('## Windows PE Summary');
    lines.push(`- Subsystem: \`${report.inspection.pe.subsystem}\`, Entry RVA: \`0x${report.inspection.pe.entryPointRva.toString(16)}\``);
    lines.push(`- Imported DLLs (${report.inspection.pe.imports.length}): ${report.inspection.pe.imports.map((i) => i.dllName).join(', ') || 'none'}`);
    lines.push(`- Exported symbols: ${report.inspection.pe.exports.length}`);
    lines.push('');
  }

  if (report.inspection.macho) {
    lines.push('## macOS Mach-O Summary');
    lines.push(`- Universal Fat: ${report.inspection.macho.isUniversalFat ? 'Yes' : 'No'}`);
    for (const slice of report.inspection.macho.slices) {
      lines.push(`- Slice \`${slice.architecture}\` (${slice.fileType}): ObjC=${slice.hasObjC}, Swift=${slice.hasSwift}, Dylibs=${slice.linkedDylibs.length}`);
    }
    lines.push('');
  }

  if (report.inspection.elf) {
    lines.push('## Linux ELF Summary');
    lines.push(`- Class: \`${report.inspection.elf.elfClass}\`, Type: \`${report.inspection.elf.type}\`, Stripped: ${report.inspection.elf.isStripped}`);
    lines.push(`- Shared dependencies (\`DT_NEEDED\`): ${report.inspection.elf.neededLibs.join(', ') || 'none'}`);
    lines.push('');
  }

  if (report.cmakePath) {
    lines.push('## Rebuilding Native C Sources (Linux/CMake)');
    lines.push('```bash');
    lines.push('cmake -S . -B build && cmake --build build');
    lines.push('```');
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * End-to-end deterministic multi-platform desktop reverse-engineering pipeline:
 * `inspect -> unpack -> decompile (Ghidra / ilspycmd / ASAR) -> deobf (C/JS) -> reconstruct + SQLite FTS5`.
 */
export async function runDesktopReversePipeline(
  options: DesktopPipelineOptions
): Promise<DesktopPipelineReport> {
  const startedAt = Date.now();
  const runner = options.runner ?? defaultCommandRunner;
  const log = options.onLog ?? (() => {});
  const resolvedTarget = path.resolve(options.targetPath);
  const resolvedOut = path.resolve(options.outputDir);
  const metaDir = path.join(resolvedOut, '.autoreverse');
  const workDir = path.join(resolvedOut, '.work');
  const warnings: string[] = [];

  let highestPercent = 0;
  const emitProgress = (stage: DesktopStageName, stageIndex: number, percent: number, detail: string) => {
    const clamped = Math.min(100, Math.max(highestPercent, Math.round(percent)));
    highestPercent = clamped;
    options.onProgress?.({
      stage,
      stageIndex,
      totalStages: TOTAL_STAGES,
      percent: clamped,
      detail,
      elapsedMs: Date.now() - startedAt,
    });
  };

  const checkCancelled = (stageName: string) => {
    if (options.signal?.aborted) {
      throw new CommandCancelledError(`Desktop reverse pipeline cancelled during ${stageName}`);
    }
  };

  await fs.mkdir(resolvedOut, { recursive: true });
  await fs.mkdir(metaDir, { recursive: true });

  // -------------------------------------------------------------------------
  // Stage 1: Inspect target format & metadata
  // -------------------------------------------------------------------------
  checkCancelled('inspect');
  emitProgress('inspect', 1, 5, `Inspecting ${path.basename(resolvedTarget)}...`);
  log(`[Stage 1/5] Inspecting desktop target: ${resolvedTarget}`);
  const inspection = await inspectDesktopTarget(resolvedTarget, {
    callbackUrl: options.callbackUrl,
  });
  warnings.push(...inspection.warnings);
  emitProgress('inspect', 1, 12, `Detected ${inspection.platform} (${inspection.format})`);
  await options.stepPause?.('inspect', `Inspected ${inspection.platform}/${inspection.format}`);

  // -------------------------------------------------------------------------
  // Stage 2: Unpack containers (.deb, .zip/.app.zip, .asar, .app bundle)
  // -------------------------------------------------------------------------
  checkCancelled('unpack');
  emitProgress('unpack', 2, 16, `Unpacking ${inspection.format} container...`);
  log(`[Stage 2/5] Unpacking desktop container (${inspection.format})...`);
  const unpacked = await unpackDesktopContainer(resolvedTarget, workDir, {
    inspection,
    runner,
  });
  warnings.push(...unpacked.warnings);

  let electronFilesCount = 0;
  const electronOutDir = path.join(resolvedOut, 'src', 'electron');
  if (unpacked.electronSourceDir && fsSync.existsSync(unpacked.electronSourceDir)) {
    electronFilesCount = await copyDirSkippingNodeModules(unpacked.electronSourceDir, electronOutDir);
    log(`Extracted ${electronFilesCount} Electron/ASAR files into src/electron/`);
  }

  if (unpacked.infoPlistPath && fsSync.existsSync(unpacked.infoPlistPath)) {
    const metadataDir = path.join(resolvedOut, 'metadata');
    await fs.mkdir(metadataDir, { recursive: true });
    await fs.copyFile(unpacked.infoPlistPath, path.join(metadataDir, 'Info.plist'));
  }

  await emitPipelineCallback(
    'desktop:unpack',
    {
      stage: 'desktop_unpack',
      platform: inspection.platform,
      format: inspection.format,
      nativeBinariesCount: unpacked.nativeBinaries.length,
      asarArchivesCount: unpacked.asarExtractions.length,
      electronFilesCount,
      hasInfoPlist: Boolean(unpacked.infoPlistPath),
    },
    { callbackUrl: options.callbackUrl }
  );
  emitProgress(
    'unpack',
    2,
    28,
    `Unpacked ${unpacked.nativeBinaries.length} native binaries, ${electronFilesCount} Electron files`
  );
  await options.stepPause?.('unpack', `Unpacked ${unpacked.nativeBinaries.length} binaries`);

  // -------------------------------------------------------------------------
  // Stage 3: Decompile native binaries (Ghidra) & managed .NET (ilspycmd)
  // -------------------------------------------------------------------------
  checkCancelled('decompile');
  emitProgress('decompile', 3, 32, 'Starting native & managed decompilation...');
  log(`[Stage 3/5] Decompiling ${unpacked.nativeBinaries.length} binary target(s)...`);

  const memLimits = computeSafeMemoryLimits();
  const maxNative = options.maxNativeBinaries ?? 5;
  const nativeOutDir = path.join(resolvedOut, 'src', 'native');
  const scriptDir = options.ghidraScriptDir ?? resolveDefaultGhidraScriptDir();

  let ghidraPath = options.ghidraHeadlessPath;
  let ghidraJavaEnv: Record<string, string> = {};
  let ilspyPath = options.ilspycmdPath;
  if (unpacked.nativeBinaries.length > 0) {
    const tm = new ToolManager();
    if (options.decompileWithGhidra !== false && !ghidraPath) {
      const gh = await tm.detectGhidra();
      ghidraPath = gh.path;
    }
    if (options.decompileWithGhidra !== false && ghidraPath) {
      const javaStatus = await tm.detectJavaTool('java', ['-version']);
      if (javaStatus.available && javaStatus.path) {
        ghidraJavaEnv = buildGhidraJavaEnv(javaStatus.path);
      }
    }
    if (!ilspyPath && unpacked.nativeBinaries.some((b) => b.isDotNet)) {
      const il = await tm.detectIlspy();
      ilspyPath = il.path;
    }
  }

  const nativeResults: DesktopNativeDecompileItem[] = [];
  const dotnetResults: DesktopDotNetDecompileItem[] = [];
  const cmakeTargets: Array<{
    name: string;
    sourcePath: string;
    sourcePaths: string[];
    isLibrary: boolean;
    nativeItemIndex: number;
  }> = [];
  const usedBaseNames = new Set<string>();

  const prioritizedBinaries = prioritizeDesktopBinaries(unpacked.nativeBinaries, inspection);
  const selectedBinaries = prioritizedBinaries.slice(0, maxNative);
  if (prioritizedBinaries.length > maxNative) {
    warnings.push(
      `Container includes ${prioritizedBinaries.length} native binaries; decompiling top ${maxNative} prioritized targets (${selectedBinaries.map((b) => b.fileName).join(', ')}).`
    );
  }

  for (let i = 0; i < selectedBinaries.length; i++) {
    checkCancelled('decompile');
    const binary = selectedBinaries[i];
    let baseName = sanitizeTargetBaseName(binary.fileName);
    let suffix = 1;
    while (usedBaseNames.has(baseName)) {
      baseName = `${sanitizeTargetBaseName(binary.fileName)}_${suffix++}`;
    }
    usedBaseNames.add(baseName);

    // Managed .NET C# decompilation via optional ilspycmd
    if (binary.isDotNet) {
      const dotnetItem: DesktopDotNetDecompileItem = {
        binary,
        csFilesCount: 0,
        ilspyUsed: false,
      };
      if (ilspyPath) {
        const dotnetDir = path.join(resolvedOut, 'src', 'dotnet', baseName);
        await fs.mkdir(dotnetDir, { recursive: true });
        try {
          log(`Running ilspycmd on .NET assembly ${binary.fileName}...`);
          await runner(ilspyPath, ['-p', '-o', dotnetDir, binary.filePath], {
            timeoutMs: options.timeoutMs ?? 5 * 60 * 1000,
            signal: options.signal,
          });
          const csFiles = await collectFilesRecursive(dotnetDir, '.cs');
          dotnetItem.outputDir = dotnetDir;
          dotnetItem.csFilesCount = csFiles.length;
          dotnetItem.ilspyUsed = true;
        } catch (err) {
          if (isCancelledError(err) || options.signal?.aborted) {
            throw err instanceof CommandCancelledError ? err : new CommandCancelledError();
          }
          dotnetItem.error = err instanceof Error ? err.message : String(err);
          warnings.push(`ilspycmd warning for ${binary.fileName}: ${dotnetItem.error}`);
        }
      } else {
        const msg = `Optional .NET decompiler ilspycmd not installed; skipping C# IL decompilation for ${binary.fileName} (PE/CLR metadata preserved).`;
        log(msg);
        warnings.push(msg);
      }
      dotnetResults.push(dotnetItem);
    }

    // Native Ghidra Headless C decompilation (ELF / PE / Mach-O)
    const nativeItem: DesktopNativeDecompileItem = {
      binary,
      decompiledFunctions: [],
      ghidraUsed: false,
    };

    if (options.decompileWithGhidra !== false && ghidraPath) {
      await fs.mkdir(nativeOutDir, { recursive: true });
      const cFileName = `${baseName}.c`;
      const outputCPath = path.join(nativeOutDir, cFileName);
      const outputMetaJsonPath = path.join(metaDir, `${baseName}.ghidra.json`);
      const tempProjDir = await fs.mkdtemp(path.join(os.tmpdir(), 'autoreverse-desktop-ghidra-'));

      try {
        const pct = 34 + ((i + 0.3) / Math.max(1, selectedBinaries.length)) * 34;
        emitProgress(
          'decompile',
          3,
          pct,
          `Ghidra decompiling ${i + 1}/${selectedBinaries.length}: ${binary.fileName}`
        );
        const binStat = await fs.stat(binary.filePath);
        const isGiantBinary = binStat.size > 32 * 1024 * 1024;
        const isHugeBinary = !isGiantBinary && binStat.size > 8 * 1024 * 1024;
        const isMediumBinary = !isGiantBinary && !isHugeBinary && binStat.size > 2 * 1024 * 1024;
        const ghidraHeapMb = isGiantBinary
          ? Math.max(
              memLimits.ghidraMaxHeapMb,
              Math.min(4096, Math.floor(memLimits.availableRamMb * 0.45))
            )
          : memLimits.ghidraMaxHeapMb;
        const analysisTimeoutPerFileSec = isGiantBinary
          ? 120
          : isHugeBinary
            ? 75
            : isMediumBinary
              ? 120
              : undefined;
        const maxFunctions = isGiantBinary || isHugeBinary ? 600 : isMediumBinary ? 1500 : undefined;
        const decompileTimeBudgetSec =
          isGiantBinary || isHugeBinary ? 90 : isMediumBinary ? 150 : undefined;

        log(
          `Running Ghidra Headless (${i + 1}/${selectedBinaries.length}, heap ${ghidraHeapMb}M, ${(binStat.size / (1024 * 1024)).toFixed(1)} MB) on ${binary.fileName}...`
        );

        const preScript =
          (isGiantBinary || isHugeBinary) &&
          fsSync.existsSync(path.join(scriptDir, 'ConfigureFastAnalysis.java'))
            ? 'ConfigureFastAnalysis.java'
            : !isGiantBinary &&
                !isHugeBinary &&
                !isMediumBinary &&
                fsSync.existsSync(path.join(scriptDir, 'ConfigureAccurateAnalysis.java'))
              ? 'ConfigureAccurateAnalysis.java'
              : undefined;

        const args = buildGhidraHeadlessArgs({
          projectDir: tempProjDir,
          projectName: `ar_desktop_${baseName}`,
          soPath: binary.filePath,
          scriptDir,
          outputCPath,
          outputMetaJsonPath,
          preScript,
          analysisTimeoutPerFileSec,
          maxFunctions,
          decompileTimeBudgetSec,
        });

        await runner(ghidraPath, args, {
          timeoutMs: options.timeoutMs ?? (isGiantBinary ? 12 * 60 * 1000 : 8 * 60 * 1000),
          signal: options.signal,
          env: {
            ...ghidraJavaEnv,
            GHIDRA_HEADLESS_MAXMEM: `${ghidraHeapMb}M`,
          },
          onStdoutLine: (line) => {
            if (/INFO\s+(AutoReverse|ANALYZING|IMPORTING|REPORT)/i.test(line)) {
              log(`[Ghidra] ${line.trim()}`);
            }
          },
        });

        if (fsSync.existsSync(outputCPath)) {
          nativeItem.decompiledCPath = outputCPath;
          nativeItem.decompiledCFiles = [outputCPath];
          nativeItem.ghidraUsed = true;
          cmakeTargets.push({
            name: baseName,
            sourcePath: `src/native/${cFileName}`,
            sourcePaths: [`src/native/${cFileName}`],
            isLibrary:
              binary.format === 'elf-so' ||
              binary.format === 'pe-dll' ||
              binary.format === 'macos-dylib',
            nativeItemIndex: nativeResults.length,
          });
        }

        if (fsSync.existsSync(outputMetaJsonPath)) {
          const meta = JSON.parse(await fs.readFile(outputMetaJsonPath, 'utf8')) as {
            language?: string;
            totalEligibleFunctions?: number;
            functionCount?: number;
            functions?: DecompiledNativeFunctionMeta[];
          };
          nativeItem.ghidraLanguage = meta.language;
          nativeItem.decompiledFunctions = meta.functions ?? [];
          if ((meta.totalEligibleFunctions ?? 0) > 0 && nativeItem.decompiledFunctions.length === 0) {
            const missingDecomp = detectMissingGhidraDecompilerBinary(ghidraPath);
            if (missingDecomp) {
              const diag = `Ghidra found ${meta.totalEligibleFunctions} functions in ${binary.fileName} but decompiled 0 because native decompiler binary is missing at ${missingDecomp.expectedPath}. ${missingDecomp.buildHint}`;
              log(diag);
              warnings.push(diag);
            }
          }
        }
      } catch (err) {
        if (isCancelledError(err) || options.signal?.aborted) {
          throw err instanceof CommandCancelledError ? err : new CommandCancelledError();
        }
        nativeItem.error = err instanceof Error ? err.message : String(err);
        warnings.push(`Ghidra warning for ${binary.fileName}: ${nativeItem.error}`);
      } finally {
        await fs.rm(tempProjDir, { recursive: true, force: true });
      }
    } else if (options.decompileWithGhidra !== false && !ghidraPath) {
      const msg = `Ghidra Headless not found; skipping native C decompilation for ${binary.fileName} (install Ghidra 12+ and JDK 21+ to decompile native binaries).`;
      log(msg);
      warnings.push(msg);
    }

    nativeResults.push(nativeItem);
  }

  const totalNativeFuncs = nativeResults.reduce((acc, r) => acc + r.decompiledFunctions.length, 0);
  const totalCsFiles = dotnetResults.reduce((acc, r) => acc + r.csFilesCount, 0);

  await emitPipelineCallback(
    'desktop:decompile',
    {
      stage: 'desktop_decompile',
      platform: inspection.platform,
      nativeBinariesDecompiled: nativeResults.filter((r) => r.ghidraUsed).length,
      totalNativeFunctions: totalNativeFuncs,
      dotnetAssembliesDecompiled: dotnetResults.filter((r) => r.ilspyUsed).length,
      totalCsFiles,
      electronFilesCount,
    },
    { callbackUrl: options.callbackUrl }
  );
  emitProgress(
    'decompile',
    3,
    70,
    `Decompiled ${totalNativeFuncs} C functions, ${totalCsFiles} C# files, ${electronFilesCount} Electron files`
  );
  await options.stepPause?.('decompile', `Decompiled ${totalNativeFuncs} functions`);

  // -------------------------------------------------------------------------
  // Stage 4: Deterministic C/C++ & JS/Electron Deobfuscation (AI OFF)
  // -------------------------------------------------------------------------
  checkCancelled('deobf');
  emitProgress('deobf', 4, 74, 'Running deterministic C/C++ & JS deobfuscation...');
  log('[Stage 4/5] Running deterministic C/C++ & JS deobfuscation (AI OFF)...');

  const deobf: DesktopDeobfSummary = {
    cFilesProcessed: 0,
    cTypesNormalized: 0,
    cFunctionsRenamed: [],
    cParamsCleaned: 0,
    jsFilesProcessed: 0,
    jsEscapesDecoded: 0,
    jsStringArraysResolved: 0,
    jsConcatenationsFolded: 0,
    jsBracketsNormalized: 0,
    jsFilesFormatted: 0,
  };

  if (fsSync.existsSync(nativeOutDir)) {
    const cFiles = await collectFilesRecursive(nativeOutDir, '.c');
    for (const cFile of cFiles) {
      checkCancelled('deobf');
      const raw = await fs.readFile(cFile, 'utf8');
      const res = deobfuscateCSource(raw);
      if (res.changed) {
        await fs.writeFile(cFile, res.code, 'utf8');
      }
      deobf.cFilesProcessed += 1;
      deobf.cTypesNormalized += res.typesNormalized;
      deobf.cFunctionsRenamed.push(...res.functionsRenamed);
      deobf.cParamsCleaned += res.paramsCleaned;
    }
  }

  if (fsSync.existsSync(electronOutDir)) {
    const jsCandidates = [
      ...(await collectFilesRecursive(electronOutDir, '.js')),
      ...(await collectFilesRecursive(electronOutDir, '.cjs')),
      ...(await collectFilesRecursive(electronOutDir, '.mjs')),
    ];
    for (const jsFile of jsCandidates) {
      checkCancelled('deobf');
      const stat = await fs.stat(jsFile);
      if (stat.size > 2 * 1024 * 1024) continue; // Skip >2MB vendored bundles
      const raw = await fs.readFile(jsFile, 'utf8');
      const res = deobfuscateJsSource(raw);
      if (res.changed) {
        await fs.writeFile(jsFile, res.code, 'utf8');
      }
      deobf.jsFilesProcessed += 1;
      deobf.jsEscapesDecoded += res.escapesDecoded;
      deobf.jsStringArraysResolved += res.stringArraysResolved;
      deobf.jsConcatenationsFolded += res.concatenationsFolded;
      deobf.jsBracketsNormalized += res.bracketsNormalized;
      if (res.formatted) deobf.jsFilesFormatted += 1;
    }
  }

  await emitPipelineCallback(
    'desktop:deobf',
    {
      stage: 'desktop_deobf',
      cFilesProcessed: deobf.cFilesProcessed,
      cTypesNormalized: deobf.cTypesNormalized,
      cFunctionsRenamed: deobf.cFunctionsRenamed.length,
      jsFilesProcessed: deobf.jsFilesProcessed,
      jsEscapesDecoded: deobf.jsEscapesDecoded,
      jsStringArraysResolved: deobf.jsStringArraysResolved,
      jsBracketsNormalized: deobf.jsBracketsNormalized,
    },
    { callbackUrl: options.callbackUrl }
  );
  emitProgress(
    'deobf',
    4,
    86,
    `Deobfuscated ${deobf.cFilesProcessed} C & ${deobf.jsFilesProcessed} JS files`
  );
  await options.stepPause?.('deobf', `Deobfuscated C:${deobf.cFilesProcessed}, JS:${deobf.jsFilesProcessed}`);

  // -------------------------------------------------------------------------
  // Stage 5: Reconstruct project build files + SQLite FTS5 workspace index
  // -------------------------------------------------------------------------
  checkCancelled('reconstruct');
  emitProgress('reconstruct', 5, 90, 'Writing CMake, headers & SQLite FTS5 workspace index...');
  log('[Stage 5/5] Reconstructing desktop project & building SQLite FTS5 index...');

  let cmakePath: string | undefined;
  let ghidraTypesHeaderPath: string | undefined;
  let modularSplitCount = 0;

  // Split large monolithic C files (>100 funcs or >150 KB) into modular chunks for FTS5, Monaco & AI
  for (const target of cmakeTargets) {
    const absC = path.join(resolvedOut, target.sourcePath);
    if (!fsSync.existsSync(absC)) continue;
    const splitRes = await splitLargeCFileIfNeeded({
      outputDir: resolvedOut,
      cFilePath: absC,
      baseName: target.name,
    });
    if (splitRes.split) {
      modularSplitCount += splitRes.chunkCount;
      target.sourcePaths =
        splitRes.userSourceRelPaths.length > 0
          ? splitRes.userSourceRelPaths
          : splitRes.sourceRelPaths;
      const item = nativeResults[target.nativeItemIndex];
      if (item) {
        item.decompiledCFiles = splitRes.sourceRelPaths.map((p) => path.join(resolvedOut, p));
        item.decompiledCPath = item.decompiledCFiles[0];
        item.headerPath = splitRes.headerRelPath
          ? path.join(resolvedOut, splitRes.headerRelPath)
          : undefined;
      }
      log(
        `Split large C output ${target.name} (${splitRes.totalFunctions} funcs, ${splitRes.crtFunctionsCount} CRT quarantined) into ${splitRes.chunkCount} modular files + ${splitRes.headerRelPath}`
      );
    }
  }

  if (cmakeTargets.length > 0) {
    const includeDir = path.join(resolvedOut, 'include');
    await fs.mkdir(includeDir, { recursive: true });
    ghidraTypesHeaderPath = path.join(includeDir, 'ghidra_types.h');
    await fs.writeFile(ghidraTypesHeaderPath, generateGhidraTypesHeader(), 'utf8');

    cmakePath = path.join(resolvedOut, 'CMakeLists.txt');
    await fs.writeFile(
      cmakePath,
      generateDesktopCMakeLists({
        projectName: inspection.displayName,
        targets: cmakeTargets,
      }),
      'utf8'
    );
  }

  // Clean temporary .work staging folder before indexing
  await fs.rm(workDir, { recursive: true, force: true });

  const actualCFilesCount = fsSync.existsSync(nativeOutDir)
    ? (await collectFilesRecursive(nativeOutDir, '.c')).length
    : deobf.cFilesProcessed;

  const sourceFilesCount =
    actualCFilesCount +
    totalCsFiles +
    electronFilesCount +
    (ghidraTypesHeaderPath ? 1 : 0);

  const partialReport = {
    targetPath: resolvedTarget,
    outputDir: resolvedOut,
    platform: inspection.platform,
    format: inspection.format,
    displayName: inspection.displayName,
    inspection,
    unpack: {
      nativeBinariesCount: unpacked.nativeBinaries.length,
      asarArchivesCount: unpacked.asarExtractions.length,
      extractedFilesCount: unpacked.extractedFilesCount,
      hasInfoPlist: Boolean(unpacked.infoPlistPath),
    },
    nativeResults,
    dotnetResults,
    electronFilesCount,
    deobf,
    sourceFilesCount,
    cmakePath,
    ghidraTypesHeaderPath,
    warnings,
  };

  await fs.writeFile(
    path.join(resolvedOut, 'README-AUTOREVERSE.md'),
    buildDesktopReadme(partialReport),
    'utf8'
  );

  // Build SQLite FTS5 index for instant browsing & code search in UI
  const workspaceDb = new WorkspaceIndexDb(resolvedOut);
  const indexStats = await workspaceDb.rebuildIndex({
    categorize: categorizeWorkspaceFile,
    detectLang: detectEditorLanguage,
    signal: options.signal,
  });

  // Build persistent multi-language Tree-sitter AST Symbol Hash Table (JSON + Markdown + SQLite)
  let symbolTableStats: SymbolHashTable['stats'] | undefined;
  try {
    const symTable = await buildWorkspaceSymbolTable(resolvedOut, {
      persist: true,
      signal: options.signal,
      callbackUrl: options.callbackUrl,
      onLog: log,
    });
    symbolTableStats = symTable.stats;
    log(
      `Indexed AST Symbol Hash Table: ${symTable.stats.totalSymbols} symbols (${symTable.stats.functions} fn, ${symTable.stats.variables} var, ${symTable.stats.callEdges} call-edges)`
    );
  } catch (astErr) {
    const msg = astErr instanceof Error ? astErr.message : String(astErr);
    warnings.push(`AST symbol table warning: ${msg}`);
  }

  const report: DesktopPipelineReport = {
    ...partialReport,
    durationMs: Date.now() - startedAt,
    workspaceDbPath: workspaceDb.dbPath,
    symbolTableStats,
  };

  await fs.writeFile(
    path.join(metaDir, 'desktop-report.json'),
    JSON.stringify(report, null, 2),
    'utf8'
  );

  await emitPipelineCallback(
    'desktop:modular_ast_indexed',
    {
      stage: 'desktop_modular_ast_indexed',
      platform: report.platform,
      format: report.format,
      modularChunksCount: modularSplitCount,
      indexedFiles: indexStats.indexedFiles,
      indexedFtsFiles: indexStats.indexedFtsFiles,
      totalSymbols: symbolTableStats?.totalSymbols ?? 0,
      functions: symbolTableStats?.functions ?? 0,
      callEdges: symbolTableStats?.callEdges ?? 0,
    },
    { callbackUrl: options.callbackUrl }
  );

  await emitPipelineCallback(
    'desktop:reconstruct',
    {
      stage: 'desktop_reconstruct',
      platform: report.platform,
      format: report.format,
      sourceFilesCount: report.sourceFilesCount,
      hasCMake: Boolean(report.cmakePath),
      indexedFiles: indexStats.indexedFiles,
      indexedFtsFiles: indexStats.indexedFtsFiles,
    },
    { callbackUrl: options.callbackUrl }
  );

  emitProgress('done', TOTAL_STAGES, 100, 'Desktop reverse-engineering complete');
  log(`Desktop reverse pipeline complete in ${report.durationMs}ms.`);
  return report;
}
