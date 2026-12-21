import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import {
  collectFilesRecursive,
  defaultCommandRunner,
  type CommandRunner,
} from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { whichBinary } from '../tools/tool-manager.js';
import { buildAsarBuffer, type AsarPackInputEntry } from './asar-unpacker.js';

export type RebuildTargetKind = 'cmake' | 'dotnet' | 'electron-asar';

export interface DetectedRebuildTarget {
  kind: RebuildTargetKind;
  name: string;
  entryPath: string;
}

export interface SyntaxCheckUnitResult {
  filePath: string;
  ok: boolean;
  errorSummary?: string;
}

export interface RebuildTargetReport {
  kind: RebuildTargetKind;
  name: string;
  status: 'built' | 'syntax-only' | 'failed';
  durationMs: number;
  artifacts: string[];
  compilerUsed?: string;
  syntaxUnits?: SyntaxCheckUnitResult[];
  diagnostics: string[];
  error?: string;
}

export interface RebuildWorkspaceReport {
  workspaceDir: string;
  outputDir: string;
  durationMs: number;
  overallStatus: 'built' | 'partial' | 'syntax-only' | 'failed';
  targets: RebuildTargetReport[];
  artifacts: string[];
  reportPath: string;
}

export interface RebuildWorkspaceOptions {
  workspaceDir: string;
  outputDir?: string;
  syntaxOnly?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
  callbackUrl?: string;
  runner?: CommandRunner;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  onLog?: (line: string) => void;
}

/**
 * Inspects an AutoReverse workspace and discovers all rebuildable targets
 * (CMake C/C++, .NET C# `.csproj`, Electron `src/electron/`).
 */
export async function detectRebuildTargets(
  workspaceDir: string
): Promise<DetectedRebuildTarget[]> {
  const resolvedWs = path.resolve(workspaceDir);
  const targets: DetectedRebuildTarget[] = [];

  const cmakePath = path.join(resolvedWs, 'CMakeLists.txt');
  if (fsSync.existsSync(cmakePath)) {
    targets.push({
      kind: 'cmake',
      name: path.basename(resolvedWs),
      entryPath: cmakePath,
    });
  }

  const dotnetRoot = path.join(resolvedWs, 'src', 'dotnet');
  if (fsSync.existsSync(dotnetRoot)) {
    const csprojs = await collectFilesRecursive(dotnetRoot, '.csproj');
    for (const csproj of csprojs.sort()) {
      targets.push({
        kind: 'dotnet',
        name: path.basename(csproj, '.csproj'),
        entryPath: csproj,
      });
    }
  }

  const electronDir = path.join(resolvedWs, 'src', 'electron');
  if (fsSync.existsSync(electronDir)) {
    const files = await collectFilesRecursive(electronDir);
    if (files.length > 0) {
      targets.push({
        kind: 'electron-asar',
        name: 'app.asar',
        entryPath: electronDir,
      });
    }
  }

  return targets;
}

/**
 * Packs a directory tree into a spec-compliant Chromium Pickle `.asar` archive
 * using pure TypeScript/Node (zero external CLI dependency).
 */
export async function packDirectoryToAsar(
  srcDir: string,
  outputAsarPath: string
): Promise<{ outputAsarPath: string; filesPacked: number; sizeBytes: number }> {
  const resolvedSrc = path.resolve(srcDir);
  const resolvedOut = path.resolve(outputAsarPath);
  const allFiles = (await collectFilesRecursive(resolvedSrc)).sort();
  const entries: AsarPackInputEntry[] = [];

  for (const absPath of allFiles) {
    const relPath = path.relative(resolvedSrc, absPath).replace(/\\/g, '/');
    if (!relPath || relPath.startsWith('.git/')) continue;
    const [content, stat] = await Promise.all([fs.readFile(absPath), fs.stat(absPath)]);
    const executable = process.platform !== 'win32' && (stat.mode & 0o111) !== 0;
    entries.push({
      relativePath: relPath,
      content,
      executable,
    });
  }

  const buf = buildAsarBuffer(entries);
  await fs.mkdir(path.dirname(resolvedOut), { recursive: true });
  await fs.writeFile(resolvedOut, buf);
  return {
    outputAsarPath: resolvedOut,
    filesPacked: entries.length,
    sizeBytes: buf.length,
  };
}

function summarizeErrorLines(text: string, maxLines = 6): string {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const errorLines = lines.filter((l) => /\b(error|undefined reference|fatal error|LNK\d+|C\d{4})\b/i.test(l));
  const picked = (errorLines.length > 0 ? errorLines : lines).slice(0, maxLines);
  return picked.join(' | ');
}

async function discoverBuiltNativeArtifacts(
  buildDir: string,
  platform: NodeJS.Platform
): Promise<string[]> {
  if (!fsSync.existsSync(buildDir)) return [];
  const artifacts: string[] = [];

  const scan = async (dir: string, depth: number) => {
    if (depth > 3) return;
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === 'CMakeFiles' || entry.name === 'Testing' || entry.name.startsWith('.')) {
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await scan(full, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;

      const lower = entry.name.toLowerCase();
      if (
        lower.endsWith('.cmake') ||
        lower.endsWith('.txt') ||
        lower.endsWith('.json') ||
        lower.endsWith('.o') ||
        lower.endsWith('.obj') ||
        lower.endsWith('.pdb') ||
        lower.endsWith('.ilk') ||
        lower.endsWith('.exp') ||
        lower.endsWith('.log') ||
        lower.endsWith('.ninja') ||
        lower === 'makefile' ||
        lower === 'cmakecache.txt' ||
        lower.endsWith('.sln') ||
        lower.endsWith('.vcxproj') ||
        lower.endsWith('.filters')
      ) {
        continue;
      }

      if (platform === 'win32') {
        if (lower.endsWith('.exe') || lower.endsWith('.dll') || lower.endsWith('.lib')) {
          artifacts.push(full);
        }
      } else {
        if (lower.endsWith('.so') || lower.endsWith('.dylib') || lower.endsWith('.a')) {
          artifacts.push(full);
        } else {
          const st = await fs.stat(full);
          if ((st.mode & 0o111) !== 0 && !lower.includes('.')) {
            artifacts.push(full);
          } else if ((st.mode & 0o111) !== 0 && !lower.endsWith('.sh')) {
            artifacts.push(full);
          }
        }
      }
    }
  };

  await scan(buildDir, 0);
  return artifacts.sort();
}

async function runNativeSyntaxChecks(params: {
  workspaceDir: string;
  runner: CommandRunner;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
  signal?: AbortSignal;
}): Promise<{ compilerUsed?: string; units: SyntaxCheckUnitResult[] }> {
  const includeDir = path.join(params.workspaceDir, 'include');
  const nativeDir = path.join(params.workspaceDir, 'src', 'native');

  const compilerOrder =
    params.platform === 'win32' ? ['cl', 'clang', 'gcc'] : ['gcc', 'clang', 'cc'];
  let compilerPath: string | undefined;
  let compilerName: string | undefined;
  for (const name of compilerOrder) {
    const found = await whichBinary(name, params.platform, params.env);
    if (found) {
      compilerPath = found;
      compilerName = name;
      break;
    }
  }
  if (!compilerPath || !compilerName) {
    return { units: [] };
  }

  const candidateFiles: string[] = [];
  if (fsSync.existsSync(includeDir)) {
    const headers = (await collectFilesRecursive(includeDir, '.h'))
      .filter((p) => path.basename(p) !== 'ghidra_types.h')
      .sort();
    candidateFiles.push(...headers);
  }
  if (fsSync.existsSync(nativeDir)) {
    const cFiles = (await collectFilesRecursive(nativeDir, '.c'))
      .filter((p) => !/^crt_runtime/i.test(path.basename(p)))
      .sort()
      .slice(0, 12);
    candidateFiles.push(...cFiles);
  }

  const units: SyntaxCheckUnitResult[] = [];
  for (const file of candidateFiles) {
    const rel = path.relative(params.workspaceDir, file).replace(/\\/g, '/');
    const isHeader = file.endsWith('.h');
    const args =
      compilerName === 'cl'
        ? ['/nologo', '/Zs', `/I${includeDir}`, '/wd4047', '/wd4024', '/wd4133', file]
        : [
            '-fsyntax-only',
            ...(isHeader ? ['-x', 'c-header'] : ['-x', 'c']),
            `-I${includeDir}`,
            '-Wno-int-conversion',
            '-Wno-incompatible-pointer-types',
            '-Wno-implicit-function-declaration',
            '-Wno-builtin-declaration-mismatch',
            file,
          ];
    try {
      await params.runner(compilerPath, args, {
        timeoutMs: Math.min(params.timeoutMs, 30_000),
        signal: params.signal,
      });
      units.push({ filePath: rel, ok: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      units.push({
        filePath: rel,
        ok: false,
        errorSummary: summarizeErrorLines(msg, 3),
      });
    }
  }

  return { compilerUsed: compilerName, units };
}

/**
 * Rebuilds a reversed AutoReverse workspace back into runnable binaries / archives
 * across C/CMake, .NET C# (`dotnet build`), and Electron `.asar` (pure Node).
 */
export async function rebuildReversedWorkspace(
  options: RebuildWorkspaceOptions
): Promise<RebuildWorkspaceReport> {
  const startedAt = Date.now();
  const resolvedWs = path.resolve(options.workspaceDir);
  const resolvedOut = path.resolve(options.outputDir ?? path.join(resolvedWs, 'rebuilt'));
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const runner = options.runner ?? defaultCommandRunner;
  const timeoutMs = options.timeoutMs ?? 5 * 60 * 1000;
  const log = options.onLog ?? (() => {});

  await fs.mkdir(resolvedOut, { recursive: true });
  const detected = await detectRebuildTargets(resolvedWs);
  const targetReports: RebuildTargetReport[] = [];
  const allArtifacts: string[] = [];

  if (detected.length === 0) {
    log(`No rebuildable targets found in ${resolvedWs} (expected CMakeLists.txt, src/dotnet/*.csproj, or src/electron/)`);
  }

  for (const target of detected) {
    const t0 = Date.now();

    if (target.kind === 'electron-asar') {
      const outAsar = path.join(resolvedOut, 'app.asar');
      try {
        log(`[Rebuild] Packing Electron ASAR: ${target.entryPath} -> ${outAsar}`);
        const packed = await packDirectoryToAsar(target.entryPath, outAsar);
        allArtifacts.push(packed.outputAsarPath);
        targetReports.push({
          kind: 'electron-asar',
          name: target.name,
          status: 'built',
          durationMs: Date.now() - t0,
          artifacts: [packed.outputAsarPath],
          compilerUsed: 'autoreverse-asar-packer',
          diagnostics: [`Packed ${packed.filesPacked} files (${packed.sizeBytes} bytes)`],
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        targetReports.push({
          kind: 'electron-asar',
          name: target.name,
          status: 'failed',
          durationMs: Date.now() - t0,
          artifacts: [],
          diagnostics: [msg],
          error: msg,
        });
      }
      continue;
    }

    if (target.kind === 'dotnet') {
      const dotnetBin = await whichBinary('dotnet', platform, env);
      const dotnetOut = path.join(resolvedOut, 'dotnet', target.name);
      if (!dotnetBin) {
        const msg = 'dotnet SDK not found on PATH; install .NET 8+ SDK to rebuild C# targets.';
        log(`[Rebuild] ${msg}`);
        targetReports.push({
          kind: 'dotnet',
          name: target.name,
          status: 'failed',
          durationMs: Date.now() - t0,
          artifacts: [],
          diagnostics: [msg],
          error: msg,
        });
        continue;
      }

      try {
        await fs.mkdir(dotnetOut, { recursive: true });
        log(`[Rebuild] Building .NET project ${target.name} with ${dotnetBin}...`);
        await runner(dotnetBin, ['build', target.entryPath, '-c', 'Release', '-o', dotnetOut], {
          timeoutMs,
          signal: options.signal,
        });
        const builtFiles = (await collectFilesRecursive(dotnetOut))
          .filter((f) => /\.(exe|dll)$/i.test(f))
          .sort();
        allArtifacts.push(...builtFiles);
        targetReports.push({
          kind: 'dotnet',
          name: target.name,
          status: 'built',
          durationMs: Date.now() - t0,
          artifacts: builtFiles,
          compilerUsed: 'dotnet',
          diagnostics: [`Built ${builtFiles.length} .NET output artifact(s)`],
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        targetReports.push({
          kind: 'dotnet',
          name: target.name,
          status: 'failed',
          durationMs: Date.now() - t0,
          artifacts: [],
          compilerUsed: 'dotnet',
          diagnostics: [summarizeErrorLines(msg)],
          error: summarizeErrorLines(msg),
        });
      }
      continue;
    }

    if (target.kind === 'cmake') {
      const buildDir = path.join(resolvedOut, 'cmake-build');
      const cmakeBin = options.syntaxOnly ? undefined : await whichBinary('cmake', platform, env);

      if (!options.syntaxOnly && cmakeBin) {
        try {
          log(`[Rebuild] Configuring CMake project in ${buildDir}...`);
          await runner(cmakeBin, ['-S', resolvedWs, '-B', buildDir], {
            timeoutMs,
            signal: options.signal,
          });
          log(`[Rebuild] Compiling native C/C++ target(s) via CMake...`);
          const buildArgs =
            platform === 'win32'
              ? ['--build', buildDir, '--config', 'Release']
              : ['--build', buildDir];
          await runner(cmakeBin, buildArgs, {
            timeoutMs,
            signal: options.signal,
          });

          const artifacts = await discoverBuiltNativeArtifacts(buildDir, platform);
          allArtifacts.push(...artifacts);
          targetReports.push({
            kind: 'cmake',
            name: target.name,
            status: 'built',
            durationMs: Date.now() - t0,
            artifacts,
            compilerUsed: 'cmake',
            diagnostics: [`CMake build succeeded (${artifacts.length} binary artifact(s))`],
          });
          continue;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const buildSummary = summarizeErrorLines(msg);
          log(`[Rebuild] Full CMake build did not link cleanly; running per-unit syntax check...`);
          const syntax = await runNativeSyntaxChecks({
            workspaceDir: resolvedWs,
            runner,
            platform,
            env,
            timeoutMs,
            signal: options.signal,
          });
          const passed = syntax.units.filter((u) => u.ok).length;
          const status = passed > 0 ? 'syntax-only' : 'failed';
          targetReports.push({
            kind: 'cmake',
            name: target.name,
            status,
            durationMs: Date.now() - t0,
            artifacts: [],
            compilerUsed: syntax.compilerUsed ?? 'cmake',
            syntaxUnits: syntax.units,
            diagnostics: [
              `Full CMake link failed: ${buildSummary}`,
              `Per-unit syntax check (${syntax.compilerUsed ?? 'none'}): ${passed}/${syntax.units.length} unit(s) syntax-valid`,
            ],
            error: buildSummary,
          });
          continue;
        }
      }

      // Syntax-only mode or cmake missing -> run per-unit C syntax check
      const syntax = await runNativeSyntaxChecks({
        workspaceDir: resolvedWs,
        runner,
        platform,
        env,
        timeoutMs,
        signal: options.signal,
      });
      const passed = syntax.units.filter((u) => u.ok).length;
      const diagNote = options.syntaxOnly
        ? `Syntax-only check (${syntax.compilerUsed ?? 'none'}): ${passed}/${syntax.units.length} unit(s) valid`
        : `cmake not found on PATH; fallback syntax check (${syntax.compilerUsed ?? 'none'}): ${passed}/${syntax.units.length} unit(s) valid`;
      targetReports.push({
        kind: 'cmake',
        name: target.name,
        status: passed > 0 ? 'syntax-only' : 'failed',
        durationMs: Date.now() - t0,
        artifacts: [],
        compilerUsed: syntax.compilerUsed,
        syntaxUnits: syntax.units,
        diagnostics: [diagNote],
        ...(passed === 0 ? { error: diagNote } : {}),
      });
    }
  }

  let overallStatus: RebuildWorkspaceReport['overallStatus'] = 'failed';
  if (targetReports.length > 0) {
    const builtCount = targetReports.filter((t) => t.status === 'built').length;
    const syntaxCount = targetReports.filter((t) => t.status === 'syntax-only').length;
    if (builtCount === targetReports.length) {
      overallStatus = 'built';
    } else if (builtCount > 0) {
      overallStatus = 'partial';
    } else if (syntaxCount > 0) {
      overallStatus = 'syntax-only';
    }
  }

  const metaDir = path.join(resolvedWs, '.autoreverse');
  await fs.mkdir(metaDir, { recursive: true });
  const reportPath = path.join(metaDir, 'rebuild-report.json');
  const report: RebuildWorkspaceReport = {
    workspaceDir: resolvedWs,
    outputDir: resolvedOut,
    durationMs: Date.now() - startedAt,
    overallStatus,
    targets: targetReports,
    artifacts: allArtifacts,
    reportPath,
  };
  await fs.writeFile(reportPath, JSON.stringify(report, null, 2), 'utf8');

  await emitPipelineCallback(
    'rebuild:engine_verified',
    {
      stage: 'rebuild_engine_verified',
      workspaceDir: resolvedWs,
      overallStatus,
      targetsCount: targetReports.length,
      artifactsCount: allArtifacts.length,
    },
    { callbackUrl: options.callbackUrl }
  );

  return report;
}
