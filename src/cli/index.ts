import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  applyAiDeobfuscationPreview,
  planAiDeobfuscation,
} from '../core/ai/deobfuscator.js';
import {
  buildWorkspaceSymbolTable,
  expandSymbolSource,
  formatCallStackContext,
  formatCompactSymbolTable,
  getCallStackSlice,
  loadWorkspaceSymbolTable,
  type SymbolKind,
} from '../core/ast/symbol-table.js';
import type { AstLanguage } from '../core/ast/tree-sitter-loader.js';
import {
  formatBenchmarkMarkdown,
  runCorpusBenchmark,
} from '../core/benchmark/fidelity.js';
import { runDesktopReversePipeline } from '../core/desktop/desktop-pipeline.js';
import { rebuildReversedWorkspace } from '../core/desktop/rebuilder.js';
import { AutoReversePipeline } from '../core/pipeline/orchestrator.js';
import { ToolManager } from '../core/tools/tool-manager.js';
import { isAndroidApkPath } from '../core/workspace/project-manager.js';

export const CLI_VERSION = '0.6.0';

export const CLI_SUBCOMMANDS = new Set([
  'reverse',
  'rebuild',
  'symbols',
  'tools',
  'benchmark',
  '--help',
  '-h',
  '--version',
  '-v',
]);

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

/**
 * Determines whether a process `argv` represents a headless CLI invocation
 * (either via `AutoReverse.exe reverse ...`, `AutoReverse.exe --cli tools --json`,
 * or `node/tsx cli/index.js ...`). Returns `[subcommand, ...args]` or `null` for GUI launch.
 */
export function extractCliArgs(
  argv: string[],
  options: { isPackaged?: boolean } = {}
): string[] | null {
  const startIdx = options.isPackaged ? 1 : 2;
  const tail = argv.slice(startIdx);
  if (tail.length === 0) return null;

  // Explicit --cli flag skips straight to CLI subcommands
  const cliFlagIdx = tail.indexOf('--cli');
  if (cliFlagIdx >= 0) {
    const afterCli = tail.slice(cliFlagIdx + 1);
    return afterCli.length > 0 ? afterCli : ['--help'];
  }

  // Find first non-Electron-internal token (skip flags like --no-sandbox, --disable-gpu, etc.)
  for (let i = 0; i < tail.length; i++) {
    const tok = tail[i];
    if (CLI_SUBCOMMANDS.has(tok)) {
      return tail.slice(i);
    }
    if (!tok.startsWith('-')) {
      return null;
    }
  }
  return null;
}

export interface CliIo {
  log?: (line: string) => void;
  error?: (line: string) => void;
}

export async function runCli(cliArgs: string[], io: CliIo = {}): Promise<number> {
  const [cmd, ...args] = cliArgs;
  const logFile = getFlagValue(args, '--log-file');

  const logLines: string[] = [];
  const log = (line: string) => {
    logLines.push(line);
    if (io.log) io.log(line);
    else console.log(line);
  };
  const logError = (line: string) => {
    logLines.push(`[ERR] ${line}`);
    if (io.error) io.error(line);
    else console.error(line);
  };

  const flushLogFile = async () => {
    if (!logFile) return;
    try {
      const resolvedLog = path.resolve(logFile);
      await fs.mkdir(path.dirname(resolvedLog), { recursive: true });
      await fs.writeFile(resolvedLog, logLines.join('\n') + '\n', 'utf8');
    } catch {
      // ignore log-file write failure
    }
  };

  try {
    if (cmd === '--version' || cmd === '-v') {
      log(`AutoReverse v${CLI_VERSION} (${process.platform}/${process.arch}, node ${process.version})`);
      return 0;
    }

    if (cmd === 'tools') {
      const asJson = args.includes('--json');
      const tm = new ToolManager();
      const report = await tm.detectAll();
      if (asJson) {
        log(
          JSON.stringify(
            {
              version: CLI_VERSION,
              platform: process.platform,
              arch: process.arch,
              nodeVersion: process.version,
              hostname: os.hostname(),
              ...report,
            },
            null,
            2
          )
        );
      } else {
        log(`AutoReverse v${CLI_VERSION} Toolchain (${process.platform}/${process.arch})`);
        log(`Tools directory: ${report.toolsDir}`);
        const rows: Array<[string, { available: boolean; path?: string; version?: string; source?: string }]> = [
          ['Java', report.java],
          ['Javac', report.javac],
          ['Ghidra', report.ghidra],
          ['JADX', report.jadx],
          ['Apktool', report.apktool],
          ['ilspycmd (.NET)', report.ilspycmd],
          ['Ollama (Optional AI)', report.ollama],
        ];
        for (const [label, status] of rows) {
          const mark = status.available ? 'OK' : 'MISSING';
          const detail = status.available
            ? `${status.path ?? status.version ?? ''} ${status.version ? `(${status.version})` : ''}`.trim()
            : 'not found';
          log(`  [${mark}] ${label}: ${detail}`);
        }
        log(
          `  [${report.androidSdk.available ? 'OK' : 'MISSING'}] Android SDK: ${report.androidSdk.sdkRoot ?? 'not found'}`
        );
      }
      return 0;
    }

    if (cmd === 'benchmark') {
      const corpusRoot = path.resolve(process.cwd(), 'test-corpus');
      const report = await runCorpusBenchmark({
        corpusRoot,
        onLog: (l) => log(l),
      });

      const md = formatBenchmarkMarkdown(report);
      const mdPath = path.resolve(process.cwd(), 'docs', 'benchmark-report.md');
      const jsonPath = path.resolve(process.cwd(), '.autoreverse-tmp', 'benchmark-report.json');
      await fs.mkdir(path.dirname(mdPath), { recursive: true });
      await fs.mkdir(path.dirname(jsonPath), { recursive: true });
      await fs.writeFile(mdPath, md, 'utf8');
      await fs.writeFile(jsonPath, JSON.stringify(report, null, 2), 'utf8');

      log('\n' + md);
      log(`Saved report: ${mdPath}`);
      return report.behavioral1to1PassedCount < report.totalApps ? 1 : 0;
    }

    if (cmd === 'symbols') {
      const wsArg = args[0];
      if (!wsArg || wsArg.startsWith('--')) {
        logError(
          'Usage: autoreverse symbols <workspaceDir> [--query <q>] [--kind fn|var|type] [--lang <lang>] [--stack <hash>] [--expand <hash>] [--depth <n>] [--limit <n>] [--rebuild] [--json]'
        );
        return 1;
      }

      const resolvedWs = path.resolve(wsArg);
      const asJson = args.includes('--json');
      const rebuild = args.includes('--rebuild');
      const query = getFlagValue(args, '--query');
      const kind = getFlagValue(args, '--kind') as SymbolKind | 'fn' | 'var' | 'type' | undefined;
      const language = getFlagValue(args, '--lang') as AstLanguage | undefined;
      const stackHash = getFlagValue(args, '--stack');
      const expandHash = getFlagValue(args, '--expand');
      const depth = Number(getFlagValue(args, '--depth') ?? '2') || 2;
      const limit = Number(getFlagValue(args, '--limit') ?? '120') || 120;

      let table = rebuild ? null : await loadWorkspaceSymbolTable(resolvedWs);
      if (!table) {
        table = await buildWorkspaceSymbolTable(resolvedWs, { persist: true });
      }

      if (expandHash) {
        const expanded = await expandSymbolSource(resolvedWs, table, expandHash, 150);
        if (!expanded) {
          logError(`Symbol hash not found: ${expandHash}`);
          return 1;
        }
        if (asJson) {
          log(JSON.stringify(expanded, null, 2));
        } else {
          log(
            `# ${expanded.symbol.hash} ${expanded.symbol.canonicalName} (${expanded.symbol.filePath}:${expanded.symbol.startLine}-${expanded.symbol.endLine})`
          );
          log(expanded.source);
        }
        return 0;
      }

      if (stackHash) {
        if (asJson) {
          const slice = getCallStackSlice(table, stackHash, depth);
          if (!slice) {
            logError(`Symbol hash not found: ${stackHash}`);
            return 1;
          }
          log(JSON.stringify(slice, null, 2));
        } else {
          log(formatCallStackContext(table, stackHash, { depth }));
        }
        return 0;
      }

      if (asJson) {
        const filtered = Object.values(table.symbols)
          .filter((s) => {
            if (language && s.language !== language) return false;
            if (kind === 'fn' && s.kind !== 'function' && s.kind !== 'method') return false;
            if (kind === 'var' && s.kind !== 'variable' && s.kind !== 'param' && s.kind !== 'field') return false;
            if (kind === 'type' && !['struct', 'class', 'enum', 'trait'].includes(s.kind)) return false;
            if (query) {
              const q = query.toLowerCase();
              return `${s.hash} ${s.canonicalName} ${s.originalName} ${s.filePath} ${s.signature} ${s.apiCalls.join(' ')} ${s.stringCues.join(' ')}`.toLowerCase().includes(q);
            }
            return true;
          })
          .slice(0, limit);
        log(JSON.stringify({ stats: table.stats, languages: table.languages, symbols: filtered }, null, 2));
        return 0;
      }

      log(formatCompactSymbolTable(table, { query, kind, language, limit }));
      return 0;
    }

    if (cmd === 'reverse') {
      const targetArg = args[0];
      const flagOut = getFlagValue(args, '-o') ?? getFlagValue(args, '--out');
      const positionalOut = args[1] && !args[1].startsWith('-') ? args[1] : undefined;
      const outArg =
        flagOut ?? positionalOut ?? path.resolve(process.cwd(), '.autoreverse-tmp', 'reversed-output');
      if (!targetArg || targetArg.startsWith('-')) {
        logError(
          'Usage: autoreverse reverse <target.(apk|exe|dll|so|dylib|asar|deb|AppImage|app|elf)> [-o <outputDir> | outputDir] [--ai-ollama <model>] [--no-ghidra] [--log-file <path>]'
        );
        return 1;
      }
      const aiModel = getFlagValue(args, '--ai-ollama');
      const disableGhidra = args.includes('--no-ghidra');
      const resolvedTarget = path.resolve(targetArg);
      const resolvedOut = path.resolve(outArg);

      if (!fsSync.existsSync(resolvedTarget)) {
        logError(`Target not found: ${resolvedTarget}`);
        return 1;
      }

      if (isAndroidApkPath(resolvedTarget)) {
        const tm = new ToolManager();
        await tm.ensureManagedTools();

        const pipeline = new AutoReversePipeline();
        const res = await pipeline.run({
          apkPath: resolvedTarget,
          outputDir: resolvedOut,
          enableNativeDecompile: !disableGhidra,
          ai: aiModel
            ? { enabled: true, provider: 'ollama', model: aiModel, autoApply: true }
            : { enabled: false },
          onLog: (l) => log(l),
        });
        log(
          `Done in ${res.durationMs}ms -> ${res.outputDir} (platform=android, java=${res.decompile.javaFilesCount}, res=${res.decompile.resourceFilesCount}, ai=${res.aiEnabled})`
        );
        return 0;
      }

      // Desktop binary / bundle / ASAR auto-detected path
      const desktopRes = await runDesktopReversePipeline({
        targetPath: resolvedTarget,
        outputDir: resolvedOut,
        decompileWithGhidra: !disableGhidra,
        onLog: (l) => log(l),
      });

      let aiApplied = false;
      if (aiModel) {
        const preview = await planAiDeobfuscation({
          projectDir: resolvedOut,
          config: { provider: 'ollama', model: aiModel },
          useCallStackAst: true,
          onLog: (l) => log(l),
        });
        if (preview.diffs.length > 0) {
          await applyAiDeobfuscationPreview(resolvedOut, preview);
          aiApplied = true;
        }
      }

      log(
        `Done in ${desktopRes.durationMs}ms -> ${desktopRes.outputDir} (platform=${desktopRes.platform}, format=${desktopRes.format}, sources=${desktopRes.sourceFilesCount}, symbols=${desktopRes.symbolTableStats?.totalSymbols ?? 0}, ai=${aiApplied})`
      );
      return 0;
    }

    if (cmd === 'rebuild') {
      const wsArg = args[0];
      if (!wsArg || wsArg.startsWith('-')) {
        logError(
          'Usage: autoreverse rebuild <workspaceDir> [--out <dir>] [--syntax-only] [--json] [--log-file <path>]'
        );
        return 1;
      }
      const resolvedWs = path.resolve(wsArg);
      if (!fsSync.existsSync(resolvedWs)) {
        logError(`Workspace not found: ${resolvedWs}`);
        return 1;
      }
      const outDir = getFlagValue(args, '--out') ?? getFlagValue(args, '-o');
      const syntaxOnly = args.includes('--syntax-only');
      const jsonMode = args.includes('--json');

      const report = await rebuildReversedWorkspace({
        workspaceDir: resolvedWs,
        outputDir: outDir,
        syntaxOnly,
        onLog: (l) => {
          if (!jsonMode) log(l);
        },
      });

      if (jsonMode) {
        log(JSON.stringify(report, null, 2));
      } else {
        log(
          `Rebuild finished in ${report.durationMs}ms: status=${report.overallStatus}, targets=${report.targets.length}, artifacts=${report.artifacts.length}`
        );
        for (const t of report.targets) {
          log(`  - [${t.kind}] ${t.name}: ${t.status} (${t.artifacts.length} artifact(s))`);
          for (const d of t.diagnostics) {
            log(`      ${d}`);
          }
        }
        if (report.artifacts.length > 0) {
          log(`Artifacts:`);
          for (const a of report.artifacts) {
            log(`  * ${a}`);
          }
        }
      }
      return report.overallStatus === 'built' || report.overallStatus === 'partial' || (syntaxOnly && report.overallStatus === 'syntax-only')
        ? 0
        : 1;
    }

    log(
      [
        `AutoReverse v${CLI_VERSION} CLI`,
        'Commands:',
        '  tools [--json]',
        '  reverse <apk|exe|dll|so|dylib|asar|deb|AppImage|app|elf> [-o <outputDir> | outputDir] [--ai-ollama <model>] [--no-ghidra]',
        '  rebuild <workspaceDir> [--out <dir>] [--syntax-only] [--json]',
        '  symbols <workspaceDir> [--query <q>] [--kind fn|var|type] [--stack <hash>] [--expand <hash>] [--json]',
        '  benchmark',
      ].join('\n')
    );
    return 0;
  } finally {
    await flushLogFile();
  }
}

function isDirectCliExecution(): boolean {
  if (process.env.VITEST) return false;
  const entry = process.argv[1] ?? '';
  return /cli[\\/]index\.(ts|js|mjs|cjs)$/i.test(entry);
}

if (isDirectCliExecution()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      if (code !== 0) process.exit(code);
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
