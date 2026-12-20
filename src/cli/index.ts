import fs from 'node:fs/promises';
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
import { AutoReversePipeline } from '../core/pipeline/orchestrator.js';
import { ToolManager } from '../core/tools/tool-manager.js';
import { isAndroidApkPath } from '../core/workspace/project-manager.js';

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

async function main() {
  const [, , cmd, ...args] = process.argv;

  if (cmd === 'benchmark') {
    const corpusRoot = path.resolve(process.cwd(), 'test-corpus');
    const report = await runCorpusBenchmark({
      corpusRoot,
      onLog: (l) => console.log(l),
    });

    const md = formatBenchmarkMarkdown(report);
    const mdPath = path.resolve(process.cwd(), 'docs', 'benchmark-report.md');
    const jsonPath = path.resolve(process.cwd(), '.autoreverse-tmp', 'benchmark-report.json');
    await fs.mkdir(path.dirname(mdPath), { recursive: true });
    await fs.mkdir(path.dirname(jsonPath), { recursive: true });
    await fs.writeFile(mdPath, md, 'utf8');
    await fs.writeFile(jsonPath, JSON.stringify(report, null, 2), 'utf8');

    console.log('\n' + md);
    console.log(`Saved report: ${mdPath}`);
    if (report.behavioral1to1PassedCount < report.totalApps) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'symbols') {
    const wsArg = args[0];
    if (!wsArg || wsArg.startsWith('--')) {
      console.error(
        'Usage: npm run symbols -- <workspaceDir> [--query <q>] [--kind fn|var|type] [--lang <lang>] [--stack <hash>] [--expand <hash>] [--depth <n>] [--limit <n>] [--rebuild] [--json]'
      );
      process.exit(1);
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
        console.error(`Symbol hash not found: ${expandHash}`);
        process.exit(1);
      }
      if (asJson) {
        console.log(JSON.stringify(expanded, null, 2));
      } else {
        console.log(
          `# ${expanded.symbol.hash} ${expanded.symbol.canonicalName} (${expanded.symbol.filePath}:${expanded.symbol.startLine}-${expanded.symbol.endLine})`
        );
        console.log(expanded.source);
      }
      return;
    }

    if (stackHash) {
      if (asJson) {
        const slice = getCallStackSlice(table, stackHash, depth);
        if (!slice) {
          console.error(`Symbol hash not found: ${stackHash}`);
          process.exit(1);
        }
        console.log(JSON.stringify(slice, null, 2));
      } else {
        console.log(formatCallStackContext(table, stackHash, { depth }));
      }
      return;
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
            return `${s.hash} ${s.canonicalName} ${s.originalName} ${s.filePath} ${s.signature}`.toLowerCase().includes(q);
          }
          return true;
        })
        .slice(0, limit);
      console.log(JSON.stringify({ stats: table.stats, languages: table.languages, symbols: filtered }, null, 2));
      return;
    }

    console.log(formatCompactSymbolTable(table, { query, kind, language, limit }));
    return;
  }

  if (cmd === 'reverse') {
    const targetArg = args[0];
    const outArg = args[1] && !args[1].startsWith('--')
      ? args[1]
      : path.resolve(process.cwd(), '.autoreverse-tmp', 'reversed-output');
    if (!targetArg) {
      console.error(
        'Usage: npm run reverse -- <target.(apk|exe|dll|so|dylib|asar|deb|AppImage|app|elf)> [outputDir] [--ai-ollama <model>]'
      );
      process.exit(1);
    }
    const aiModel = getFlagValue(args, '--ai-ollama');
    const resolvedTarget = path.resolve(targetArg);
    const resolvedOut = path.resolve(outArg);

    if (isAndroidApkPath(resolvedTarget)) {
      const tm = new ToolManager();
      await tm.ensureManagedTools();

      const pipeline = new AutoReversePipeline();
      const res = await pipeline.run({
        apkPath: resolvedTarget,
        outputDir: resolvedOut,
        ai: aiModel
          ? { enabled: true, provider: 'ollama', model: aiModel, autoApply: true }
          : { enabled: false },
        onLog: (l) => console.log(l),
      });
      console.log(
        `Done in ${res.durationMs}ms -> ${res.outputDir} (platform=android, java=${res.decompile.javaFilesCount}, res=${res.decompile.resourceFilesCount}, ai=${res.aiEnabled})`
      );
      return;
    }

    // Desktop binary / bundle / ASAR auto-detected path
    const desktopRes = await runDesktopReversePipeline({
      targetPath: resolvedTarget,
      outputDir: resolvedOut,
      onLog: (l) => console.log(l),
    });

    let aiApplied = false;
    if (aiModel) {
      const preview = await planAiDeobfuscation({
        projectDir: resolvedOut,
        config: { provider: 'ollama', model: aiModel },
        useCallStackAst: true,
        onLog: (l) => console.log(l),
      });
      if (preview.diffs.length > 0) {
        await applyAiDeobfuscationPreview(resolvedOut, preview);
        aiApplied = true;
      }
    }

    console.log(
      `Done in ${desktopRes.durationMs}ms -> ${desktopRes.outputDir} (platform=${desktopRes.platform}, format=${desktopRes.format}, sources=${desktopRes.sourceFilesCount}, ai=${aiApplied})`
    );
    return;
  }

  console.log(
    'AutoReverse CLI\nCommands:\n  benchmark\n  reverse <apk|exe|dll|so|dylib|asar|deb|AppImage|app|elf> [outputDir] [--ai-ollama <model>]\n  symbols <workspaceDir> [--query <q>] [--kind fn|var|type] [--stack <hash>] [--expand <hash>] [--json]'
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
