import fs from 'node:fs/promises';
import path from 'node:path';
import {
  applyAiDeobfuscationPreview,
  planAiDeobfuscation,
} from '../core/ai/deobfuscator.js';
import {
  formatBenchmarkMarkdown,
  runCorpusBenchmark,
} from '../core/benchmark/fidelity.js';
import { runDesktopReversePipeline } from '../core/desktop/desktop-pipeline.js';
import { AutoReversePipeline } from '../core/pipeline/orchestrator.js';
import { ToolManager } from '../core/tools/tool-manager.js';
import { isAndroidApkPath } from '../core/workspace/project-manager.js';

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
    const aiIdx = args.indexOf('--ai-ollama');
    const aiModel = aiIdx >= 0 ? args[aiIdx + 1] : undefined;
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
    'AutoReverse CLI\nCommands:\n  benchmark\n  reverse <apk|exe|dll|so|dylib|asar|deb|AppImage|app|elf> [outputDir] [--ai-ollama <model>]'
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
