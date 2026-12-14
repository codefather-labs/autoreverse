import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  computeStagePercent,
  parseApktoolProgressLine,
  parseJadxProgressLine,
} from '../../src/core/pipeline/progress.js';
import { computeSafeMemoryLimits } from '../../src/core/process/memory-budget.js';
import {
  CommandCancelledError,
  runStreamingCommand,
} from '../../src/core/process/streaming-runner.js';
import { WorkspaceIndexDb } from '../../src/core/storage/sqlite-store.js';
import {
  categorizeWorkspaceFile,
  detectEditorLanguage,
  listWorkspaceDirectory,
  searchWorkspaceText,
} from '../../src/core/workspace/project-explorer.js';
import { ProjectManager } from '../../src/core/workspace/project-manager.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('Streaming progress, memory budget & SQLite unit tests', () => {
  it('parses JADX and Apktool stdout progress lines accurately', () => {
    expect(parseJadxProgressLine('INFO  - loading ...')).toMatchObject({ ratio: 0.04 });
    expect(parseJadxProgressLine('INFO  - processing ...')).toMatchObject({ ratio: 0.12 });
    expect(parseJadxProgressLine('INFO  - progress: 250 of 1000 (25%)')).toMatchObject({
      ratio: 0.25,
      current: 250,
      total: 1000,
    });
    expect(parseJadxProgressLine('INFO  - done')).toMatchObject({ ratio: 1 });
    expect(parseJadxProgressLine('random unrelated line')).toBeNull();

    expect(parseApktoolProgressLine('I: Loading resource table...')).toMatchObject({ ratio: 0.25 });
    expect(parseApktoolProgressLine('I: Decoding AndroidManifest.xml with resources...')).toMatchObject({
      ratio: 0.4,
    });
    expect(parseApktoolProgressLine('I: Decoding values */* XMLs...')).toMatchObject({ ratio: 0.75 });
  });

  it('computes normalized monotonic weighted stage percentages from 0 to 100', () => {
    const flagsNoOpt = { hasNative: false, aiEnabled: false };
    expect(computeStagePercent('inspect', 0, flagsNoOpt)).toBe(0);
    expect(computeStagePercent('inspect', 1, flagsNoOpt)).toBeGreaterThan(0);
    expect(computeStagePercent('decompile', 0.5, flagsNoOpt)).toBeGreaterThan(
      computeStagePercent('inspect', 1, flagsNoOpt)
    );
    expect(computeStagePercent('reconstruct', 1, flagsNoOpt)).toBe(100);
    expect(computeStagePercent('done', 1, flagsNoOpt)).toBe(100);

    const flagsAll = { hasNative: true, aiEnabled: true };
    const p1 = computeStagePercent('inspect', 1, flagsAll);
    const p2 = computeStagePercent('decompile', 1, flagsAll);
    const p3 = computeStagePercent('reconstruct', 1, flagsAll);
    const p4 = computeStagePercent('native', 1, flagsAll);
    const p5 = computeStagePercent('ai_deobf', 1, flagsAll);
    expect([p1, p2, p3, p4, p5]).toEqual([5, 60, 75, 90, 100]);
  });

  it('computes safe OOM-capped JVM memory limits for low and high RAM hosts', () => {
    const lowRam = computeSafeMemoryLimits({ totalRamMb: 8192, availableRamMb: 3000 });
    expect(lowRam.jadxMaxHeapMb).toBe(1200);
    expect(lowRam.jadxThreads).toBe(1);
    expect(lowRam.apktoolMaxHeapMb).toBe(600);

    const bigRam = computeSafeMemoryLimits({ totalRamMb: 46080, availableRamMb: 12000 });
    expect(bigRam.jadxMaxHeapMb).toBe(4096); // Strictly capped at 4 GiB, never 70% of 45 GiB!
    expect(bigRam.jadxThreads).toBe(3);
    expect(bigRam.apktoolMaxHeapMb).toBe(1536);
    expect(bigRam.ghidraMaxHeapMb).toBe(1536);
  });

  it('streams stdout lines live via spawn and kills child cleanly on AbortSignal', async () => {
    const streamed: string[] = [];
    const res = await runStreamingCommand(
      process.execPath,
      ['-e', "console.log('line-1'); console.log('progress: 5 of 10 (50%)');"],
      {
        onStdoutLine: (l) => streamed.push(l),
      }
    );
    expect(res.exitCode).toBe(0);
    expect(streamed).toEqual(['line-1', 'progress: 5 of 10 (50%)']);

    const controller = new AbortController();
    setTimeout(() => controller.abort(), 120);

    await expect(
      runStreamingCommand(
        process.execPath,
        ['-e', 'setInterval(() => console.log("tick"), 50)'],
        { signal: controller.signal }
      )
    ).rejects.toBeInstanceOf(CommandCancelledError);

    // Long stderr stack traces must preserve the leading exception header (not chop it off!)
    await expect(
      runStreamingCommand(process.execPath, [
        '-e',
        'console.error("java.lang.OutOfMemoryError: Java heap space\\n" + "at frame(File.java:1)\\n".repeat(150)); process.exit(1);',
      ])
    ).rejects.toThrow(/OutOfMemoryError: Java heap space/);
  });

  it('migrates legacy projects.json to SQLite and recovers stale running/queued entries', async () => {
    const root = await makeTempDir('autoreverse-stale-');
    const legacyJson = path.join(root, 'projects.json');
    await fs.writeFile(
      legacyJson,
      JSON.stringify([
        {
          id: 'p-stale',
          name: 'big-app',
          packageName: 'pending',
          versionName: '',
          apkPath: '/tmp/big.apk',
          outputDir: path.join(root, 'big'),
          status: 'running',
          javaFilesCount: 0,
          resourceFilesCount: 0,
          nativeLibsCount: 0,
          aiEnabled: false,
          lastRebuildStatus: 'none',
          createdAt: '2026-12-14T15:00:00.000Z',
          updatedAt: '2026-12-14T15:00:00.000Z',
        },
        {
          id: 'p-ready',
          name: 'ok-app',
          packageName: 'com.ok',
          versionName: '1.0',
          apkPath: '/tmp/ok.apk',
          outputDir: path.join(root, 'ok'),
          status: 'ready',
          javaFilesCount: 3,
          resourceFilesCount: 2,
          nativeLibsCount: 0,
          aiEnabled: false,
          lastRebuildStatus: 'none',
          createdAt: '2026-12-14T14:00:00.000Z',
          updatedAt: '2026-12-14T14:00:00.000Z',
        },
      ]),
      'utf8'
    );

    const pm = new ProjectManager({ registryPath: legacyJson, projectsRootDir: root });
    const recovered = await pm.recoverStaleRuns();
    expect(recovered).toBe(1);

    const stale = await pm.getProject('p-stale');
    const ready = await pm.getProject('p-ready');
    expect(stale?.status).toBe('interrupted');
    expect(stale?.error).toContain('Interrupted');
    expect(ready?.status).toBe('ready');

    // Legacy JSON also cleaned
    const updatedJson = JSON.parse(await fs.readFile(legacyJson, 'utf8')) as Array<{
      id: string;
      status: string;
    }>;
    expect(updatedJson.find((r) => r.id === 'p-stale')?.status).toBe('interrupted');
    pm.close();
  });

  it('indexes workspace files into SQLite FTS5 and serves lazy directory listings & fast search', async () => {
    const ws = await makeTempDir('autoreverse-ws-sqlite-');
    await fs.mkdir(path.join(ws, 'app/src/main/java/com/demo'), { recursive: true });
    await fs.writeFile(
      path.join(ws, 'app/src/main/java/com/demo/CipherEngine.java'),
      'package com.demo;\npublic class CipherEngine { String token = "unique_sqlite_marker"; }\n'
    );

    const idx = new WorkspaceIndexDb(ws);
    const stats = await idx.rebuildIndex({
      categorize: categorizeWorkspaceFile,
      detectLang: detectEditorLanguage,
    });
    expect(stats.indexedFiles).toBe(1);
    expect(stats.indexedFtsFiles).toBe(1);

    const topDir = await listWorkspaceDirectory(ws, '');
    expect(topDir.map((n) => n.name)).toEqual(['app']);

    const hits = await searchWorkspaceText(ws, 'unique_sqlite_marker');
    expect(hits).toHaveLength(1);
    expect(hits[0].relativePath).toBe('app/src/main/java/com/demo/CipherEngine.java');
    expect(hits[0].line).toBe(2);
  });
});
