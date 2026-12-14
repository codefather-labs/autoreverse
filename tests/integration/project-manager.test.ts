import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ReversePipelineResult } from '../../src/core/pipeline/orchestrator.js';
import {
  ProjectManager,
  type BatchQueueSnapshot,
} from '../../src/core/workspace/project-manager.js';

const tempDirs: string[] = [];
const servers: http.Server[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map((s) => new Promise<void>((resolve) => s.close(() => resolve())))
  );
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('ProjectManager integration (mocked batch queue + error isolation + rebuild + callbacks)', () => {
  it('runs sequential batch queue isolating errors, exports ZIP, rebuilds APK, and emits planned callbacks', async () => {
    const root = await makeTempDir('autoreverse-pm-int-');
    const registryPath = path.join(root, 'projects.json');
    const projectsRootDir = path.join(root, 'projects');

    const received: Array<{ label: string; text: string }> = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        received.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(200);
        res.end('ok');
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Bad address');
    const callbackUrl = `http://127.0.0.1:${addr.port}/cb`;

    const snapshots: BatchQueueSnapshot[] = [];

    const pm = new ProjectManager({
      registryPath,
      projectsRootDir,
      callbackUrl,
      ensureTools: async () => {},
      pipelineRunner: async (opts) => {
        if (opts.apkPath.includes('broken.apk')) {
          throw new Error('Corrupt APK archive');
        }
        await fs.mkdir(path.join(opts.outputDir, 'app/src/main/java/com/ok'), { recursive: true });
        await fs.writeFile(
          path.join(opts.outputDir, 'app/src/main/java/com/ok/Main.java'),
          'package com.ok; public class Main {}'
        );
        return {
          apkPath: opts.apkPath,
          outputDir: opts.outputDir,
          aiEnabled: false,
          durationMs: 25,
          inspection: {
            apkPath: opts.apkPath,
            fileName: path.basename(opts.apkPath),
            apkSizeBytes: 100,
            uncompressedSizeBytes: 200,
            sha256: 'abc',
            totalFiles: 3,
            hasAndroidManifest: true,
            hasResourcesArsc: true,
            dexFiles: ['classes.dex'],
            isMultiDex: false,
            nativeLibs: [],
            abis: [],
            hasNativeLibs: false,
            assets: [],
            resourceFilesCount: 2,
            signingFiles: [],
            hasKotlinHints: false,
            kotlinModules: [],
            detectedLibraries: [],
          },
          decompile: {
            outputDir: opts.outputDir,
            javaDir: path.join(opts.outputDir, 'app/src/main/java'),
            resDir: path.join(opts.outputDir, 'app/src/main/res'),
            manifestPath: path.join(opts.outputDir, 'app/src/main/AndroidManifest.xml'),
            javaFilesCount: 1,
            resourceFilesCount: 2,
            usedApktoolResources: true,
            jadxWarnings: [],
          },
          reconstruct: {
            manifestSummary: {
              packageName: 'com.ok.app',
              versionCode: '1',
              versionName: '1.0.0',
              minSdkVersion: '24',
              targetSdkVersion: '35',
              compileSdkVersion: '36',
              permissions: [],
              activities: ['.Main'],
              services: [],
              receivers: [],
              providers: [],
            },
            resourceSymbolsLoaded: 2,
            resourceReferencesRestored: 1,
            javaFilesProcessed: 1,
            generatedFilesRemoved: [],
            kotlinClasses: [],
            gradleFilesGenerated: ['app/build.gradle'],
          },
        } as ReversePipelineResult;
      },
      apkBuilder: async (opts) => {
        await fs.mkdir(path.dirname(opts.outputApkPath), { recursive: true });
        await fs.writeFile(opts.outputApkPath, 'rebuilt-apk-bytes');
        return {
          apkPath: opts.outputApkPath,
          classesDir: '/tmp/classes',
          dexPath: '/tmp/classes.dex',
          javaFilesCompiled: 1,
          stepsExecuted: ['aapt2:compile', 'javac', 'd8', 'apksigner'],
        };
      },
    });

    const { snapshot, projects } = await pm.enqueueBatch(
      [path.join(root, 'good.apk'), path.join(root, 'broken.apk')],
      {
        onQueueUpdate: (s) => snapshots.push(s),
      }
    );

    expect(snapshot.total).toBe(2);
    expect(snapshot.completed).toBe(1);
    expect(snapshot.failed).toBe(1);
    expect(snapshots.length).toBeGreaterThanOrEqual(3);

    const goodProject = projects.find((p) => p.status === 'ready')!;
    const brokenProject = projects.find((p) => p.status === 'failed')!;
    expect(goodProject.packageName).toBe('com.ok.app');
    expect(goodProject.aiEnabled).toBe(false);
    expect(brokenProject.error).toContain('Corrupt APK');

    // Rebuild the successful project
    const rebuild = await pm.rebuildProjectApk(goodProject.id);
    expect(rebuild.passed).toBe(true);
    expect(rebuild.rebuiltApkPath).toContain('-rebuilt.apk');

    const persisted = await pm.getProject(goodProject.id);
    expect(persisted?.lastRebuildStatus).toBe('passed');

    // Verify planned callbacks arrived in sequence
    expect(received.map((r) => r.label)).toEqual([
      'pipeline:batch_complete',
      'pipeline:project_rebuilt',
    ]);
  });
});
