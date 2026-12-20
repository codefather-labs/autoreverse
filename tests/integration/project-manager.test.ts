import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import type { DesktopPipelineReport } from '../../src/core/desktop/desktop-pipeline.js';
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
    pm.close();
  });

  it('migrates legacy v0.1.0 SQLite DB cleanly and routes mixed APK + Desktop targets in enqueueBatch', async () => {
    const root = await makeTempDir('autoreverse-pm-v020-');
    const dbPath = path.join(root, 'autoreverse.db');
    const projectsRootDir = path.join(root, 'projects');

    // Create a legacy v0.1.0 SQLite table WITHOUT target_platform / target_format / source_files_count
    const legacyDb = new DatabaseSync(dbPath);
    legacyDb.exec(`
      CREATE TABLE projects (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        package_name TEXT NOT NULL,
        version_name TEXT NOT NULL,
        apk_path TEXT NOT NULL,
        output_dir TEXT NOT NULL,
        status TEXT NOT NULL,
        error TEXT,
        java_files_count INTEGER NOT NULL DEFAULT 0,
        resource_files_count INTEGER NOT NULL DEFAULT 0,
        native_libs_count INTEGER NOT NULL DEFAULT 0,
        ai_enabled INTEGER NOT NULL DEFAULT 0,
        last_rebuild_status TEXT NOT NULL DEFAULT 'none',
        rebuilt_apk_path TEXT,
        last_rebuild_error TEXT,
        last_rebuild_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      INSERT INTO projects (
        id, name, package_name, version_name, apk_path, output_dir, status,
        java_files_count, resource_files_count, native_libs_count, ai_enabled,
        last_rebuild_status, created_at, updated_at
      ) VALUES (
        'legacy-1', 'old-app', 'com.legacy.app', '1.0', '/old.apk', '/old-out', 'ready',
        12, 4, 1, 0, 'none', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
      );
    `);
    legacyDb.close();

    let androidCalls = 0;
    let desktopCalls = 0;

    const pm = new ProjectManager({
      dbPath,
      projectsRootDir,
      ensureTools: async () => {},
      pipelineRunner: async (opts) => {
        androidCalls += 1;
        return {
          apkPath: opts.apkPath,
          outputDir: opts.outputDir,
          aiEnabled: false,
          durationMs: 10,
          inspection: { nativeLibs: [] },
          decompile: { javaFilesCount: 3, resourceFilesCount: 2 },
          reconstruct: {
            manifestSummary: { packageName: 'com.new.apk', versionName: '2.0' },
          },
        } as unknown as ReversePipelineResult;
      },
      desktopPipelineRunner: async (opts) => {
        desktopCalls += 1;
        return {
          targetPath: opts.targetPath,
          outputDir: opts.outputDir,
          platform: 'windows',
          format: 'pe-exe',
          displayName: 'tool.exe',
          durationMs: 15,
          inspection: {
            targetPath: opts.targetPath,
            fileName: 'tool.exe',
            displayName: 'tool.exe',
            platform: 'windows',
            format: 'pe-exe',
            isDirectory: false,
            sizeBytes: 1024,
            sha256: 'abc',
            architectures: ['x86_64'],
            isElectron: false,
            isDotNet: false,
            hasNativeBinaries: true,
            embeddedAsarPaths: [],
            discoveredBinaries: [opts.targetPath],
            sampleStrings: [],
            warnings: [],
          },
          unpack: {
            nativeBinariesCount: 1,
            asarArchivesCount: 0,
            extractedFilesCount: 0,
            hasInfoPlist: false,
          },
          nativeResults: [{ ghidraUsed: true, decompiledFunctions: [] }] as unknown as DesktopPipelineReport['nativeResults'],
          dotnetResults: [],
          electronFilesCount: 0,
          deobf: {
            cFilesProcessed: 1,
            cTypesNormalized: 4,
            cFunctionsRenamed: [],
            cParamsCleaned: 2,
            jsFilesProcessed: 0,
            jsEscapesDecoded: 0,
            jsStringArraysResolved: 0,
            jsConcatenationsFolded: 0,
            jsBracketsNormalized: 0,
            jsFilesFormatted: 0,
          },
          sourceFilesCount: 2,
          workspaceDbPath: path.join(opts.outputDir, '.autoreverse', 'workspace.db'),
          warnings: [],
        };
      },
    });

    // Verify legacy row migrated seamlessly with default android/apk metadata
    const legacy = await pm.getProject('legacy-1');
    expect(legacy?.targetPlatform).toBe('android');
    expect(legacy?.targetFormat).toBe('apk');
    expect(legacy?.sourceFilesCount).toBe(12);

    // Enqueue mixed Android .apk + Windows .exe batch
    const { snapshot, projects } = await pm.enqueueBatch([
      path.join(root, 'mobile.apk'),
      path.join(root, 'tool.exe'),
    ]);

    expect(androidCalls).toBe(1);
    expect(desktopCalls).toBe(1);
    expect(snapshot.completed).toBe(2);

    const winProj = projects.find((p) => p.targetPlatform === 'windows')!;
    expect(winProj.targetFormat).toBe('pe-exe');
    expect(winProj.sourceFilesCount).toBe(2);
    expect(winProj.status).toBe('ready');

    pm.close();
  });
});
