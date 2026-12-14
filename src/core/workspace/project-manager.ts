import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import {
  buildAndroidApk,
  collectFilesRecursive,
  type BuildApkOptions,
  type BuildApkResult,
} from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import type { NativePipelineResult } from '../native/ghidra-runner.js';
import {
  AutoReversePipeline,
  type PipelineProgressEvent,
  type PipelineStageName,
  type ReversePipelineOptions,
  type ReversePipelineResult,
} from '../pipeline/orchestrator.js';
import type { ManifestSummary } from '../pipeline/reconstructor.js';
import { isCancelledError } from '../process/streaming-runner.js';
import { AutoReverseDb, type RunLogRow } from '../storage/sqlite-store.js';
import { ToolManager } from '../tools/tool-manager.js';
import { loadWorkspaceMetadata } from './project-explorer.js';

export type ManagedProjectStatus =
  | 'queued'
  | 'running'
  | 'ready'
  | 'failed'
  | 'cancelled'
  | 'interrupted';
export type RebuildStatus = 'none' | 'passed' | 'failed';

export interface ManagedProjectRecord {
  id: string;
  name: string;
  packageName: string;
  versionName: string;
  apkPath: string;
  outputDir: string;
  status: ManagedProjectStatus;
  error?: string;
  javaFilesCount: number;
  resourceFilesCount: number;
  nativeLibsCount: number;
  aiEnabled: boolean;
  lastRebuildStatus: RebuildStatus;
  rebuiltApkPath?: string;
  lastRebuildError?: string;
  lastRebuildAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface BatchQueueItem {
  jobId: string;
  projectId: string;
  apkPath: string;
  fileName: string;
  outputDir: string;
  status: ManagedProjectStatus;
  percent: number;
  stage?: PipelineStageName;
  stageMessage?: string;
  detail?: string;
  elapsedMs?: number;
  error?: string;
}

export interface BatchQueueSnapshot {
  batchId: string;
  total: number;
  completed: number;
  failed: number;
  cancelled: number;
  overallPercent: number;
  activeJobId?: string;
  items: BatchQueueItem[];
}

export interface BatchReverseOptions {
  includeSmali?: boolean;
  jadxDeobf?: boolean;
  enableNativeDecompile?: boolean;
  maxGhidraLibs?: number;
  /** Strictly OFF by default */
  ai?: ReversePipelineOptions['ai'];
  signal?: AbortSignal;
  callbackUrl?: string;
  onQueueUpdate?: (snapshot: BatchQueueSnapshot) => void;
  onProgress?: (projectId: string, event: PipelineProgressEvent) => void;
  onLog?: (line: string) => void;
}

export interface ExportZipResult {
  projectId: string;
  zipPath: string;
  fileCount: number;
  sizeBytes: number;
}

export interface ProjectRebuildResult {
  projectId: string;
  passed: boolean;
  rebuiltApkPath?: string;
  javaFilesCompiled?: number;
  error?: string;
}

export interface ProjectManagerOptions {
  dbPath?: string;
  /** Legacy JSON registry path (auto-migrated into SQLite DB on first open) */
  registryPath?: string;
  projectsRootDir?: string;
  callbackUrl?: string;
  pipelineRunner?: (opts: ReversePipelineOptions) => Promise<ReversePipelineResult>;
  apkBuilder?: (opts: BuildApkOptions) => Promise<BuildApkResult>;
  ensureTools?: () => Promise<void>;
}

const ZIP_IGNORED_SEGMENTS = new Set(['.work', '.autoreverse-backup', '.git', 'node_modules']);

export function getDefaultDbPath(): string {
  return path.join(os.homedir(), '.local', 'share', 'autoreverse', 'autoreverse.db');
}

export function getDefaultRegistryPath(): string {
  return path.join(os.homedir(), '.local', 'share', 'autoreverse', 'projects.json');
}

export function getDefaultProjectsRootDir(): string {
  return path.join(os.homedir(), 'AutoReverseProjects');
}

function sanitizeSlug(name: string): string {
  return (
    name
      .replace(/\.apk$/i, '')
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'apk-project'
  );
}

export class ProjectManager {
  readonly dbPath: string;
  readonly registryPath: string;
  readonly projectsRootDir: string;
  private readonly db: AutoReverseDb;
  private readonly callbackUrl?: string;
  private readonly pipelineRunner: (opts: ReversePipelineOptions) => Promise<ReversePipelineResult>;
  private readonly apkBuilder: (opts: BuildApkOptions) => Promise<BuildApkResult>;
  private readonly ensureTools: () => Promise<void>;
  private activeAbortController: AbortController | null = null;
  private migrated = false;

  constructor(options: ProjectManagerOptions = {}) {
    this.registryPath = options.registryPath ?? getDefaultRegistryPath();
    if (options.dbPath) {
      this.dbPath = path.resolve(options.dbPath);
    } else if (options.registryPath) {
      this.dbPath = options.registryPath.endsWith('.db')
        ? path.resolve(options.registryPath)
        : path.join(path.dirname(path.resolve(options.registryPath)), 'autoreverse.db');
    } else {
      this.dbPath = getDefaultDbPath();
    }

    this.projectsRootDir = options.projectsRootDir ?? getDefaultProjectsRootDir();
    this.db = new AutoReverseDb(this.dbPath);
    this.callbackUrl = options.callbackUrl;
    const defaultPipeline = new AutoReversePipeline();
    this.pipelineRunner = options.pipelineRunner ?? ((opts) => defaultPipeline.run(opts));
    this.apkBuilder = options.apkBuilder ?? buildAndroidApk;
    this.ensureTools =
      options.ensureTools ??
      (async () => {
        const tm = new ToolManager();
        await tm.ensureManagedTools();
      });
  }

  private ensureMigrated(): void {
    if (this.migrated) return;
    this.migrated = true;
    this.db.migrateLegacyJsonIfNeeded(this.registryPath);
  }

  close(): void {
    this.db.close();
  }

  async listProjects(): Promise<ManagedProjectRecord[]> {
    this.ensureMigrated();
    return this.db.listProjects();
  }

  async getProject(id: string): Promise<ManagedProjectRecord | null> {
    this.ensureMigrated();
    return this.db.getProject(id);
  }

  async upsertProject(record: ManagedProjectRecord): Promise<ManagedProjectRecord> {
    this.ensureMigrated();
    return this.db.upsertProject(record);
  }

  async getProjectLogs(projectId: string, limit = 200): Promise<RunLogRow[]> {
    this.ensureMigrated();
    return this.db.getRecentLogs(projectId, limit);
  }

  /**
   * Marks stale `running` or `queued` records left over from crashed/closed sessions as `interrupted`.
   * Also cleans legacy `projects.json` if it still holds stale `running`/`queued` records.
   */
  async recoverStaleRuns(): Promise<number> {
    this.ensureMigrated();
    const reason = 'Interrupted (previous session closed before completion)';
    const recoveredInDb = this.db.recoverStaleRuns(reason);

    let recoveredInJson = 0;
    if (fsSync.existsSync(this.registryPath) && this.registryPath.endsWith('.json')) {
      try {
        const raw = await fs.readFile(this.registryPath, 'utf8');
        const parsed = JSON.parse(raw) as ManagedProjectRecord[];
        if (Array.isArray(parsed)) {
          const now = new Date().toISOString();
          let changed = false;
          for (const rec of parsed) {
            if (rec && (rec.status === 'running' || rec.status === 'queued')) {
              rec.status = 'interrupted';
              rec.error = reason;
              rec.updatedAt = now;
              changed = true;
              recoveredInJson++;
            }
          }
          if (changed) {
            const partPath = `${this.registryPath}.${randomUUID()}.part`;
            await fs.writeFile(partPath, JSON.stringify(parsed, null, 2), 'utf8');
            await fs.rename(partPath, this.registryPath);
          }
        }
      } catch {
        // Ignore malformed legacy json
      }
    }

    return Math.max(recoveredInDb, recoveredInJson);
  }

  cancelBatch(): { cancelled: boolean } {
    if (!this.activeAbortController || this.activeAbortController.signal.aborted) {
      return { cancelled: false };
    }
    this.activeAbortController.abort();
    return { cancelled: true };
  }

  async deleteProject(
    id: string,
    options: { removeFiles?: boolean } = {}
  ): Promise<{ deleted: boolean; removedFiles: boolean }> {
    this.ensureMigrated();
    const target = this.db.getProject(id);
    if (!target) return { deleted: false, removedFiles: false };

    const deleted = this.db.deleteProject(id);
    let removedFiles = false;
    if (options.removeFiles && target.outputDir && fsSync.existsSync(target.outputDir)) {
      await fs.rm(target.outputDir, { recursive: true, force: true });
      removedFiles = true;
    }

    return { deleted, removedFiles };
  }

  async importExistingWorkspace(
    outputDir: string,
    extra: { apkPath?: string; name?: string } = {}
  ): Promise<ManagedProjectRecord> {
    this.ensureMigrated();
    const resolvedDir = path.resolve(outputDir);
    const records = this.db.listProjects();
    const existing = records.find((r) => path.resolve(r.outputDir) === resolvedDir);

    const meta = await loadWorkspaceMetadata(resolvedDir);
    const manifestObj = (
      meta.manifestSummary as { manifestSummary?: ManifestSummary } | undefined
    )?.manifestSummary;
    const nativeObj = meta.nativeReport as NativePipelineResult | undefined;

    const javaDir = path.join(resolvedDir, 'app', 'src', 'main', 'java');
    const resDir = path.join(resolvedDir, 'app', 'src', 'main', 'res');
    const javaFilesCount = (await collectFilesRecursive(javaDir, '.java')).length;
    const resourceFilesCount = (await collectFilesRecursive(resDir)).length;
    const nativeLibsCount = nativeObj?.libraries?.length ?? 0;

    const now = new Date().toISOString();
    const record: ManagedProjectRecord = {
      id: existing?.id ?? randomUUID(),
      name: extra.name ?? existing?.name ?? path.basename(resolvedDir),
      packageName: manifestObj?.packageName ?? existing?.packageName ?? 'unknown.package',
      versionName: manifestObj?.versionName ?? existing?.versionName ?? '1.0.0',
      apkPath: extra.apkPath ?? existing?.apkPath ?? '',
      outputDir: resolvedDir,
      status: 'ready',
      javaFilesCount,
      resourceFilesCount,
      nativeLibsCount,
      aiEnabled: existing?.aiEnabled ?? false,
      lastRebuildStatus: existing?.lastRebuildStatus ?? 'none',
      rebuiltApkPath: existing?.rebuiltApkPath,
      lastRebuildError: existing?.lastRebuildError,
      lastRebuildAt: existing?.lastRebuildAt,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    return this.upsertProject(record);
  }

  private resolveOutputDirForApk(apkPath: string, existing?: ManagedProjectRecord): string {
    if (existing?.outputDir) return existing.outputDir;
    const slug = sanitizeSlug(path.basename(apkPath));
    const shortHash = createHash('sha1').update(path.resolve(apkPath)).digest('hex').slice(0, 6);
    return path.join(this.projectsRootDir, `${slug}-${shortHash}`);
  }

  /**
   * Sequentially reverses 1..N APKs through the real `AutoReversePipeline` (AI OFF by default),
   * persists every project & streaming log into SQLite, supports real cancellation via AbortController,
   * isolates individual failures, and emits `pipeline:batch_complete` (or `pipeline:cancelled`).
   */
  async enqueueBatch(
    apkPaths: string[],
    options: BatchReverseOptions = {}
  ): Promise<{ snapshot: BatchQueueSnapshot; projects: ManagedProjectRecord[] }> {
    this.ensureMigrated();
    const resolvedApks = apkPaths
      .map((p) => p.trim())
      .filter(Boolean)
      .map((p) => path.resolve(p));

    const batchId = randomUUID();
    const controller = new AbortController();
    this.activeAbortController = controller;
    const onExternalAbort = () => controller.abort();
    options.signal?.addEventListener('abort', onExternalAbort, { once: true });

    const existingRecords = this.db.listProjects();
    const items: BatchQueueItem[] = [];
    const jobProjects: ManagedProjectRecord[] = [];
    const now = new Date().toISOString();

    for (const apkPath of resolvedApks) {
      const existing = existingRecords.find((r) => path.resolve(r.apkPath) === apkPath);
      const projectId = existing?.id ?? randomUUID();
      const outputDir = this.resolveOutputDirForApk(apkPath, existing);
      const fileName = path.basename(apkPath);

      const pendingRecord: ManagedProjectRecord = {
        id: projectId,
        name: existing?.name ?? sanitizeSlug(fileName),
        packageName: existing?.packageName ?? 'pending',
        versionName: existing?.versionName ?? '',
        apkPath,
        outputDir,
        status: 'queued',
        javaFilesCount: existing?.javaFilesCount ?? 0,
        resourceFilesCount: existing?.resourceFilesCount ?? 0,
        nativeLibsCount: existing?.nativeLibsCount ?? 0,
        aiEnabled: options.ai?.enabled === true,
        lastRebuildStatus: existing?.lastRebuildStatus ?? 'none',
        rebuiltApkPath: existing?.rebuiltApkPath,
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
      await this.upsertProject(pendingRecord);
      jobProjects.push(pendingRecord);

      items.push({
        jobId: randomUUID(),
        projectId,
        apkPath,
        fileName,
        outputDir,
        status: 'queued',
        percent: 0,
        stageMessage: 'Queued',
      });
    }

    const emitSnapshot = (activeJobId?: string): BatchQueueSnapshot => {
      const total = items.length;
      const overallPercent =
        total === 0
          ? 100
          : Math.round(items.reduce((sum, item) => sum + item.percent, 0) / total);
      const snapshot: BatchQueueSnapshot = {
        batchId,
        total,
        completed: items.filter((i) => i.status === 'ready').length,
        failed: items.filter((i) => i.status === 'failed').length,
        cancelled: items.filter((i) => i.status === 'cancelled').length,
        overallPercent,
        activeJobId,
        items: items.map((i) => ({ ...i })),
      };
      options.onQueueUpdate?.(snapshot);
      return snapshot;
    };

    emitSnapshot();

    const finalProjects: ManagedProjectRecord[] = [];

    try {
      if (items.length > 0 && !controller.signal.aborted) {
        await this.ensureTools();
      }

      for (let idx = 0; idx < items.length; idx++) {
        const item = items[idx];
        const baseRecord = jobProjects[idx];

        if (controller.signal.aborted) {
          item.status = 'cancelled';
          item.stageMessage = 'Cancelled';
          const cancelledRec: ManagedProjectRecord = {
            ...baseRecord,
            status: 'cancelled',
            error: 'Cancelled by user',
            updatedAt: new Date().toISOString(),
          };
          await this.upsertProject(cancelledRec);
          finalProjects.push(cancelledRec);
          emitSnapshot();
          continue;
        }

        item.status = 'running';
        item.percent = 1;
        item.stage = 'inspect';
        item.stageMessage = 'Starting reverse pipeline...';
        item.detail = 'Starting reverse pipeline...';
        await this.upsertProject({
          ...baseRecord,
          status: 'running',
          error: undefined,
          updatedAt: new Date().toISOString(),
        });
        emitSnapshot(item.jobId);

        const aiConfig = options.ai?.enabled
          ? { ...options.ai, autoApply: options.ai.autoApply !== false }
          : { enabled: false };

        try {
          const result = await this.pipelineRunner({
            apkPath: item.apkPath,
            outputDir: item.outputDir,
            includeSmali: options.includeSmali,
            jadxDeobf: options.jadxDeobf,
            enableNativeDecompile: options.enableNativeDecompile !== false,
            maxGhidraLibs: options.maxGhidraLibs,
            ai: aiConfig,
            signal: controller.signal,
            callbackUrl: options.callbackUrl ?? this.callbackUrl,
            onProgress: (ev) => {
              item.percent = ev.percent;
              item.stage = ev.stage;
              item.elapsedMs = ev.elapsedMs;
              item.detail = ev.detail ?? ev.message;
              item.stageMessage = `${ev.stage}: ${ev.message}`;
              options.onProgress?.(item.projectId, ev);
              emitSnapshot(item.jobId);
            },
            onLog: (line) => {
              this.db.appendLog(item.projectId, item.stage ?? 'pipeline', line);
              options.onLog?.(line);
            },
          });

          item.status = 'ready';
          item.percent = 100;
          item.stage = 'done';
          item.stageMessage = 'Completed';
          item.detail = 'Completed';

          const updated: ManagedProjectRecord = {
            ...baseRecord,
            packageName: result.reconstruct.manifestSummary.packageName,
            versionName: result.reconstruct.manifestSummary.versionName,
            status: 'ready',
            error: undefined,
            javaFilesCount: result.decompile.javaFilesCount,
            resourceFilesCount: result.decompile.resourceFilesCount,
            nativeLibsCount: result.inspection.nativeLibs.length,
            aiEnabled: result.aiEnabled,
            updatedAt: new Date().toISOString(),
          };
          await this.upsertProject(updated);
          finalProjects.push(updated);
        } catch (err) {
          if (isCancelledError(err) || controller.signal.aborted) {
            item.status = 'cancelled';
            item.error = 'Cancelled by user';
            item.stageMessage = 'Cancelled';
            item.detail = 'Cancelled by user';

            const cancelledRec: ManagedProjectRecord = {
              ...baseRecord,
              status: 'cancelled',
              error: 'Cancelled by user',
              updatedAt: new Date().toISOString(),
            };
            await this.upsertProject(cancelledRec);
            finalProjects.push(cancelledRec);
          } else {
            const msg = err instanceof Error ? err.message : String(err);
            item.status = 'failed';
            item.error = msg;
            item.stageMessage = `Failed: ${msg}`;
            item.detail = msg;

            const failedRec: ManagedProjectRecord = {
              ...baseRecord,
              status: 'failed',
              error: msg,
              updatedAt: new Date().toISOString(),
            };
            await this.upsertProject(failedRec);
            finalProjects.push(failedRec);
          }
        }

        emitSnapshot();
      }
    } finally {
      options.signal?.removeEventListener('abort', onExternalAbort);
      if (this.activeAbortController === controller) {
        this.activeAbortController = null;
      }
    }

    const finalSnapshot = emitSnapshot();

    await emitPipelineCallback(
      'pipeline:batch_complete',
      {
        stage: 'batch_complete',
        batchId,
        total: finalSnapshot.total,
        completed: finalSnapshot.completed,
        failed: finalSnapshot.failed,
        cancelled: finalSnapshot.cancelled,
        aiEnabled: options.ai?.enabled === true,
      },
      { callbackUrl: options.callbackUrl ?? this.callbackUrl }
    );

    return { snapshot: finalSnapshot, projects: finalProjects };
  }

  /**
   * Exports a clean Gradle project archive (.zip) excluding temporary `.work` and backup directories.
   */
  async exportProjectZip(projectId: string, destZipPath: string): Promise<ExportZipResult> {
    const project = await this.getProject(projectId);
    if (!project) {
      throw new Error(`Project not found: ${projectId}`);
    }
    if (!fsSync.existsSync(project.outputDir)) {
      throw new Error(`Project directory does not exist on disk: ${project.outputDir}`);
    }

    const zip = new AdmZip();
    const resolvedRoot = path.resolve(project.outputDir);
    let fileCount = 0;

    async function addDir(currentDir: string): Promise<void> {
      const entries = await fs.readdir(currentDir, { withFileTypes: true });
      for (const entry of entries) {
        if (ZIP_IGNORED_SEGMENTS.has(entry.name)) continue;
        const full = path.join(currentDir, entry.name);
        if (entry.isDirectory()) {
          await addDir(full);
        } else {
          const relDir = path.relative(resolvedRoot, currentDir).replace(/\\/g, '/');
          zip.addLocalFile(full, relDir === '.' ? '' : relDir, entry.name);
          fileCount++;
        }
      }
    }

    await addDir(resolvedRoot);
    const resolvedDest = path.resolve(destZipPath);
    await fs.mkdir(path.dirname(resolvedDest), { recursive: true });
    zip.writeZip(resolvedDest);
    const stat = await fs.stat(resolvedDest);

    return {
      projectId,
      zipPath: resolvedDest,
      fileCount,
      sizeBytes: stat.size,
    };
  }

  /**
   * Round-trip compiles a reversed project back into a signed Android APK and persists the status.
   */
  async rebuildProjectApk(
    projectId: string,
    options: { callbackUrl?: string; outputApkPath?: string } = {}
  ): Promise<ProjectRebuildResult> {
    const project = await this.getProject(projectId);
    if (!project) {
      throw new Error(`Project not found: ${projectId}`);
    }

    const rebuiltApkPath =
      options.outputApkPath ??
      path.join(project.outputDir, '.autoreverse', 'rebuilt', `${sanitizeSlug(project.name)}-rebuilt.apk`);
    const workDir = path.join(project.outputDir, '.autoreverse', 'rebuilt-work');
    const prebuiltJniDir = path.join(project.outputDir, 'app', 'src', 'main', 'jniLibs');

    try {
      const buildRes = await this.apkBuilder({
        projectDir: project.outputDir,
        outputApkPath: rebuiltApkPath,
        workDir,
        prebuiltNativeLibsDir: fsSync.existsSync(prebuiltJniDir) ? prebuiltJniDir : undefined,
      });

      const updated: ManagedProjectRecord = {
        ...project,
        lastRebuildStatus: 'passed',
        rebuiltApkPath: buildRes.apkPath,
        lastRebuildError: undefined,
        lastRebuildAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      await this.upsertProject(updated);

      await emitPipelineCallback(
        'pipeline:project_rebuilt',
        {
          stage: 'project_rebuilt',
          projectId,
          packageName: project.packageName,
          passed: true,
          rebuiltApkPath: buildRes.apkPath,
          javaFilesCompiled: buildRes.javaFilesCompiled,
        },
        { callbackUrl: options.callbackUrl ?? this.callbackUrl }
      );

      return {
        projectId,
        passed: true,
        rebuiltApkPath: buildRes.apkPath,
        javaFilesCompiled: buildRes.javaFilesCompiled,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const updated: ManagedProjectRecord = {
        ...project,
        lastRebuildStatus: 'failed',
        lastRebuildError: msg,
        lastRebuildAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      await this.upsertProject(updated);

      await emitPipelineCallback(
        'pipeline:project_rebuilt',
        {
          stage: 'project_rebuilt',
          projectId,
          packageName: project.packageName,
          passed: false,
          error: msg,
        },
        { callbackUrl: options.callbackUrl ?? this.callbackUrl }
      );

      return {
        projectId,
        passed: false,
        error: msg,
      };
    }
  }
}
