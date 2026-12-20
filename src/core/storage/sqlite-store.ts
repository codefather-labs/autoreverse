import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { TargetFormat, TargetPlatform } from '../desktop/inspector.js';
import type { ManagedProjectRecord, ManagedProjectStatus, RebuildStatus } from '../workspace/project-manager.js';
import type { SearchMatch, WorkspaceFileCategory, WorkspaceTreeNode } from '../workspace/project-explorer.js';

export interface RunLogRow {
  id: number;
  projectId: string;
  stage: string;
  message: string;
  createdAt: string;
}

/**
 * Disk-backed SQLite store (`node:sqlite`, WAL mode) for AutoReverse project metadata and run logs.
 * Keeps Electron/Node RAM flat even across large batch runs and automatically migrates legacy `projects.json`.
 */
export class AutoReverseDb {
  readonly dbPath: string;
  private db: DatabaseSync | null = null;

  constructor(dbPath: string) {
    this.dbPath = path.resolve(dbPath);
  }

  private open(): DatabaseSync {
    if (this.db) return this.db;
    fsSync.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    const db = new DatabaseSync(this.dbPath);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS projects (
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

      CREATE INDEX IF NOT EXISTS idx_projects_updated_at ON projects(updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_projects_apk_path ON projects(apk_path);

      CREATE TABLE IF NOT EXISTS run_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id TEXT NOT NULL,
        stage TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_run_logs_project ON run_logs(project_id, id DESC);
    `);

    // Backward-compatible v0.2.0 schema migration for existing v0.1.0 databases
    const cols = db.prepare('PRAGMA table_info(projects)').all() as Array<{ name: string }>;
    const existingCols = new Set(cols.map((c) => c.name));
    if (!existingCols.has('target_platform')) {
      db.exec(`ALTER TABLE projects ADD COLUMN target_platform TEXT NOT NULL DEFAULT 'android';`);
    }
    if (!existingCols.has('target_format')) {
      db.exec(`ALTER TABLE projects ADD COLUMN target_format TEXT NOT NULL DEFAULT 'apk';`);
    }
    if (!existingCols.has('source_files_count')) {
      db.exec(`ALTER TABLE projects ADD COLUMN source_files_count INTEGER NOT NULL DEFAULT 0;`);
    }

    this.db = db;
    return db;
  }

  close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  migrateLegacyJsonIfNeeded(legacyJsonPath: string): number {
    if (!fsSync.existsSync(legacyJsonPath)) return 0;
    const db = this.open();
    const countRow = db.prepare('SELECT COUNT(*) as c FROM projects').get() as { c: number };
    if (countRow.c > 0) return 0;

    try {
      const raw = fsSync.readFileSync(legacyJsonPath, 'utf8');
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) return 0;
      let migrated = 0;
      for (const item of parsed as ManagedProjectRecord[]) {
        if (item && typeof item.id === 'string' && typeof item.outputDir === 'string') {
          this.upsertProject(item);
          migrated++;
        }
      }
      return migrated;
    } catch {
      return 0;
    }
  }

  private rowToRecord(row: Record<string, unknown>): ManagedProjectRecord {
    const javaFilesCount = Number(row.java_files_count ?? 0);
    const sourceFilesCount = Number(row.source_files_count ?? 0) || javaFilesCount;
    return {
      id: String(row.id),
      name: String(row.name),
      packageName: String(row.package_name),
      versionName: String(row.version_name ?? ''),
      apkPath: String(row.apk_path ?? ''),
      outputDir: String(row.output_dir),
      status: String(row.status) as ManagedProjectStatus,
      error: typeof row.error === 'string' ? row.error : undefined,
      targetPlatform: (typeof row.target_platform === 'string'
        ? row.target_platform
        : 'android') as TargetPlatform,
      targetFormat: (typeof row.target_format === 'string'
        ? row.target_format
        : 'apk') as TargetFormat,
      javaFilesCount,
      sourceFilesCount,
      resourceFilesCount: Number(row.resource_files_count ?? 0),
      nativeLibsCount: Number(row.native_libs_count ?? 0),
      aiEnabled: Number(row.ai_enabled ?? 0) === 1,
      lastRebuildStatus: String(row.last_rebuild_status ?? 'none') as RebuildStatus,
      rebuiltApkPath: typeof row.rebuilt_apk_path === 'string' ? row.rebuilt_apk_path : undefined,
      lastRebuildError: typeof row.last_rebuild_error === 'string' ? row.last_rebuild_error : undefined,
      lastRebuildAt: typeof row.last_rebuild_at === 'string' ? row.last_rebuild_at : undefined,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  listProjects(): ManagedProjectRecord[] {
    const db = this.open();
    const rows = db
      .prepare('SELECT * FROM projects ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.rowToRecord(r));
  }

  getProject(id: string): ManagedProjectRecord | null {
    const db = this.open();
    const row = db
      .prepare('SELECT * FROM projects WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.rowToRecord(row) : null;
  }

  upsertProject(record: ManagedProjectRecord): ManagedProjectRecord {
    const db = this.open();
    db.prepare(`
      INSERT INTO projects (
        id, name, package_name, version_name, apk_path, output_dir, status, error,
        target_platform, target_format, source_files_count,
        java_files_count, resource_files_count, native_libs_count, ai_enabled,
        last_rebuild_status, rebuilt_apk_path, last_rebuild_error, last_rebuild_at,
        created_at, updated_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?
      )
      ON CONFLICT(id) DO UPDATE SET
        name = excluded.name,
        package_name = excluded.package_name,
        version_name = excluded.version_name,
        apk_path = excluded.apk_path,
        output_dir = excluded.output_dir,
        status = excluded.status,
        error = excluded.error,
        target_platform = excluded.target_platform,
        target_format = excluded.target_format,
        source_files_count = excluded.source_files_count,
        java_files_count = excluded.java_files_count,
        resource_files_count = excluded.resource_files_count,
        native_libs_count = excluded.native_libs_count,
        ai_enabled = excluded.ai_enabled,
        last_rebuild_status = excluded.last_rebuild_status,
        rebuilt_apk_path = excluded.rebuilt_apk_path,
        last_rebuild_error = excluded.last_rebuild_error,
        last_rebuild_at = excluded.last_rebuild_at,
        updated_at = excluded.updated_at
    `).run(
      record.id,
      record.name,
      record.packageName,
      record.versionName,
      record.apkPath,
      record.outputDir,
      record.status,
      record.error ?? null,
      record.targetPlatform ?? 'android',
      record.targetFormat ?? 'apk',
      record.sourceFilesCount ?? record.javaFilesCount,
      record.javaFilesCount,
      record.resourceFilesCount,
      record.nativeLibsCount,
      record.aiEnabled ? 1 : 0,
      record.lastRebuildStatus,
      record.rebuiltApkPath ?? null,
      record.lastRebuildError ?? null,
      record.lastRebuildAt ?? null,
      record.createdAt,
      record.updatedAt
    );
    return record;
  }

  deleteProject(id: string): boolean {
    const db = this.open();
    db.prepare('DELETE FROM run_logs WHERE project_id = ?').run(id);
    const res = db.prepare('DELETE FROM projects WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  recoverStaleRuns(reason = 'Interrupted (previous session closed before completion)'): number {
    const db = this.open();
    const now = new Date().toISOString();
    const res = db
      .prepare(
        `UPDATE projects
         SET status = 'interrupted', error = ?, updated_at = ?
         WHERE status IN ('running', 'queued')`
      )
      .run(reason, now);
    return Number(res.changes);
  }

  appendLog(projectId: string, stage: string, message: string, maxRowsPerProject = 1500): void {
    const db = this.open();
    db.prepare(
      'INSERT INTO run_logs (project_id, stage, message, created_at) VALUES (?, ?, ?, ?)'
    ).run(projectId, stage, message.slice(0, 1000), new Date().toISOString());

    // Periodically prune old logs for this project to keep DB small
    const countRow = db
      .prepare('SELECT COUNT(*) as c FROM run_logs WHERE project_id = ?')
      .get(projectId) as { c: number };
    if (countRow.c > maxRowsPerProject + 200) {
      db.prepare(
        `DELETE FROM run_logs
         WHERE project_id = ?
           AND id NOT IN (
             SELECT id FROM run_logs WHERE project_id = ? ORDER BY id DESC LIMIT ?
           )`
      ).run(projectId, projectId, maxRowsPerProject);
    }
  }

  getRecentLogs(projectId: string, limit = 200): RunLogRow[] {
    const db = this.open();
    const rows = db
      .prepare(
        `SELECT id, project_id, stage, message, created_at
         FROM run_logs
         WHERE project_id = ?
         ORDER BY id DESC
         LIMIT ?`
      )
      .all(projectId, limit) as Array<Record<string, unknown>>;

    return rows.reverse().map((r) => ({
      id: Number(r.id),
      projectId: String(r.project_id),
      stage: String(r.stage),
      message: String(r.message),
      createdAt: String(r.created_at),
    }));
  }
}

const INDEX_IGNORED_DIRS = new Set([
  '.git',
  '.work',
  '.autoreverse',
  '.autoreverse-backup',
  'node_modules',
  'build',
]);

const BINARY_EXT_RE = /\.(so|dll|exe|dylib|asar|deb|appimage|png|jpg|jpeg|webp|gif|apk|dex|jar|zip|arsc|ttf|otf|woff2?|mp3|mp4|ogg|wav|bin)$/i;

/**
 * Per-workspace SQLite file & FTS5 search index (`.autoreverse/workspace.db`).
 * Offloads huge 20,000+ file APKs onto disk so browsing directories and searching code
 * uses minimal RAM instead of loading entire directory trees into Node/Chromium memory.
 */
export class WorkspaceIndexDb {
  readonly workspaceDir: string;
  readonly dbPath: string;

  constructor(workspaceDir: string) {
    this.workspaceDir = path.resolve(workspaceDir);
    this.dbPath = path.join(this.workspaceDir, '.autoreverse', 'workspace.db');
  }

  exists(): boolean {
    return fsSync.existsSync(this.dbPath);
  }

  private open(): DatabaseSync {
    fsSync.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    const db = new DatabaseSync(this.dbPath);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA temp_store = FILE;
      PRAGMA cache_size = -8000;

      CREATE TABLE IF NOT EXISTS entries (
        relative_path TEXT PRIMARY KEY,
        parent_dir TEXT NOT NULL,
        name TEXT NOT NULL,
        is_dir INTEGER NOT NULL,
        category TEXT,
        language TEXT,
        size_bytes INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_entries_parent ON entries(parent_dir, is_dir DESC, name ASC);

      CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
        relative_path UNINDEXED,
        content
      );

      CREATE TABLE IF NOT EXISTS symbols (
        hash TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        language TEXT NOT NULL,
        original_name TEXT NOT NULL,
        canonical_name TEXT NOT NULL,
        file_path TEXT NOT NULL,
        start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL,
        signature TEXT NOT NULL,
        parent_hash TEXT,
        string_cues_json TEXT NOT NULL DEFAULT '[]',
        api_calls_json TEXT NOT NULL DEFAULT '[]'
      );

      CREATE INDEX IF NOT EXISTS idx_symbols_kind ON symbols(kind);
      CREATE INDEX IF NOT EXISTS idx_symbols_file ON symbols(file_path, start_line);
      CREATE INDEX IF NOT EXISTS idx_symbols_parent ON symbols(parent_hash);
      CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(canonical_name);

      CREATE TABLE IF NOT EXISTS symbol_edges (
        from_hash TEXT NOT NULL,
        to_ref TEXT NOT NULL,
        edge_kind TEXT NOT NULL,
        PRIMARY KEY (from_hash, to_ref, edge_kind)
      );

      CREATE INDEX IF NOT EXISTS idx_symbol_edges_from ON symbol_edges(from_hash, edge_kind);
      CREATE INDEX IF NOT EXISTS idx_symbol_edges_to ON symbol_edges(to_ref, edge_kind);
    `);
    return db;
  }

  /**
   * Indexes workspace directory entries and text files into SQLite in streaming batches
   * so RAM stays constant even for 30,000+ decompiled files.
   */
  async rebuildIndex(options: {
    categorize: (rel: string) => WorkspaceFileCategory;
    detectLang: (rel: string) => string;
    maxTextFileBytes?: number;
    signal?: AbortSignal;
  }): Promise<{ indexedFiles: number; indexedFtsFiles: number }> {
    const maxBytes = options.maxTextFileBytes ?? 256 * 1024;
    const db = this.open();
    let indexedFiles = 0;
    let indexedFtsFiles = 0;

    try {
      db.exec('DELETE FROM entries; DELETE FROM files_fts;');
      const insertEntry = db.prepare(
        `INSERT OR REPLACE INTO entries
         (relative_path, parent_dir, name, is_dir, category, language, size_bytes)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      );
      const insertFts = db.prepare('INSERT INTO files_fts (relative_path, content) VALUES (?, ?)');

      let pendingInTx = 0;
      db.exec('BEGIN');

      const flushTxIfNeeded = () => {
        pendingInTx++;
        if (pendingInTx >= 250) {
          db.exec('COMMIT; BEGIN;');
          pendingInTx = 0;
        }
      };

      const walk = async (currentDir: string): Promise<void> => {
        if (options.signal?.aborted) return;
        const dirents = await fs.readdir(currentDir, { withFileTypes: true });
        for (const entry of dirents) {
          if (options.signal?.aborted) return;
          if (entry.isDirectory() && INDEX_IGNORED_DIRS.has(entry.name)) continue;
          const full = path.join(currentDir, entry.name);
          const rel = path.relative(this.workspaceDir, full).replace(/\\/g, '/');
          const parentRaw = path.posix.dirname(rel);
          const parentDir = parentRaw === '.' ? '' : parentRaw;

          if (entry.isDirectory()) {
            insertEntry.run(rel, parentDir, entry.name, 1, null, null, 0);
            flushTxIfNeeded();
            await walk(full);
          } else {
            const stat = await fs.stat(full);
            insertEntry.run(
              rel,
              parentDir,
              entry.name,
              0,
              options.categorize(rel),
              options.detectLang(rel),
              stat.size
            );
            indexedFiles++;

            if (!BINARY_EXT_RE.test(entry.name) && stat.size > 0 && stat.size <= maxBytes) {
              try {
                const text = await fs.readFile(full, 'utf8');
                insertFts.run(rel, text);
                indexedFtsFiles++;
              } catch {
                // Skip unreadable/non-UTF8 files cleanly
              }
            }
            flushTxIfNeeded();
          }
        }
      };

      await walk(this.workspaceDir);
      db.exec('COMMIT');
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    } finally {
      db.close();
    }

    return { indexedFiles, indexedFtsFiles };
  }

  listDirectory(parentDir = ''): WorkspaceTreeNode[] {
    if (!this.exists()) return [];
    const normParent = parentDir.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    const db = this.open();
    try {
      const rows = db
        .prepare(
          `SELECT relative_path, name, is_dir, category, language, size_bytes
           FROM entries
           WHERE parent_dir = ?
           ORDER BY is_dir DESC, name ASC`
        )
        .all(normParent) as Array<Record<string, unknown>>;

      return rows.map((r) => ({
        name: String(r.name),
        relativePath: String(r.relative_path),
        isDirectory: Number(r.is_dir) === 1,
        category: r.category ? (String(r.category) as WorkspaceFileCategory) : undefined,
        language: r.language ? String(r.language) : undefined,
        sizeBytes: Number(r.size_bytes ?? 0),
      }));
    } finally {
      db.close();
    }
  }

  searchText(query: string, maxMatches = 200): SearchMatch[] {
    if (!this.exists()) return [];
    const trimmed = query.trim();
    if (!trimmed) return [];

    // Quote the query as an FTS5 phrase so punctuation/dots never trigger FTS syntax errors
    const escapedPhrase = `"${trimmed.replace(/"/g, '""')}"`;
    const lowerQuery = trimmed.toLowerCase();
    const db = this.open();
    const matches: SearchMatch[] = [];

    try {
      const rows = db
        .prepare('SELECT relative_path, content FROM files_fts WHERE files_fts MATCH ? LIMIT ?')
        .all(escapedPhrase, Math.min(maxMatches, 100)) as Array<{
        relative_path: string;
        content: string;
      }>;

      for (const row of rows) {
        if (matches.length >= maxMatches) break;
        const lines = String(row.content).split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
          const col = lines[i].toLowerCase().indexOf(lowerQuery);
          if (col >= 0) {
            matches.push({
              relativePath: String(row.relative_path),
              line: i + 1,
              column: col + 1,
              preview: lines[i].trim().slice(0, 160),
            });
            if (matches.length >= maxMatches) break;
          }
        }
      }
      return matches;
    } catch {
      return [];
    } finally {
      db.close();
    }
  }

  replaceSymbolIndex(
    symbols: Array<{
      hash: string;
      kind: string;
      language: string;
      originalName: string;
      canonicalName: string;
      filePath: string;
      startLine: number;
      endLine: number;
      signature: string;
      parentHash?: string;
      stringCues: string[];
      apiCalls: string[];
    }>,
    edges: Array<{ fromHash: string; toRef: string; edgeKind: 'calls' | 'uses_var' }>
  ): void {
    const db = this.open();
    try {
      db.exec('BEGIN; DELETE FROM symbol_edges; DELETE FROM symbols;');
      const insertSym = db.prepare(
        `INSERT OR REPLACE INTO symbols (
          hash, kind, language, original_name, canonical_name, file_path,
          start_line, end_line, signature, parent_hash, string_cues_json, api_calls_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const s of symbols) {
        insertSym.run(
          s.hash,
          s.kind,
          s.language,
          s.originalName,
          s.canonicalName,
          s.filePath,
          s.startLine,
          s.endLine,
          s.signature,
          s.parentHash ?? null,
          JSON.stringify(s.stringCues),
          JSON.stringify(s.apiCalls)
        );
      }
      const insertEdge = db.prepare(
        `INSERT OR IGNORE INTO symbol_edges (from_hash, to_ref, edge_kind) VALUES (?, ?, ?)`
      );
      for (const e of edges) {
        insertEdge.run(e.fromHash, e.toRef, e.edgeKind);
      }
      db.exec('COMMIT');
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    } finally {
      db.close();
    }
  }

  querySymbols(options: { query?: string; kind?: string; language?: string; limit?: number } = {}): Array<{
    hash: string;
    kind: string;
    language: string;
    originalName: string;
    canonicalName: string;
    filePath: string;
    startLine: number;
    endLine: number;
    signature: string;
    parentHash?: string;
    stringCues: string[];
    apiCalls: string[];
  }> {
    if (!this.exists()) return [];
    const db = this.open();
    try {
      const clauses: string[] = [];
      const params: Array<string | number> = [];
      if (options.kind) {
        clauses.push('kind = ?');
        params.push(options.kind);
      }
      if (options.language) {
        clauses.push('language = ?');
        params.push(options.language);
      }
      if (options.query && options.query.trim()) {
        const like = `%${options.query.trim()}%`;
        clauses.push('(hash LIKE ? OR canonical_name LIKE ? OR original_name LIKE ? OR file_path LIKE ? OR signature LIKE ?)');
        params.push(like, like, like, like, like);
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      const limit = Math.max(1, Math.min(2000, options.limit ?? 200));
      params.push(limit);

      const rows = db
        .prepare(
          `SELECT hash, kind, language, original_name, canonical_name, file_path,
                  start_line, end_line, signature, parent_hash, string_cues_json, api_calls_json
           FROM symbols
           ${where}
           ORDER BY CASE kind WHEN 'function' THEN 0 WHEN 'method' THEN 1 WHEN 'struct' THEN 2 WHEN 'class' THEN 2 ELSE 3 END,
                    file_path ASC, start_line ASC
           LIMIT ?`
        )
        .all(...params) as Array<Record<string, unknown>>;

      return rows.map((r) => ({
        hash: String(r.hash),
        kind: String(r.kind),
        language: String(r.language),
        originalName: String(r.original_name),
        canonicalName: String(r.canonical_name),
        filePath: String(r.file_path),
        startLine: Number(r.start_line),
        endLine: Number(r.end_line),
        signature: String(r.signature),
        parentHash: typeof r.parent_hash === 'string' ? r.parent_hash : undefined,
        stringCues: JSON.parse(String(r.string_cues_json || '[]')) as string[],
        apiCalls: JSON.parse(String(r.api_calls_json || '[]')) as string[],
      }));
    } finally {
      db.close();
    }
  }
}
