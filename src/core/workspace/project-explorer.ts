import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { WorkspaceIndexDb } from '../storage/sqlite-store.js';
import { detectEditorLanguage } from './language.js';

export { detectEditorLanguage };

export type WorkspaceFileCategory =
  | 'java'
  | 'native-c'
  | 'resources'
  | 'manifest-gradle'
  | 'smali'
  | 'assets'
  | 'other';

export interface WorkspaceTreeNode {
  name: string;
  relativePath: string;
  isDirectory: boolean;
  category?: WorkspaceFileCategory;
  language?: string;
  sizeBytes?: number;
  children?: WorkspaceTreeNode[];
}

export interface SearchMatch {
  relativePath: string;
  line: number;
  column: number;
  preview: string;
}

export function categorizeWorkspaceFile(relativePath: string): WorkspaceFileCategory {
  const norm = relativePath.replace(/\\/g, '/');
  if (norm.includes('/java/') || norm.endsWith('.java') || norm.endsWith('.kt')) return 'java';
  if (norm.includes('/cpp/') || norm.endsWith('.c') || norm.endsWith('.cpp') || norm.endsWith('.h') || norm.endsWith('CMakeLists.txt')) {
    return 'native-c';
  }
  if (norm.endsWith('AndroidManifest.xml') || norm.endsWith('.gradle') || norm.endsWith('gradle.properties')) {
    return 'manifest-gradle';
  }
  if (norm.includes('/res/')) return 'resources';
  if (norm.includes('/smali/')) return 'smali';
  if (norm.includes('/assets/')) return 'assets';
  return 'other';
}

const IGNORED_DIRS = new Set(['.git', '.work', '.autoreverse-backup', 'node_modules', 'build']);

export async function buildWorkspaceTree(
  rootDir: string,
  maxNodes = 4000
): Promise<WorkspaceTreeNode[]> {
  const resolvedRoot = path.resolve(rootDir);
  if (!fsSync.existsSync(resolvedRoot)) return [];

  let visited = 0;

  async function walk(currentDir: string): Promise<WorkspaceTreeNode[]> {
    if (visited >= maxNodes) return [];
    const entries = await fs.readdir(currentDir, { withFileTypes: true });
    const nodes: WorkspaceTreeNode[] = [];

    for (const entry of entries) {
      if (visited >= maxNodes) break;
      if (entry.isDirectory() && IGNORED_DIRS.has(entry.name)) continue;
      if (entry.name === '.autoreverse') continue;
      const fullPath = path.join(currentDir, entry.name);
      const rel = path.relative(resolvedRoot, fullPath).replace(/\\/g, '/');
      visited++;

      if (entry.isDirectory()) {
        const children = await walk(fullPath);
        if (children.length > 0) {
          nodes.push({
            name: entry.name,
            relativePath: rel,
            isDirectory: true,
            children,
          });
        }
      } else {
        const stat = await fs.stat(fullPath);
        nodes.push({
          name: entry.name,
          relativePath: rel,
          isDirectory: false,
          category: categorizeWorkspaceFile(rel),
          language: detectEditorLanguage(rel),
          sizeBytes: stat.size,
        });
      }
    }

    nodes.sort((a, b) => {
      if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    return nodes;
  }

  return walk(resolvedRoot);
}

/**
 * Lists one directory level lazily using the disk-backed SQLite workspace index when available,
 * keeping Electron IPC payloads tiny even on 30,000-file APKs.
 */
export async function listWorkspaceDirectory(
  rootDir: string,
  parentDir = ''
): Promise<WorkspaceTreeNode[]> {
  const resolvedRoot = path.resolve(rootDir);
  if (!fsSync.existsSync(resolvedRoot)) return [];

  const indexDb = new WorkspaceIndexDb(resolvedRoot);
  if (indexDb.exists()) {
    return indexDb.listDirectory(parentDir);
  }

  const targetDir = parentDir ? resolveSafeWorkspacePath(resolvedRoot, parentDir) : resolvedRoot;
  if (!fsSync.existsSync(targetDir)) return [];
  const entries = await fs.readdir(targetDir, { withFileTypes: true });
  const nodes: WorkspaceTreeNode[] = [];
  for (const entry of entries) {
    if (entry.isDirectory() && (IGNORED_DIRS.has(entry.name) || entry.name === '.autoreverse')) {
      continue;
    }
    const full = path.join(targetDir, entry.name);
    const rel = path.relative(resolvedRoot, full).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      nodes.push({ name: entry.name, relativePath: rel, isDirectory: true });
    } else {
      const stat = await fs.stat(full);
      nodes.push({
        name: entry.name,
        relativePath: rel,
        isDirectory: false,
        category: categorizeWorkspaceFile(rel),
        language: detectEditorLanguage(rel),
        sizeBytes: stat.size,
      });
    }
  }
  nodes.sort((a, b) => {
    if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  return nodes;
}

export function resolveSafeWorkspacePath(rootDir: string, relativePath: string): string {
  const resolvedRoot = path.resolve(rootDir);
  const target = path.resolve(resolvedRoot, relativePath);
  if (target !== resolvedRoot && !target.startsWith(resolvedRoot + path.sep)) {
    throw new Error(`Path traversal rejected: ${relativePath}`);
  }
  return target;
}

export async function readWorkspaceFile(
  rootDir: string,
  relativePath: string
): Promise<{ relativePath: string; content: string; language: string; sizeBytes: number }> {
  const abs = resolveSafeWorkspacePath(rootDir, relativePath);
  const stat = await fs.stat(abs);
  if (stat.size > 2 * 1024 * 1024) {
    throw new Error(`File too large to preview in editor (${stat.size} bytes): ${relativePath}`);
  }
  const content = await fs.readFile(abs, 'utf8');
  return {
    relativePath: relativePath.replace(/\\/g, '/'),
    content,
    language: detectEditorLanguage(relativePath),
    sizeBytes: stat.size,
  };
}

export async function searchWorkspaceText(
  rootDir: string,
  query: string,
  maxMatches = 200
): Promise<SearchMatch[]> {
  const trimmed = query.trim();
  if (!trimmed) return [];
  const resolvedRoot = path.resolve(rootDir);

  // Prefer disk-backed SQLite FTS5 index when present (instant & low-RAM on large APKs)
  const indexDb = new WorkspaceIndexDb(resolvedRoot);
  if (indexDb.exists()) {
    const ftsHits = indexDb.searchText(trimmed, maxMatches);
    if (ftsHits.length > 0) return ftsHits;
  }

  const lowerQuery = trimmed.toLowerCase();
  const matches: SearchMatch[] = [];

  async function scan(dir: string): Promise<void> {
    if (matches.length >= maxMatches || !fsSync.existsSync(dir)) return;
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (matches.length >= maxMatches) break;
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name) || entry.name === '.autoreverse') continue;
        await scan(path.join(dir, entry.name));
        continue;
      }
      const full = path.join(dir, entry.name);
      if (/\.(so|png|jpg|jpeg|webp|apk|dex|jar|zip|arsc)$/i.test(entry.name)) continue;
      const stat = await fs.stat(full);
      if (stat.size > 512 * 1024) continue;

      const content = await fs.readFile(full, 'utf8');
      const lines = content.split(/\r?\n/);
      const rel = path.relative(resolvedRoot, full).replace(/\\/g, '/');

      for (let i = 0; i < lines.length; i++) {
        const col = lines[i].toLowerCase().indexOf(lowerQuery);
        if (col >= 0) {
          matches.push({
            relativePath: rel,
            line: i + 1,
            column: col + 1,
            preview: lines[i].trim().slice(0, 160),
          });
          if (matches.length >= maxMatches) break;
        }
      }
    }
  }

  await scan(resolvedRoot);
  return matches;
}

export async function loadWorkspaceMetadata(rootDir: string): Promise<{
  manifestSummary?: unknown;
  nativeReport?: unknown;
  desktopReport?: unknown;
  symbolTableSummary?: unknown;
}> {
  const metaDir = path.join(path.resolve(rootDir), '.autoreverse');
  let manifestSummary: unknown;
  let nativeReport: unknown;
  let desktopReport: unknown;
  let symbolTableSummary: unknown;

  const manifestJson = path.join(metaDir, 'manifest-summary.json');
  if (fsSync.existsSync(manifestJson)) {
    manifestSummary = JSON.parse(await fs.readFile(manifestJson, 'utf8'));
  }
  const nativeJson = path.join(metaDir, 'native-report.json');
  if (fsSync.existsSync(nativeJson)) {
    nativeReport = JSON.parse(await fs.readFile(nativeJson, 'utf8'));
  }
  const desktopJson = path.join(metaDir, 'desktop-report.json');
  if (fsSync.existsSync(desktopJson)) {
    desktopReport = JSON.parse(await fs.readFile(desktopJson, 'utf8'));
  }
  const symJson = path.join(metaDir, 'symbol-table.json');
  if (fsSync.existsSync(symJson)) {
    try {
      const parsed = JSON.parse(await fs.readFile(symJson, 'utf8')) as {
        languages?: string[];
        filesParsed?: number;
        stats?: unknown;
      };
      symbolTableSummary = {
        languages: parsed.languages ?? [],
        filesParsed: parsed.filesParsed ?? 0,
        stats: parsed.stats,
      };
    } catch {
      // Ignore malformed symbol table
    }
  }

  return { manifestSummary, nativeReport, desktopReport, symbolTableSummary };
}
