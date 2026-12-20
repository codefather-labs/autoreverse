import fs from 'node:fs/promises';
import path from 'node:path';

export interface AsarFileNode {
  size?: number;
  offset?: string;
  unpacked?: boolean;
  executable?: boolean;
  link?: string;
  integrity?: {
    algorithm: string;
    hash: string;
    blockSize?: number;
    blocks?: string[];
  };
  files?: Record<string, AsarFileNode>;
}

export interface AsarHeader {
  files: Record<string, AsarFileNode>;
}

export interface AsarEntryInfo {
  relativePath: string;
  size: number;
  offset?: number;
  unpacked: boolean;
  executable: boolean;
  link?: string;
  isDirectory: boolean;
}

export interface AsarInspectionResult {
  asarPath: string;
  fileSizeBytes: number;
  headerSize: number;
  dataOffset: number;
  totalFiles: number;
  totalDirectories: number;
  unpackedFiles: number;
  jsFilesCount: number;
  tsFilesCount: number;
  packageJson?: {
    name?: string;
    version?: string;
    main?: string;
    description?: string;
  };
  entries: AsarEntryInfo[];
}

export interface AsarExtractResult {
  asarPath: string;
  outputDir: string;
  extractedFiles: string[];
  skippedUnpackedFiles: string[];
  skippedSymlinks: string[];
  totalBytesExtracted: number;
}

export interface AsarPackInputEntry {
  relativePath: string;
  content: Buffer | string;
  executable?: boolean;
}

/**
 * Validates that a target relative path resolves strictly inside `rootDir`
 * with zero path traversal (`..`), absolute paths, drive prefixes, or null bytes.
 */
export function assertSafeExtractPath(rootDir: string, relativeEntryPath: string): string {
  if (!relativeEntryPath || relativeEntryPath.includes('\0')) {
    throw new Error(`Unsafe archive entry path (empty or null byte): ${JSON.stringify(relativeEntryPath)}`);
  }

  const normalizedPosix = relativeEntryPath.replace(/\\/g, '/');
  if (
    normalizedPosix.startsWith('/') ||
    /^[A-Za-z]:/.test(normalizedPosix)
  ) {
    throw new Error(`Unsafe archive entry path (absolute path rejected): ${relativeEntryPath}`);
  }

  const segments = normalizedPosix.split('/');
  for (const seg of segments) {
    if (seg === '..') {
      throw new Error(`Unsafe archive entry path (path traversal rejected): ${relativeEntryPath}`);
    }
  }

  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(resolvedRoot, ...segments.filter((s) => s.length > 0 && s !== '.'));
  const rel = path.relative(resolvedRoot, resolvedTarget);

  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Unsafe archive entry path (escapes destination root): ${relativeEntryPath}`);
  }

  return resolvedTarget;
}

/**
 * Checks whether a buffer starts with a valid Chromium Pickle ASAR header prefix.
 */
export function isAsarBuffer(buf: Buffer): boolean {
  if (buf.length < 16) return false;
  const sizePicklePayloadSize = buf.readUInt32LE(0);
  if (sizePicklePayloadSize !== 4) return false;
  const headerPickleTotalSize = buf.readUInt32LE(4);
  const headerPayloadSize = buf.readUInt32LE(8);
  const headerStringLen = buf.readUInt32LE(12);

  if (headerPickleTotalSize < 8 || headerPayloadSize < 4) return false;
  if (headerPickleTotalSize > 256 * 1024 * 1024) return false;
  if (headerStringLen === 0 || headerStringLen > headerPayloadSize - 4) return false;
  if (16 + headerStringLen > buf.length) return false;

  // Quick JSON object check
  const firstByte = buf[16];
  return firstByte === 0x7b; // '{'
}

/**
 * Parses the Chromium Pickle header of an Electron `.asar` archive from a file handle or Buffer.
 */
export function parseAsarHeaderFromBuffer(buf: Buffer): {
  header: AsarHeader;
  headerSize: number;
  dataOffset: number;
} {
  if (buf.length < 16) {
    throw new Error('Invalid ASAR archive: file shorter than 16-byte Chromium Pickle header');
  }

  const sizePicklePayload = buf.readUInt32LE(0);
  if (sizePicklePayload !== 4) {
    throw new Error(`Invalid ASAR archive: unexpected size pickle payload length ${sizePicklePayload} (expected 4)`);
  }

  const headerPickleTotalSize = buf.readUInt32LE(4);
  const headerPayloadSize = buf.readUInt32LE(8);
  const headerStringLen = buf.readUInt32LE(12);

  const dataOffset = 8 + headerPickleTotalSize;
  if (
    headerPickleTotalSize < 8 ||
    headerPayloadSize < 4 ||
    headerStringLen === 0 ||
    headerStringLen > headerPayloadSize - 4 ||
    16 + headerStringLen > buf.length ||
    dataOffset > buf.length
  ) {
    throw new Error(
      `Invalid ASAR archive: corrupt header geometry (total=${headerPickleTotalSize}, payload=${headerPayloadSize}, strLen=${headerStringLen}, fileLen=${buf.length})`
    );
  }

  const rawJson = buf.subarray(16, 16 + headerStringLen).toString('utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(
      `Invalid ASAR archive: failed to parse JSON header: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (!parsed || typeof parsed !== 'object' || !('files' in parsed) || typeof (parsed as AsarHeader).files !== 'object') {
    throw new Error('Invalid ASAR archive: header JSON missing root "files" object');
  }

  return {
    header: parsed as AsarHeader,
    headerSize: headerPickleTotalSize,
    dataOffset,
  };
}

async function readAsarHeaderFromFile(asarPath: string): Promise<{
  header: AsarHeader;
  headerSize: number;
  dataOffset: number;
  fileSizeBytes: number;
}> {
  const fh = await fs.open(asarPath, 'r');
  try {
    const stat = await fh.stat();
    if (stat.size < 16) {
      throw new Error('Invalid ASAR archive: file shorter than 16 bytes');
    }
    const prefix = Buffer.alloc(16);
    await fh.read(prefix, 0, 16, 0);

    const sizePicklePayload = prefix.readUInt32LE(0);
    if (sizePicklePayload !== 4) {
      throw new Error(`Invalid ASAR archive: unexpected size pickle payload length ${sizePicklePayload}`);
    }
    const headerPickleTotalSize = prefix.readUInt32LE(4);
    const dataOffset = 8 + headerPickleTotalSize;
    if (headerPickleTotalSize < 8 || dataOffset > stat.size || headerPickleTotalSize > 256 * 1024 * 1024) {
      throw new Error(`Invalid ASAR archive: invalid header size ${headerPickleTotalSize} for file size ${stat.size}`);
    }

    const headerBuf = Buffer.alloc(dataOffset);
    await fh.read(headerBuf, 0, dataOffset, 0);
    const parsed = parseAsarHeaderFromBuffer(headerBuf);
    return { ...parsed, fileSizeBytes: stat.size };
  } finally {
    await fh.close();
  }
}

function flattenAsarTree(
  files: Record<string, AsarFileNode>,
  prefix: string,
  out: AsarEntryInfo[]
): void {
  for (const [name, node] of Object.entries(files)) {
    const relativePath = prefix ? `${prefix}/${name}` : name;
    if (node.files) {
      out.push({
        relativePath,
        size: 0,
        unpacked: Boolean(node.unpacked),
        executable: false,
        isDirectory: true,
      });
      flattenAsarTree(node.files, relativePath, out);
    } else {
      const parsedOffset = node.offset !== undefined ? Number(node.offset) : undefined;
      out.push({
        relativePath,
        size: node.size ?? 0,
        offset: Number.isFinite(parsedOffset) ? parsedOffset : undefined,
        unpacked: Boolean(node.unpacked),
        executable: Boolean(node.executable),
        link: node.link,
        isDirectory: false,
      });
    }
  }
}

/**
 * Inspects an `.asar` archive without extracting all files to disk.
 * Also reads embedded `package.json` metadata when present.
 */
export async function inspectAsar(asarPath: string): Promise<AsarInspectionResult> {
  const resolved = path.resolve(asarPath);
  const { header, headerSize, dataOffset, fileSizeBytes } = await readAsarHeaderFromFile(resolved);
  const entries: AsarEntryInfo[] = [];
  flattenAsarTree(header.files, '', entries);

  let totalFiles = 0;
  let totalDirectories = 0;
  let unpackedFiles = 0;
  let jsFilesCount = 0;
  let tsFilesCount = 0;
  let pkgEntry: AsarEntryInfo | undefined;

  for (const entry of entries) {
    if (entry.isDirectory) {
      totalDirectories += 1;
      continue;
    }
    totalFiles += 1;
    if (entry.unpacked) unpackedFiles += 1;
    const lower = entry.relativePath.toLowerCase();
    if (lower.endsWith('.js') || lower.endsWith('.cjs') || lower.endsWith('.mjs') || lower.endsWith('.jsx')) {
      jsFilesCount += 1;
    } else if (lower.endsWith('.ts') || lower.endsWith('.tsx')) {
      tsFilesCount += 1;
    }
    if (entry.relativePath === 'package.json' && !entry.unpacked && entry.offset !== undefined) {
      pkgEntry = entry;
    }
  }

  let packageJson: AsarInspectionResult['packageJson'];
  if (pkgEntry && pkgEntry.size > 0 && pkgEntry.size <= 1024 * 1024 && pkgEntry.offset !== undefined) {
    const start = dataOffset + pkgEntry.offset;
    if (start + pkgEntry.size <= fileSizeBytes) {
      const fh = await fs.open(resolved, 'r');
      try {
        const buf = Buffer.alloc(pkgEntry.size);
        await fh.read(buf, 0, pkgEntry.size, start);
        const parsed = JSON.parse(buf.toString('utf8')) as Record<string, unknown>;
        packageJson = {
          name: typeof parsed.name === 'string' ? parsed.name : undefined,
          version: typeof parsed.version === 'string' ? parsed.version : undefined,
          main: typeof parsed.main === 'string' ? parsed.main : undefined,
          description: typeof parsed.description === 'string' ? parsed.description : undefined,
        };
      } catch {
        // Non-fatal: ignore malformed package.json
      } finally {
        await fh.close();
      }
    }
  }

  return {
    asarPath: resolved,
    fileSizeBytes,
    headerSize,
    dataOffset,
    totalFiles,
    totalDirectories,
    unpackedFiles,
    jsFilesCount,
    tsFilesCount,
    packageJson,
    entries,
  };
}

/**
 * Extracts all packed files from an Electron `.asar` archive into `outputDir`,
 * strictly enforcing path containment (rejecting `..`, absolute paths, and symlink escapes).
 */
export async function extractAsar(
  asarPath: string,
  outputDir: string,
  options: { maxFiles?: number; maxTotalBytes?: number } = {}
): Promise<AsarExtractResult> {
  const resolvedAsar = path.resolve(asarPath);
  const resolvedOut = path.resolve(outputDir);
  const maxFiles = options.maxFiles ?? 50000;
  const maxTotalBytes = options.maxTotalBytes ?? 1024 * 1024 * 1024; // 1 GiB safety ceiling

  const { header, dataOffset, fileSizeBytes } = await readAsarHeaderFromFile(resolvedAsar);
  const entries: AsarEntryInfo[] = [];
  flattenAsarTree(header.files, '', entries);

  if (entries.length > maxFiles) {
    throw new Error(`ASAR archive exceeds safety limit of ${maxFiles} entries (found ${entries.length})`);
  }

  await fs.mkdir(resolvedOut, { recursive: true });

  const extractedFiles: string[] = [];
  const skippedUnpackedFiles: string[] = [];
  const skippedSymlinks: string[] = [];
  let totalBytesExtracted = 0;

  // Validate all paths before writing anything to disk
  const safeTargets = new Map<AsarEntryInfo, string>();
  for (const entry of entries) {
    const safeTarget = assertSafeExtractPath(resolvedOut, entry.relativePath);
    if (entry.link) {
      // Validate symlink target too; skip external links safely instead of creating symlinks outside root
      try {
        const parentDir = path.dirname(entry.relativePath);
        const combined = parentDir === '.' ? entry.link : `${parentDir}/${entry.link}`;
        assertSafeExtractPath(resolvedOut, combined);
      } catch {
        throw new Error(`Unsafe ASAR symlink target rejected: ${entry.relativePath} -> ${entry.link}`);
      }
    }
    safeTargets.set(entry, safeTarget);
  }

  const fh = await fs.open(resolvedAsar, 'r');
  try {
    for (const entry of entries) {
      const targetPath = safeTargets.get(entry)!;
      if (entry.isDirectory) {
        await fs.mkdir(targetPath, { recursive: true });
        continue;
      }
      if (entry.link) {
        skippedSymlinks.push(entry.relativePath);
        continue;
      }
      if (entry.unpacked) {
        // Attempt to copy from sibling `app.asar.unpacked` if present
        const unpackedSource = path.join(`${resolvedAsar}.unpacked`, entry.relativePath);
        try {
          const stat = await fs.stat(unpackedSource);
          if (stat.isFile()) {
            await fs.mkdir(path.dirname(targetPath), { recursive: true });
            await fs.copyFile(unpackedSource, targetPath);
            extractedFiles.push(entry.relativePath);
            totalBytesExtracted += stat.size;
            continue;
          }
        } catch {
          // Sibling unpacked file not present
        }
        skippedUnpackedFiles.push(entry.relativePath);
        continue;
      }

      if (entry.offset === undefined || entry.offset < 0 || entry.size < 0) {
        throw new Error(`Invalid ASAR file entry offset/size for ${entry.relativePath}`);
      }

      const start = dataOffset + entry.offset;
      if (start + entry.size > fileSizeBytes) {
        throw new Error(
          `ASAR entry out of bounds: ${entry.relativePath} (${start}+${entry.size} > ${fileSizeBytes})`
        );
      }

      totalBytesExtracted += entry.size;
      if (totalBytesExtracted > maxTotalBytes) {
        throw new Error(`ASAR extraction exceeded maxTotalBytes limit (${maxTotalBytes})`);
      }

      await fs.mkdir(path.dirname(targetPath), { recursive: true });
      const buf = Buffer.alloc(entry.size);
      if (entry.size > 0) {
        await fh.read(buf, 0, entry.size, start);
      }
      await fs.writeFile(targetPath, buf);
      if (entry.executable) {
        await fs.chmod(targetPath, 0o755);
      }
      extractedFiles.push(entry.relativePath);
    }
  } finally {
    await fh.close();
  }

  return {
    asarPath: resolvedAsar,
    outputDir: resolvedOut,
    extractedFiles,
    skippedUnpackedFiles,
    skippedSymlinks,
    totalBytesExtracted,
  };
}

/**
 * Pure-TypeScript ASAR builder producing spec-compliant Chromium Pickle `.asar` archives.
 * Used by unit/integration tests and the synthetic desktop test corpus.
 */
export function buildAsarBuffer(
  entries: AsarPackInputEntry[],
  options: { allowUnsafePathsForTest?: boolean } = {}
): Buffer {
  const rootFiles: Record<string, AsarFileNode> = {};
  const chunks: Buffer[] = [];
  let currentOffset = 0;

  for (const entry of entries) {
    const normalized = entry.relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
    const parts = normalized.split('/').filter((p) => p.length > 0);
    if (parts.length === 0) continue;

    if (!options.allowUnsafePathsForTest) {
      assertSafeExtractPath('/asar-root', entry.relativePath);
    }

    let cursor = rootFiles;
    for (let i = 0; i < parts.length - 1; i++) {
      const dir = parts[i];
      if (!cursor[dir]) {
        cursor[dir] = { files: {} };
      }
      cursor = cursor[dir].files!;
    }

    const fileName = parts[parts.length - 1];
    const data = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content, 'utf8');
    cursor[fileName] = {
      size: data.length,
      offset: String(currentOffset),
      ...(entry.executable ? { executable: true } : {}),
    };
    chunks.push(data);
    currentOffset += data.length;
  }

  const headerJsonBuf = Buffer.from(JSON.stringify({ files: rootFiles }), 'utf8');
  const alignedPayloadSize = Math.ceil((4 + headerJsonBuf.length) / 4) * 4;
  const headerPickleTotalSize = 4 + alignedPayloadSize;

  const headerBuf = Buffer.alloc(8 + headerPickleTotalSize, 0);
  // Size pickle: payload size = 4, value = headerPickleTotalSize
  headerBuf.writeUInt32LE(4, 0);
  headerBuf.writeUInt32LE(headerPickleTotalSize, 4);
  // Header pickle: payload size = alignedPayloadSize, string length = headerJsonBuf.length
  headerBuf.writeUInt32LE(alignedPayloadSize, 8);
  headerBuf.writeUInt32LE(headerJsonBuf.length, 12);
  headerJsonBuf.copy(headerBuf, 16);

  return Buffer.concat([headerBuf, ...chunks]);
}
