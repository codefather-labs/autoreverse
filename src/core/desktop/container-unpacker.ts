import fs from 'node:fs/promises';
import path from 'node:path';
import AdmZip from 'adm-zip';
import {
  defaultCommandRunner,
  type CommandRunner,
} from '../benchmark/apk-builder.js';
import {
  assertSafeExtractPath,
  extractAsar,
  type AsarExtractResult,
} from './asar-unpacker.js';
import {
  inspectDesktopTarget,
  isArArchiveBuffer,
  isElfBuffer,
  isMachOBuffer,
  isPeBuffer,
  parseElfBuffer,
  parseMachOBuffer,
  parsePeBuffer,
  type DesktopInspectionReport,
  type TargetFormat,
  type TargetPlatform,
} from './inspector.js';

export interface DiscoveredNativeBinary {
  filePath: string;
  fileName: string;
  platform: TargetPlatform;
  format: TargetFormat;
  architectures: string[];
  isDotNet: boolean;
  sizeBytes: number;
}

export interface ContainerUnpackResult {
  inspection: DesktopInspectionReport;
  unpackedRootDir: string;
  electronSourceDir?: string;
  nativeBinaries: DiscoveredNativeBinary[];
  asarExtractions: AsarExtractResult[];
  infoPlistPath?: string;
  extractedFilesCount: number;
  warnings: string[];
}

export interface UnpackContainerOptions {
  inspection?: DesktopInspectionReport;
  runner?: CommandRunner;
  tarPath?: string;
  maxFiles?: number;
  maxTotalBytes?: number;
}

/**
 * Safely extracts a ZIP archive (including macOS `.app.zip` bundles) into `outputDir`,
 * rejecting any entry containing `..`, absolute paths, or null bytes before writing.
 */
export async function extractZipSafely(
  zipPath: string,
  outputDir: string,
  options: { maxFiles?: number; maxTotalBytes?: number } = {}
): Promise<string[]> {
  const maxFiles = options.maxFiles ?? 50000;
  const maxTotalBytes = options.maxTotalBytes ?? 1024 * 1024 * 1024;
  const resolvedOut = path.resolve(outputDir);
  const zip = new AdmZip(path.resolve(zipPath));
  const entries = zip.getEntries();

  if (entries.length > maxFiles) {
    throw new Error(`ZIP archive exceeds safety limit of ${maxFiles} entries (found ${entries.length})`);
  }

  // Pass 1: validate every entry path (both raw header name and normalized name) before touching disk
  const validated: Array<{ entry: AdmZip.IZipEntry; targetPath: string }> = [];
  for (const entry of entries) {
    const rawName = entry.rawEntryName ? entry.rawEntryName.toString('utf8').replace(/\/+$/, '') : '';
    const cleanName = entry.entryName.replace(/\/+$/, '');
    if (rawName) {
      assertSafeExtractPath(resolvedOut, rawName);
    }
    if (!cleanName) continue;
    const targetPath = assertSafeExtractPath(resolvedOut, cleanName);
    validated.push({ entry, targetPath });
  }

  await fs.mkdir(resolvedOut, { recursive: true });
  const extractedFiles: string[] = [];
  let totalBytes = 0;

  for (const { entry, targetPath } of validated) {
    if (entry.isDirectory) {
      await fs.mkdir(targetPath, { recursive: true });
      continue;
    }
    const data = entry.getData();
    totalBytes += data.length;
    if (totalBytes > maxTotalBytes) {
      throw new Error(`ZIP extraction exceeded maxTotalBytes limit (${maxTotalBytes})`);
    }
    await fs.mkdir(path.dirname(targetPath), { recursive: true });
    await fs.writeFile(targetPath, data);
    extractedFiles.push(entry.entryName);
  }

  return extractedFiles;
}

/**
 * Pure-TypeScript `ar` archive reader used for `.deb` packages.
 * Returns named raw member buffers (e.g. `debian-binary`, `control.tar.xz`, `data.tar.gz`).
 */
export function extractArMembers(buf: Buffer): Array<{ name: string; data: Buffer }> {
  if (!isArArchiveBuffer(buf)) {
    throw new Error('Buffer is not a valid ar archive');
  }
  const members: Array<{ name: string; data: Buffer }> = [];
  let cursor = 8;
  while (cursor + 60 <= buf.length) {
    const rawName = buf.subarray(cursor, cursor + 16).toString('ascii').trim().replace(/\/$/, '');
    const sizeStr = buf.subarray(cursor + 48, cursor + 58).toString('ascii').trim();
    const size = parseInt(sizeStr, 10);
    if (!Number.isFinite(size) || size < 0 || cursor + 60 + size > buf.length) {
      break;
    }
    const data = buf.subarray(cursor + 60, cursor + 60 + size);
    if (rawName) {
      members.push({ name: rawName, data });
    }
    cursor += 60 + size + (size % 2);
  }
  return members;
}

/**
 * Safely unpacks a `.deb` archive into `outputDir`:
 * extracts `control.tar.*` into `outputDir/DEBIAN` and `data.tar.*` into `outputDir/data`,
 * checking every tar entry path for traversal before extracting.
 */
export async function unpackDebArchive(
  debPath: string,
  outputDir: string,
  options: { runner?: CommandRunner; tarPath?: string } = {}
): Promise<{ dataDir: string; controlDir: string; extractedFiles: string[]; warnings: string[] }> {
  const runner = options.runner ?? defaultCommandRunner;
  const tarCmd = options.tarPath ?? 'tar';
  const resolvedOut = path.resolve(outputDir);
  const raw = await fs.readFile(path.resolve(debPath));
  const members = extractArMembers(raw);

  const tmpTarDir = path.join(resolvedOut, '.ar-members');
  const dataDir = path.join(resolvedOut, 'data');
  const controlDir = path.join(resolvedOut, 'DEBIAN');
  await fs.mkdir(tmpTarDir, { recursive: true });
  await fs.mkdir(dataDir, { recursive: true });
  await fs.mkdir(controlDir, { recursive: true });

  const extractedFiles: string[] = [];
  const warnings: string[] = [];

  async function safeExtractTar(memberName: string, memberData: Buffer, dest: string): Promise<void> {
    const safeMemberName = path.basename(memberName);
    const tarFilePath = path.join(tmpTarDir, safeMemberName);
    await fs.writeFile(tarFilePath, memberData);

    // Inspect entries first to reject path traversal
    const listRes = await runner(tarCmd, ['-tf', tarFilePath], { timeoutMs: 30000 });
    const tarEntries = listRes.stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && l !== '.' && l !== './');

    for (const entry of tarEntries) {
      const cleaned = entry.replace(/^\.\//, '');
      if (cleaned) {
        assertSafeExtractPath(dest, cleaned);
      }
    }

    await runner(tarCmd, ['-xf', tarFilePath, '-C', dest, '--no-same-owner'], { timeoutMs: 60000 });
    extractedFiles.push(...tarEntries.map((e) => e.replace(/^\.\//, '')));
  }

  const controlMember = members.find((m) => m.name.startsWith('control.tar'));
  const dataMember = members.find((m) => m.name.startsWith('data.tar'));

  if (controlMember) {
    try {
      await safeExtractTar(controlMember.name, controlMember.data, controlDir);
    } catch (err) {
      warnings.push(`Failed to extract ${controlMember.name}: ${err instanceof Error ? err.message : String(err)}`);
    }
  } else {
    warnings.push('No control.tar.* member found in .deb archive');
  }

  if (dataMember) {
    await safeExtractTar(dataMember.name, dataMember.data, dataDir);
  } else {
    warnings.push('No data.tar.* member found in .deb archive');
  }

  await fs.rm(tmpTarDir, { recursive: true, force: true });
  return { dataDir, controlDir, extractedFiles, warnings };
}

async function classifyBinaryFile(filePath: string): Promise<DiscoveredNativeBinary | null> {
  try {
    const stat = await fs.stat(filePath);
    if (!stat.isFile() || stat.size < 28) return null;
    const readSize = Math.min(stat.size, 8 * 1024 * 1024);
    const fh = await fs.open(filePath, 'r');
    const buf = Buffer.alloc(readSize);
    try {
      await fh.read(buf, 0, readSize, 0);
    } finally {
      await fh.close();
    }

    const fileName = path.basename(filePath);
    const lower = fileName.toLowerCase();

    if (isPeBuffer(buf)) {
      const pe = parsePeBuffer(buf);
      return {
        filePath,
        fileName,
        platform: 'windows',
        format: pe.isDotNet ? 'dotnet-pe' : pe.isDll ? 'pe-dll' : 'pe-exe',
        architectures: [pe.architecture],
        isDotNet: pe.isDotNet,
        sizeBytes: stat.size,
      };
    }
    if (isMachOBuffer(buf)) {
      const macho = parseMachOBuffer(buf);
      const isDylib = lower.endsWith('.dylib') || macho.slices.some((s) => s.fileType === 'MH_DYLIB');
      return {
        filePath,
        fileName,
        platform: 'macos',
        format: macho.isUniversalFat ? 'macho-fat' : isDylib ? 'macos-dylib' : 'macho',
        architectures: macho.architectures,
        isDotNet: false,
        sizeBytes: stat.size,
      };
    }
    if (isElfBuffer(buf)) {
      const elf = parseElfBuffer(buf, fileName);
      const isSo = lower.endsWith('.so') || /\.so\.\d+/.test(lower);
      return {
        filePath,
        fileName,
        platform: 'linux',
        format: elf.isAppImage ? 'appimage' : isSo ? 'elf-so' : 'elf-exe',
        architectures: [elf.architecture],
        isDotNet: false,
        sizeBytes: stat.size,
      };
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Recursively discovers native executables/libraries, embedded `.asar` archives,
 * and macOS `Contents/Info.plist` inside a directory tree.
 */
export async function scanDirectoryForDesktopAssets(
  rootDir: string,
  maxDepth = 6
): Promise<{
  nativeBinaries: DiscoveredNativeBinary[];
  asarPaths: string[];
  infoPlistPath?: string;
}> {
  const nativeBinaries: DiscoveredNativeBinary[] = [];
  const asarPaths: string[] = [];
  let infoPlistPath: string | undefined;

  async function walk(current: string, depth: number): Promise<void> {
    if (depth > maxDepth || nativeBinaries.length > 100) return;
    let entries;
    try {
      entries = await fs.readdir(current, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '__MACOSX') continue;
        await walk(full, depth + 1);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (lower.endsWith('.asar')) {
          asarPaths.push(full);
          continue;
        }
        if (entry.name === 'Info.plist' && path.basename(current) === 'Contents' && !infoPlistPath) {
          infoPlistPath = full;
          continue;
        }
        if (
          lower.endsWith('.exe') ||
          lower.endsWith('.dll') ||
          lower.endsWith('.so') ||
          /\.so\.\d+/.test(lower) ||
          lower.endsWith('.dylib') ||
          lower.endsWith('.appimage') ||
          !entry.name.includes('.')
        ) {
          const classified = await classifyBinaryFile(full);
          if (classified) {
            nativeBinaries.push(classified);
          }
        }
      }
    }
  }

  await walk(path.resolve(rootDir), 0);
  return { nativeBinaries, asarPaths, infoPlistPath };
}

/**
 * Unified safe desktop container unpacker.
 * Handles `.asar`, `.zip`/`.app.zip`, `.deb`, `.app` bundles, app folders, and standalone native binaries.
 * Never executes untrusted target binaries (e.g. AppImages are analyzed statically).
 */
export async function unpackDesktopContainer(
  targetPath: string,
  outputDir: string,
  options: UnpackContainerOptions = {}
): Promise<ContainerUnpackResult> {
  const resolvedTarget = path.resolve(targetPath);
  const resolvedOut = path.resolve(outputDir);
  await fs.mkdir(resolvedOut, { recursive: true });

  const inspection = options.inspection ?? (await inspectDesktopTarget(resolvedTarget));
  const warnings: string[] = [...inspection.warnings];
  const asarExtractions: AsarExtractResult[] = [];
  let nativeBinaries: DiscoveredNativeBinary[] = [];
  let electronSourceDir: string | undefined;
  let infoPlistPath: string | undefined;
  let unpackedRootDir = resolvedOut;
  let extractedFilesCount = 0;

  if (inspection.format === 'asar') {
    electronSourceDir = path.join(resolvedOut, 'electron-src');
    const res = await extractAsar(resolvedTarget, electronSourceDir, {
      maxFiles: options.maxFiles,
      maxTotalBytes: options.maxTotalBytes,
    });
    asarExtractions.push(res);
    extractedFilesCount += res.extractedFiles.length;
  } else if (inspection.format === 'deb') {
    unpackedRootDir = path.join(resolvedOut, 'unpacked');
    const debRes = await unpackDebArchive(resolvedTarget, unpackedRootDir, {
      runner: options.runner,
      tarPath: options.tarPath,
    });
    warnings.push(...debRes.warnings);
    extractedFilesCount += debRes.extractedFiles.length;

    const scanned = await scanDirectoryForDesktopAssets(debRes.dataDir);
    nativeBinaries = scanned.nativeBinaries;
    infoPlistPath = scanned.infoPlistPath;

    if (scanned.asarPaths.length > 0) {
      electronSourceDir = path.join(resolvedOut, 'electron-src');
      for (let i = 0; i < scanned.asarPaths.length; i++) {
        const dest = i === 0 ? electronSourceDir : path.join(electronSourceDir, `asar-${i}`);
        const res = await extractAsar(scanned.asarPaths[i], dest, {
          maxFiles: options.maxFiles,
          maxTotalBytes: options.maxTotalBytes,
        });
        asarExtractions.push(res);
        extractedFilesCount += res.extractedFiles.length;
      }
    }
  } else if (
    !inspection.isDirectory &&
    (inspection.format === 'zip-bundle' || inspection.format === 'macos-app')
  ) {
    unpackedRootDir = path.join(resolvedOut, 'unpacked');
    const zipFiles = await extractZipSafely(resolvedTarget, unpackedRootDir, {
      maxFiles: options.maxFiles,
      maxTotalBytes: options.maxTotalBytes,
    });
    extractedFilesCount += zipFiles.length;

    const scanned = await scanDirectoryForDesktopAssets(unpackedRootDir);
    nativeBinaries = scanned.nativeBinaries;
    infoPlistPath = scanned.infoPlistPath;

    if (scanned.asarPaths.length > 0) {
      electronSourceDir = path.join(resolvedOut, 'electron-src');
      for (let i = 0; i < scanned.asarPaths.length; i++) {
        const dest = i === 0 ? electronSourceDir : path.join(electronSourceDir, `asar-${i}`);
        const res = await extractAsar(scanned.asarPaths[i], dest, {
          maxFiles: options.maxFiles,
          maxTotalBytes: options.maxTotalBytes,
        });
        asarExtractions.push(res);
        extractedFilesCount += res.extractedFiles.length;
      }
    }
  } else if (inspection.isDirectory) {
    unpackedRootDir = resolvedTarget;
    const scanned = await scanDirectoryForDesktopAssets(resolvedTarget);
    nativeBinaries = scanned.nativeBinaries;
    infoPlistPath = scanned.infoPlistPath;

    if (scanned.asarPaths.length > 0) {
      electronSourceDir = path.join(resolvedOut, 'electron-src');
      for (let i = 0; i < scanned.asarPaths.length; i++) {
        const dest = i === 0 ? electronSourceDir : path.join(electronSourceDir, `asar-${i}`);
        const res = await extractAsar(scanned.asarPaths[i], dest, {
          maxFiles: options.maxFiles,
          maxTotalBytes: options.maxTotalBytes,
        });
        asarExtractions.push(res);
        extractedFilesCount += res.extractedFiles.length;
      }
    }
  } else {
    // Direct standalone binary (ELF, PE, .NET PE, Mach-O, Universal Fat, AppImage)
    const classified = await classifyBinaryFile(resolvedTarget);
    if (classified) {
      nativeBinaries = [classified];
    }
  }

  return {
    inspection,
    unpackedRootDir,
    electronSourceDir,
    nativeBinaries,
    asarExtractions,
    infoPlistPath,
    extractedFilesCount,
    warnings,
  };
}
