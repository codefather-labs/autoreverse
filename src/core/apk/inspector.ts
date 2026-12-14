import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import AdmZip from 'adm-zip';
import { emitPipelineCallback } from '../debug/callback-client.js';

const execFileAsync = promisify(execFile);

export interface NativeLibEntry {
  abi: string;
  name: string;
  entryPath: string;
  compressedSize: number;
  uncompressedSize: number;
}

export interface DetectedLibraryVersion {
  groupId: string;
  artifactId: string;
  version: string;
  sourceFile: string;
}

export interface AaptBadgingMetadata {
  packageName?: string;
  versionCode?: string;
  versionName?: string;
  compileSdkVersion?: string;
  minSdkVersion?: string;
  targetSdkVersion?: string;
  applicationLabel?: string;
  launchableActivity?: string;
  permissions: string[];
}

export interface ApkInspectionReport {
  apkPath: string;
  fileName: string;
  apkSizeBytes: number;
  uncompressedSizeBytes: number;
  sha256: string;
  totalFiles: number;
  hasAndroidManifest: boolean;
  hasResourcesArsc: boolean;
  dexFiles: string[];
  isMultiDex: boolean;
  nativeLibs: NativeLibEntry[];
  abis: string[];
  hasNativeLibs: boolean;
  assets: string[];
  resourceFilesCount: number;
  signingFiles: string[];
  hasKotlinHints: boolean;
  kotlinModules: string[];
  detectedLibraries: DetectedLibraryVersion[];
  badging?: AaptBadgingMetadata;
}

export interface InspectApkOptions {
  aapt2Path?: string;
  callbackUrl?: string;
}

/**
 * Parses `META-INF/*.version` entry names like:
 * - `META-INF/androidx.core_core.version` -> groupId: `androidx.core`, artifactId: `core`
 * - `META-INF/com.google.android.material_material.version` -> groupId: `com.google.android.material`, artifactId: `material`
 * - `META-INF/kotlinx_coroutines_core.version` -> best-effort coordinate
 */
export function parseMetaInfVersionEntry(
  entryName: string,
  content: string
): DetectedLibraryVersion | null {
  const version = content.trim().split(/\r?\n/)[0]?.trim();
  if (!version) return null;

  const base = path.posix.basename(entryName, '.version');
  if (!base) return null;

  const underscoreIdx = base.indexOf('_');
  if (underscoreIdx > 0 && base.slice(0, underscoreIdx).includes('.')) {
    return {
      groupId: base.slice(0, underscoreIdx),
      artifactId: base.slice(underscoreIdx + 1),
      version,
      sourceFile: entryName,
    };
  }

  if (base.startsWith('kotlin-') || base.startsWith('kotlinx-')) {
    return {
      groupId: 'org.jetbrains.kotlin',
      artifactId: base,
      version,
      sourceFile: entryName,
    };
  }

  return {
    groupId: base,
    artifactId: base,
    version,
    sourceFile: entryName,
  };
}

export function parseAapt2Badging(output: string): AaptBadgingMetadata {
  const metadata: AaptBadgingMetadata = {
    permissions: [],
  };

  const pkgMatch = output.match(/package:\s+name='([^']+)'/);
  if (pkgMatch) metadata.packageName = pkgMatch[1];

  const verCodeMatch = output.match(/versionCode='([^']+)'/);
  if (verCodeMatch) metadata.versionCode = verCodeMatch[1];

  const verNameMatch = output.match(/versionName='([^']+)'/);
  if (verNameMatch) metadata.versionName = verNameMatch[1];

  const compileSdkMatch = output.match(/compileSdkVersion='([^']+)'/);
  if (compileSdkMatch) metadata.compileSdkVersion = compileSdkMatch[1];

  const minSdkMatch = output.match(/sdkVersion:'([^']+)'/);
  if (minSdkMatch) metadata.minSdkVersion = minSdkMatch[1];

  const targetSdkMatch = output.match(/targetSdkVersion:'([^']+)'/);
  if (targetSdkMatch) metadata.targetSdkVersion = targetSdkMatch[1];

  const labelMatch = output.match(/application-label:'([^']+)'/);
  if (labelMatch) metadata.applicationLabel = labelMatch[1];

  const launchMatch = output.match(/launchable-activity:\s+name='([^']+)'/);
  if (launchMatch) metadata.launchableActivity = launchMatch[1];

  for (const match of output.matchAll(/uses-permission:\s+name='([^']+)'/g)) {
    if (!metadata.permissions.includes(match[1])) {
      metadata.permissions.push(match[1]);
    }
  }

  return metadata;
}

async function hashFileSha256(filePath: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = fsSync.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

export async function inspectApk(
  apkPath: string,
  options: InspectApkOptions = {}
): Promise<ApkInspectionReport> {
  const resolvedPath = path.resolve(apkPath);
  const [stat, sha256] = await Promise.all([fs.stat(resolvedPath), hashFileSha256(resolvedPath)]);

  const zip = new AdmZip(resolvedPath);
  const entries = zip.getEntries();

  const dexFiles: string[] = [];
  const nativeLibs: NativeLibEntry[] = [];
  const abiSet = new Set<string>();
  const assets: string[] = [];
  const signingFiles: string[] = [];
  const kotlinModules: string[] = [];
  const detectedLibraries: DetectedLibraryVersion[] = [];

  let hasAndroidManifest = false;
  let hasResourcesArsc = false;
  let hasKotlinHints = false;
  let resourceFilesCount = 0;
  let uncompressedSizeBytes = 0;
  let totalFiles = 0;

  for (const entry of entries) {
    if (entry.isDirectory) continue;
    totalFiles++;
    const name = entry.entryName.replace(/\\/g, '/');
    uncompressedSizeBytes += entry.header.size;

    if (name === 'AndroidManifest.xml') {
      hasAndroidManifest = true;
    } else if (name === 'resources.arsc') {
      hasResourcesArsc = true;
    } else if (/^classes\d*\.dex$/.test(name)) {
      dexFiles.push(name);
    } else if (name.startsWith('lib/') && name.endsWith('.so')) {
      const parts = name.split('/');
      if (parts.length >= 3) {
        const abi = parts[1];
        const libName = parts.slice(2).join('/');
        abiSet.add(abi);
        nativeLibs.push({
          abi,
          name: libName,
          entryPath: name,
          compressedSize: entry.header.compressedSize,
          uncompressedSize: entry.header.size,
        });
      }
    } else if (name.startsWith('assets/')) {
      assets.push(name.slice('assets/'.length));
    } else if (name.startsWith('res/')) {
      resourceFilesCount++;
    } else if (name.startsWith('META-INF/')) {
      if (/\.(RSA|DSA|EC|SF)$/i.test(name) || name === 'META-INF/MANIFEST.MF') {
        signingFiles.push(name);
      } else if (name.endsWith('.version')) {
        const content = entry.getData().toString('utf8');
        const parsed = parseMetaInfVersionEntry(name, content);
        if (parsed) detectedLibraries.push(parsed);
      } else if (name.endsWith('.kotlin_module')) {
        hasKotlinHints = true;
        kotlinModules.push(name);
      }
    } else if (name.startsWith('kotlin/')) {
      hasKotlinHints = true;
    }
  }

  dexFiles.sort();
  assets.sort();
  signingFiles.sort();
  kotlinModules.sort();
  detectedLibraries.sort((a, b) =>
    `${a.groupId}:${a.artifactId}`.localeCompare(`${b.groupId}:${b.artifactId}`)
  );

  let badging: AaptBadgingMetadata | undefined;
  if (options.aapt2Path) {
    try {
      const { stdout } = await execFileAsync(options.aapt2Path, ['dump', 'badging', resolvedPath], {
        timeout: 15000,
      });
      badging = parseAapt2Badging(stdout);
    } catch {
      // Non-fatal: minimal fixture APKs may not have compiled binary AndroidManifest.xml
    }
  }

  const report: ApkInspectionReport = {
    apkPath: resolvedPath,
    fileName: path.basename(resolvedPath),
    apkSizeBytes: stat.size,
    uncompressedSizeBytes,
    sha256,
    totalFiles,
    hasAndroidManifest,
    hasResourcesArsc,
    dexFiles,
    isMultiDex: dexFiles.length > 1,
    nativeLibs,
    abis: Array.from(abiSet).sort(),
    hasNativeLibs: nativeLibs.length > 0,
    assets,
    resourceFilesCount,
    signingFiles,
    hasKotlinHints,
    kotlinModules,
    detectedLibraries,
    badging,
  };

  await emitPipelineCallback(
    'pipeline:inspect',
    {
      stage: 'inspect',
      fileName: report.fileName,
      packageName: report.badging?.packageName,
      dexCount: report.dexFiles.length,
      nativeLibsCount: report.nativeLibs.length,
      librariesDetected: report.detectedLibraries.length,
    },
    { callbackUrl: options.callbackUrl }
  );

  return report;
}
