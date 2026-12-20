import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { XMLParser } from 'fast-xml-parser';
import type { DetectedLibraryVersion } from '../apk/inspector.js';
import { collectFilesRecursive } from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { CommandCancelledError } from '../process/streaming-runner.js';
import { WorkspaceIndexDb } from '../storage/sqlite-store.js';
import { categorizeWorkspaceFile, detectEditorLanguage } from '../workspace/project-explorer.js';

export interface ResourceSymbol {
  id: number;
  hexId: string;
  type: string;
  name: string;
}

export interface ManifestSummary {
  packageName: string;
  versionCode: string;
  versionName: string;
  minSdkVersion: string;
  targetSdkVersion: string;
  compileSdkVersion: string;
  permissions: string[];
  activities: string[];
  services: string[];
  receivers: string[];
  providers: string[];
}

export interface KotlinClassMetadata {
  filePath: string;
  className: string;
  kind: number;
  kindLabel: string;
  metadataVersion: string;
}

export interface ReconstructOptions {
  outputDir: string;
  publicXmlPath?: string;
  detectedLibraries?: DetectedLibraryVersion[];
  signal?: AbortSignal;
  callbackUrl?: string;
  onLog?: (line: string) => void;
  onSubProgress?: (ratio: number, detail: string) => void;
}

export interface ReconstructResult {
  manifestSummary: ManifestSummary;
  resourceSymbolsLoaded: number;
  resourceReferencesRestored: number;
  javaFilesProcessed: number;
  generatedFilesRemoved: string[];
  kotlinClasses: KotlinClassMetadata[];
  gradleFilesGenerated: string[];
}

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  allowBooleanAttributes: true,
});

function toArray<T>(val: T | T[] | undefined): T[] {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

export function parsePublicXml(xmlContent: string): Map<number, ResourceSymbol> {
  const map = new Map<number, ResourceSymbol>();
  const regex = /<public\s+[^>]*>/g;
  for (const tagMatch of xmlContent.matchAll(regex)) {
    const tag = tagMatch[0];
    const type = tag.match(/\btype="([^"]+)"/)?.[1];
    const name = tag.match(/\bname="([^"]+)"/)?.[1];
    const idStr = tag.match(/\bid="(0x[0-9a-fA-F]+)"/)?.[1];
    if (!type || !name || !idStr) continue;
    const id = Number.parseInt(idStr, 16);
    if (!Number.isNaN(id)) {
      map.set(id, { id, hexId: idStr.toLowerCase(), type, name });
    }
  }
  return map;
}

export function parseApktoolYmlSdkInfo(ymlContent: string): {
  minSdkVersion?: string;
  targetSdkVersion?: string;
  versionCode?: string;
  versionName?: string;
} {
  const minSdkVersion = ymlContent.match(/minSdkVersion:\s*['"]?(\d+)['"]?/)?.[1];
  const targetSdkVersion = ymlContent.match(/targetSdkVersion:\s*['"]?(\d+)['"]?/)?.[1];
  const versionCode = ymlContent.match(/versionCode:\s*['"]?(\d+)['"]?/)?.[1];
  const versionName = ymlContent.match(/versionName:\s*['"]?([^'"\r\n]+)['"]?/)?.[1]?.trim();
  return { minSdkVersion, targetSdkVersion, versionCode, versionName };
}

export function parseManifestSummary(
  manifestXml: string,
  apktoolYml?: string
): ManifestSummary {
  const parsed = xmlParser.parse(manifestXml) as Record<string, any>;
  const manifest = parsed.manifest ?? {};
  const app = manifest.application ?? {};
  const usesSdk = manifest['uses-sdk'] ?? {};
  const ymlInfo = apktoolYml ? parseApktoolYmlSdkInfo(apktoolYml) : {};

  const permissions = toArray(manifest['uses-permission'])
    .map((p: any) => p?.['@_android:name'])
    .filter((n: unknown): n is string => typeof n === 'string');

  const extractNames = (nodes: any): string[] =>
    toArray(nodes)
      .map((n: any) => n?.['@_android:name'])
      .filter((v: unknown): v is string => typeof v === 'string');

  return {
    packageName: String(manifest['@_package'] || 'com.example.reversed'),
    versionCode: String(manifest['@_android:versionCode'] || ymlInfo.versionCode || '1'),
    versionName: String(manifest['@_android:versionName'] || ymlInfo.versionName || '1.0.0'),
    minSdkVersion: String(usesSdk['@_android:minSdkVersion'] || ymlInfo.minSdkVersion || '24'),
    targetSdkVersion: String(
      usesSdk['@_android:targetSdkVersion'] || ymlInfo.targetSdkVersion || '35'
    ),
    compileSdkVersion: String(manifest['@_android:compileSdkVersion'] || '36'),
    permissions,
    activities: extractNames(app.activity),
    services: extractNames(app.service),
    receivers: extractNames(app.receiver),
    providers: extractNames(app.provider),
  };
}

/**
 * Cleans Apktool-emitted AndroidManifest.xml so it compiles cleanly back through aapt2 link
 * while preserving 100% of functional components, SDK constraints, and permissions.
 */
export function normalizeManifestForRebuild(
  manifestXml: string,
  summary: ManifestSummary
): string {
  let cleaned = manifestXml;

  // Strip compileSdkVersion / platformBuildVersion attributes that cause aapt2 link warnings/errors
  cleaned = cleaned.replace(/\s+android:compileSdkVersion="[^"]*"/g, '');
  cleaned = cleaned.replace(/\s+android:compileSdkVersionCodename="[^"]*"/g, '');
  cleaned = cleaned.replace(/\s+platformBuildVersionCode="[^"]*"/g, '');
  cleaned = cleaned.replace(/\s+platformBuildVersionName="[^"]*"/g, '');

  // Ensure <uses-sdk> is present if Apktool moved it solely to apktool.yml
  if (!/<uses-sdk\b/.test(cleaned)) {
    const usesSdkTag = `\n    <uses-sdk android:minSdkVersion="${summary.minSdkVersion}" android:targetSdkVersion="${summary.targetSdkVersion}" />`;
    cleaned = cleaned.replace(/(<manifest\b[^>]*>)/, `$1${usesSdkTag}`);
  }

  // Ensure android:versionCode / android:versionName exist on <manifest> if Apktool moved them to apktool.yml
  if (!/android:versionCode=/.test(cleaned)) {
    cleaned = cleaned.replace(
      /(<manifest\b[^>]*)(>)/,
      `$1 android:versionCode="${summary.versionCode}" android:versionName="${summary.versionName}"$2`
    );
  }

  return cleaned.replace(/\r\n/g, '\n');
}

/**
 * Replaces raw Android resource integer literals (0x7fXXXXXX or 213xxxxxxx) in Java code
 * back to symbolic R.<type>.<name> references using the decoded public.xml table.
 */
export function resolveResourceIdsInJava(
  javaSource: string,
  appPackageName: string,
  resourceMap: Map<number, ResourceSymbol>
): { source: string; replacements: number } {
  if (resourceMap.size === 0) {
    return { source: javaSource, replacements: 0 };
  }

  let replacements = 0;

  // Match hex 0x7fXXXXXX literals (not inside quotes)
  let updated = javaSource.replace(/\b0x7f[0-9a-fA-F]{6}\b/g, (match) => {
    const id = Number.parseInt(match, 16);
    const sym = resourceMap.get(id);
    if (!sym) return match;
    replacements++;
    return `R.${sym.type}.${sym.name}`;
  });

  // Also match decimal 2130706432..2147483647 (0x7f000000..0x7fffffff) when used in resource contexts
  updated = updated.replace(/\b(213\d{7}|214\d{7})\b/g, (match) => {
    const id = Number.parseInt(match, 10);
    const sym = resourceMap.get(id);
    if (!sym) return match;
    replacements++;
    return `R.${sym.type}.${sym.name}`;
  });

  // Also normalize fully-qualified <appPackageName>.R.<type>.<name> -> R.<type>.<name> if in same package
  const filePkg = updated.match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m)?.[1];
  if (replacements > 0 && filePkg && filePkg !== appPackageName) {
    const rImport = `import ${appPackageName}.R;`;
    if (!updated.includes(rImport)) {
      updated = updated.replace(
        /(^\s*package\s+[a-zA-Z0-9_.]+\s*;\s*\n)/m,
        `$1\n${rImport}\n`
      );
    }
  }

  return { source: updated, replacements };
}

/**
 * Deterministic JADX cleanup pass targeting 1:1 round-trip compilability and readability
 * with zero AI involvement.
 */
export function cleanJadxJavaSource(javaSource: string): string {
  let out = javaSource.replace(/\r\n/g, '\n');

  // Remove JADX metadata banner comments that clutter diffs
  out = out.replace(/^\s*\/\*\s*loaded from:.*?\*\/\s*\n/gm, '');
  out = out.replace(/^\s*\/\*\s*compiled from:.*?\*\/\s*\n/gm, '');
  out = out.replace(/^\s*\/\*\s*JADX INFO:[\s\S]*?\*\/\s*\n/gm, '');
  out = out.replace(/^\s*\/\*\s*JADX DEBUG:[\s\S]*?\*\/\s*\n/gm, '');
  out = out.replace(/\/\*\s*JADX WARN:.*?\*\//g, '');

  // Strip JADX no-op `Double.isNaN(x);` / `Float.isNaN(x);` artifacts emitted after int/long-to-float casts
  out = out.replace(/^\s*(?:Double|Float)\.isNaN\([A-Za-z0-9_$]+\);\s*\n/gm, '');

  // Collapse 3+ consecutive blank lines down to 2
  out = out.replace(/\n{3,}/g, '\n\n');

  return out.trimEnd() + '\n';
}

const KOTLIN_KIND_LABELS: Record<number, string> = {
  1: 'Class',
  2: 'FileFacade',
  3: 'SyntheticClass',
  4: 'MultiFileClassFacade',
  5: 'MultiFileClassPart',
};

export function inspectKotlinMetadata(
  javaSource: string,
  filePath: string
): KotlinClassMetadata | null {
  const metaMatch = javaSource.match(/@(?:kotlin\.)?Metadata\s*\(([\s\S]*?)\)/);
  if (!metaMatch) return null;

  const body = metaMatch[1];
  const kind = Number.parseInt(body.match(/\bk\s*=\s*(\d+)/)?.[1] ?? '1', 10);
  const mvMatch = body.match(/\bmv\s*=\s*\{([^}]+)\}/);
  const metadataVersion = mvMatch
    ? mvMatch[1]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .join('.')
    : 'unknown';

  const pkg = javaSource.match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m)?.[1];
  const cls =
    javaSource.match(/\b(?:class|interface|enum)\s+([A-Za-z0-9_$]+)/)?.[1] ??
    path.basename(filePath, '.java');

  return {
    filePath,
    className: pkg ? `${pkg}.${cls}` : cls,
    kind,
    kindLabel: KOTLIN_KIND_LABELS[kind] ?? `Unknown(${kind})`,
    metadataVersion,
  };
}

export function generateBuildGradle(
  summary: ManifestSummary,
  detectedLibraries: DetectedLibraryVersion[] = []
): string {
  const deps = detectedLibraries
    .filter((lib) => lib.groupId && lib.artifactId && lib.version)
    .map((lib) => `    implementation '${lib.groupId}:${lib.artifactId}:${lib.version}'`);

  const depsBlock =
    deps.length > 0
      ? deps.join('\n')
      : '    // No third-party META-INF/*.version dependencies detected';

  return `plugins {
    id 'com.android.application'
}

android {
    namespace '${summary.packageName}'
    compileSdk ${summary.compileSdkVersion}

    defaultConfig {
        applicationId '${summary.packageName}'
        minSdk ${summary.minSdkVersion}
        targetSdk ${summary.targetSdkVersion}
        versionCode ${summary.versionCode}
        versionName '${summary.versionName}'
    }

    compileOptions {
        sourceCompatibility JavaVersion.VERSION_11
        targetCompatibility JavaVersion.VERSION_11
    }
}

dependencies {
${depsBlock}
}
`;
}

export async function reconstructProject(
  options: ReconstructOptions
): Promise<ReconstructResult> {
  if (options.signal?.aborted) {
    throw new CommandCancelledError('Reconstruct cancelled before start');
  }

  const log = options.onLog ?? (() => {});
  const onSubProgress = options.onSubProgress ?? (() => {});
  const outputDir = path.resolve(options.outputDir);
  const mainDir = path.join(outputDir, 'app', 'src', 'main');
  const javaDir = path.join(mainDir, 'java');
  const manifestPath = path.join(mainDir, 'AndroidManifest.xml');
  const metaDir = path.join(outputDir, '.autoreverse');

  // 1. Parse Manifest + apktool.yml metadata and normalize AndroidManifest.xml for round-trip build
  const rawManifest = fsSync.existsSync(manifestPath)
    ? await fs.readFile(manifestPath, 'utf8')
    : '<manifest package="com.example.reversed"/>';
  const apktoolYmlPath = path.join(metaDir, 'apktool.yml');
  const apktoolYml = fsSync.existsSync(apktoolYmlPath)
    ? await fs.readFile(apktoolYmlPath, 'utf8')
    : undefined;

  const manifestSummary = parseManifestSummary(rawManifest, apktoolYml);
  const normalizedManifest = normalizeManifestForRebuild(rawManifest, manifestSummary);
  if (fsSync.existsSync(manifestPath)) {
    await fs.writeFile(manifestPath, normalizedManifest, 'utf8');
  }

  // 2. Load resource symbol table from public.xml
  const publicXmlPath = options.publicXmlPath ?? path.join(metaDir, 'public.xml');
  const resourceMap = fsSync.existsSync(publicXmlPath)
    ? parsePublicXml(await fs.readFile(publicXmlPath, 'utf8'))
    : new Map<number, ResourceSymbol>();

  log(
    `Loaded ${resourceMap.size} resource symbols for ${manifestSummary.packageName} (minSdk=${manifestSummary.minSdkVersion}, targetSdk=${manifestSummary.targetSdkVersion})`
  );

  // 3. Remove decompiled R.java (and R$*.java) inside app package so aapt2's R.java compiles cleanly
  const generatedFilesRemoved: string[] = [];
  const pkgPath = path.join(javaDir, ...manifestSummary.packageName.split('.'));
  if (fsSync.existsSync(pkgPath)) {
    const pkgEntries = await fs.readdir(pkgPath);
    for (const name of pkgEntries) {
      if (name === 'R.java' || /^R\$.*\.java$/.test(name)) {
        const target = path.join(pkgPath, name);
        await fs.rm(target, { force: true });
        generatedFilesRemoved.push(path.relative(outputDir, target).replace(/\\/g, '/'));
      }
    }
  }

  // 4. Inline D8 $$ExternalSyntheticBackport Integer.compare helpers & remove synthetic files
  const initialJavaFiles = await collectFilesRecursive(javaDir, '.java');
  const intCompareBackports: Array<{ className: string; filePath: string }> = [];
  for (const filePath of initialJavaFiles) {
    const base = path.basename(filePath, '.java');
    if (!base.includes('$$ExternalSyntheticBackport')) continue;
    const raw = await fs.readFile(filePath, 'utf8');
    if (
      /public static\s+(?:\/\*\s*synthetic\s*\*\/\s+)?int m\(int\s+\w+,\s*int\s+\w+\)/.test(raw) &&
      /return\s+\w+\s*<\s*\w+\s*\?\s*-1\s*:\s*1\s*;/.test(raw)
    ) {
      intCompareBackports.push({ className: base, filePath });
    }
  }

  for (const bp of intCompareBackports) {
    const escaped = bp.className.replace(/\$/g, '\\$');
    const callRe = new RegExp(`\\b${escaped}\\.m\\(`, 'g');
    const dirFiles = await collectFilesRecursive(path.dirname(bp.filePath), '.java');
    for (const sibling of dirFiles) {
      if (sibling === bp.filePath) continue;
      const content = await fs.readFile(sibling, 'utf8');
      if (callRe.test(content)) {
        await fs.writeFile(sibling, content.replace(callRe, 'Integer.compare('), 'utf8');
      }
    }
    await fs.rm(bp.filePath, { force: true });
    generatedFilesRemoved.push(path.relative(outputDir, bp.filePath).replace(/\\/g, '/'));
  }

  // 5. Process all Java files: resolve R.* IDs, clean JADX boilerplate, detect Kotlin metadata
  const javaFiles = await collectFilesRecursive(javaDir, '.java');
  let resourceReferencesRestored = 0;
  const kotlinClasses: KotlinClassMetadata[] = [];

  for (let i = 0; i < javaFiles.length; i++) {
    if (options.signal?.aborted) {
      throw new CommandCancelledError('Reconstruct cancelled during Java processing');
    }
    const filePath = javaFiles[i];
    const raw = await fs.readFile(filePath, 'utf8');
    const kotlinMeta = inspectKotlinMetadata(raw, path.relative(outputDir, filePath).replace(/\\/g, '/'));
    if (kotlinMeta) {
      kotlinClasses.push(kotlinMeta);
    }

    const { source: withR, replacements } = resolveResourceIdsInJava(
      raw,
      manifestSummary.packageName,
      resourceMap
    );
    resourceReferencesRestored += replacements;
    const cleaned = cleanJadxJavaSource(withR);

    if (cleaned !== raw) {
      await fs.writeFile(filePath, cleaned, 'utf8');
    }

    if (javaFiles.length > 0 && (i % 50 === 0 || i === javaFiles.length - 1)) {
      onSubProgress(
        0.15 + ((i + 1) / javaFiles.length) * 0.65,
        `Reconstructing Java files ${i + 1}/${javaFiles.length}`
      );
    }
  }

  // 5. Generate clean Gradle project files
  const gradleFilesGenerated: string[] = [];
  const settingsGradlePath = path.join(outputDir, 'settings.gradle');
  const rootBuildGradlePath = path.join(outputDir, 'build.gradle');
  const gradlePropsPath = path.join(outputDir, 'gradle.properties');
  const appBuildGradlePath = path.join(outputDir, 'app', 'build.gradle');

  const projectName = manifestSummary.packageName.split('.').pop() || 'ReversedApp';
  await fs.writeFile(
    settingsGradlePath,
    `rootProject.name = '${projectName}'\ninclude ':app'\n`,
    'utf8'
  );
  await fs.writeFile(
    rootBuildGradlePath,
    `// Reconstructed by AutoReverse (deterministic pipeline)\nbuildscript {\n    repositories {\n        google()\n        mavenCentral()\n    }\n}\n`,
    'utf8'
  );
  await fs.writeFile(
    gradlePropsPath,
    `org.gradle.jvmargs=-Xmx2048m\nandroid.useAndroidX=true\n`,
    'utf8'
  );
  await fs.writeFile(
    appBuildGradlePath,
    generateBuildGradle(manifestSummary, options.detectedLibraries),
    'utf8'
  );

  gradleFilesGenerated.push(
    'settings.gradle',
    'build.gradle',
    'gradle.properties',
    'app/build.gradle'
  );

  // Save reconstruction metadata summary for Desktop UI inspector
  await fs.mkdir(metaDir, { recursive: true });
  await fs.writeFile(
    path.join(metaDir, 'manifest-summary.json'),
    JSON.stringify(
      {
        manifestSummary,
        kotlinClasses,
        resourceSymbolsLoaded: resourceMap.size,
        resourceReferencesRestored,
        generatedFilesRemoved,
      },
      null,
      2
    ),
    'utf8'
  );

  // 6. Build disk-backed SQLite workspace & FTS5 search index so large APKs stay low-RAM
  onSubProgress(0.88, 'Indexing workspace files into SQLite...');
  try {
    const indexDb = new WorkspaceIndexDb(outputDir);
    const idxRes = await indexDb.rebuildIndex({
      categorize: categorizeWorkspaceFile,
      detectLang: detectEditorLanguage,
      signal: options.signal,
    });
    log(
      `Indexed ${idxRes.indexedFiles} workspace files (${idxRes.indexedFtsFiles} searchable in SQLite FTS5)`
    );
  } catch (err) {
    log(`Workspace SQLite index warning: ${err instanceof Error ? err.message : String(err)}`);
  }

  onSubProgress(1, 'Reconstruction complete');

  const result: ReconstructResult = {
    manifestSummary,
    resourceSymbolsLoaded: resourceMap.size,
    resourceReferencesRestored,
    javaFilesProcessed: javaFiles.length,
    generatedFilesRemoved,
    kotlinClasses,
    gradleFilesGenerated,
  };

  await emitPipelineCallback(
    'pipeline:reconstruct',
    {
      stage: 'reconstruct',
      packageName: manifestSummary.packageName,
      javaFilesProcessed: javaFiles.length,
      resourceReferencesRestored,
      generatedFilesRemovedCount: generatedFilesRemoved.length,
      kotlinClassesCount: kotlinClasses.length,
    },
    { callbackUrl: options.callbackUrl }
  );

  return result;
}
