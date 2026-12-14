import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { emitPipelineCallback } from '../debug/callback-client.js';
import {
  runStreamingCommand,
  type StreamingCommandOptions,
} from '../process/streaming-runner.js';
import { ToolManager, type AndroidSdkInfo } from '../tools/tool-manager.js';

export interface CommandResult {
  stdout: string;
  stderr: string;
}

export type CommandRunner = (
  cmd: string,
  args: string[],
  options?: StreamingCommandOptions
) => Promise<CommandResult>;

export const defaultCommandRunner: CommandRunner = async (cmd, args, options = {}) => {
  const { stdout, stderr } = await runStreamingCommand(cmd, args, {
    ...options,
    timeoutMs: options.timeoutMs ?? 120000,
  });
  return { stdout, stderr };
};

export interface NativeLibBuildSpec {
  name: string;
  abi: string;
  sources: string[];
}

export interface CorpusProjectMeta {
  id: string;
  name: string;
  packageName: string;
  behaviorMainClass?: string;
  stripDebugInfo?: boolean;
  nativeLib?: NativeLibBuildSpec;
}

export interface BuildApkOptions {
  projectDir: string;
  outputApkPath: string;
  workDir?: string;
  keystorePath?: string;
  stripDebugInfo?: boolean;
  nativeLib?: NativeLibBuildSpec;
  prebuiltNativeLibsDir?: string;
  sdk?: AndroidSdkInfo;
  javacPath?: string;
  keytoolPath?: string;
  gccPath?: string;
  jdkIncludeDir?: string;
  runner?: CommandRunner;
}

export interface BuildApkResult {
  apkPath: string;
  classesDir: string;
  nativeLibsDir?: string;
  dexPath: string;
  javaFilesCompiled: number;
  stepsExecuted: string[];
}

export async function collectFilesRecursive(dir: string, ext?: string): Promise<string[]> {
  if (!fsSync.existsSync(dir)) return [];
  const results: string[] = [];
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...(await collectFilesRecursive(full, ext)));
    } else if (!ext || entry.name.endsWith(ext)) {
      results.push(full);
    }
  }
  return results.sort();
}

export function detectJdkIncludeDir(): string | undefined {
  const candidates = [
    process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME, 'include') : undefined,
    '/usr/lib/jvm/java-21-openjdk-amd64/include',
    '/usr/lib/jvm/default-java/include',
  ].filter((p): p is string => Boolean(p));

  for (const dir of candidates) {
    if (fsSync.existsSync(path.join(dir, 'jni.h'))) {
      return dir;
    }
  }
  return undefined;
}

export async function ensureDebugKeystore(
  keystorePath: string,
  keytoolPath: string,
  runner: CommandRunner = defaultCommandRunner
): Promise<string> {
  if (fsSync.existsSync(keystorePath)) {
    return keystorePath;
  }
  await fs.mkdir(path.dirname(keystorePath), { recursive: true });
  await runner(keytoolPath, [
    '-genkeypair',
    '-v',
    '-keystore',
    keystorePath,
    '-storepass',
    'android',
    '-alias',
    'androiddebugkey',
    '-keypass',
    'android',
    '-keyalg',
    'RSA',
    '-keysize',
    '2048',
    '-validity',
    '10000',
    '-dname',
    'CN=AutoReverse Debug,O=AutoReverse,C=US',
  ]);
  return keystorePath;
}

export function resolveAndroidProjectPaths(projectDir: string): {
  manifestPath: string;
  resDir: string;
  javaDir: string;
  assetsDir: string;
} {
  const mainDir = path.join(projectDir, 'app', 'src', 'main');
  return {
    manifestPath: path.join(mainDir, 'AndroidManifest.xml'),
    resDir: path.join(mainDir, 'res'),
    javaDir: path.join(mainDir, 'java'),
    assetsDir: path.join(mainDir, 'assets'),
  };
}

export async function buildAndroidApk(options: BuildApkOptions): Promise<BuildApkResult> {
  const runner = options.runner ?? defaultCommandRunner;
  const stepsExecuted: string[] = [];

  let sdk = options.sdk;
  let javacPath = options.javacPath;
  let keytoolPath = options.keytoolPath;
  let gccPath = options.gccPath;

  if (!sdk || !javacPath || !keytoolPath) {
    const tm = new ToolManager();
    const env = await tm.detectAll();
    sdk = sdk ?? env.androidSdk;
    javacPath = javacPath ?? env.javac.path ?? 'javac';
    keytoolPath = keytoolPath ?? env.keytool.path ?? 'keytool';
    gccPath = gccPath ?? env.gcc.path ?? 'gcc';
  }

  if (!sdk.aapt2Path || !sdk.d8Path || !sdk.androidJarPath) {
    throw new Error('Android SDK build-tools (aapt2, d8) and android.jar are required to build APK');
  }

  const paths = resolveAndroidProjectPaths(options.projectDir);
  if (!fsSync.existsSync(paths.manifestPath)) {
    throw new Error(`AndroidManifest.xml not found at ${paths.manifestPath}`);
  }

  const workDir = options.workDir ?? (await fs.mkdtemp(path.join(os.tmpdir(), 'autoreverse-build-')));
  const compiledResZip = path.join(workDir, 'compiled_res.zip');
  const genDir = path.join(workDir, 'gen');
  const classesDir = path.join(workDir, 'classes');
  const dexDir = path.join(workDir, 'dex');
  const nativeOutRoot = path.join(workDir, 'lib');
  const baseApk = path.join(workDir, 'base-unaligned.apk');
  const alignedApk = path.join(workDir, 'aligned.apk');

  await fs.rm(workDir, { recursive: true, force: true });
  await Promise.all([
    fs.mkdir(genDir, { recursive: true }),
    fs.mkdir(classesDir, { recursive: true }),
    fs.mkdir(dexDir, { recursive: true }),
  ]);

  // 1. Compile resources with aapt2
  const hasRes = fsSync.existsSync(paths.resDir);
  if (hasRes) {
    await runner(sdk.aapt2Path, ['compile', '--dir', paths.resDir, '-o', compiledResZip]);
    stepsExecuted.push('aapt2:compile');
  }

  // 2. Link resources & AndroidManifest.xml + generate R.java
  const linkArgs = [
    'link',
    '-I',
    sdk.androidJarPath,
    '--manifest',
    paths.manifestPath,
    '--java',
    genDir,
    '-o',
    baseApk,
  ];
  if (fsSync.existsSync(paths.assetsDir)) {
    linkArgs.push('-A', paths.assetsDir);
  }
  if (hasRes) {
    linkArgs.push(compiledResZip);
  }
  await runner(sdk.aapt2Path, linkArgs);
  stepsExecuted.push('aapt2:link');

  // 3. Compile Java sources + generated R.java with javac
  const appJavaFiles = await collectFilesRecursive(paths.javaDir, '.java');
  const genJavaFiles = await collectFilesRecursive(genDir, '.java');
  // Avoid duplicate R.java if reversed source still contains one in the same package
  const genRelative = new Set(genJavaFiles.map((f) => path.relative(genDir, f)));
  const filteredAppJava = appJavaFiles.filter((f) => !genRelative.has(path.relative(paths.javaDir, f)));
  const allJavaFiles = [...filteredAppJava, ...genJavaFiles];

  if (allJavaFiles.length === 0) {
    throw new Error(`No Java source files found under ${paths.javaDir}`);
  }

  const javacArgs = [
    '-source',
    '11',
    '-target',
    '11',
    options.stripDebugInfo ? '-g:none' : '-g',
    '-encoding',
    'UTF-8',
    '-classpath',
    sdk.androidJarPath,
    '-d',
    classesDir,
    ...allJavaFiles,
  ];
  await runner(javacPath, javacArgs);
  stepsExecuted.push('javac');

  // 4. Convert .class files to classes.dex via d8
  const classFiles = await collectFilesRecursive(classesDir, '.class');
  const d8Args = ['--lib', sdk.androidJarPath, '--output', dexDir, ...classFiles];
  await runner(sdk.d8Path, d8Args);
  stepsExecuted.push('d8');

  const dexPath = path.join(dexDir, 'classes.dex');

  // 5. Optional native C library compilation (or prebuilt native libs copy)
  let nativeLibsDir: string | undefined;
  const nativeEntriesToAdd: Array<{ abi: string; fileName: string; filePath: string }> = [];

  if (options.nativeLib) {
    const jdkInclude = options.jdkIncludeDir ?? detectJdkIncludeDir();
    if (!jdkInclude) {
      throw new Error('OpenJDK jni.h include directory not found for native JNI build');
    }
    const abiDir = path.join(nativeOutRoot, options.nativeLib.abi);
    await fs.mkdir(abiDir, { recursive: true });
    const soName = `lib${options.nativeLib.name}.so`;
    const soPath = path.join(abiDir, soName);
    const sourcePaths = options.nativeLib.sources.map((s) => path.resolve(options.projectDir, s));
    await runner(gccPath ?? 'gcc', [
      '-shared',
      '-fPIC',
      '-O2',
      `-I${jdkInclude}`,
      `-I${path.join(jdkInclude, 'linux')}`,
      ...sourcePaths,
      '-o',
      soPath,
    ]);
    nativeLibsDir = abiDir;
    nativeEntriesToAdd.push({ abi: options.nativeLib.abi, fileName: soName, filePath: soPath });
    stepsExecuted.push('gcc:native');
  } else if (options.prebuiltNativeLibsDir && fsSync.existsSync(options.prebuiltNativeLibsDir)) {
    const abis = await fs.readdir(options.prebuiltNativeLibsDir, { withFileTypes: true });
    for (const abiEntry of abis) {
      if (!abiEntry.isDirectory()) continue;
      const abiDir = path.join(options.prebuiltNativeLibsDir, abiEntry.name);
      const soFiles = await collectFilesRecursive(abiDir, '.so');
      for (const soPath of soFiles) {
        nativeEntriesToAdd.push({
          abi: abiEntry.name,
          fileName: path.basename(soPath),
          filePath: soPath,
        });
      }
      if (abiEntry.name === 'x86_64') nativeLibsDir = abiDir;
    }
  }

  // 6. Merge classes.dex and native libs into baseApk (only if real files exist on disk)
  if (fsSync.existsSync(baseApk)) {
    const apkZip = new AdmZip(baseApk);
    if (fsSync.existsSync(dexPath)) {
      apkZip.addLocalFile(dexPath, '', 'classes.dex');
    }
    for (const entry of nativeEntriesToAdd) {
      if (fsSync.existsSync(entry.filePath)) {
        apkZip.addLocalFile(entry.filePath, `lib/${entry.abi}`, entry.fileName);
      }
    }
    apkZip.writeZip(baseApk);
  }
  stepsExecuted.push('package:apk');

  // 7. zipalign + apksigner
  await fs.mkdir(path.dirname(options.outputApkPath), { recursive: true });
  let apkToSign = baseApk;
  if (sdk.zipalignPath) {
    await runner(sdk.zipalignPath, ['-f', '4', baseApk, alignedApk]);
    apkToSign = alignedApk;
    stepsExecuted.push('zipalign');
  }

  if (sdk.apksignerPath) {
    const keystorePath =
      options.keystorePath ?? path.join(os.homedir(), '.local', 'share', 'autoreverse', 'debug.keystore');
    await ensureDebugKeystore(keystorePath, keytoolPath, runner);
    await runner(sdk.apksignerPath, [
      'sign',
      '--ks',
      keystorePath,
      '--ks-pass',
      'pass:android',
      '--key-pass',
      'pass:android',
      '--ks-key-alias',
      'androiddebugkey',
      '--out',
      options.outputApkPath,
      apkToSign,
    ]);
    stepsExecuted.push('apksigner');
  } else if (fsSync.existsSync(apkToSign)) {
    await fs.copyFile(apkToSign, options.outputApkPath);
  }

  return {
    apkPath: path.resolve(options.outputApkPath),
    classesDir,
    nativeLibsDir,
    dexPath,
    javaFilesCompiled: allJavaFiles.length,
    stepsExecuted,
  };
}

export async function runBehaviorSuite(params: {
  classesDir: string;
  androidJarPath: string;
  mainClass: string;
  nativeLibsDir?: string;
  javaPath?: string;
  runner?: CommandRunner;
}): Promise<string> {
  const runner = params.runner ?? defaultCommandRunner;
  const args: string[] = [];
  if (params.nativeLibsDir) {
    args.push(`-Djava.library.path=${params.nativeLibsDir}`);
  }
  args.push('-cp', `${params.classesDir}${path.delimiter}${params.androidJarPath}`, params.mainClass);
  const { stdout } = await runner(params.javaPath ?? 'java', args, { timeoutMs: 20000 });
  return stdout;
}

export interface BuiltCorpusEntry {
  meta: CorpusProjectMeta;
  projectDir: string;
  apkPath: string;
  classesDir: string;
  nativeLibsDir?: string;
  groundTruthBehaviorOutput?: string;
  javaFilesCompiled: number;
}

export async function buildTestCorpus(options: {
  corpusRoot: string;
  distDir: string;
  buildRoot?: string;
  keystorePath?: string;
  callbackUrl?: string;
  runner?: CommandRunner;
  sdk?: AndroidSdkInfo;
}): Promise<BuiltCorpusEntry[]> {
  const entries = (await fs.readdir(options.corpusRoot, { withFileTypes: true }))
    .filter((d) => d.isDirectory() && !d.name.startsWith('.') && d.name !== 'dist')
    .map((d) => d.name)
    .sort();

  const tm = new ToolManager();
  const env = options.sdk ? undefined : await tm.detectAll();
  const sdk = options.sdk ?? env!.androidSdk;
  const javaPath = env?.java.path ?? 'java';

  const built: BuiltCorpusEntry[] = [];
  const buildRoot = options.buildRoot ?? path.join(options.corpusRoot, '.build');

  for (const dirName of entries) {
    const projectDir = path.join(options.corpusRoot, dirName);
    const metaPath = path.join(projectDir, 'corpus-meta.json');
    if (!fsSync.existsSync(metaPath)) continue;

    const meta = JSON.parse(await fs.readFile(metaPath, 'utf8')) as CorpusProjectMeta;
    const outputApkPath = path.join(options.distDir, `${meta.id}.apk`);
    const workDir = path.join(buildRoot, meta.id);

    const buildResult = await buildAndroidApk({
      projectDir,
      outputApkPath,
      workDir,
      keystorePath: options.keystorePath,
      stripDebugInfo: meta.stripDebugInfo,
      nativeLib: meta.nativeLib,
      sdk,
      javacPath: env?.javac.path,
      keytoolPath: env?.keytool.path,
      gccPath: env?.gcc.path,
      runner: options.runner,
    });

    let groundTruthBehaviorOutput: string | undefined;
    if (meta.behaviorMainClass && sdk.androidJarPath) {
      groundTruthBehaviorOutput = await runBehaviorSuite({
        classesDir: buildResult.classesDir,
        androidJarPath: sdk.androidJarPath,
        mainClass: meta.behaviorMainClass,
        nativeLibsDir: buildResult.nativeLibsDir,
        javaPath,
        runner: options.runner,
      });
    }

    built.push({
      meta,
      projectDir,
      apkPath: buildResult.apkPath,
      classesDir: buildResult.classesDir,
      nativeLibsDir: buildResult.nativeLibsDir,
      groundTruthBehaviorOutput,
      javaFilesCompiled: buildResult.javaFilesCompiled,
    });
  }

  await fs.mkdir(options.distDir, { recursive: true });
  await fs.writeFile(
    path.join(options.distDir, 'corpus-manifest.json'),
    JSON.stringify(built, null, 2),
    'utf8'
  );

  await emitPipelineCallback(
    'corpus:built',
    {
      stage: 'corpus_built',
      count: built.length,
      apks: built.map((b) => ({
        id: b.meta.id,
        apkPath: b.apkPath,
        behaviorLines: b.groundTruthBehaviorOutput
          ? b.groundTruthBehaviorOutput.trim().split('\n').length
          : 0,
      })),
    },
    { callbackUrl: options.callbackUrl }
  );

  return built;
}
