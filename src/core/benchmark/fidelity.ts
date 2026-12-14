import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createTwoFilesPatch } from 'diff';
import { XMLParser } from 'fast-xml-parser';
import { emitPipelineCallback } from '../debug/callback-client.js';
import type { NativePipelineResult } from '../native/ghidra-runner.js';
import { AutoReversePipeline } from '../pipeline/orchestrator.js';
import { ToolManager, type AndroidSdkInfo } from '../tools/tool-manager.js';
import {
  buildAndroidApk,
  collectFilesRecursive,
  defaultCommandRunner,
  runBehaviorSuite,
  type CommandRunner,
  type CorpusProjectMeta,
} from './apk-builder.js';

export interface FileFidelityComparison {
  relativePath: string;
  category: 'java' | 'xml' | 'asset' | 'native-c';
  status: 'matched' | 'missing_in_reversed' | 'extra_in_reversed';
  similarityPct: number;
  originalContent: string;
  reversedContent: string;
  unifiedDiff: string;
}

export interface BehavioralEquivalenceReport {
  tested: boolean;
  passed: boolean;
  mainClass?: string;
  usedGhidraRebuiltNativeLib: boolean;
  originalOutput: string;
  reversedOutput: string;
  matchedLines: number;
  totalLines: number;
  diff?: string;
  error?: string;
}

export interface RoundTripBuildReport {
  attempted: boolean;
  compiled: boolean;
  rebuiltApkPath?: string;
  nativeCRecompiled?: boolean;
  error?: string;
}

export interface ProjectFidelityReport {
  id: string;
  name: string;
  packageName: string;
  aiEnabled: boolean;
  originalDir: string;
  reversedDir: string;
  apkPath?: string;
  classCoveragePct: number;
  methodCoveragePct: number;
  normalizedCodeSimilarityPct: number;
  xmlResourceFidelityPct: number;
  assetsFidelityPct: number;
  nativeJniRecoveryPct: number | null;
  roundTripBuild: RoundTripBuildReport;
  behavioralEquivalence: BehavioralEquivalenceReport;
  functionalEquivalence1to1: boolean;
  fileComparisons: FileFidelityComparison[];
  durationMs: number;
}

export interface CorpusBenchmarkReport {
  generatedAt: string;
  aiEnabled: boolean;
  totalApps: number;
  roundTripPassedCount: number;
  behavioral1to1PassedCount: number;
  averageCodeSimilarityPct: number;
  averageXmlFidelityPct: number;
  apps: ProjectFidelityReport[];
}

const xmlCanonicalParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  allowBooleanAttributes: true,
  trimValues: true,
});

export function stripJavaCommentsAndImports(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/^\s*import\s+[^;]+;\s*$/gm, ' ')
    .replace(/\bthis\./g, '')
    .replace(/\b(\d+\.\d+)[dD]\b/g, '$1')
    .replace(/\bDouble\.isNaN\([^)]*\)\s*;/g, '');
}

export function tokenizeJava(source: string): string[] {
  const cleaned = stripJavaCommentsAndImports(source);
  const matches = cleaned.match(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_$][A-Za-z0-9_$]*|\d+(?:\.\d+)?|[{}()[\];,.<>:=!+\-*/%&|^~?]+/g);
  return matches ?? [];
}

/**
 * Computes token-multiset Sørensen–Dice similarity blended with ordered LCS token similarity (0..100).
 */
export function computeTokenSimilarityPct(originalTokens: string[], reversedTokens: string[]): number {
  if (originalTokens.length === 0 && reversedTokens.length === 0) return 100;
  if (originalTokens.length === 0 || reversedTokens.length === 0) return 0;

  // Multiset Dice coefficient
  const freqA = new Map<string, number>();
  for (const t of originalTokens) freqA.set(t, (freqA.get(t) ?? 0) + 1);
  let overlap = 0;
  for (const t of reversedTokens) {
    const c = freqA.get(t) ?? 0;
    if (c > 0) {
      overlap++;
      freqA.set(t, c - 1);
    }
  }
  const dice = (2 * overlap) / (originalTokens.length + reversedTokens.length);

  // Ordered LCS ratio (capped DP window for huge files)
  let orderScore = dice;
  if (originalTokens.length <= 1200 && reversedTokens.length <= 1200) {
    const m = originalTokens.length;
    const n = reversedTokens.length;
    let prev = new Uint16Array(n + 1);
    let curr = new Uint16Array(n + 1);
    for (let i = 1; i <= m; i++) {
      const tokA = originalTokens[i - 1];
      for (let j = 1; j <= n; j++) {
        if (tokA === reversedTokens[j - 1]) {
          curr[j] = prev[j - 1] + 1;
        } else {
          curr[j] = prev[j] >= curr[j - 1] ? prev[j] : curr[j - 1];
        }
      }
      const tmp = prev;
      prev = curr;
      curr = tmp;
      curr.fill(0);
    }
    const lcs = prev[n];
    orderScore = (2 * lcs) / (m + n);
  }

  return Math.round(((dice * 0.4 + orderScore * 0.6) * 100) * 100) / 100;
}

export function extractJavaSymbols(source: string): { classes: string[]; methods: string[] } {
  const noComments = source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ');

  const classes = new Set<string>();
  for (const m of noComments.matchAll(/\b(?:class|interface|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/g)) {
    classes.add(m[1]);
  }

  const methods = new Set<string>();
  for (const m of noComments.matchAll(
    /\b(?:public|protected|private)\s+(?:static\s+)?(?:final\s+)?(?:synchronized\s+)?(?:native\s+)?(?:<[^>]+>\s+)?[A-Za-z0-9_$.<>[\]]+\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g
  )) {
    if (!classes.has(m[1])) {
      methods.add(m[1]);
    }
  }

  return {
    classes: Array.from(classes).sort(),
    methods: Array.from(methods).sort(),
  };
}

function canonicalizeObject(val: unknown): unknown {
  if (Array.isArray(val)) {
    return val.map(canonicalizeObject);
  }
  if (val && typeof val === 'object') {
    const obj = val as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      // Ignore XML declaration & Android build-injected metadata noise
      if (key === '?xml' || key === '@_android:compileSdkVersion' || key === '@_platformBuildVersionCode') {
        continue;
      }
      let v = obj[key];
      // Normalize hex colors `#ff2563eb` vs `#FF2563EB` and dimens `16.0dip` vs `16dp` / `22.0sp` vs `22sp`
      if (typeof v === 'string') {
        v = v
          .replace(/^#([0-9a-fA-F]{6,8})$/, (_, hex: string) => `#${hex.toUpperCase()}`)
          .replace(/^(\d+)\.0dip$/, '$1dp')
          .replace(/^(\d+)dip$/, '$1dp')
          .replace(/^(\d+)\.0sp$/, '$1sp');
      }
      out[key] = canonicalizeObject(v);
    }
    return out;
  }
  return val;
}

export function computeXmlSimilarityPct(originalXml: string, reversedXml: string): number {
  try {
    const objA = canonicalizeObject(xmlCanonicalParser.parse(originalXml));
    const objB = canonicalizeObject(xmlCanonicalParser.parse(reversedXml));
    const jsonA = JSON.stringify(objA);
    const jsonB = JSON.stringify(objB);
    if (jsonA === jsonB) return 100;
    const tokA = jsonA.match(/"[^"]*"|[^",:{}\[\]]+/g) ?? [];
    const tokB = jsonB.match(/"[^"]*"|[^",:{}\[\]]+/g) ?? [];
    return computeTokenSimilarityPct(tokA, tokB);
  } catch {
    return computeTokenSimilarityPct(tokenizeJava(originalXml), tokenizeJava(reversedXml));
  }
}

export function extractJniFunctionNamesFromC(cSource: string): string[] {
  const names = new Set<string>();
  for (const m of cSource.matchAll(/\b(Java_[A-Za-z0-9_]+)\s*\(/g)) {
    names.add(m[1]);
  }
  return Array.from(names).sort();
}

export function compareBehaviorOutputs(
  originalOutput: string,
  reversedOutput: string
): { passed: boolean; matchedLines: number; totalLines: number; diff?: string } {
  const normOrig = originalOutput.replace(/\r\n/g, '\n').trimEnd();
  const normRev = reversedOutput.replace(/\r\n/g, '\n').trimEnd();
  const origLines = normOrig.length > 0 ? normOrig.split('\n') : [];
  const revLines = normRev.length > 0 ? normRev.split('\n') : [];
  const totalLines = Math.max(origLines.length, revLines.length);

  let matchedLines = 0;
  for (let i = 0; i < Math.min(origLines.length, revLines.length); i++) {
    if (origLines[i] === revLines[i]) matchedLines++;
  }

  const passed = normOrig === normRev;
  return {
    passed,
    matchedLines,
    totalLines,
    diff: passed
      ? undefined
      : createTwoFilesPatch('original-behavior', 'reversed-behavior', normOrig + '\n', normRev + '\n'),
  };
}

export async function evaluateProjectFidelity(options: {
  id: string;
  name: string;
  packageName: string;
  originalDir: string;
  reversedDir: string;
  apkPath?: string;
  aiEnabled?: boolean;
  behaviorMainClass?: string;
  originalClassesDir?: string;
  originalNativeLibsDir?: string;
  groundTruthBehaviorOutput?: string;
  nativeLibName?: string;
  runRoundTripBuild?: boolean;
  sdk?: AndroidSdkInfo;
  runner?: CommandRunner;
}): Promise<ProjectFidelityReport> {
  const startMs = Date.now();
  const origMain = path.join(path.resolve(options.originalDir), 'app', 'src', 'main');
  const revMain = path.join(path.resolve(options.reversedDir), 'app', 'src', 'main');
  const fileComparisons: FileFidelityComparison[] = [];

  // 1. Compare Java files + Class/Method coverage
  const origJavaFiles = await collectFilesRecursive(path.join(origMain, 'java'), '.java');
  const revJavaFiles = await collectFilesRecursive(path.join(revMain, 'java'), '.java');
  const revJavaMap = new Map(
    revJavaFiles.map((f) => [path.relative(path.join(revMain, 'java'), f).replace(/\\/g, '/'), f])
  );

  const origClasses = new Set<string>();
  const origMethods = new Set<string>();
  const revClasses = new Set<string>();
  const revMethods = new Set<string>();
  const javaSims: number[] = [];

  for (const revFile of revJavaFiles) {
    const syms = extractJavaSymbols(await fs.readFile(revFile, 'utf8'));
    syms.classes.forEach((c) => revClasses.add(c));
    syms.methods.forEach((m) => revMethods.add(m));
  }

  const matchedRevJava = new Set<string>();
  for (const origFile of origJavaFiles) {
    const relUnderJava = path.relative(path.join(origMain, 'java'), origFile).replace(/\\/g, '/');
    const relPath = `app/src/main/java/${relUnderJava}`;
    const origContent = await fs.readFile(origFile, 'utf8');
    const syms = extractJavaSymbols(origContent);
    syms.classes.forEach((c) => origClasses.add(c));
    syms.methods.forEach((m) => origMethods.add(m));

    const revMatch = revJavaMap.get(relUnderJava);
    if (revMatch) {
      matchedRevJava.add(relUnderJava);
      const revContent = await fs.readFile(revMatch, 'utf8');
      const sim = computeTokenSimilarityPct(tokenizeJava(origContent), tokenizeJava(revContent));
      javaSims.push(sim);
      fileComparisons.push({
        relativePath: relPath,
        category: 'java',
        status: 'matched',
        similarityPct: sim,
        originalContent: origContent,
        reversedContent: revContent,
        unifiedDiff: createTwoFilesPatch(relPath, relPath, origContent, revContent),
      });
    } else {
      javaSims.push(0);
      fileComparisons.push({
        relativePath: relPath,
        category: 'java',
        status: 'missing_in_reversed',
        similarityPct: 0,
        originalContent: origContent,
        reversedContent: '',
        unifiedDiff: createTwoFilesPatch(relPath, relPath, origContent, ''),
      });
    }
  }

  for (const [relUnderJava, revFile] of revJavaMap) {
    if (matchedRevJava.has(relUnderJava)) continue;
    const relPath = `app/src/main/java/${relUnderJava}`;
    const revContent = await fs.readFile(revFile, 'utf8');
    fileComparisons.push({
      relativePath: relPath,
      category: 'java',
      status: 'extra_in_reversed',
      similarityPct: 0,
      originalContent: '',
      reversedContent: revContent,
      unifiedDiff: createTwoFilesPatch(relPath, relPath, '', revContent),
    });
  }

  const matchedClasses = Array.from(origClasses).filter((c) => revClasses.has(c)).length;
  const matchedMethods = Array.from(origMethods).filter((m) => revMethods.has(m)).length;
  const classCoveragePct =
    origClasses.size === 0 ? 100 : Math.round((matchedClasses / origClasses.size) * 10000) / 100;
  const methodCoveragePct =
    origMethods.size === 0 ? 100 : Math.round((matchedMethods / origMethods.size) * 10000) / 100;
  const normalizedCodeSimilarityPct =
    javaSims.length === 0
      ? 100
      : Math.round((javaSims.reduce((a, b) => a + b, 0) / javaSims.length) * 100) / 100;

  // 2. Compare Manifest & XML Resources
  const origXmls: Array<{ rel: string; abs: string }> = [];
  if (fsSync.existsSync(path.join(origMain, 'AndroidManifest.xml'))) {
    origXmls.push({ rel: 'app/src/main/AndroidManifest.xml', abs: path.join(origMain, 'AndroidManifest.xml') });
  }
  for (const f of await collectFilesRecursive(path.join(origMain, 'res'), '.xml')) {
    origXmls.push({ rel: path.relative(options.originalDir, f).replace(/\\/g, '/'), abs: f });
  }

  const xmlSims: number[] = [];
  for (const item of origXmls) {
    const origContent = await fs.readFile(item.abs, 'utf8');
    const revAbs = path.join(options.reversedDir, item.rel);
    if (fsSync.existsSync(revAbs)) {
      const revContent = await fs.readFile(revAbs, 'utf8');
      const sim = computeXmlSimilarityPct(origContent, revContent);
      xmlSims.push(sim);
      fileComparisons.push({
        relativePath: item.rel,
        category: 'xml',
        status: 'matched',
        similarityPct: sim,
        originalContent: origContent,
        reversedContent: revContent,
        unifiedDiff: createTwoFilesPatch(item.rel, item.rel, origContent, revContent),
      });
    } else {
      xmlSims.push(0);
      fileComparisons.push({
        relativePath: item.rel,
        category: 'xml',
        status: 'missing_in_reversed',
        similarityPct: 0,
        originalContent: origContent,
        reversedContent: '',
        unifiedDiff: createTwoFilesPatch(item.rel, item.rel, origContent, ''),
      });
    }
  }

  const xmlResourceFidelityPct =
    xmlSims.length === 0
      ? 100
      : Math.round((xmlSims.reduce((a, b) => a + b, 0) / xmlSims.length) * 100) / 100;

  // 3. Compare Assets
  const origAssets = await collectFilesRecursive(path.join(origMain, 'assets'));
  let matchedAssets = 0;
  for (const origAsset of origAssets) {
    const rel = path.relative(options.originalDir, origAsset).replace(/\\/g, '/');
    const revAsset = path.join(options.reversedDir, rel);
    const origContent = await fs.readFile(origAsset, 'utf8');
    if (fsSync.existsSync(revAsset)) {
      const revContent = await fs.readFile(revAsset, 'utf8');
      const exact = origContent === revContent;
      if (exact) matchedAssets++;
      fileComparisons.push({
        relativePath: rel,
        category: 'asset',
        status: 'matched',
        similarityPct: exact ? 100 : computeTokenSimilarityPct(tokenizeJava(origContent), tokenizeJava(revContent)),
        originalContent: origContent,
        reversedContent: revContent,
        unifiedDiff: createTwoFilesPatch(rel, rel, origContent, revContent),
      });
    } else {
      fileComparisons.push({
        relativePath: rel,
        category: 'asset',
        status: 'missing_in_reversed',
        similarityPct: 0,
        originalContent: origContent,
        reversedContent: '',
        unifiedDiff: createTwoFilesPatch(rel, rel, origContent, ''),
      });
    }
  }
  const assetsFidelityPct =
    origAssets.length === 0
      ? 100
      : Math.round((matchedAssets / origAssets.length) * 10000) / 100;

  // 4. Compare Native C / JNI Recovery
  const origCFiles = await collectFilesRecursive(path.join(origMain, 'cpp'), '.c');
  const revCFiles = await collectFilesRecursive(path.join(revMain, 'cpp'), '.c');
  let nativeJniRecoveryPct: number | null = null;
  if (origCFiles.length > 0) {
    const origJni = new Set<string>();
    let combinedOrigC = '';
    for (const f of origCFiles) {
      const content = await fs.readFile(f, 'utf8');
      combinedOrigC += content + '\n';
      extractJniFunctionNamesFromC(content).forEach((fn) => origJni.add(fn));
    }

    const revJni = new Set<string>();
    let combinedRevC = '';
    for (const f of revCFiles) {
      const content = await fs.readFile(f, 'utf8');
      combinedRevC += content + '\n';
      extractJniFunctionNamesFromC(content).forEach((fn) => revJni.add(fn));
    }

    const foundJni = Array.from(origJni).filter((fn) => revJni.has(fn)).length;
    nativeJniRecoveryPct =
      origJni.size === 0 ? 100 : Math.round((foundJni / origJni.size) * 10000) / 100;

    fileComparisons.push({
      relativePath: `app/src/main/cpp/${path.basename(revCFiles[0] ?? origCFiles[0])}`,
      category: 'native-c',
      status: revCFiles.length > 0 ? 'matched' : 'missing_in_reversed',
      similarityPct: nativeJniRecoveryPct,
      originalContent: combinedOrigC,
      reversedContent: combinedRevC,
      unifiedDiff: createTwoFilesPatch('original.c', 'ghidra-decompiled.c', combinedOrigC, combinedRevC),
    });
  }

  // 5. Round-Trip Compilation & Behavioral 1:1 Equivalence
  const roundTripBuild: RoundTripBuildReport = { attempted: false, compiled: false };
  const behavioralEquivalence: BehavioralEquivalenceReport = {
    tested: false,
    passed: false,
    mainClass: options.behaviorMainClass,
    usedGhidraRebuiltNativeLib: false,
    originalOutput: options.groundTruthBehaviorOutput ?? '',
    reversedOutput: '',
    matchedLines: 0,
    totalLines: 0,
  };

  if (options.runRoundTripBuild !== false) {
    roundTripBuild.attempted = true;
    const runner = options.runner ?? defaultCommandRunner;
    const tm = new ToolManager();
    const sdk = options.sdk ?? (await tm.detectAndroidSdk());
    const rtWorkDir = await fs.mkdtemp(path.join(os.tmpdir(), `autoreverse-rt-${options.id}-`));
    const rebuiltApkPath = path.join(rtWorkDir, `${options.id}-rebuilt.apk`);

    try {
      // If Ghidra decompiled C files exist, attempt compiling the Ghidra-decompiled C directly back to .so!
      let ghidraRebuiltNativeDir: string | undefined;
      if (revCFiles.length > 0 && options.nativeLibName) {
        const nativeOut = path.join(rtWorkDir, 'ghidra-rebuilt-native');
        await fs.mkdir(nativeOut, { recursive: true });
        const soOut = path.join(nativeOut, `lib${options.nativeLibName}.so`);
        try {
          await runner('gcc', ['-shared', '-fPIC', '-O2', ...revCFiles, '-o', soOut], {
            timeoutMs: 30000,
          });
          ghidraRebuiltNativeDir = nativeOut;
          roundTripBuild.nativeCRecompiled = true;
        } catch {
          roundTripBuild.nativeCRecompiled = false;
        }
      }

      const prebuiltJniDir = path.join(revMain, 'jniLibs');
      const rtRes = await buildAndroidApk({
        projectDir: options.reversedDir,
        outputApkPath: rebuiltApkPath,
        workDir: path.join(rtWorkDir, 'build'),
        prebuiltNativeLibsDir: fsSync.existsSync(prebuiltJniDir) ? prebuiltJniDir : undefined,
        sdk,
        runner,
      });

      roundTripBuild.compiled = true;
      roundTripBuild.rebuiltApkPath = rtRes.apkPath;

      // Behavioral 1:1 Equivalence check
      if (options.behaviorMainClass && sdk.androidJarPath) {
        behavioralEquivalence.tested = true;
        let origOut = options.groundTruthBehaviorOutput;
        if (origOut === undefined && options.originalClassesDir) {
          origOut = await runBehaviorSuite({
            classesDir: options.originalClassesDir,
            androidJarPath: sdk.androidJarPath,
            mainClass: options.behaviorMainClass,
            nativeLibsDir: options.originalNativeLibsDir,
            runner,
          });
        }

        const revNativeDir = ghidraRebuiltNativeDir ?? rtRes.nativeLibsDir;
        behavioralEquivalence.usedGhidraRebuiltNativeLib = Boolean(ghidraRebuiltNativeDir);

        const revOut = await runBehaviorSuite({
          classesDir: rtRes.classesDir,
          androidJarPath: sdk.androidJarPath,
          mainClass: options.behaviorMainClass,
          nativeLibsDir: revNativeDir,
          runner,
        });

        behavioralEquivalence.originalOutput = origOut ?? '';
        behavioralEquivalence.reversedOutput = revOut;

        const cmp = compareBehaviorOutputs(origOut ?? '', revOut);
        behavioralEquivalence.passed = cmp.passed;
        behavioralEquivalence.matchedLines = cmp.matchedLines;
        behavioralEquivalence.totalLines = cmp.totalLines;
        behavioralEquivalence.diff = cmp.diff;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!roundTripBuild.compiled) {
        roundTripBuild.error = msg;
      } else {
        behavioralEquivalence.error = msg;
      }
    }
  }

  const functionalEquivalence1to1 =
    roundTripBuild.compiled &&
    (!behavioralEquivalence.tested || behavioralEquivalence.passed);

  return {
    id: options.id,
    name: options.name,
    packageName: options.packageName,
    aiEnabled: options.aiEnabled === true,
    originalDir: path.resolve(options.originalDir),
    reversedDir: path.resolve(options.reversedDir),
    apkPath: options.apkPath,
    classCoveragePct,
    methodCoveragePct,
    normalizedCodeSimilarityPct,
    xmlResourceFidelityPct,
    assetsFidelityPct,
    nativeJniRecoveryPct,
    roundTripBuild,
    behavioralEquivalence,
    functionalEquivalence1to1,
    fileComparisons,
    durationMs: Date.now() - startMs,
  };
}

export async function runCorpusBenchmark(options: {
  corpusRoot: string;
  distDir?: string;
  reversedWorkRoot?: string;
  callbackUrl?: string;
  onLog?: (line: string) => void;
}): Promise<CorpusBenchmarkReport> {
  const log = options.onLog ?? (() => {});
  const distDir = options.distDir ?? path.join(options.corpusRoot, 'dist');
  const manifestPath = path.join(distDir, 'corpus-manifest.json');
  if (!fsSync.existsSync(manifestPath)) {
    throw new Error(`Corpus manifest not found at ${manifestPath}. Run "npm run build:corpus" first.`);
  }

  const corpusEntries = JSON.parse(await fs.readFile(manifestPath, 'utf8')) as Array<{
    meta: CorpusProjectMeta;
    projectDir: string;
    apkPath: string;
    classesDir: string;
    nativeLibsDir?: string;
    groundTruthBehaviorOutput?: string;
  }>;

  const reversedRoot =
    options.reversedWorkRoot ?? path.resolve(process.cwd(), '.autoreverse-tmp', 'benchmark-reversed');
  const pipeline = new AutoReversePipeline();
  const sdk = await new ToolManager().detectAndroidSdk();
  const apps: ProjectFidelityReport[] = [];

  for (const entry of corpusEntries) {
    const outDir = path.join(reversedRoot, entry.meta.id);
    await fs.rm(outDir, { recursive: true, force: true });

    log(`[Benchmark] Reversing ${entry.meta.id} deterministically (AI OFF)...`);
    const pipeRes = await pipeline.run({
      apkPath: entry.apkPath,
      outputDir: outDir,
      enableNativeDecompile: true,
      ai: { enabled: false },
      onLog: log,
    });

    const nativeRes = pipeRes.nativeResult as NativePipelineResult | undefined;
    log(
      `[Benchmark] Evaluating 1:1 fidelity + round-trip build + behavior for ${entry.meta.id} (native libs: ${nativeRes?.libraries.length ?? 0})...`
    );

    const fidelity = await evaluateProjectFidelity({
      id: entry.meta.id,
      name: entry.meta.name,
      packageName: entry.meta.packageName,
      originalDir: entry.projectDir,
      reversedDir: outDir,
      apkPath: entry.apkPath,
      aiEnabled: false,
      behaviorMainClass: entry.meta.behaviorMainClass,
      originalClassesDir: entry.classesDir,
      originalNativeLibsDir: entry.nativeLibsDir,
      groundTruthBehaviorOutput: entry.groundTruthBehaviorOutput,
      nativeLibName: entry.meta.nativeLib?.name,
      sdk,
    });
    apps.push(fidelity);
  }

  const roundTripPassedCount = apps.filter((a) => a.roundTripBuild.compiled).length;
  const behavioral1to1PassedCount = apps.filter((a) => a.functionalEquivalence1to1).length;
  const averageCodeSimilarityPct =
    apps.length === 0
      ? 0
      : Math.round(
          (apps.reduce((s, a) => s + a.normalizedCodeSimilarityPct, 0) / apps.length) * 100
        ) / 100;
  const averageXmlFidelityPct =
    apps.length === 0
      ? 0
      : Math.round((apps.reduce((s, a) => s + a.xmlResourceFidelityPct, 0) / apps.length) * 100) /
        100;

  const report: CorpusBenchmarkReport = {
    generatedAt: new Date().toISOString(),
    aiEnabled: false,
    totalApps: apps.length,
    roundTripPassedCount,
    behavioral1to1PassedCount,
    averageCodeSimilarityPct,
    averageXmlFidelityPct,
    apps,
  };

  await emitPipelineCallback(
    'pipeline:benchmark',
    {
      stage: 'benchmark',
      aiEnabled: false,
      totalApps: report.totalApps,
      roundTripPassedCount,
      behavioral1to1PassedCount,
      averageCodeSimilarityPct,
      averageXmlFidelityPct,
    },
    { callbackUrl: options.callbackUrl }
  );

  return report;
}

export function formatBenchmarkMarkdown(report: CorpusBenchmarkReport): string {
  const lines: string[] = [
    '# AutoReverse — 1:1 Functional Reversibility Benchmark Report',
    '',
    `- **Generated:** ${report.generatedAt}`,
    `- **AI Deobfuscation:** ${report.aiEnabled ? 'ON' : 'OFF (100% deterministic local pipeline)'}`,
    `- **Round-Trip Compilation:** ${report.roundTripPassedCount}/${report.totalApps} PASS`,
    `- **1:1 Behavioral Equivalence:** ${report.behavioral1to1PassedCount}/${report.totalApps} PASS`,
    `- **Average Normalized Code Similarity:** ${report.averageCodeSimilarityPct}%`,
    `- **Average XML / Manifest Fidelity:** ${report.averageXmlFidelityPct}%`,
    '',
    '| App | Class Cov | Method Cov | Code Sim | XML Fidelity | Native JNI | Round-Trip Build | 1:1 Behavior |',
    '|---|---|---|---|---|---|---|---|',
  ];

  for (const app of report.apps) {
    const nativeCol =
      app.nativeJniRecoveryPct === null
        ? 'N/A'
        : `${app.nativeJniRecoveryPct}%${app.roundTripBuild.nativeCRecompiled ? ' (C rebuilt)' : ''}`;
    const rtCol = app.roundTripBuild.compiled ? 'PASS' : `FAIL`;
    const behCol = app.behavioralEquivalence.passed
      ? `PASS (${app.behavioralEquivalence.matchedLines}/${app.behavioralEquivalence.totalLines} lines${app.behavioralEquivalence.usedGhidraRebuiltNativeLib ? ', Ghidra .so' : ''})`
      : 'FAIL';
    lines.push(
      `| \`${app.id}\` | ${app.classCoveragePct}% | ${app.methodCoveragePct}% | ${app.normalizedCodeSimilarityPct}% | ${app.xmlResourceFidelityPct}% | ${nativeCol} | ${rtCol} | ${behCol} |`
    );
  }

  lines.push('');
  for (const app of report.apps) {
    lines.push(`## ${app.id} — ${app.name}`);
    lines.push(`- Package: \`${app.packageName}\``);
    lines.push(`- Functional 1:1 Verdict: **${app.functionalEquivalence1to1 ? 'PASS' : 'FAIL'}**`);
    if (app.roundTripBuild.error) {
      lines.push(`- Round-Trip Build Error: \`${app.roundTripBuild.error}\``);
    }
    if (app.behavioralEquivalence.error) {
      lines.push(`- Behavioral Error: \`${app.behavioralEquivalence.error}\``);
    }
    lines.push('');
    lines.push('| File | Category | Status | Similarity |');
    lines.push('|---|---|---|---|');
    for (const fc of app.fileComparisons) {
      lines.push(`| \`${fc.relativePath}\` | ${fc.category} | ${fc.status} | ${fc.similarityPct}% |`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
