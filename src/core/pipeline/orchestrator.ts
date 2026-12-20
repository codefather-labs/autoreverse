import path from 'node:path';
import {
  applyAiDeobfuscationPreview,
  planAiDeobfuscation,
  type AiDeobfApplyResult,
  type AiDeobfPreview,
} from '../ai/deobfuscator.js';
import { buildWorkspaceSymbolTable } from '../ast/symbol-table.js';
import { inspectApk, type ApkInspectionReport } from '../apk/inspector.js';
import type { CommandRunner } from '../benchmark/apk-builder.js';
import { emitPipelineCallback } from '../debug/callback-client.js';
import {
  runNativeAnalysisAndDecompile,
  type NativePipelineResult,
} from '../native/ghidra-runner.js';
import { computeSafeMemoryLimits } from '../process/memory-budget.js';
import { CommandCancelledError, isCancelledError } from '../process/streaming-runner.js';
import { ToolManager } from '../tools/tool-manager.js';
import { decompileAndMergeApk, type DecompileResult } from './decompiler.js';
import { computeStagePercent } from './progress.js';
import { reconstructProject, type ReconstructResult } from './reconstructor.js';

export type PipelineStageName =
  | 'inspect'
  | 'decompile'
  | 'reconstruct'
  | 'native'
  | 'ai_deobf'
  | 'done';

export interface PipelineProgressEvent {
  stage: PipelineStageName;
  status: 'started' | 'progress' | 'completed' | 'skipped' | 'failed' | 'cancelled';
  percent: number;
  message: string;
  detail?: string;
  elapsedMs: number;
  timestamp: string;
}

export interface PipelineStepGate {
  beforeStage?: (stage: PipelineStageName, nodeId: number) => Promise<void>;
  afterStage?: (stage: PipelineStageName, nodeId: number) => Promise<void>;
}

export interface ReversePipelineOptions {
  apkPath: string;
  outputDir: string;
  includeSmali?: boolean;
  jadxDeobf?: boolean;
  threads?: number;
  maxHeapMb?: number;
  timeoutMs?: number;
  enableNativeDecompile?: boolean;
  maxGhidraLibs?: number;
  ghidraHeadlessPath?: string;
  /** Strictly optional AI deobfuscation — OFF by default */
  ai?: {
    enabled: boolean;
    provider?: 'ollama' | 'openai-compatible';
    model?: string;
    endpoint?: string;
    apiKey?: string;
    autoApply?: boolean;
  };
  jadxPath?: string;
  apktoolJarPath?: string;
  javaPath?: string;
  aapt2Path?: string;
  signal?: AbortSignal;
  callbackUrl?: string;
  runner?: CommandRunner;
  stepGate?: PipelineStepGate;
  onProgress?: (event: PipelineProgressEvent) => void;
  onLog?: (line: string) => void;
  /** Extension hooks populated by Task 4 (native) & Task 5 (optional AI) */
  nativeHook?: (ctx: {
    inspection: ApkInspectionReport;
    decompile: DecompileResult;
    outputDir: string;
    callbackUrl?: string;
    onLog: (line: string) => void;
  }) => Promise<unknown>;
  aiHook?: (ctx: {
    outputDir: string;
    aiConfig: NonNullable<ReversePipelineOptions['ai']>;
    callbackUrl?: string;
    onLog: (line: string) => void;
  }) => Promise<unknown>;
}

export interface ReversePipelineResult {
  apkPath: string;
  outputDir: string;
  aiEnabled: boolean;
  inspection: ApkInspectionReport;
  decompile: DecompileResult;
  reconstruct: ReconstructResult;
  nativeResult?: NativePipelineResult | unknown;
  aiResult?: { preview: AiDeobfPreview; applied?: AiDeobfApplyResult } | unknown;
  durationMs: number;
}

const STAGE_NODES: Record<PipelineStageName, number> = {
  inspect: 1,
  decompile: 2,
  reconstruct: 3,
  native: 4,
  ai_deobf: 5,
  done: 6,
};

export class AutoReversePipeline {
  async run(options: ReversePipelineOptions): Promise<ReversePipelineResult> {
    const startMs = Date.now();
    const aiEnabled = options.ai?.enabled === true;
    const log = options.onLog ?? (() => {});
    let hasNativeStage = false;
    let lastPercent = 0;
    let progressTicks = 0;
    let currentStage: PipelineStageName = 'inspect';
    let monotonic = true;

    const emit = (
      stage: PipelineStageName,
      status: PipelineProgressEvent['status'],
      message: string,
      subRatio = 0,
      detail?: string
    ) => {
      currentStage = stage;
      const computed =
        status === 'completed' && stage === 'done'
          ? 100
          : computeStagePercent(stage, subRatio, { hasNative: hasNativeStage, aiEnabled });
      const nextPercent = status === 'cancelled' || status === 'failed'
        ? lastPercent
        : Math.max(lastPercent, computed);
      if (nextPercent < lastPercent) monotonic = false;
      lastPercent = nextPercent;
      progressTicks++;

      options.onProgress?.({
        stage,
        status,
        percent: nextPercent,
        message,
        detail: detail ?? message,
        elapsedMs: Date.now() - startMs,
        timestamp: new Date().toISOString(),
      });
    };

    const checkCancelled = () => {
      if (options.signal?.aborted) {
        throw new CommandCancelledError(`Pipeline cancelled during ${currentStage}`);
      }
    };

    try {
      checkCancelled();

      let aapt2Path = options.aapt2Path;
      if (!aapt2Path && !options.runner) {
        const tm = new ToolManager();
        const sdk = await tm.detectAndroidSdk();
        aapt2Path = sdk.aapt2Path;
      }

      // Stage 1: Inspect APK
      emit('inspect', 'started', `Inspecting ${path.basename(options.apkPath)}`, 0.1);
      const inspection = await inspectApk(options.apkPath, {
        aapt2Path,
        callbackUrl: options.callbackUrl,
      });
      hasNativeStage = options.enableNativeDecompile !== false && inspection.hasNativeLibs;
      emit(
        'inspect',
        'completed',
        `Inspected ${inspection.fileName}: ${inspection.dexFiles.length} DEX, ${inspection.nativeLibs.length} native libs`,
        1
      );
      await options.stepGate?.afterStage?.('inspect', STAGE_NODES.inspect);
      checkCancelled();

      // Stage 2: Decompile & Smart Merge (JADX + Apktool)
      emit('decompile', 'started', 'Running JADX + Apktool smart merge', 0);
      const decompile = await decompileAndMergeApk({
        apkPath: options.apkPath,
        outputDir: options.outputDir,
        jadxPath: options.jadxPath,
        apktoolJarPath: options.apktoolJarPath,
        javaPath: options.javaPath,
        jadxDeobf: options.jadxDeobf,
        includeSmali: options.includeSmali,
        threads: options.threads,
        maxHeapMb: options.maxHeapMb,
        timeoutMs: options.timeoutMs,
        signal: options.signal,
        callbackUrl: options.callbackUrl,
        runner: options.runner,
        onLog: log,
        onSubProgress: (ratio, detail) => {
          emit('decompile', 'progress', detail, ratio, detail);
        },
      });
      emit(
        'decompile',
        'completed',
        `Merged ${decompile.javaFilesCount} Java files and ${decompile.resourceFilesCount} resources`,
        1
      );
      await options.stepGate?.afterStage?.('decompile', STAGE_NODES.decompile);
      checkCancelled();

      // Stage 3: Deterministic 1:1 Source Reconstruction + SQLite Index
      emit('reconstruct', 'started', 'Reconstructing Java sources, R.* symbols & SQLite index', 0);
      const reconstruct = await reconstructProject({
        outputDir: options.outputDir,
        publicXmlPath: decompile.publicXmlPath,
        detectedLibraries: inspection.detectedLibraries,
        signal: options.signal,
        callbackUrl: options.callbackUrl,
        onLog: log,
        onSubProgress: (ratio, detail) => {
          emit('reconstruct', 'progress', detail, ratio, detail);
        },
      });
      emit(
        'reconstruct',
        'completed',
        `Restored ${reconstruct.resourceReferencesRestored} R.* references across ${reconstruct.javaFilesProcessed} Java files`,
        1
      );
      await options.stepGate?.afterStage?.('reconstruct', STAGE_NODES.reconstruct);
      checkCancelled();

      // Stage 4: Native .so Analysis & Ghidra Headless Decompilation (deterministic when .so present)
      let nativeResult: NativePipelineResult | unknown;
      if (options.enableNativeDecompile !== false && inspection.hasNativeLibs && decompile.nativeLibsDir) {
        emit('native', 'started', `Analyzing ${inspection.nativeLibs.length} native .so libraries`, 0);
        if (options.nativeHook) {
          nativeResult = await options.nativeHook({
            inspection,
            decompile,
            outputDir: options.outputDir,
            callbackUrl: options.callbackUrl,
            onLog: log,
          });
        } else {
          nativeResult = await runNativeAnalysisAndDecompile({
            jniLibsDir: decompile.nativeLibsDir,
            outputDir: options.outputDir,
            ghidraHeadlessPath: options.ghidraHeadlessPath,
            maxGhidraLibs: options.maxGhidraLibs,
            signal: options.signal,
            callbackUrl: options.callbackUrl,
            runner: options.runner,
            onLog: log,
            onSubProgress: (ratio, detail) => {
              emit('native', 'progress', detail, ratio, detail);
            },
          });
        }
        emit('native', 'completed', 'Native .so analysis and decompilation complete', 1);
        await options.stepGate?.afterStage?.('native', STAGE_NODES.native);
      } else {
        emit('native', 'skipped', 'No native .so decompilation required', 1);
      }
      checkCancelled();

      // Stage 5: Strictly Optional AI Deobfuscation (OFF by default)
      // Non-cancellation AI errors degrade gracefully so deterministic 1:1 sources are never discarded.
      let aiResult: unknown;
      if (aiEnabled && options.ai) {
        emit('ai_deobf', 'started', 'Running optional AI deobfuscation layer', 0);
        try {
          if (options.aiHook) {
            aiResult = await options.aiHook({
              outputDir: options.outputDir,
              aiConfig: options.ai,
              callbackUrl: options.callbackUrl,
              onLog: log,
            });
          } else {
            const preview = await planAiDeobfuscation({
              projectDir: options.outputDir,
              preferredPackage: reconstruct.manifestSummary.packageName,
              config: {
                provider: options.ai.provider ?? 'ollama',
                model: options.ai.model ?? 'gemma4:e2b',
                endpoint: options.ai.endpoint,
                apiKey: options.ai.apiKey,
              },
              signal: options.signal,
              callbackUrl: options.callbackUrl,
              onLog: log,
              onSubProgress: (ratio, detail) => {
                emit('ai_deobf', 'progress', detail, ratio * 0.85, detail);
              },
            });
            let applied: AiDeobfApplyResult | undefined;
            if (options.ai.autoApply && preview.diffs.length > 0) {
              emit('ai_deobf', 'progress', 'Applying validated AI renames (backup saved)...', 0.92);
              applied = await applyAiDeobfuscationPreview(options.outputDir, preview);
            }
            aiResult = { preview, applied };
          }
          emit('ai_deobf', 'completed', 'Optional AI deobfuscation complete', 1);
          await options.stepGate?.afterStage?.('ai_deobf', STAGE_NODES.ai_deobf);
        } catch (aiErr) {
          if (isCancelledError(aiErr) || options.signal?.aborted) {
            throw aiErr;
          }
          const aiMsg = aiErr instanceof Error ? aiErr.message : String(aiErr);
          log(`[AI] Optional AI layer failed (${aiMsg}) — keeping deterministic 1:1 sources intact.`);
          aiResult = { skippedDueToError: aiMsg };
          emit('ai_deobf', 'completed', `Optional AI skipped (${aiMsg}) — deterministic sources ready`, 1);
        }
      } else {
        emit('ai_deobf', 'skipped', 'Optional AI deobfuscation disabled (default OFF)', 1);
      }

      // Build persistent AST Symbol Hash Table for the reconstructed Android project (non-fatal)
      try {
        await buildWorkspaceSymbolTable(options.outputDir, {
          maxFiles: 250,
          persist: true,
          signal: options.signal,
          onLog: log,
        });
      } catch (astErr) {
        log(`[AST] Non-fatal Android symbol table warning: ${astErr instanceof Error ? astErr.message : String(astErr)}`);
      }

      emit('done', 'completed', 'Reverse pipeline finished', 1);

      const durationMs = Date.now() - startMs;
      await emitPipelineCallback(
        'pipeline:progress_stream',
        {
          stage: 'progress_stream',
          apkFile: path.basename(options.apkPath),
          ticks: progressTicks,
          finalPercent: lastPercent,
          monotonic,
          durationMs,
          memoryBudget: computeSafeMemoryLimits(),
        },
        { callbackUrl: options.callbackUrl }
      );

      return {
        apkPath: path.resolve(options.apkPath),
        outputDir: path.resolve(options.outputDir),
        aiEnabled,
        inspection,
        decompile,
        reconstruct,
        nativeResult,
        aiResult,
        durationMs,
      };
    } catch (err) {
      if (isCancelledError(err) || options.signal?.aborted) {
        const cancelErr =
          err instanceof CommandCancelledError
            ? err
            : new CommandCancelledError(`Cancelled during ${currentStage}`);
        emit(currentStage, 'cancelled', cancelErr.message);
        await emitPipelineCallback(
          'pipeline:cancelled',
          {
            stage: currentStage,
            apkFile: path.basename(options.apkPath),
            percentAtCancel: lastPercent,
            elapsedMs: Date.now() - startMs,
          },
          { callbackUrl: options.callbackUrl }
        );
        throw cancelErr;
      }
      const msg = err instanceof Error ? err.message : String(err);
      emit(currentStage, 'failed', msg);
      throw err;
    }
  }
}
