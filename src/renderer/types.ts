import type { AiDeobfApplyResult, AiDeobfConfig, AiDeobfPreview, ObfuscatedFileCandidate } from '../core/ai/deobfuscator.js';
import type { ApkInspectionReport } from '../core/apk/inspector.js';
import type { CallStackDeobfResult } from '../core/ast/callstack-deobf.js';
import type { CallStackSlice, SymbolHashTable } from '../core/ast/symbol-table.js';
import type { CorpusBenchmarkReport, ProjectFidelityReport } from '../core/benchmark/fidelity.js';
import type { DesktopPipelineReport } from '../core/desktop/desktop-pipeline.js';
import type { DesktopInspectionReport } from '../core/desktop/inspector.js';
import type { NativePipelineResult } from '../core/native/ghidra-runner.js';
import type { PipelineProgressEvent, ReversePipelineResult } from '../core/pipeline/orchestrator.js';
import type { KotlinClassMetadata, ManifestSummary } from '../core/pipeline/reconstructor.js';
import type { ToolEnvironmentReport } from '../core/tools/tool-manager.js';
import type { RunLogRow } from '../core/storage/sqlite-store.js';
import type { SearchMatch, WorkspaceTreeNode } from '../core/workspace/project-explorer.js';
import type {
  BatchQueueSnapshot,
  ExportZipResult,
  ManagedProjectRecord,
  ProjectRebuildResult,
} from '../core/workspace/project-manager.js';

export interface BootState {
  repoRoot: string;
  initialWorkspace?: string;
  initialTab: 'projects' | 'workspace' | 'inspector' | 'benchmark' | 'ai';
  initialSubView?: 'code' | 'inspector' | 'symbols' | 'ai';
}

export interface WorkspaceMetadataBundle {
  manifestSummary?: {
    manifestSummary: ManifestSummary;
    kotlinClasses: KotlinClassMetadata[];
    resourceSymbolsLoaded: number;
    resourceReferencesRestored: number;
    generatedFilesRemoved: string[];
  };
  nativeReport?: NativePipelineResult;
  desktopReport?: DesktopPipelineReport;
  symbolTableSummary?: {
    languages: string[];
    filesParsed: number;
    stats: SymbolHashTable['stats'];
  };
}

export interface AutoReverseBridge {
  getBootState: () => Promise<BootState>;
  getPathForFile: (file: File) => string;
  detectTools: () => Promise<ToolEnvironmentReport>;
  installManagedTools: () => Promise<ToolEnvironmentReport>;
  pickApkFile: () => Promise<string | null>;
  pickApkFiles: () => Promise<string[]>;
  pickTargets: () => Promise<string[]>;
  pickAppFolder: () => Promise<string[]>;
  pickFolder: (title?: string) => Promise<string | null>;
  pickSaveZip: (defaultName?: string) => Promise<string | null>;
  inspectApk: (apkPath: string) => Promise<ApkInspectionReport>;
  inspectDesktopTarget: (targetPath: string) => Promise<DesktopInspectionReport>;
  runPipeline: (params: {
    apkPath: string;
    outputDir?: string;
    includeSmali?: boolean;
    jadxDeobf?: boolean;
    enableNativeDecompile?: boolean;
    ai?: {
      enabled: boolean;
      provider?: 'ollama' | 'openai-compatible';
      model?: string;
      endpoint?: string;
      apiKey?: string;
      autoApply?: boolean;
    };
  }) => Promise<ReversePipelineResult>;
  cancelPipeline: () => Promise<{ cancelled: boolean }>;
  listProjects: () => Promise<ManagedProjectRecord[]>;
  enqueueBatch: (params: {
    apkPaths: string[];
    includeSmali?: boolean;
    jadxDeobf?: boolean;
    enableNativeDecompile?: boolean;
    ai?: {
      enabled: boolean;
      provider?: 'ollama' | 'openai-compatible';
      model?: string;
      endpoint?: string;
      apiKey?: string;
      autoApply?: boolean;
    };
  }) => Promise<{ snapshot: BatchQueueSnapshot; projects: ManagedProjectRecord[] }>;
  cancelBatch: () => Promise<{ cancelled: boolean }>;
  getProjectLogs: (projectId: string, limit?: number) => Promise<RunLogRow[]>;
  deleteProject: (
    id: string,
    removeFiles?: boolean
  ) => Promise<{ deleted: boolean; removedFiles: boolean }>;
  exportProjectZip: (projectId: string, destZipPath: string) => Promise<ExportZipResult>;
  rebuildProjectApk: (projectId: string) => Promise<ProjectRebuildResult>;
  importProjectWorkspace: (outputDir: string) => Promise<ManagedProjectRecord>;
  getWorkspaceTree: (rootDir: string) => Promise<WorkspaceTreeNode[]>;
  listWorkspaceDir: (rootDir: string, parentDir?: string) => Promise<WorkspaceTreeNode[]>;
  readWorkspaceFile: (
    rootDir: string,
    relativePath: string
  ) => Promise<{ relativePath: string; content: string; language: string; sizeBytes: number }>;
  searchWorkspace: (rootDir: string, query: string) => Promise<SearchMatch[]>;
  getWorkspaceMetadata: (rootDir: string) => Promise<WorkspaceMetadataBundle>;
  getWorkspaceSymbols: (rootDir: string, options?: { rebuild?: boolean }) => Promise<SymbolHashTable>;
  getWorkspaceSymbolStack: (
    rootDir: string,
    fnHash: string,
    depth?: number
  ) => Promise<CallStackSlice | null>;
  openFolderExternal: (folderPath: string) => Promise<boolean>;
  aiScan: (projectDir: string) => Promise<ObfuscatedFileCandidate[]>;
  aiPreview: (params: { projectDir: string; config: AiDeobfConfig }) => Promise<AiDeobfPreview>;
  aiDeobfCallStack: (params: {
    projectDir: string;
    fnHash: string;
    config: AiDeobfConfig;
    depth?: number;
    apply?: boolean;
  }) => Promise<CallStackDeobfResult>;
  aiApply: (projectDir: string, preview: AiDeobfPreview) => Promise<AiDeobfApplyResult>;
  aiRollback: (projectDir: string) => Promise<{ restoredFiles: string[]; removedFiles: string[] }>;
  loadCachedBenchmark: () => Promise<CorpusBenchmarkReport | null>;
  runCorpusBenchmark: () => Promise<CorpusBenchmarkReport>;
  evaluateCustomBenchmark: (params: {
    originalDir: string;
    reversedDir: string;
    packageName?: string;
    name?: string;
  }) => Promise<ProjectFidelityReport>;
  onPipelineProgress: (cb: (event: PipelineProgressEvent) => void) => () => void;
  onPipelineLog: (cb: (line: string) => void) => () => void;
  onProjectsQueueUpdate: (cb: (snapshot: BatchQueueSnapshot) => void) => () => void;
}

declare global {
  interface Window {
    autoReverse?: AutoReverseBridge;
  }
}
