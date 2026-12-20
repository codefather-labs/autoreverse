import { contextBridge, ipcRenderer, webUtils } from 'electron';

// Note: Under Electron `sandbox: true`, preload scripts may only require('electron').
// Keep channel names self-contained here (verified in tests/unit/ipc-contract.test.ts).
const CHANNELS = {
  TOOLS_DETECT: 'autoreverse:tools:detect',
  TOOLS_INSTALL_MANAGED: 'autoreverse:tools:install-managed',
  DIALOG_PICK_APK: 'autoreverse:dialog:pick-apk',
  DIALOG_PICK_APKS: 'autoreverse:dialog:pick-apks',
  DIALOG_PICK_TARGETS: 'autoreverse:dialog:pick-targets',
  DIALOG_PICK_APP_FOLDER: 'autoreverse:dialog:pick-app-folder',
  DIALOG_PICK_FOLDER: 'autoreverse:dialog:pick-folder',
  DIALOG_SAVE_ZIP: 'autoreverse:dialog:save-zip',
  APK_INSPECT: 'autoreverse:apk:inspect',
  DESKTOP_INSPECT: 'autoreverse:desktop:inspect',
  PIPELINE_RUN: 'autoreverse:pipeline:run',
  PIPELINE_CANCEL: 'autoreverse:pipeline:cancel',
  PIPELINE_PROGRESS: 'autoreverse:pipeline:progress',
  PIPELINE_LOG: 'autoreverse:pipeline:log',
  PROJECTS_LIST: 'autoreverse:projects:list',
  PROJECTS_ENQUEUE_BATCH: 'autoreverse:projects:enqueue-batch',
  PROJECTS_CANCEL_BATCH: 'autoreverse:projects:cancel-batch',
  PROJECTS_LOGS: 'autoreverse:projects:logs',
  PROJECTS_DELETE: 'autoreverse:projects:delete',
  PROJECTS_EXPORT_ZIP: 'autoreverse:projects:export-zip',
  PROJECTS_REBUILD_APK: 'autoreverse:projects:rebuild-apk',
  PROJECTS_IMPORT_WORKSPACE: 'autoreverse:projects:import-workspace',
  PROJECTS_QUEUE_UPDATE: 'autoreverse:projects:queue-update',
  WORKSPACE_TREE: 'autoreverse:workspace:tree',
  WORKSPACE_LIST_DIR: 'autoreverse:workspace:list-dir',
  WORKSPACE_READ_FILE: 'autoreverse:workspace:read-file',
  WORKSPACE_SEARCH: 'autoreverse:workspace:search',
  WORKSPACE_METADATA: 'autoreverse:workspace:metadata',
  WORKSPACE_SYMBOLS: 'autoreverse:workspace:symbols',
  WORKSPACE_SYMBOL_STACK: 'autoreverse:workspace:symbol-stack',
  WORKSPACE_OPEN_FOLDER: 'autoreverse:workspace:open-folder',
  AI_SCAN: 'autoreverse:ai:scan',
  AI_PREVIEW: 'autoreverse:ai:preview',
  AI_DEOBF_CALLSTACK: 'autoreverse:ai:deobf-callstack',
  AI_APPLY: 'autoreverse:ai:apply',
  AI_ROLLBACK: 'autoreverse:ai:rollback',
  BENCHMARK_LOAD_CACHED: 'autoreverse:benchmark:load-cached',
  BENCHMARK_RUN_CORPUS: 'autoreverse:benchmark:run-corpus',
  BENCHMARK_EVALUATE_CUSTOM: 'autoreverse:benchmark:evaluate-custom',
  APP_BOOT_STATE: 'autoreverse:app:boot-state',
} as const;

const api = {
  getBootState: () => ipcRenderer.invoke(CHANNELS.APP_BOOT_STATE),
  getPathForFile: (file: File) => webUtils.getPathForFile(file),
  detectTools: () => ipcRenderer.invoke(CHANNELS.TOOLS_DETECT),
  installManagedTools: () => ipcRenderer.invoke(CHANNELS.TOOLS_INSTALL_MANAGED),
  pickApkFile: () => ipcRenderer.invoke(CHANNELS.DIALOG_PICK_APK),
  pickApkFiles: () => ipcRenderer.invoke(CHANNELS.DIALOG_PICK_APKS),
  pickTargets: () => ipcRenderer.invoke(CHANNELS.DIALOG_PICK_TARGETS),
  pickAppFolder: () => ipcRenderer.invoke(CHANNELS.DIALOG_PICK_APP_FOLDER),
  pickFolder: (title?: string) => ipcRenderer.invoke(CHANNELS.DIALOG_PICK_FOLDER, title),
  pickSaveZip: (defaultName?: string) => ipcRenderer.invoke(CHANNELS.DIALOG_SAVE_ZIP, defaultName),
  inspectApk: (apkPath: string) => ipcRenderer.invoke(CHANNELS.APK_INSPECT, apkPath),
  inspectDesktopTarget: (targetPath: string) =>
    ipcRenderer.invoke(CHANNELS.DESKTOP_INSPECT, targetPath),
  runPipeline: (params: Record<string, unknown>) =>
    ipcRenderer.invoke(CHANNELS.PIPELINE_RUN, params),
  cancelPipeline: () => ipcRenderer.invoke(CHANNELS.PIPELINE_CANCEL),
  listProjects: () => ipcRenderer.invoke(CHANNELS.PROJECTS_LIST),
  enqueueBatch: (params: Record<string, unknown>) =>
    ipcRenderer.invoke(CHANNELS.PROJECTS_ENQUEUE_BATCH, params),
  cancelBatch: () => ipcRenderer.invoke(CHANNELS.PROJECTS_CANCEL_BATCH),
  getProjectLogs: (projectId: string, limit?: number) =>
    ipcRenderer.invoke(CHANNELS.PROJECTS_LOGS, projectId, limit),
  deleteProject: (id: string, removeFiles?: boolean) =>
    ipcRenderer.invoke(CHANNELS.PROJECTS_DELETE, id, removeFiles),
  exportProjectZip: (projectId: string, destZipPath: string) =>
    ipcRenderer.invoke(CHANNELS.PROJECTS_EXPORT_ZIP, projectId, destZipPath),
  rebuildProjectApk: (projectId: string) =>
    ipcRenderer.invoke(CHANNELS.PROJECTS_REBUILD_APK, projectId),
  importProjectWorkspace: (outputDir: string) =>
    ipcRenderer.invoke(CHANNELS.PROJECTS_IMPORT_WORKSPACE, outputDir),
  getWorkspaceTree: (rootDir: string) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_TREE, rootDir),
  listWorkspaceDir: (rootDir: string, parentDir?: string) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_LIST_DIR, rootDir, parentDir),
  readWorkspaceFile: (rootDir: string, relativePath: string) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_READ_FILE, rootDir, relativePath),
  searchWorkspace: (rootDir: string, query: string) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_SEARCH, rootDir, query),
  getWorkspaceMetadata: (rootDir: string) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_METADATA, rootDir),
  getWorkspaceSymbols: (rootDir: string, options?: { rebuild?: boolean }) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_SYMBOLS, rootDir, options),
  getWorkspaceSymbolStack: (rootDir: string, fnHash: string, depth?: number) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_SYMBOL_STACK, rootDir, fnHash, depth),
  openFolderExternal: (folderPath: string) =>
    ipcRenderer.invoke(CHANNELS.WORKSPACE_OPEN_FOLDER, folderPath),
  aiScan: (projectDir: string) => ipcRenderer.invoke(CHANNELS.AI_SCAN, projectDir),
  aiPreview: (params: Record<string, unknown>) =>
    ipcRenderer.invoke(CHANNELS.AI_PREVIEW, params),
  aiDeobfCallStack: (params: Record<string, unknown>) =>
    ipcRenderer.invoke(CHANNELS.AI_DEOBF_CALLSTACK, params),
  aiApply: (projectDir: string, preview: unknown) =>
    ipcRenderer.invoke(CHANNELS.AI_APPLY, projectDir, preview),
  aiRollback: (projectDir: string) =>
    ipcRenderer.invoke(CHANNELS.AI_ROLLBACK, projectDir),
  loadCachedBenchmark: () => ipcRenderer.invoke(CHANNELS.BENCHMARK_LOAD_CACHED),
  runCorpusBenchmark: () => ipcRenderer.invoke(CHANNELS.BENCHMARK_RUN_CORPUS),
  evaluateCustomBenchmark: (params: Record<string, unknown>) =>
    ipcRenderer.invoke(CHANNELS.BENCHMARK_EVALUATE_CUSTOM, params),
  onPipelineProgress: (cb: (event: unknown) => void) => {
    const listener = (_: unknown, payload: unknown) => cb(payload);
    ipcRenderer.on(CHANNELS.PIPELINE_PROGRESS, listener);
    return () => ipcRenderer.removeListener(CHANNELS.PIPELINE_PROGRESS, listener);
  },
  onPipelineLog: (cb: (line: string) => void) => {
    const listener = (_: unknown, line: string) => cb(line);
    ipcRenderer.on(CHANNELS.PIPELINE_LOG, listener);
    return () => ipcRenderer.removeListener(CHANNELS.PIPELINE_LOG, listener);
  },
  onProjectsQueueUpdate: (cb: (snapshot: unknown) => void) => {
    const listener = (_: unknown, payload: unknown) => cb(payload);
    ipcRenderer.on(CHANNELS.PROJECTS_QUEUE_UPDATE, listener);
    return () => ipcRenderer.removeListener(CHANNELS.PROJECTS_QUEUE_UPDATE, listener);
  },
};

contextBridge.exposeInMainWorld('autoReverse', api);
