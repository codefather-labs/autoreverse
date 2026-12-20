export const IPC_CHANNELS = {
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

export interface DefaultPipelineUiConfig {
  includeSmali: boolean;
  jadxDeobf: boolean;
  enableNativeDecompile: boolean;
  /** Strictly OFF by default per user specification */
  aiEnabled: boolean;
  aiProvider: 'ollama' | 'openai-compatible';
  aiModel: string;
  aiEndpoint: string;
}

export const DEFAULT_PIPELINE_UI_CONFIG: DefaultPipelineUiConfig = {
  includeSmali: false,
  jadxDeobf: false,
  enableNativeDecompile: true,
  aiEnabled: false,
  aiProvider: 'ollama',
  aiModel: 'qwen2.5-coder:7b',
  aiEndpoint: 'http://127.0.0.1:11434',
};

/** Prefers fast non-reasoning coder models (e.g., qwen2.5-coder) when present in Ollama. */
export function pickPreferredOllamaModel(models: string[]): string {
  if (models.length === 0) return DEFAULT_PIPELINE_UI_CONFIG.aiModel;
  const coder = models.find((m) => /coder|deepseek-coder|codellama|starcoder/i.test(m));
  return coder ?? models[0];
}
