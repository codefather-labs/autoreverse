import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { app, BrowserWindow, dialog, ipcMain, shell } from 'electron';
import {
  applyAiDeobfuscationPreview,
  planAiDeobfuscation,
  rollbackAiDeobfuscation,
  scanObfuscatedProject,
  type AiDeobfConfig,
  type AiDeobfPreview,
} from '../core/ai/deobfuscator';
import {
  applyCallStackDeobfuscation,
  planSingleFunctionCallStackDeobf,
} from '../core/ast/callstack-deobf';
import {
  buildWorkspaceSymbolTable,
  getCallStackSlice,
  loadWorkspaceSymbolTable,
} from '../core/ast/symbol-table';
import { inspectApk } from '../core/apk/inspector';
import {
  evaluateProjectFidelity,
  formatBenchmarkMarkdown,
  runCorpusBenchmark,
} from '../core/benchmark/fidelity';
import { emitPipelineCallback } from '../core/debug/callback-client';
import { inspectDesktopTarget } from '../core/desktop/inspector';
import { AutoReversePipeline } from '../core/pipeline/orchestrator';
import { ToolManager } from '../core/tools/tool-manager';
import {
  buildWorkspaceTree,
  listWorkspaceDirectory,
  loadWorkspaceMetadata,
  readWorkspaceFile,
  searchWorkspaceText,
} from '../core/workspace/project-explorer';
import { ProjectManager } from '../core/workspace/project-manager';
import { extractCliArgs, runCli } from '../cli/index';
import { IPC_CHANNELS } from './ipc-channels';

let mainWindow: BrowserWindow | null = null;
const repoRoot = path.resolve(__dirname, '../..');

function registerIpcHandlers(): void {
  const toolManager = new ToolManager();
  const pipeline = new AutoReversePipeline();
  const projectManager = new ProjectManager();
  let activePipelineAbort: AbortController | null = null;

  // Recover any stale `running`/`queued` records from a previously closed/OOM session
  const startupRecovery = projectManager.recoverStaleRuns().catch(() => 0);

  ipcMain.handle(IPC_CHANNELS.APP_BOOT_STATE, async () => {
    await startupRecovery;
    const smokeWorkspace = process.env.AUTOREVERSE_SMOKE_WORKSPACE;
    const smokeTab = process.env.AUTOREVERSE_SMOKE_TAB;
    const smokeSubView = process.env.AUTOREVERSE_SMOKE_SUBVIEW;
    const defaultBenchWorkspace = path.join(repoRoot, '.autoreverse-tmp', 'benchmark-reversed', '01-hello-calc');
    const projects = await projectManager.listProjects();
    const firstReadyProject = projects.find((p) => p.status === 'ready' && fsSync.existsSync(p.outputDir));
    const initialWorkspace =
      smokeWorkspace && fsSync.existsSync(smokeWorkspace)
        ? smokeWorkspace
        : firstReadyProject?.outputDir ??
          (fsSync.existsSync(defaultBenchWorkspace) ? defaultBenchWorkspace : undefined);
    return {
      repoRoot,
      initialWorkspace,
      initialTab: smokeTab || 'projects',
      initialSubView: smokeSubView || undefined,
    };
  });

  ipcMain.handle(IPC_CHANNELS.TOOLS_DETECT, async () => {
    return toolManager.detectAll();
  });

  ipcMain.handle(IPC_CHANNELS.TOOLS_INSTALL_MANAGED, async () => {
    await toolManager.ensureManagedTools();
    return toolManager.detectAll();
  });

  ipcMain.handle(IPC_CHANNELS.DIALOG_PICK_APK, async () => {
    const res = await dialog.showOpenDialog({
      title: 'Select Android APK',
      properties: ['openFile'],
      filters: [{ name: 'Android APK', extensions: ['apk'] }],
    });
    return res.canceled ? null : res.filePaths[0];
  });

  ipcMain.handle(IPC_CHANNELS.DIALOG_PICK_APKS, async () => {
    const res = await dialog.showOpenDialog({
      title: 'Select Android APK File(s)',
      properties: ['openFile', 'multiSelections'],
      filters: [{ name: 'Android APK', extensions: ['apk'] }],
    });
    return res.canceled ? [] : res.filePaths;
  });

  ipcMain.handle(IPC_CHANNELS.DIALOG_PICK_TARGETS, async () => {
    const res = await dialog.showOpenDialog({
      title: 'Select Reverse-Engineering Target(s) — APK, Windows, macOS, Linux, Electron',
      properties: ['openFile', 'multiSelections'],
      filters: [
        {
          name: 'All Reverse Targets (APK, PE, Mach-O, ELF, ASAR, Bundles)',
          extensions: ['apk', 'exe', 'dll', 'so', 'dylib', 'asar', 'deb', 'AppImage', 'zip'],
        },
        { name: 'All Files (including extensionless ELF / Mach-O)', extensions: ['*'] },
      ],
    });
    return res.canceled ? [] : res.filePaths;
  });

  ipcMain.handle(IPC_CHANNELS.DIALOG_PICK_APP_FOLDER, async () => {
    const res = await dialog.showOpenDialog({
      title: 'Select macOS .app Bundle or Desktop Application Folder',
      properties: ['openDirectory', 'multiSelections'],
    });
    return res.canceled ? [] : res.filePaths;
  });

  ipcMain.handle(IPC_CHANNELS.DIALOG_PICK_FOLDER, async (_event, title?: string) => {
    const res = await dialog.showOpenDialog({
      title: title || 'Select Directory',
      properties: ['openDirectory', 'createDirectory'],
    });
    return res.canceled ? null : res.filePaths[0];
  });

  ipcMain.handle(IPC_CHANNELS.DIALOG_SAVE_ZIP, async (_event, defaultName?: string) => {
    const res = await dialog.showSaveDialog({
      title: 'Export Reversed Project as ZIP',
      defaultPath: defaultName || 'reversed-project.zip',
      filters: [{ name: 'ZIP Archive', extensions: ['zip'] }],
    });
    return res.canceled ? null : res.filePath;
  });

  ipcMain.handle(IPC_CHANNELS.APK_INSPECT, async (_event, apkPath: string) => {
    const sdk = await toolManager.detectAndroidSdk();
    return inspectApk(apkPath, { aapt2Path: sdk.aapt2Path });
  });

  ipcMain.handle(IPC_CHANNELS.DESKTOP_INSPECT, async (_event, targetPath: string) => {
    return inspectDesktopTarget(targetPath);
  });

  ipcMain.handle(
    IPC_CHANNELS.PIPELINE_RUN,
    async (
      event,
      params: {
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
        };
      }
    ) => {
      const baseName = path.basename(params.apkPath, '.apk');
      const outputDir =
        params.outputDir && params.outputDir.trim().length > 0
          ? params.outputDir
          : path.join(os.homedir(), 'AutoReverseProjects', `${baseName}-reversed`);

      await toolManager.ensureManagedTools();
      activePipelineAbort = new AbortController();

      try {
        const res = await pipeline.run({
          apkPath: params.apkPath,
          outputDir,
          includeSmali: params.includeSmali,
          jadxDeobf: params.jadxDeobf,
          enableNativeDecompile: params.enableNativeDecompile,
          ai: params.ai?.enabled ? { ...params.ai, autoApply: true } : { enabled: false },
          signal: activePipelineAbort.signal,
          onProgress: (ev) => event.sender.send(IPC_CHANNELS.PIPELINE_PROGRESS, ev),
          onLog: (line) => event.sender.send(IPC_CHANNELS.PIPELINE_LOG, line),
        });

        await projectManager.importExistingWorkspace(res.outputDir, {
          apkPath: params.apkPath,
          name: baseName,
        });

        return res;
      } finally {
        activePipelineAbort = null;
      }
    }
  );

  ipcMain.handle(IPC_CHANNELS.PIPELINE_CANCEL, async () => {
    if (activePipelineAbort && !activePipelineAbort.signal.aborted) {
      activePipelineAbort.abort();
      return { cancelled: true };
    }
    return projectManager.cancelBatch();
  });

  ipcMain.handle(IPC_CHANNELS.PROJECTS_LIST, async () => {
    await startupRecovery;
    return projectManager.listProjects();
  });

  ipcMain.handle(
    IPC_CHANNELS.PROJECTS_ENQUEUE_BATCH,
    async (
      event,
      params: {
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
      }
    ) => {
      return projectManager.enqueueBatch(params.apkPaths, {
        includeSmali: params.includeSmali,
        jadxDeobf: params.jadxDeobf,
        enableNativeDecompile: params.enableNativeDecompile,
        ai: params.ai?.enabled
          ? { ...params.ai, autoApply: params.ai.autoApply !== false }
          : { enabled: false },
        onQueueUpdate: (snap) => event.sender.send(IPC_CHANNELS.PROJECTS_QUEUE_UPDATE, snap),
        onProgress: (_pid, ev) => event.sender.send(IPC_CHANNELS.PIPELINE_PROGRESS, ev),
        onLog: (line) => event.sender.send(IPC_CHANNELS.PIPELINE_LOG, line),
      });
    }
  );

  ipcMain.handle(IPC_CHANNELS.PROJECTS_CANCEL_BATCH, async () => {
    return projectManager.cancelBatch();
  });

  ipcMain.handle(
    IPC_CHANNELS.PROJECTS_LOGS,
    async (_event, projectId: string, limit?: number) => {
      return projectManager.getProjectLogs(projectId, limit);
    }
  );

  ipcMain.handle(
    IPC_CHANNELS.PROJECTS_DELETE,
    async (_event, id: string, removeFiles?: boolean) => {
      return projectManager.deleteProject(id, { removeFiles: Boolean(removeFiles) });
    }
  );

  ipcMain.handle(
    IPC_CHANNELS.PROJECTS_EXPORT_ZIP,
    async (_event, projectId: string, destZipPath: string) => {
      return projectManager.exportProjectZip(projectId, destZipPath);
    }
  );

  ipcMain.handle(IPC_CHANNELS.PROJECTS_REBUILD_APK, async (_event, projectId: string) => {
    return projectManager.rebuildProjectApk(projectId);
  });

  ipcMain.handle(IPC_CHANNELS.PROJECTS_IMPORT_WORKSPACE, async (_event, outputDir: string) => {
    return projectManager.importExistingWorkspace(outputDir);
  });

  ipcMain.handle(IPC_CHANNELS.WORKSPACE_TREE, async (_event, rootDir: string) => {
    return buildWorkspaceTree(rootDir);
  });

  ipcMain.handle(
    IPC_CHANNELS.WORKSPACE_LIST_DIR,
    async (_event, rootDir: string, parentDir?: string) => {
      return listWorkspaceDirectory(rootDir, parentDir);
    }
  );

  ipcMain.handle(
    IPC_CHANNELS.WORKSPACE_READ_FILE,
    async (_event, rootDir: string, relativePath: string) => {
      return readWorkspaceFile(rootDir, relativePath);
    }
  );

  ipcMain.handle(
    IPC_CHANNELS.WORKSPACE_SEARCH,
    async (_event, rootDir: string, query: string) => {
      return searchWorkspaceText(rootDir, query);
    }
  );

  ipcMain.handle(IPC_CHANNELS.WORKSPACE_METADATA, async (_event, rootDir: string) => {
    return loadWorkspaceMetadata(rootDir);
  });

  ipcMain.handle(
    IPC_CHANNELS.WORKSPACE_SYMBOLS,
    async (_event, rootDir: string, options?: { rebuild?: boolean }) => {
      if (!options?.rebuild) {
        const existing = await loadWorkspaceSymbolTable(rootDir);
        if (existing) return existing;
      }
      return buildWorkspaceSymbolTable(rootDir, { persist: true });
    }
  );

  ipcMain.handle(
    IPC_CHANNELS.WORKSPACE_SYMBOL_STACK,
    async (_event, rootDir: string, fnHash: string, depth?: number) => {
      const table =
        (await loadWorkspaceSymbolTable(rootDir)) ??
        (await buildWorkspaceSymbolTable(rootDir, { persist: true }));
      return getCallStackSlice(table, fnHash, depth ?? 2);
    }
  );

  ipcMain.handle(IPC_CHANNELS.WORKSPACE_OPEN_FOLDER, async (_event, folderPath: string) => {
    if (!folderPath) return false;
    const resolved = path.resolve(folderPath);
    const targetDir =
      fsSync.existsSync(resolved) && fsSync.statSync(resolved).isFile()
        ? path.dirname(resolved)
        : resolved;
    if (!fsSync.existsSync(targetDir)) return false;

    const openErr = await shell.openPath(targetDir);
    if (openErr && process.platform === 'linux') {
      const child = spawn('xdg-open', [targetDir], { detached: true, stdio: 'ignore' });
      child.unref();
    }
    return true;
  });

  ipcMain.handle(IPC_CHANNELS.AI_SCAN, async (_event, projectDir: string) => {
    return scanObfuscatedProject(projectDir);
  });

  ipcMain.handle(
    IPC_CHANNELS.AI_PREVIEW,
    async (event, params: { projectDir: string; config: AiDeobfConfig }) => {
      return planAiDeobfuscation({
        projectDir: params.projectDir,
        config: params.config,
        onLog: (line) => event.sender.send(IPC_CHANNELS.PIPELINE_LOG, line),
      });
    }
  );

  ipcMain.handle(
    IPC_CHANNELS.AI_DEOBF_CALLSTACK,
    async (
      event,
      params: { projectDir: string; fnHash: string; config: AiDeobfConfig; depth?: number; apply?: boolean }
    ) => {
      const res = await planSingleFunctionCallStackDeobf({
        projectDir: params.projectDir,
        fnHash: params.fnHash,
        config: params.config,
        depth: params.depth ?? 3,
        onLog: (line) => event.sender.send(IPC_CHANNELS.PIPELINE_LOG, line),
      });
      if (params.apply && res.diffs.length > 0) {
        await applyCallStackDeobfuscation(params.projectDir, res);
      }
      return res;
    }
  );

  ipcMain.handle(
    IPC_CHANNELS.AI_APPLY,
    async (_event, projectDir: string, preview: AiDeobfPreview) => {
      return applyAiDeobfuscationPreview(projectDir, preview);
    }
  );

  ipcMain.handle(IPC_CHANNELS.AI_ROLLBACK, async (_event, projectDir: string) => {
    return rollbackAiDeobfuscation(projectDir);
  });

  ipcMain.handle(IPC_CHANNELS.BENCHMARK_LOAD_CACHED, async () => {
    const jsonPath = path.join(repoRoot, '.autoreverse-tmp', 'benchmark-report.json');
    if (!fsSync.existsSync(jsonPath)) return null;
    return JSON.parse(await fs.readFile(jsonPath, 'utf8'));
  });

  ipcMain.handle(IPC_CHANNELS.BENCHMARK_RUN_CORPUS, async (event) => {
    const corpusRoot = path.join(repoRoot, 'test-corpus');
    const report = await runCorpusBenchmark({
      corpusRoot,
      onLog: (line) => event.sender.send(IPC_CHANNELS.PIPELINE_LOG, line),
    });
    const jsonPath = path.join(repoRoot, '.autoreverse-tmp', 'benchmark-report.json');
    const mdPath = path.join(repoRoot, 'docs', 'benchmark-report.md');
    await fs.mkdir(path.dirname(jsonPath), { recursive: true });
    await fs.writeFile(jsonPath, JSON.stringify(report, null, 2), 'utf8');
    await fs.writeFile(mdPath, formatBenchmarkMarkdown(report), 'utf8');
    return report;
  });

  ipcMain.handle(
    IPC_CHANNELS.BENCHMARK_EVALUATE_CUSTOM,
    async (
      _event,
      params: { originalDir: string; reversedDir: string; packageName?: string; name?: string }
    ) => {
      return evaluateProjectFidelity({
        id: path.basename(params.reversedDir),
        name: params.name || path.basename(params.reversedDir),
        packageName: params.packageName || 'custom.app',
        originalDir: params.originalDir,
        reversedDir: params.reversedDir,
        aiEnabled: false,
        runRoundTripBuild: true,
      });
    }
  );
}

async function createMainWindow(): Promise<void> {
  const iconPath = path.join(repoRoot, 'assets', 'autoreverse-icon.png');
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#0b0f17',
    title: 'AutoReverse — Multi-Platform Reverse-Engineering Studio',
    ...(fsSync.existsSync(iconPath) ? { icon: iconPath } : {}),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  const consoleErrors: string[] = [];
  mainWindow.webContents.on('console-message', (event) => {
    if (event.level === 'error') {
      consoleErrors.push(event.message);
      console.error('[Renderer Console Error]', event.message);
    }
  });

  const devServerUrl = process.env.VITE_DEV_SERVER_URL;
  if (devServerUrl) {
    await mainWindow.loadURL(devServerUrl);
  } else {
    const indexHtml = path.join(repoRoot, 'dist', 'index.html');
    await mainWindow.loadFile(indexHtml);
  }

  // Optional live smoke verification capture (strictly env-gated, never active during normal use)
  const smokeScreenshotPath = process.env.AUTOREVERSE_SMOKE_SCREENSHOT;
  const smokeCallbackLabel = process.env.AUTOREVERSE_SMOKE_CALLBACK_LABEL || 'ui:smoke_ready';
  if (smokeScreenshotPath) {
    setTimeout(async () => {
      try {
        if (!mainWindow) return;
        const image = await mainWindow.webContents.capturePage();
        await fs.mkdir(path.dirname(smokeScreenshotPath), { recursive: true });
        await fs.writeFile(smokeScreenshotPath, image.toPNG());
        await emitPipelineCallback(smokeCallbackLabel, {
          stage: smokeCallbackLabel.replace(/[:]/g, '_'),
          screenshotPath: smokeScreenshotPath,
          consoleErrorCount: consoleErrors.length,
          title: mainWindow.getTitle(),
        });
      } finally {
        app.quit();
      }
    }, 3500);
  }
}

app.whenReady().then(async () => {
  const cliArgs = extractCliArgs(process.argv, { isPackaged: app.isPackaged });
  if (cliArgs) {
    try {
      const code = await runCli(cliArgs);
      app.exit(code);
    } catch (err) {
      console.error(err);
      app.exit(1);
    }
    return;
  }

  registerIpcHandlers();
  await createMainWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
