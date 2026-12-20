import Editor from '@monaco-editor/react';
import {
  Activity,
  Code2,
  FolderOpen,
  Gauge,
  Hash,
  Layers,
  Search,
  Shield,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import React, { useCallback, useEffect, useState } from 'react';
import type { ApkInspectionReport } from '../core/apk/inspector.js';
import type { CorpusBenchmarkReport, ProjectFidelityReport } from '../core/benchmark/fidelity.js';
import type { PipelineProgressEvent } from '../core/pipeline/orchestrator.js';
import type { ToolEnvironmentReport } from '../core/tools/tool-manager.js';
import type { SearchMatch, WorkspaceTreeNode } from '../core/workspace/project-explorer.js';
import type {
  BatchQueueSnapshot,
  ManagedProjectRecord,
} from '../core/workspace/project-manager.js';
import { DEFAULT_PIPELINE_UI_CONFIG, pickPreferredOllamaModel } from '../electron/ipc-channels.js';
import { AiDeobfPanel } from './components/AiDeobfPanel';
import { BenchmarkStudio } from './components/BenchmarkStudio';
import { FileTree } from './components/FileTree';
import { InspectorPanel } from './components/InspectorPanel';
import { ProjectsManager } from './components/ProjectsManager';
import { SymbolTablePanel } from './components/SymbolTablePanel';
import { ToolsModal } from './components/ToolsModal';
import type { WorkspaceMetadataBundle } from './types';

type TopView = 'projects' | 'workspace' | 'benchmark';
type ExplorerSubView = 'code' | 'inspector' | 'symbols' | 'ai';

interface OpenTab {
  relativePath: string;
  content: string;
  language: string;
}

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<TopView>('projects');
  const [explorerSubView, setExplorerSubView] = useState<ExplorerSubView>('code');
  const [tools, setTools] = useState<ToolEnvironmentReport | null>(null);
  const [showToolsModal, setShowToolsModal] = useState(false);
  const [installingTools, setInstallingTools] = useState(false);

  const [projects, setProjects] = useState<ManagedProjectRecord[]>([]);
  const [batchQueue, setBatchQueue] = useState<BatchQueueSnapshot | null>(null);
  const [liveProgress, setLiveProgress] = useState<PipelineProgressEvent | null>(null);
  const [busyBatch, setBusyBatch] = useState(false);

  const [workspaceDir, setWorkspaceDir] = useState<string>('');
  const [config, setConfig] = useState({ ...DEFAULT_PIPELINE_UI_CONFIG });
  const [aiApiKey, setAiApiKey] = useState('');
  const [runningBenchmark, setRunningBenchmark] = useState(false);

  const [tree, setTree] = useState<WorkspaceTreeNode[]>([]);
  const [sidebarMode, setSidebarMode] = useState<'files' | 'search'>('files');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchMatches, setSearchMatches] = useState<SearchMatch[]>([]);
  const [openTabs, setOpenTabs] = useState<OpenTab[]>([]);
  const [activeTabPath, setActiveTabPath] = useState<string>('');

  const [inspection] = useState<ApkInspectionReport | null>(null);
  const [metadata, setMetadata] = useState<WorkspaceMetadataBundle | null>(null);
  const [benchmarkReport, setBenchmarkReport] = useState<CorpusBenchmarkReport | null>(null);
  const [logs, setLogs] = useState<string[]>([]);

  const appendLog = useCallback((line: string) => {
    setLogs((prev) => [...prev.slice(-149), `[${new Date().toLocaleTimeString()}] ${line}`]);
  }, []);

  const openFile = useCallback(
    async (relPath: string, overrideRoot?: string) => {
      const root = overrideRoot ?? workspaceDir;
      if (!root || !window.autoReverse) return;
      const existing = openTabs.find((t) => t.relativePath === relPath);
      if (existing) {
        setActiveTabPath(relPath);
        setExplorerSubView('code');
        return;
      }
      try {
        const loaded = await window.autoReverse.readWorkspaceFile(root, relPath);
        setOpenTabs((prev) => [...prev.slice(-12), loaded]);
        setActiveTabPath(loaded.relativePath);
        setExplorerSubView('code');
      } catch (err) {
        appendLog(`Failed to open ${relPath}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
    [workspaceDir, openTabs, appendLog]
  );

  const loadWorkspace = useCallback(async (dir: string) => {
    if (!window.autoReverse) return;
    setWorkspaceDir(dir);
    // Load top-level directory lazily (backed by SQLite index on large APKs!)
    const [topNodes, meta] = await Promise.all([
      window.autoReverse.listWorkspaceDir(dir, ''),
      window.autoReverse.getWorkspaceMetadata(dir),
    ]);
    setTree(topNodes);
    setMetadata(meta);
    setOpenTabs([]);
    setActiveTabPath('');

    // Auto-open AndroidManifest.xml (Android) or README-AUTOREVERSE.md (Desktop) if present
    const defaultEntryFile = meta.desktopReport
      ? 'README-AUTOREVERSE.md'
      : 'app/src/main/AndroidManifest.xml';
    try {
      const entryDoc = await window.autoReverse.readWorkspaceFile(dir, defaultEntryFile);
      setOpenTabs([entryDoc]);
      setActiveTabPath(entryDoc.relativePath);
    } catch {
      // Ignore if default entry file missing
    }
  }, []);

  const refreshProjects = useCallback(async () => {
    if (!window.autoReverse) return;
    const list = await window.autoReverse.listProjects();
    setProjects(list);
  }, []);

  useEffect(() => {
    const api = window.autoReverse;
    if (!api) return;

    const unsubProgress = api.onPipelineProgress((ev: PipelineProgressEvent) => {
      setLiveProgress(ev);
      if (ev.status !== 'progress') {
        appendLog(`[${ev.stage} ${ev.percent}%] ${ev.message}`);
      }
    });
    const unsubLog = api.onPipelineLog((line: string) => appendLog(line));
    const unsubQueue = api.onProjectsQueueUpdate((snap: BatchQueueSnapshot) => {
      setBatchQueue(snap);
    });

    (async () => {
      const [toolReport, boot, cachedBench, savedProjects] = await Promise.all([
        api.detectTools(),
        api.getBootState(),
        api.loadCachedBenchmark(),
        api.listProjects(),
      ]);
      setTools(toolReport);
      setProjects(savedProjects);
      if (toolReport.ollama.models.length > 0) {
        setConfig((c) => ({ ...c, aiModel: pickPreferredOllamaModel(toolReport.ollama.models) }));
      }
      if (cachedBench) setBenchmarkReport(cachedBench);
      if (boot.initialTab === 'benchmark' || boot.initialTab === 'workspace' || boot.initialTab === 'projects') {
        setActiveView(boot.initialTab);
      } else {
        setActiveView('projects');
      }
      if (
        boot.initialSubView === 'code' ||
        boot.initialSubView === 'inspector' ||
        boot.initialSubView === 'symbols' ||
        boot.initialSubView === 'ai'
      ) {
        setExplorerSubView(boot.initialSubView);
      }
      if (boot.initialWorkspace) {
        await loadWorkspace(boot.initialWorkspace);
      }
    })();

    return () => {
      unsubProgress();
      unsubLog();
      unsubQueue();
    };
  }, [appendLog, loadWorkspace]);

  const handleStartBatch = async (apkPaths: string[]) => {
    if (!window.autoReverse || apkPaths.length === 0) return;
    setBusyBatch(true);
    setLogs([]);
    setLiveProgress({
      stage: 'inspect',
      status: 'started',
      percent: 1,
      message: `Starting reverse for ${apkPaths.length} target(s)...`,
      detail: `Preparing ${apkPaths[0].split(/[\\/]/).pop()}...`,
      elapsedMs: 0,
      timestamp: new Date().toISOString(),
    });
    try {
      const res = await window.autoReverse.enqueueBatch({
        apkPaths,
        includeSmali: config.includeSmali,
        jadxDeobf: config.jadxDeobf,
        enableNativeDecompile: config.enableNativeDecompile,
        ai: {
          enabled: config.aiEnabled,
          provider: config.aiProvider,
          model: config.aiModel,
          endpoint: config.aiEndpoint,
          apiKey:
            config.aiProvider === 'openai-compatible' && aiApiKey ? aiApiKey : undefined,
          autoApply: true,
        },
      });
      setBatchQueue(res.snapshot);
      await refreshProjects();
      const firstReady = res.projects.find((p) => p.status === 'ready');
      if (firstReady) {
        await loadWorkspace(firstReady.outputDir);
      }
    } finally {
      setBusyBatch(false);
    }
  };

  const handleCancelBatch = async () => {
    if (!window.autoReverse) return;
    appendLog('Cancelling active reverse process...');
    await window.autoReverse.cancelBatch();
  };

  const handleImportWorkspace = async () => {
    if (!window.autoReverse) return;
    const dir = await window.autoReverse.pickFolder('Select Reversed Project Folder to Import');
    if (!dir) return;
    await window.autoReverse.importProjectWorkspace(dir);
    await refreshProjects();
  };

  const handleRebuildProjectApk = async (proj: ManagedProjectRecord) => {
    if (!window.autoReverse) return;
    const res = await window.autoReverse.rebuildProjectApk(proj.id);
    appendLog(
      res.passed
        ? `Rebuilt APK PASS: ${res.rebuiltApkPath}`
        : `Rebuild APK FAIL (${proj.name}): ${res.error}`
    );
    await refreshProjects();
  };

  const handleExportProjectZip = async (proj: ManagedProjectRecord) => {
    if (!window.autoReverse) return;
    const dest = await window.autoReverse.pickSaveZip(`${proj.name}-source.zip`);
    if (!dest) return;
    const res = await window.autoReverse.exportProjectZip(proj.id, dest);
    appendLog(`Exported ${res.fileCount} files to ${res.zipPath}`);
  };

  const handleDeleteProject = async (proj: ManagedProjectRecord, removeFiles: boolean) => {
    if (!window.autoReverse) return;
    await window.autoReverse.deleteProject(proj.id, removeFiles);
    await refreshProjects();
  };

  const handleSearch = async (q: string) => {
    setSearchQuery(q);
    if (!workspaceDir || !window.autoReverse || q.trim().length < 2) {
      setSearchMatches([]);
      return;
    }
    const hits = await window.autoReverse.searchWorkspace(workspaceDir, q);
    setSearchMatches(hits);
  };

  const handleRunCorpusBenchmark = async () => {
    if (!window.autoReverse) return;
    setRunningBenchmark(true);
    try {
      const rep = await window.autoReverse.runCorpusBenchmark();
      setBenchmarkReport(rep);
    } finally {
      setRunningBenchmark(false);
    }
  };

  const handleEvaluateCustomBenchmark = async (): Promise<ProjectFidelityReport | null> => {
    if (!window.autoReverse) return null;
    const origDir = await window.autoReverse.pickFolder('Select Original Ground-Truth Project Folder');
    if (!origDir) return null;
    const revDir =
      workspaceDir || (await window.autoReverse.pickFolder('Select Reversed Output Folder'));
    if (!revDir) return null;
    setRunningBenchmark(true);
    try {
      return await window.autoReverse.evaluateCustomBenchmark({
        originalDir: origDir,
        reversedDir: revDir,
      });
    } finally {
      setRunningBenchmark(false);
    }
  };

  const activeTab = openTabs.find((t) => t.relativePath === activeTabPath) ?? null;
  const toolsHealthy = Boolean(tools?.jadx.available && tools?.apktool.available && tools?.java.available);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <Shield size={18} color="#38bdf8" />
          <span>AutoReverse</span>
          <span className="brand-pill">1:1 Engine</span>
        </div>

        <nav className="nav-tabs">
          <button
            className={`nav-tab ${activeView === 'projects' ? 'active' : ''}`}
            onClick={() => setActiveView('projects')}
          >
            <Layers size={14} /> Reverse &amp; Projects ({projects.length})
          </button>
          <button
            className={`nav-tab ${activeView === 'workspace' ? 'active' : ''}`}
            onClick={() => setActiveView('workspace')}
          >
            <Code2 size={14} /> Code Explorer
          </button>
          <button
            className={`nav-tab ${activeView === 'benchmark' ? 'active' : ''}`}
            onClick={() => setActiveView('benchmark')}
          >
            <Gauge size={14} /> Benchmark (1:1)
          </button>
        </nav>

        <div className="topbar-actions">
          <button className="btn" onClick={() => setShowToolsModal(true)}>
            <Wrench size={14} />
            Tools
            <span className={`badge ${toolsHealthy ? 'badge-pass' : 'badge-warn'}`} style={{ marginLeft: 2 }}>
              {toolsHealthy ? 'OK' : 'Setup'}
            </span>
          </button>
        </div>
      </header>

      <div className="main-body">
        {activeView === 'projects' && (
          <ProjectsManager
            projects={projects}
            queue={batchQueue}
            liveProgress={liveProgress}
            liveLogs={logs}
            tools={tools}
            config={config}
            aiApiKey={aiApiKey}
            busyBatch={busyBatch}
            onConfigChange={setConfig}
            onAiApiKeyChange={setAiApiKey}
            onStartBatch={handleStartBatch}
            onCancelBatch={handleCancelBatch}
            onImportFolder={handleImportWorkspace}
            onOpenProject={async (proj) => {
              await loadWorkspace(proj.outputDir);
              setExplorerSubView('code');
              setActiveView('workspace');
            }}
            onRebuildApk={handleRebuildProjectApk}
            onExportZip={handleExportProjectZip}
            onOpenFolder={(dir) => window.autoReverse?.openFolderExternal(dir)}
            onDeleteProject={handleDeleteProject}
          />
        )}

        {activeView === 'workspace' && (
          <>
            <aside className="sidebar">
              <div style={{ padding: '10px 10px 8px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                <div className="mono" style={{ fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={workspaceDir}>
                  {workspaceDir ? workspaceDir.split(/[\\/]/).pop() : 'No project open'}
                </div>
                {workspaceDir && (
                  <button
                    className="btn"
                    style={{ padding: '3px 8px', fontSize: 11, flexShrink: 0 }}
                    title={`Open ${workspaceDir} in system file manager`}
                    onClick={() => window.autoReverse?.openFolderExternal(workspaceDir)}
                  >
                    <FolderOpen size={12} /> Folder
                  </button>
                )}
              </div>

              <div className="sidebar-tabs">
                <button
                  className={`sidebar-tab ${sidebarMode === 'files' ? 'active' : ''}`}
                  onClick={() => setSidebarMode('files')}
                >
                  Files
                </button>
                <button
                  className={`sidebar-tab ${sidebarMode === 'search' ? 'active' : ''}`}
                  onClick={() => setSidebarMode('search')}
                >
                  Search (SQLite)
                </button>
              </div>

              <div className="sidebar-scroll">
                {sidebarMode === 'files' ? (
                  <FileTree
                    nodes={tree}
                    selectedPath={activeTabPath}
                    onSelectFile={(rel) => openFile(rel)}
                    onLoadDirectory={async (rel) => {
                      if (!workspaceDir || !window.autoReverse) return [];
                      return window.autoReverse.listWorkspaceDir(workspaceDir, rel);
                    }}
                  />
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <Search size={14} color="var(--text-muted)" />
                      <input
                        className="input"
                        placeholder="Search code & XML..."
                        value={searchQuery}
                        onChange={(e) => handleSearch(e.target.value)}
                      />
                    </div>
                    {searchMatches.map((m, idx) => (
                      <div
                        key={`${m.relativePath}:${m.line}:${idx}`}
                        className="tree-row"
                        style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 2 }}
                        onClick={() => openFile(m.relativePath)}
                      >
                        <span className="mono" style={{ fontSize: 11, color: 'var(--accent)' }}>
                          {m.relativePath.split('/').pop()}:{m.line}
                        </span>
                        <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                          {m.preview}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </aside>

            <section className="editor-pane">
              <div className="editor-tabs">
                <div style={{ display: 'flex', alignItems: 'center', gap: 4, padding: '4px 8px', borderRight: '1px solid var(--border)' }}>
                  <button
                    className={`btn ${explorerSubView === 'code' ? 'btn-primary' : ''}`}
                    style={{ padding: '3px 8px', fontSize: 11 }}
                    onClick={() => setExplorerSubView('code')}
                  >
                    <Code2 size={12} /> Code
                  </button>
                  <button
                    className={`btn ${explorerSubView === 'inspector' ? 'btn-primary' : ''}`}
                    style={{ padding: '3px 8px', fontSize: 11 }}
                    onClick={() => setExplorerSubView('inspector')}
                  >
                    <Activity size={12} /> Inspector
                  </button>
                  <button
                    className={`btn ${explorerSubView === 'symbols' ? 'btn-primary' : ''}`}
                    style={{ padding: '3px 8px', fontSize: 11 }}
                    onClick={() => setExplorerSubView('symbols')}
                  >
                    <Hash size={12} /> Symbol Table
                  </button>
                  <button
                    className={`btn ${explorerSubView === 'ai' ? 'btn-primary' : ''}`}
                    style={{ padding: '3px 8px', fontSize: 11 }}
                    onClick={() => setExplorerSubView('ai')}
                  >
                    <Sparkles size={12} /> AI / Rollback
                  </button>
                </div>

                {explorerSubView === 'code' &&
                  openTabs.map((tab) => (
                    <div
                      key={tab.relativePath}
                      className={`editor-tab ${tab.relativePath === activeTabPath ? 'active' : ''}`}
                      onClick={() => setActiveTabPath(tab.relativePath)}
                    >
                      <span className="mono">{tab.relativePath.split('/').pop()}</span>
                      <X
                        size={12}
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpenTabs((prev) => {
                            const next = prev.filter((t) => t.relativePath !== tab.relativePath);
                            if (activeTabPath === tab.relativePath) {
                              setActiveTabPath(next[0]?.relativePath ?? '');
                            }
                            return next;
                          });
                        }}
                      />
                    </div>
                  ))}

                {workspaceDir && (
                  <div style={{ marginLeft: 'auto', padding: '4px 8px', display: 'flex', alignItems: 'center' }}>
                    <button
                      className="btn"
                      style={{ padding: '3px 9px', fontSize: 11 }}
                      title={`Open ${workspaceDir} in Linux file manager`}
                      onClick={() => window.autoReverse?.openFolderExternal(workspaceDir)}
                    >
                      <FolderOpen size={12} /> Open Folder
                    </button>
                  </div>
                )}
              </div>

              <div className="editor-host" style={{ display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
                {explorerSubView === 'code' &&
                  (activeTab ? (
                    <Editor
                      theme="vs-dark"
                      path={activeTab.relativePath}
                      language={activeTab.language}
                      value={activeTab.content}
                      options={{
                        readOnly: true,
                        minimap: { enabled: false },
                        fontSize: 13,
                        fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
                        scrollBeyondLastLine: false,
                      }}
                    />
                  ) : (
                    <div className="empty-state">
                      <Code2 size={40} color="#334155" />
                      <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text)' }}>
                        Select a file from the left tree or open a project from Reverse &amp; Projects
                      </div>
                    </div>
                  ))}

                {explorerSubView === 'inspector' && (
                  <InspectorPanel
                    inspection={inspection}
                    metadata={metadata}
                    onOpenFile={async (rel) => {
                      await openFile(rel);
                    }}
                  />
                )}

                {explorerSubView === 'symbols' && (
                  <SymbolTablePanel
                    workspaceDir={workspaceDir}
                    tools={tools}
                    config={config}
                    aiApiKey={aiApiKey}
                    onOpenFileAtLine={async (rel) => {
                      await openFile(rel);
                    }}
                    onWorkspaceChanged={async () => {
                      if (workspaceDir) await loadWorkspace(workspaceDir);
                    }}
                  />
                )}

                {explorerSubView === 'ai' && (
                  <AiDeobfPanel
                    workspaceDir={workspaceDir}
                    tools={tools}
                    onWorkspaceChanged={async () => {
                      if (workspaceDir) await loadWorkspace(workspaceDir);
                    }}
                  />
                )}
              </div>
            </section>
          </>
        )}

        {activeView === 'benchmark' && (
          <BenchmarkStudio
            report={benchmarkReport}
            running={runningBenchmark}
            onRunCorpus={handleRunCorpusBenchmark}
            onEvaluateCustom={handleEvaluateCustomBenchmark}
            onOpenReversedWorkspace={async (dir) => {
              await loadWorkspace(dir);
              setExplorerSubView('code');
              setActiveView('workspace');
            }}
          />
        )}
      </div>

      {showToolsModal && (
        <ToolsModal
          tools={tools}
          installing={installingTools}
          onInstallManaged={async () => {
            if (!window.autoReverse) return;
            setInstallingTools(true);
            try {
              const updated = await window.autoReverse.installManagedTools();
              setTools(updated);
            } finally {
              setInstallingTools(false);
            }
          }}
          onClose={() => setShowToolsModal(false)}
        />
      )}
    </div>
  );
};
