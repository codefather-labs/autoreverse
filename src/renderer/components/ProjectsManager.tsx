import {
  Archive,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Cpu,
  FileArchive,
  FolderInput,
  FolderOpen,
  Hammer,
  Play,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Sparkles,
  Square,
  Terminal,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import type {
  PipelineProgressEvent,
  PipelineStageName,
} from '../../core/pipeline/orchestrator.js';
import type { ToolEnvironmentReport } from '../../core/tools/tool-manager.js';
import type {
  BatchQueueSnapshot,
  ManagedProjectRecord,
} from '../../core/workspace/project-manager.js';
import type { DefaultPipelineUiConfig } from '../../electron/ipc-channels.js';

interface ProjectsManagerProps {
  projects: ManagedProjectRecord[];
  queue: BatchQueueSnapshot | null;
  liveProgress: PipelineProgressEvent | null;
  liveLogs: string[];
  tools: ToolEnvironmentReport | null;
  config: DefaultPipelineUiConfig;
  aiApiKey: string;
  busyBatch: boolean;
  onConfigChange: (next: DefaultPipelineUiConfig) => void;
  onAiApiKeyChange: (key: string) => void;
  onStartBatch: (apkPaths: string[]) => Promise<void>;
  onCancelBatch: () => Promise<void>;
  onImportFolder: () => Promise<void>;
  onOpenProject: (project: ManagedProjectRecord) => Promise<void>;
  onRebuildApk: (project: ManagedProjectRecord) => Promise<void>;
  onExportZip: (project: ManagedProjectRecord) => Promise<void>;
  onOpenFolder: (dir: string) => void;
  onDeleteProject: (project: ManagedProjectRecord, removeFiles: boolean) => Promise<void>;
}

const PIPELINE_STAGES: Array<{ id: PipelineStageName; label: string }> = [
  { id: 'inspect', label: 'Inspect' },
  { id: 'decompile', label: 'Decompile' },
  { id: 'reconstruct', label: 'Reconstruct' },
  { id: 'native', label: 'Native .so' },
  { id: 'ai_deobf', label: 'AI Layer' },
];

function formatElapsed(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const min = Math.floor(totalSec / 60);
  const sec = totalSec % 60;
  return `${String(min).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
}

function statusBadgeClass(status: ManagedProjectRecord['status']): string {
  if (status === 'ready') return 'badge-pass';
  if (status === 'failed') return 'badge-fail';
  if (status === 'interrupted' || status === 'cancelled') return 'badge-warn';
  return 'badge-info';
}

function inferPlatformLabelFromPath(targetPath: string): string {
  const lower = targetPath.toLowerCase();
  if (lower.endsWith('.apk')) return 'Android';
  if (lower.endsWith('.exe') || lower.endsWith('.dll')) return 'Windows';
  if (lower.endsWith('.app') || lower.endsWith('.app.zip') || lower.endsWith('.dylib')) return 'macOS';
  if (lower.endsWith('.asar')) return 'Electron';
  if (lower.endsWith('.deb') || lower.endsWith('.appimage') || lower.endsWith('.so')) return 'Linux';
  return 'Binary';
}

function platformBadgeLabel(platform?: ManagedProjectRecord['targetPlatform']): string {
  switch (platform) {
    case 'linux':
      return 'Linux';
    case 'windows':
      return 'Windows';
    case 'macos':
      return 'macOS';
    case 'electron':
      return 'Electron';
    case 'android':
    default:
      return 'Android';
  }
}

export const ProjectsManager: React.FC<ProjectsManagerProps> = ({
  projects,
  queue,
  liveProgress,
  liveLogs,
  tools,
  config,
  aiApiKey,
  busyBatch,
  onConfigChange,
  onAiApiKeyChange,
  onStartBatch,
  onCancelBatch,
  onImportFolder,
  onOpenProject,
  onRebuildApk,
  onExportZip,
  onOpenFolder,
  onDeleteProject,
}) => {
  const [stagedApks, setStagedApks] = useState<string[]>([]);
  const [dragging, setDragging] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showLiveLog, setShowLiveLog] = useState(true);
  const [search, setSearch] = useState('');
  const [rebuildingId, setRebuildingId] = useState<string | null>(null);
  const [exportingId, setExportingId] = useState<string | null>(null);
  const [deleteFilesOnRemove, setDeleteFilesOnRemove] = useState(false);
  const [runStartedAt, setRunStartedAt] = useState<number | null>(null);
  const [tickNow, setTickNow] = useState<number>(Date.now());
  const logBoxRef = useRef<HTMLDivElement | null>(null);

  const ollamaModels = tools?.ollama.models ?? [];

  useEffect(() => {
    if (!busyBatch) return;
    if (!runStartedAt) setRunStartedAt(Date.now());
    const id = setInterval(() => setTickNow(Date.now()), 500);
    return () => clearInterval(id);
  }, [busyBatch, runStartedAt]);

  useEffect(() => {
    if (logBoxRef.current) {
      logBoxRef.current.scrollTop = logBoxRef.current.scrollHeight;
    }
  }, [liveLogs]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return projects;
    return projects.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.packageName.toLowerCase().includes(q) ||
        p.outputDir.toLowerCase().includes(q)
    );
  }, [projects, search]);

  const addStagedPaths = (paths: string[]) => {
    const valid = paths.map((p) => p.trim()).filter(Boolean);
    if (valid.length === 0) return;
    setStagedApks((prev) => Array.from(new Set([...prev, ...valid])));
  };

  const handleBrowseTargets = async () => {
    if (!window.autoReverse || busyBatch) return;
    const picked = window.autoReverse.pickTargets
      ? await window.autoReverse.pickTargets()
      : await window.autoReverse.pickApkFiles();
    addStagedPaths(picked);
  };

  const handleBrowseAppFolder = async () => {
    if (!window.autoReverse || busyBatch) return;
    if (window.autoReverse.pickAppFolder) {
      const picked = await window.autoReverse.pickAppFolder();
      addStagedPaths(picked);
    } else {
      const folder = await window.autoReverse.pickFolder('Select macOS .app or Desktop App Folder');
      if (folder) addStagedPaths([folder]);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    if (busyBatch) return;
    const dropped: string[] = [];
    for (let i = 0; i < e.dataTransfer.files.length; i++) {
      const f = e.dataTransfer.files[i] as File & { path?: string };
      let resolvedPath = '';
      if (window.autoReverse?.getPathForFile) {
        try {
          resolvedPath = window.autoReverse.getPathForFile(f);
        } catch {
          resolvedPath = f.path ?? '';
        }
      } else {
        resolvedPath = f.path ?? '';
      }
      if (resolvedPath) {
        dropped.push(resolvedPath);
      }
    }
    addStagedPaths(dropped);
  };

  const handleStart = async () => {
    if (stagedApks.length === 0 || busyBatch) return;
    const toRun = [...stagedApks];
    setRunStartedAt(Date.now());
    setTickNow(Date.now());
    await onStartBatch(toRun);
    setStagedApks([]);
  };

  const activeItem =
    queue?.items.find((i) => i.jobId === queue.activeJobId) ??
    queue?.items.find((i) => i.status === 'running') ??
    queue?.items[queue.items.length - 1] ??
    null;

  const progressPercent = busyBatch
    ? Math.max(1, liveProgress?.percent ?? queue?.overallPercent ?? 1)
    : queue?.overallPercent ?? liveProgress?.percent ?? 0;

  const currentStage: PipelineStageName = liveProgress?.stage ?? activeItem?.stage ?? 'inspect';
  const stageOrder: PipelineStageName[] = ['inspect', 'decompile', 'reconstruct', 'native', 'ai_deobf', 'done'];
  const currentStageIdx = stageOrder.indexOf(currentStage);
  const elapsedMs = busyBatch && runStartedAt
    ? tickNow - runStartedAt
    : liveProgress?.elapsedMs ?? activeItem?.elapsedMs ?? 0;

  const hasRunState = busyBatch || Boolean(queue && queue.items.length > 0);
  const progressBarClass =
    liveProgress?.status === 'cancelled' || (queue && queue.cancelled > 0 && !busyBatch)
      ? 'progress-fill cancelled'
      : liveProgress?.status === 'failed' || (queue && queue.failed > 0 && !busyBatch)
        ? 'progress-fill failed'
        : busyBatch
          ? 'progress-fill active'
          : 'progress-fill';

  return (
    <div className="panel-scroll" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* 1-Click Start Reverse Card */}
      <div className="hero-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 17 }}>
              Reverse Android, Linux, Windows, macOS & Electron Apps
            </h2>
            <div style={{ color: 'var(--text-muted)', fontSize: 12, marginTop: 3 }}>
              Drop an APK, binary, <code>.app</code> bundle, <code>.exe</code>/<code>.dll</code>, ELF/<code>.deb</code>, or <code>.asar</code>, optionally enable AI deobfuscation, and click <strong>Start Reverse</strong>.
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8 }}>
            {busyBatch ? (
              <button className="btn-stop" onClick={onCancelBatch}>
                <Square size={14} /> Stop
              </button>
            ) : (
              <button
                className="btn-start"
                disabled={stagedApks.length === 0}
                onClick={handleStart}
              >
                <Play size={15} />
                {stagedApks.length > 1
                  ? `Start Reverse (${stagedApks.length} Targets)`
                  : 'Start Reverse'}
              </button>
            )}
          </div>
        </div>

        {/* Universal Dropzone / Pickers */}
        <div
          className={`apk-drop-area ${dragging ? 'dragging' : ''}`}
          onClick={handleBrowseTargets}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <Upload size={22} color="var(--accent)" />
            <div>
              <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                {stagedApks.length === 0
                  ? 'Drop .apk, .exe, .dll, .app, ELF, .deb, .dylib, or .asar here'
                  : `${stagedApks.length} target(s) staged — click Start Reverse or add more`}
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                Deterministic local engine (JADX + Apktool + Ghidra 12.x + PE/Mach-O/ELF/ASAR + C/JS Deobf) · AI optional & OFF by default
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
            <button
              className="btn"
              type="button"
              disabled={busyBatch}
              onClick={(e) => {
                e.stopPropagation();
                handleBrowseTargets();
              }}
            >
              <FolderOpen size={14} /> Browse Files
            </button>
            <button
              className="btn"
              type="button"
              disabled={busyBatch}
              title="Pick a macOS .app bundle or unpacked desktop app directory"
              onClick={(e) => {
                e.stopPropagation();
                handleBrowseAppFolder();
              }}
            >
              <FolderInput size={14} /> .app / Folder
            </button>
          </div>
        </div>

        {stagedApks.length > 0 && (
          <div className="apk-chips">
            {stagedApks.map((apk) => (
              <span key={apk} className="apk-chip mono" title={apk}>
                <FileArchive size={13} color="var(--accent)" />
                <span className="badge badge-info" style={{ fontSize: 10, padding: '1px 5px' }}>
                  {inferPlatformLabelFromPath(apk)}
                </span>
                {apk.split(/[\\/]/).pop()}
                {!busyBatch && (
                  <X
                    size={13}
                    style={{ cursor: 'pointer', opacity: 0.8 }}
                    onClick={() => setStagedApks((prev) => prev.filter((p) => p !== apk))}
                  />
                )}
              </span>
            ))}
          </div>
        )}

        {/* Optional AI Deobfuscation Layer + Collapsible Advanced Options */}
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 12,
            paddingTop: 4,
            borderTop: '1px solid var(--border)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <label className="toggle-item" style={{ fontSize: 12.5, fontWeight: 500 }}>
              <input
                type="checkbox"
                disabled={busyBatch}
                checked={config.aiEnabled}
                onChange={(e) => onConfigChange({ ...config, aiEnabled: e.target.checked })}
              />
              <Sparkles size={14} color={config.aiEnabled ? 'var(--purple)' : 'var(--text-muted)'} />
              AI Deobfuscation Layer
              <span className={`badge ${config.aiEnabled ? 'badge-info' : 'badge-pass'}`}>
                {config.aiEnabled ? 'ON (Auto-Apply + Rollback)' : 'OFF (Optional)'}
              </span>
            </label>

            {config.aiEnabled && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <select
                  className="input"
                  style={{ width: 150, padding: '4px 8px' }}
                  disabled={busyBatch}
                  value={config.aiProvider}
                  onChange={(e) => {
                    const p = e.target.value as 'ollama' | 'openai-compatible';
                    onConfigChange({
                      ...config,
                      aiProvider: p,
                      aiEndpoint:
                        p === 'ollama' ? 'http://127.0.0.1:11434' : 'https://api.openai.com',
                    });
                  }}
                >
                  <option value="ollama">Local Ollama</option>
                  <option value="openai-compatible">OpenAI-Compat</option>
                </select>

                {config.aiProvider === 'ollama' && ollamaModels.length > 0 ? (
                  <select
                    className="input mono"
                    style={{ width: 210, padding: '4px 8px' }}
                    disabled={busyBatch}
                    value={config.aiModel}
                    onChange={(e) => onConfigChange({ ...config, aiModel: e.target.value })}
                  >
                    {ollamaModels.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    className="input mono"
                    style={{ width: 170, padding: '4px 8px' }}
                    disabled={busyBatch}
                    placeholder="Model name"
                    value={config.aiModel}
                    onChange={(e) => onConfigChange({ ...config, aiModel: e.target.value })}
                  />
                )}

                {config.aiProvider === 'openai-compatible' && (
                  <input
                    className="input mono"
                    style={{ width: 160, padding: '4px 8px' }}
                    type="password"
                    disabled={busyBatch}
                    placeholder="API key (runtime only)"
                    value={aiApiKey}
                    onChange={(e) => onAiApiKeyChange(e.target.value)}
                  />
                )}
              </div>
            )}
          </div>

          <button
            className="btn"
            type="button"
            style={{ padding: '4px 9px', fontSize: 11.5 }}
            onClick={() => setShowAdvanced((v) => !v)}
          >
            <SlidersHorizontal size={12} />
            Advanced
            {showAdvanced ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
          </button>
        </div>

        {showAdvanced && (
          <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', fontSize: 12, color: 'var(--text-muted)' }}>
            <label className="toggle-item">
              <input
                type="checkbox"
                disabled={busyBatch}
                checked={config.enableNativeDecompile}
                onChange={(e) =>
                  onConfigChange({ ...config, enableNativeDecompile: e.target.checked })
                }
              />
              Decompile native .so via Ghidra Headless (top 5 JNI libs)
            </label>
            <label className="toggle-item">
              <input
                type="checkbox"
                disabled={busyBatch}
                checked={config.includeSmali}
                onChange={(e) => onConfigChange({ ...config, includeSmali: e.target.checked })}
              />
              Keep Smali disassembly
            </label>
            <label className="toggle-item">
              <input
                type="checkbox"
                disabled={busyBatch}
                checked={config.jadxDeobf}
                onChange={(e) => onConfigChange({ ...config, jadxDeobf: e.target.checked })}
              />
              JADX built-in auto-deobf
            </label>
          </div>
        )}
      </div>

      {/* Real-Time Progress Card (always visible: clean Ready state when idle, live streaming when running) */}
      <div className="progress-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <strong className="mono" style={{ fontSize: 13 }}>
              {activeItem?.fileName ??
                (stagedApks.length > 0 ? stagedApks[0].split(/[\\/]/).pop() : 'Pipeline Progress')}
            </strong>
            <span
              className={`badge ${
                busyBatch
                  ? 'badge-info'
                  : !hasRunState
                    ? 'badge-info'
                    : queue && queue.cancelled > 0
                      ? 'badge-warn'
                      : queue && queue.failed > 0
                        ? 'badge-fail'
                        : 'badge-pass'
              }`}
            >
              {busyBatch
                ? 'Running'
                : !hasRunState
                  ? stagedApks.length > 0
                    ? 'Ready to Start'
                    : 'Idle'
                  : queue && queue.cancelled > 0
                    ? 'Cancelled'
                    : queue && queue.failed > 0
                      ? 'Finished with errors'
                      : 'Completed'}
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {hasRunState && !busyBatch && activeItem?.outputDir && activeItem.status === 'ready' && (
              <button
                className="btn"
                type="button"
                style={{ padding: '4px 10px', fontSize: 11.5 }}
                title={`Open ${activeItem.outputDir} in file manager`}
                onClick={() => onOpenFolder(activeItem.outputDir)}
              >
                <FolderOpen size={13} /> Open Folder
              </button>
            )}
            <span style={{ color: 'var(--text-muted)', fontSize: 12 }} className="mono">
              {formatElapsed(elapsedMs)}
            </span>
            <strong style={{ fontSize: 15, color: 'var(--accent)' }} className="mono">
              {progressPercent}%
            </strong>
          </div>
        </div>

        <div className="progress-track">
          <div className={progressBarClass} style={{ width: `${progressPercent}%` }} />
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <div className="stage-pills">
            {PIPELINE_STAGES.map((st, idx) => {
              const isSkipped =
                (st.id === 'ai_deobf' && !config.aiEnabled) ||
                (st.id === 'native' && !config.enableNativeDecompile);
              let pillClass = 'stage-pill';
              if (isSkipped) pillClass += ' skipped';
              else if (hasRunState && (currentStage === 'done' || idx < currentStageIdx)) pillClass += ' done';
              else if (hasRunState && idx === currentStageIdx && busyBatch) pillClass += ' active';
              return (
                <span key={st.id} className={pillClass}>
                  {idx + 1}. {st.label}
                </span>
              );
            })}
          </div>

          {hasRunState && (
            <button
              className="btn"
              type="button"
              style={{ padding: '3px 8px', fontSize: 11 }}
              onClick={() => setShowLiveLog((v) => !v)}
            >
              <Terminal size={12} /> {showLiveLog ? 'Hide Log' : 'Show Log'} ({liveLogs.length})
            </button>
          )}
        </div>

        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
          {hasRunState
            ? liveProgress?.detail ?? activeItem?.detail ?? activeItem?.stageMessage ?? 'Preparing...'
            : stagedApks.length > 0
              ? 'Click Start Reverse to run Inspect -> Decompile -> Reconstruct -> Native .so automatically.'
              : 'Drop an APK or desktop binary/bundle above and click Start Reverse. Memory caps & SQLite storage are active.'}
        </div>

        {queue && queue.items.length > 1 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            {queue.items.map((item) => (
              <div
                key={item.jobId}
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  fontSize: 11.5,
                  padding: '4px 8px',
                  borderRadius: 5,
                  background: 'var(--bg-elevated)',
                }}
              >
                <span className="mono">{item.fileName}</span>
                <span className="mono" style={{ color: 'var(--text-muted)' }}>
                  {item.percent}% · {item.status}
                </span>
              </div>
            ))}
          </div>
        )}

        {hasRunState && showLiveLog && (
          <div className="live-log-box" ref={logBoxRef}>
            {liveLogs.length === 0 ? (
              <div style={{ color: 'var(--text-muted)' }}>Waiting for tool output...</div>
            ) : (
              liveLogs.map((l, idx) => <div key={idx}>{l}</div>)
            )}
          </div>
        )}
      </div>

      {/* Saved Projects List */}
      <div className="card" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <strong style={{ fontSize: 14 }}>Saved Projects ({projects.length})</strong>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, width: 260 }}>
              <Search size={13} color="var(--text-muted)" />
              <input
                className="input"
                style={{ padding: '4px 8px' }}
                placeholder="Filter by name or package..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <label className="toggle-item" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
              <input
                type="checkbox"
                checked={deleteFilesOnRemove}
                onChange={(e) => setDeleteFilesOnRemove(e.target.checked)}
              />
              Delete files on remove
            </label>
            <button className="btn" disabled={busyBatch} onClick={onImportFolder}>
              <FolderInput size={13} /> Import Folder
            </button>
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="empty-state" style={{ minHeight: 160 }}>
            <span>
              {projects.length === 0
                ? 'No reversed projects yet. Drop an APK above and click Start Reverse.'
                : 'No projects match your filter.'}
            </span>
          </div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Project / Platform</th>
                <th>Status</th>
                <th>Recovered Source</th>
                <th>Rebuild</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((proj) => (
                <tr key={proj.id}>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600 }}>
                      <span>{proj.name}</span>
                      <span className="badge badge-info" style={{ fontSize: 10, padding: '1px 6px' }}>
                        {platformBadgeLabel(proj.targetPlatform)}
                      </span>
                      {proj.targetFormat && proj.targetFormat !== 'apk' && (
                        <span className="mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                          {proj.targetFormat}
                        </span>
                      )}
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {proj.packageName} {proj.versionName ? `v${proj.versionName}` : ''}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                      <span
                        className={`badge ${statusBadgeClass(proj.status)}`}
                        title={proj.error}
                      >
                        {proj.status}
                      </span>
                      {proj.aiEnabled && <span className="badge badge-info">AI</span>}
                    </div>
                  </td>
                  <td className="mono" style={{ fontSize: 11.5 }}>
                    {proj.targetPlatform && proj.targetPlatform !== 'android' ? (
                      <>
                        <span style={{ marginRight: 8 }}>
                          {proj.sourceFilesCount ?? proj.javaFilesCount} Src
                        </span>
                        {proj.nativeLibsCount > 0 && (
                          <span className="badge badge-info" style={{ gap: 3 }}>
                            <Cpu size={11} /> {proj.nativeLibsCount} Bin
                          </span>
                        )}
                      </>
                    ) : (
                      <>
                        <span style={{ marginRight: 8 }}>{proj.javaFilesCount} Java</span>
                        <span style={{ marginRight: 8 }}>{proj.resourceFilesCount} Res</span>
                        {proj.nativeLibsCount > 0 && (
                          <span className="badge badge-info" style={{ gap: 3 }}>
                            <Cpu size={11} /> {proj.nativeLibsCount} .so
                          </span>
                        )}
                      </>
                    )}
                  </td>
                  <td>
                    {proj.lastRebuildStatus === 'passed' ? (
                      <span className="badge badge-pass">
                        <CheckCircle2 size={12} /> PASS
                      </span>
                    ) : proj.lastRebuildStatus === 'failed' ? (
                      <span className="badge badge-fail" title={proj.lastRebuildError}>
                        <XCircle size={12} /> FAIL
                      </span>
                    ) : (
                      <span style={{ color: 'var(--text-muted)', fontSize: 11.5 }}>—</span>
                    )}
                  </td>
                  <td>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 5 }}>
                      <button
                        className="btn btn-primary"
                        style={{ padding: '4px 9px', fontSize: 11 }}
                        disabled={proj.status !== 'ready'}
                        onClick={() => onOpenProject(proj)}
                      >
                        <Code2 size={12} /> Open
                      </button>
                      <button
                        className="btn"
                        style={{ padding: '4px 8px', fontSize: 11 }}
                        disabled={proj.status !== 'ready' || rebuildingId === proj.id}
                        title="Round-trip compile reversed sources back into a signed APK"
                        onClick={async () => {
                          setRebuildingId(proj.id);
                          try {
                            await onRebuildApk(proj);
                          } finally {
                            setRebuildingId(null);
                          }
                        }}
                      >
                        <Hammer size={12} /> {rebuildingId === proj.id ? 'Building...' : 'Rebuild'}
                      </button>
                      <button
                        className="btn"
                        style={{ padding: '4px 8px', fontSize: 11 }}
                        disabled={proj.status !== 'ready' || exportingId === proj.id}
                        title="Export clean Gradle project as ZIP"
                        onClick={async () => {
                          setExportingId(proj.id);
                          try {
                            await onExportZip(proj);
                          } finally {
                            setExportingId(null);
                          }
                        }}
                      >
                        <Archive size={12} /> ZIP
                      </button>
                      <button
                        className="btn"
                        style={{ padding: '4px 9px', fontSize: 11 }}
                        title={`Open ${proj.outputDir} in Linux file manager`}
                        onClick={() => onOpenFolder(proj.outputDir)}
                      >
                        <FolderOpen size={12} /> Folder
                      </button>
                      {proj.apkPath && (
                        <button
                          className="btn"
                          style={{ padding: '4px 7px', fontSize: 11 }}
                          disabled={busyBatch}
                          title="Re-run reverse pipeline on original APK"
                          onClick={async () => {
                            setRunStartedAt(Date.now());
                            setTickNow(Date.now());
                            await onStartBatch([proj.apkPath]);
                          }}
                        >
                          <RefreshCw size={12} />
                        </button>
                      )}
                      <button
                        className="btn btn-danger"
                        style={{ padding: '4px 7px', fontSize: 11 }}
                        title={deleteFilesOnRemove ? 'Remove from list and delete folder' : 'Remove from list'}
                        onClick={() => onDeleteProject(proj, deleteFilesOnRemove)}
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
