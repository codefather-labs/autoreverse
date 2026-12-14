import { DiffEditor } from '@monaco-editor/react';
import { CheckCircle2, FolderGit2, Play, ShieldCheck, XCircle } from 'lucide-react';
import React, { useState } from 'react';
import type {
  CorpusBenchmarkReport,
  FileFidelityComparison,
  ProjectFidelityReport,
} from '../../core/benchmark/fidelity.js';
import { detectEditorLanguage } from '../../core/workspace/language.js';

interface BenchmarkStudioProps {
  report: CorpusBenchmarkReport | null;
  running: boolean;
  onRunCorpus: () => Promise<void>;
  onEvaluateCustom: () => Promise<ProjectFidelityReport | null>;
  onOpenReversedWorkspace: (dir: string) => void;
}

export const BenchmarkStudio: React.FC<BenchmarkStudioProps> = ({
  report,
  running,
  onRunCorpus,
  onEvaluateCustom,
  onOpenReversedWorkspace,
}) => {
  const [selectedAppId, setSelectedAppId] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState<FileFidelityComparison | null>(null);
  const [customResult, setCustomResult] = useState<ProjectFidelityReport | null>(null);

  const apps = customResult ? [customResult, ...(report?.apps ?? [])] : report?.apps ?? [];
  const activeApp = apps.find((a) => a.id === selectedAppId) ?? apps[0] ?? null;
  const activeDiff = selectedFile ?? activeApp?.fileComparisons[0] ?? null;

  return (
    <div className="panel-scroll" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 17 }}>Benchmark Studio — 1:1 Functional Equivalence</h2>
          <div style={{ color: 'var(--text-muted)', fontSize: 12, marginTop: 3 }}>
            Verifies round-trip APK compilation, native C recompilation, and identical 1:1 runtime behavior with AI OFF.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button
            className="btn"
            disabled={running}
            onClick={async () => {
              const res = await onEvaluateCustom();
              if (res) {
                setCustomResult(res);
                setSelectedAppId(res.id);
                setSelectedFile(res.fileComparisons[0] ?? null);
              }
            }}
          >
            <FolderGit2 size={14} /> Compare Custom Folder
          </button>
          <button className="btn btn-primary" disabled={running} onClick={onRunCorpus}>
            <Play size={14} /> {running ? 'Running Benchmark...' : 'Run 4-APK Corpus (AI OFF)'}
          </button>
        </div>
      </div>

      {report && (
        <div className="grid-cards" style={{ marginBottom: 0 }}>
          <div className="card">
            <div className="card-label">Round-Trip Compilation</div>
            <div className="card-value" style={{ color: 'var(--green)' }}>
              {report.roundTripPassedCount}/{report.totalApps} PASS
            </div>
          </div>
          <div className="card">
            <div className="card-label">1:1 Behavioral Equivalence</div>
            <div className="card-value" style={{ color: 'var(--green)' }}>
              {report.behavioral1to1PassedCount}/{report.totalApps} PASS
            </div>
          </div>
          <div className="card">
            <div className="card-label">Avg Code Similarity</div>
            <div className="card-value" style={{ color: 'var(--accent)' }}>
              {report.averageCodeSimilarityPct}%
            </div>
          </div>
          <div className="card">
            <div className="card-label">Avg XML / Manifest Fidelity</div>
            <div className="card-value" style={{ color: 'var(--purple)' }}>
              {report.averageXmlFidelityPct}%
            </div>
          </div>
          <div className="card">
            <div className="card-label">Mode</div>
            <div className="card-value" style={{ fontSize: 15, paddingTop: 6 }}>
              <span className="badge badge-pass">
                <ShieldCheck size={13} /> Deterministic (AI OFF)
              </span>
            </div>
          </div>
        </div>
      )}

      {apps.length === 0 ? (
        <div className="card empty-state" style={{ minHeight: 240 }}>
          <span>No benchmark results loaded yet. Click "Run 4-APK Corpus (AI OFF)" to execute live round-trip & 1:1 behavioral verification.</span>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: '420px 1fr', gap: 14, flex: 1, minHeight: 420 }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, overflowY: 'auto' }}>
            <div className="card" style={{ padding: 10 }}>
              <div className="card-label" style={{ marginBottom: 8 }}>Tested Applications</div>
              {apps.map((app) => (
                <div
                  key={app.id}
                  onClick={() => {
                    setSelectedAppId(app.id);
                    setSelectedFile(app.fileComparisons[0] ?? null);
                  }}
                  style={{
                    padding: '9px 10px',
                    borderRadius: 6,
                    cursor: 'pointer',
                    marginBottom: 6,
                    background: activeApp?.id === app.id ? 'rgba(56, 189, 248, 0.14)' : 'var(--bg-elevated)',
                    border: `1px solid ${activeApp?.id === app.id ? 'var(--accent)' : 'var(--border)'}`,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong className="mono">{app.id}</strong>
                    {app.functionalEquivalence1to1 ? (
                      <span className="badge badge-pass">
                        <CheckCircle2 size={12} /> 1:1 PASS
                      </span>
                    ) : (
                      <span className="badge badge-fail">
                        <XCircle size={12} /> FAIL
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
                    Code {app.normalizedCodeSimilarityPct}% · XML {app.xmlResourceFidelityPct}% ·{' '}
                    {app.behavioralEquivalence.passed
                      ? `Behavior ${app.behavioralEquivalence.matchedLines}/${app.behavioralEquivalence.totalLines}${app.behavioralEquivalence.usedGhidraRebuiltNativeLib ? ' (Ghidra .so)' : ''}`
                      : 'Behavior pending'}
                  </div>
                </div>
              ))}
            </div>

            {activeApp && (
              <div className="card" style={{ padding: 10, flex: 1, overflowY: 'auto' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <span className="card-label" style={{ marginBottom: 0 }}>Files: Original vs Reversed</span>
                  <button
                    className="btn"
                    style={{ padding: '3px 8px', fontSize: 11 }}
                    onClick={() => onOpenReversedWorkspace(activeApp.reversedDir)}
                  >
                    Open in IDE
                  </button>
                </div>
                <table className="table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Sim</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeApp.fileComparisons.map((fc) => (
                      <tr
                        key={fc.relativePath}
                        style={{
                          cursor: 'pointer',
                          background: activeDiff?.relativePath === fc.relativePath ? 'rgba(56,189,248,0.14)' : undefined,
                        }}
                        onClick={() => setSelectedFile(fc)}
                      >
                        <td className="mono" style={{ fontSize: 11 }}>{fc.relativePath.replace(/^app\/src\/main\//, '')}</td>
                        <td>
                          <span className={`badge ${fc.similarityPct >= 90 ? 'badge-pass' : 'badge-warn'}`}>
                            {fc.similarityPct}%
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card" style={{ padding: 0, display: 'flex', flexDirection: 'column', overflow: 'hidden', minHeight: 420 }}>
            <div style={{ padding: '9px 12px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="mono" style={{ fontSize: 12 }}>
                Side-by-Side Diff: {activeDiff?.relativePath ?? 'Select a file'}
              </span>
              {activeDiff && (
                <span className="badge badge-info">
                  Original (Left) vs Reversed (Right) · {activeDiff.similarityPct}%
                </span>
              )}
            </div>
            <div style={{ flex: 1, minHeight: 380 }}>
              {activeDiff ? (
                <DiffEditor
                  theme="vs-dark"
                  language={detectEditorLanguage(activeDiff.relativePath)}
                  original={activeDiff.originalContent}
                  modified={activeDiff.reversedContent}
                  options={{
                    readOnly: true,
                    renderSideBySide: true,
                    minimap: { enabled: false },
                    fontSize: 12,
                  }}
                />
              ) : (
                <div className="empty-state">Select any file on the left to inspect the 1:1 diff.</div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
