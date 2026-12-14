import { DiffEditor } from '@monaco-editor/react';
import { Check, RotateCcw, Search, Sparkles } from 'lucide-react';
import React, { useState } from 'react';
import type {
  AiDeobfConfig,
  AiDeobfPreview,
  ObfuscatedFileCandidate,
} from '../../core/ai/deobfuscator.js';
import type { ToolEnvironmentReport } from '../../core/tools/tool-manager.js';
import { pickPreferredOllamaModel } from '../../electron/ipc-channels.js';

interface AiDeobfPanelProps {
  workspaceDir?: string;
  tools: ToolEnvironmentReport | null;
  onWorkspaceChanged: () => Promise<void>;
}

export const AiDeobfPanel: React.FC<AiDeobfPanelProps> = ({
  workspaceDir,
  tools,
  onWorkspaceChanged,
}) => {
  const ollamaModels = tools?.ollama.models ?? [];
  const [provider, setProvider] = useState<'ollama' | 'openai-compatible'>('ollama');
  const [model, setModel] = useState<string>(pickPreferredOllamaModel(ollamaModels));
  const [endpoint, setEndpoint] = useState<string>(tools?.ollama.endpoint ?? 'http://127.0.0.1:11434');
  const [apiKey, setApiKey] = useState<string>('');
  const [candidates, setCandidates] = useState<ObfuscatedFileCandidate[]>([]);
  const [preview, setPreview] = useState<AiDeobfPreview | null>(null);
  const [selectedDiffIdx, setSelectedDiffIdx] = useState<number>(0);
  const [busy, setBusy] = useState<boolean>(false);
  const [statusMsg, setStatusMsg] = useState<string>('');

  const handleScan = async () => {
    if (!workspaceDir || !window.autoReverse) return;
    setBusy(true);
    setStatusMsg('Scanning workspace for obfuscated symbols...');
    try {
      const found = await window.autoReverse.aiScan(workspaceDir);
      setCandidates(found);
      setStatusMsg(`Found ${found.length} file(s) with obfuscated identifiers.`);
    } catch (err) {
      setStatusMsg(`Scan error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handlePreview = async () => {
    if (!workspaceDir || !window.autoReverse) return;
    setBusy(true);
    setStatusMsg(`Requesting semantic rename proposals from ${provider}/${model}...`);
    try {
      const config: AiDeobfConfig = {
        provider,
        model,
        endpoint,
        apiKey: provider === 'openai-compatible' && apiKey ? apiKey : undefined,
      };
      const res = await window.autoReverse.aiPreview({ projectDir: workspaceDir, config });
      setPreview(res);
      setCandidates(res.candidates);
      setSelectedDiffIdx(0);
      setStatusMsg(
        `Generated ${res.proposals.length} valid rename proposal(s) across ${res.diffs.length} file(s) (${res.rejectedProposals.length} rejected by safety guard).`
      );
    } catch (err) {
      setStatusMsg(`AI preview error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleApply = async () => {
    if (!workspaceDir || !preview || !window.autoReverse) return;
    setBusy(true);
    try {
      const res = await window.autoReverse.aiApply(workspaceDir, preview);
      setStatusMsg(`Applied ${res.appliedCount} rename(s) across ${res.filesModified.length} file(s). Snapshot saved for 1-click rollback.`);
      await onWorkspaceChanged();
    } catch (err) {
      setStatusMsg(`Apply error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async () => {
    if (!workspaceDir || !window.autoReverse) return;
    setBusy(true);
    try {
      const res = await window.autoReverse.aiRollback(workspaceDir);
      setPreview(null);
      setStatusMsg(`Rolled back cleanly: restored ${res.restoredFiles.length} file(s).`);
      await onWorkspaceChanged();
    } catch (err) {
      setStatusMsg(`Rollback error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const activeDiff = preview?.diffs[selectedDiffIdx] ?? null;

  return (
    <div className="panel-scroll" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 17, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Sparkles size={17} color="var(--purple)" /> Optional AI Deobfuscation
            <span className="badge badge-info">OFF by default</span>
          </h2>
          <div style={{ color: 'var(--text-muted)', fontSize: 12, marginTop: 3 }}>
            Strictly optional readability pass. Core deterministic 1:1 reverse-engineering never requires AI.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn" disabled={busy || !workspaceDir} onClick={handleScan}>
            <Search size={14} /> Scan Obfuscated Symbols
          </button>
          <button className="btn btn-primary" disabled={busy || !workspaceDir} onClick={handlePreview}>
            <Sparkles size={14} /> Generate Rename Preview
          </button>
          <button
            className="btn btn-primary"
            disabled={busy || !preview || preview.diffs.length === 0}
            onClick={handleApply}
          >
            <Check size={14} /> Apply Renames
          </button>
          <button className="btn btn-danger" disabled={busy || !workspaceDir} onClick={handleRollback}>
            <RotateCcw size={14} /> 1-Click Rollback
          </button>
        </div>
      </div>

      <div className="card" style={{ display: 'grid', gridTemplateColumns: '170px 1fr 1fr 1fr', gap: 10 }}>
        <div>
          <div className="card-label">Provider</div>
          <select
            className="input"
            value={provider}
            onChange={(e) => {
              const p = e.target.value as 'ollama' | 'openai-compatible';
              setProvider(p);
              setEndpoint(p === 'ollama' ? 'http://127.0.0.1:11434' : 'https://api.openai.com');
            }}
          >
            <option value="ollama">Local Ollama</option>
            <option value="openai-compatible">OpenAI-Compatible</option>
          </select>
        </div>
        <div>
          <div className="card-label">Model</div>
          {provider === 'ollama' && ollamaModels.length > 0 ? (
            <select className="input" value={model} onChange={(e) => setModel(e.target.value)}>
              {ollamaModels.map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
          ) : (
            <input className="input" value={model} onChange={(e) => setModel(e.target.value)} />
          )}
        </div>
        <div>
          <div className="card-label">Endpoint</div>
          <input className="input mono" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
        </div>
        <div>
          <div className="card-label">API Key (Runtime Only)</div>
          <input
            className="input mono"
            type="password"
            placeholder={provider === 'ollama' ? 'Not needed for Ollama' : 'sk-...'}
            disabled={provider === 'ollama'}
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
          />
        </div>
      </div>

      {statusMsg && (
        <div className="card" style={{ padding: '8px 12px', color: 'var(--accent)' }}>
          {statusMsg}
        </div>
      )}

      {preview && preview.proposals.length > 0 && (
        <div style={{ display: 'grid', gridTemplateColumns: '420px 1fr', gap: 12, flex: 1, minHeight: 380 }}>
          <div className="card" style={{ overflowY: 'auto' }}>
            <div className="card-label">Validated Rename Proposals ({preview.proposals.length})</div>
            <table className="table">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Original → Suggested</th>
                  <th>Conf</th>
                </tr>
              </thead>
              <tbody>
                {preview.proposals.map((p, idx) => (
                  <tr key={`${p.kind}-${p.originalName}-${idx}`}>
                    <td><span className="badge badge-info">{p.kind}</span></td>
                    <td className="mono" style={{ fontSize: 11.5 }}>
                      {p.originalName} → <strong style={{ color: 'var(--green)' }}>{p.suggestedName}</strong>
                    </td>
                    <td>{Math.round(p.confidence * 100)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card" style={{ padding: 0, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
            <div style={{ display: 'flex', gap: 6, padding: '8px 10px', borderBottom: '1px solid var(--border)', overflowX: 'auto' }}>
              {preview.diffs.map((d, i) => (
                <button
                  key={d.originalRelativePath}
                  className={`btn ${i === selectedDiffIdx ? 'btn-primary' : ''}`}
                  style={{ fontSize: 11, padding: '4px 8px' }}
                  onClick={() => setSelectedDiffIdx(i)}
                >
                  {d.newRelativePath.split('/').pop()}
                </button>
              ))}
            </div>
            <div style={{ flex: 1, minHeight: 340 }}>
              {activeDiff && (
                <DiffEditor
                  theme="vs-dark"
                  language="java"
                  original={activeDiff.originalContent}
                  modified={activeDiff.newContent}
                  options={{ readOnly: true, renderSideBySide: true, minimap: { enabled: false }, fontSize: 12 }}
                />
              )}
            </div>
          </div>
        </div>
      )}

      {!preview && candidates.length > 0 && (
        <div className="card">
          <div className="card-label">Detected Obfuscated Candidates ({candidates.length})</div>
          <table className="table">
            <thead>
              <tr>
                <th>File</th>
                <th>Symbols</th>
              </tr>
            </thead>
            <tbody>
              {candidates.map((c) => (
                <tr key={c.relativePath}>
                  <td className="mono">{c.relativePath}</td>
                  <td className="mono">{c.symbols.map((s) => `${s.kind}:${s.name}`).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
