import {
  ArrowDownRight,
  ArrowUpLeft,
  Code2,
  GitBranch,
  Hash,
  RefreshCw,
  Search,
  Sparkles,
} from 'lucide-react';
import React, { useEffect, useMemo, useState } from 'react';
import type { CallStackSlice, SymbolEntry, SymbolHashTable } from '../../core/ast/symbol-table.js';
import type { ToolEnvironmentReport } from '../../core/tools/tool-manager.js';
import type { DefaultPipelineUiConfig } from '../../electron/ipc-channels.js';

interface SymbolTablePanelProps {
  workspaceDir: string;
  tools: ToolEnvironmentReport | null;
  config: DefaultPipelineUiConfig;
  aiApiKey: string;
  onOpenFileAtLine: (relativePath: string, line?: number) => Promise<void>;
  onWorkspaceChanged: () => Promise<void>;
}

type KindFilter = 'all' | 'fn' | 'var' | 'type' | 'import';

function matchesKindFilter(sym: SymbolEntry, filter: KindFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'fn') return sym.kind === 'function' || sym.kind === 'method';
  if (filter === 'var') return sym.kind === 'variable' || sym.kind === 'param' || sym.kind === 'field';
  if (filter === 'type') return ['struct', 'class', 'enum', 'trait'].includes(sym.kind);
  return sym.kind === 'import';
}

export const SymbolTablePanel: React.FC<SymbolTablePanelProps> = ({
  workspaceDir,
  tools,
  config,
  aiApiKey,
  onOpenFileAtLine,
  onWorkspaceChanged,
}) => {
  const [table, setTable] = useState<SymbolHashTable | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<KindFilter>('fn');
  const [langFilter, setLangFilter] = useState<string>('all');
  const [selectedHash, setSelectedHash] = useState<string>('');
  const [callStack, setCallStack] = useState<CallStackSlice | null>(null);
  const [deobfBusy, setDeobfBusy] = useState(false);
  const [deobfNotice, setDeobfNotice] = useState<string | null>(null);

  const loadSymbols = async (rebuild = false) => {
    if (!workspaceDir || !window.autoReverse) return;
    setLoading(true);
    setError(null);
    try {
      const loaded = await window.autoReverse.getWorkspaceSymbols(workspaceDir, { rebuild });
      setTable(loaded);
      const firstFn = Object.values(loaded.symbols).find(
        (s) => s.kind === 'function' || s.kind === 'method'
      );
      if (firstFn && (!selectedHash || !loaded.symbols[selectedHash])) {
        setSelectedHash(firstFn.hash);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setTable(null);
    setSelectedHash('');
    setCallStack(null);
    setDeobfNotice(null);
    if (workspaceDir) {
      loadSymbols(false);
    }
  }, [workspaceDir]);

  useEffect(() => {
    if (!workspaceDir || !selectedHash || !window.autoReverse) {
      setCallStack(null);
      return;
    }
    let cancelled = false;
    window.autoReverse
      .getWorkspaceSymbolStack(workspaceDir, selectedHash, 2)
      .then((slice) => {
        if (!cancelled) setCallStack(slice);
      })
      .catch(() => {
        if (!cancelled) setCallStack(null);
      });
    return () => {
      cancelled = true;
    };
  }, [workspaceDir, selectedHash, table]);

  const filteredSymbols = useMemo(() => {
    if (!table) return [];
    const q = query.trim().toLowerCase();
    return Object.values(table.symbols)
      .filter((s) => {
        if (!matchesKindFilter(s, kindFilter)) return false;
        if (langFilter !== 'all' && s.language !== langFilter) return false;
        if (q) {
          const hay = `${s.hash} ${s.canonicalName} ${s.originalName} ${s.filePath} ${s.signature} ${s.apiCalls.join(' ')} ${s.stringCues.join(' ')}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => {
        const aApi = a.apiCalls.length + a.stringCues.length;
        const bApi = b.apiCalls.length + b.stringCues.length;
        return bApi - aApi || a.filePath.localeCompare(b.filePath) || a.startLine - b.startLine;
      });
  }, [table, query, kindFilter, langFilter]);

  const selectedSymbol = selectedHash && table ? table.symbols[selectedHash] : null;
  const aiReady = Boolean(
    config.aiProvider === 'ollama'
      ? tools?.ollama.running && config.aiModel
      : config.aiModel
  );

  const handleDeobfCallStack = async () => {
    if (!workspaceDir || !selectedSymbol || !window.autoReverse || deobfBusy) return;
    setDeobfBusy(true);
    setDeobfNotice(null);
    try {
      const res = await window.autoReverse.aiDeobfCallStack({
        projectDir: workspaceDir,
        fnHash: selectedSymbol.hash,
        depth: 3,
        apply: true,
        config: {
          provider: config.aiProvider,
          model: config.aiModel,
          endpoint: config.aiEndpoint,
          apiKey: config.aiProvider === 'openai-compatible' && aiApiKey ? aiApiKey : undefined,
        },
      });
      setTable(res.table);
      setDeobfNotice(
        `Renamed ${res.renames.length} symbol(s) across ${res.diffs.length} file(s) along ${res.processedOrder.length} call-stack function(s) (1-click rollback available in AI / Rollback).`
      );
      await onWorkspaceChanged();
    } catch (err) {
      setDeobfNotice(`Call-stack AI error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDeobfBusy(false);
    }
  };

  if (!workspaceDir) {
    return (
      <div className="empty-state">
        <Hash size={36} />
        <div>Open a reversed workspace to inspect its multi-language AST Symbol Hash Table &amp; Call Graph.</div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', overflow: 'hidden', padding: 14, gap: 12 }}>
      {/* Header & Stats */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Hash size={16} color="var(--accent)" />
            AST Symbol Hash Table &amp; Call-Stack Explorer
          </h2>
          {table && (
            <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 3 }}>
              {table.stats.totalSymbols} symbols · {table.stats.functions} fn · {table.stats.variables} var ·{' '}
              {table.stats.types} types · {table.stats.callEdges} call edges · langs: {table.languages.join(', ') || 'none'}
            </div>
          )}
        </div>

        <button className="btn" disabled={loading} onClick={() => loadSymbols(true)}>
          <RefreshCw size={13} /> {loading ? 'Indexing AST...' : 'Rebuild AST Index'}
        </button>
      </div>

      {/* Filters */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flex: 1, minWidth: 240 }}>
          <Search size={14} color="var(--text-muted)" />
          <input
            className="input"
            placeholder="Filter by hash (fn#...), symbol name, API (OpenSCManagerW), string cue, or file..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        <div style={{ display: 'flex', gap: 4 }}>
          {(['fn', 'var', 'type', 'import', 'all'] as KindFilter[]).map((k) => (
            <button
              key={k}
              className={`btn ${kindFilter === k ? 'btn-primary' : ''}`}
              style={{ padding: '4px 9px', fontSize: 11 }}
              onClick={() => setKindFilter(k)}
            >
              {k === 'fn' ? 'Functions' : k === 'var' ? 'Variables' : k === 'type' ? 'Types' : k === 'import' ? 'Imports' : 'All'}
            </button>
          ))}
        </div>

        {table && table.languages.length > 1 && (
          <select
            className="input mono"
            style={{ width: 120, padding: '4px 8px' }}
            value={langFilter}
            onChange={(e) => setLangFilter(e.target.value)}
          >
            <option value="all">All langs</option>
            {table.languages.map((l) => (
              <option key={l} value={l}>
                {l}
              </option>
            ))}
          </select>
        )}
      </div>

      {error && (
        <div className="badge badge-fail" style={{ padding: '6px 10px' }}>
          {error}
        </div>
      )}

      {/* Split Pane: Left Symbol Hash Table | Right Call-Stack & Variables */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.25fr 1fr', gap: 12, flex: 1, minHeight: 0 }}>
        {/* Left Table */}
        <div className="card" style={{ overflow: 'auto', padding: 0 }}>
          <table className="table">
            <thead>
              <tr>
                <th>Hash</th>
                <th>Name</th>
                <th>Location</th>
                <th>Signals</th>
              </tr>
            </thead>
            <tbody>
              {filteredSymbols.slice(0, 250).map((sym) => {
                const isSelected = sym.hash === selectedHash;
                return (
                  <tr
                    key={sym.hash}
                    style={{
                      cursor: 'pointer',
                      background: isSelected ? 'rgba(56, 189, 248, 0.14)' : undefined,
                    }}
                    onClick={() => setSelectedHash(sym.hash)}
                  >
                    <td className="mono" style={{ fontSize: 11, color: 'var(--accent)', whiteSpace: 'nowrap' }}>
                      {sym.hash}
                    </td>
                    <td>
                      <div className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                        {sym.canonicalName}
                      </div>
                      {sym.canonicalName !== sym.originalName && (
                        <div className="mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                          was {sym.originalName}
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                      {sym.filePath.split('/').pop()}:{sym.startLine}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        <span className="badge badge-info" style={{ fontSize: 10 }}>
                          {sym.language}
                        </span>
                        {sym.apiCalls.length > 0 && (
                          <span className="badge badge-pass" style={{ fontSize: 10 }}>
                            {sym.apiCalls[0]}
                            {sym.apiCalls.length > 1 ? ` +${sym.apiCalls.length - 1}` : ''}
                          </span>
                        )}
                        {sym.callees.length > 0 && (
                          <span className="mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                            →{sym.callees.length}
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {filteredSymbols.length === 0 && (
                <tr>
                  <td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>
                    {loading ? 'Building Tree-sitter AST Symbol Hash Table...' : 'No symbols match filter.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Right Call-Stack Inspector */}
        <div className="card" style={{ overflow: 'auto', display: 'flex', flexDirection: 'column', gap: 12 }}>
          {selectedSymbol ? (
            <>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span className="badge badge-info mono">{selectedSymbol.hash}</span>
                    <strong className="mono" style={{ fontSize: 14 }}>
                      {selectedSymbol.canonicalName}
                    </strong>
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                    {selectedSymbol.filePath}:{selectedSymbol.startLine}-{selectedSymbol.endLine} ({selectedSymbol.kind}, {selectedSymbol.language})
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                  <button
                    className="btn btn-primary"
                    style={{ padding: '4px 9px', fontSize: 11 }}
                    onClick={() => onOpenFileAtLine(selectedSymbol.filePath, selectedSymbol.startLine)}
                  >
                    <Code2 size={12} /> Open
                  </button>
                  {(selectedSymbol.kind === 'function' || selectedSymbol.kind === 'method') && (
                    <button
                      className="btn"
                      style={{ padding: '4px 9px', fontSize: 11 }}
                      disabled={deobfBusy || !aiReady}
                      title={
                        aiReady
                          ? `Deobfuscate ${selectedSymbol.canonicalName} + its bottom-up call stack via ${config.aiModel}`
                          : 'Start local Ollama or configure AI model in Reverse & Projects to enable call-stack AI deobfuscation'
                      }
                      onClick={handleDeobfCallStack}
                    >
                      <Sparkles size={12} /> {deobfBusy ? 'Running...' : 'AI Call Stack'}
                    </button>
                  )}
                </div>
              </div>

              <div
                className="mono"
                style={{
                  fontSize: 11.5,
                  padding: '6px 8px',
                  borderRadius: 6,
                  background: 'var(--bg-elevated)',
                  overflowX: 'auto',
                }}
              >
                {selectedSymbol.signature}
              </div>

              {deobfNotice && (
                <div className="badge badge-info" style={{ padding: '6px 8px', whiteSpace: 'normal' }}>
                  {deobfNotice}
                </div>
              )}

              {selectedSymbol.stringCues.length > 0 && (
                <div>
                  <div className="card-label">String Cues</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginTop: 4 }}>
                    {selectedSymbol.stringCues.map((s) => (
                      <span key={s} className="badge badge-warn mono" style={{ fontSize: 10.5 }}>
                        &quot;{s}&quot;
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {callStack && callStack.externalApis.length > 0 && (
                <div>
                  <div className="card-label">External / OS APIs ({callStack.externalApis.length})</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginTop: 4 }}>
                    {callStack.externalApis.slice(0, 18).map((api) => (
                      <span key={api} className="badge badge-pass mono" style={{ fontSize: 10.5 }}>
                        {api}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {callStack && callStack.callers.length > 0 && (
                <div>
                  <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <ArrowUpLeft size={12} /> Callers ({callStack.callers.length})
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginTop: 4 }}>
                    {callStack.callers.map((c) => (
                      <button
                        key={c.hash}
                        className="btn mono"
                        style={{ padding: '2px 7px', fontSize: 10.5 }}
                        onClick={() => setSelectedHash(c.hash)}
                      >
                        {c.hash} {c.canonicalName}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {callStack && callStack.callees.length > 0 && (
                <div>
                  <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <ArrowDownRight size={12} /> Call Stack Callees ({callStack.callees.length})
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginTop: 4 }}>
                    {callStack.callees.slice(0, 20).map((c) => (
                      <button
                        key={c.hash}
                        className="btn mono"
                        style={{ padding: '2px 7px', fontSize: 10.5 }}
                        onClick={() => setSelectedHash(c.hash)}
                      >
                        {c.hash} {c.canonicalName}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {callStack && (callStack.ownedVariables.length > 0 || callStack.referencedGlobals.length > 0) && (
                <div>
                  <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <GitBranch size={12} /> Variables &amp; Params ({callStack.ownedVariables.length + callStack.referencedGlobals.length})
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 3, marginTop: 5 }}>
                    {[...callStack.ownedVariables, ...callStack.referencedGlobals].slice(0, 25).map((v) => (
                      <div
                        key={v.hash}
                        className="mono"
                        style={{
                          fontSize: 11,
                          padding: '3px 6px',
                          borderRadius: 4,
                          background: 'var(--bg-elevated)',
                          display: 'flex',
                          justifyContent: 'space-between',
                          gap: 8,
                        }}
                      >
                        <span>
                          <span style={{ color: 'var(--accent)' }}>{v.hash}</span>{' '}
                          <strong>{v.canonicalName}</strong>
                        </span>
                        <span style={{ color: 'var(--text-muted)' }}>{v.kind}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          ) : (
            <div className="empty-state" style={{ minHeight: 200 }}>
              <GitBranch size={28} />
              <div>Select a symbol on the left to inspect its call stack and variable bindings.</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
