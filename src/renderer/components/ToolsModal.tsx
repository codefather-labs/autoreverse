import { CheckCircle2, Download, X, XCircle } from 'lucide-react';
import React from 'react';
import type { ToolEnvironmentReport } from '../../core/tools/tool-manager.js';

interface ToolsModalProps {
  tools: ToolEnvironmentReport | null;
  installing: boolean;
  onInstallManaged: () => Promise<void>;
  onClose: () => void;
}

export const ToolsModal: React.FC<ToolsModalProps> = ({
  tools,
  installing,
  onInstallManaged,
  onClose,
}) => {
  const rows = tools
    ? [
        { label: 'JADX (Java Decompiler)', ok: tools.jadx.available, detail: tools.jadx.version || tools.jadx.path || 'Missing' },
        { label: 'Apktool (XML/Res/Smali)', ok: tools.apktool.available, detail: tools.apktool.version || tools.apktool.path || 'Missing' },
        { label: 'Java Runtime (JDK)', ok: tools.java.available, detail: tools.java.version || 'Missing' },
        { label: 'Android SDK (aapt2 + d8)', ok: tools.androidSdk.available, detail: tools.androidSdk.buildToolsVersion ? `build-tools ${tools.androidSdk.buildToolsVersion} / ${tools.androidSdk.platformVersion}` : 'Missing' },
        { label: 'Ghidra Headless (ELF / PE / Mach-O / .so -> C)', ok: tools.ghidra.available, detail: tools.ghidra.version ? `v${tools.ghidra.version} (${tools.ghidra.path})` : 'Missing' },
        { label: 'Native Toolchain (gcc / readelf / nm / objdump)', ok: tools.readelf.available && tools.nm.available && tools.gcc.available, detail: tools.gcc.version || 'Missing' },
        { label: 'ILSpy (.NET C# — optional)', ok: Boolean(tools.ilspycmd?.available), detail: tools.ilspycmd?.available ? (tools.ilspycmd.version || tools.ilspycmd.path || 'Ready') : 'Not installed (optional for .NET)' },
        { label: 'Ollama (Optional Local AI — Java/C/JS)', ok: tools.ollama.running, detail: tools.ollama.running ? `Running (${tools.ollama.models.join(', ') || 'no models'})` : 'Offline (optional)' },
      ]
    : [];

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>Toolchain Health & Auto-Installer</span>
          <button className="btn" onClick={onClose} style={{ padding: 4 }}>
            <X size={15} />
          </button>
        </div>
        <div className="modal-body">
          <table className="table">
            <thead>
              <tr>
                <th>Tool</th>
                <th>Status</th>
                <th>Version / Location</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.label}>
                  <td>{r.label}</td>
                  <td>
                    {r.ok ? (
                      <span className="badge badge-pass"><CheckCircle2 size={12} /> Ready</span>
                    ) : (
                      <span className="badge badge-warn"><XCircle size={12} /> Unavailable</span>
                    )}
                  </td>
                  <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>{r.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 14 }}>
            <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }} className="mono">
              Cache: {tools?.toolsDir ?? '~/.local/share/autoreverse/tools'}
            </span>
            <button className="btn btn-primary" disabled={installing} onClick={onInstallManaged}>
              <Download size={14} /> {installing ? 'Downloading...' : 'Auto-Install / Verify JADX & Apktool'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
