import { Cpu, FileCode2, ShieldAlert } from 'lucide-react';
import React from 'react';
import type { ApkInspectionReport } from '../../core/apk/inspector.js';
import type { WorkspaceMetadataBundle } from '../types.js';

interface InspectorPanelProps {
  inspection: ApkInspectionReport | null;
  metadata: WorkspaceMetadataBundle | null;
  onOpenFile: (relativePath: string) => void;
}

export const InspectorPanel: React.FC<InspectorPanelProps> = ({
  inspection,
  metadata,
  onOpenFile,
}) => {
  const manifest = metadata?.manifestSummary?.manifestSummary;
  const kotlinClasses = metadata?.manifestSummary?.kotlinClasses ?? [];
  const nativeReport = metadata?.nativeReport;

  if (!inspection && !manifest && !nativeReport) {
    return (
      <div className="empty-state">
        <FileCode2 size={36} />
        <div>Reverse or open a workspace to inspect AndroidManifest, dependencies, Kotlin metadata, and native `.so` libraries.</div>
      </div>
    );
  }

  return (
    <div className="panel-scroll" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <h2 style={{ margin: 0, fontSize: 17 }}>APK & Native `.so` Inspector</h2>

      {manifest && (
        <div className="grid-cards" style={{ marginBottom: 0 }}>
          <div className="card">
            <div className="card-label">Package</div>
            <div className="mono" style={{ fontSize: 14, fontWeight: 700 }}>{manifest.packageName}</div>
          </div>
          <div className="card">
            <div className="card-label">Version</div>
            <div className="mono" style={{ fontSize: 14, fontWeight: 700 }}>
              {manifest.versionName} (code {manifest.versionCode})
            </div>
          </div>
          <div className="card">
            <div className="card-label">SDK Targets</div>
            <div className="mono" style={{ fontSize: 14, fontWeight: 700 }}>
              min {manifest.minSdkVersion} / target {manifest.targetSdkVersion} / compile {manifest.compileSdkVersion}
            </div>
          </div>
          <div className="card">
            <div className="card-label">Resource Symbols</div>
            <div className="mono" style={{ fontSize: 14, fontWeight: 700 }}>
              {metadata?.manifestSummary?.resourceSymbolsLoaded ?? 0} loaded · {metadata?.manifestSummary?.resourceReferencesRestored ?? 0} restored
            </div>
          </div>
        </div>
      )}

      {manifest && (
        <div className="card">
          <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <ShieldAlert size={13} /> Manifest Components & Permissions
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginTop: 8 }}>
            <div>
              <strong>Permissions ({manifest.permissions.length})</strong>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 6 }}>
                {manifest.permissions.length === 0 ? (
                  <span style={{ color: 'var(--text-muted)' }}>None declared</span>
                ) : (
                  manifest.permissions.map((p) => (
                    <span key={p} className="badge badge-warn mono">{p}</span>
                  ))
                )}
              </div>
            </div>
            <div>
              <strong>Components</strong>
              <ul style={{ margin: '6px 0 0', paddingLeft: 18, color: 'var(--text-muted)' }} className="mono">
                {manifest.activities.map((a) => <li key={`act:${a}`}>Activity: {a}</li>)}
                {manifest.services.map((s) => <li key={`srv:${s}`}>Service: {s}</li>)}
                {manifest.receivers.map((r) => <li key={`rcv:${r}`}>Receiver: {r}</li>)}
                {manifest.providers.map((p) => <li key={`prv:${p}`}>Provider: {p}</li>)}
              </ul>
            </div>
          </div>
        </div>
      )}

      {nativeReport && nativeReport.libraries.length > 0 && (
        <div className="card">
          <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Cpu size={13} /> Native `.so` Libraries & Ghidra Headless C Recovery
          </div>
          <table className="table" style={{ marginTop: 8 }}>
            <thead>
              <tr>
                <th>Library</th>
                <th>ABI / Arch</th>
                <th>JNI Bindings</th>
                <th>Ghidra C Source</th>
              </tr>
            </thead>
            <tbody>
              {nativeReport.libraries.map((lib) => (
                <tr key={lib.elf.soPath}>
                  <td className="mono">{lib.elf.fileName}</td>
                  <td className="mono">{lib.elf.abi} ({lib.elf.elfClass ?? 'ELF'})</td>
                  <td className="mono" style={{ fontSize: 11 }}>
                    {lib.elf.jniBindings.length === 0
                      ? 'None'
                      : lib.elf.jniBindings.map((b) => `${b.javaClass}.${b.javaMethod}()`).join(', ')}
                  </td>
                  <td>
                    {lib.decompiledCPath ? (
                      <button
                        className="btn"
                        style={{ padding: '3px 8px', fontSize: 11 }}
                        onClick={() => onOpenFile(`app/src/main/cpp/${lib.elf.fileName.replace(/\.so$/, '.c')}`)}
                      >
                        Open {lib.elf.fileName.replace(/\.so$/, '.c')} ({lib.decompiledFunctions.length} fns)
                      </button>
                    ) : (
                      <span className="badge badge-warn">ELF only</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {inspection && inspection.detectedLibraries.length > 0 && (
        <div className="card">
          <div className="card-label">Detected Dependencies (`META-INF/*.version`)</div>
          <table className="table" style={{ marginTop: 8 }}>
            <thead>
              <tr>
                <th>Group</th>
                <th>Artifact</th>
                <th>Version</th>
              </tr>
            </thead>
            <tbody>
              {inspection.detectedLibraries.map((d) => (
                <tr key={d.sourceFile}>
                  <td className="mono">{d.groupId}</td>
                  <td className="mono">{d.artifactId}</td>
                  <td><span className="badge badge-info mono">{d.version}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {kotlinClasses.length > 0 && (
        <div className="card">
          <div className="card-label">Detected Kotlin `@Metadata` Classes ({kotlinClasses.length})</div>
          <table className="table" style={{ marginTop: 8 }}>
            <thead>
              <tr>
                <th>Class</th>
                <th>Kind</th>
                <th>Metadata Ver</th>
              </tr>
            </thead>
            <tbody>
              {kotlinClasses.map((k) => (
                <tr key={k.filePath}>
                  <td className="mono">{k.className}</td>
                  <td>{k.kindLabel}</td>
                  <td className="mono">{k.metadataVersion}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
