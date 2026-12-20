import { Cpu, FileCode2, Layers, Package, ShieldAlert } from 'lucide-react';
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
  const desktopReport = metadata?.desktopReport;

  if (!inspection && !manifest && !nativeReport && !desktopReport) {
    return (
      <div className="empty-state">
        <FileCode2 size={36} />
        <div>
          Reverse or open a workspace to inspect Android APK, Windows PE/.NET, macOS Mach-O/.app, Linux ELF/.deb, or Electron ASAR metadata.
        </div>
      </div>
    );
  }

  const desktopInfo = desktopReport?.inspection;

  return (
    <div className="panel-scroll" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <h2 style={{ margin: 0, fontSize: 17 }}>
        {desktopReport ? 'Multi-Platform Desktop Binary & Container Inspector' : 'APK & Native `.so` Inspector'}
      </h2>

      {/* Desktop Target Summary */}
      {desktopReport && desktopInfo && (
        <>
          <div className="grid-cards" style={{ marginBottom: 0 }}>
            <div className="card">
              <div className="card-label">Platform & Format</div>
              <div className="mono" style={{ fontSize: 14, fontWeight: 700 }}>
                {desktopReport.platform.toUpperCase()} · {desktopReport.format}
              </div>
            </div>
            <div className="card">
              <div className="card-label">Architectures</div>
              <div className="mono" style={{ fontSize: 14, fontWeight: 700 }}>
                {desktopInfo.architectures.length > 0 ? desktopInfo.architectures.join(', ') : 'n/a'}
              </div>
            </div>
            <div className="card">
              <div className="card-label">Deterministic Deobf</div>
              <div className="mono" style={{ fontSize: 13, fontWeight: 700 }}>
                {desktopReport.deobf.cFilesProcessed} C ({desktopReport.deobf.cFunctionsRenamed.length} named) ·{' '}
                {desktopReport.deobf.jsFilesProcessed} JS ({desktopReport.deobf.jsEscapesDecoded} decoded)
              </div>
            </div>
            <div className="card">
              <div className="card-label">Recovered Sources</div>
              <div className="mono" style={{ fontSize: 14, fontWeight: 700 }}>
                {desktopReport.sourceFilesCount} files
                {desktopInfo.isElectron ? ' · Electron' : ''}
                {desktopInfo.isDotNet ? ' · .NET' : ''}
              </div>
            </div>
          </div>

          {/* Windows PE32 / PE32+ / .NET Card */}
          {desktopInfo.pe && (
            <div className="card">
              <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Layers size={13} /> Windows PE ({desktopInfo.pe.isPePlus ? 'PE32+ 64-bit' : 'PE32 32-bit'})
                {desktopInfo.pe.isDotNet && (
                  <span className="badge badge-info">
                    .NET CLR {desktopInfo.pe.clrRuntimeVersion ?? ''}
                  </span>
                )}
              </div>
              <div className="mono" style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 6 }}>
                Arch: {desktopInfo.pe.architecture} · Subsystem: {desktopInfo.pe.subsystem} · Entry RVA: 0x
                {desktopInfo.pe.entryPointRva.toString(16)} · ImageBase: {desktopInfo.pe.imageBase}
              </div>

              {desktopInfo.pe.sections.length > 0 && (
                <div style={{ marginTop: 10 }}>
                  <strong>Sections ({desktopInfo.pe.sections.length})</strong>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                    {desktopInfo.pe.sections.map((s) => (
                      <span key={s.name} className={`badge ${s.isExecutable ? 'badge-warn' : 'badge-info'} mono`}>
                        {s.name} ({s.rawSize} B{s.isExecutable ? ' · EXEC' : ''})
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {desktopInfo.pe.imports.length > 0 && (
                <div style={{ marginTop: 10 }}>
                  <strong>Import Directory ({desktopInfo.pe.imports.length} DLLs)</strong>
                  <table className="table" style={{ marginTop: 6 }}>
                    <thead>
                      <tr>
                        <th>DLL</th>
                        <th>Imported Symbols</th>
                      </tr>
                    </thead>
                    <tbody>
                      {desktopInfo.pe.imports.slice(0, 25).map((imp) => (
                        <tr key={imp.dllName}>
                          <td className="mono">{imp.dllName}</td>
                          <td className="mono" style={{ fontSize: 11 }}>
                            {imp.functions.slice(0, 12).join(', ')}
                            {imp.functions.length > 12 ? ` (+${imp.functions.length - 12} more)` : ''}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {desktopInfo.pe.exports.length > 0 && (
                <div style={{ marginTop: 10 }}>
                  <strong>Exported Symbols ({desktopInfo.pe.exports.length})</strong>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 6 }}>
                    {desktopInfo.pe.exports.slice(0, 40).map((ex) => (
                      <span key={`${ex.ordinal}-${ex.name}`} className="badge badge-pass mono">
                        {ex.name} (#{ex.ordinal})
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* macOS .app Bundle & Mach-O Card */}
          {(desktopInfo.macho || desktopInfo.macosApp) && (
            <div className="card">
              <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Package size={13} /> macOS {desktopInfo.macosApp ? '.app Bundle & ' : ''}Mach-O Metadata
              </div>
              {desktopInfo.macosApp?.plist && (
                <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <div className="mono" style={{ fontSize: 12 }}>
                    Bundle ID: <strong>{desktopInfo.macosApp.plist.bundleIdentifier ?? 'n/a'}</strong> · Executable:{' '}
                    <strong>{desktopInfo.macosApp.plist.executable ?? 'n/a'}</strong> · Version:{' '}
                    <strong>{desktopInfo.macosApp.plist.shortVersion ?? 'n/a'}</strong>
                  </div>
                  {desktopInfo.macosApp.frameworks.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                      {desktopInfo.macosApp.frameworks.map((fw) => (
                        <span key={fw} className="badge badge-info mono">
                          {fw}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {desktopInfo.macho && (
                <table className="table" style={{ marginTop: 10 }}>
                  <thead>
                    <tr>
                      <th>Slice Arch</th>
                      <th>File Type</th>
                      <th>Runtime Hints</th>
                      <th>Linked Dylibs</th>
                    </tr>
                  </thead>
                  <tbody>
                    {desktopInfo.macho.slices.map((sl, idx) => (
                      <tr key={`${sl.architecture}-${idx}`}>
                        <td className="mono">{sl.architecture}</td>
                        <td className="mono">{sl.fileType}</td>
                        <td>
                          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                            {sl.hasObjC && <span className="badge badge-info">ObjC</span>}
                            {sl.hasSwift && <span className="badge badge-warn">Swift</span>}
                            {sl.hasCodeSignature && <span className="badge badge-pass">Signed</span>}
                            {!sl.hasObjC && !sl.hasSwift && !sl.hasCodeSignature && (
                              <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>Native C/C++</span>
                            )}
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: 11 }}>
                          {sl.linkedDylibs.slice(0, 6).join(', ') || 'None'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {/* Linux ELF / .deb Card */}
          {(desktopInfo.elf || desktopInfo.deb) && (
            <div className="card">
              <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Cpu size={13} /> Linux ELF / Package Metadata
              </div>
              {desktopInfo.elf && (
                <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div className="mono" style={{ fontSize: 12 }}>
                    {desktopInfo.elf.elfClass} ({desktopInfo.elf.architecture}) · {desktopInfo.elf.type} ·{' '}
                    {desktopInfo.elf.isStripped ? 'Stripped' : 'Symbols Present'}
                    {desktopInfo.elf.isAppImage ? ' · AppImage' : ''}
                  </div>
                  {desktopInfo.elf.neededLibs.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                      {desktopInfo.elf.neededLibs.map((lib) => (
                        <span key={lib} className="badge badge-info mono">
                          DT_NEEDED: {lib}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
              {desktopInfo.deb && (
                <div className="mono" style={{ fontSize: 12, marginTop: 6 }}>
                  .deb members: {desktopInfo.deb.members.join(', ')}
                </div>
              )}
            </div>
          )}

          {/* Electron ASAR Card */}
          {desktopInfo.asar && (
            <div className="card">
              <div className="card-label">Electron ASAR Archive</div>
              <div className="mono" style={{ fontSize: 12, marginTop: 6 }}>
                App: <strong>{desktopInfo.asar.packageJson?.name ?? 'unknown'}</strong>{' '}
                {desktopInfo.asar.packageJson?.version ? `v${desktopInfo.asar.packageJson.version}` : ''} · Main:{' '}
                <code>{desktopInfo.asar.packageJson?.main ?? 'n/a'}</code> · Files: {desktopInfo.asar.totalFiles} (
                {desktopInfo.asar.jsFilesCount} JS, {desktopInfo.asar.tsFilesCount} TS)
              </div>
            </div>
          )}

          {/* Reconstructed Desktop Native C / .NET Outputs */}
          {desktopReport.nativeResults.length > 0 && (
            <div className="card">
              <div className="card-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Cpu size={13} /> Ghidra Headless Decompiled Binaries
              </div>
              <table className="table" style={{ marginTop: 8 }}>
                <thead>
                  <tr>
                    <th>Binary</th>
                    <th>Format / Arch</th>
                    <th>Functions</th>
                    <th>Decompiled Source</th>
                  </tr>
                </thead>
                <tbody>
                  {desktopReport.nativeResults.map((nr) => {
                    const relC = nr.decompiledCPath
                      ? `src/native/${nr.decompiledCPath.split(/[\\/]/).pop()}`
                      : undefined;
                    return (
                      <tr key={nr.binary.filePath}>
                        <td className="mono">{nr.binary.fileName}</td>
                        <td className="mono">
                          {nr.binary.format} ({nr.binary.architectures.join(', ')})
                        </td>
                        <td className="mono">{nr.decompiledFunctions.length}</td>
                        <td>
                          {relC ? (
                            <button
                              className="btn"
                              style={{ padding: '3px 8px', fontSize: 11 }}
                              onClick={() => onOpenFile(relC)}
                            >
                              Open {relC.split(/[\\/]/).pop()}
                            </button>
                          ) : (
                            <span className="badge badge-warn">{nr.error ? 'Warning' : 'Metadata only'}</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {/* Android Manifest & APK Cards (preserved 100%) */}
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
