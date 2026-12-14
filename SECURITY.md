# Security Policy

## Scope & Ethical Use

AutoReverse is designed for legitimate security auditing, interoperability analysis, malware research, and educational inspection of Android APKs that you own or have explicit authorization to analyze.

## Security Architecture

- **100% Local Processing by Default**: No APK, decompiled source code, or telemetry leaves your machine unless you explicitly enable the optional AI Deobfuscation Layer with a remote OpenAI-compatible endpoint.
- **Hardened Electron Renderer**: `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and a minimal typed IPC surface in `src/electron/preload.ts`.
- **Safe Subprocess Execution**: External tools (`jadx`, `apktool`, `analyzeHeadless`, `aapt2`, `d8`, `apksigner`) are spawned via argument arrays (`child_process.spawn`), never shell interpolation.
- **No Persisted API Keys**: Optional remote LLM API keys are kept in runtime memory only and are never written to SQLite or disk.

## Reporting a Vulnerability

If you discover a security vulnerability (such as command injection, path traversal during APK/ZIP extraction, or Electron IPC sandbox escape):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately via GitHub Security Advisories (`Security → Advisories → Report a vulnerability`) on `codefather-labs/autoreverse`.
3. Include reproduction steps, affected version/commit, and impact assessment.

We aim to acknowledge reports within 48 hours and release a patched version promptly.
