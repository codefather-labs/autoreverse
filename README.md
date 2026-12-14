<p align="center">
  <img src="assets/hero-banner.png" alt="AutoReverse — Linux Desktop APK Reverse-Engineering Studio" width="100%" />
</p>

<h1 align="center">AutoReverse</h1>

<p align="center">
  <strong>Deterministic Linux Desktop APK Reverse-Engineering Studio targeting 1:1 Functional Equivalence</strong>
</p>

<p align="center">
  <a href="https://github.com/codefather-labs/autoreverse/actions/workflows/ci.yml"><img src="https://github.com/codefather-labs/autoreverse/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/codefather-labs/autoreverse/releases"><img src="https://img.shields.io/github/v/release/codefather-labs/autoreverse?display_name=tag&color=38bdf8" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22c55e.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Platform-Linux%20x86__64-0ea5e9.svg" alt="Platform: Linux x86_64" />
  <img src="https://img.shields.io/badge/1%3A1%20Benchmark-4%2F4%20PASS%20(AI%20OFF)-22c55e.svg" alt="1:1 Benchmark 4/4 PASS" />
  <img src="https://img.shields.io/badge/Node.js-22%2B-339933.svg" alt="Node.js 22+" />
</p>

---

**AutoReverse** is an open-source Linux desktop application (**Electron 36 + React 19 + TypeScript + Monaco Editor**) and CLI suite that reconstructs Android `.apk` binaries into clean, browsable, round-trip-compilable Android Gradle projects — including **Java/Kotlin**, **decoded XML resources**, and **native `.so` C decompilation via Ghidra Headless**.

- **100% Deterministic Core (AI OFF by default):** Zero cloud lock-in, zero required LLM API keys. Every reverse run is reproducible locally.
- **Built for Massive Production APKs (150–250+ MB, 30,000+ classes):** Dynamic `/proc/meminfo` JVM memory budgets, automatic low-memory `--no-res -j 1` OOM retry, streaming `spawn` subprocess runner, and disk-backed **SQLite WAL + FTS5** indexing keep RAM flat and prevent `systemd-oomd` kills.
- **Native `.so` Decompilation:** Automatic ELF ABI/`DT_NEEDED`/JNI symbol inspection paired with headless **Ghidra** C decompilation (`app/src/main/cpp/*.c` + `CMakeLists.txt`).
- **Strictly Optional AI Deobfuscation Layer:** One-click local **Ollama** (auto-detecting thinking vs coder models such as `qwen2.5-coder:7b`) or OpenAI-compatible semantic identifier renaming with strict Java collision checks, unified diff preview, and 1-click `.autoreverse-backup/ai-snapshot.json` rollback.

---

## Visual Preview

### 1-Click Reverse, Live Progress & Projects Manager
<p align="center">
  <img src="docs/screenshots/desktop-projects.png" alt="AutoReverse Projects Manager and Batch Reverse Queue" width="100%" />
</p>

### Code Explorer IDE (Monaco Editor + Lazy SQLite FTS5 Search + Native Inspector)
<p align="center">
  <img src="docs/screenshots/desktop-workspace.png" alt="AutoReverse Code Explorer with Monaco Editor" width="100%" />
</p>

### Benchmark Studio (1:1 Round-Trip APK Compilation & Behavioral Equivalence)
<p align="center">
  <img src="docs/screenshots/desktop-benchmark.png" alt="AutoReverse 1:1 Functional Fidelity Benchmark Studio" width="100%" />
</p>

---

## Architecture Pipeline

```mermaid
flowchart LR
    APK["Android .apk"] --> INS["1. APK Inspector<br/>Streaming SHA-256 · DEX · ABI · Libs"]
    INS --> DEC["2. Smart Decompiler<br/>JADX 1.5.7 + Apktool 3.0.3<br/>/proc/meminfo Heap Cap + OOM Retry"]
    DEC --> REC["3. 1:1 Source Reconstructor<br/>R.* Restoration · Kotlin Metadata<br/>Gradle Synthesis · SQLite FTS5 Index"]
    REC --> NAT["4. Native .so Engine<br/>ELF / JNI Demangler<br/>Ghidra Headless C + CMake"]
    NAT --> AI["5. Optional AI Layer (OFF by default)<br/>Local Ollama / OpenAI-Compat<br/>AST-Safe Rename + 1-Click Rollback"]
    AI --> OUT["Clean Gradle Project<br/>Code Explorer · ZIP Export · APK Rebuild"]
```

Detailed design notes: [docs/architecture.md](docs/architecture.md).

---

## 1:1 Functional Fidelity Benchmark (AI OFF)

AutoReverse ships with a deterministic corpus of 4 real signed Android APKs (`test-corpus/`) compiled with local Android SDK build tools (`aapt2`, `javac`, `d8`, `apksigner`, `gcc`) and verified end-to-end (**Original vs Reversed-Recompiled** execution, **AI OFF**):

| Corpus App | Class Coverage | Method Coverage | Normalized Code Sim | XML / Manifest Fidelity | Native JNI | Round-Trip Build | 1:1 Runtime Behavior |
|---|---:|---:|---:|---:|---|---|---|
| `01-hello-calc` | 100% | 100% | **97.50%** | **96.79%** | N/A | **PASS** | **PASS** (14/14 checks) |
| `02-notes-complex` | 100% | 100% | **98.79%** | **98.15%** | N/A | **PASS** | **PASS** (7/7 checks) |
| `03-native-jni` | 100% | 100% | **97.09%** | **98.15%** | **100%** (Ghidra C rebuilt) | **PASS** | **PASS** (5/5 checks) |
| `04-obfuscated-sim` | 100% | 100% | **83.18%** | **98.15%** | N/A | **PASS** | **PASS** (3/3 checks) |
| **Overall** | **100%** | **100%** | **94.14% avg** | **97.81% avg** | **100%** | **4/4 PASS** | **4/4 PASS** |

Full file-by-file report: [docs/benchmark-report.md](docs/benchmark-report.md).

---

## Installation (Linux x86_64)

### Option A — Prebuilt Linux Packages ([GitHub Releases](https://github.com/codefather-labs/autoreverse/releases))

Every tagged release (`v*.*.*`) automatically builds and publishes verified Linux packages (`SHA256SUMS.txt` included):

- **AppImage (portable, zero install):**
  ```bash
  chmod +x AutoReverse-*.AppImage
  ./AutoReverse-*.AppImage
  ```
- **Debian / Ubuntu (`.deb`):**
  ```bash
  sudo apt install ./autoreverse_*_amd64.deb
  ```
- **Tarball (`.tar.gz`):**
  ```bash
  tar -xzf autoreverse-*.tar.gz
  ```

> **Runtime requirements:** Java 17+ (`java`) for JADX & Apktool (which AutoReverse downloads automatically on first run into `~/.local/share/autoreverse/tools/`). Optional: **Ghidra 12+** for `.so` C decompilation, **Android SDK Build-Tools** for 1-click APK rebuilds, and **Ollama** for optional AI renaming.

### Option B — Build from Source

```bash
git clone https://github.com/codefather-labs/autoreverse.git
cd autoreverse
npm install
npm run build
npm start
```

To install a native ELF launcher on your Desktop (`~/Desktop/AutoReverse`), `~/.local/bin/autoreverse`, and GNOME application menu:

```bash
chmod +x scripts/install-desktop.sh
./scripts/install-desktop.sh
```

---

## CLI Usage

```bash
# Reverse any APK from the terminal (100% deterministic, AI OFF by default)
npm run reverse -- /path/to/app.apk ./reversed-output

# Build all 4 signed ground-truth corpus APKs
npm run build:corpus

# Run the full 1:1 Functional Equivalence Benchmark (AI OFF)
npm run benchmark

# Run typecheck + full unit & integration test suite
npm run typecheck && npm test
```

---

## Key Engineering Highlights

- **Smart Merger & `SourceReconstructor`:** Combines JADX 1.5.7 Java output with Apktool 3.0.3 decoded manifests/resources, resolves raw `0x7f...` IDs back to `R.<type>.<name>` via `public.xml`, cleans colliding `R.java`, removes JADX boilerplate & `Double.isNaN` artifacts, and inlines D8 synthetic helpers.
- **SQLite WAL + FTS5 Storage:** Global project registry and bounded run logs live in `~/.local/share/autoreverse/autoreverse.db`; each reversed project maintains a `.autoreverse/workspace.db` FTS5 index so opening and searching 40,000+ files takes milliseconds with minimal RAM.
- **Native Desktop Convenience:** Drag-and-drop APK staging, live animated `0–100%` progress bar with elapsed timer & instant **Stop** cancellation, 1-click **Open Folder** (Nautilus / `xdg-open`), **Rebuild Signed APK**, and **Export Clean Gradle ZIP**.

---

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and verification commands.
- Security & ethical use policy: [SECURITY.md](SECURITY.md).
- Release history: [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [MIT License](LICENSE).
