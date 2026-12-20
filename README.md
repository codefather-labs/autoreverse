<p align="center">
  <img src="assets/hero-banner.png" alt="AutoReverse — Multi-Platform Reverse-Engineering Studio" width="100%" />
</p>

<h1 align="center">AutoReverse</h1>

<p align="center">
  <strong>Deterministic Multi-Platform Reverse-Engineering Studio for Android, Linux, Windows, macOS &amp; Electron</strong>
</p>

<p align="center">
  <a href="https://github.com/codefather-labs/autoreverse/actions/workflows/ci.yml"><img src="https://github.com/codefather-labs/autoreverse/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/codefather-labs/autoreverse/releases"><img src="https://img.shields.io/github/v/release/codefather-labs/autoreverse?display_name=tag&color=38bdf8" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22c55e.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Targets-Android%20%7C%20Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Electron-0ea5e9.svg" alt="Targets" />
  <img src="https://img.shields.io/badge/1%3A1%20Benchmark-4%2F4%20APK%20%2B%204%2F4%20Desktop%20PASS-22c55e.svg" alt="1:1 Benchmark PASS" />
  <img src="https://img.shields.io/badge/Node.js-22%2B-339933.svg" alt="Node.js 22+" />
</p>

---

**AutoReverse** is an open-source native cross-platform desktop application (**Linux, Windows & macOS** — **Electron 36 + React 19 + TypeScript + Monaco Editor**) and standalone CLI suite that reconstructs **Android `.apk`** and **desktop binaries/bundles** (**Linux ELF/`.deb`/`.AppImage`**, **Windows PE32/PE32+/`.NET`**, **macOS `.app`/Mach-O/Universal Fat/`.dylib`**, and **Electron `.asar`**) into clean, browsable, deobfuscated source projects.

- **100% Deterministic Core (AI OFF by default):** Zero cloud lock-in, zero required LLM API keys. Every reverse and deterministic deobfuscation run is reproducible locally.
- **Full Desktop & Mobile Coverage:**
  - **Android (`.apk`):** JADX 1.5.7 + Apktool 3.0.3 Smart Merger, `R.*` restoration, Kotlin `@Metadata`, Gradle synthesis, and `.so` Ghidra C recovery.
  - **Linux (ELF, `.so`, `.deb`, `.AppImage`):** Pure-TS ELF/`DT_NEEDED`/symbol parser, safe `ar`+`tar` `.deb` unpacking, Ghidra Headless C decompilation, deterministic C deobfuscator, and CMake/`gcc` 1-click rebuild.
  - **Windows (`.exe`, `.dll`, `.NET`):** Pure-TS PE32/PE32+ Import/Export/Section/CLR `#14` parser, Ghidra Headless C decompilation, plus optional `ilspycmd` C#/.NET recovery.
  - **macOS (`.app`, `.app.zip`, Mach-O 32/64, Universal Fat, `.dylib`):** Pure-TS Mach-O/Fat/`LC_LOAD_DYLIB`/ObjC-Swift parser, `Info.plist` extractor, Ghidra Headless C decompilation, and embedded `app.asar` extraction.
  - **Electron (`.asar` & embedded `resources/app.asar`):** Pure-TS Chromium Pickle ASAR parser & path-traversal-safe extractor with deterministic JS deobfuscation (hex/unicode decoding, static string-array resolution, concatenation folding, bracket normalization, and beautification).
- **Built for Massive Targets (35+ MB PE64 / 150–250+ MB APK, 75,000+ functions):** Dynamic `/proc/meminfo` JVM memory budgets, adaptive `-analysisTimeoutPerFile` + prioritized/bounded Ghidra export (`ExportDecompiledC.java`), automatic modular C splitting (`include/<bin>.h` + `src/native/<bin>/part_XXX.c`), streaming `spawn` runner, and disk-backed **SQLite WAL + FTS5** indexing.
- **12-Language Tree-sitter WASM AST Symbol Hash Table (`C, C++, Rust, Go, Zig, Objective-C, Swift, C#, Java, Kotlin, JS, TS`):** Extracts every function, variable, parameter, type, import, call edge (`callers`/`callees`), string cue, and OS API into a deterministic hash table (`fn#<hash>`, `var#<hash>`, `type#<hash>`) stored in SQLite + `.autoreverse/symbol-table.json` + `.autoreverse/SYMBOL_MAP.md` — cutting AI/agent context size by **84–98%** with on-demand `--stack` and `--expand` inspection.
- **Call-Stack Decomposition & Bottom-Up AI Deobfuscation (Strictly Optional, OFF by default):** Uses Tarjan SCC bottom-up topological ordering (leaf functions → callers) to send ONLY a compact hash-table slice per function, immediately persisting renamed function/parameter/global names back into the Symbol Hash Table and propagating across all connected callers, callees, and `.h` headers with 1-click `.autoreverse-backup/ai-snapshot.json` rollback.

---

## Visual Preview

### 1-Click Reverse, Live Progress & Projects Manager
<p align="center">
  <img src="docs/screenshots/desktop-projects.png" alt="AutoReverse Projects Manager and Batch Reverse Queue" width="100%" />
</p>

### Code Explorer IDE (Monaco Editor + Lazy SQLite FTS5 Search + Inspector)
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
    TGT["Target Input<br/>APK · ELF · .deb · PE/.NET<br/>macOS .app/Mach-O · .asar"] --> INS["1. Magic & Format Inspector<br/>Pure-TS PE · Mach-O/Fat · ELF · ASAR · APK"]
    INS --> UNK["2. Safe Container Unpacker<br/>Path-Traversal-Safe ZIP · .deb · .asar · .app"]
    UNK --> DEC["3. Multi-Engine Decompiler<br/>JADX + Apktool (APK)<br/>Ghidra 12.x Headless (ELF/PE/Mach-O/.so)<br/>Optional ilspycmd (.NET C#)"]
    DEC --> DEOB["4. Deterministic Deobfuscation (AI OFF)<br/>SourceReconstructor (Java/XML)<br/>C/C++ Type & FUN_* Naming + CMake<br/>JS Hex/Array/Bracket Deobf + Formatter"]
    DEOB --> AI["5. Optional Multi-Lang AI (OFF by default)<br/>Java · C/C++ · JS/TS via Ollama/OpenAI<br/>Collision-Safe Diff + 1-Click Rollback"]
    AI --> OUT["Clean Project + SQLite FTS5<br/>Code Explorer · ZIP Export · Rebuild"]
```

Detailed architecture notes: [docs/architecture.md](docs/architecture.md), [docs/desktop-architecture.md](docs/desktop-architecture.md), and [docs/ast-symbol-table-architecture.md](docs/ast-symbol-table-architecture.md).

---

## Verification Benchmarks (AI OFF)

### Android APK 1:1 Functional Fidelity Corpus (`test-corpus/`)

| Corpus App | Class Coverage | Method Coverage | Normalized Code Sim | XML / Manifest Fidelity | Native JNI | Round-Trip Build | 1:1 Runtime Behavior |
|---|---:|---:|---:|---:|---|---|---|
| `01-hello-calc` | 100% | 100% | **97.50%** | **96.79%** | N/A | **PASS** | **PASS** (14/14 checks) |
| `02-notes-complex` | 100% | 100% | **98.79%** | **98.15%** | N/A | **PASS** | **PASS** (7/7 checks) |
| `03-native-jni` | 100% | 100% | **97.09%** | **98.15%** | **100%** (Ghidra C rebuilt) | **PASS** | **PASS** (5/5 checks) |
| `04-obfuscated-sim` | 100% | 100% | **83.18%** | **98.15%** | N/A | **PASS** | **PASS** (3/3 checks) |
| **Overall** | **100%** | **100%** | **94.14% avg** | **97.81% avg** | **100%** | **4/4 PASS** | **4/4 PASS** |

Full APK file-by-file report: [docs/benchmark-report.md](docs/benchmark-report.md).

### Multi-Platform Desktop Corpus (`test-corpus-desktop/`, Real Ghidra 12.1.4, AI OFF)

| Desktop Target | Platform / Format | Engine Verification | Deobfuscation & Equivalence |
|---|---|---|---|
| `01-linux-calc` | Linux stripped `x86_64` ELF | Ghidra 12.1.4 Headless (6 user functions, CRT stubs filtered) | C types normalized + `gcc` recompiled → **1:1 identical stdout PASS** |
| `02-windows-pe` | Windows `PE32+` `.exe` | Pure-TS PE Import/Export parser + Ghidra 12.1.4 (2/2 exports) | Clean C + `CMakeLists.txt` + `ghidra_types.h` **PASS** |
| `03-macos-app` | macOS `DemoTool.app` (Mach-O 64 + `Info.plist` + `app.asar`) | Pure-TS Mach-O/`Info.plist` + Ghidra 12.1.4 + ASAR unpacker | Embedded JS hex escapes decoded (`DemoTool:ready`) **PASS** |
| `04-electron-asar` | Standalone Electron `.asar` | Pure-TS Chromium Pickle ASAR parser + path-traversal guard | 15 escapes + 3 string-array lookups resolved → **1:1 VM behavior PASS** |

Full Windows 11 C / C++17 / C# 1:1 reverse-engineering benchmark (real MSVC 14.52 + Ghidra 12.2 + `ilspycmd` 9.1): [docs/windows-1to1-benchmark.md](docs/windows-1to1-benchmark.md).

---

## Installation (Linux, Windows & macOS)

### Option A — Prebuilt Releases ([GitHub Releases](https://github.com/codefather-labs/autoreverse/releases))

Every tagged release (`v*.*.*`) automatically builds and publishes verified tri-OS packages (**Linux x64, Windows x64, macOS Apple Silicon `arm64` & Intel `x64`**) with a unified `SHA256SUMS.txt`:

#### macOS (`arm64` Apple Silicon & `x64` Intel)
- **DMG Installer (`AutoReverse-*-mac-arm64.dmg` / `AutoReverse-*-mac-x64.dmg`):** Drag `AutoReverse.app` to `/Applications`.
- **Portable Archive (`AutoReverse-*-mac-arm64.zip` / `AutoReverse-*-mac-x64.zip`):** Unzip and launch `AutoReverse.app` (GUI) or run the bundled standalone CLI directly (zero external Node.js needed):
  ```bash
  /Applications/AutoReverse.app/Contents/Resources/autoreverse-cli.sh tools --json
  /Applications/AutoReverse.app/Contents/Resources/autoreverse-cli.sh reverse /path/to/MyApp.app -o ./reversed-macos
  /Applications/AutoReverse.app/Contents/Resources/autoreverse-cli.sh symbols ./reversed-macos --kind fn
  ```

#### Windows (x64)
- **NSIS Installer (`AutoReverse-Setup-*-x64.exe`):** Standard desktop installer with Start Menu & Desktop shortcuts plus bundled standalone CLI (`autoreverse-cli.cmd`).
- **Portable Archive (`AutoReverse-*-win-x64.zip`):** Unzip anywhere and run `AutoReverse.exe` (GUI) or `autoreverse-cli.cmd` (CLI — uses bundled Node 22 + `node:sqlite`, zero external Node.js needed):
  ```powershell
  .\autoreverse-cli.cmd tools --json
  .\autoreverse-cli.cmd reverse C:\path\to\program.exe -o C:\path\to\output
  .\autoreverse-cli.cmd symbols C:\path\to\output --query win_service --kind fn
  ```

#### Linux (x86_64)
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
  ./autoreverse-cli.sh tools --json
  ```

> **Runtime requirements:** Java 17+ (`java`) for Android JADX & Apktool (auto-downloaded on first APK run into `%LOCALAPPDATA%\AutoReverse\tools` on Windows, `~/Library/Application Support/AutoReverse/tools` on macOS, or `~/.local/share/autoreverse/tools` on Linux). Optional: **Ghidra 12+** (`analyzeHeadless` / `analyzeHeadless.bat`, auto-detected in `~`, `C:\`, `C:\Program Files`, `/Applications`, `/opt`) for native ELF/PE/Mach-O/`.so` C decompilation, **`ilspycmd`** for `.NET` C# recovery, **Android SDK Build-Tools** for 1-click APK rebuilds, and **Ollama** for optional AI renaming.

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
# Auto-detect & reverse any supported target (Android APK, Linux ELF/.deb, Windows .exe/.dll, macOS .app/Mach-O, Electron .asar)
npm run reverse -- /path/to/app.apk ./reversed-apk
npm run reverse -- /path/to/program.exe ./reversed-win
npm run reverse -- /path/to/MyApp.app ./reversed-macos
npm run reverse -- /path/to/app.asar ./reversed-electron

# Query the compact 12-language AST Symbol Hash Table (for engineers & external AI agents)
npm run symbols -- ./reversed-win --query OpenSCManagerW --kind fn
npm run symbols -- ./reversed-win --stack fn#f28780 --depth 2
npm run symbols -- ./reversed-win --expand fn#f28780

# Optional local Ollama AI call-stack renaming layer (Java, C/C++, JS/TS)
npm run reverse -- /path/to/target ./reversed-out --ai-ollama qwen2.5-coder:7b

# Build & verify Android 1:1 corpus (AI OFF)
npm run build:corpus && npm run benchmark

# Build & verify Multi-Platform Desktop corpus with real Ghidra 12.1.4 (AI OFF)
npm run build:desktop-corpus && npm run verify:desktop-corpus

# Run typecheck + full unit & integration test suite
npm run typecheck && npm test
```

---

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and verification commands.
- Security & ethical use policy: [SECURITY.md](SECURITY.md).
- Release history: [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [MIT License](LICENSE).
