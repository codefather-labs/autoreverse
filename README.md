<p align="center">
  <img src="assets/hero-banner.png" alt="AutoReverse — Native Multi-Platform Reverse-Engineering Studio" width="100%" />
</p>

<h1 align="center">AutoReverse</h1>

<p align="center">
  <strong>Native Multi-Platform Reverse-Engineering Studio &amp; 12-Language AST Call-Stack Engine</strong>
</p>

<p align="center">
  <a href="https://github.com/codefather-labs/autoreverse/actions/workflows/ci.yml"><img src="https://github.com/codefather-labs/autoreverse/actions/workflows/ci.yml/badge.svg" alt="CI (Linux · Windows · macOS)" /></a>
  <a href="https://github.com/codefather-labs/autoreverse/releases"><img src="https://img.shields.io/github/v/release/codefather-labs/autoreverse?display_name=tag&color=38bdf8" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22c55e.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Native%20App-macOS%20%7C%20Windows%20%7C%20Linux-0ea5e9.svg" alt="Native macOS, Windows, Linux" />
  <img src="https://img.shields.io/badge/AST%20Hash%20Table-12%20Languages%20(WASM)-10b981.svg" alt="12-Language Tree-sitter AST" />
  <img src="https://img.shields.io/badge/AI%20Core-100%25%20Deterministic%20(AI%20OFF)-6366f1.svg" alt="Deterministic Core" />
</p>

<p align="center">
  <a href="#platform--target-matrix">Platforms</a> •
  <a href="#key-capabilities">Capabilities</a> •
  <a href="#visual-tour">Visual Tour</a> •
  <a href="#architecture-pipeline">Architecture</a> •
  <a href="#verified-11-benchmarks-ai-off">1:1 Benchmarks</a> •
  <a href="#downloads--installation">Downloads</a> •
  <a href="#cli--ai-agent-usage">CLI &amp; Agents</a>
</p>

---

**AutoReverse** is an open-source, native cross-platform reverse-engineering studio (**macOS Apple Silicon/Intel · Windows x64 · Linux x64**) and zero-dependency standalone CLI that turns compiled mobile & desktop binaries into clean, navigable, deobfuscated source projects with a persistent **12-language Tree-sitter WASM Symbol Hash Table**.

Everything in the core pipeline is **100% deterministic with AI OFF by default** — zero cloud lock-in, zero required API keys, reproducible locally on every OS.

---

## Platform & Target Matrix

| Binary Target | Formats Supported | Decompilation & Analysis Engines | Reconstructed Output |
|---|---|---|---|
| **Windows** | `PE32` / `PE32+` `.exe`, `.dll`, `.NET` assemblies | Pure-TS PE/Import/Export/CLR `#14` parser · **Ghidra 12.x** · **ILSpy (`ilspycmd`)** | Modular C/C++ + `cl.exe /Zs`-clean headers + RTTI classes · Recompilable C# `.csproj` |
| **macOS** | `.app`, `.app.zip`, `Mach-O` 32/64, Universal Fat, `.dylib` | Pure-TS Mach-O/`LC_LOAD_DYLIB`/ObjC-Swift/`Info.plist` parser · **Ghidra 12.x** | Clean C sources + `CMakeLists.txt` + extracted embedded `app.asar` |
| **Linux** | `ELF32` / `ELF64`, `.so`, `.deb`, `.AppImage` | Pure-TS ELF/`DT_NEEDED`/`.dynsym` parser · safe `ar`+`tar` unpacker · **Ghidra 12.x** | Deobfuscated C + `ghidra_types.h` + 1-click CMake/`gcc` rebuild |
| **Android** | `.apk` (Java, Kotlin, native JNI `.so`) | Managed **JADX 1.5.7** + **Apktool 3.0.3** Smart Merger · **Ghidra 12.x** | Recompilable Gradle project + symbolic `R.*` + Kotlin `@Metadata` + JNI C |
| **Electron / JS** | Standalone `.asar` & embedded `resources/app.asar` | Pure-TS Chromium Pickle ASAR parser (path-traversal-safe) · Deterministic JS Deobf | Decoded escapes, resolved string arrays, folded expressions & formatted JS |

> **Native Host Support:** Prebuilt GUI + zero-Node standalone CLI packages for **macOS (`arm64` & `x64` `.dmg`/`.zip`)**, **Windows (`x64` NSIS `.exe` & portable `.zip`)**, and **Linux (`x64` `.AppImage`, `.deb`, `.tar.gz`)** built automatically via GitHub Actions on every release tag.

---

## Key Capabilities

- **12-Language Tree-sitter WASM AST Symbol Hash Table** — Parses **C, C++, Rust, Go, Zig, Objective-C, Swift, C#, Java, Kotlin, JavaScript, and TypeScript** with zero native `node-gyp` build dependencies. Indexes every function, method, class/struct/RTTI type, variable, parameter, OS API call, string cue, and bidirectional `callers`/`callees` edge into deterministic hashes (`fn#<6hex>`, `var#<6hex>`, `type#<6hex>`) persisted in **SQLite WAL + FTS5** (`.autoreverse/workspace.db`) and `.autoreverse/SYMBOL_MAP.md` — cutting AI/agent context size by **84–98%**.
- **Native MSVC/PE C/C++ Fidelity Engine** — Automatic `.rdata`/`.rodata` string pointer resolution (`&DAT_<hex>` / raw `0x<hex>` → `"..."`), bounded Ghidra `FillOutStructureHelper` struct recovery, static MSVC/UCRT/STL/Unwind `[CRT]` quarantine into `crt_runtime.c`, strict C-only forward-declaration header sanitization (passing MSVC `cl.exe /Zs` with 0 errors), and **MSVC RTTI `ClassName::vftable`** C++ class indexing.
- **Bottom-Up Call-Stack AI Deobfuscation (Strictly Optional, OFF by default)** — Uses Tarjan SCC + bottom-up topological ordering (leaf helpers first → callers next) to send only compact per-function hash-table slices to local **Ollama** or OpenAI-compatible models, propagating verified renames across callers, callees, globals, and `.h` headers with diff previews and **1-click `.autoreverse-backup/ai-snapshot.json` rollback**.
- **Engineered for Massive Binaries (35+ MB PE64 / 200+ MB APK / 75,000+ Functions)** — OS-native RAM protection (`vm_stat` reclaimable memory on macOS, `/proc/meminfo` on Linux), adaptive Ghidra analysis timeouts, automatic modular C splitting (`include/<bin>.h` + `part_XXX.c`), streaming process execution with instant cancellation, and lazy SQLite-backed tree/search in Monaco Editor.

---

## Visual Tour

### AST Symbol Hash Table & Call-Stack Explorer (7,369 Symbols · Live Windows PE64)
<p align="center">
  <img src="docs/screenshots/desktop-symbol-table-ui.png" alt="AutoReverse AST Symbol Hash Table and Call-Stack Explorer" width="100%" />
</p>

### Code Explorer IDE (Monaco Editor + Lazy SQLite FTS5 Search + Binary Inspector)
<p align="center">
  <img src="docs/screenshots/desktop-workspace.png" alt="AutoReverse Code Explorer with Monaco Editor" width="100%" />
</p>

<details>
<summary><strong>More Screenshots — Projects Manager &amp; 1:1 Benchmark Studio</strong></summary>

#### 1-Click Reverse, Live Progress & Projects Manager
<p align="center">
  <img src="docs/screenshots/desktop-projects.png" alt="AutoReverse Projects Manager and Batch Reverse Queue" width="100%" />
</p>

#### Benchmark Studio (1:1 Round-Trip Compilation & Behavioral Equivalence)
<p align="center">
  <img src="docs/screenshots/desktop-benchmark.png" alt="AutoReverse 1:1 Functional Fidelity Benchmark Studio" width="100%" />
</p>

</details>

---

## Architecture Pipeline

```mermaid
flowchart LR
    TGT["Target Input<br/>APK · PE/.NET · Mach-O/.app<br/>ELF/.deb/.AppImage · .asar"] --> INS["1. Format Inspector<br/>Pure-TS PE · Mach-O/Fat<br/>ELF · ASAR · APK"]
    INS --> UNK["2. Safe Unpacker<br/>Path-Safe ZIP · .deb<br/>.asar · .app"]
    UNK --> DEC["3. Multi-Engine Decompiler<br/>Ghidra 12.x (C + Structs + .rdata)<br/>ILSpy (.NET C#) · JADX + Apktool"]
    DEC --> DEOB["4. Deterministic Deobf (AI OFF)<br/>CRT Quarantine · Clean Headers<br/>Modular C Split · JS/Java Cleanup"]
    DEOB --> AST["5. 12-Lang Tree-sitter AST<br/>Symbol Hash Table + Call Graph<br/>MSVC RTTI · SQLite WAL + FTS5"]
    AST --> AI["6. Optional Call-Stack AI<br/>Tarjan SCC Bottom-Up Rename<br/>Diff Preview + 1-Click Rollback"]
    AI --> OUT["Studio IDE & Agent CLI<br/>Monaco · symbols --stack<br/>CMake / Gradle / dotnet Rebuild"]
```

Architecture deep dives: [docs/architecture.md](docs/architecture.md) · [docs/desktop-architecture.md](docs/desktop-architecture.md) · [docs/ast-symbol-table-architecture.md](docs/ast-symbol-table-architecture.md)

---

## Verified 1:1 Benchmarks (AI OFF)

### 1. Windows 11 Complex C / C++17 / C# Benchmark (`test-corpus-windows/`)
Compiled and reversed **natively on Windows 11 x64** (`MSVC 14.52 + .NET 8 + Ghidra 12.2 + ilspycmd 9.1`, deep 6+ level call stacks, FSM, Feistel crypto, CRC32, recursive parser, OOP virtual dispatch):

| Target | Strings Preserved | Constants Preserved | Structural Similarity | Highlights (`v0.4.0 → v0.5.0`) |
|---|---:|---:|---:|---|
| **C** (`fsm_engine.exe`) | **100.0%** *(was 53.9%)* | **97.4%** | **76.0%** *(was 69.3%)* | 6 structs recovered · 47 CRT funcs quarantined · `cl.exe /Zs` header **PASS** |
| **C++17** (`graph_planner.exe`) | **100.0%** *(was 60.0%)* | **100.0%** | **57.0%** | **5/5 MSVC RTTI classes** indexed in AST · `cl.exe /Zs` header **PASS** |
| **C#** (`OrderEngine.exe`) | **100.0%** | **100.0%** | **95.3%** | Recompiled with `dotnet build` (0 edits, 0 warnings) → **6/6 byte-for-byte 1:1 PASS** |

Full benchmark report & methodology: [docs/windows-1to1-benchmark.md](docs/windows-1to1-benchmark.md).

### 2. Multi-Platform Desktop Corpus (`test-corpus-desktop/`, Real Ghidra 12.x)

| Target | Platform / Format | Verification Result |
|---|---|---|
| `01-linux-calc` | Linux stripped `x86_64` ELF | Ghidra C deobfuscated & `gcc` recompiled → **1:1 identical stdout PASS** |
| `02-windows-pe` | Windows `PE32+` `.exe` | PE Import/Export parsed + Ghidra 2/2 exports + CMake **PASS** |
| `03-macos-app` | macOS `DemoTool.app` (Mach-O 64 + `app.asar`) | Mach-O/`Info.plist` + Ghidra + embedded JS hex escapes decoded **PASS** |
| `04-electron-asar` | Standalone Electron `.asar` | 15 escapes + 3 string-array lookups resolved → **1:1 VM behavior PASS** |

### 3. Android APK 1:1 Functional Fidelity Corpus (`test-corpus/`)

| Corpus App | Class / Method Coverage | Normalized Code Sim | XML / Manifest Fidelity | Round-Trip APK Build | 1:1 Runtime Behavior |
|---|---:|---:|---:|---|---|
| `01-hello-calc` | 100% / 100% | **97.50%** | **96.79%** | **PASS** | **PASS** (14/14) |
| `02-notes-complex` | 100% / 100% | **98.79%** | **98.15%** | **PASS** | **PASS** (7/7) |
| `03-native-jni` | 100% / 100% | **97.09%** | **98.15%** | **PASS** (Ghidra C rebuilt) | **PASS** (5/5) |
| `04-obfuscated-sim` | 100% / 100% | **83.18%** | **98.15%** | **PASS** | **PASS** (3/3) |
| **Overall** | **100%** | **94.14% avg** | **97.81% avg** | **4/4 PASS** | **4/4 PASS** |

Full file-by-file Android report: [docs/benchmark-report.md](docs/benchmark-report.md).

---

## Downloads & Installation

Every tagged release (`v*.*.*`) publishes verified packages for **macOS, Windows, and Linux** plus a unified `SHA256SUMS.txt` on **[GitHub Releases](https://github.com/codefather-labs/autoreverse/releases)**. All packaged apps include an embedded Node 22 + `node:sqlite` standalone CLI wrapper (zero external Node.js required).

### macOS (`arm64` Apple Silicon & `x64` Intel)
- **DMG (`AutoReverse-*-mac-arm64.dmg` / `AutoReverse-*-mac-x64.dmg`)** or **ZIP (`AutoReverse-*-mac-*.zip`)**
- Drag `AutoReverse.app` to `/Applications`. Open-source macOS builds ship with a valid sealed ad-hoc signature (`codesign --verify --deep --strict`), but are not Apple Developer ID notarized; clear browser quarantine once after downloading:
  ```bash
  xattr -cr /Applications/AutoReverse.app
  ```
- **Standalone CLI:**
  ```bash
  /Applications/AutoReverse.app/Contents/Resources/autoreverse-cli.sh tools --json
  /Applications/AutoReverse.app/Contents/Resources/autoreverse-cli.sh reverse /path/to/MyApp.app -o ./reversed-macos
  /Applications/AutoReverse.app/Contents/Resources/autoreverse-cli.sh rebuild ./reversed-macos
  /Applications/AutoReverse.app/Contents/Resources/autoreverse-cli.sh symbols ./reversed-macos --kind fn
  ```

### Windows (`x64`)
- **Installer (`AutoReverse-Setup-*-x64.exe`)** or **Portable ZIP (`AutoReverse-*-win-x64.zip`)**
- Launch `AutoReverse.exe` (GUI) or use the bundled standalone CLI:
  ```powershell
  .\autoreverse-cli.cmd tools --json
  .\autoreverse-cli.cmd reverse C:\path\to\program.exe -o C:\path\to\output
  .\autoreverse-cli.cmd rebuild C:\path\to\output
  .\autoreverse-cli.cmd symbols C:\path\to\output --query ThresholdRule --kind type
  ```

### Linux (`x86_64`)
- **AppImage:** `chmod +x AutoReverse-*.AppImage && ./AutoReverse-*.AppImage`
- **Debian / Ubuntu:** `sudo apt install ./autoreverse_*_amd64.deb`
- **Portable Tarball:** `tar -xzf autoreverse-*.tar.gz && ./autoreverse-cli.sh tools --json`

> **Optional Native Tooling (Auto-Detected per OS):**
> - **Ghidra 12+** (`analyzeHeadless` / `analyzeHeadless.bat`) for native ELF/PE/Mach-O/`.so` C decompilation (auto-detected in `~`, `/Applications`, `~/Applications`, Homebrew Cellar/Caskroom, `C:\`, `C:\Program Files`, `/opt`).
> - **Java 17+** for Android APK JADX/Apktool (JADX 1.5.7 & Apktool 3.0.3 auto-download into the OS-native tools directory on first APK run).
> - **`ilspycmd`** for `.NET` / C# decompilation · **Android SDK Build-Tools** for APK rebuilds · **Ollama** for optional local AI call-stack renaming.

### Build from Source

```bash
git clone https://github.com/codefather-labs/autoreverse.git
cd autoreverse
npm ci
npm run build
npm start
```

Linux desktop launcher shortcut (`~/Desktop/AutoReverse` + `~/.local/bin/autoreverse`):
```bash
chmod +x scripts/install-desktop.sh && ./scripts/install-desktop.sh
```

---

## CLI & AI Agent Usage

```bash
# Inspect detected OS tools (Ghidra, Java, ilspycmd, clang/gcc, Android SDK, Ollama)
npm run tools -- --json

# Auto-detect & reverse any supported target
npm run reverse -- /path/to/app.apk ./reversed-apk
npm run reverse -- /path/to/program.exe ./reversed-win
npm run reverse -- /path/to/MyApp.app ./reversed-macos
npm run reverse -- /path/to/app.asar ./reversed-electron

# Query the compact 12-language AST Symbol Hash Table (ideal for AI coding agents)
npm run symbols -- ./reversed-win --query OpenSCManagerW --kind fn
npm run symbols -- ./reversed-win --stack fn#f28780 --depth 2
npm run symbols -- ./reversed-win --expand fn#f28780
npm run symbols -- ./reversed-win --kind type --query RuleNode

# Optional local Ollama AI call-stack renaming layer (OFF by default)
npm run reverse -- /path/to/target ./reversed-out --ai-ollama qwen2.5-coder:7b

# Verification suites
npm run typecheck && npm test
npm run build:corpus && npm run benchmark
npm run build:desktop-corpus && npm run verify:desktop-corpus
```

---

## Contributing, Security & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for development workflow and verification checks.
- **Security & Ethics:** See [SECURITY.md](SECURITY.md) for responsible reverse-engineering and vulnerability disclosure guidelines.
- **Changelog:** Full release history in [CHANGELOG.md](CHANGELOG.md).
- **License:** Released under the [MIT License](LICENSE).
