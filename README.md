# AutoReverse — Linux Desktop APK Reverse-Engineering Studio

Desktop application for Linux (**Electron + React + TypeScript + Monaco Editor**) with a **100% deterministic standalone** reverse-engineering engine targeting **1:1 functional & behavioral equivalence** (AI deobfuscation is strictly optional and **OFF by default**).

## Key Features

- **1-Click Reverse & Projects Manager**:
  - Clean 1-click **Start Reverse** workflow with APK drag-and-drop/picker, inline optional **AI Deobfuscation Layer** toggle (OFF by default), live **0–100% progress bar**, stage pills, elapsed timer, streaming tool log, and **Stop** cancellation.
  - Persistent SQLite registry (`~/.local/share/autoreverse/autoreverse.db`, WAL mode) and per-project SQLite FTS5 workspace index (`.autoreverse/workspace.db`) with lazy directory loading for huge APKs.
  - Dynamic Linux RAM protection (`/proc/meminfo`-aware JVM heap caps for JADX/Apktool/Ghidra, bounded thread count, streaming `spawn` runner, and JNI-prioritized native decompilation) preventing `systemd-oomd` kills on 150+ MB production APKs.
  - 1-click actions per project: **Open in IDE**, **Rebuild Signed APK**, **Export Clean Gradle ZIP**, **Open Folder**, **Re-Reverse**, and **Delete**.
- **Deterministic Core Engine (AI OFF by default)**:
  - Auto-downloads and caches official **JADX 1.5.7** and **Apktool 3.0.3** (`~/.local/share/autoreverse/tools/`).
  - Smart Merger combining JADX Java sources with Apktool's decoded `AndroidManifest.xml`, `res/`, `assets/`, and optional `smali/`.
  - `SourceReconstructor`: resolves raw `0x7f...` resource IDs back to symbolic `R.<type>.<name>` via `public.xml`, removes colliding generated `R.java`, strips JADX boilerplate & `Double.isNaN` no-op artifacts, inlines D8 `$$ExternalSyntheticBackport` helpers, inspects `@kotlin.Metadata`, and generates `app/build.gradle` populated from Manifest + `META-INF/*.version`.
- **Native `.so` ELF Analyzer & Ghidra 12.1.4 Headless C Decompiler**:
  - Extracts ELF metadata, `DT_NEEDED`, exported symbols, and demangled `Java_*` JNI bindings.
  - Invokes local Ghidra `analyzeHeadless` with `scripts/ghidra/ExportDecompiledC.java` to emit compilable C source (`app/src/main/cpp/*.c`) and `CMakeLists.txt`.
- **Strictly Optional AI Deobfuscation (OFF by default)**:
  - Supports local **Ollama** and **OpenAI-compatible** endpoints.
  - Validates Java identifiers, avoids keyword/symbol collisions, preserves string literals/comments, previews unified diffs, and saves a full `.autoreverse-backup/ai-snapshot.json` for 1-click rollback.
- **Benchmark Studio (1:1 Functional Equivalence)**:
  - Built-in corpus of 4 real signed test APKs (`test-corpus/`) compiled via local Android SDK (`aapt2`, `javac`, `d8`, `apksigner`, `gcc`).
  - Verifies **Round-Trip Compilation** (rebuilding reversed sources + Ghidra-decompiled `.c` back into valid APKs/`.so`) and **1:1 Behavioral Equivalence** (Original vs Reversed-Recompiled execution) with side-by-side Monaco Diff Viewer.

## Quick Start (Linux)

```bash
npm install
npm run build
npm start
```

### Install Native Linux Executable (`~/Desktop/AutoReverse` & `~/.local/bin/autoreverse`)

```bash
chmod +x scripts/install-desktop.sh
./scripts/install-desktop.sh
```

### CLI Commands

```bash
# Build all 4 real signed test APKs
npm run build:corpus

# Run full 1:1 Functional Equivalence Benchmark (AI OFF)
npm run benchmark

# Reverse any APK from the terminal (AI OFF by default)
npm run reverse -- /path/to/app.apk ./output-dir

# Run tests
npm test
```
