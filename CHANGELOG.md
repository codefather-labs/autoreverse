# Changelog

All notable changes to **AutoReverse** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added
- **Deterministic 1:1 APK Reverse-Engineering Pipeline** (AI strictly optional, OFF by default):
  - Managed **JADX 1.5.7** + **Apktool 3.0.3** auto-download and Smart Merger.
  - `SourceReconstructor`: restores symbolic `R.<type>.<name>` references from `public.xml`, removes conflicting generated `R.java`, strips JADX no-op artifacts, inlines D8 `$$ExternalSyntheticBackport` helpers, parses `@kotlin.Metadata`, and synthesizes Gradle project scaffolding.
- **Native `.so` ELF Analyzer & Ghidra 12.1.4 Headless C Decompiler**:
  - ELF header/ABI inspection, `DT_NEEDED` dependency graph, exported symbol table, and `Java_*` JNI demangling.
  - Native Java GhidraScript (`scripts/ghidra/ExportDecompiledC.java`) generating compilable C sources (`app/src/main/cpp/*.c`) and `CMakeLists.txt`, prioritized by JNI symbol count.
- **Linux RAM Protection & SQLite FTS5 Storage**:
  - `/proc/meminfo`-aware dynamic JVM memory budgets for JADX, Apktool, and Ghidra with automatic low-memory `--no-res -j 1` OOM retry and idle Ollama model unloading.
  - Persistent SQLite registry (`~/.local/share/autoreverse/autoreverse.db`, WAL mode) and per-project SQLite FTS5 workspace index (`.autoreverse/workspace.db`) with lazy directory loading for 30,000+ file APKs.
- **Linux Desktop Studio (Electron 36 + React 19 + TypeScript + Monaco Editor)**:
  - Simplified 1-click **Reverse & Projects** workflow with drag-and-drop staging, real-time `0–100%` progress bar, stage pills, live streaming logs, and instant **Stop** cancellation.
  - **Code Explorer** with lazy SQLite file tree, full-text search, APK & Native Inspector, 1-click **Open Folder** (Nautilus / `xdg-open`), and **AI / Rollback** sub-view.
  - **Benchmark Studio (1:1)** with 4 real signed Android test-corpus APKs verifying round-trip APK recompilation and identical runtime behavior (`4/4 PASS` with AI OFF).
- **Strictly Optional AI Deobfuscation Layer (OFF by default)**:
  - Supports local **Ollama** (auto-detecting `thinking` capability and preferring fast coder models like `qwen2.5-coder:7b`) and **OpenAI-compatible** endpoints.
  - Strict Java identifier/collision validation, unified diff preview, and 1-click `.autoreverse-backup/ai-snapshot.json` rollback.
- **CI/CD & Linux Release Packaging**:
  - GitHub Actions CI + tag-triggered Linux releases (`.AppImage`, `.deb`, `.tar.gz`, and `SHA256SUMS.txt`).
