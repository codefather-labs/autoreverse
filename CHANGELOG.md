# Changelog

All notable changes to **AutoReverse** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2026-12-21

### Added
- **Cross-Platform Workspace Rebuilder (`autoreverse rebuild <workspaceDir>` in `src/core/desktop/rebuilder.ts`):**
  - Auto-detects and rebuilds reversed workspaces back into binaries/archives across **C/CMake** (`cmake --build` under GCC/Clang/MSVC with automatic per-unit syntax-only fallback `-fsyntax-only` / `cl.exe /Zs` when giant apps require external SDKs), **.NET C#** (`dotnet build -c Release`), and **Electron `.asar`** (pure-TypeScript spec-compliant ASAR packer with zero external CLI dependencies).
  - Writes structured `.autoreverse/rebuild-report.json` with exact artifact paths, syntax-check pass counts, and linker diagnostics.
- **High-Accuracy Small/Medium Binary Pre-Script (`scripts/ghidra/ConfigureAccurateAnalysis.java`):**
  - Enables Ghidra's `Decompiler Parameter ID` analyzer on binaries `<= 2 MB` (while preserving `ConfigureFastAnalysis.java` on `> 8 MB` giant binaries).
- **Telegram Desktop MTProto Core Benchmark (`test-corpus-telegram/mtproto_ige_bench.c`):**
  - Portable C11 benchmark derived from `telegramdesktop/tdesktop` (`mtproto_auth_key.cpp`: IGE block chaining, `XorBytes`, `AddToCounter`, SHA-256 `msg_key`/`auth_key_id`, TL framing + CRC32).
  - Verified live native 255.5 MB Windows PE64 `Telegram.exe` reverse (245.5s, 286,154 functions discovered, 600 decompiled across 11 modular C files, 54 KB `include/Telegram.h` passing MSVC `cl.exe /Zs` with 0 errors/0 warnings, 3,719 AST symbols, statement-level 1:1 match to `tdesktop` `rnnoise_create`/`ANGLEGetDisplayPlatform`).

### Fixed
- **Ghidra Decompiled C Compilability (`scripts/ghidra/ExportDecompiledC.java`, `src/core/desktop/c-deobfuscator.ts`):**
  - Fixed recovered struct field names to use `comp.getDefaultFieldName()` (`field0_0x0`, `field1_0x8`) matching Ghidra's C decompiler verbatim.
  - Added stripped ELF `main()` recovery from `_start` -> `__libc_start_main(FUN_xxxx, ...)` and call-site return-type propagation (`propagateCallerReturnTypes`) for small/medium binaries when Ghidra left a callee typed as `void`/`undefined`.
  - Neutralized non-portable `*(long *)(in_FS_OFFSET + 0x28)` stack-canary dereferences, normalized `main()` return type to `int`, added `undefined3/5/6/7`, `CONCAT17`/`CARRY4`/`SCARRY4`/`SBORROW4` + `__stack_chk_fail` to `ghidra_types.h`, and emitted GCC 14/15 + Clang + MSVC compat flags in `CMakeLists.txt`.

## [0.5.2] - 2026-12-21

### Fixed
- **macOS `.app` Main-Binary Prioritization (`prioritizeDesktopBinaries` in `src/core/desktop/desktop-pipeline.ts`):**
  - Always ranks `Contents/MacOS/<Executable>` (and `Info.plist` `CFBundleExecutable`) first ahead of `Contents/Frameworks/*`, `Updater`, and bundled runtime libraries (`libswift*.dylib`, `libc++*`, etc.), preventing large `.app` bundles like `Telegram.app` from dropping their main executable under the 5-binary cap.
- **Homebrew Keg-Only JDK `JAVA_HOME` Propagation (`buildGhidraJavaEnv` in `src/core/native/ghidra-runner.ts`):**
  - Injects `JAVA_HOME` and prepends the detected JDK `bin/` directory to `PATH` when invoking Ghidra `analyzeHeadless`, so Homebrew keg-only `openjdk@21` works out-of-the-box on macOS without hitting Apple's `/usr/bin/java` stub.
- **Giant-Binary Ghidra Fast Analysis & Heap Scaling (`scripts/ghidra/ConfigureFastAnalysis.java`):**
  - Allows up to `4096M` Ghidra heap (bounded by 45% of available host RAM) for giant native binaries (>32 MB) instead of capping at `1536M`.
  - Added `scripts/ghidra/ConfigureFastAnalysis.java` (`-preScript` for >8 MB binaries) disabling O(N²) decompiler-during-analysis passes (`Decompiler Switch Analysis`, `Decompiler Parameter ID`, `Aggressive Instruction Finder`, `Demangler GNU`, `Swift`) and skipped post-script DB struct mutations on >1,500-function binaries in `ExportDecompiledC.java` — cutting 259 MB `Telegram` Mach-O analysis+decompilation from >12 min timeout to ~2 minutes.
- **Missing Native Ghidra Decompiler Diagnostic (`detectMissingGhidraDecompilerBinary`):**
  - Detects when a Ghidra install finds functions (`totalEligibleFunctions > 0`) yet exports 0 because the native `Ghidra/Features/Decompiler/os/<osDir>/decompile` binary is missing (e.g., `mac_arm_64/decompile` omitted from NSA's `ghidra_12.2_PUBLIC.zip`) and surfaces an exact build hint.

## [0.5.1] - 2026-12-21

### Fixed
- **macOS Ad-Hoc Code Signature Seal (`scripts/mac/after-pack.cjs`):**
  - Added an `electron-builder` `afterPack` hook that sets executable permissions on `AutoReverse.app/Contents/Resources/autoreverse-cli.sh`, clears stray extended attributes, ad-hoc signs the full macOS `.app` bundle (`codesign --force --deep --sign -`), and strictly enforces `codesign --verify --deep --strict --verbose=2` before `.dmg`/`.zip` packaging (fixing the broken upstream Electron `CodeResources` seal that triggered macOS Sequoia's *"damaged and can't be opened"* dialog).
  - Added `codesign --verify --deep --strict --verbose=2` verification on both `arm64` and `x64` macOS bundles inside `.github/workflows/release.yml`.

## [0.5.0] - 2026-12-20

### Added
- **Native macOS Support (`arm64` Apple Silicon & `x64` Intel) & Tri-OS GitHub Release Pipeline:**
  - Added multi-resolution macOS icon (`assets/autoreverse-icon.icns`, built natively via `sips` + `iconutil`) and self-contained standalone CLI wrapper (`scripts/mac/autoreverse-cli.sh`, bundled at `AutoReverse.app/Contents/Resources/autoreverse-cli.sh`).
  - Fixed macOS `ToolManager` runtime detection (`src/core/tools/tool-manager.ts`) to reject Apple's non-zero `/usr/bin/java` stub (`"Unable to locate a Java Runtime"`) and auto-discover Homebrew OpenJDK, `/Library/Java/JavaVirtualMachines`, `~/Applications`, and Homebrew Caskroom Ghidra.
  - Added macOS `vm_stat` reclaimable RAM detection (`parseDarwinVmStatAvailableMb` in `src/core/process/memory-budget.ts`) supporting Apple Silicon 16 KiB pages so JADX/Ghidra heap budgets are never starved by `os.freemem()`.
  - Added `macos-latest` to `.github/workflows/ci.yml` and `build-macos` (building & smoke-testing `.dmg` + `.zip` for `arm64` & `x64`) to `.github/workflows/release.yml`, publishing Linux + Windows + macOS packages with unified `SHA256SUMS.txt` on every `v*.*.*` tag.
- **Native C/C++ MSVC/PE Decompilation Fidelity Upgrade & Windows 11 1:1 Benchmark:**
  - Upgraded `scripts/ghidra/ExportDecompiledC.java` with `opts.grabFromProgram()`, `[CRT]` tagging & lowest-priority deprioritization, read-only `.rdata`/`.rodata` string pointer resolution (`&DAT_<hex>` / raw `0x<hex>` → `"..."`), and bounded `FillOutStructureHelper` + `HighFunctionDBUtil` stack/pointer struct recovery.
  - Upgraded `src/core/desktop/c-splitter.ts`, `c-deobfuscator.ts`, and `desktop-pipeline.ts` with strict C-only forward-declaration header sanitization (`include/<bin>.h` passes MSVC `cl.exe /Zs` with 0 errors), quarantined `crt_runtime.c`, and `sbyte -> int8_t` + Win32 compat typedefs.
  - Added MSVC RTTI `ClassName::vftable` C++ class extraction into `src/core/ast/symbol-table.ts` (`type#<hash>`, `rtti:<ClassName>` cues) and `src/cli/index.ts`.
  - Added 3 complex Windows C/C++/C# benchmark targets (`test-corpus-windows/`), automated 1:1 AST/token evaluator (`scripts/evaluate-windows-1to1.ts`), and Before/After live Windows 11 report (`docs/windows-1to1-benchmark.md`): C strings `53.9% → 100%`, C++ strings `60% → 100%`, 5/5 RTTI C++ classes indexed, C# `100%` byte-for-byte 1:1 round-trip PASS.

## [0.4.0] - 2026-12-20

### Added
- **Native Cross-OS Runtime (Windows, macOS & Linux):**
  - Hardened `src/core/process/streaming-runner.ts` to execute Windows `.bat`/`.cmd` scripts (`analyzeHeadless.bat`, `jadx.bat`) safely through `cmd.exe /d /s /c` with Win32 quoting (`windowsVerbatimArguments: true`) and clean process-tree cancellation via `taskkill /PID <pid> /T /F`.
  - Upgraded `src/core/tools/tool-manager.ts` with OS-native tool directories (`%LOCALAPPDATA%\AutoReverse\tools`, `~/Library/Application Support/AutoReverse/tools`, `~/.local/share/autoreverse/tools`), Windows `PATHEXT` resolution, cross-OS version probing, and automatic discovery of Windows/macOS/Linux Ghidra (`analyzeHeadless.bat` / `analyzeHeadless`), `jadx.bat`, `ilspycmd.exe`, and Android SDK build-tools.
  - Normalized Windows path separators across renderer components (`InspectorPanel`, `ProjectsManager`, `App`), `inspector.ts`, and `reconstructor.ts`, plus `AUTOREVERSE_RESOURCES_PATH` support in `tree-sitter-loader.ts` and `ghidra-runner.ts`.
- **Standalone Packaged GUI + CLI Binaries & Windows Icon:**
  - Bundled `dist-electron/cli/index.js` inside `app.asar` with headless CLI dispatch in `src/electron/main.ts` and standalone zero-Node CLI wrappers (`autoreverse-cli.cmd` for Windows, `autoreverse-cli.sh` for Linux/macOS) running directly via Electron's embedded Node 22 + `node:sqlite`.
  - Added `tools [--json]`, `--version`, `-o`/`--out`, `--no-ghidra`, and `--log-file` CLI options.
  - Added 6-resolution Windows icon (`assets/autoreverse-icon.ico`) and multi-OS `electron-builder` targets (`package:win` NSIS + ZIP x64, `package:linux` AppImage/deb/tar.gz, and `package:mac` DMG/ZIP scaffold).
- **Multi-OS GitHub Actions CI & Tag Release Matrix:**
  - Upgraded `.github/workflows/ci.yml` to verify `ubuntu-latest` and `windows-latest` on Node 22.
  - Upgraded `.github/workflows/release.yml` to build and smoke-test Linux x64 and Windows x64 packages in parallel, generating a unified `SHA256SUMS.txt` on every `v*.*.*` GitHub Release (structured for macOS next).

## [0.3.0] - 2026-12-20

### Added
- **12-Language Tree-sitter WASM AST Parser & Symbol Hash Table (`src/core/ast/`)**:
  - Portable `web-tree-sitter` + `tree-sitter-wasms` loader (zero native `node-gyp` build dependencies, bundled into Electron `extraResources`) supporting **C, C++, Rust, Go, Zig, Objective-C, Swift, C#, Java, Kotlin, JS, and TS**.
  - Deterministic Symbol Hash Table (`fn#<6hex>`, `var#<6hex>`, `type#<6hex>`, `imp#<6hex>`) capturing functions, methods, structs/classes/enums/traits, params/locals/globals, imports, bidirectional `callers`/`callees` call edges, clean ASCII string cues, and Win32/POSIX API calls.
  - Persistent SQLite `symbols` + `symbol_edges` tables in `WorkspaceIndexDb` (`.autoreverse/workspace.db`), `.autoreverse/symbol-table.json`, and `.autoreverse/SYMBOL_MAP.md` achieving **84–98% context reduction** vs raw source dumps.
- **Call-Stack Decomposition & Bottom-Up Propagating Deobfuscator (`src/core/ast/callstack-deobf.ts`)**:
  - Tarjan SCC + bottom-up topological ordering (leaf helpers first → callers next, safe for mutual recursion/cycles).
  - Feeds AI models ONLY compact per-function hash-table context slices + bounded function bodies (never full-file dumps), immediately writes accepted function/param/local/global renames back into the Symbol Hash Table, propagates across callers/callees/globals/headers while isolating local/param scopes per function, and supports 1-click rollback (including symbol-table restore).
  - Supports both full bottom-up project deobfuscation and targeted single-function call-stack deobfuscation (`planSingleFunctionCallStackDeobf`).
- **Real-World Windows PE & Large-Binary Hardening**:
  - Automatic **Modular C Splitting** (`src/core/desktop/c-splitter.ts`): splits large Ghidra C exports (>100 functions / 150 KB) into `include/<bin>.h` + `src/native/<bin>/exports.c` + `part_XXX.c` (~60 funcs / ≤110 KB each), restoring full FTS5 search, Monaco speed, and AI scanning on 1.4+ MB decompiled binaries.
  - Hardened `c-deobfuscator.ts`: filters garbled binary/UTF-16 `\x`/`\u` strings and adds Win32 Service (`win_service_*`), Process/Job (`win_process_*`), and WTS/Security (`win_security_*`) API heuristics.
  - Prioritized & bounded `scripts/ghidra/ExportDecompiledC.java` + adaptive `-analysisTimeoutPerFile` in `ghidra-runner.ts` so 35 MB+ PE64 binaries (`multitool.exe`, 76,760 functions) complete cleanly in ~2 minutes with modular C + AST symbol table.
- **Agent CLI (`npm run symbols`) & Desktop UI Symbol Hash Table Explorer**:
  - Added `npm run symbols -- <workspace> [--query] [--kind fn|var|type] [--stack <hash>] [--expand <hash>] [--json]` for external AI coding agents.
  - Added sandbox-safe IPC (`WORKSPACE_SYMBOLS`, `WORKSPACE_SYMBOL_STACK`, `AI_DEOBF_CALLSTACK`) and **Symbol Table** sub-view (`SymbolTablePanel.tsx`) inside Code Explorer with API/signal badges, clickable callers/callees, variable bindings, Monaco jump, and 1-click **AI Call Stack** button.

## [0.2.0] - 2026-12-20

### Added
- **Multi-Platform Desktop Binary Inspection & Safe Container Unpacking**:
  - Pure-TypeScript parsers for **Windows PE32/PE32+/.NET** (headers, sections, Import/Export tables, CLR DataDirectory `#14`), **macOS Mach-O 32/64 & Universal Fat** (`LC_LOAD_DYLIB`, `LC_MAIN`, ObjC/Swift section detection, `.app`/`Info.plist`), **Linux ELF32/ELF64** (`DT_NEEDED`, `DT_SONAME`, `.dynsym`, stripped check, AppImage magic), and **`.deb`** (`ar` archive).
  - Pure-TypeScript Chromium Pickle **Electron `.asar`** parser, inspector, and path-traversal-safe extractor (plus Zip Slip raw-header protection for `.zip`/`.app.zip` and guarded `tar` extraction for `.deb`).
- **Universal Native Ghidra 12.x Decompiler, Deterministic C/C++ & JS Deobfuscators & Desktop Pipeline**:
  - Upgraded `scripts/ghidra/ExportDecompiledC.java` to cleanly decompile Linux ELF, Windows PE, and macOS Mach-O binaries alongside Android `.so` JNI, filtering glibc/MSVC/dyld CRT stubs.
  - Deterministic C/C++ deobfuscator (`c-deobfuscator.ts`, AI OFF) normalizing Ghidra pseudo-types to `<stdint.h>`, inferring semantic `FUN_*` names from string literals & Win32/POSIX/ObjC APIs, cleaning `param_*` names, and generating `include/ghidra_types.h` + `CMakeLists.txt`.
  - Deterministic JavaScript/Electron deobfuscator (`js-deobfuscator.ts`, AI OFF) decoding `\xHH`/`\uHHHH` escapes, resolving immutable static string arrays, folding string concatenations, normalizing bracket property access, and formatting minified bundles.
  - Optional `.NET` `ilspycmd` C# decompiler detection in `ToolManager` with graceful fallback.
  - End-to-end streaming `runDesktopReversePipeline` with `/proc/meminfo` heap caps, `AbortSignal` cancellation, and SQLite FTS5 indexing (`.autoreverse/workspace.db`).
- **Multi-Language AI Deobfuscation Layer (Strictly Optional, OFF by default)**:
  - Extended `src/core/ai/deobfuscator.ts` from Java to **Java + C/C++ + JavaScript/TypeScript** with strict keyword/collision validation, cross-file `.c`/`.h` updates, unified diff preview, and 1-click `.autoreverse-backup/ai-snapshot.json` rollback.
- **Unified SQLite Schema, ProjectManager, Universal CLI & Multi-Platform Desktop UI**:
  - Backward-compatible v0.1.0 → v0.2.0 SQLite migration (`target_platform`, `target_format`, `source_files_count`) and mixed APK + Desktop batch routing with Linux CMake/`gcc` rebuild support.
  - Universal `npm run reverse -- <target>` CLI auto-detection.
  - Upgraded Electron UI (`ProjectsManager`, `InspectorPanel`, `ToolsModal`) with universal file & `.app`/folder pickers, platform badges (`Android`, `Linux`, `Windows`, `macOS`, `Electron`), PE/.NET/Mach-O/ELF/ASAR inspector views, and sandbox-safe IPC.
- **Synthetic Multi-Platform Desktop Corpus (`test-corpus-desktop/`)**:
  - Verified 4/4 synthetic desktop targets end-to-end with real Ghidra 12.1.4 Headless, including 1:1 stripped Linux ELF → Ghidra → C deobf → `gcc` recompilation output equivalence.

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
