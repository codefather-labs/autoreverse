# AutoReverse — Linux Desktop APK Reverse-Engineering Suite

## 1. Goal & Engineering Definition of 1:1 Functional Reversibility

AutoReverse is a Linux desktop application (Electron + React + TypeScript + Monaco) with a decoupled, **100% deterministic standalone** Node/TypeScript reverse-engineering engine that automatically converts Android APK files back into clean, structured, recompilable source code projects, including native `.so` C decompilation (via Ghidra headless) and **strictly optional (OFF by default)** AI-assisted renaming (via local Ollama or OpenAI-compatible APIs).

Because compilation (`javac`/`kotlinc` -> `d8`/`r8` -> DEX) erases comments, whitespace, and some local symbol names, AutoReverse prioritizes **1:1 Functional & Behavioral Equivalence** without requiring AI:

1. **100% Round-Trip Compilability (AI OFF)**: The reconstructed Android project (`AndroidManifest.xml`, `res/`, `java/`, `build.gradle`, `settings.gradle`) compiles cleanly back via `aapt2` + `javac` + `d8` + `apksigner` into a valid, signed Rebuilt APK.
2. **1:1 Behavioral Equivalence (AI OFF)**: Executing identical deterministic test suites against both the **Original compiled bytecode** and the **Reversed-and-Recompiled bytecode** (and native `.so` C functions) produces **100% identical outputs, exceptions, and state**.
3. **Class & Method Coverage**: Recover 100% of app classes, interfaces, enums, fields, and methods.
4. **Manifest & Resource Tree Equivalence**: Merge Apktool's decoded `AndroidManifest.xml` and `res/` XMLs with JADX's Java output for exact resource & manifest fidelity (`R.*` hex IDs restored to symbolic `R.<type>.<name>`).
5. **Native `.so` JNI Recovery**: Extract ELF symbols/JNI entry points and decompile exported/JNI functions to readable, compilable C source (`app/src/main/cpp/*.c` + `CMakeLists.txt`) via local Ghidra `analyzeHeadless`.
6. **Optional AI Deobfuscation (OFF by default)**: User-toggled semantic renaming for obfuscated identifiers (local Ollama or OpenAI-compatible API) with diff preview and one-click rollback — never required for functional 1:1 reconstruction.

## 2. System Architecture

```
autoreverse/
├── docs/
│   └── architecture.md              # This specification
├── scripts/
│   ├── ghidra/
│   │   └── ExportDecompiledC.java   # Ghidra headless C decompiler script
│   └── build-test-apks.ts           # Builds 4 real signed test APKs via Android SDK + gcc
├── test-corpus/                     # Ground-truth original Android projects
│   ├── 01-hello-calc/
│   ├── 02-notes-complex/
│   ├── 03-native-jni/
│   └── 04-obfuscated-sim/
├── src/
│   ├── core/                        # Framework-free Node/TS engine
│   │   ├── tools/tool-manager.ts    # Detects Java/SDK/Ghidra/Ollama; auto-installs JADX & Apktool
│   │   ├── apk/inspector.ts         # APK ZIP, Manifest metadata, META-INF/*.version, DEX, .so
│   │   ├── pipeline/
│   │   │   ├── decompiler.ts        # JADX + Apktool runner & smart merger
│   │   │   ├── reconstructor.ts     # R.* resolver, AST/comment cleanup, Kotlin metadata, Gradle gen
│   │   │   └── orchestrator.ts      # Multi-stage pipeline + callback event hooks
│   │   ├── native/
│   │   │   ├── elf-analyzer.ts      # readelf/nm/strings JNI & symbol discovery
│   │   │   └── ghidra-runner.ts     # analyzeHeadless integration + CMakeLists generator
│   │   ├── ai/
│   │   │   └── deobfuscator.ts      # Ollama + OpenAI-compatible rename planner + diff/rollback
│   │   ├── benchmark/
│   │   │   └── fidelity.ts          # Ground-truth comparator + round-trip compiler check
│   │   └── debug/
│   │       └── debug-router.ts      # Env-gated step-debug HTTP router (debug_contract)
│   ├── cli/
│   │   └── index.ts                 # CLI entry for batch reverse & benchmark runs
│   ├── electron/
│   │   ├── main.ts                  # Electron BrowserWindow & typed IPC handlers
│   │   └── preload.ts               # Safe contextBridge API
│   └── renderer/                    # React + Vite + Monaco IDE UI
│       ├── App.tsx
│       ├── components/
│       │   ├── FileTree.tsx
│       │   ├── CodeViewer.tsx       # Monaco Editor + Diff Editor
│       │   ├── PipelinePanel.tsx    # Drag-and-drop APK + live stage log
│       │   ├── InspectorPanel.tsx   # Manifest, permissions, META-INF deps, .so symbols
│       │   ├── AiDeobfPanel.tsx     # Ollama/API config, rename proposals, diff preview
│       │   ├── BenchmarkStudio.tsx  # 1:1 Fidelity scoreboard + side-by-side diff
│       │   └── ToolsModal.tsx       # Tool health & 1-click JADX/Apktool downloader
│       └── styles/
└── tests/
    ├── unit/                        # Pure unit tests per module
    └── integration/                 # Mocked integration tests with embedded callbacks
```

## 3. Planned Debug Callbacks & Step-Debug Router (Built in Debug Pipeline)

All debug instrumentation is strictly env-gated (`MULTITOOL_DEBUG_MODE=1` / `MULTITOOL_STEP_DEBUG=0` default-off; never active in production).

### Planned Callback Sequence per Reverse Run
1. `callback:pipeline:inspect` — APK unzipped, manifest/ABI/DEX/META-INF inventory extracted.
2. `callback:pipeline:decompile` — JADX + Apktool finished and merged into workspace tree.
3. `callback:pipeline:reconstruct` — `R.*` IDs resolved, JADX artifacts cleaned, Kotlin metadata & Gradle config generated.
4. `callback:pipeline:native` — ELF symbols extracted & Ghidra headless C decompilation complete (when `.so` present).
5. `callback:pipeline:ai_deobf` — AI obfuscation scan & rename proposals generated (when AI enabled).
6. `callback:pipeline:benchmark` — 1:1 Fidelity metrics & round-trip compile verification complete (when ground truth provided).

### Debug Router Contract (`src/core/debug/debug-router.ts`)
- Mounted only when `MULTITOOL_DEBUG_MODE=1`.
- Bearer token auth (`MULTITOOL_DEBUG_TOKEN`).
- `GET /debug/status` -> `{ waiting, instance, node }`
- `POST /debug/approve` -> releases waiting step (or `409` if not waiting).
- `POST /debug/step-back` -> intentionally not mounted (`404`) since filesystem decompilation steps are non-reversible in-place.
- Zero duplicated business logic: imports and invokes `AutoReversePipeline` directly.
