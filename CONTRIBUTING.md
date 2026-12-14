# Contributing to AutoReverse

Thank you for your interest in contributing to **AutoReverse**!

## Guiding Principles

1. **Deterministic 1:1 Core First**: The core reverse-engineering pipeline (`src/core/pipeline/`, `src/core/native/`, `src/core/benchmark/`) must always produce 100% functional, round-trip-compilable output **without AI**. Any AI enhancement belongs strictly in `src/core/ai/` and must remain optional and OFF by default.
2. **Low-RAM & Large-APK Safety**: Production APKs routinely contain 30,000+ Java classes and 50+ native `.so` libraries. Always stream subprocess I/O (`runStreamingCommand`), bound JVM heaps via `computeSafeMemoryLimits()`, and back large indexes with SQLite rather than holding full trees in renderer memory.
3. **Electron Security Hygiene**: Keep `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and zero relative runtime imports in `src/electron/preload.ts`. All business logic lives in `src/core/`.

## Local Development Setup

### Prerequisites
- Linux x86_64
- Node.js **22.5+** (required for built-in `node:sqlite`)
- Java 17+ (`java`, `javac`)
- Optional: Ghidra 12+ (`analyzeHeadless` for `.so` C decompilation), Android SDK Build-Tools (`aapt2`, `d8`, `apksigner` for round-trip APK rebuilds & benchmarks), and Ollama (for optional AI deobfuscation)

### Install & Run

```bash
git clone https://github.com/codefather-labs/autoreverse.git
cd autoreverse
npm install
npm run build
npm start
```

### Verification Commands

Before opening a pull request, make sure all checks pass:

```bash
npm run typecheck
npm test
npm run build
```

If you changed the reconstruction or decompilation pipeline, also run the 4-APK 1:1 functional equivalence benchmark:

```bash
npm run build:corpus
npm run benchmark
```

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Keep changes focused and add unit/integration tests under `tests/unit/` or `tests/integration/`.
3. Update `docs/` or `README.md` if you add user-facing options or IPC channels.
4. Open a Pull Request describing the problem, solution, and test evidence.
