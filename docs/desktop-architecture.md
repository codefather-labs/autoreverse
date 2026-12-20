# AutoReverse v0.2.0 — Full Multi-Platform Desktop Reverse Architecture

AutoReverse extends its 100% deterministic local reverse-engineering engine beyond Android `.apk` to support **Linux**, **Windows**, **macOS**, and **Electron** desktop applications — with deterministic C/C++ & JS deobfuscation (AI strictly optional, OFF by default).

## Supported Target Formats & Ecosystems

| Platform | Accepted Inputs | Format Inspection | Decompilation & Unpacking | Deterministic Deobfuscation |
|---|---|---|---|---|
| **Android** | `.apk` | Streaming ZIP/DEX/ABI/Manifest | JADX 1.5.7 + Apktool 3.0.3 + Ghidra `.so` | `SourceReconstructor` (`R.*`, Kotlin metadata, D8 inline) |
| **Linux** | ELF binary, `.so`, `.deb`, `.AppImage`, `.tar.gz` | Magic `\x7fELF`, `readelf`/`nm`, `DT_NEEDED`, sections, `ar`/tar unpack | Ghidra 12.1.4 Headless C + CMake + ASAR (if Electron) | `c-deobfuscator` (Ghidra type cleanup, API/string-based `FUN_*` naming) |
| **Windows** | `.exe`, `.dll` (PE32 / PE32+ / .NET) | Pure-TS PE header, sections, Import/Export tables, CLR DataDir #14 | Ghidra 12.1.4 Headless C + optional `ilspycmd` (C#/.NET) + ASAR (if Electron) | `c-deobfuscator` + optional C# project layout |
| **macOS** | `.app` bundle (folder or `.zip`), Mach-O 32/64, Universal Fat, `.dylib` | Pure-TS Mach-O/Fat parser (`LC_LOAD_DYLIB`, ObjC/Swift sections) + `Info.plist` | Ghidra 12.1.4 Headless C + `Info.plist` + ASAR (if Electron) | `c-deobfuscator` + ObjC/Swift symbol demangling |
| **Electron** | `.asar` or embedded `resources/app.asar` | Pure-TS Chromium Pickle ASAR header & manifest parser | Path-traversal-safe ASAR extractor | `js-deobfuscator` (hex/unicode decoding, string folding, beautifier) |

## Unified Pipeline Flow

1. **Target Detection (`inspectDesktopTarget`):** Reads magic bytes + container layout to classify `android | linux | windows | macos | electron`.
2. **Container Unpacking (`unpackDesktopContainer`):** Extracts `.deb`, `.app` / `.zip`, `.asar` safely (strict path containment checks).
3. **Decompilation (`runDesktopReversePipeline`):**
   - Native binaries (ELF / PE / Mach-O / `.dylib` / `.so`) → **Ghidra 12.1.4 Headless** (`ExportDecompiledC.java`) with `/proc/meminfo` heap caps and streaming I/O.
   - Managed `.NET` PE assemblies → optional `ilspycmd` when available, with graceful fallback to PE metadata + Ghidra.
   - Electron `app.asar` → extracted JS/TS/HTML/CSS tree.
4. **Deterministic Deobfuscation & Reconstruction:**
   - C/C++ cleanup & heuristic symbol naming (`FUN_*` → semantic names from strings/APIs/exports) + `CMakeLists.txt` + `include/ghidra_types.h`.
   - JS/TS hex/unicode escape decoding, constant folding, and code formatting.
   - Disk-backed **SQLite FTS5** workspace index (`.autoreverse/workspace.db`) for instant browsing & search.
5. **Strictly Optional Multi-Language AI Deobfuscation (OFF by default):**
   - Supports **Java**, **C/C++**, and **JavaScript/TypeScript** via local **Ollama** or **OpenAI-compatible** APIs, with strict identifier validation, collision guards, unified diff preview, and 1-click `.autoreverse-backup/ai-snapshot.json` rollback.
