# AutoReverse v0.3.0 — Multi-Language AST Symbol Hash Table & Call-Stack Deobfuscation

## Motivation

Real-world reverse-engineering tests on compiled Windows binaries (`multitool-daemon.exe`, 265 KB → 755 functions / 46,015 lines / 1.4 MB C; `multitool.exe`, 35 MB) revealed two core bottlenecks:

1. **LLM Context Overload & Naming Drift:** Sending raw multi-thousand-line decompiled files to an AI agent overflows context limits, wastes tokens on boilerplate, and breaks variable/function naming consistency across callers and callees.
2. **Large Monolithic Output Bottlenecks:** A single 1.4 MB `.c` file exceeds FTS5 indexing caps (256 KB), AI scanner caps (256 KB), and slows editor navigation, while unbounded Ghidra exports risk timing out on 35 MB+ binaries.

## Architecture Overview

```mermaid
flowchart LR
    SRC["Multi-Lang Sources<br/>C · C++ · Rust · Go · Zig<br/>ObjC · Swift · C# · Java · Kotlin · JS/TS"]
    --> TS["Tree-sitter WASM Parser<br/>(web-tree-sitter + tree-sitter-wasms)"]
    --> HT["Symbol Hash Table<br/>fn#hash · var#hash · type#hash<br/>Call Graph · Var Bindings · Cues"]
    HT --> DB[".autoreverse/workspace.db<br/>SQLite symbols + symbol_edges"]
    HT --> EXT["Agent Interface<br/>symbol-table.json · SYMBOL_MAP.md<br/>CLI: npm run symbols --stack / --expand"]
    HT --> UI["Desktop UI<br/>Symbol Hash Table & Call-Stack Explorer"]
    HT --> CS["Call-Stack Deobfuscation Engine<br/>Bottom-Up SCC Topological Order<br/>Compact Hash-Table Context per Function"]
    CS --> PROP["Cross-Edge Name Propagation<br/>Updates fn/var/param names across<br/>callers, callees, globals & headers"]
    PROP --> HT
```

## 1. Symbol Hash Table Schema

Every AST entity receives a deterministic short hash ID (`<kindPrefix>#<6-char sha1>`):

| Field | Description |
|---|---|
| `hash` | Stable ID: `fn#a1b2c3`, `var#d4e5f6`, `type#112233`, `imp#445566` |
| `kind` | `function \| method \| variable \| param \| field \| struct \| class \| enum \| trait \| import` |
| `language` | `c \| cpp \| rust \| go \| zig \| objc \| swift \| csharp \| java \| kotlin \| js \| ts` |
| `originalName` | Raw identifier from AST (`FUN_140003b40`, `param_1`, `local_98`, `_0x99a1`) |
| `canonicalName` | Current semantic name (updated in-place as deterministic or AI passes run) |
| `filePath` | Workspace-relative path (`src/native/multitool_daemon/part_001.c`) |
| `startLine` / `endLine` | Exact 1-based AST line span |
| `signature` | Compact one-line declaration signature |
| `parentHash` | Enclosing function/class/struct hash (for params, locals, fields, methods) |
| `callees` | Array of called symbol hashes or external API names (`CreateJobObjectW`, `fn#...`) |
| `callers` | Array of calling function hashes |
| `varRefs` | Local/parameter/global variable hashes read or written in body |
| `stringCues` | Sanitized printable ASCII string cues (max 5 per function) |

## 2. Call-Stack Decomposition & Bottom-Up Propagation

Instead of deobfuscating whole files at once:

1. **Tarjan SCC + Topological Sort:** Builds the call graph over all functions in the Symbol Hash Table and orders components **bottom-up** (leaf helpers first → mid-level functions → entry points/callers). Cycles/recursion are grouped safely as SCCs.
2. **Compact Context Packet per Function:** For function `F`, the AI receives ONLY:
   - `F`'s hash, signature, local/param variable hash rows, string cues, and Win32/POSIX APIs
   - Resolved callee table (`calleeHash -> canonicalName(paramNames)` + brief reason)
   - Referenced global variable hashes (`varHash -> canonicalName`)
   - Caller signature stubs (`callerHash -> canonicalName`)
   - Compact body snippet of `F` (bounded, never the full file)
3. **Immediate Hash-Table & Edge Propagation:** Accepted renames for `F` (function name, parameters, locals, shared globals) are immediately written back into the in-memory & SQLite Symbol Hash Table and queued for token-safe cross-file propagation across every caller, callee, and header edge — so the next function up the call stack automatically sees clean semantic names.
4. **Targeted Mode:** Users or agents can run `deobfuscateFunctionCallStack(projectDir, fnHash, config)` to deobfuscate just ONE target function together with its entire reachable call stack (depth-bounded) instead of the entire binary.

## 3. Real-World Windows & Large-Binary Hardening

- **Modular C Splitting (`c-splitter.ts`):** When Ghidra output exceeds 100 functions or 150 KB, splits cleanly into `include/<bin>.h` + `src/native/<bin>/exports.c` + `src/native/<bin>/part_001.c` (~60 functions / ~100 KB per file) and updates `CMakeLists.txt`. Small binaries stay single-file for 100% backward compatibility.
- **Win32 C Deobfuscator Hardening:** Filters out garbled non-ASCII / `\x` binary strings and adds Win32 Service (`OpenSCManagerW`, `CreateServiceW`, `SetServiceStatus`), Job/Process (`CreateJobObjectW`, `CreateProcessAsUserW`), and WTS/Security (`WTSEnumerateSessionsW`, `DuplicateTokenEx`) heuristics.
- **Prioritized Bounded Ghidra Export (`ExportDecompiledC.java`):** Sorts functions (JNI/Exports/Entry/Named first, then internal `FUN_*`), enforces configurable `maxFunctions` (default `2000`) and graceful wall-clock time budget (`180s`) so 35 MB+ binaries like `multitool.exe` always flush complete, valid C + JSON without timing out empty.
