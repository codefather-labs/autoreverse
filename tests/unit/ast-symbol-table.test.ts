import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildWorkspaceSymbolTable,
  expandSymbolSource,
  extractSymbolsFromSource,
  formatCallStackContext,
  formatCompactSymbolTable,
  getCallStackSlice,
  loadWorkspaceSymbolTable,
} from '../../src/core/ast/symbol-table.js';
import {
  detectAstLanguage,
  type AstLanguage,
} from '../../src/core/ast/tree-sitter-loader.js';
import { WorkspaceIndexDb } from '../../src/core/storage/sqlite-store.js';

const tempDirs: string[] = [];
const servers: http.Server[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map((s) => new Promise<void>((resolve) => s.close(() => resolve())))
  );
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('Multi-Language Tree-sitter WASM AST Parser & Symbol Hash Table', () => {
  it('extracts functions, types, variables, and call edges across all 12 popular low-level and app languages', async () => {
    const samples: Array<{
      lang: AstLanguage;
      file: string;
      code: string;
      expectedFn: string;
      expectedType?: string;
    }> = [
      {
        lang: 'c',
        file: 'calc.c',
        code: `#include <stdint.h>\nstruct Vec { int x; };\nint g_seed = 7;\nint helper_add(int a, int b) { int sum = a + b + g_seed; return sum; }\nint main(void) { return helper_add(1, 2); }\n`,
        expectedFn: 'helper_add',
        expectedType: 'Vec',
      },
      {
        lang: 'cpp',
        file: 'engine.cpp',
        code: `#include <cstdint>\nclass Engine { public: int compute(int val) { int r = val * 2; return r; } };\n`,
        expectedFn: 'compute',
        expectedType: 'Engine',
      },
      {
        lang: 'rust',
        file: 'daemon.rs',
        code: `use std::path::PathBuf;\npub struct Job { handle: usize }\npub fn hold_handle(proc_id: u32) -> bool { let ok = proc_id > 0; check_pid(proc_id); ok }\nfn check_pid(id: u32) -> bool { id != 0 }\n`,
        expectedFn: 'hold_handle',
        expectedType: 'Job',
      },
      {
        lang: 'go',
        file: 'net.go',
        code: `package main\nimport "fmt"\ntype Server struct { Port int }\nfunc startServer(port int) int { msg := "listening"; fmt.Println(msg); return port }\n`,
        expectedFn: 'startServer',
        expectedType: 'Server',
      },
      {
        lang: 'zig',
        file: 'math.zig',
        code: `const std = @import("std");\nconst Point = struct { x: i32 };\npub fn add_nums(a: i32, b: i32) i32 { const c = a + b; return c; }\n`,
        expectedFn: 'add_nums',
        expectedType: 'Point',
      },
      {
        lang: 'objc',
        file: 'App.m',
        code: `#import <Foundation/Foundation.h>\n@implementation AppDelegate\n- (int)launchApp:(int)code { int res = code + 1; return res; }\n@end\n`,
        expectedFn: 'launchApp',
        expectedType: 'AppDelegate',
      },
      {
        lang: 'swift',
        file: 'Core.swift',
        code: `import Foundation\nstruct Token { var id: Int }\nfunc verifyToken(raw: Int) -> Bool { let ok = raw > 0; return ok }\n`,
        expectedFn: 'verifyToken',
        expectedType: 'Token',
      },
      {
        lang: 'csharp',
        file: 'Program.cs',
        code: `using System;\npublic class AuthService { public bool Validate(string key) { var ok = key.Length > 3; return ok; } }\n`,
        expectedFn: 'Validate',
        expectedType: 'AuthService',
      },
      {
        lang: 'java',
        file: 'Vault.java',
        code: `import java.util.List;\npublic class Vault { private int secret; public int unlock(int pin) { int v = pin ^ secret; return v; } }\n`,
        expectedFn: 'unlock',
        expectedType: 'Vault',
      },
      {
        lang: 'kotlin',
        file: 'Crypto.kt',
        code: `import kotlin.math.max\nclass Crypto { fun deriveKey(seed: Int): Int { val k = max(seed, 1); return k } }\n`,
        expectedFn: 'deriveKey',
        expectedType: 'Crypto',
      },
      {
        lang: 'js',
        file: 'preload.js',
        code: `function _0x1a2b(x) { const _0x3c = x + 1; return _0x3c; }\nconst bootApp = (n) => _0x1a2b(n);\n`,
        expectedFn: '_0x1a2b',
      },
      {
        lang: 'ts',
        file: 'bridge.ts',
        code: `export interface Config { port: number }\nexport function initBridge(cfg: Config): number { const p = cfg.port; return p; }\n`,
        expectedFn: 'initBridge',
        expectedType: 'Config',
      },
    ];

    for (const s of samples) {
      expect(detectAstLanguage(s.file)).toBe(s.lang);
      const parsed = await extractSymbolsFromSource(s.code, s.file, s.lang);
      const names = parsed.symbols.map((sym) => sym.originalName);
      expect(names, `Missing expected function in ${s.lang}`).toContain(s.expectedFn);
      if (s.expectedType) {
        expect(names, `Missing expected type in ${s.lang}`).toContain(s.expectedType);
      }
      const fnSym = parsed.symbols.find((sym) => sym.originalName === s.expectedFn)!;
      expect(fnSym.hash).toMatch(/^fn#[0-9a-f]{6}$/);
    }
  }, 30000);

  it('builds workspace Symbol Hash Table with call-graph edges, SQLite persistence, on-demand expansion, compact context reduction (>=70%), and callback', async () => {
    const dir = await makeTempDir('ar-ast-ws-');
    await fs.mkdir(path.join(dir, 'src', 'native'), { recursive: true });

    // Create realistic multi-function C code with enough body lines so compact hash table compresses >=70%
    const paddingComments = Array.from(
      { length: 24 },
      (_, i) => `  /* decompiled block step ${i}: validate buffer offset and flags */`
    ).join('\n');

    await fs.writeFile(
      path.join(dir, 'src', 'native', 'service.c'),
      `#include <stdint.h>
uint32_t DAT_1400421c0 = 0;

uint32_t FUN_140003b40(void *arg1) {
  uint32_t flags = 0x2800;
${paddingComments}
  void *hJob = CreateJobObjectW(0, 0);
  SetInformationJobObject(hJob, 9, &flags, 0x90);
  AssignProcessToJobObject(hJob, arg1);
  DAT_1400421c0 = 1;
  return 1;
}

uint32_t FUN_140001400(void *proc) {
  const char *label = "multitool-daemon";
${paddingComments}
  uint32_t res = FUN_140003b40(proc);
  return res;
}
`,
      'utf8'
    );

    const callbacks: Array<{ label: string; text: string }> = [];
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        callbacks.push(JSON.parse(body));
        res.writeHead(200);
        res.end('ok');
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;

    const table1 = await buildWorkspaceSymbolTable(dir, {
      callbackUrl: `http://127.0.0.1:${port}/cb`,
    });
    const table2 = await buildWorkspaceSymbolTable(dir, { persist: false });

    // Deterministic hashes across repeated builds
    expect(Object.keys(table1.symbols).sort()).toEqual(Object.keys(table2.symbols).sort());

    const leafHash = table1.nameIndex['FUN_140003b40']?.[0]!;
    const callerHash = table1.nameIndex['FUN_140001400']?.[0]!;
    const globalHash = table1.nameIndex['DAT_1400421c0']?.[0]!;
    expect(leafHash).toMatch(/^fn#[0-9a-f]{6}$/);
    expect(callerHash).toMatch(/^fn#[0-9a-f]{6}$/);
    expect(globalHash).toMatch(/^var#[0-9a-f]{6}$/);

    // Verify bidirectional call graph & global variable references
    expect(table1.symbols[callerHash].callees).toContain(leafHash);
    expect(table1.symbols[leafHash].callers).toContain(callerHash);
    expect(table1.symbols[leafHash].apiCalls).toEqual(
      expect.arrayContaining(['CreateJobObjectW', 'SetInformationJobObject', 'AssignProcessToJobObject'])
    );
    expect(table1.symbols[leafHash].varRefs).toContain(globalHash);
    expect(table1.symbols[callerHash].stringCues).toContain('multitool-daemon');

    // Verify call-stack slice & compact formatting (token reduction >= 70% vs raw source)
    const slice = getCallStackSlice(table1, callerHash, 2)!;
    expect(slice.callees.map((c) => c.hash)).toContain(leafHash);
    expect(slice.externalApis).toContain('CreateJobObjectW');

    const compactTable = formatCompactSymbolTable(table1, { kind: 'fn' });
    expect(compactTable).toContain(leafHash);
    expect(compactTable).toContain(callerHash);
    expect(Buffer.byteLength(compactTable, 'utf8')).toBeLessThan(table1.totalSourceBytes * 0.3);

    const stackCtx = formatCallStackContext(table1, callerHash);
    expect(stackCtx).toContain(`-> ${leafHash} FUN_140003b40`);

    // On-demand source expansion reads only the target function span
    const expanded = await expandSymbolSource(dir, table1, leafHash);
    expect(expanded?.source).toContain('CreateJobObjectW');
    expect(expanded?.source).not.toContain('FUN_140001400');

    // Reload JSON + verify SQLite symbols table
    const reloaded = await loadWorkspaceSymbolTable(dir);
    expect(reloaded?.stats.functions).toBe(2);

    const db = new WorkspaceIndexDb(dir);
    const dbHits = db.querySymbols({ query: 'FUN_140003b40', kind: 'function' });
    expect(dbHits).toHaveLength(1);
    expect(dbHits[0].hash).toBe(leafHash);

    // Verify planned callback emitted
    expect(callbacks.some((c) => c.label === 'ast:symbol_table_built')).toBe(true);
  });
});
