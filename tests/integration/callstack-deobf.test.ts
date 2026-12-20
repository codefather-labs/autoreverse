import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { rollbackAiDeobfuscation } from '../../src/core/ai/deobfuscator.js';
import {
  applyCallStackDeobfuscation,
  computeBottomUpCallOrder,
  planCallStackDeobfuscation,
  planSingleFunctionCallStackDeobf,
} from '../../src/core/ast/callstack-deobf.js';
import {
  buildWorkspaceSymbolTable,
  loadWorkspaceSymbolTable,
} from '../../src/core/ast/symbol-table.js';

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

describe('Call-Stack Decomposition & Bottom-Up Propagating Deobfuscator', () => {
  it('processes leaf before caller, sends compact hash-table prompts, propagates fn/param/global names across files & headers, emits callback, and rolls back 1:1', async () => {
    const projectDir = await makeTempDir('ar-callstack-');
    await fs.mkdir(path.join(projectDir, 'include'), { recursive: true });
    await fs.mkdir(path.join(projectDir, 'src', 'native'), { recursive: true });

    const origHeader = `#pragma once
#include <stdint.h>
uint32_t FUN_140003b40(void *arg1);
uint32_t FUN_140001400(void *arg1);
`;

    // Add a huge unrelated function in the same file to prove prompts NEVER dump the full file!
    const hugeUnrelatedBody = Array.from(
      { length: 80 },
      (_, i) => `  acc += ${i} * 3; /* UNRELATED_PADDING_LINE_${i} */`
    ).join('\n');

    const origC = `#include "daemon.h"
uint32_t DAT_1400421c0 = 0;

uint32_t unrelated_big_helper(uint32_t x) {
  uint32_t acc = x;
${hugeUnrelatedBody}
  return acc;
}

uint32_t FUN_140003b40(void *arg1) {
  uint32_t local_98 = 0x2800;
  void *hJob = CreateJobObjectW(0, 0);
  SetInformationJobObject(hJob, 9, &local_98, 0x90);
  AssignProcessToJobObject(hJob, arg1);
  DAT_1400421c0 = 1;
  return 1;
}

uint32_t FUN_140001400(void *arg1) {
  const char *svc = "multitool-daemon";
  uint32_t ok = FUN_140003b40(arg1);
  return ok + DAT_1400421c0;
}
`;

    await fs.writeFile(path.join(projectDir, 'include', 'daemon.h'), origHeader, 'utf8');
    await fs.writeFile(path.join(projectDir, 'src', 'native', 'daemon.c'), origC, 'utf8');

    const initialTable = await buildWorkspaceSymbolTable(projectDir, { persist: true });
    const leafHash = initialTable.nameIndex['FUN_140003b40'][0];
    const callerHash = initialTable.nameIndex['FUN_140001400'][0];

    const llmPrompts: string[] = [];
    const callbacks: Array<{ label: string; text: string }> = [];

    const mockServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        if (req.url === '/cb') {
          callbacks.push(JSON.parse(body));
          res.writeHead(200);
          res.end('ok');
          return;
        }
        if (req.url === '/api/chat') {
          const parsed = JSON.parse(body) as { messages: Array<{ content: string }> };
          const userPrompt = parsed.messages[1]?.content ?? '';
          llmPrompts.push(userPrompt);

          let renames: unknown[] = [];
          if (userPrompt.includes(`## Target: ${leafHash}`)) {
            renames = [
              { originalName: 'FUN_140003b40', suggestedName: 'hold_job_handle', confidence: 0.96, reason: 'assigns process to Win32 job' },
              { originalName: 'arg1', suggestedName: 'process_handle', confidence: 0.92, reason: 'child process handle' },
              { originalName: 'local_98', suggestedName: 'job_limit_flags', confidence: 0.9, reason: '0x2800 job flags' },
              { originalName: 'DAT_1400421c0', suggestedName: 'g_job_attached', confidence: 0.88, reason: 'global job attached flag' },
            ];
          } else if (userPrompt.includes(`## Target: ${callerHash}`)) {
            renames = [
              { originalName: 'FUN_140001400', suggestedName: 'launch_daemon_direct', confidence: 0.95, reason: 'launches multitool-daemon' },
              { originalName: 'arg1', suggestedName: 'child_proc', confidence: 0.9, reason: 'spawned child process' },
            ];
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: { content: JSON.stringify({ renames }) } }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });
    servers.push(mockServer);
    await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
    const port = (mockServer.address() as { port: number }).port;

    const result = await planCallStackDeobfuscation({
      projectDir,
      config: {
        provider: 'ollama',
        model: 'qwen2.5-coder:7b',
        endpoint: `http://127.0.0.1:${port}`,
      },
      callbackUrl: `http://127.0.0.1:${port}/cb`,
    });

    // 1. Verify bottom-up leaf-to-caller order!
    expect(result.processedOrder).toEqual([leafHash, callerHash]);
    expect(llmPrompts).toHaveLength(2);

    // 2. Verify caller prompt ALREADY sees leaf's renamed function, renamed param, and renamed global — AND never includes UNRELATED_PADDING_LINE!
    expect(llmPrompts[0]).not.toContain('UNRELATED_PADDING_LINE');
    expect(llmPrompts[1]).not.toContain('UNRELATED_PADDING_LINE');
    expect(llmPrompts[1]).toContain('hold_job_handle(process_handle)');
    expect(llmPrompts[1]).toContain('g_job_attached');

    // 3. Apply and verify cross-file propagation (C + header + persisted Symbol Hash Table)
    await applyCallStackDeobfuscation(projectDir, result);

    const updatedC = await fs.readFile(path.join(projectDir, 'src', 'native', 'daemon.c'), 'utf8');
    const updatedH = await fs.readFile(path.join(projectDir, 'include', 'daemon.h'), 'utf8');
    const updatedTable = (await loadWorkspaceSymbolTable(projectDir))!;

    expect(updatedC).toContain('uint32_t g_job_attached = 0;');
    expect(updatedC).toContain('uint32_t hold_job_handle(void *process_handle)');
    expect(updatedC).toContain('uint32_t job_limit_flags = 0x2800;');
    expect(updatedC).toContain('uint32_t launch_daemon_direct(void *child_proc)');
    expect(updatedC).toContain('uint32_t ok = hold_job_handle(child_proc);');
    expect(updatedC).toContain('return ok + g_job_attached;');

    // Header updated too!
    expect(updatedH).toContain('uint32_t hold_job_handle(');
    expect(updatedH).toContain('uint32_t launch_daemon_direct(');

    // Symbol Hash Table updated!
    expect(updatedTable.symbols[leafHash].canonicalName).toBe('hold_job_handle');
    expect(updatedTable.symbols[callerHash].canonicalName).toBe('launch_daemon_direct');

    // Callback verified!
    expect(callbacks.some((c) => c.label === 'ast:callstack_deobf_complete')).toBe(true);

    // 4. 1-Click Rollback restores C, header, AND symbol-table.json byte-for-byte!
    await rollbackAiDeobfuscation(projectDir);
    expect(await fs.readFile(path.join(projectDir, 'src', 'native', 'daemon.c'), 'utf8')).toBe(origC);
    expect(await fs.readFile(path.join(projectDir, 'include', 'daemon.h'), 'utf8')).toBe(origHeader);
    const rolledTable = (await loadWorkspaceSymbolTable(projectDir))!;
    expect(rolledTable.symbols[leafHash].canonicalName).toBe('FUN_140003b40');
  });

  it('handles mutual recursion (Tarjan SCC cycles) safely and supports targeted single-function call-stack mode', async () => {
    const projectDir = await makeTempDir('ar-cycle-');
    await fs.mkdir(path.join(projectDir, 'src', 'native'), { recursive: true });
    await fs.writeFile(
      path.join(projectDir, 'src', 'native', 'cycle.c'),
      `int FUN_00401000(int n);
int FUN_00401100(int n) { if (n <= 0) return 0; return FUN_00401000(n - 1); }
int FUN_00401000(int n) { if (n <= 0) return 1; return FUN_00401100(n - 1); }
int FUN_00409999(int x) { return x + 42; }
`,
      'utf8'
    );

    const table = await buildWorkspaceSymbolTable(projectDir, { persist: true });
    const hA = table.nameIndex['FUN_00401000'][0];
    const hB = table.nameIndex['FUN_00401100'][0];
    const hUnrelated = table.nameIndex['FUN_00409999'][0];

    const { order, sccs } = computeBottomUpCallOrder(table, [hA, hB, hUnrelated]);
    expect(order).toHaveLength(3);
    expect(sccs.some((c) => c.length === 2 && c.includes(hA) && c.includes(hB))).toBe(true);

    const mockServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: { content: JSON.stringify({ renames: [] }) } }));
    });
    servers.push(mockServer);
    await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
    const port = (mockServer.address() as { port: number }).port;

    // Targeted call stack for hA should process ONLY [hA, hB] and skip hUnrelated!
    const targeted = await planSingleFunctionCallStackDeobf({
      projectDir,
      fnHash: hA,
      config: { provider: 'ollama', model: 'qwen2.5-coder:7b', endpoint: `http://127.0.0.1:${port}` },
    });
    expect(targeted.processedOrder.sort()).toEqual([hA, hB].sort());
    expect(targeted.processedOrder).not.toContain(hUnrelated);
  });
});
