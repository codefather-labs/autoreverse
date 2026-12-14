import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  applyAiDeobfuscationPreview,
  planAiDeobfuscation,
  rollbackAiDeobfuscation,
} from '../../src/core/ai/deobfuscator.js';
import { CommandCancelledError, isCancelledError } from '../../src/core/process/streaming-runner.js';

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

describe('AiDeobfuscator integration (mocked Ollama + OpenAI + rollback + callback)', () => {
  it('plans, previews diffs, applies cross-file renames, rolls back cleanly, and emits pipeline:ai_deobf', async () => {
    const projDir = await makeTempDir('autoreverse-ai-int-');
    const pkgDir = path.join(projDir, 'app', 'src', 'main', 'java', 'com', 'demo');
    await fs.mkdir(pkgDir, { recursive: true });

    const origA = `package com.demo;

public class a {
    private final int b;
    private final String c;

    public a(String p1, int p2) {
        this.c = p1;
        this.b = p2;
    }

    public int a(int p1) {
        int v1 = (this.b * p1) / 100;
        return this.b + v1;
    }

    public String b(int p1) {
        int v1 = a(p1);
        return "Invoice[" + this.c + "] total=" + v1;
    }
}
`;
    const origCaller = `package com.demo;

public class Caller {
    public static String run() {
        a inv = new a("INV-1", 100);
        String inline = new a("INV-2", 50).b(10);
        return inv.b(20) + ":" + inv.a(10) + ":" + inline;
    }
}
`;
    await fs.writeFile(path.join(pkgDir, 'a.java'), origA);
    await fs.writeFile(path.join(pkgDir, 'Caller.java'), origCaller);

    const receivedCallbacks: Array<{ label: string; text: string }> = [];
    const mockRenamesJson = JSON.stringify({
      renames: [
        { kind: 'class', originalName: 'a', suggestedName: 'Invoice', confidence: 0.95, reason: 'Represents an invoice' },
        { kind: 'field', originalName: 'b', suggestedName: 'subtotal', confidence: 0.9, reason: 'Subtotal amount' },
        { kind: 'field', originalName: 'c', suggestedName: 'invoiceCode', confidence: 0.9, reason: 'Invoice identifier' },
        { kind: 'method', originalName: 'a', suggestedName: 'calculateTotalWithTax', confidence: 0.92, reason: 'Adds tax percentage' },
        { kind: 'method', originalName: 'b', suggestedName: 'formatSummary', confidence: 0.9, reason: 'Formats invoice summary' },
      ],
    });

    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        if (req.url === '/api/chat') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: { content: mockRenamesJson } }));
          return;
        }
        if (req.url === '/v1/chat/completions') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ choices: [{ message: { content: mockRenamesJson } }] }));
          return;
        }
        if (req.url === '/callback') {
          receivedCallbacks.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          res.writeHead(200);
          res.end('ok');
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Bad address');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // Test Ollama provider
    const preview = await planAiDeobfuscation({
      projectDir: projDir,
      config: { provider: 'ollama', model: 'gemma4:e2b', endpoint: baseUrl },
      callbackUrl: `${baseUrl}/callback`,
    });

    expect(preview.proposals).toHaveLength(5);
    expect(preview.diffs).toHaveLength(2);

    // Apply preview
    const applied = await applyAiDeobfuscationPreview(projDir, preview);
    expect(applied.appliedCount).toBe(5);
    expect(applied.filesRenamed).toEqual([
      {
        from: 'app/src/main/java/com/demo/a.java',
        to: 'app/src/main/java/com/demo/Invoice.java',
      },
    ]);
    expect(fsSync.existsSync(path.join(pkgDir, 'a.java'))).toBe(false);
    expect(fsSync.existsSync(path.join(pkgDir, 'Invoice.java'))).toBe(true);

    const renamedInvoice = await fs.readFile(path.join(pkgDir, 'Invoice.java'), 'utf8');
    expect(renamedInvoice).toContain('public class Invoice');
    expect(renamedInvoice).toContain('public Invoice(String p1, int p2)');
    expect(renamedInvoice).toContain('public int calculateTotalWithTax(int p1)');
    expect(renamedInvoice).toContain('public String formatSummary(int p1)');
    expect(renamedInvoice).toContain('this.subtotal');
    expect(renamedInvoice).toContain('this.invoiceCode');
    expect(renamedInvoice).toContain('"Invoice["');

    const renamedCaller = await fs.readFile(path.join(pkgDir, 'Caller.java'), 'utf8');
    expect(renamedCaller).toContain('Invoice inv = new Invoice("INV-1", 100);');
    expect(renamedCaller).toContain('new Invoice("INV-2", 50).formatSummary(10)');
    expect(renamedCaller).toContain('inv.formatSummary(20)');
    expect(renamedCaller).toContain('inv.calculateTotalWithTax(10)');

    // 1-Click Rollback restores exact byte-for-byte original files!
    const rollback = await rollbackAiDeobfuscation(projDir);
    expect(rollback.restoredFiles).toHaveLength(2);
    expect(fsSync.existsSync(path.join(pkgDir, 'Invoice.java'))).toBe(false);
    expect(await fs.readFile(path.join(pkgDir, 'a.java'), 'utf8')).toBe(origA);
    expect(await fs.readFile(path.join(pkgDir, 'Caller.java'), 'utf8')).toBe(origCaller);

    // Also verify OpenAI-compatible provider works cleanly
    const oaiPreview = await planAiDeobfuscation({
      projectDir: projDir,
      config: { provider: 'openai-compatible', model: 'gpt-4o-mini', endpoint: baseUrl, apiKey: 'test-key' },
      callbackUrl: `${baseUrl}/callback`,
    });
    expect(oaiPreview.proposals).toHaveLength(5);

    expect(receivedCallbacks.map((c) => c.label)).toEqual([
      'pipeline:ai_deobf',
      'pipeline:ai_deobf',
    ]);
  });

  it('disables Ollama thinking mode only for thinking models, omits think for non-thinking models, and never misclassifies an AI timeout as user cancellation', async () => {
    expect(isCancelledError(new DOMException('The operation was aborted', 'AbortError'))).toBe(false);
    expect(isCancelledError(new CommandCancelledError('Stopped'))).toBe(true);

    const projDir = await makeTempDir('autoreverse-ai-timeout-');
    const pkgDir = path.join(projDir, 'app', 'src', 'main', 'java', 'com', 'demo');
    await fs.mkdir(pkgDir, { recursive: true });
    await fs.writeFile(
      path.join(pkgDir, 'a.java'),
      'package com.demo;\npublic class a { private int b; public int c(int x) { return x + b; } }\n'
    );

    const capturedChatBodies: Array<Record<string, unknown>> = [];
    const mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
        if (req.url === '/api/show') {
          const isThinking = body.model === 'gemma4:e2b';
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              capabilities: isThinking ? ['completion', 'thinking'] : ['completion'],
            })
          );
          return;
        }
        if (req.url === '/api/chat') {
          capturedChatBodies.push(body);
          if (body.model === 'qwen2.5-coder:7b') {
            if ('think' in body) {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: '"qwen2.5-coder:7b" does not support thinking' }));
              return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                message: {
                  content: JSON.stringify({
                    renames: [
                      { kind: 'class', originalName: 'a', suggestedName: 'Adder', confidence: 0.9, reason: 'Adds offset' },
                    ],
                  }),
                },
              })
            );
            return;
          }
          // Slow response for thinking model timeout check
          setTimeout(() => {
            if (!res.writableEnded) {
              res.writeHead(200);
              res.end('{}');
            }
          }, 1500);
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });
    servers.push(mockServer);
    await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = mockServer.address();
    if (!addr || typeof addr === 'string') throw new Error('Bad address');
    const endpoint = `http://127.0.0.1:${addr.port}`;

    // 1. Non-thinking model must NOT receive `think` parameter and succeeds cleanly
    const nonThinkingPreview = await planAiDeobfuscation({
      projectDir: projDir,
      config: { provider: 'ollama', model: 'qwen2.5-coder:7b', endpoint },
    });
    expect(nonThinkingPreview.proposals).toHaveLength(1);
    expect(nonThinkingPreview.proposals[0].suggestedName).toBe('Adder');
    expect('think' in capturedChatBodies[0]).toBe(false);

    // 2. Thinking model receives `think: false` and timeout is NOT misclassified as cancellation
    const logs: string[] = [];
    const timeoutPreview = await planAiDeobfuscation({
      projectDir: projDir,
      config: {
        provider: 'ollama',
        model: 'gemma4:e2b',
        endpoint,
        timeoutMs: 150,
      },
      onLog: (l) => logs.push(l),
    });

    expect(capturedChatBodies[1]?.think).toBe(false);
    expect(timeoutPreview.proposals).toHaveLength(0);
    expect(logs.some((l) => l.includes('timed out'))).toBe(true);
  });
});
