import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  applyAiDeobfuscationPreview,
  detectObfuscatedSymbolsInC,
  detectObfuscatedSymbolsInJs,
  planAiDeobfuscation,
  rollbackAiDeobfuscation,
  validateRenameProposals,
} from '../../src/core/ai/deobfuscator.js';

const tmpDirs: string[] = [];
const servers: http.Server[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map((s) => new Promise<void>((resolve) => s.close(() => resolve())))
  );
  await Promise.all(tmpDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('Multi-Language AI Deobfuscator (C/C++ + JS/TS + Rollback + desktop:ai_deobf)', () => {
  it('validates C/C++ and JS/TS identifiers strictly and rejects keywords & collisions', () => {
    const cSrc = `uint32_t FUN_00401200(uint32_t param_1) { int existing_fn = 1; return param_1 + existing_fn; }`;
    const cCand = detectObfuscatedSymbolsInC(cSrc, '/tmp/demo.c', 'src/native/demo.c')!;
    expect(cCand.language).toBe('c');
    expect(cCand.symbols.map((s) => s.name)).toContain('FUN_00401200');
    expect(cCand.symbols.map((s) => s.name)).toContain('param_1');

    const cVal = validateRenameProposals(
      [
        { kind: 'function', originalName: 'FUN_00401200', suggestedName: 'compute_checksum', confidence: 0.9 },
        { kind: 'variable', originalName: 'param_1', suggestedName: 'struct', confidence: 0.9 }, // C keyword -> rejected
      ],
      cCand,
      cSrc
    );
    expect(cVal.accepted).toHaveLength(1);
    expect(cVal.accepted[0].suggestedName).toBe('compute_checksum');
    expect(cVal.rejected).toHaveLength(1);

    const jsSrc = `function _0x4a1b(v) { const _0x2c = v * 2; return _0x2c; }`;
    const jsCand = detectObfuscatedSymbolsInJs(jsSrc, '/tmp/app.js', 'src/electron/app.js')!;
    expect(jsCand.language).toBe('js');
    expect(jsCand.symbols.map((s) => s.name)).toEqual(expect.arrayContaining(['_0x4a1b', '_0x2c']));

    const jsVal = validateRenameProposals(
      [
        { kind: 'function', originalName: '_0x4a1b', suggestedName: 'doubleValue', confidence: 0.95 },
        { kind: 'variable', originalName: '_0x2c', suggestedName: 'class', confidence: 0.9 }, // JS keyword -> rejected
      ],
      jsCand,
      jsSrc
    );
    expect(jsVal.accepted).toHaveLength(1);
    expect(jsVal.rejected).toHaveLength(1);
  });

  it('renames C/C++ across source+header and JS/TS via mocked Ollama, emits desktop:ai_deobf, and rolls back 1:1', async () => {
    const projectDir = await makeTempDir('ar-multilang-ai-');
    await fs.mkdir(path.join(projectDir, 'src', 'native'), { recursive: true });
    await fs.mkdir(path.join(projectDir, 'include'), { recursive: true });
    await fs.mkdir(path.join(projectDir, 'src', 'electron'), { recursive: true });

    const origHeader = `#pragma once\nuint32_t FUN_00401000(uint32_t param_1);\n`;
    const origC = `#include "demo.h"\nuint32_t FUN_00401000(uint32_t param_1) {\n  // keep FUN_00401000 in comment\n  const char *s = "FUN_00401000";\n  return param_1 + 10;\n}\n`;
    const origJs = `function _0x99a1(x) {\n  const _0x11b2 = x + 1;\n  const note = \`keep _0x99a1 in template\`;\n  return _0x11b2;\n}\nconsole.log(_0x99a1(5));\n`;

    await fs.writeFile(path.join(projectDir, 'include', 'demo.h'), origHeader, 'utf8');
    await fs.writeFile(path.join(projectDir, 'src', 'native', 'demo.c'), origC, 'utf8');
    await fs.writeFile(path.join(projectDir, 'src', 'electron', 'main.js'), origJs, 'utf8');

    const receivedCallbacks: Array<{ label: string; text: string }> = [];

    const mockServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        if (req.url === '/cb') {
          receivedCallbacks.push(JSON.parse(body));
          res.writeHead(200);
          res.end('ok');
          return;
        }
        if (req.url === '/api/show') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ capabilities: ['completion'] }));
          return;
        }
        if (req.url === '/api/chat') {
          const parsed = JSON.parse(body) as { messages: Array<{ content: string }> };
          const userPrompt = parsed.messages[1]?.content ?? '';
          let renames: unknown[] = [];
          if (userPrompt.includes('FUN_00401000')) {
            renames = [
              { kind: 'function', originalName: 'FUN_00401000', suggestedName: 'add_offset_ten', confidence: 0.92, reason: 'adds ten to input' },
              { kind: 'variable', originalName: 'param_1', suggestedName: 'base_val', confidence: 0.88, reason: 'input operand' },
            ];
          } else if (userPrompt.includes('_0x99a1')) {
            renames = [
              { kind: 'function', originalName: '_0x99a1', suggestedName: 'incrementValue', confidence: 0.95, reason: 'increments number' },
              { kind: 'variable', originalName: '_0x11b2', suggestedName: 'nextVal', confidence: 0.9, reason: 'incremented result' },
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

    const preview = await planAiDeobfuscation({
      projectDir,
      config: {
        provider: 'ollama',
        model: 'qwen2.5-coder:7b',
        endpoint: `http://127.0.0.1:${port}`,
      },
      callbackUrl: `http://127.0.0.1:${port}/cb`,
    });

    expect(preview.proposals).toHaveLength(4);
    expect(preview.diffs.length).toBeGreaterThanOrEqual(3); // demo.c + demo.h + main.js

    const applied = await applyAiDeobfuscationPreview(projectDir, preview);
    expect(applied.appliedCount).toBe(4);

    const newC = await fs.readFile(path.join(projectDir, 'src', 'native', 'demo.c'), 'utf8');
    const newH = await fs.readFile(path.join(projectDir, 'include', 'demo.h'), 'utf8');
    const newJs = await fs.readFile(path.join(projectDir, 'src', 'electron', 'main.js'), 'utf8');

    expect(newC).toContain('uint32_t add_offset_ten(uint32_t base_val)');
    expect(newC).toContain('// keep FUN_00401000 in comment');
    expect(newC).toContain('const char *s = "FUN_00401000";');
    expect(newH).toContain('uint32_t add_offset_ten(');
    expect(newJs).toContain('function incrementValue(x)');
    expect(newJs).toContain('const nextVal = x + 1;');
    expect(newJs).toContain('`keep _0x99a1 in template`');

    // Verify `desktop:ai_deobf` callback emitted
    expect(receivedCallbacks.some((c) => c.label === 'desktop:ai_deobf')).toBe(true);

    // 1-Click Rollback restores all files byte-for-byte
    const rolled = await rollbackAiDeobfuscation(projectDir);
    expect(rolled.restoredFiles.length).toBeGreaterThanOrEqual(3);
    expect(await fs.readFile(path.join(projectDir, 'src', 'native', 'demo.c'), 'utf8')).toBe(origC);
    expect(await fs.readFile(path.join(projectDir, 'include', 'demo.h'), 'utf8')).toBe(origHeader);
    expect(await fs.readFile(path.join(projectDir, 'src', 'electron', 'main.js'), 'utf8')).toBe(origJs);
  });
});
