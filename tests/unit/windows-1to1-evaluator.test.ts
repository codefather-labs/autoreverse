import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  analyzeSourceStructure,
  compareOriginalVsReversed,
  computeDiceAndJaccard,
  formatWindows1to1Markdown,
  runWindows1to1EvaluationFromManifest,
  tokenizeSource,
} from '../../scripts/evaluate-windows-1to1.js';

const tempDirs: string[] = [];
const servers: http.Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map((s) => new Promise<void>((resolve) => s.close(() => resolve())))
  );
  await Promise.all(
    tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true }))
  );
});

describe('Windows 1:1 C / C++ / C# benchmark corpus & AST evaluator', () => {
  const repoRoot = path.resolve(process.cwd());

  it('parses all 3 authored Windows benchmark programs via Tree-sitter WASM with deep branches & calls', async () => {
    const cSrc = await fs.readFile(
      path.join(repoRoot, 'test-corpus-windows/01-c-fsm-engine/fsm_engine.c'),
      'utf8'
    );
    const cppSrc = await fs.readFile(
      path.join(repoRoot, 'test-corpus-windows/02-cpp-graph-planner/graph_planner.cpp'),
      'utf8'
    );
    const csSrc = await fs.readFile(
      path.join(repoRoot, 'test-corpus-windows/03-csharp-order-engine/OrderEngine.cs'),
      'utf8'
    );

    const [cAst, cppAst, csAst] = await Promise.all([
      analyzeSourceStructure(cSrc, 'c'),
      analyzeSourceStructure(cppSrc, 'cpp'),
      analyzeSourceStructure(csSrc, 'csharp'),
    ]);

    expect(cAst.functions).toBeGreaterThanOrEqual(12);
    expect(cAst.branches.switchCount).toBeGreaterThanOrEqual(3);
    expect(cAst.branches.total).toBeGreaterThanOrEqual(30);
    expect(cAst.callExpressions).toBeGreaterThanOrEqual(25);
    expect(cAst.maxNestingDepth).toBeGreaterThanOrEqual(3);
    expect(cAst.numericConstants).toContain(String(0x9e3779b9));
    expect(cAst.numericConstants).toContain(String(0xedb88320));

    expect(cppAst.functions).toBeGreaterThanOrEqual(15);
    expect(cppAst.types).toBeGreaterThanOrEqual(6);
    expect(cppAst.branches.switchCount).toBeGreaterThanOrEqual(4);
    expect(cppAst.branches.total).toBeGreaterThanOrEqual(25);
    expect(cppAst.numericConstants).toContain(String(0x811c9dc5));

    expect(csAst.functions).toBeGreaterThanOrEqual(15);
    expect(csAst.types).toBeGreaterThanOrEqual(10);
    expect(csAst.branches.switchCount).toBeGreaterThanOrEqual(2);
    expect(csAst.branches.total).toBeGreaterThanOrEqual(30);
    expect(csAst.stringLiterals).toContain('TIERED_VOLUME');
    expect(csAst.stringLiterals).toContain('HIGH_RISK');
  });

  it('computes accurate lexical & structural Dice/Jaccard similarity and signed-constant retention', async () => {
    const origC = `
      static uint32_t mix_block(uint32_t x) {
        if ((x & 1u) != 0u) {
          return (x * 0x85EBCA6Bu) ^ 0xEDB88320u;
        }
        return x + 0x9E3779B9u;
      }
    `;
    const revC = `
      uint32_t FUN_140001000(uint32_t param_1) {
        if ((param_1 & 1) != 0) {
          return (param_1 * -0x7a143595) ^ 0xedb88320;
        }
        return param_1 + -0x61c88647;
      }
    `;

    const cmp = await compareOriginalVsReversed({
      id: 'c-sample',
      name: 'C Sample',
      compiler: 'MSVC cl /O1',
      decompiler: 'Ghidra 12.2',
      originalLanguage: 'c',
      reversedLanguage: 'c',
      originalSource: origC,
      reversedSource: revC,
      behavior: {
        recompiled: true,
        originalStdout: 'SCENARIO=1 STATE=ACTIVE\n',
        recompiledStdout: 'SCENARIO=1 STATE=ACTIVE\r\n',
      },
    });

    expect(cmp.structuralSimilarity.dicePct).toBeGreaterThan(cmp.lexicalSimilarity.dicePct);
    expect(cmp.constantPreservationPct).toBe(100);
    expect(cmp.behavior.byteForByteMatch).toBe(true);
    expect(cmp.behavior.matchedLines).toBe(1);

    const exact = computeDiceAndJaccard(tokenizeSource(origC), tokenizeSource(origC));
    expect(exact.dicePct).toBe(100);
    expect(exact.jaccardPct).toBe(100);
  });

  it('evaluates a manifest end-to-end, generates Markdown report, and emits benchmark callback', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ar-win-1to1-eval-'));
    tempDirs.push(tmp);

    const received: Array<{ label: string; text: string }> = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        received.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('bad addr');

    const csOrig = path.join(repoRoot, 'test-corpus-windows/03-csharp-order-engine/OrderEngine.cs');
    const manifestPath = path.join(tmp, 'manifest.json');
    const outMd = path.join(tmp, 'report.md');
    const outJson = path.join(tmp, 'report.json');

    await fs.writeFile(
      manifestPath,
      JSON.stringify({
        hostLabel: 'Windows 11 Mock',
        autoReverseVersion: '0.4.0',
        targets: [
          {
            id: '03-csharp-order-engine',
            name: 'C# Order Engine',
            compiler: 'csc.exe /optimize+',
            decompiler: 'ilspycmd',
            originalLanguage: 'csharp',
            reversedLanguage: 'csharp',
            originalFilePath: csOrig,
            reversedFilePaths: [csOrig],
            binarySizeBytes: 12288,
            reverseDurationMs: 1450,
            behavior: {
              recompiled: true,
              originalStdout: 'ORDER=101 STATUS=FULFILLED\nORDER=102 STATUS=REJECTED\n',
              recompiledStdout: 'ORDER=101 STATUS=FULFILLED\nORDER=102 STATUS=REJECTED\n',
            },
            snippets: [
              {
                title: 'OrderStateMachine',
                originalExcerpt: 'switch (state) { case OrderState.Draft: break; }',
                reversedExcerpt: 'switch (state) { case OrderState.Draft: break; }',
              },
            ],
            findings: ['100% round-trip verified'],
          },
        ],
      }),
      'utf8'
    );

    const report = await runWindows1to1EvaluationFromManifest(manifestPath, {
      outputMarkdownPath: outMd,
      outputJsonPath: outJson,
      callbackUrl: `http://127.0.0.1:${addr.port}/callback`,
    });

    expect(report.targets).toHaveLength(1);
    expect(report.targets[0].lexicalSimilarity.dicePct).toBe(100);
    expect(report.targets[0].behavior.byteForByteMatch).toBe(true);

    const md = formatWindows1to1Markdown(report);
    expect(md).toContain('# Windows 11 Native 1:1 Reverse-Engineering Benchmark');
    expect(md).toContain('03-csharp-order-engine');
    expect(md).toContain('**PASS** (2/2 lines exact)');
    expect(received.map((r) => r.label)).toEqual(['benchmark:windows_1to1_complete']);
  });
});
