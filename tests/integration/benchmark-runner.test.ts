import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner } from '../../src/core/benchmark/apk-builder.js';
import {
  evaluateProjectFidelity,
  formatBenchmarkMarkdown,
} from '../../src/core/benchmark/fidelity.js';
import { emitPipelineCallback } from '../../src/core/debug/callback-client.js';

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

describe('Benchmark Fidelity Evaluator integration (mocked round-trip + callback)', () => {
  it('evaluates static, XML, native JNI, mocked round-trip build + 1:1 behavior and emits pipeline:benchmark', async () => {
    const root = await makeTempDir('autoreverse-bench-int-');
    const origDir = path.join(root, 'orig');
    const revDir = path.join(root, 'rev');

    for (const dir of [origDir, revDir]) {
      await fs.mkdir(path.join(dir, 'app/src/main/java/com/demo'), { recursive: true });
      await fs.mkdir(path.join(dir, 'app/src/main/res/values'), { recursive: true });
      await fs.mkdir(path.join(dir, 'app/src/main/cpp'), { recursive: true });
      await fs.writeFile(
        path.join(dir, 'app/src/main/AndroidManifest.xml'),
        '<manifest package="com.demo"><application/></manifest>'
      );
      await fs.writeFile(
        path.join(dir, 'app/src/main/res/values/strings.xml'),
        '<resources><string name="app_name">Demo</string></resources>'
      );
      await fs.writeFile(
        path.join(dir, 'app/src/main/java/com/demo/Engine.java'),
        'package com.demo;\npublic class Engine { public int calc(int x) { return x * 2; } }\n'
      );
      await fs.writeFile(
        path.join(dir, 'app/src/main/cpp/native.c'),
        'int Java_com_demo_Engine_fast(int x) { return x + 1; }\n'
      );
    }

    const received: Array<{ label: string; text: string }> = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        received.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(200);
        res.end('ok');
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Bad addr');
    const callbackUrl = `http://127.0.0.1:${addr.port}/cb`;

    const mockRunner: CommandRunner = async (cmd) => {
      if (path.basename(cmd) === 'java') {
        return { stdout: 'v1=10\nv2=20\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    const report = await evaluateProjectFidelity({
      id: '01-mock',
      name: 'Mock App',
      packageName: 'com.demo',
      originalDir: origDir,
      reversedDir: revDir,
      aiEnabled: false,
      behaviorMainClass: 'com.demo.BehaviorSuite',
      groundTruthBehaviorOutput: 'v1=10\nv2=20\n',
      nativeLibName: 'native',
      sdk: {
        available: true,
        aapt2Path: '/sdk/aapt2',
        d8Path: '/sdk/d8',
        androidJarPath: '/sdk/android.jar',
      },
      runner: mockRunner,
    });

    expect(report.classCoveragePct).toBe(100);
    expect(report.methodCoveragePct).toBe(100);
    expect(report.normalizedCodeSimilarityPct).toBe(100);
    expect(report.xmlResourceFidelityPct).toBe(100);
    expect(report.nativeJniRecoveryPct).toBe(100);
    expect(report.roundTripBuild.compiled).toBe(true);
    expect(report.roundTripBuild.nativeCRecompiled).toBe(true);
    expect(report.behavioralEquivalence.passed).toBe(true);
    expect(report.functionalEquivalence1to1).toBe(true);

    const md = formatBenchmarkMarkdown({
      generatedAt: '2026-12-13T00:00:00Z',
      aiEnabled: false,
      totalApps: 1,
      roundTripPassedCount: 1,
      behavioral1to1PassedCount: 1,
      averageCodeSimilarityPct: report.normalizedCodeSimilarityPct,
      averageXmlFidelityPct: report.xmlResourceFidelityPct,
      apps: [report],
    });
    expect(md).toContain('1/1 PASS');
    expect(md).toContain('01-mock');

    await emitPipelineCallback('pipeline:benchmark', { totalApps: 1, passed: 1 }, { callbackUrl });
    expect(received).toHaveLength(1);
    expect(received[0].label).toBe('pipeline:benchmark');
  });
});
