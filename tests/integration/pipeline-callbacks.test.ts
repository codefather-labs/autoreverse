import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner } from '../../src/core/benchmark/apk-builder.js';
import { PipelineDebugRouter } from '../../src/core/debug/debug-router.js';

const tempDirs: string[] = [];
const servers: http.Server[] = [];
const origDebugMode = process.env.MULTITOOL_DEBUG_MODE;
const origStepDebug = process.env.MULTITOOL_STEP_DEBUG;

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  if (origDebugMode === undefined) delete process.env.MULTITOOL_DEBUG_MODE;
  else process.env.MULTITOOL_DEBUG_MODE = origDebugMode;
  if (origStepDebug === undefined) delete process.env.MULTITOOL_STEP_DEBUG;
  else process.env.MULTITOOL_STEP_DEBUG = origStepDebug;

  await Promise.all(
    servers.splice(0).map((s) => new Promise<void>((resolve) => s.close(() => resolve())))
  );
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('Pipeline + Step-Debug Router integration (mocked tools + callbacks)', () => {
  it('pauses on breakpoints, resumes via POST /debug/approve, and emits planned callbacks in sequence', async () => {
    process.env.MULTITOOL_DEBUG_MODE = '1';
    process.env.MULTITOOL_STEP_DEBUG = '1';

    const dir = await makeTempDir('autoreverse-pipe-int-');
    const apkPath = path.join(dir, 'sample.apk');
    const outDir = path.join(dir, 'out');

    const zip = new AdmZip();
    zip.addFile('AndroidManifest.xml', Buffer.from('<manifest/>'));
    zip.addFile('classes.dex', Buffer.from('dex\n035\0'));
    zip.addFile('META-INF/androidx.core_core.version', Buffer.from('1.13.1'));
    zip.writeZip(apkPath);

    const token = 'test-step-token';
    const router = new PipelineDebugRouter({ token, stepDebug: true });
    const debugBaseUrl = await router.start();

    const receivedLabels: string[] = [];
    const callbackServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          label: string;
          text: string;
        };
        receivedLabels.push(body.label);
        res.writeHead(200);
        res.end('ok');

        // Whenever a breakpoint notification arrives, verify /debug/status waiting=true then approve!
        if (body.label.startsWith('debug:breakpoint:')) {
          setTimeout(async () => {
            const st = await fetch(`${debugBaseUrl}/debug/status`, {
              headers: { Authorization: `Bearer ${token}` },
            });
            const stJson = (await st.json()) as { waiting: boolean };
            if (stJson.waiting) {
              await fetch(`${debugBaseUrl}/debug/approve`, {
                method: 'POST',
                headers: { Authorization: `Bearer ${token}` },
              });
            }
          }, 15);
        }
      });
    });
    servers.push(callbackServer);
    await new Promise<void>((resolve) => callbackServer.listen(0, '127.0.0.1', () => resolve()));
    const cbAddr = callbackServer.address();
    if (!cbAddr || typeof cbAddr === 'string') throw new Error('Bad callback addr');
    const callbackUrl = `http://127.0.0.1:${cbAddr.port}/cb`;

    const mockRunner: CommandRunner = async (cmd, args) => {
      if (cmd.includes('jadx')) {
        const jadxOut = args[args.indexOf('-d') + 1];
        await fs.mkdir(path.join(jadxOut, 'sources', 'com', 'demo'), { recursive: true });
        await fs.writeFile(
          path.join(jadxOut, 'sources', 'com', 'demo', 'MainActivity.java'),
          'package com.demo;\n/* loaded from: classes.dex */\npublic class MainActivity { int x = 0x7f010000; }\n'
        );
        return { stdout: '', stderr: '' };
      }
      if (args.includes('d')) {
        const apktoolOut = args[args.indexOf('-o') + 1];
        await fs.mkdir(path.join(apktoolOut, 'res', 'values'), { recursive: true });
        await fs.writeFile(
          path.join(apktoolOut, 'AndroidManifest.xml'),
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo"><application/></manifest>'
        );
        await fs.writeFile(
          path.join(apktoolOut, 'res', 'values', 'public.xml'),
          '<resources><public type="layout" name="activity_main" id="0x7f010000" /></resources>'
        );
        return { stdout: '', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    try {
      const result = await router.runPipeline({
        apkPath,
        outputDir: outDir,
        jadxPath: '/mock/jadx',
        apktoolJarPath: '/mock/apktool.jar',
        javaPath: '/usr/bin/java',
        callbackUrl,
        runner: mockRunner,
      });

      expect(result.aiEnabled).toBe(false);
      expect(result.reconstruct.resourceReferencesRestored).toBe(1);
      const restoredJava = await fs.readFile(
        path.join(outDir, 'app/src/main/java/com/demo/MainActivity.java'),
        'utf8'
      );
      expect(restoredJava).toContain('R.layout.activity_main');
      expect(restoredJava).not.toContain('loaded from:');

      expect(receivedLabels).toEqual([
        'pipeline:inspect',
        'debug:breakpoint:inspect',
        'pipeline:decompile',
        'debug:breakpoint:decompile',
        'pipeline:reconstruct',
        'debug:breakpoint:reconstruct',
        'pipeline:progress_stream',
      ]);
    } finally {
      await router.stop();
    }
  });
});
