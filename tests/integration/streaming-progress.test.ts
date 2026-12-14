import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner } from '../../src/core/benchmark/apk-builder.js';
import {
  AutoReversePipeline,
  type PipelineProgressEvent,
} from '../../src/core/pipeline/orchestrator.js';
import { CommandCancelledError } from '../../src/core/process/streaming-runner.js';
import { ProjectManager } from '../../src/core/workspace/project-manager.js';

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

describe('Streaming progress & cancellation integration (mocked + callbacks)', () => {
  it('streams monotonic 0..100% progress, supports mid-stage cancellation, and emits pipeline:progress_stream & pipeline:cancelled', async () => {
    const root = await makeTempDir('autoreverse-stream-int-');
    const apkPath = path.join(root, 'demo.apk');
    const zip = new AdmZip();
    zip.addFile('AndroidManifest.xml', Buffer.from('<manifest/>'));
    zip.addFile('classes.dex', Buffer.from('dex\n035\0'));
    zip.writeZip(apkPath);

    const callbacks: Array<{ label: string; text: string }> = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        callbacks.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(200);
        res.end('ok');
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Bad address');
    const callbackUrl = `http://127.0.0.1:${addr.port}/cb`;

    // 1. Successful run emitting live JADX + Apktool progress lines -> monotonic 0..100%
    const events: PipelineProgressEvent[] = [];
    const mockStreamingRunner: CommandRunner = async (cmd, args, opts) => {
      if (cmd.includes('jadx')) {
        const jadxOut = args[args.indexOf('-d') + 1];
        opts?.onStdoutLine?.('INFO  - loading ...');
        opts?.onStdoutLine?.('INFO  - processing ...');
        opts?.onStdoutLine?.('INFO  - progress: 50 of 100 (50%)');
        opts?.onStdoutLine?.('INFO  - progress: 100 of 100 (100%)');
        opts?.onStdoutLine?.('INFO  - done');
        await fs.mkdir(path.join(jadxOut, 'sources', 'com', 'demo'), { recursive: true });
        await fs.writeFile(
          path.join(jadxOut, 'sources', 'com', 'demo', 'App.java'),
          'package com.demo; public class App {}'
        );
        return { stdout: 'INFO - done\n', stderr: '' };
      }
      if (args.includes('d')) {
        const apktoolOut = args[args.indexOf('-o') + 1];
        opts?.onStdoutLine?.('I: Using Apktool 3.0.3');
        opts?.onStdoutLine?.('I: Loading resource table...');
        opts?.onStdoutLine?.('I: Decoding AndroidManifest.xml with resources...');
        opts?.onStdoutLine?.('I: Decoding values */* XMLs...');
        await fs.mkdir(path.join(apktoolOut, 'res', 'values'), { recursive: true });
        await fs.writeFile(
          path.join(apktoolOut, 'AndroidManifest.xml'),
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo"><application/></manifest>'
        );
        await fs.writeFile(path.join(apktoolOut, 'res', 'values', 'strings.xml'), '<resources/>');
        return { stdout: 'I: Done\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    const pipeline = new AutoReversePipeline();
    await pipeline.run({
      apkPath,
      outputDir: path.join(root, 'out-ok'),
      jadxPath: '/mock/jadx',
      apktoolJarPath: '/mock/apktool.jar',
      javaPath: '/usr/bin/java',
      callbackUrl,
      runner: mockStreamingRunner,
      onProgress: (ev) => events.push(ev),
    });

    expect(events.length).toBeGreaterThanOrEqual(8);
    expect(events[events.length - 1].percent).toBe(100);
    for (let i = 1; i < events.length; i++) {
      expect(events[i].percent).toBeGreaterThanOrEqual(events[i - 1].percent);
    }

    // 2. Real mid-stage cancellation via ProjectManager.cancelBatch()
    const pm = new ProjectManager({
      dbPath: path.join(root, 'autoreverse.db'),
      projectsRootDir: path.join(root, 'projects'),
      callbackUrl,
      ensureTools: async () => {},
      pipelineRunner: (opts) =>
        pipeline.run({
          ...opts,
          jadxPath: '/mock/jadx',
          apktoolJarPath: '/mock/apktool.jar',
          javaPath: '/usr/bin/java',
          runner: async (_cmd, _args, runOpts) => {
            runOpts?.onStdoutLine?.('INFO  - progress: 10 of 100 (10%)');
            await new Promise<void>((_, reject) => {
              if (runOpts?.signal?.aborted) {
                reject(new CommandCancelledError());
                return;
              }
              runOpts?.signal?.addEventListener(
                'abort',
                () => reject(new CommandCancelledError('Aborted mid-JADX')),
                { once: true }
              );
            });
            return { stdout: '', stderr: '' };
          },
        }),
    });

    setTimeout(() => {
      const cancelRes = pm.cancelBatch();
      expect(cancelRes.cancelled).toBe(true);
    }, 60);

    const { snapshot, projects } = await pm.enqueueBatch([apkPath]);
    expect(snapshot.cancelled).toBe(1);
    expect(projects[0].status).toBe('cancelled');
    pm.close();

    const labels = callbacks.map((c) => c.label);
    expect(labels).toContain('pipeline:progress_stream');
    expect(labels).toContain('pipeline:cancelled');
  });
});
