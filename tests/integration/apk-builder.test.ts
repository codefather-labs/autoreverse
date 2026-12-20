import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildTestCorpus,
  type CommandRunner,
} from '../../src/core/benchmark/apk-builder.js';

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

describe('ApkBuilder corpus integration (mocked tools + callback)', () => {
  it('executes deterministic build sequence and emits corpus:built callback', async () => {
    const root = await makeTempDir('autoreverse-corpus-mock-');
    const appDir = path.join(root, '01-demo');
    const mainDir = path.join(appDir, 'app', 'src', 'main');
    await fs.mkdir(path.join(mainDir, 'java', 'com', 'demo'), { recursive: true });
    await fs.mkdir(path.join(mainDir, 'res', 'values'), { recursive: true });

    await fs.writeFile(
      path.join(appDir, 'corpus-meta.json'),
      JSON.stringify({
        id: '01-demo',
        name: 'Demo',
        packageName: 'com.demo',
        behaviorMainClass: 'com.demo.BehaviorSuite',
      })
    );
    await fs.writeFile(path.join(mainDir, 'AndroidManifest.xml'), '<manifest package="com.demo"/>');
    await fs.writeFile(path.join(mainDir, 'res', 'values', 'strings.xml'), '<resources/>');
    await fs.writeFile(
      path.join(mainDir, 'java', 'com', 'demo', 'BehaviorSuite.java'),
      'package com.demo; public class BehaviorSuite {}'
    );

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
    if (!addr || typeof addr === 'string') throw new Error('Bad address');

    const executedCmds: string[] = [];
    const mockRunner: CommandRunner = async (cmd, args) => {
      const name = path.basename(cmd).replace(/\.(exe|bat|cmd)$/i, '');
      executedCmds.push(`${name}:${args[0] ?? ''}`);
      if (name === 'java') {
        return { stdout: 'result=42\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    const built = await buildTestCorpus({
      corpusRoot: root,
      distDir: path.join(root, 'dist'),
      buildRoot: path.join(root, '.build'),
      keystorePath: path.join(root, 'test-debug.keystore'),
      callbackUrl: `http://127.0.0.1:${addr.port}/callback`,
      runner: mockRunner,
      sdk: {
        available: true,
        aapt2Path: '/sdk/aapt2',
        d8Path: '/sdk/d8',
        zipalignPath: '/sdk/zipalign',
        apksignerPath: '/sdk/apksigner',
        androidJarPath: '/sdk/android.jar',
      },
    });

    expect(built).toHaveLength(1);
    expect(built[0].groundTruthBehaviorOutput).toBe('result=42\n');
    expect(executedCmds).toEqual([
      'aapt2:compile',
      'aapt2:link',
      'javac:-source',
      'd8:--lib',
      'zipalign:-f',
      'keytool:-genkeypair',
      'apksigner:sign',
      'java:-cp',
    ]);
    expect(received).toHaveLength(1);
    expect(received[0].label).toBe('corpus:built');
    const payload = JSON.parse(received[0].text);
    expect(payload.count).toBe(1);
    expect(payload.apks[0].id).toBe('01-demo');
  });
});
