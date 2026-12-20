import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { afterEach, describe, expect, it } from 'vitest';
import { inspectApk } from '../../src/core/apk/inspector.js';
import { ToolManager } from '../../src/core/tools/tool-manager.js';

const tempDirs: string[] = [];
const servers: http.Server[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function startServer(
  handler: http.RequestListener
): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Unexpected server address');
  return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (s) => new Promise<void>((resolve) => s.close(() => resolve()))
    )
  );
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('ToolManager download & ApkInspector callback integration (mocked)', () => {
  it('downloads, extracts, caches JADX + Apktool and emits planned callbacks in sequence', async () => {
    const toolsDir = await makeTempDir('autoreverse-tools-');
    const apkDir = await makeTempDir('autoreverse-apk-int-');

    const fakeJadxZip = new AdmZip();
    fakeJadxZip.addFile('bin/jadx', Buffer.from('#!/bin/sh\necho "1.5.7-mock"\n'));
    fakeJadxZip.addFile('bin/jadx.bat', Buffer.from('@echo off\r\necho 1.5.7-mock\r\n'));
    const jadxZipBuf = fakeJadxZip.toBuffer();

    const fakeApktoolJar = new AdmZip();
    fakeApktoolJar.addFile('META-INF/MANIFEST.MF', Buffer.from('Manifest-Version: 1.0\n'));
    const apktoolJarBuf = fakeApktoolJar.toBuffer();

    let jadxHits = 0;
    let apktoolHits = 0;
    const receivedCallbacks: Array<{ uuid: string; type: string; label: string; text: string }> = [];

    const { baseUrl } = await startServer((req, res) => {
      if (req.url === '/jadx.zip') {
        jadxHits++;
        res.writeHead(200, { 'Content-Type': 'application/zip' });
        res.end(jadxZipBuf);
        return;
      }
      if (req.url === '/apktool.jar') {
        apktoolHits++;
        res.writeHead(200, { 'Content-Type': 'application/java-archive' });
        res.end(apktoolJarBuf);
        return;
      }
      if (req.url === '/callback' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(Buffer.from(c)));
        req.on('end', () => {
          receivedCallbacks.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const callbackUrl = `${baseUrl}/callback`;
    const manager = new ToolManager({
      toolsDir,
      jadxVersion: '1.5.7',
      jadxUrl: `${baseUrl}/jadx.zip`,
      apktoolVersion: '3.0.3',
      apktoolUrl: `${baseUrl}/apktool.jar`,
      callbackUrl,
    });

    const first = await manager.ensureManagedTools();
    expect(first.jadx.available).toBe(true);
    expect(first.jadx.version).toBe('1.5.7-mock');
    expect(first.jadx.source).toBe('managed');
    expect(first.apktool.available).toBe(true);
    expect(first.apktool.source).toBe('managed');
    expect(jadxHits).toBe(1);
    expect(apktoolHits).toBe(1);

    // Second call uses local cache without hitting HTTP server again
    const second = await manager.ensureManagedTools();
    expect(second.jadx.available).toBe(true);
    expect(jadxHits).toBe(1);
    expect(apktoolHits).toBe(1);

    // Inspect fixture APK and verify pipeline:inspect callback fires
    const fixtureApk = path.join(apkDir, 'sample.apk');
    const apkZip = new AdmZip();
    apkZip.addFile('AndroidManifest.xml', Buffer.from('<manifest/>'));
    apkZip.addFile('classes.dex', Buffer.from('dex\n035\0'));
    apkZip.writeZip(fixtureApk);

    const inspection = await inspectApk(fixtureApk, { callbackUrl });
    expect(inspection.hasAndroidManifest).toBe(true);

    const labels = receivedCallbacks.map((c) => c.label);
    expect(labels).toEqual(['pipeline:tools_ready', 'pipeline:tools_ready', 'pipeline:inspect']);
    for (const cb of receivedCallbacks) {
      expect(cb.type).toBe('notification');
      expect(cb.uuid).toMatch(/^[0-9a-f-]{36}$/);
    }
  });
});
