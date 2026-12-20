import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner } from '../../src/core/benchmark/apk-builder.js';
import {
  buildApktoolArgs,
  buildJadxArgs,
  decompileAndMergeApk,
} from '../../src/core/pipeline/decompiler.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('DecompilerEngine unit tests', () => {
  it('builds deterministic JADX and Apktool CLI arguments', () => {
    const jadxArgs = buildJadxArgs('/in/app.apk', '/tmp/jadx', { jadxDeobf: true, threads: 4 });
    expect(jadxArgs).toEqual([
      '-d',
      '/tmp/jadx',
      '--show-bad-code',
      '--respect-bytecode-access-modifiers',
      '--deobf-res-name-source',
      'auto',
      '-j',
      '4',
      '--deobf',
      '/in/app.apk',
    ]);

    expect(buildApktoolArgs('/tools/apktool.jar', '/in/app.apk', '/tmp/apktool')).toEqual([
      '-jar',
      '/tools/apktool.jar',
      'd',
      '-f',
      '-o',
      '/tmp/apktool',
      '-s',
      '/in/app.apk',
    ]);

    expect(
      buildApktoolArgs('/tools/apktool.jar', '/in/app.apk', '/tmp/apktool', { includeSmali: true })
    ).not.toContain('-s');
  });

  it('merges JADX Java sources with Apktool resources and relocates public.xml', async () => {
    const outDir = await makeTempDir('autoreverse-decompile-');

    const mockRunner: CommandRunner = async (cmd, args) => {
      if (cmd.includes('jadx')) {
        const dIdx = args.indexOf('-d');
        const jadxOut = args[dIdx + 1];
        await fs.mkdir(path.join(jadxOut, 'sources', 'com', 'demo'), { recursive: true });
        await fs.writeFile(
          path.join(jadxOut, 'sources', 'com', 'demo', 'Main.java'),
          'package com.demo; public class Main {}'
        );
        return { stdout: 'INFO - done\n', stderr: '' };
      }
      if (args.includes('d')) {
        const oIdx = args.indexOf('-o');
        const apktoolOut = args[oIdx + 1];
        await fs.mkdir(path.join(apktoolOut, 'res', 'values'), { recursive: true });
        await fs.mkdir(path.join(apktoolOut, 'assets'), { recursive: true });
        await fs.mkdir(path.join(apktoolOut, 'lib', 'x86_64'), { recursive: true });
        await fs.writeFile(path.join(apktoolOut, 'AndroidManifest.xml'), '<manifest package="com.demo"/>');
        await fs.writeFile(path.join(apktoolOut, 'res', 'values', 'strings.xml'), '<resources/>');
        await fs.writeFile(
          path.join(apktoolOut, 'res', 'values', 'public.xml'),
          '<resources><public type="string" name="app_name" id="0x7f010000" /></resources>'
        );
        await fs.writeFile(path.join(apktoolOut, 'assets', 'data.json'), '{}');
        await fs.writeFile(path.join(apktoolOut, 'lib', 'x86_64', 'libdemo.so'), 'ELF');
        return { stdout: 'I: Done\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    const res = await decompileAndMergeApk({
      apkPath: '/fake/app.apk',
      outputDir: outDir,
      jadxPath: '/tools/jadx',
      apktoolJarPath: '/tools/apktool.jar',
      javaPath: '/usr/bin/java',
      runner: mockRunner,
    });

    expect(res.usedApktoolResources).toBe(true);
    expect(res.javaFilesCount).toBe(1);
    expect(res.resourceFilesCount).toBe(1); // public.xml relocated out of res/!
    expect(fsSync.existsSync(path.join(outDir, 'app/src/main/res/values/public.xml'))).toBe(false);
    expect(res.publicXmlPath).toBe(path.join(outDir, '.autoreverse/public.xml'));
    expect(fsSync.existsSync(res.publicXmlPath!)).toBe(true);
    expect(fsSync.existsSync(path.join(outDir, 'app/src/main/assets/data.json'))).toBe(true);
    expect(fsSync.existsSync(path.join(outDir, 'app/src/main/jniLibs/x86_64/libdemo.so'))).toBe(true);
  });

  it('automatically retries JADX in low-memory mode (--no-res, -j 1, higher heap) on Java heap OOM', async () => {
    const outDir = await makeTempDir('autoreverse-decompile-oom-');
    const jadxInvocations: Array<{ args: string[]; opts: string }> = [];

    const mockRunner: CommandRunner = async (cmd, args, opts) => {
      if (cmd.includes('jadx')) {
        jadxInvocations.push({ args, opts: opts?.env?.JAVA_OPTS ?? '' });
        if (jadxInvocations.length === 1) {
          // Simulate a long stack trace where OutOfMemoryError is only seen on streamed stdout/stderr
          // while err.message itself only has the tail frame!
          opts?.onStderrLine?.('java.lang.OutOfMemoryError: Java heap space');
          const truncatedErr = new Error(
            'Command failed (1): jadx ...\n\tat jadx.core.dex.visitors.usage.UsageInfoVisitor.init(UsageInfoVisitor.java:65)'
          ) as Error & { stderr?: string };
          truncatedErr.stderr = 'java.lang.OutOfMemoryError: Java heap space\n\tat jadx.core...';
          throw truncatedErr;
        }
        const dIdx = args.indexOf('-d');
        const jadxOut = args[dIdx + 1];
        await fs.mkdir(path.join(jadxOut, 'sources', 'com', 'big'), { recursive: true });
        await fs.writeFile(path.join(jadxOut, 'sources', 'com', 'big', 'App.java'), 'package com.big; class App {}');
        return { stdout: 'INFO - done\n', stderr: '' };
      }
      const oIdx = args.indexOf('-o');
      const apktoolOut = args[oIdx + 1];
      await fs.mkdir(path.join(apktoolOut, 'res', 'values'), { recursive: true });
      await fs.writeFile(path.join(apktoolOut, 'AndroidManifest.xml'), '<manifest package="com.big"/>');
      return { stdout: 'I: Done\n', stderr: '' };
    };

    const res = await decompileAndMergeApk({
      apkPath: '/fake/huge.apk',
      outputDir: outDir,
      jadxPath: '/tools/jadx',
      apktoolJarPath: '/tools/apktool.jar',
      javaPath: '/usr/bin/java',
      maxHeapMb: 2514,
      threads: 3,
      runner: mockRunner,
    });

    expect(jadxInvocations).toHaveLength(2);
    expect(jadxInvocations[0].args).not.toContain('--no-res');
    expect(jadxInvocations[1].args).toContain('--no-res');
    expect(jadxInvocations[1].args).toContain('-j');
    expect(jadxInvocations[1].args[jadxInvocations[1].args.indexOf('-j') + 1]).toBe('1');
    const initialXmx = Number(jadxInvocations[0].opts.match(/-Xmx(\d+)m/)?.[1] ?? 0);
    const retryXmx = Number(jadxInvocations[1].opts.match(/-Xmx(\d+)m/)?.[1] ?? 0);
    expect(initialXmx).toBe(2514);
    expect(retryXmx).toBeGreaterThan(initialXmx);
    expect(retryXmx).toBeGreaterThanOrEqual(2560);
    expect(retryXmx).toBeLessThanOrEqual(6144);
    expect(res.javaFilesCount).toBe(1);
  });
});
