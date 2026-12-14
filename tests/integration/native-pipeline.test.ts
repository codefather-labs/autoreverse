import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner } from '../../src/core/benchmark/apk-builder.js';
import { runNativeAnalysisAndDecompile } from '../../src/core/native/ghidra-runner.js';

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

describe('Native pipeline integration (mocked Ghidra + ELF tools + callback)', () => {
  it('analyzes .so, invokes mocked Ghidra headless, generates CMakeLists, cleans temp project, and emits pipeline:native', async () => {
    const dir = await makeTempDir('autoreverse-native-int-');
    const jniDir = path.join(dir, 'jniLibs', 'x86_64');
    const outDir = path.join(dir, 'out');
    await fs.mkdir(jniDir, { recursive: true });
    await fs.writeFile(path.join(jniDir, 'libnativecalc.so'), Buffer.from('\x7fELF...native_marker...'));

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

    let ghidraTempProjDir = '';
    const mockRunner: CommandRunner = async (cmd, args) => {
      if (cmd.includes('readelf') && args[0] === '-h') {
        return { stdout: '  Class: ELF64\n  Machine: Advanced Micro Devices X86-64\n', stderr: '' };
      }
      if (cmd.includes('readelf') && args[0] === '-d') {
        return { stdout: ' 0x1 (NEEDED) Shared library: [libc.so.6]\n', stderr: '' };
      }
      if (cmd.includes('nm')) {
        return {
          stdout:
            '00001120 T Java_com_autoreverse_nativejni_NativeBridge_computeChecksum\n' +
            '00001190 T Java_com_autoreverse_nativejni_NativeBridge_transformValue\n',
          stderr: '',
        };
      }
      if (cmd.includes('analyzeHeadless')) {
        ghidraTempProjDir = args[0];
        const postIdx = args.indexOf('-postScript');
        const outCPath = args[postIdx + 2];
        const outJsonPath = args[postIdx + 3];
        await fs.writeFile(
          outCPath,
          '/* mock decompiled C */\nint Java_com_autoreverse_nativejni_NativeBridge_computeChecksum(void) { return 42; }\n'
        );
        await fs.writeFile(
          outJsonPath,
          JSON.stringify({
            libraryName: 'libnativecalc.so',
            language: 'x86:LE:64:default',
            functionCount: 2,
            functions: [
              {
                name: 'Java_com_autoreverse_nativejni_NativeBridge_computeChecksum',
                address: '00101120',
                isJni: true,
                isExported: true,
                signature: 'int Java_com_autoreverse_nativejni_NativeBridge_computeChecksum()',
              },
              {
                name: 'Java_com_autoreverse_nativejni_NativeBridge_transformValue',
                address: '00101190',
                isJni: true,
                isExported: true,
                signature: 'int Java_com_autoreverse_nativejni_NativeBridge_transformValue()',
              },
            ],
          })
        );
        return { stdout: 'Exported 2 functions\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    const result = await runNativeAnalysisAndDecompile({
      jniLibsDir: path.join(dir, 'jniLibs'),
      outputDir: outDir,
      ghidraHeadlessPath: '/mock/analyzeHeadless',
      callbackUrl: `http://127.0.0.1:${addr.port}/cb`,
      runner: mockRunner,
    });

    expect(result.libraries).toHaveLength(1);
    expect(result.totalJniFunctions).toBe(2);
    expect(result.totalDecompiledFunctions).toBe(2);
    expect(result.libraries[0].ghidraUsed).toBe(true);
    expect(result.cmakePath).toBe(path.join(outDir, 'app/src/main/cpp/CMakeLists.txt'));
    expect(fsSync.existsSync(result.cmakePath!)).toBe(true);
    // Temp Ghidra project dir was cleaned up in finally
    expect(ghidraTempProjDir).not.toBe('');
    expect(fsSync.existsSync(ghidraTempProjDir)).toBe(false);

    expect(received).toHaveLength(1);
    expect(received[0].label).toBe('pipeline:native');
    const cbData = JSON.parse(received[0].text);
    expect(cbData.totalJniFunctions).toBe(2);
    expect(cbData.ghidraDecompiledCount).toBe(1);
  });
});
