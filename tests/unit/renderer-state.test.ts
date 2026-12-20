import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildWorkspaceTree,
  categorizeWorkspaceFile,
  detectEditorLanguage,
  loadWorkspaceMetadata,
  readWorkspaceFile,
  searchWorkspaceText,
} from '../../src/core/workspace/project-explorer.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('Workspace explorer & renderer data unit tests', () => {
  it('categorizes files and maps Monaco editor languages accurately', () => {
    expect(categorizeWorkspaceFile('app/src/main/java/com/demo/Main.java')).toBe('java');
    expect(categorizeWorkspaceFile('app/src/main/cpp/libnativecalc.c')).toBe('native-c');
    expect(categorizeWorkspaceFile('app/src/main/AndroidManifest.xml')).toBe('manifest-gradle');
    expect(categorizeWorkspaceFile('app/src/main/res/layout/activity_main.xml')).toBe('resources');
    expect(categorizeWorkspaceFile('app/src/main/assets/seed.json')).toBe('assets');

    expect(detectEditorLanguage('Main.java')).toBe('java');
    expect(detectEditorLanguage('libnativecalc.c')).toBe('c');
    expect(detectEditorLanguage('activity_main.xml')).toBe('xml');
    expect(detectEditorLanguage('app/build.gradle')).toBe('groovy');
    expect(detectEditorLanguage('src/electron/main.js')).toBe('javascript');
    expect(detectEditorLanguage('src/electron/preload.ts')).toBe('typescript');
    expect(detectEditorLanguage('src/dotnet/Program.cs')).toBe('csharp');
    expect(detectEditorLanguage('metadata/Info.plist')).toBe('xml');
  });

  it('builds workspace tree, searches text, reads files safely, and blocks path traversal', async () => {
    const dir = await makeTempDir('autoreverse-ws-');
    await fs.mkdir(path.join(dir, 'app/src/main/java/com/demo'), { recursive: true });
    await fs.mkdir(path.join(dir, 'app/src/main/cpp'), { recursive: true });
    await fs.mkdir(path.join(dir, '.autoreverse'), { recursive: true });
    await fs.writeFile(
      path.join(dir, 'app/src/main/java/com/demo/Calc.java'),
      'package com.demo;\npublic class Calc { int magicNumber = 42; }\n'
    );
    await fs.writeFile(
      path.join(dir, 'app/src/main/cpp/libcalc.c'),
      'int compute_magic(void) { return 42; }\n'
    );
    await fs.writeFile(path.join(dir, '.autoreverse/internal.json'), '{"secret":true}');

    const tree = await buildWorkspaceTree(dir);
    expect(tree.some((n) => n.name === '.autoreverse')).toBe(false);
    expect(tree[0].name).toBe('app');

    const file = await readWorkspaceFile(dir, 'app/src/main/java/com/demo/Calc.java');
    expect(file.language).toBe('java');
    expect(file.content).toContain('magicNumber = 42');

    await expect(readWorkspaceFile(dir, '../../etc/passwd')).rejects.toThrow(/Path traversal/);

    const hits = await searchWorkspaceText(dir, 'magic');
    expect(hits).toHaveLength(2);
    expect(hits.map((h) => h.relativePath).sort()).toEqual([
      'app/src/main/cpp/libcalc.c',
      'app/src/main/java/com/demo/Calc.java',
    ]);

    // Verify loadWorkspaceMetadata exposes desktopReport and symbolTableSummary when present
    await fs.writeFile(
      path.join(dir, '.autoreverse/desktop-report.json'),
      JSON.stringify({ platform: 'windows', format: 'pe-exe', displayName: 'demo.exe' })
    );
    await fs.writeFile(
      path.join(dir, '.autoreverse/symbol-table.json'),
      JSON.stringify({ languages: ['c'], filesParsed: 3, stats: { totalSymbols: 42, functions: 10, variables: 30, types: 2, imports: 0, callEdges: 14 } })
    );
    const meta = await loadWorkspaceMetadata(dir);
    expect((meta.desktopReport as { platform: string })?.platform).toBe('windows');
    expect((meta.symbolTableSummary as { stats: { totalSymbols: number } })?.stats.totalSymbols).toBe(42);
  });
});
