import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('Electron Desktop integration hygiene', () => {
  it('enforces contextIsolation, disables nodeIntegration, and delegates to src/core/', async () => {
    const repoRoot = path.resolve(process.cwd());
    const mainSrc = await fs.readFile(path.join(repoRoot, 'src/electron/main.ts'), 'utf8');
    const preloadSrc = await fs.readFile(path.join(repoRoot, 'src/electron/preload.ts'), 'utf8');

    expect(mainSrc).toContain('contextIsolation: true');
    expect(mainSrc).toContain('nodeIntegration: false');
    expect(mainSrc).toContain("from '../core/pipeline/orchestrator'");
    expect(mainSrc).toContain("from '../core/benchmark/fidelity'");
    expect(mainSrc).toContain("from '../core/ai/deobfuscator'");
    expect(mainSrc).toContain("from '../core/workspace/project-manager'");
    expect(preloadSrc).toContain("contextBridge.exposeInMainWorld('autoReverse'");
    // Sandboxed preload must not import local relative modules at runtime
    expect(preloadSrc).not.toMatch(/import\s+.*from\s+['"]\.\//);
    expect(fsSync.existsSync(path.join(repoRoot, 'scripts/install-desktop.sh'))).toBe(true);
  });
});
