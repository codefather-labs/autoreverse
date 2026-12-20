import fs from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('CI & tag-triggered Linux Release workflow contract', () => {
  const repoRoot = path.resolve(process.cwd());

  it('configures electron-builder Linux targets and extraResources in package.json', async () => {
    const pkg = JSON.parse(await fs.readFile(path.join(repoRoot, 'package.json'), 'utf8')) as {
      license?: string;
      scripts?: Record<string, string>;
      devDependencies?: Record<string, string>;
      build?: {
        appId?: string;
        productName?: string;
        extraResources?: Array<{ from: string; to: string }>;
        linux?: {
          icon?: string;
          target?: Array<{ target: string; arch?: string[] }>;
        };
      };
    };

    expect(pkg.license).toBe('MIT');
    expect(pkg.devDependencies?.['electron-builder']).toBeTruthy();
    expect(pkg.scripts?.['package:linux']).toContain('electron-builder');
    expect(pkg.build?.appId).toBe('dev.codefather.autoreverse');
    expect(pkg.build?.productName).toBe('AutoReverse');
    expect(pkg.build?.linux?.icon).toBe('assets/autoreverse-icon.png');
    const targets = pkg.build?.linux?.target?.map((t) => t.target) ?? [];
    expect(targets).toEqual(expect.arrayContaining(['AppImage', 'deb', 'tar.gz']));
    expect(
      pkg.build?.extraResources?.some((r) => r.from === 'scripts/ghidra')
    ).toBe(true);
  });

  it('ships valid GitHub Actions CI and v*.*.* tag-triggered Release workflows on Node 22', async () => {
    const ciYml = await fs.readFile(path.join(repoRoot, '.github/workflows/ci.yml'), 'utf8');
    const releaseYml = await fs.readFile(
      path.join(repoRoot, '.github/workflows/release.yml'),
      'utf8'
    );

    expect(ciYml).toContain('ubuntu-latest');
    expect(ciYml).toContain('windows-latest');
    expect(ciYml).toContain('node-version: "22"');
    expect(ciYml).toContain('npm run typecheck');
    expect(ciYml).toContain('npm test');
    expect(ciYml).toContain('npm run build');

    expect(releaseYml).toContain('"v*.*.*"');
    expect(releaseYml).toContain('contents: write');
    expect(releaseYml).toContain('node-version: "22"');
    expect(releaseYml).toContain('npm run package:linux');
    expect(releaseYml).toContain('npm run package:win');
    expect(releaseYml).toContain('windows-latest');
    expect(releaseYml).toContain('autoreverse-cli.cmd');
    expect(releaseYml).toContain('SHA256SUMS.txt');
    expect(releaseYml).toContain('softprops/action-gh-release@v2');
  });
});
