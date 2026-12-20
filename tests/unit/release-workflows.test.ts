import fs from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('CI & tag-triggered Tri-OS Release workflow contract', () => {
  const repoRoot = path.resolve(process.cwd());

  it('configures electron-builder Linux, Windows, and macOS targets and extraResources in package.json', async () => {
    const pkg = JSON.parse(await fs.readFile(path.join(repoRoot, 'package.json'), 'utf8')) as {
      license?: string;
      scripts?: Record<string, string>;
      devDependencies?: Record<string, string>;
      build?: {
        appId?: string;
        productName?: string;
        afterPack?: string;
        extraResources?: Array<{ from: string; to: string }>;
        linux?: {
          icon?: string;
          target?: Array<{ target: string; arch?: string[] }>;
        };
        mac?: {
          icon?: string;
          extraFiles?: Array<{ from: string; to: string }>;
          target?: Array<{ target: string; arch?: string[] }>;
        };
      };
    };

    expect(pkg.license).toBe('MIT');
    expect(pkg.devDependencies?.['electron-builder']).toBeTruthy();
    expect(pkg.scripts?.['package:linux']).toContain('electron-builder');
    expect(pkg.scripts?.['package:mac']).toContain('electron-builder');
    expect(pkg.build?.appId).toBe('dev.codefather.autoreverse');
    expect(pkg.build?.productName).toBe('AutoReverse');
    expect(pkg.build?.afterPack).toBe('scripts/mac/after-pack.cjs');
    expect(pkg.build?.linux?.icon).toBe('assets/autoreverse-icon.png');
    expect(pkg.build?.mac?.icon).toBe('assets/autoreverse-icon.icns');
    expect(
      pkg.build?.mac?.extraFiles?.some((f) => f.from === 'scripts/mac/autoreverse-cli.sh')
    ).toBe(true);
    const targets = pkg.build?.linux?.target?.map((t) => t.target) ?? [];
    expect(targets).toEqual(expect.arrayContaining(['AppImage', 'deb', 'tar.gz']));
    const macTargets = pkg.build?.mac?.target?.map((t) => t.target) ?? [];
    expect(macTargets).toEqual(expect.arrayContaining(['dmg', 'zip']));
    expect(
      pkg.build?.extraResources?.some((r) => r.from === 'scripts/ghidra')
    ).toBe(true);
  });

  it('ships valid GitHub Actions tri-OS CI and v*.*.* tag-triggered Release workflows on Node 22', async () => {
    const ciYml = await fs.readFile(path.join(repoRoot, '.github/workflows/ci.yml'), 'utf8');
    const releaseYml = await fs.readFile(
      path.join(repoRoot, '.github/workflows/release.yml'),
      'utf8'
    );

    expect(ciYml).toContain('ubuntu-latest');
    expect(ciYml).toContain('windows-latest');
    expect(ciYml).toContain('macos-latest');
    expect(ciYml).toContain('node-version: "22"');
    expect(ciYml).toContain('npm run typecheck');
    expect(ciYml).toContain('npm test');
    expect(ciYml).toContain('npm run build');

    expect(releaseYml).toContain('"v*.*.*"');
    expect(releaseYml).toContain('contents: write');
    expect(releaseYml).toContain('node-version: "22"');
    expect(releaseYml).toContain('npm run package:linux');
    expect(releaseYml).toContain('npm run package:win');
    expect(releaseYml).toContain('npm run package:mac');
    expect(releaseYml).toContain('windows-latest');
    expect(releaseYml).toContain('macos-latest');
    expect(releaseYml).toContain('build-macos');
    expect(releaseYml).toContain('release-macos');
    expect(releaseYml).toContain('autoreverse-cli.cmd');
    expect(releaseYml).toContain('AutoReverse.app/Contents/Resources/autoreverse-cli.sh');
    expect(releaseYml).toContain('codesign --verify --deep --strict');
    expect(releaseYml).toContain('release-assets/*.dmg');
    expect(releaseYml).toContain('SHA256SUMS.txt');
    expect(releaseYml).toContain('softprops/action-gh-release@v2');
  });
});
