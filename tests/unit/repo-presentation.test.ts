import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

describe('Repository presentation & community hygiene', () => {
  const repoRoot = path.resolve(process.cwd());

  it('includes MIT LICENSE, CHANGELOG, CONTRIBUTING, SECURITY, and GitHub templates', () => {
    const requiredFiles = [
      'LICENSE',
      'CHANGELOG.md',
      'CONTRIBUTING.md',
      'SECURITY.md',
      'README.md',
      '.github/ISSUE_TEMPLATE/bug_report.yml',
      '.github/ISSUE_TEMPLATE/feature_request.yml',
      '.github/PULL_REQUEST_TEMPLATE.md',
    ];
    for (const rel of requiredFiles) {
      expect(fsSync.existsSync(path.join(repoRoot, rel)), `Missing ${rel}`).toBe(true);
    }

    const license = fsSync.readFileSync(path.join(repoRoot, 'LICENSE'), 'utf8');
    expect(license).toContain('MIT License');
  });

  it('ships valid PNG visual assets (hero banner, 1280x640 social preview, app icon)', async () => {
    const assets = [
      'assets/hero-banner.png',
      'assets/social-preview.png',
      'assets/autoreverse-icon.png',
    ];
    for (const rel of assets) {
      const full = path.join(repoRoot, rel);
      expect(fsSync.existsSync(full), `Missing asset ${rel}`).toBe(true);
      const buf = await fs.readFile(full);
      expect(buf.subarray(0, 8).equals(PNG_MAGIC), `${rel} is not a valid PNG`).toBe(true);
    }

    // Verify social-preview.png exact 1280x640 dimensions from PNG IHDR chunk
    const socialBuf = await fs.readFile(path.join(repoRoot, 'assets/social-preview.png'));
    const width = socialBuf.readUInt32BE(16);
    const height = socialBuf.readUInt32BE(20);
    expect(width).toBe(1280);
    expect(height).toBe(640);
  });

  it('has zero broken local markdown or HTML image/file links in README.md', async () => {
    const readme = await fs.readFile(path.join(repoRoot, 'README.md'), 'utf8');
    const localTargets = new Set<string>();

    // Markdown links/images: [text](target)
    for (const m of readme.matchAll(/\[[^\]]*\]\(([^)#\s]+)(?:#[^)\s]*)?\)/g)) {
      const target = m[1];
      if (!/^https?:\/\//i.test(target) && !/^mailto:/i.test(target)) {
        localTargets.add(target);
      }
    }
    // HTML img src="..."
    for (const m of readme.matchAll(/<img[^>]+src="([^"]+)"/g)) {
      const target = m[1];
      if (!/^https?:\/\//i.test(target)) {
        localTargets.add(target);
      }
    }

    expect(localTargets.size).toBeGreaterThan(0);
    for (const rel of localTargets) {
      expect(
        fsSync.existsSync(path.join(repoRoot, rel)),
        `Broken local link in README.md: ${rel}`
      ).toBe(true);
    }
    expect(readme).toContain('assets/hero-banner.png');
    expect(readme).toContain('```mermaid');
  });
});
