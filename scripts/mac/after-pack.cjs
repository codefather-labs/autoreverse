const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

/**
 * electron-builder afterPack hook:
 * Re-seals unsigned macOS .app bundles with a clean ad-hoc signature (`codesign --force --deep --sign -`)
 * and verifies with `codesign --verify --deep --strict --verbose=2` so macOS Sequoia / Apple Silicon
 * never rejects the bundle for carrying a broken upstream Electron signature seal.
 */
module.exports = async function afterPack(context) {
  if (!context || context.electronPlatformName !== 'darwin') {
    return;
  }
  if (process.env.CSC_LINK) {
    console.log('[afterPack] CSC_LINK detected; leaving signing to Apple Developer ID.');
    return;
  }

  const productFilename = context.packager?.appInfo?.productFilename || 'AutoReverse';
  const appPath = path.join(context.appOutDir, `${productFilename}.app`);
  if (!fs.existsSync(appPath)) {
    throw new Error(`[afterPack] Expected macOS app bundle not found: ${appPath}`);
  }

  const cliScript = path.join(appPath, 'Contents', 'Resources', 'autoreverse-cli.sh');
  if (fs.existsSync(cliScript)) {
    fs.chmodSync(cliScript, 0o755);
  }

  try {
    execFileSync('xattr', ['-cr', appPath], { stdio: 'inherit' });
  } catch {
    // Best-effort xattr cleanup before signing
  }

  console.log(`[afterPack] Ad-hoc signing macOS bundle: ${appPath}`);
  execFileSync('codesign', ['--force', '--deep', '--sign', '-', appPath], { stdio: 'inherit' });

  console.log(`[afterPack] Strictly verifying macOS code signature: ${appPath}`);
  execFileSync('codesign', ['--verify', '--deep', '--strict', '--verbose=2', appPath], {
    stdio: 'inherit',
  });
};
