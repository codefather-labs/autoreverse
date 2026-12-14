import path from 'node:path';
import { buildTestCorpus } from '../src/core/benchmark/apk-builder.js';
import { inspectApk } from '../src/core/apk/inspector.js';
import { ToolManager } from '../src/core/tools/tool-manager.js';

async function main() {
  const repoRoot = path.resolve(process.cwd());
  const corpusRoot = path.join(repoRoot, 'test-corpus');
  const distDir = path.join(corpusRoot, 'dist');

  const tm = new ToolManager();
  const sdk = await tm.detectAndroidSdk();

  console.log('Building AutoReverse test APK corpus...');
  const built = await buildTestCorpus({ corpusRoot, distDir });

  for (const item of built) {
    const inspection = await inspectApk(item.apkPath, { aapt2Path: sdk.aapt2Path });
    console.log(
      `[OK] ${item.meta.id}: ${path.basename(item.apkPath)} (${inspection.apkSizeBytes} bytes, dex=${inspection.dexFiles.length}, native=${inspection.nativeLibs.length}, pkg=${inspection.badging?.packageName ?? item.meta.packageName})`
    );
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
