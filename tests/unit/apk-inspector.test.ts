import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { afterEach, describe, expect, it } from 'vitest';
import {
  inspectApk,
  parseAapt2Badging,
  parseMetaInfVersionEntry,
} from '../../src/core/apk/inspector.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('ApkInspector', () => {
  it('parses META-INF/*.version entries accurately', () => {
    expect(
      parseMetaInfVersionEntry('META-INF/androidx.core_core.version', '1.13.1\n')
    ).toEqual({
      groupId: 'androidx.core',
      artifactId: 'core',
      version: '1.13.1',
      sourceFile: 'META-INF/androidx.core_core.version',
    });

    expect(
      parseMetaInfVersionEntry('META-INF/kotlin-stdlib.version', '2.0.20')
    ).toEqual({
      groupId: 'org.jetbrains.kotlin',
      artifactId: 'kotlin-stdlib',
      version: '2.0.20',
      sourceFile: 'META-INF/kotlin-stdlib.version',
    });

    expect(parseMetaInfVersionEntry('META-INF/empty.version', '   ')).toBeNull();
  });

  it('parses aapt2 dump badging output', () => {
    const sample = [
      "package: name='com.example.calc' versionCode='7' versionName='1.2.3' compileSdkVersion='36'",
      "sdkVersion:'24'",
      "targetSdkVersion:'35'",
      "uses-permission: name='android.permission.INTERNET'",
      "uses-permission: name='android.permission.VIBRATE'",
      "application-label:'Hello Calc'",
      "launchable-activity: name='com.example.calc.MainActivity' label='Hello Calc'",
    ].join('\n');

    expect(parseAapt2Badging(sample)).toEqual({
      packageName: 'com.example.calc',
      versionCode: '7',
      versionName: '1.2.3',
      compileSdkVersion: '36',
      minSdkVersion: '24',
      targetSdkVersion: '35',
      applicationLabel: 'Hello Calc',
      launchableActivity: 'com.example.calc.MainActivity',
      permissions: ['android.permission.INTERNET', 'android.permission.VIBRATE'],
    });
  });

  it('inspects APK ZIP inventory, ABIs, DEX files, assets, Kotlin hints, and META-INF versions', async () => {
    const dir = await makeTempDir('autoreverse-apk-');
    const apkPath = path.join(dir, 'fixture.apk');

    const zip = new AdmZip();
    zip.addFile('AndroidManifest.xml', Buffer.from('<manifest/>'));
    zip.addFile('resources.arsc', Buffer.from([0x02, 0x00, 0x0c, 0x00]));
    zip.addFile('classes.dex', Buffer.from('dex\n035\0'));
    zip.addFile('classes2.dex', Buffer.from('dex\n035\0'));
    zip.addFile('lib/arm64-v8a/libnativecalc.so', Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
    zip.addFile('lib/x86_64/libnativecalc.so', Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
    zip.addFile('assets/seed.json', Buffer.from('{"ok":true}'));
    zip.addFile('res/layout/activity_main.xml', Buffer.from('<LinearLayout/>'));
    zip.addFile('META-INF/androidx.appcompat_appcompat.version', Buffer.from('1.7.0\n'));
    zip.addFile('META-INF/app.kotlin_module', Buffer.from('km'));
    zip.addFile('META-INF/CERT.RSA', Buffer.from('sig'));
    zip.writeZip(apkPath);

    const report = await inspectApk(apkPath);

    expect(report.fileName).toBe('fixture.apk');
    expect(report.hasAndroidManifest).toBe(true);
    expect(report.hasResourcesArsc).toBe(true);
    expect(report.dexFiles).toEqual(['classes.dex', 'classes2.dex']);
    expect(report.isMultiDex).toBe(true);
    expect(report.hasNativeLibs).toBe(true);
    expect(report.abis).toEqual(['arm64-v8a', 'x86_64']);
    expect(report.nativeLibs).toHaveLength(2);
    expect(report.assets).toEqual(['seed.json']);
    expect(report.resourceFilesCount).toBe(1);
    expect(report.signingFiles).toEqual(['META-INF/CERT.RSA']);
    expect(report.hasKotlinHints).toBe(true);
    expect(report.kotlinModules).toEqual(['META-INF/app.kotlin_module']);
    expect(report.detectedLibraries).toEqual([
      {
        groupId: 'androidx.appcompat',
        artifactId: 'appcompat',
        version: '1.7.0',
        sourceFile: 'META-INF/androidx.appcompat_appcompat.version',
      },
    ]);
    expect(report.sha256).toMatch(/^[a-f0-9]{64}$/);
  });
});
