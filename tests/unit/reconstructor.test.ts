import { describe, expect, it } from 'vitest';
import {
  cleanJadxJavaSource,
  generateBuildGradle,
  inspectKotlinMetadata,
  normalizeManifestForRebuild,
  parseManifestSummary,
  parsePublicXml,
  resolveResourceIdsInJava,
} from '../../src/core/pipeline/reconstructor.js';

describe('SourceReconstructor unit tests', () => {
  it('parses public.xml and resolves hex and decimal resource literals to R.<type>.<name>', () => {
    const publicXml = `<?xml version="1.0" encoding="utf-8"?>
<resources>
  <public type="layout" name="activity_main" id="0x7f010000" />
  <public type="id" name="tv_result" id="0x7f020001" />
  <public type="string" name="app_name" id="0x7f030000" />
</resources>`;

    const map = parsePublicXml(publicXml);
    expect(map.size).toBe(3);

    const rawJava = `package com.demo.ui;

import android.app.Activity;

public class MainActivity extends Activity {
    protected void onCreate() {
        setContentView(0x7f010000);
        findViewById(2130837505);
        getString(0x7f030000);
    }
}
`;

    const { source, replacements } = resolveResourceIdsInJava(rawJava, 'com.demo', map);
    expect(replacements).toBe(3);
    expect(source).toContain('import com.demo.R;');
    expect(source).toContain('setContentView(R.layout.activity_main);');
    expect(source).toContain('findViewById(R.id.tv_result);');
    expect(source).toContain('getString(R.string.app_name);');
  });

  it('strips JADX boilerplate comments cleanly', () => {
    const messy = `package com.demo;
/* loaded from: classes.dex */
/* compiled from: Calc.java */
public class Calc {
    /* JADX INFO: Access modifiers changed from: package-private */
    public int add(int a, int b) {
        double d = a;
        Double.isNaN(d);
        return a + b; /* JADX WARN: removed duplicated region */
    }
}
`;
    const cleaned = cleanJadxJavaSource(messy);
    expect(cleaned).not.toContain('loaded from:');
    expect(cleaned).not.toContain('compiled from:');
    expect(cleaned).not.toContain('JADX INFO');
    expect(cleaned).not.toContain('JADX WARN');
    expect(cleaned).not.toContain('Double.isNaN');
    expect(cleaned).toContain('return a + b;');
  });

  it('inspects Kotlin @Metadata annotations', () => {
    const ktJava = `package com.demo;
@kotlin.Metadata(mv = {1, 9, 0}, k = 1, xi = 48)
public final class UserDto {}
`;
    const meta = inspectKotlinMetadata(ktJava, 'app/src/main/java/com/demo/UserDto.java');
    expect(meta).toEqual({
      filePath: 'app/src/main/java/com/demo/UserDto.java',
      className: 'com.demo.UserDto',
      kind: 1,
      kindLabel: 'Class',
      metadataVersion: '1.9.0',
    });
  });

  it('normalizes Apktool manifest and generates build.gradle with META-INF dependencies', () => {
    const manifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    android:compileSdkVersion="36"
    platformBuildVersionCode="36"
    package="com.demo.notes">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="@string/app_name">
        <activity android:name=".NotesActivity" android:exported="true" />
    </application>
</manifest>`;

    const yml = `sdkInfo:\n  minSdkVersion: 24\n  targetSdkVersion: 35\nversionInfo:\n  versionCode: 4\n  versionName: 2.1.0\n`;
    const summary = parseManifestSummary(manifest, yml);
    expect(summary.packageName).toBe('com.demo.notes');
    expect(summary.minSdkVersion).toBe('24');
    expect(summary.targetSdkVersion).toBe('35');
    expect(summary.versionCode).toBe('4');
    expect(summary.permissions).toEqual(['android.permission.INTERNET']);

    const normalized = normalizeManifestForRebuild(manifest, summary);
    expect(normalized).not.toContain('compileSdkVersion');
    expect(normalized).not.toContain('platformBuildVersionCode');
    expect(normalized).toContain('<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />');
    expect(normalized).toContain('android:versionCode="4"');

    const gradle = generateBuildGradle(summary, [
      {
        groupId: 'androidx.core',
        artifactId: 'core',
        version: '1.13.1',
        sourceFile: 'META-INF/androidx.core_core.version',
      },
    ]);
    expect(gradle).toContain("applicationId 'com.demo.notes'");
    expect(gradle).toContain("implementation 'androidx.core:core:1.13.1'");
  });
});
