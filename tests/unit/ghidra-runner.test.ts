import { describe, expect, it } from 'vitest';
import { prioritizeDesktopBinaries } from '../../src/core/desktop/desktop-pipeline.js';
import {
  buildGhidraHeadlessArgs,
  buildGhidraJavaEnv,
  generateCMakeLists,
  selectPreferredAbiLibraries,
} from '../../src/core/native/ghidra-runner.js';

describe('GhidraRunner unit tests', () => {
  it('selects one preferred ABI per shared library', () => {
    const selected = selectPreferredAbiLibraries([
      '/jni/armeabi-v7a/libcalc.so',
      '/jni/x86_64/libcalc.so',
      '/jni/arm64-v8a/libcalc.so',
      '/jni/arm64-v8a/libextra.so',
    ]);
    expect(selected).toEqual(['/jni/arm64-v8a/libextra.so', '/jni/x86_64/libcalc.so']);
  });

  it('builds deterministic analyzeHeadless CLI args with -deleteProject', () => {
    const args = buildGhidraHeadlessArgs({
      projectDir: '/tmp/proj',
      projectName: 'ar_calc',
      soPath: '/in/libcalc.so',
      scriptDir: '/scripts/ghidra',
      outputCPath: '/out/libcalc.c',
      outputMetaJsonPath: '/out/libcalc.json',
    });
    expect(args).toEqual([
      '/tmp/proj',
      'ar_calc',
      '-import',
      '/in/libcalc.so',
      '-overwrite',
      '-scriptPath',
      '/scripts/ghidra',
      '-postScript',
      'ExportDecompiledC.java',
      '/out/libcalc.c',
      '/out/libcalc.json',
      '-deleteProject',
    ]);
  });

  it('generates valid CMakeLists.txt for recovered C libraries', () => {
    const cmake = generateCMakeLists([
      { libName: 'nativecalc', cFileName: 'libnativecalc.c' },
    ]);
    expect(cmake).toContain('cmake_minimum_required(VERSION 3.22.1)');
    expect(cmake).toContain('add_library(nativecalc SHARED libnativecalc.c)');
  });

  it('derives JAVA_HOME and prepends bin dir to PATH for Homebrew keg-only macOS JDK', () => {
    const env = buildGhidraJavaEnv(
      '/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home/bin/java',
      { PATH: '/usr/bin:/bin' },
      'darwin'
    );
    expect(env.JAVA_HOME).toBe('/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home');
    expect(env.PATH).toBe(
      '/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home/bin:/usr/bin:/bin'
    );
  });

  it('prioritizes macOS Contents/MacOS main executable ahead of Frameworks/Updater and libswift dylibs', () => {
    const ranked = prioritizeDesktopBinaries(
      [
        {
          filePath: '/Applications/Telegram.app/Contents/Frameworks/Updater',
          fileName: 'Updater',
          platform: 'macos',
          format: 'macho',
          architectures: ['arm64'],
          isDotNet: false,
          sizeBytes: 3_000_000,
        },
        {
          filePath: '/Applications/Telegram.app/Contents/Frameworks/libswiftCore.dylib',
          fileName: 'libswiftCore.dylib',
          platform: 'macos',
          format: 'macos-dylib',
          architectures: ['arm64'],
          isDotNet: false,
          sizeBytes: 5_000_000,
        },
        {
          filePath: '/Applications/Telegram.app/Contents/Frameworks/libswiftDarwin.dylib',
          fileName: 'libswiftDarwin.dylib',
          platform: 'macos',
          format: 'macos-dylib',
          architectures: ['arm64'],
          isDotNet: false,
          sizeBytes: 1_000_000,
        },
        {
          filePath: '/Applications/Telegram.app/Contents/MacOS/Telegram',
          fileName: 'Telegram',
          platform: 'macos',
          format: 'macho',
          architectures: ['arm64'],
          isDotNet: false,
          sizeBytes: 271_506_224,
        },
      ],
      {
        platform: 'macos',
        displayName: 'Telegram',
        macosApp: {
          mainExecutablePath: '/Applications/Telegram.app/Contents/MacOS/Telegram',
          plist: { executable: 'Telegram' },
        },
      }
    );

    expect(ranked[0].fileName).toBe('Telegram');
    expect(ranked[ranked.length - 1].fileName).toMatch(/^libswift/);
  });
});
