import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_PIPELINE_UI_CONFIG,
  IPC_CHANNELS,
} from '../../src/electron/ipc-channels.js';

describe('IPC contract & default UI config unit tests', () => {
  it('enforces AI deobfuscation OFF by default in Desktop UI config', () => {
    expect(DEFAULT_PIPELINE_UI_CONFIG.aiEnabled).toBe(false);
    expect(DEFAULT_PIPELINE_UI_CONFIG.enableNativeDecompile).toBe(true);
  });

  it('defines unique, namespaced IPC channel identifiers including multi-platform desktop channels', () => {
    const values = Object.values(IPC_CHANNELS);
    expect(new Set(values).size).toBe(values.length);
    for (const ch of values) {
      expect(ch.startsWith('autoreverse:')).toBe(true);
    }
    expect(IPC_CHANNELS.DIALOG_PICK_TARGETS).toBe('autoreverse:dialog:pick-targets');
    expect(IPC_CHANNELS.DIALOG_PICK_APP_FOLDER).toBe('autoreverse:dialog:pick-app-folder');
    expect(IPC_CHANNELS.DESKTOP_INSPECT).toBe('autoreverse:desktop:inspect');
    expect(IPC_CHANNELS.WORKSPACE_SYMBOLS).toBe('autoreverse:workspace:symbols');
    expect(IPC_CHANNELS.WORKSPACE_SYMBOL_STACK).toBe('autoreverse:workspace:symbol-stack');
    expect(IPC_CHANNELS.AI_DEOBF_CALLSTACK).toBe('autoreverse:ai:deobf-callstack');
  });

  it('keeps preload.ts strictly sandbox-safe (zero relative runtime imports) and synced with IPC_CHANNELS', () => {
    const preloadPath = path.resolve(process.cwd(), 'src/electron/preload.ts');
    const preloadSrc = fs.readFileSync(preloadPath, 'utf8');

    // Under Electron sandbox:true, preload may only import/require 'electron'
    expect(preloadSrc).not.toMatch(/from\s+['"]\.\.?\/|require\(\s*['"]\.\.?\//);
    for (const channel of Object.values(IPC_CHANNELS)) {
      expect(preloadSrc).toContain(channel);
    }
  });
});
