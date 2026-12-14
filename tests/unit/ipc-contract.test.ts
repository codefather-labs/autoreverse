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

  it('defines unique, namespaced IPC channel identifiers', () => {
    const values = Object.values(IPC_CHANNELS);
    expect(new Set(values).size).toBe(values.length);
    for (const ch of values) {
      expect(ch.startsWith('autoreverse:')).toBe(true);
    }
  });
});
