import fs from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('ExportDecompiledC.java Ghidra 12.x fidelity contract', () => {
  it('implements CRT quarantine/deprioritization, .rdata string resolution, grabFromProgram, and bounded struct recovery', async () => {
    const scriptPath = path.resolve(process.cwd(), 'scripts', 'ghidra', 'ExportDecompiledC.java');
    const src = await fs.readFile(scriptPath, 'utf8');

    expect(src).toContain('opts.grabFromProgram(currentProgram)');
    expect(src).toContain('isCrtOrRuntimeHelper');
    expect(src).toContain('[CRT]');
    expect(src).toContain('isValidCForwardDecl');
    expect(src).toContain('resolveReadOnlyStringLiterals');
    expect(src).toContain('readReadOnlyAsciiString');
    expect(src).toContain('FillOutStructureHelper');
    expect(src).toContain('HighFunctionDBUtil.updateDBVariable');
    expect(src).toContain('typedef int8_t sbyte;');
    expect(src).toContain('Recovered Struct Definitions');
  });
});
