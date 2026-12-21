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
    expect(src).toContain('totalEligible <= 1500');
  });

  it('ships ConfigureFastAnalysis.java preScript to disable O(N^2) analyzers on giant (>8 MB) binaries', async () => {
    const fastPath = path.resolve(process.cwd(), 'scripts', 'ghidra', 'ConfigureFastAnalysis.java');
    const src = await fs.readFile(fastPath, 'utf8');

    expect(src).toContain('class ConfigureFastAnalysis extends GhidraScript');
    expect(src).toContain('Decompiler Switch Analysis');
    expect(src).toContain('Decompiler Parameter ID');
    expect(src).toContain('Demangler GNU');
    expect(src).toContain('analysisOpts.setBoolean(name, false)');
  });
});
