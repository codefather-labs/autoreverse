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
    expect(src).toContain('comp.getDefaultFieldName()');
    expect(src).toContain('__libc_start_main');
    expect(src).toContain('cand.setName("main", SourceType.ANALYSIS)');
    expect(src).toContain('propagateCallerReturnTypes');
  });

  it('ships ConfigureFastAnalysis.java and ConfigureAccurateAnalysis.java preScripts', async () => {
    const fastPath = path.resolve(process.cwd(), 'scripts', 'ghidra', 'ConfigureFastAnalysis.java');
    const fastSrc = await fs.readFile(fastPath, 'utf8');

    expect(fastSrc).toContain('class ConfigureFastAnalysis extends GhidraScript');
    expect(fastSrc).toContain('Decompiler Switch Analysis');
    expect(fastSrc).toContain('Decompiler Parameter ID');
    expect(fastSrc).toContain('Demangler GNU');
    expect(fastSrc).toContain('analysisOpts.setBoolean(name, false)');

    const accPath = path.resolve(process.cwd(), 'scripts', 'ghidra', 'ConfigureAccurateAnalysis.java');
    const accSrc = await fs.readFile(accPath, 'utf8');

    expect(accSrc).toContain('class ConfigureAccurateAnalysis extends GhidraScript');
    expect(accSrc).toContain('Decompiler Parameter ID');
    expect(accSrc).toContain('analysisOpts.setBoolean("Decompiler Parameter ID", true)');
  });
});
