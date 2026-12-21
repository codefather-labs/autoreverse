// Configures fast, bounded Ghidra auto-analysis for huge/giant binaries (>8 MB)
// by disabling O(N^2) decompiler-during-analysis passes while preserving disassembly,
// function discovery, symbol tables, and string references.
// @category AutoReverse

import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;

public class ConfigureFastAnalysis extends GhidraScript {

    private static final String[] SLOW_ANALYZERS = new String[] {
        "Decompiler Switch Analysis",
        "Decompiler Parameter ID",
        "Aggressive Instruction Finder",
        "Non-Returning Functions - Discovered",
        "Stack",
        "Shared Return Calls",
        "Variadic Function Signature Override",
        "Objective-C 2 Decompiler Message",
        "Swift",
        "Demangler GNU",
        "Demangler Microsoft"
    };

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            return;
        }
        Options analysisOpts = currentProgram.getOptions("Analyzers");
        if (analysisOpts == null) {
            return;
        }
        int disabled = 0;
        for (String name : SLOW_ANALYZERS) {
            if (analysisOpts.contains(name)) {
                try {
                    analysisOpts.setBoolean(name, false);
                    disabled++;
                } catch (Exception ignored) {
                    // Analyzer option type differs on this Ghidra version
                }
            }
        }
        println("AutoReverse ConfigureFastAnalysis: disabled " + disabled
            + " slow analyzers for giant binary " + currentProgram.getName());
    }
}
