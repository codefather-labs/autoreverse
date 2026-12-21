// Configures high-accuracy Ghidra auto-analysis for small/medium binaries (<= 2 MB)
// by enabling Decompiler Parameter ID so Ghidra propagates exact return types and
// forwarded register arguments across the call graph.
// @category AutoReverse

import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;

public class ConfigureAccurateAnalysis extends GhidraScript {

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            return;
        }
        Options analysisOpts = currentProgram.getOptions("Analyzers");
        if (analysisOpts == null) {
            return;
        }
        if (analysisOpts.contains("Decompiler Parameter ID")) {
            try {
                analysisOpts.setBoolean("Decompiler Parameter ID", true);
                println("AutoReverse ConfigureAccurateAnalysis: enabled Decompiler Parameter ID for "
                    + currentProgram.getName());
            } catch (Exception ignored) {
                // Option type differs on this Ghidra version
            }
        }
    }
}
