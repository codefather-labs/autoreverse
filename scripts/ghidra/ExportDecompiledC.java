// AutoReverse Ghidra 12.x Headless Decompiler Script
// Exports decompiled C functions (JNI + exported + internal user helpers) and JSON metadata.
//@category AutoReverse

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SymbolTable;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class ExportDecompiledC extends GhidraScript {

    private static final Set<String> IGNORED_CRT_FUNCTIONS = new HashSet<>(Arrays.asList(
        "_init",
        "_fini",
        "_start",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "frame_dummy",
        "__cxa_finalize",
        "__gmon_start__",
        "__stack_chk_fail"
    ));

    private static String escapeJson(String input) {
        if (input == null) return "";
        return input
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t");
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException(
                "Usage: ExportDecompiledC.java <outputCPath> <outputMetaJsonPath>"
            );
        }

        String outputCPath = args[0];
        String outputJsonPath = args[1];

        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.openProgram(currentProgram);

        SymbolTable symTable = currentProgram.getSymbolTable();
        List<String> cBlocks = new ArrayList<>();
        List<String> jsonItems = new ArrayList<>();

        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext() && !monitor.isCancelled()) {
            Function fn = iter.next();
            if (fn.isThunk() || fn.isExternal()) {
                continue;
            }
            String name = fn.getName();
            if (IGNORED_CRT_FUNCTIONS.contains(name) || name.startsWith("__")) {
                continue;
            }
            MemoryBlock block = currentProgram.getMemory().getBlock(fn.getEntryPoint());
            if (block != null && block.getName() != null && block.getName().startsWith(".plt")) {
                continue;
            }

            boolean isExported = symTable.isExternalEntryPoint(fn.getEntryPoint());
            boolean isJni = name.startsWith("Java_") || name.equals("JNI_OnLoad") || name.equals("JNI_OnUnload");

            // Decompile exported functions, JNI functions, and non-CRT user helper functions
            DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                String cCode = res.getDecompiledFunction().getC();
                String sig = res.getDecompiledFunction().getSignature();
                if (cCode != null && !cCode.trim().isEmpty()) {
                    cBlocks.add(
                        "/* Function: " + name + " @ " + fn.getEntryPoint()
                        + (isJni ? " [JNI]" : (isExported ? " [EXPORT]" : " [INTERNAL]"))
                        + " */\n" + cCode.trim()
                    );
                    jsonItems.add(
                        "    {\"name\": \"" + escapeJson(name)
                        + "\", \"address\": \"" + escapeJson(fn.getEntryPoint().toString())
                        + "\", \"isJni\": " + isJni
                        + ", \"isExported\": " + isExported
                        + ", \"signature\": \"" + escapeJson(sig) + "\"}"
                    );
                }
            }
        }

        decomp.dispose();

        try (PrintWriter out = new PrintWriter(new FileWriter(outputCPath))) {
            out.println("/* AutoReverse — Decompiled by Ghidra Headless from " + currentProgram.getName() + " */");
            out.println("#include <stdint.h>");
            out.println("#include <stdbool.h>");
            out.println("#include <stddef.h>");
            out.println("");
            out.println("typedef uint8_t undefined;");
            out.println("typedef uint8_t undefined1;");
            out.println("typedef uint16_t undefined2;");
            out.println("typedef uint32_t undefined4;");
            out.println("typedef uint64_t undefined8;");
            out.println("typedef unsigned int uint;");
            out.println("typedef unsigned long ulong;");
            out.println("");
            for (String block : cBlocks) {
                out.println(block);
                out.println("");
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputJsonPath))) {
            out.println("{");
            out.println("  \"libraryName\": \"" + escapeJson(currentProgram.getName()) + "\",");
            out.println("  \"language\": \"" + escapeJson(currentProgram.getLanguageID().toString()) + "\",");
            out.println("  \"functionCount\": " + jsonItems.size() + ",");
            out.println("  \"functions\": [");
            for (int i = 0; i < jsonItems.size(); i++) {
                out.println(jsonItems.get(i) + (i + 1 < jsonItems.size() ? "," : ""));
            }
            out.println("  ]");
            out.println("}");
        }

        println("AutoReverse: Exported " + jsonItems.size() + " functions to " + outputCPath);
    }
}
