// AutoReverse Ghidra 12.x Headless Universal Decompiler Script
// Supports Android .so (JNI), Linux ELF, Windows PE32/PE32+, and macOS Mach-O binaries.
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

    private static final Set<String> IGNORED_RUNTIME_FUNCTIONS = new HashSet<>(Arrays.asList(
        // Linux / ELF / glibc CRT stubs
        "_init",
        "_fini",
        "_start",
        "_INIT_0",
        "_FINI_0",
        "_DT_INIT",
        "_DT_FINI",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "frame_dummy",
        "__cxa_finalize",
        "__gmon_start__",
        "__stack_chk_fail",
        "__libc_csu_init",
        "__libc_csu_fini",
        // Windows PE / MSVC / MinGW CRT stubs
        "__security_check_cookie",
        "__security_init_cookie",
        "__report_gsfailure",
        "_CRT_INIT",
        "__tmainCRTStartup",
        "mainCRTStartup",
        "wmainCRTStartup",
        "WinMainCRTStartup",
        "wWinMainCRTStartup",
        "_DllMainCRTStartup",
        "__scrt_common_main",
        "__scrt_common_main_seh",
        "__scrt_acquire_startup_lock",
        "__scrt_release_startup_lock",
        "__scrt_initialize_crt",
        "__scrt_uninitialize_crt",
        "_guard_check_icall",
        "_guard_dispatch_icall",
        // macOS Mach-O dyld / objc runtime stubs
        "dyld_stub_binder",
        "__dyld_private",
        "_objc_msgSend"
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

    private static boolean isRuntimeStubBlock(MemoryBlock block) {
        if (block == null || block.getName() == null) return false;
        String bname = block.getName();
        return bname.startsWith(".plt")
            || bname.equals(".init")
            || bname.equals(".fini")
            || bname.equals("__stubs")
            || bname.equals("__stub_helper")
            || bname.equals("__objc_stubs")
            || bname.equals("EXTERNAL");
    }

    private static boolean isIgnoredRuntimeSymbol(String name) {
        if (name == null || name.isEmpty()) return true;
        if (IGNORED_RUNTIME_FUNCTIONS.contains(name)) return true;
        if (name.startsWith("__") && !name.startsWith("__user_")) return true;
        if (name.startsWith("_scrt_") || name.startsWith("_crt_") || name.startsWith("_RTC_")) return true;
        return false;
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
        List<String> forwardDecls = new ArrayList<>();
        List<String> cBlocks = new ArrayList<>();
        List<String> jsonItems = new ArrayList<>();

        String execFormat = currentProgram.getExecutableFormat();
        if (execFormat == null) {
            execFormat = "unknown";
        }

        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext() && !monitor.isCancelled()) {
            Function fn = iter.next();
            if (fn.isThunk() || fn.isExternal()) {
                continue;
            }
            String name = fn.getName();
            if (isIgnoredRuntimeSymbol(name)) {
                continue;
            }
            MemoryBlock block = currentProgram.getMemory().getBlock(fn.getEntryPoint());
            if (isRuntimeStubBlock(block)) {
                continue;
            }

            boolean isExported = symTable.isExternalEntryPoint(fn.getEntryPoint());
            boolean isJni = name.startsWith("Java_") || name.equals("JNI_OnLoad") || name.equals("JNI_OnUnload");

            // Decompile exported functions, JNI functions, entry/main, and non-CRT user helpers
            DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                String cCode = res.getDecompiledFunction().getC();
                String sig = res.getDecompiledFunction().getSignature();
                if (cCode != null && !cCode.trim().isEmpty()) {
                    // Skip glibc stripped _start trampoline (`void processEntry entry(...) { __libc_start_main(...); }`)
                    if (name.equals("entry") && cCode.contains("__libc_start_main")) {
                        continue;
                    }
                    if (sig != null && !sig.trim().isEmpty()) {
                        String cleanSig = sig.trim();
                        if (!cleanSig.endsWith(";")) {
                            cleanSig = cleanSig + ";";
                        }
                        forwardDecls.add(cleanSig);
                    }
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
            out.println("/* AutoReverse — Decompiled by Ghidra Headless from " + currentProgram.getName() + " (" + execFormat + ") */");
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
            out.println("typedef unsigned short ushort;");
            out.println("typedef uint8_t byte;");
            out.println("");
            if (!forwardDecls.isEmpty()) {
                out.println("/* Forward Declarations */");
                for (String decl : forwardDecls) {
                    out.println(decl);
                }
                out.println("");
            }
            for (String block : cBlocks) {
                out.println(block);
                out.println("");
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputJsonPath))) {
            out.println("{");
            out.println("  \"libraryName\": \"" + escapeJson(currentProgram.getName()) + "\",");
            out.println("  \"executableFormat\": \"" + escapeJson(execFormat) + "\",");
            out.println("  \"language\": \"" + escapeJson(currentProgram.getLanguageID().toString()) + "\",");
            out.println("  \"functionCount\": " + jsonItems.size() + ",");
            out.println("  \"functions\": [");
            for (int i = 0; i < jsonItems.size(); i++) {
                out.println(jsonItems.get(i) + (i + 1 < jsonItems.size() ? "," : ""));
            }
            out.println("  ]");
            out.println("}");
        }

        println("AutoReverse: Exported " + jsonItems.size() + " functions (" + execFormat + ") to " + outputCPath);
    }
}
