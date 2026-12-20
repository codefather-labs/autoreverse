// AutoReverse Ghidra 12.x Headless Universal Decompiler Script
// Supports Android .so (JNI), Linux ELF, Windows PE32/PE32+, and macOS Mach-O binaries.
// Prioritizes JNI/Exports/Entry/Named symbols, enforces configurable maxFunctions & wall-clock
// timeBudgetSec so massive 35 MB+ binaries ALWAYS flush complete C & JSON cleanly.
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
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class ExportDecompiledC extends GhidraScript {

    private static final int DEFAULT_MAX_FUNCTIONS = 2000;
    private static final int DEFAULT_TIME_BUDGET_SEC = 180;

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

    private static final Set<String> ENTRY_NAMES = new HashSet<>(Arrays.asList(
        "main",
        "wmain",
        "WinMain",
        "wWinMain",
        "DllMain",
        "entry",
        "_main"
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

    private static int priorityRank(Function fn, boolean isJni, boolean isExported) {
        String name = fn.getName();
        if (isJni) return 0;
        if (isExported || ENTRY_NAMES.contains(name)) return 1;
        if (!name.startsWith("FUN_") && !name.startsWith("sub_") && !name.startsWith("thunk_")) return 2;
        return 3;
    }

    private static int parseIntArg(String[] args, int index, int fallback) {
        if (args.length <= index || args[index] == null || args[index].trim().isEmpty()) {
            return fallback;
        }
        try {
            int val = Integer.parseInt(args[index].trim());
            return val > 0 ? val : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException(
                "Usage: ExportDecompiledC.java <outputCPath> <outputMetaJsonPath> [maxFunctions] [timeBudgetSec]"
            );
        }

        String outputCPath = args[0];
        String outputJsonPath = args[1];
        int maxFunctions = parseIntArg(args, 2, DEFAULT_MAX_FUNCTIONS);
        int timeBudgetSec = parseIntArg(args, 3, DEFAULT_TIME_BUDGET_SEC);

        SymbolTable symTable = currentProgram.getSymbolTable();
        String execFormat = currentProgram.getExecutableFormat();
        if (execFormat == null) {
            execFormat = "unknown";
        }

        // Collect all eligible functions first so we can prioritize exports/entry/named symbols
        List<Function> eligible = new ArrayList<>();
        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext() && !monitor.isCancelled()) {
            Function fn = iter.next();
            if (fn.isThunk() || fn.isExternal()) {
                continue;
            }
            if (isIgnoredRuntimeSymbol(fn.getName())) {
                continue;
            }
            MemoryBlock block = currentProgram.getMemory().getBlock(fn.getEntryPoint());
            if (isRuntimeStubBlock(block)) {
                continue;
            }
            eligible.add(fn);
        }

        Collections.sort(eligible, new Comparator<Function>() {
            @Override
            public int compare(Function a, Function b) {
                boolean aJni = a.getName().startsWith("Java_") || a.getName().equals("JNI_OnLoad");
                boolean bJni = b.getName().startsWith("Java_") || b.getName().equals("JNI_OnLoad");
                boolean aExp = symTable.isExternalEntryPoint(a.getEntryPoint());
                boolean bExp = symTable.isExternalEntryPoint(b.getEntryPoint());
                int pa = priorityRank(a, aJni, aExp);
                int pb = priorityRank(b, bJni, bExp);
                if (pa != pb) return Integer.compare(pa, pb);
                return a.getEntryPoint().compareTo(b.getEntryPoint());
            }
        });

        int totalEligible = eligible.size();
        int perFnTimeoutSec = totalEligible > 1000 ? 12 : 30;
        long startMs = System.currentTimeMillis();
        long budgetMs = (long) timeBudgetSec * 1000L;
        boolean truncated = false;

        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.openProgram(currentProgram);

        List<String> forwardDecls = new ArrayList<>();
        List<String> cBlocks = new ArrayList<>();
        List<String> jsonItems = new ArrayList<>();

        for (Function fn : eligible) {
            if (monitor.isCancelled()) {
                break;
            }
            if (jsonItems.size() >= maxFunctions) {
                truncated = true;
                println("AutoReverse: Reached maxFunctions cap (" + maxFunctions + " of " + totalEligible + "); flushing C & JSON.");
                break;
            }
            if (System.currentTimeMillis() - startMs >= budgetMs) {
                truncated = true;
                println("AutoReverse: Reached timeBudgetSec (" + timeBudgetSec + "s) after " + jsonItems.size() + " of " + totalEligible + " functions; flushing C & JSON.");
                break;
            }

            String name = fn.getName();
            boolean isExported = symTable.isExternalEntryPoint(fn.getEntryPoint());
            boolean isJni = name.startsWith("Java_") || name.equals("JNI_OnLoad") || name.equals("JNI_OnUnload");

            DecompileResults res = decomp.decompileFunction(fn, perFnTimeoutSec, monitor);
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
            out.println("  \"totalEligibleFunctions\": " + totalEligible + ",");
            out.println("  \"truncated\": " + truncated + ",");
            out.println("  \"functionCount\": " + jsonItems.size() + ",");
            out.println("  \"functions\": [");
            for (int i = 0; i < jsonItems.size(); i++) {
                out.println(jsonItems.get(i) + (i + 1 < jsonItems.size() ? "," : ""));
            }
            out.println("  ]");
            out.println("}");
        }

        println("AutoReverse: Exported " + jsonItems.size() + " of " + totalEligible + " functions (" + execFormat + ", truncated=" + truncated + ") to " + outputCPath);
    }
}
