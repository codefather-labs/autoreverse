// AutoReverse Ghidra 12.x Headless Universal Decompiler Script
// Supports Android .so (JNI), Linux ELF, Windows PE32/PE32+, and macOS Mach-O binaries.
// Features:
//  - Prioritizes JNI/Exports/Entry/User functions over static CRT/STL/Unwind stubs ([CRT] quarantine)
//  - Auto-resolves read-only .rdata/.rodata/__cstring pointer literals (0x... and &DAT_...) to C strings
//  - Bounded headless stack/pointer struct auto-recovery via FillOutStructureHelper
//  - Configurable maxFunctions & wall-clock timeBudgetSec so massive 35 MB+ binaries ALWAYS flush cleanly
//@category AutoReverse

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.util.FillOutStructureHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ExportDecompiledC extends GhidraScript {

    private static final int DEFAULT_MAX_FUNCTIONS = 2000;
    private static final int DEFAULT_TIME_BUDGET_SEC = 180;
    private static final int MAX_STRUCT_RECOVERY_FUNCS = 40;
    private static final long MAX_STRUCT_RECOVERY_MS = 20_000L;

    private static final Pattern DAT_ADDR_PATTERN =
        Pattern.compile("&DAT_([0-9a-fA-F]{6,16})\\b");
    private static final Pattern RAW_HEX_ARG_PATTERN =
        Pattern.compile("([(,=]\\s*)0x([0-9a-fA-F]{6,16})(?=[\\s),;])");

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

    private static final Set<String> CRT_QUARANTINE_NAMES = new HashSet<>(Arrays.asList(
        "_CreateFrameInfo",
        "GetUnwindTryBlock",
        "SetUnwindTryBlock",
        "ExFilterRethrowFH4",
        "_CallSettingFrame",
        "_CallSettingFrameEncoded",
        "_configthreadlocale",
        "_register_onexit_function",
        "_set_new_handler",
        "_invalid_parameter_noinfo",
        "_invalid_parameter_noinfo_noreturn",
        "terminate",
        "abort",
        "_exit",
        "exit",
        "free",
        "malloc",
        "calloc",
        "realloc"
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

    private static String escapeCString(String input) {
        StringBuilder sb = new StringBuilder(input.length() + 8);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '\\') sb.append("\\\\");
            else if (c == '"') sb.append("\\\"");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else sb.append(c);
        }
        return sb.toString();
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

    private static boolean isCrtOrRuntimeHelper(Function fn, boolean isJni, boolean isExported) {
        if (isJni || isExported) return false;
        String name = fn.getName();
        if (name == null || ENTRY_NAMES.contains(name)) return false;
        if (CRT_QUARANTINE_NAMES.contains(name)) return true;

        String fullName = fn.getName(true);
        if (name.startsWith("Unwind_")
            || name.startsWith("FID_conflict_")
            || name.startsWith("_acrt_")
            || name.startsWith("_vcrt_")
            || name.startsWith("__crt_")
            || name.startsWith("_o_")
            || name.startsWith("_Cxx")
            || name.startsWith("operator")
            || name.contains("`")
            || name.contains("<")
            || name.contains(">")
            || name.contains("@")
            || name.contains("$")) {
            return true;
        }
        if (fullName != null && (fullName.startsWith("std::")
            || fullName.startsWith("__crt")
            || fullName.contains("`")
            || fullName.contains("<"))) {
            return true;
        }
        String plate = fn.getComment();
        if (plate != null && plate.contains("Library Function")) {
            return true;
        }
        return false;
    }

    private static boolean isValidCForwardDecl(String sig) {
        if (sig == null || sig.trim().isEmpty()) return false;
        if (sig.contains("::") || sig.contains("<") || sig.contains(">")
            || sig.contains("`") || sig.contains("@") || sig.contains("$")
            || sig.contains("operator ") || sig.contains("operator(")) {
            return false;
        }
        return sig.contains("(") && sig.contains(")");
    }

    private static int priorityRank(Function fn, boolean isJni, boolean isExported, boolean isCrt) {
        String name = fn.getName();
        if (isJni) return 0;
        if (isExported || ENTRY_NAMES.contains(name)) return 1;
        if (isCrt) return 4;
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

    private String readReadOnlyAsciiString(long addrVal, int minLen) {
        try {
            AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
            Address addr = space.getAddress(addrVal);
            Memory mem = currentProgram.getMemory();
            MemoryBlock block = mem.getBlock(addr);
            if (block == null || !block.isInitialized() || block.isExecute() || block.isWrite()) {
                return null;
            }
            byte[] buf = new byte[184];
            int maxRead = (int) Math.min(buf.length, block.getEnd().subtract(addr) + 1);
            if (maxRead < minLen + 1) return null;
            int got = mem.getBytes(addr, buf, 0, maxRead);
            int len = -1;
            for (int i = 0; i < got; i++) {
                if (buf[i] == 0) {
                    len = i;
                    break;
                }
            }
            if (len < minLen || len > 180) return null;

            int alnum = 0;
            int printable = 0;
            StringBuilder sb = new StringBuilder(len);
            for (int i = 0; i < len; i++) {
                int b = buf[i] & 0xFF;
                if (b >= 0x20 && b <= 0x7E) {
                    printable++;
                    if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) {
                        alnum++;
                    }
                    sb.append((char) b);
                } else if (b == '\n' || b == '\r' || b == '\t') {
                    printable++;
                    sb.append((char) b);
                } else {
                    return null;
                }
            }
            if (printable < len || alnum < 2) return null;
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Resolves read-only .rdata/.rodata/__cstring references (`&DAT_<hex>` and raw `0x<hex>`
     * pointer arguments) into readable C string literals while leaving string literals,
     * comments, and numeric/bitwise constants untouched.
     */
    private String resolveReadOnlyStringLiterals(String cCode) {
        if (cCode == null || cCode.isEmpty()) return cCode;

        // Protect string literals and comments by processing only code segments outside them
        StringBuilder result = new StringBuilder(cCode.length() + 64);
        int i = 0;
        int n = cCode.length();
        StringBuilder codeBuf = new StringBuilder();

        while (i < n) {
            char ch = cCode.charAt(i);
            char next = (i + 1 < n) ? cCode.charAt(i + 1) : '\0';

            if (ch == '/' && next == '*') {
                if (codeBuf.length() > 0) {
                    result.append(rewriteCodeSegmentStrings(codeBuf.toString()));
                    codeBuf.setLength(0);
                }
                int end = cCode.indexOf("*/", i + 2);
                int sliceEnd = (end == -1) ? n : end + 2;
                result.append(cCode, i, sliceEnd);
                i = sliceEnd;
                continue;
            }
            if (ch == '/' && next == '/') {
                if (codeBuf.length() > 0) {
                    result.append(rewriteCodeSegmentStrings(codeBuf.toString()));
                    codeBuf.setLength(0);
                }
                int end = cCode.indexOf('\n', i);
                int sliceEnd = (end == -1) ? n : end;
                result.append(cCode, i, sliceEnd);
                i = sliceEnd;
                continue;
            }
            if (ch == '"' || ch == '\'') {
                if (codeBuf.length() > 0) {
                    result.append(rewriteCodeSegmentStrings(codeBuf.toString()));
                    codeBuf.setLength(0);
                }
                char quote = ch;
                int j = i + 1;
                while (j < n) {
                    if (cCode.charAt(j) == '\\') {
                        j += 2;
                        continue;
                    }
                    if (cCode.charAt(j) == quote) {
                        j++;
                        break;
                    }
                    j++;
                }
                result.append(cCode, i, Math.min(j, n));
                i = Math.min(j, n);
                continue;
            }
            codeBuf.append(ch);
            i++;
        }
        if (codeBuf.length() > 0) {
            result.append(rewriteCodeSegmentStrings(codeBuf.toString()));
        }
        return result.toString();
    }

    private String rewriteCodeSegmentStrings(String seg) {
        // 1. Resolve &DAT_<hex> referencing read-only ASCII strings (minLen 2, e.g. "LOW", "HIGH")
        Matcher mDat = DAT_ADDR_PATTERN.matcher(seg);
        StringBuffer sb1 = new StringBuffer();
        while (mDat.find()) {
            String hex = mDat.group(1);
            String resolved = null;
            try {
                long addr = Long.parseUnsignedLong(hex, 16);
                resolved = readReadOnlyAsciiString(addr, 2);
            } catch (NumberFormatException ignored) {
                resolved = null;
            }
            if (resolved != null) {
                mDat.appendReplacement(sb1, Matcher.quoteReplacement("\"" + escapeCString(resolved) + "\""));
            } else {
                mDat.appendReplacement(sb1, Matcher.quoteReplacement(mDat.group(0)));
            }
        }
        mDat.appendTail(sb1);

        // 2. Resolve raw hex pointer literals in call arguments or RHS assignments (minLen 4)
        Matcher mHex = RAW_HEX_ARG_PATTERN.matcher(sb1.toString());
        StringBuffer sb2 = new StringBuffer();
        while (mHex.find()) {
            String prefix = mHex.group(1);
            String hex = mHex.group(2);
            String resolved = null;
            try {
                long addr = Long.parseUnsignedLong(hex, 16);
                resolved = readReadOnlyAsciiString(addr, 4);
            } catch (NumberFormatException ignored) {
                resolved = null;
            }
            if (resolved != null) {
                mHex.appendReplacement(sb2, Matcher.quoteReplacement(prefix + "\"" + escapeCString(resolved) + "\""));
            } else {
                mHex.appendReplacement(sb2, Matcher.quoteReplacement(mHex.group(0)));
            }
        }
        mHex.appendTail(sb2);
        return sb2.toString();
    }

    private static String sanitizeCIdent(String raw) {
        if (raw == null || raw.isEmpty()) return "auto_struct";
        String clean = raw.replaceAll("[^A-Za-z0-9_]", "_");
        if (clean.isEmpty() || Character.isDigit(clean.charAt(0))) {
            clean = "s_" + clean;
        }
        return clean;
    }

    private static String mapFieldTypeToC(DataType dt, int len) {
        if (dt instanceof Pointer) return "void *";
        String n = dt != null ? dt.getName().toLowerCase() : "";
        if (n.contains("float")) return "float";
        if (n.contains("double")) return "double";
        if (len == 1) return "uint8_t";
        if (len == 2) return "uint16_t";
        if (len == 4) return "uint32_t";
        if (len == 8) return "uint64_t";
        return "uint8_t";
    }

    private static String formatStructDecl(Structure st) {
        String name = sanitizeCIdent(st.getName());
        StringBuilder sb = new StringBuilder();
        sb.append("typedef struct ").append(name).append(" {\n");
        DataTypeComponent[] comps = st.getDefinedComponents();
        int cursor = 0;
        int padIdx = 0;
        for (DataTypeComponent comp : comps) {
            int off = comp.getOffset();
            int len = comp.getLength();
            if (off > cursor) {
                sb.append("    uint8_t _pad_").append(padIdx++).append("[").append(off - cursor).append("];\n");
            }
            String rawFname = comp.getFieldName();
            if (rawFname == null || rawFname.trim().isEmpty()) {
                rawFname = comp.getDefaultFieldName();
            }
            String fname = sanitizeCIdent(rawFname != null ? rawFname : ("field_0x" + Integer.toHexString(off)));
            String ctype = mapFieldTypeToC(comp.getDataType(), len);
            if ("uint8_t".equals(ctype) && len > 1 && !(comp.getDataType() instanceof Pointer)) {
                sb.append("    uint8_t ").append(fname).append("[").append(len).append("];\n");
            } else {
                sb.append("    ").append(ctype).append(" ").append(fname).append(";\n");
            }
            cursor = off + len;
        }
        if (st.getLength() > cursor) {
            sb.append("    uint8_t _pad_end[").append(st.getLength() - cursor).append("];\n");
        }
        sb.append("} ").append(name).append(";");
        return sb.toString();
    }

    /**
     * Bounded headless struct auto-recovery pass for pointer-typed parameters of top non-CRT
     * user functions using Ghidra's built-in FillOutStructureHelper.
     */
    private Map<String, Structure> runBoundedStructRecovery(
        List<Function> candidates,
        DecompInterface decomp,
        SymbolTable symTable
    ) {
        Map<String, Structure> recovered = new LinkedHashMap<>();
        long t0 = System.currentTimeMillis();
        int inspected = 0;

        for (Function fn : candidates) {
            if (monitor.isCancelled()) break;
            if (inspected >= MAX_STRUCT_RECOVERY_FUNCS) break;
            if (System.currentTimeMillis() - t0 >= MAX_STRUCT_RECOVERY_MS) break;

            boolean isJni = fn.getName().startsWith("Java_") || fn.getName().equals("JNI_OnLoad");
            boolean isExported = symTable.isExternalEntryPoint(fn.getEntryPoint());
            if (isCrtOrRuntimeHelper(fn, isJni, isExported)) continue;
            inspected++;

            try {
                DecompileResults res = decomp.decompileFunction(fn, 8, monitor);
                if (res == null || !res.decompileCompleted()) continue;
                HighFunction hf = res.getHighFunction();
                if (hf == null) continue;
                LocalSymbolMap symMap = hf.getLocalSymbolMap();
                if (symMap == null) continue;

                int numParams = Math.min(symMap.getNumParams(), 4);
                for (int p = 0; p < numParams; p++) {
                    HighParam param = symMap.getParam(p);
                    HighSymbol sym = symMap.getParamSymbol(p);
                    if (param == null || sym == null) continue;
                    DataType dt = param.getDataType();
                    if (!(dt instanceof Pointer)) continue;
                    DataType base = ((Pointer) dt).getDataType();
                    if (base instanceof Structure) continue;

                    FillOutStructureHelper helper = new FillOutStructureHelper(currentProgram, monitor);
                    Structure st = helper.processStructure(param, fn, false, true, decomp);
                    if (st != null && st.getNumDefinedComponents() >= 2 && st.getLength() >= 8) {
                        DataType added = currentProgram.getDataTypeManager().addDataType(st, null);
                        if (added instanceof Structure) {
                            PointerDataType ptrDt = new PointerDataType(added, currentProgram.getDataTypeManager());
                            HighFunctionDBUtil.updateDBVariable(sym, sym.getName(), ptrDt, SourceType.ANALYSIS);
                            recovered.put(sanitizeCIdent(added.getName()), (Structure) added);
                        }
                    }
                }
            } catch (Throwable ignored) {
                // Struct recovery is best-effort per function; never block export
            }
        }
        return recovered;
    }

    /**
     * Propagates missing return types from call sites where a caller clearly consumes
     * a callee's return value (e.g. `uVar12 = FUN_00101180(...)`) while Ghidra's DB
     * still has the callee typed as `void`.
     */
    private int propagateCallerReturnTypes(
        List<Function> candidates,
        DecompInterface decomp,
        SymbolTable symTable
    ) {
        int updated = 0;
        long t0 = System.currentTimeMillis();
        int inspected = 0;

        for (Function fn : candidates) {
            if (monitor.isCancelled()) break;
            if (inspected >= MAX_STRUCT_RECOVERY_FUNCS) break;
            if (System.currentTimeMillis() - t0 >= 12_000L) break;

            boolean isJni = fn.getName().startsWith("Java_") || fn.getName().equals("JNI_OnLoad");
            boolean isExported = symTable.isExternalEntryPoint(fn.getEntryPoint());
            if (isCrtOrRuntimeHelper(fn, isJni, isExported)) continue;
            inspected++;

            try {
                DecompileResults res = decomp.decompileFunction(fn, 8, monitor);
                if (res == null || !res.decompileCompleted()) continue;
                HighFunction hf = res.getHighFunction();
                if (hf == null) continue;

                Iterator<PcodeOpAST> ops = hf.getPcodeOps();
                while (ops.hasNext()) {
                    PcodeOpAST op = ops.next();
                    if (op.getOpcode() != PcodeOp.CALL) continue;
                    Varnode out = op.getOutput();
                    if (out == null || out.getSize() <= 0) continue;
                    Varnode targetVn = op.getInput(0);
                    if (targetVn == null || !targetVn.isAddress()) continue;

                    Function callee = currentProgram.getFunctionManager().getFunctionAt(targetVn.getAddress());
                    if (callee == null || callee.isExternal() || callee.isThunk()) continue;
                    DataType existingRet = callee.getReturnType();
                    if (!(existingRet instanceof VoidDataType) && !Undefined.isUndefined(existingRet)) {
                        continue;
                    }

                    DataType inferredDt = null;
                    if (out.getHigh() != null) {
                        DataType candidateDt = out.getHigh().getDataType();
                        if (candidateDt != null && !(candidateDt instanceof VoidDataType) && !Undefined.isUndefined(candidateDt)) {
                            inferredDt = candidateDt;
                        }
                    }
                    if (inferredDt == null) {
                        inferredDt = out.getSize() <= 4
                            ? UnsignedIntegerDataType.dataType
                            : UnsignedLongLongDataType.dataType;
                    }
                    callee.setReturnType(inferredDt, SourceType.USER_DEFINED);
                    updated++;
                }
            } catch (Throwable ignored) {
                // Best-effort call-site return type propagation
            }
        }
        return updated;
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

        // Collect all eligible functions first so we prioritize JNI/exports/user functions over [CRT]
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
                boolean aCrt = isCrtOrRuntimeHelper(a, aJni, aExp);
                boolean bCrt = isCrtOrRuntimeHelper(b, bJni, bExp);
                int pa = priorityRank(a, aJni, aExp, aCrt);
                int pb = priorityRank(b, bJni, bExp, bCrt);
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
        opts.grabFromProgram(currentProgram);
        decomp.setOptions(opts);
        decomp.openProgram(currentProgram);

        // Recover true `main` function name on stripped ELF binaries via `_start`/`entry` -> `__libc_start_main(FUN_xxxx, ...)`
        boolean hasMainSymbol = false;
        for (Function fn : eligible) {
            if ("main".equals(fn.getName())) {
                hasMainSymbol = true;
                break;
            }
        }
        if (!hasMainSymbol) {
            for (Function fn : eligible) {
                if (!"entry".equals(fn.getName())) continue;
                try {
                    DecompileResults entryRes = decomp.decompileFunction(fn, 10, monitor);
                    if (entryRes != null && entryRes.decompileCompleted() && entryRes.getDecompiledFunction() != null) {
                        String entryC = entryRes.getDecompiledFunction().getC();
                        if (entryC != null && entryC.contains("__libc_start_main")) {
                            Matcher mainMatcher = Pattern.compile("__libc_start_main\\s*\\(\\s*(FUN_[0-9a-fA-F]+)").matcher(entryC);
                            if (mainMatcher.find()) {
                                String targetFunName = mainMatcher.group(1);
                                for (Function cand : eligible) {
                                    if (targetFunName.equals(cand.getName())) {
                                        cand.setName("main", SourceType.ANALYSIS);
                                        println("AutoReverse: Recovered stripped main() symbol from __libc_start_main -> " + targetFunName + " @ " + cand.getEntryPoint());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable ignored) {
                    // Best-effort stripped main recovery
                }
                break;
            }
        }

        // Bounded struct recovery pass on non-giant binaries (avoids triggering heavy post-script DB re-analysis on 10MB+ / 1500+ fn binaries)
        Map<String, Structure> recoveredStructs = totalEligible <= 1500
            ? runBoundedStructRecovery(eligible, decomp, symTable)
            : new LinkedHashMap<>();
        if (!recoveredStructs.isEmpty()) {
            println("AutoReverse: Recovered " + recoveredStructs.size() + " struct type(s) via FillOutStructureHelper.");
        }

        // Propagate call-site return types for small/medium binaries when a callee was still typed void/undefined
        if (totalEligible <= 500) {
            int retUpdated = propagateCallerReturnTypes(eligible, decomp, symTable);
            if (retUpdated > 0) {
                println("AutoReverse: Propagated " + retUpdated + " callee return type(s) from call sites.");
                decomp.closeProgram();
                decomp.openProgram(currentProgram);
            }
        }

        List<String> forwardDecls = new ArrayList<>();
        List<String> cBlocks = new ArrayList<>();
        List<String> jsonItems = new ArrayList<>();
        int crtCount = 0;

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
            boolean isCrt = isCrtOrRuntimeHelper(fn, isJni, isExported);
            if (isCrt) crtCount++;

            DecompileResults res = decomp.decompileFunction(fn, perFnTimeoutSec, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                String rawC = res.getDecompiledFunction().getC();
                String sig = res.getDecompiledFunction().getSignature();
                if (rawC != null && !rawC.trim().isEmpty()) {
                    // Skip glibc stripped _start trampoline (`void processEntry entry(...) { __libc_start_main(...); }`)
                    if (name.equals("entry") && rawC.contains("__libc_start_main")) {
                        continue;
                    }
                    String cCode = isCrt ? rawC : resolveReadOnlyStringLiterals(rawC);
                    if (!isCrt && sig != null && !sig.trim().isEmpty()) {
                        String cleanSig = sig.trim();
                        if (!cleanSig.endsWith(";")) {
                            cleanSig = cleanSig + ";";
                        }
                        if (isValidCForwardDecl(cleanSig)) {
                            forwardDecls.add(cleanSig);
                        }
                    }
                    String tag = isJni ? " [JNI]" : (isExported ? " [EXPORT]" : (isCrt ? " [CRT]" : " [INTERNAL]"));
                    cBlocks.add(
                        "/* Function: " + name + " @ " + fn.getEntryPoint() + tag + " */\n" + cCode.trim()
                    );
                    jsonItems.add(
                        "    {\"name\": \"" + escapeJson(name)
                        + "\", \"address\": \"" + escapeJson(fn.getEntryPoint().toString())
                        + "\", \"isJni\": " + isJni
                        + ", \"isExported\": " + isExported
                        + ", \"isCrt\": " + isCrt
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
            out.println("typedef int8_t sbyte;");
            out.println("");
            if (!recoveredStructs.isEmpty()) {
                out.println("/* Recovered Struct Definitions */");
                for (Structure st : recoveredStructs.values()) {
                    out.println(formatStructDecl(st));
                }
                out.println("");
            }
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
            out.println("  \"crtFunctionsQuarantined\": " + crtCount + ",");
            out.println("  \"recoveredStructsCount\": " + recoveredStructs.size() + ",");
            out.println("  \"truncated\": " + truncated + ",");
            out.println("  \"functionCount\": " + jsonItems.size() + ",");
            out.println("  \"functions\": [");
            for (int i = 0; i < jsonItems.size(); i++) {
                out.println(jsonItems.get(i) + (i + 1 < jsonItems.size() ? "," : ""));
            }
            out.println("  ]");
            out.println("}");
        }

        println("AutoReverse: Exported " + jsonItems.size() + " of " + totalEligible
            + " functions (" + execFormat + ", crt=" + crtCount
            + ", structs=" + recoveredStructs.size()
            + ", truncated=" + truncated + ") to " + outputCPath);
    }
}
