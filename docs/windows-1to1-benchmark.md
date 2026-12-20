# Windows 11 Native 1:1 Reverse-Engineering Benchmark (C / C++ / C#)

> Generated at `2026-12-20T20:33:21.886Z` on **Windows 11 x64 (`vlad`, 192.168.0.106) — MSVC 14.52 + .NET Framework 4.0 / .NET 8.0.428 + Ghidra 12.2 + ilspycmd 9.1.0.7988** using **AutoReverse v0.5.0-dev** (AI strictly **OFF**, 100% deterministic pipeline).

## Summary Scorecard

| Target | Compiler -> Decompiler | Orig / Rev Functions | Orig / Rev Branches | Orig / Rev Calls | Lexical Dice / Jaccard | Structural (ID-Norm) Dice / Jaccard | Constants Retained | Strings Retained | Round-Trip Recompile & 1:1 Stdout |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `01-c-fsm-engine` (C: 5-State FSM + 8-Round Feistel + Mutual-Recursion Expr Parser + CRC32) | MSVC cl.exe 14.52 /O1 /link /DEBUG:NONE (stripped PE64) -> Windows Ghidra 12.2 (Upgraded ExportDecompiledC) + AutoReverse C Deobf/Splitter | 17 / 7 | 66 / 78 | 44 / 21 | **48.2%** / 27.0% | **76.0%** / 46.4% | **97.4%** (38/39) | **100.0%** (13/13) | **NO** (include/fsm_engine.h passes MSVC cl.exe /Zs with 0 errors (6 recovered structs + 47 CRT functions quarantined into crt_runtime.c); full .exe round-trip still requires CRT/printf & Ghidra sub-field (._0_1_) lowering) |
| `02-cpp-graph-planner` (C++17: Polymorphic RuleNode Virtual Hierarchy + GraphPlanner Shortest Path & Recursive DFS) | MSVC cl.exe 14.52 /O1 /EHsc /std:c++17 /link /DEBUG:NONE (stripped PE64) -> Windows Ghidra 12.2 (Upgraded ExportDecompiledC) + AutoReverse C Deobf/RTTI AST | 30 / 22 | 67 / 85 | 70 / 59 | **39.1%** / 19.1% | **57.6%** / 37.4% | **100.0%** (13/13) | **100.0%** (10/10) | **NO** (include/graph_planner.h passes MSVC cl.exe /Zs with 0 errors; C++ STL/vtable C-pseudo lowering prevents direct full .exe recompilation without C++ class reconstruction) |
| `03-csharp-order-engine` (C#: Interfaces + Abstract/Concrete Policies + Recursive BundleItem Tree + 6-State FSM + Generic RingLedger<T>) | .NET Framework 4.0 csc.exe /optimize+ /debug- (no PDB, managed PE) -> AutoReverse + ilspycmd 9.1.0.7988 (ICSharpCode.Decompiler) | 24 / 24 | 75 / 71 | 57 / 57 | **86.8%** / 78.6% | **95.3%** / 94.7% | **100.0%** (52/52) | **100.0%** (28/28) | **PASS** (6/6 lines exact) |

## C: 5-State FSM + 8-Round Feistel + Mutual-Recursion Expr Parser + CRC32 (`01-c-fsm-engine`)

- **Compiler:** MSVC cl.exe 14.52 /O1 /link /DEBUG:NONE (stripped PE64)
- **Decompiler:** Windows Ghidra 12.2 (Upgraded ExportDecompiledC) + AutoReverse C Deobf/Splitter
- **Compiled PE Size:** 143,360 bytes
- **Native Windows AutoReverse Time:** 31.06s
- **AutoReverse AST Symbol Hash Table:** 3394 symbols (424 fn, 2914 var, 41 types, 1109 call-edges)
- **AST Control-Flow Breakdown (Original -> Reversed):** if=32->59, switch=4->0, case=18->0, loops=8->19, ternary=4->0, maxNesting=4->6
- **Round-Trip Recompilation:** Not directly compilable — include/fsm_engine.h passes MSVC cl.exe /Zs with 0 errors (6 recovered structs + 47 CRT functions quarantined into crt_runtime.c); full .exe round-trip still requires CRT/printf & Ghidra sub-field (._0_1_) lowering
- **1:1 Behavioral Output Check:** Not matched (0/6)

### Deterministic Ground-Truth Output (Original Windows `.exe`)
```text
SCENARIO=1 STATE=ACTIVE AUTH=1 FEISTEL=0x94B2B460 EXPR=247 CRC=0xE96F8F23
SCENARIO=2 STATE=ACTIVE AUTH=1 FEISTEL=0x1E683DE8 EXPR=66 CRC=0x8AB4C869
SCENARIO=3 STATE=LOCKED AUTH=0 FEISTEL=0xA67B10B3 EXPR=70 CRC=0x07B4E514
SCENARIO=4 STATE=ACTIVE AUTH=1 FEISTEL=0xFCD56760 EXPR=87 CRC=0xC272C5C3
SCENARIO=5 STATE=INIT AUTH=0 FEISTEL=0xABF6C17F EXPR=183 CRC=0x993717BC
SCENARIO=6 STATE=ACTIVE AUTH=1 FEISTEL=0x53D40383 EXPR=41 CRC=0x062E876B
```

### Honest Engineering Audit
- **100% `.rdata` string recovery (up from 53.9% in v0.4.0!):** All 6 policy expressions (`"(12 + 8 * 3) * (7 - 2) + 19"`, etc.) were automatically resolved from raw `0x140017390..0x140017430` addresses into exact C string literals.
- **Headless struct auto-recovery (`FillOutStructureHelper`):** Automatically recovered 6 structs in `include/fsm_engine.h`, including the exact 104-byte `EngineCtx` (`astruct_3`, with 64-byte `RingBuffer.items` + `head`/`count` at `+0x60`/`+0x64`), 16-byte `FrameEvent` (`astruct_4`), and `ExprParser` (`astruct`/`astruct_1`/`astruct_2`).
- **MSVC `cl.exe /Zs` header syntax check PASS (`exit 0`, 0 errors):** 47 static CRT functions quarantined into `crt_runtime.c` (excluded from `CMakeLists.txt`), and all private C++/UCRT prototypes cleanly stripped from `include/fsm_engine.h`.
- **`sbyte` normalized cleanly to `int8_t`** in `FUN_140001230` (Feistel mixer) and `ghidra_types.h`.

### Side-by-Side Code Comparison: Main Entrypoint with Auto-Resolved `.rdata` Policy Strings (`main` -> `FUN_14000151c`)

**Before (Original Source):**
```c
static void run_scenario(
    int id,
    uint32_t seed_a,
    uint32_t seed_b,
    uint8_t priv,
    int tamper_token,
    int send_reset,
    const char *expr
) {
    EngineCtx ctx;
    FrameEvent evs[6];
```

**After (AutoReverse Native Windows Output):**
```c
uint64_t FUN_14000151c(void)

{
  fn_init(1,0x10293847,0x55667788,3,0,0,"(12 + 8 * 3) * (7 - 2) + 19");
  fn_init(2,0xcafebabe,0x11223344,1,1,0,"100 / (3 + 2) + (9 * 4 - 6) % 7");
  fn_init(3,0xabcdef,0x99887766,2,2,0,"((5 + 3) * (2 + 4) - 10) / 2");
  fn_init(4,0x7f6e5d4c,0x3b2a1908,2,3,0,"-15 + (42 - (8 + 4) * 2) * 3");
  fn_init(5,0xdeadbeef,0x1020304,4,2,1,"(18 % 5 + 7) * (6 + (3 * 2))");
  fn_init(6,0x31415926,0x27182818,4,0,0,"((10 + 20) * 3 - (7 * 5)) / 5 + 11");
  return 0;
}
```

## C++17: Polymorphic RuleNode Virtual Hierarchy + GraphPlanner Shortest Path & Recursive DFS (`02-cpp-graph-planner`)

- **Compiler:** MSVC cl.exe 14.52 /O1 /EHsc /std:c++17 /link /DEBUG:NONE (stripped PE64)
- **Decompiler:** Windows Ghidra 12.2 (Upgraded ExportDecompiledC) + AutoReverse C Deobf/RTTI AST
- **Compiled PE Size:** 162,816 bytes
- **Native Windows AutoReverse Time:** 30.00s
- **AutoReverse AST Symbol Hash Table:** 4208 symbols (508 fn, 3601 var, 82 types, 1296 call-edges)
- **AST Control-Flow Breakdown (Original -> Reversed):** if=23->70, switch=5->0, case=22->0, loops=9->15, ternary=8->0, maxNesting=4->7
- **Round-Trip Recompilation:** Not directly compilable — include/graph_planner.h passes MSVC cl.exe /Zs with 0 errors; C++ STL/vtable C-pseudo lowering prevents direct full .exe recompilation without C++ class reconstruction
- **1:1 Behavioral Output Check:** Not matched (0/6)

### Deterministic Ground-Truth Output (Original Windows `.exe`)
```text
CASE=1 REACH=8 COST=23 HOPS=3 RULE=111 TIER=LOW HASH=0x5DF6443E
CASE=2 REACH=8 COST=34 HOPS=4 RULE=-77 TIER=CRITICAL HASH=0xC8D43B4E
CASE=3 REACH=5 COST=34 HOPS=4 RULE=74 TIER=GUARDED HASH=0x331B7EDB
CASE=4 REACH=5 COST=28 HOPS=4 RULE=130 TIER=LOW HASH=0x003AAAC0
CASE=5 REACH=8 COST=42 HOPS=4 RULE=-181 TIER=CRITICAL HASH=0x1871D94C
CASE=6 REACH=4 COST=19 HOPS=2 RULE=85 TIER=GUARDED HASH=0xEB7AE432
```

### Honest Engineering Audit
- **100% `.rdata` `&DAT_` string recovery (up from 60.0% in v0.4.0!):** Short strings `"LOW"`, `"HIGH"`, `"AND"`, and `"XOR"` previously shown as `&DAT_14001b484` / `&DAT_14001b49c` / `&DAT_14001b440` / `&DAT_14001b470` are now resolved directly to clean C string literals.
- **MSVC RTTI C++ classes indexed natively in AST Symbol Hash Table:** `autoreverse symbols out-cpp-v2 --kind type` & `--query ThresholdRule` automatically surface recovered C++ classes: `CompositeAndRule, CompositeXorRule, RangeRule, RuleNode, ThresholdRule` with `rtti=[...]` cues linked directly to constructor/factory `FUN_140001c5c`.
- **MSVC `cl.exe /Zs` header syntax check PASS (`exit 0`, 0 errors):** Static MSVC CRT/STL prototypes quarantined out of `include/graph_planner.h`.

### Side-by-Side Code Comparison: Risk-Tier Switch Classifier with Resolved `&DAT_` Strings (`"LOW"` / `"HIGH"` / `"GUARDED"` / `"ELEVATED"`)

**Before (Original Source):**
```cpp
    for (int i = 0; i < 4; ++i) {
        uint8_t octet = static_cast<uint8_t>((value >> (i * 8)) & 0xFFu);
        hash ^= static_cast<uint32_t>(octet);
        hash *= 0x01000193u;
    }
    return hash;
}

static uint32_t digestRoute(const PathMetrics &m, int ruleScore, const char *tier) {
    uint32_t h = 0x811C9DC5u;
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.cost));
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.hops));
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.reachable));
    h = fnv1aUpdate(h, static_cast<uint32_t>(m.cycles));
    h = fnv1aUpdate(h, static_cast<uint32_t>(ruleScore));
    h = fnv1aUpdate(h, m.edgeMask);
    for (const char *p = tier; *p != '\0'; ++p) {
        h ^= static_cast<uint32_t>(static_cast<unsigned char>(*p));
        h *= 0x01000193u;
    }
    return h;
}

static const char *classifyRiskTier(const PathMetrics &m, int ruleScore, int policyMode) {
    if (m.cost < 0) {
        return "CRITICAL";
    }
    int bucket = 0;
    if (ruleScore >= 40) bucket = 0;
    else if (ruleScore >= 10) bucket = 1;
    else if (ruleScore >= -20) bucket = 2;
    else bucket = 3;
```

**After (AutoReverse Native Windows Output):**
```c
  if (-1 < local_50.field0_0x0) {
    if ((int)param5 < 0x28) {
      if (9 < (int)param5) {
        iVar2 = 1;
        goto LAB_1400024d3;
      }
      param6 = "HIGH";
      iVar2 = 2;
      if ((int)param5 < -0x14) {
        iVar2 = 3;
      }
    }
    else {
      iVar2 = 0;
LAB_1400024d3:
      param6 = "GUARDED";
    }
    if (arg6 == 0) {
      if (iVar2 == 0) {
        param6 = "GUARDED";
        if (local_50.field3_0xc == 0) {
          param6 = "LOW";
        }
        goto LAB_140002566;
      }
      if (iVar2 == 1) {
        param6 = "ELEVATED";
        if (local_50.field1_0x4 < 5) {
          param6 = "GUARDED";
        }
        goto LAB_140002566;
      }
      if (iVar2 != 2) {
LAB_140002536:
        param6 = "HIGH";
        goto LAB_140002566;
      }
LAB_14000253b:
      param6 = "ELEVATED";
      goto LAB_140002566;
    }
    if (arg6 == 1) {
      if (iVar2 == 0) {
        param6 = "ELEVATED";
        if (local_50.field3_0xc < 2) {
          param6 = "LOW";
        }
        goto LAB_140002566;
      }
```

## C#: Interfaces + Abstract/Concrete Policies + Recursive BundleItem Tree + 6-State FSM + Generic RingLedger<T> (`03-csharp-order-engine`)

- **Compiler:** .NET Framework 4.0 csc.exe /optimize+ /debug- (no PDB, managed PE)
- **Decompiler:** AutoReverse + ilspycmd 9.1.0.7988 (ICSharpCode.Decompiler)
- **Compiled PE Size:** 11,264 bytes
- **Native Windows AutoReverse Time:** 21.41s
- **AutoReverse AST Symbol Hash Table:** 358 symbols (29 fn, 267 var, 46 types, 51 call-edges)
- **AST Control-Flow Breakdown (Original -> Reversed):** if=35->33, switch=2->4, case=19->19, loops=7->7, ternary=12->8, maxNesting=4->4
- **Round-Trip Recompilation:** Compiled — Zero manual edits to any decompiled .cs file; 0 warnings, 0 errors with .NET 8 Roslyn SDK
- **1:1 Behavioral Output Check:** PASS (6/6 lines byte-for-byte identical)

### Deterministic Ground-Truth Output (Original Windows `.exe`)
```text
ORDER=101 STATUS=FULFILLED SUBTOTAL=78269 TAX=5082 FINAL=72394 RISK=29 DIGEST=0x9C4DC8DC
ORDER=102 STATUS=REJECTED SUBTOTAL=130000 TAX=18720 FINAL=143520 RISK=146 DIGEST=0xC51B54D5
ORDER=103 STATUS=REJECTED SUBTOTAL=97269 TAX=16368 FINAL=103911 RISK=84 DIGEST=0x113D875C
ORDER=104 STATUS=FULFILLED SUBTOTAL=114269 TAX=8571 FINAL=99987 RISK=14 DIGEST=0x40F5832D
ORDER=105 STATUS=RISKHOLD SUBTOTAL=36000 TAX=2904 FINAL=38104 RISK=69 DIGEST=0xF26978D3
ORDER=106 STATUS=REJECTED SUBTOTAL=0 TAX=0 FINAL=0 RISK=0 DIGEST=0x54F9AA10
```

### Honest Engineering Audit
- Maintains **100% round-trip recompilation & byte-for-byte 1:1 behavioral equivalence (6/6 orders exact)** with zero edits, **95.3% structural Dice**, **100% constants (52/52)**, and **100% strings (28/28)**.

### Side-by-Side Code Comparison: 6-State Order Lifecycle State Machine (`OrderProcessor.AdvanceLifecycle`)

**Before (Original Source):**
```csharp
            }
            return hash;
        }
    }

    public sealed class OrderResult
    {
        public int OrderId;
        public OrderState FinalState;
        public int SubtotalCents;
        public int TaxCents;
        public int FinalCents;
        public int RiskScore;
        public uint Digest;
    }

    public sealed class OrderProcessor
    {
        private readonly List<IPricingPolicy> _policies;
        private readonly IRiskCheck _riskCheck;

        public OrderProcessor(List<IPricingPolicy> policies, IRiskCheck riskCheck)
        {
            _policies = policies;
            _riskCheck = riskCheck;
        }

        private static int LookupTaxRateBps(string regionCode)
        {
            if (regionCode == "US") return 825;
            if (regionCode == "EU") return 2000;
            if (regionCode == "APAC") return 1000;
            if (regionCode == "HIGH_RISK") return 1500;
            return 500;
        }

        private OrderState AdvanceLifecycle(
            OrderRequest req,
            int subtotalCents,
            int riskScore,
            int restrictedCount,
            RingLedger<OrderAuditEntry> ledger)
        {
            OrderState state = OrderState.Draft;
            ledger.Push(new OrderAuditEntry(state, subtotalCents, "INIT"));

            for (int step = 0; step < 5; step++)
            {
                switch (state)
                {
                    case OrderState.Draft:
                        if (subtotalCents > 0 && req.Items.Count > 0)
                        {
                            state = OrderState.Validated;
                            ledger.Push(new OrderAuditEntry(state, req.Items.Count, "VALID"));
                        }
                        else
                        {
                            state = OrderState.Rejected;
                            ledger.Push(new OrderAuditEntry(state, -1, "EMPTY"));
                        }
                        break;

                    case OrderState.Validated:
                        if (riskScore >= 75)
                        {
                            state = OrderState.Rejected;
                            ledger.Push(new OrderAuditEntry(state, riskScore, "RISK_REJECT"));
```

**After (AutoReverse Native Windows Output):**
```csharp
	private OrderState AdvanceLifecycle(OrderRequest req, int subtotalCents, int riskScore, int restrictedCount, RingLedger<OrderAuditEntry> ledger)
	{
		OrderState orderState = OrderState.Draft;
		ledger.Push(new OrderAuditEntry(orderState, subtotalCents, "INIT"));
		for (int i = 0; i < 5; i++)
		{
			switch (orderState)
			{
			case OrderState.Draft:
				if (subtotalCents > 0 && req.Items.Count > 0)
				{
					orderState = OrderState.Validated;
					ledger.Push(new OrderAuditEntry(orderState, req.Items.Count, "VALID"));
				}
				else
				{
					orderState = OrderState.Rejected;
					ledger.Push(new OrderAuditEntry(orderState, -1, "EMPTY"));
				}
				break;
			case OrderState.Validated:
				if (riskScore >= 75)
				{
					orderState = OrderState.Rejected;
					ledger.Push(new OrderAuditEntry(orderState, riskScore, "RISK_REJECT"));
				}
				else if (riskScore >= 40 || restrictedCount >= 3)
				{
					orderState = OrderState.RiskHold;
					ledger.Push(new OrderAuditEntry(orderState, riskScore, "HOLD"));
				}
				else
				{
					orderState = OrderState.Approved;
					ledger.Push(new OrderAuditEntry(orderState, riskScore, "AUTO_OK"));
				}
				break;
			case OrderState.RiskHold:
				if (req.ManualOverride && riskScore < 70)
				{
					orderState = OrderState.Approved;
					ledger.Push(new OrderAuditEntry(orderState, riskScore, "OVERRIDE_OK"));
					break;
				}
				ledger.Push(new OrderAuditEntry(orderState, riskScore, "HOLD_STAY"));
				return orderState;
			case OrderState.Approved:
				orderState = OrderState.Fulfilled;
				ledger.Push(new OrderAuditEntry(orderState, req.OrderId, "SHIP"));
				return orderState;
			case OrderState.Fulfilled:
			case OrderState.Rejected:
				return orderState;
			}
		}
		return orderState;
	}
```

## Before (`v0.4.0`) vs After (`v0.5.0-dev`) Fidelity Delta on Windows 11

| Metric | C (`fsm_engine.exe`) `v0.4.0` -> `v0.5.0-dev` | C++17 (`graph_planner.exe`) `v0.4.0` -> `v0.5.0-dev` | C# (`OrderEngine.exe`) `v0.4.0` -> `v0.5.0-dev` |
|---|---|---|---|
| **String Preservation** | 53.9% (7/13) -> **100.0% (13/13)** (**+46.1%**) | 60.0% (6/10) -> **100.0% (10/10)** (**+40.0%**) | **100.0% (28/28)** -> **100.0% (28/28)** |
| **Constant Preservation** | 97.4% (38/39) -> **97.4% (38/39)** | **100.0% (13/13)** -> **100.0% (13/13)** | **100.0% (52/52)** -> **100.0% (52/52)** |
| **Structural (ID-Norm) Dice** | 69.3% -> **76.0%** (**+6.7%**) | 57.0% -> **57.6%** (+0.6%) | **95.3%** -> **95.3%** |
| **Lexical Dice** | 45.0% -> **48.2%** (**+3.2%**) | 38.1% -> **39.1%** (+1.0%) | **86.8%** -> **86.8%** |
| **MSVC `cl.exe /Zs` Header Check** | FAIL (>100 errors) -> **PASS (`exit 0`, 0 errors)** | FAIL (>100 errors) -> **PASS (`exit 0`, 0 errors)** | N/A (`dotnet build` **PASS**, 0 warnings/errors) |
| **Recovered Structs (`FillOutStructureHelper`)** | 0 -> **6 structs** (exact 104B `EngineCtx`, 16B `FrameEvent`, `ExprParser`) | 0 -> **1+ structs** (`astruct`) | All 17 classes/interfaces/enums/generics |
| **MSVC RTTI Classes in AST Symbol Table** | N/A (ISO C) | 0 -> **5/5 classes** (`CompositeAndRule`, `CompositeXorRule`, `RangeRule`, `RuleNode`, `ThresholdRule`) | 28 CLR types |
| **Static CRT Quarantined (`crt_runtime.c`)** | 0 -> **47 funcs quarantined** (user code starts in `part_001.c`) | 0 -> **CRT quarantined** (user code starts in `part_001.c`) | Clean `src/dotnet/` project |
| **Round-Trip 1:1 Stdout Equivalence** | Header PASS; full `.exe` needs CRT/sub-field lowering | Header PASS; C++ STL/vtable C-pseudo | **PASS (6/6 byte-for-byte exact, 0 edits)** |
