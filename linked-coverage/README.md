# Linked-PE Offline Compatibility & Compile Report (`static-recomp/linked-coverage/`)

Evaluates `static-recomp/linked/` (`PEImage`, `check_ranges`, `lift_linked`) read-only on the **exact same deterministic 5,000-range `.pdata` sample** (`1,687,835` B, `397,906` insns) as `static-recomp/coverage/coverage_check.py` for the verified local Florida Driving Sim executable (`game_scarlett_master.exe`, SHA-256 `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`, matched against `launcher-state.json` and `coverage/aggregate_report.json`).

Prior 20-candidate compile sample report is preserved in [aggregate_report_prev_20compile.json](aggregate_report_prev_20compile.json).

## Reproducible Command

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_linked_coverage.py --samples 5000 --compile-all
```

Outputs [aggregate_report.json](aggregate_report.json). Uses one memoized `_BoundedAnalyzer` subclass inside `check_linked_coverage.py` (never editing `static-recomp/linked/`), verified `20/20` exact parity (`0` mismatches) against unmodified `check_ranges()`. Completed in `77.8s` (`PEImage` load `0.30s`), `55,073` memoized functions, `2,126 MiB` peak RSS (`nice -n 15`, 1 thread), `hygiene_check.passed = true` (`0` hex tokens, paths, details, bytes, or disassembly).

## Static Compatibility vs. Compile Success (`5,000` ranges, `1,687,835` B, `397,906` insns)

| Stage | Ranges | % Sampled | Bytes | % Sampled | Insns | % Sampled | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `pilot` baseline (`coverage`) | `14` | `0.28%` | `2,271` | `0.13%` | `699` | `0.18%` | Syntactic only |
| `linked` self-compatible (static) | `1,609` | `32.18%` | `156,458` | `9.27%` | `46,630` | `11.72%` | `295` ref `.rdata` |
| `linked` full-closure compatible (static) | `117` | `2.34%` | `8,649` | `0.51%` | `2,682` | `0.67%` | `25` ref `.rdata`; `1,492` self-OK are callee-blocked |
| **`lift_linked` + `arm64 -c` `.o` verified** | **`91`** | **`1.82%`** | **`7,333`** | **`0.43%`** | **`2,300`** | **`0.58%`** | **`77.8%` of candidates (`84.8%` bytes); `0` with `.rdata`** |

### Compile-All Failure & Architecture Breakdown (`117` full-closure candidates)

- **Lifted & compiled to verified Mach-O `arm64` `MH_OBJECT`**: `91` (`7,333` B, `2,300` insns).
- **Architecture mismatches**: `0`. **`clang -arch arm64 -O2 -std=c11 -c` failures**: `0`.
- **Lift failures**: `26` (`1,316` B, `382` insns) — all `26` rejected with `data_limit` (immutable `.rdata` region exceeds existing `MAX_DATA_BYTES = 8 MiB`).
- No linking, execution, or artifact retention occurred.

### Exact Overlap vs. `pilot`

- **Self (static)**: `12` both (`2,244` B), `2` `pilot`-only (`27` B, `chained_unwind`), `1,597` `linked`-self-only (`154,214` B), `3,389` neither (`1,531,350` B).
- **Full closure (static)**: `12` both (`2,244` B), `2` `pilot`-only (`27` B, `chained_unwind`), `105` `linked`-full-only (`6,405` B), `4,881` neither (`1,679,159` B).

### Top Verbatim `Issue.code` Blockers

- **Self (`any` in `5,000`)**: `unsupported` `2,103`, `mutable_data` `1,971`, `indirect_branch` `864`, `code_address` `559`, `absolute_address` `210`, `bad_flow` `13`, `loader_data` `12`, `exception_handler` `11`, `chained_unwind` `9`, `stack_abi` `5`, `stack_mismatch` `3`.
- **Callee-blocked (`1,609` self-OK)**: `mutable_data` `1,323`, `unsupported` `1,264`, `indirect_branch` `1,173`, `absolute_address` `1,012`, `loader_data` `959`, `exception_handler` `894`, `code_address` `367`, `bad_flow` `70`, `stack_mismatch` `56`, `closure_limit` `27`, `stack_abi` `18`, `dynamic_stack` `5`.

## `region-view` Fallback on Pure `data_limit` Refusals

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_region_view.py --samples 5000
```

Writes separate report [aggregate_report_region_view.json](aggregate_report_region_view.json) (preserving [aggregate_report.json](aggregate_report.json) and [aggregate_report_prev_20compile.json](aggregate_report_prev_20compile.json)). Keeps `linked.MAX_DATA_BYTES = 8 MiB` untouched; falls back to `region_view.lift_linked_view()` strictly on pure `data_limit` refusals.

- **Original `lift_linked` only**: `91` ranges (`1.82%`), `7,333` B (`0.4345%`), `2,300` insns (`0.578%`).
- **`lift_linked_view` fallback (`data_limit` only)**: **`26 / 26` lifted & compiled** to verified Mach-O `arm64` `MH_OBJECT` (`1,316` B, `382` insns, `0` refusals, `0` compile errors, `0` arch mismatches).
- **Combined total**: **`117 / 117` (`100%` of full-closure candidates)**, `2.34%` of `5,000` sampled ranges, `8,649` B (`0.5124%`), `2,682` insns (`0.674%`).
- **Fallback manifest & source checks (`26 / 26`)**: `embedded_data_bytes == 0`, `mode == external_readonly_pe_view`, `linked_embedded_cap_bytes == 8 MiB`, target SHA-256 matched, zero embedded `x64_ro_` arrays (`27,898–35,925` B C source referencing `1` slice of `8,709,712` virtual B).
- **Resources & hygiene**: `56.7s`, `818.9 MiB` peak RSS (`nice -n 15`, 1 thread), `hygiene_check.passed = true` (no linking, execution, or retained target code/data/addresses).

## `mutable-view` Incremental Effect on the Identical `5,000`-Range Sample

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_mutable_coverage.py --samples 5000 --max-new-compiles 200
```

Writes separate report [aggregate_report_mutable_view.json](aggregate_report_mutable_view.json) (preserving all earlier reports). Reuses read-only cached section/reloc metadata in-process (`10/10` exact parity vs unmodified `MutableAnalyzer`) and leaves `MAX_MUTABLE_BYTES = 16 MiB` untouched.

- **Static `self_compatible`**: `2,079 / 5,000` (`41.58%`, `+470` / `+70,523 B` over `1,609`).
- **Static `full_closure_compatible`**: `275 / 5,000` (`5.50%`, `+158` / `+11,938 B` over `117`; `0` lost).
- **Exact compile check on ALL `158` new candidates (unsampled, `<= 200` cap)**:
  - **`36 / 158` (`1,204 B`, `448` insns)** lifted & compiled cleanly to verified Mach-O `arm64` `MH_OBJECT` (`0` embedded payload, `0` compile/arch errors) — all `backed_data_only` (`1–5` slices, `16–242 B` total).
  - **`122 / 158` (`10,734 B`, `3,171` insns)** refused with **`mutable_limit`** — all `122` touch the single `64,787,984 B` unbacked `.data` BSS tail (`120` BSS-only, `2` backed+BSS).
- **Combined exact compiled**: **`153 / 5,000` (`3.06%`, `9,853 B` / `0.5838%`)** vs `117` (`2.34%`, `8,649 B` / `0.5124%`).
- **Resources & hygiene**: `112.8s`, `1,307.9 MiB` peak RSS (`nice -n 15`, 1 thread), `hygiene_check.passed = true`.

## Sparse `mutable-view` v1.1 Retest (`16 MiB` Page Budget vs. `512 MiB` Virtual Cap)

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_mutable_sparse.py --samples 5000
```

Writes separate report [aggregate_report_mutable_sparse.json](aggregate_report_mutable_sparse.json) (all prior outputs preserved). Enforces `MAX_MUTABLE_BYTES = 16 MiB` (file-backed/allocated page budget) and `MAX_MUTABLE_VIRTUAL_BYTES = 512 MiB` (sparse virtual span, `4 KiB` lazy pages) untouched.

- **All `158` incremental candidates**: **`158 / 158` lifted & compiled** to verified Mach-O `arm64` `MH_OBJECT` (`11,938 B`, `3,619` insns; `0` failures, `0` arch mismatches, `0` embedded payload).
  - **`122` former `mutable_limit` refusals**: **`122 / 122` recovered** (`10,734 B`, `3,171` insns; raw `120–536 B`, virtual `64.79 MB`).
  - **`36` prior backed-only**: **`36 / 36` confirmed** (`1,204 B`, `448` insns; raw/virtual `16–242 B`).
- **Combined vs. prior `153`**: **`275 / 5,000` (`5.50%`, `20,587 B` / `1.2197%`, `6,301` insns)** = **`158` recompiled here + `117` carried-forward baseline** (`91` `linked` + `26` `region-view`, `8,649 B`, **not** recompiled in this run). Delta vs prior `153` (`9,853 B`): **`+122` ranges / `+10,734 B`**.
- **Resources & hygiene**: `124.4s`, `787.1 MiB` peak RSS (`nice -n 15`, 1 thread), `hygiene_check.passed = true` (`0` hex tokens, paths, details, bytes, or disassembly).

## `combined/combine.py` on the Exact `5,000`-Range Sample

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_combined_coverage.py --samples 5000
```

Writes separate report [aggregate_report_combined.json](aggregate_report_combined.json) (all prior outputs preserved). Enforces all safety caps untouched (`16 MiB` page budget, `512 MiB` virtual cap) and verifies `10/10` exact parity vs unmodified `CombinedAnalyzer`.

- **Self-compatible**: **`2,826 / 5,000` (`56.52%`, `435,271 B` / `25.79%`, `116,134` insns)** — **`+747` (`+208,290 B`)** vs prior `2,079`, `0` lost.
- **Full-closure compatible**: **`458 / 5,000` (`9.16%`, `53,805 B` / `3.19%`, `14,315` insns)** — **`+183` (`+33,218 B`)** vs prior `275`, `0` lost.
- **Individual compile-only check (ALL `458` tested, `-ffp-contract=off -Wall -Wextra -Werror -c`)**:
  - **`455 / 458`** lifted & compiled to verified Mach-O `arm64` `MH_OBJECT` (**`9.10%` of sampled ranges, `53,149 B` / `3.15%`, `14,142` insns**): `275/275` prior + `180/183` new (all `180` have SIMD in closure). `0` compile errors, `0` arch mismatches, `0` embedded payloads (`48.4–144.3 KiB` C source), `455/455` SHA-256 & budget checks passed.
  - **`3 / 458` refusals (`656 B`)**: all **`too_many_args`**.
- **Main remaining blockers**: self (`2,174` ranges) = `unsupported` `1,001`, `indirect_branch` `864`, `code_address` `559`, `unsupported_precision` `213`, `absolute_address` `210`; callee-blocked (`2,368` self-OK) = `unsupported` `2,146`, `indirect_branch` `2,107`, `absolute_address` `1,845`, `loader_data` `1,747`, `exception_handler` `1,567`, `code_address` `757`, `unsupported_precision` `456`, `loader_reloc` `308`.
- **Resources & hygiene**: `200.7s`, `1,370.3 MiB` peak RSS (`nice -n 15`, 1 thread), `hygiene_check.passed = true` (no linking, execution, or retained game code/assets/addresses/details).

## Blocker Planning Pass (`plan_blockers.py`, Read-Only, No Recompile)

```bash
nice -n 15 python3 static-recomp/linked-coverage/plan_blockers.py --samples 5000
```

Writes [aggregate_report_blocker_plan.json](aggregate_report_blocker_plan.json) (`60.8s`, `649.5 MiB` RSS, `hygiene_check.passed = true`).

- **Partition (`5,000` ranges, `1,687,835 B`)**: real compiled baseline (not rerun) `455` (`9.10%`, `53,149 B`); static full-closure `458` (`9.16%`, `53,805 B`); complete blocked closures analyzed `4,124` (`82.48%`, `1,351,585 B`); **uncertain/capped excluded** `418` (`8.36%`, `282,445 B` — `bad_flow` `321`, `closure_limit` `86`, `chained_unwind` `14`, `no_unwind` `1`, `unknown_data` `1`).
- **Top single-blocker opportunity bounds (NOT compile coverage)**: `indirect_branch` `+308` (`+85,036 B`), `unsup_bmi_bitmanip` `+172` (`+27,259 B`), `unsupported_precision` `+32` (`+21,514 B`), `unsup_lock_atomic` `+11` (`+1,067 B`), `exception_handler` `+11` (`+4,523 B`), `code_address` `+9` (`+246 B`).
- **Top pair-blocker bounds (pair-only / cumulative w/ singles)**: `indirect_branch + unsup_bmi_bitmanip` `+102` / **`+582` (`+147,007 B`)**; `unsup_bmi_bitmanip + unsup_simd_vec_other` `+44` / **`+217` (`+36,828 B`)**; `code_address + indirect_branch` `+51` / `+368`; `indirect_branch + unsup_lock_atomic` `+34` / `+353`; `indirect_branch + unsupported_precision` `+19` / `+359`.
- **Priority**: (1) `unsup_bmi_bitmanip` (highest-ROI pure-ISA step, zero ABI/runtime change); (2) `indirect_branch` (#1 overall range/byte unlock); (3) `unsup_simd_vec_other` + `unsupported_precision` (`rcp`/`rsqrt` `495` self insts).

## `bitops/bitops.py` on the Identical `5,000`-Range Sample

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_bitops_coverage.py --samples 5000 --max-compiles 750
```

Writes [aggregate_report_bitops.json](aggregate_report_bitops.json) (all prior reports preserved). Verifies `10/10` exact parity vs unmodified `bitops` analyzer; **0 carried forward** — all `622` full-closure candidates recompiled individually (`-ffp-contract=off -Wall -Wextra -Werror -c`).

- **Self-compatible**: **`3,058 / 5,000` (`61.16%`, `534,676 B` / `31.68%`)** — **`+232` (`+99,405 B`)** vs `combined` (`2,826`), **`0` lost**.
- **Full-closure compatible**: **`622 / 5,000` (`12.44%`, `76,827 B` / `4.55%`)** — **`+164` (`+23,022 B`)** vs `combined` (`458`), **`0` lost**.
- **Individual compile-only (`622/622` tested)**: **`619 / 622`** verified Mach-O `arm64` `MH_OBJECT` (**`12.38%` ranges, `76,171 B` / `4.51%`, `20,640` insns**; **`+164` / `+23,022 B` vs `455`**; `164` with bitops, `233` with SIMD, `0` compile/arch errors, `0` embedded payloads). `3 / 622` (`656 B`) refused with `too_many_args`.
- **Remaining self integer blockers**: `unsup_lock_atomic` `264` ranges (`844` insts: `lock cmpxchg` `449`, `lock dec` `208`, `lock inc` `127`), `unsup_seg_gs_tls_0x58` `209` (`1,559`), `unsup_trap_int3_ud2` `94` (`123`), remaining `unsup_bmi_bitmanip` `43` (`55`: `mulx` `25`, `bzhi` `12`, `bts` `8`, `btr` `5`), `unsup_atomic_no_lock` `35` (`58` `xchg`). Overall #1 self code is now `indirect_branch` (`864` vs `unsupported` `657`).
- **Resources & hygiene**: `232.0s`, `1,535.9 MiB` peak RSS (`nice -n 15`, 1 thread), `hygiene_check.passed = true`.

## `bitops` v1.1 Incremental Delta (`+mulx`, `bzhi`, `bts`, `btr`)

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_bitops_v11_delta.py --samples 5000
```

Writes [aggregate_report_bitops_v11.json](aggregate_report_bitops_v11.json) (all prior artifacts preserved). Recomputes static membership across all `5,000` ranges (`10/10` exact parity vs unmodified v1.1 analyzer) and freshly compiles every changed closure.

- **Static delta vs v1.0**: `self` = `3,069` (`61.38%`, `544,088 B`; **`+11` / `+9,412 B`**); `full_closure` = `628` (`12.56%`, `80,262 B`; **`+6` / `+3,435 B`**). Unchanged static set matches v1.0 exactly (`622` ranges, `76,827 B`).
- **Freshly compiled (`6` changed closures)**: **`6/6` verified Mach-O `arm64` `MH_OBJECT`** (`+3,435 B`, `+740` insns; `3` with SIMD; `mulx` `3`, `bts` `1`, `btr` `1`, `bzhi` `1`; `0` errors/embedded payload).
- **Combined total vs v1.0 (`619`, `76,171 B`)**: **`625/5,000` (`12.50%`, `79,606 B` / `4.72%`, `21,380` insns)** = **`6` freshly compiled + `619` carried forward from v1.0** (not recompiled).
- **Remaining bitmanip self mnemonics**: `lzcnt` `3`, `blsi` `1`, `btc` `1`. `69.1s`, `1,287.8 MiB` RSS, `hygiene_check.passed = true`.

## `switch/adapter.py` vs. `bitops` v1.1 (`625/5,000`, `79,606 B`)

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_switch_coverage.py --samples 5000
```

Writes [aggregate_report_switch.json](aggregate_report_switch.json) (all earlier reports preserved). Uses `import adapter as bo` (`bo.cb.CombinedAnalyzer`, `fn.switches`), deduplicating `unproven_switch + indirect_branch` once per RVA.

- **Proven switch tables**: `38` sampled `self` ranges (`42` tables, `3–17` entries), `644` of `56,303` memoized functions (`925` tables).
- **Static delta vs v1.1**: `self` = `3,083` (`61.66%`, `549,431 B`; **`+14` / `+5,343 B`**); `full_closure` = `631` (`12.62%`, `81,028 B`; **`+3` / `+766 B`**). Unchanged static set matches v1.1 exactly (`628` ranges, `80,262 B`).
- **Freshly compiled (`3` changed closures, `4` tables, `4–65` entries)**: **`3/3` verified Mach-O `arm64` `MH_OBJECT`** (`+766 B`, `+189` insns; `0` errors/embedded payload).
- **Combined vs `625` (`79,606 B`)**: **`628/5,000` (`12.56%`, `80,372 B` / `4.76%`, `21,569` insns)** = **`3` freshly compiled + `625` carried forward from v1.1** (not recompiled).
- **Remaining indirect (deduplicated once per RVA)**: `self` = `2,047` instances (`847` ranges): **`1,961` indirect calls (`796` ranges)** vs **`86` unproven indirect jumps (`85` ranges)**, `0` other jumps. Callee on `self_ok`: `2,237` ranges (`2,115` indirect calls, `2,098` unproven jumps).
- **Resources & hygiene**: `131.3s`, `2,459.1 MiB` RSS (`nice -n 15`, 1 thread), `10/10` parity, `hygiene_check.passed = true`.

## `call-targets/call_targets.py` vs. `switch/adapter.py` (`628/5,000`, `80,372 B`)

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_call_targets_coverage.py --samples 5000
```

Writes [aggregate_report_call_targets.json](aggregate_report_call_targets.json) (all earlier reports preserved). Uses `import call_targets as bo`, deduplicating `unproven_call`/`unproven_switch`/`indirect_branch` once per RVA.

- **Delta vs `628` (`80,372 B`)**: **`+0` self (`3,083`), `+0` full closure (`631`), `+0` freshly compiled** (`unchanged_static_matches_switch_exact = true`; all `628` compiled ranges carried forward from `switch`, not recompiled).
- **Proven pointer calls**: `0` in sampled `self` ranges (`0` constant, `0` table); `2` across all `56,465` memoized functions (`2` table sites).
- **Unresolved call categories (aggregate only)**: `self` = `1,961/1,961` (`796` ranges) `not_constant_or_bounded_ro_table` (vtable/callback/object-ptr calls); `callee_on_self_ok` = `117,960` (`2,114` ranges) `not_constant_or_bounded_ro_table`, `238` (`56`) `other_unproven_call`, `8` (`6`) `table_entry_null`, `6` (`3`) `table_entry_not_relocated_ptr`.
- **Resources & hygiene**: `261.3s`, `3,044.0 MiB` RSS (`nice -n 15`, 1 thread), `10/10` small-range parity, `hygiene_check.passed = true` (no raw details, addresses, code, or linking/execution).

## `precision/precision.py` (`estimates=False` vs. `True`) vs. `628 / 80,372 B`

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_precision_coverage.py --samples 5000
```

Writes [aggregate_report_precision.json](aggregate_report_precision.json) (all earlier reports preserved). Runs `bo.set_estimates(False)` and `bo.set_estimates(True)` sequentially in independent fresh subprocesses with fail-closed `launcher-state.json` path & SHA-256 verification.

| Mode | Static Self (Δ) | Static Full (Δ) | Fresh Compile (changed only) | Combined Total vs `628` (`80,372 B`) | Regressions |
|---|---|---|---:|---:|---:|
| `estimates=False` (double/half exact) | `3,102` (`+19`, `+9,770 B`) | `637` (`+6`, `+1,751 B`) | **`6/6`** (`+1,751 B`, `+450` insns) | **`634/5,000` (`12.68%`, `82,123 B` / `4.87%`)** | `0` |
| `estimates=True` (default, `+rcp/rsqrt`) | `3,183` (`+100`, `+81,063 B`) | `668` (`+37`, `+22,498 B`) | **`35/37`** (`+19,922 B`, `2` `too_many_args`) | **`663/5,000` (`13.26%`, `100,294 B` / `5.94%`)** | `0` |

- **Split of `35` compiled gains in `estimates=True`**: `6` exact-only (`1,751 B`), **`19` requiring estimates in self (`16,118 B`)**, **`10` requiring estimates in callees only (`2,053 B`)**. `2` static gains (`2,576 B`) failed `translate()` with `too_many_args`.
- **Estimate delta (`True - False`)**: `+81` self (`+71,293 B`), `+31` full static (`+20,747 B`), **`+29` compiled (`+18,171 B`)**. `unsupported_precision` drops to **`0`** in both self and callee-on-`self_ok` when `estimates=True` (`185` self / `335` callee remain when `False`).
- **Baseline carryover & checks**: `unchanged_static_matches_631_exact = true` in both modes; `628` baseline ranges (`80,372 B`) carried forward (not recompiled). All `6/6` and `35/35` compiled objects verified Mach-O `arm64` `MH_OBJECT`, `0` embedded payload, budgets & SHA-256 matched.
- **Resources & hygiene**: `263.9s` / `3,044.3 MiB` (`False`), `276.2s` / `3,049.0 MiB` (`True`), `10/10` small-range parity each, `hygiene_check.passed = true` (no addresses, game bytes, translated code, or link/exec).

## `dispatch/dispatch.py` STRICT Mode & `opportunities()` Upper Bounds

```bash
nice -n 15 python3 static-recomp/linked-coverage/check_dispatch_coverage.py --samples 5000
```

Writes [aggregate_report_dispatch.json](aggregate_report_dispatch.json) (all prior reports preserved). STRICT mode only (zero conditional rules); preserves `dispatch.closure()` argument proofs verbatim (`10/10` exact parity vs unmodified `bo.check_ranges()`). Fail-closed `launcher-state.json` path & SHA-256 verified.

- **Baseline check**: `unchanged_static_matches_668_exact = true`, **`0` regressions** (`663` / `100,294 B` carried forward from `precision`, not recompiled).
- **STRICT static delta vs `precision` (`estimates=True`)**: `self` = `3,198` (`63.96%`, `638,341 B`; **`+15` / `+7,847 B`**); `full_closure` = `673` (`13.46%`, `103,665 B`; **`+5` / `+139 B`**).
- **Proof vs. `lea`-only split**: **all `5` (`139 B`, `32` insns) are `known_address_lea_only_no_new_proof`** (`0` `argument`, `0` `checked`, `0` `pointer_tail` proofs in sampled ranges; `476` self ranges took a known function address via `lea`).
- **Fresh compile (`5/5` changed strict candidates)**: **`5/5` verified Mach-O `arm64` `MH_OBJECT`** (`+139 B`, `+32` insns; `conditional == false`, `0` embedded payload, SHA-256 & budgets OK). Combined strict total: **`668 / 5,000` (`13.36%`, `100,433 B` / `5.95%`, `25,625` insns)**.
- **`bo.opportunities()` (upper bounds ONLY, NEVER coverage)**: `strict` `673` (`103,665 B`); **`calls_only` `209` (`4.18%`, `40,414 B` / `2.39%`, `488` sites, `1–79`/range)**; **`calls_and_jumps` `96` (`1.92%`, `14,789 B` / `0.88%`, `236` sites, `1–13`/range)**; `blocked` `4,022` (`1,528,967 B`).
- **Resources & hygiene**: strict `442.7s`, opportunities `460.2s`, total `906.2s`, `3,770.6 MiB` RSS (`nice -n 15`, 1 thread), `hygiene_check.passed = true`.

## Limitations

Static analyzer acceptance and compile-only `arm64` `.o` verification are distinct from runtime correctness, Win64 OS/API semantics, linking, or full-title executability. The shared `pilot/lift_x86_64.py` now maps `"ns": "ns"` directly.
