# Independent Unit-Compilation Coverage (`static-recomp/unit-coverage/`)

Measures how many of the identical deterministic `5,000`-range FDS `.pdata` sample functions translate and compile as **independent ARM64 Mach-O object units with unresolved dependencies remaining**, using:
- `static-recomp/imports/imports.py` (v1.0, on `modules/modules.py` v1.0 ABI 1)
- `static-recomp/vector-extra/vector_extra.py` (v1.0, on `atomics/atomics.py` v1.1)

> **Strictly separate metric:** Independent unit compilation is **NOT** strict full-closure coverage and does **NOT** establish linkability or runtime executability. Never combine or add these counts with strict coverage counts.

Fail-closed target guard verifies Florida Driving Sim `launcher-state.json` `executablePath` (`game_scarlett_master.exe`) and pinned SHA-256 `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`. Strict mode only (`rules=None`), single low-priority worker (`nice -n 15`), temporary `clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror -include-pch guest.pch -c`, zero linking/execution, aggregate counts only (zero title bytes, code, addresses, RVAs, DLL/import names, diagnostics, translated C source, or object files retained).

## Reproduce

```bash
nice -n 15 python3 static-recomp/unit-coverage/check_unit_coverage.py
```

Report: [aggregate_report_unit_coverage.json](aggregate_report_unit_coverage.json).

## Upstream Integration Shim (Non-Mutating)

`vector_extra.py` v1.0 (and `atomics.py` v1.1) omit `Unproven` at module top level, whereas `imports.py` catches `backend.Unproven` when proving register-loaded indirect import calls (`mov reg, [slot]; call reg`). Without modifying any sibling file, `check_unit_coverage.py` wraps the loaded backend in a non-mutating `_BackendProxy` supplying `Unproven = vector_extra.jump_tables.Unproven` (asserted identical to `dp.Unproven` and `ct.Unproven`).

Read-only caches accelerate `immutable_regions`, `mutable_regions`, and `_data_problem` (`0` parity mismatches) **without** clearing `insns`, `stmts`, or `states` (required by `modules.py` before emitting C).

## Results (`5,000` Sampled Ranges, `1,687,835 B`)

| Metric | Value | Notes |
|---|---:|---|
| Compiled independent units | **`3,429 / 5,000`** (`68.58%`) | `777,392 B` (`46.06%`), `196,843` insns, `0` conditional |
| Refused | `1,571 / 5,000` (`31.42%`) | `910,443 B` |
| Compile failed | **`0`** | `0` halvings across `79` 64-record PCH batches |
| Mach-O `arm64` `MH_OBJECT` verified | **`79 / 79` batches** | `0` arch mismatches, `0` foreign symbols, `3,429/3,429` unit symbols defined |
| Supported imports | **`33 / 587`** | `563` named, `24` ordinal, `68` unique DLLs (`3` with mappings); generic split: `27` math, `5` memory, `1` string |

### Separate Reference Comparison (NEVER Combined)

| Report | Metric | Ranges | Bytes |
|---|---|---:|---:|
| `fast-coverage/aggregate_report_vector_extra.json` | Strict full-closure (static) | `767` | `132,817` |
| `fast-coverage/aggregate_report_vector_extra.json` | Strict compiled total (`668` carried + `94` fresh) | `762` | `129,585` |
| `fast-coverage/aggregate_report_vector_extra.json` | Strict self-compatible (static) | `3,404` | `748,840` |
| **`unit-coverage/aggregate_report_unit_coverage.json`** | **Independent units compiled (unresolved deps left)** | **`3,429`** | **`777,392`** |

The `+25` delta vs `vector-extra` strict `self_compatible` (`3,404` -> `3,429`) matches exactly the `25` compiled units that reference a supported import.

### Unresolved Dependencies (Aggregate)

- `91` units have `0` `requires`; `3,338` units have `>= 1` (median `2`, max `64`).
- `0` units contain impossible (mid-function) targets.
- `10,362` total `requires` edges across `6,413` unique targets (`1` supported import, `6,412` non-import functions: `51` in-sample units, `5` in-sample refused, `6,356` outside the 5,000-range sample).
- In `nm -g` across the `79` batch objects: `6,395` unique undefined symbols (`1` import + `6,394` non-import; `18` of the `51` in-sample unit targets resolved intra-batch, `33` cross-batch).
- Import usage on compiled units: `25` units reference `1` supported import slot (`25` edges; `2` units have no other function dependencies); `32` of `33` supported slots are unreferenced in this sample.
- `22` refused ranges hit `unknown_import` (`43` raw occurrences).

### Refused Reasons (Deduped Ranges, Top Causes)

`indirect_or_unproven_call_or_switch` (`807`), `code_address` (`521`), `unsupported` (`332`), `absolute_address` (`211`), `unknown_import` (`22`), `stack_abi` (`20`), `stack_mismatch` (`16`), `bad_flow` (`13`), `exception_handler` (`11`), `chained_unwind` (`9`), `loader_reloc` (`8`), `loader_data` (`4`).

## Limitations

- Independent unit compilation says nothing about transitive callees, linkability, or runtime execution.
- Mach-O `arm64` `MH_OBJECT` and `nm -g` symbol checks run per 64-record batch object (not 1-file-per-unit individual `.o` files).
- Only `33` of `587` import slots have native mappings; all other Windows/runtime APIs, ordinals, and delay-loaded imports remain unsupported.
- `vector_extra.py` v1.0 / `atomics.py` v1.1 omit top-level `Unproven`; proxied non-mutatingly here (fixed at source below for subsequent runs).
- No conditional rules supplied; `argument`-kind cross-caller proofs remain refused as single units.

---

## Source Fix: Top-Level `Unproven` Export & Regression Test

Added narrow 1-line `Unproven` re-exports at source (zero other changes to those files):
- `static-recomp/atomics/atomics.py`: `Unproven = dp.Unproven`
- `static-recomp/vector-extra/vector_extra.py`: `Unproven = at.Unproven`
- `static-recomp/thread-local/thread_local.py`: `Unproven = ve.Unproven`

Regression test [test_unproven_export.py](test_unproven_export.py) builds an original PE32+ fixture in a temp dir via `x86_64-w64-mingw32-gcc`/`dlltool` (zero game files) and verifies all three backends directly in `imports.Program` with **no proxy shim**, including register-loaded supported import calls, unresolved/mixed import refusals, and forced `Unproven` raised in `ImportProver.run`. All three passed.

## Dependency-Graph Completeness Check (`rules=None`, No Shim)

Script: [check_depgraph_coverage.py](check_depgraph_coverage.py) | Report: [aggregate_report_depgraph_coverage.json](aggregate_report_depgraph_coverage.json)

```bash
nice -n 15 python3 static-recomp/unit-coverage/check_depgraph_coverage.py
```

Follows out-of-sample dependencies transitively across the identical `5,000` deterministic roots (`MAX_GRAPH_NODES=4096`, `MAX_TOTAL_UNIQUE_NODES=120000`, `23,457` unique nodes analyzed, `173.192s`, `2,836.67 MiB` RSS, `hygiene_check.passed: true`). **Separate metric — never sum with strict full-closure coverage or independent unit compilation.**

| Category | Ranges | Bytes | Notes |
|---|---:|---:|---|
| **Static complete depgraph (all nodes Unit or supported ImportUnit)** | **`843 / 5,000`** (`16.86%`) | **`187,716`** (`11.12%`) | `2,716/2,716` unique nodes emit-verified (`0` failures); `25` with cycles; `0` conditional |
| — Linkable entry signature (`<= 8` host args) | **`837`** | `183,590` | tail reach `<= 72 B` |
| — Non-linkable entry signature (`> 8` host args) | **`6`** | `4,126` | exceeds `linked.ARG_LIMIT` |
| — Complete graphs using supported imports | **`76`** | **`54,899`** | `15` unique supported import slots |
| — Complete graphs without imports | `767` | `132,817` | matches `vector-extra` strict static count separately |
| Self-refused roots | `1,571` | `910,443` | matches prior `unit-coverage` refused count |
| Dependency-refused roots | `2,586` | `589,676` | `0` impossible targets, `0` over-limit |
| Over-limit (`> 4,096` nodes / total cap) | `0` / `0` | `0` / `0` | fail-closed |

Separate reference reports (preserved untouched, **never summed**):
- Independent compiled units (`aggregate_report_unit_coverage.json`): `3,429` (`777,392 B`, `0` compile failed).
- Strict full-closure (`fast-coverage/aggregate_report_vector_extra.json`): `767` static (`132,817 B`) / `762` compiled (`129,585 B`).

### Top Single-Blocker Opportunities (Upper Bounds)

| Sole Observed Blocker Code | Roots | Bytes | Single Refused Node Roots |
|---|---:|---:|---:|
| `indirect_or_unproven_call_or_switch` | `972` | `346,656` | `886` |
| `code_address` | `439` | `66,021` | `438` |
| `unsupported` | `171` | `58,385` | `152` |
| `unknown_import` | `33` | `6,522` | `30` |
| `stack_mismatch` | `27` | `23,848` | `27` |
| `stack_abi` | `25` | `19,167` | `25` |

Top blocker pairs: `absolute_address + unsupported` (`717` roots / `215,789 B`), `code_address + indirect_or_unproven_call_or_switch` (`163` / `195,862 B`), `indirect_or_unproven_call_or_switch + unsupported` (`59` / `27,887 B`). `4` single high-fan-in callee nodes block `919`, `857`, `692`, and `666` sampled roots respectively (no IDs retained). `751` roots reach at least one supported import; `220` reach at least one `unknown_import`.

### Additional Limitations
- C emission (`prog._make`) was verified on all `2,716` unique code nodes in complete graphs; `clang -arch arm64 -c` was not re-run for out-of-sample nodes.
- Single-blocker counts are upper bounds because refused nodes stop decoding their own transitive callees.
- Zero linking, execution, or runtime correctness claims.

---

## Verified Complete-Graph Compilation: `heap.Program` + `vector-extra` (`rules=None`, No Shim)

Script: [check_heap_verified.py](check_heap_verified.py) | Report: [aggregate_report_heap_verified.json](aggregate_report_heap_verified.json)

```bash
nice -n 15 python3 static-recomp/unit-coverage/check_heap_verified.py
```

Uses `static-recomp/heap/heap.py` v1.0 (`37 / 587` supported imports: `4` heap allocators + `33` other CRT) with frozen `vector-extra` v1.0 (`rules=None`, zero proxy shim), analyzes all `5,000` deterministic roots transitively, then **compiles ALL `2,731` unique code + import units** across all complete graphs (including out-of-sample callees) to temporary ARM64 Mach-O `MH_OBJECT` batches with `guest.pch` (`193.51s` total, `22.261s` batch compile, `2,724.84 MiB` peak RSS, `hygiene_check.passed: true`).

| Tracked Metric (Separate — NEVER Summed with Strict) | Ranges | Bytes | Delta vs `imports.Program` `843` |
|---|---:|---:|---:|
| Self-compatible (`unit`) | `3,429 / 5,000` (`68.58%`) | `777,392` | `0` |
| Complete static dependency graph | **`843 / 5,000`** (`16.86%`) | **`187,716`** (`11.12%`) | `0` |
| Complete graph — **verified compiled (`arm64` `MH_OBJECT`)** | **`843 / 843`** (`16.86%`) | **`187,716`** | `0` |
| — Eligible entry signature (`<= 8` host args) | **`837`** | `183,590` | `0` |
| — Non-eligible entry signature (`> 8` host args) | **`6`** | `4,126` | `0` |
| — Complete graphs using heap allocator imports | `0` | `0` | `0` |
| — Complete graphs using non-heap CRT imports only | `76` | `54,899` | `0` |
| — Complete graphs without imports | `767` | `132,817` | `0` |
| Compile failures / impossible deps / over-limit | `0` / `0` / `0` | `0` | `0` |

### Batch Compilation & Symbol Closure Verification (No Linking, No Execution)

- **`2,716` code + `15` import (`0` heap) = `2,731 / 2,731` unique units compiled cleanly** (`0` emit failures, `0` compile failures, `0` halvings).
- **`43 / 43` temporary PCH batch objects** verified as 64-bit `arm64` `MH_OBJECT` (`0` arch mismatches, `0` foreign symbols).
- **`0` missing defined symbols** and **`0` unsatisfied undefined `x64m_*_fn_*` symbols** across the `43` batches (`all_closure_symbols_defined_and_satisfied_without_linking: true`).
- Note: `roots_with_any_heap_import_in_graph: 0` (none of the 4 added heap allocator slots were reached inside unblocked graphs of this 5,000-range sample).

### Anonymous Top Shared Blocker Pattern (Next-Milestone Guidance)

All **6** of the highest-fan-in blocking code nodes (`919`, `857`, `692`, `666`, `79`, `79` dep-refused roots) share `segment_or_tls_access` + `absolute_address` (ranks 2–5 are solely `["absolute_address", "unsupported"]` with `["segment_or_tls_access"]` — matching the #1 blocker pair `absolute_address + unsupported` at `717` roots / `215,789 B`). Ranks 7–10 are `indirect_or_unproven_call_or_switch` (`69`, `62`), `simd_vector` (`62`), and `system_or_hint` (`61`). Testing `heap.Program` with `thread-local/thread_local.py` is the highest-leverage next measurement.

### Limitations

- Verified batch compilation does **not** claim linkability, runtime support, or executable correctness; no `runtime.o`, `entries.o`, host executable, or game linking/execution was performed.
- Mach-O headers and symbols are checked per 64-unit PCH batch (all temporary files deleted immediately).
- Never sum these counts with strict full-closure coverage (`767` static / `762` compiled).

---

## Recheck: `wide-entry.Program` (`max_args=32`) + `address-values` v1.1 (`rules=None`)

Script: [check_wide_addrval_coverage.py](check_wide_addrval_coverage.py) | Report: [aggregate_report_wide_addrval.json](aggregate_report_wide_addrval.json)

```bash
nice -n 15 python3 static-recomp/unit-coverage/check_wide_addrval_coverage.py
```

Compares in memory against `heap.Program` + `vector-extra` v1.0 (`base_match=True`, `365.129s`, `2,870.66 MiB` peak RSS, no persistent caches, strict `rules=None`, `hygiene_check.passed: true`). Note: `address_values.py` v1.1 omits top-level `Unproven`, so a non-mutating proxy inside `unit-coverage/` supplies `jump_tables.Unproven`.

| Metric (Separate — NEVER Summed with Strict) | Baseline (`heap` + `ve`) | Target (`wide-entry 32` + `av v1.1`) | Delta (`gained / lost`) |
|---|---:|---:|---:|
| Independent unit (`self_compatible`) | `3,429` (`777,392 B`) | **`3,430`** (`778,171 B`) | **`+1 / -0`** (`+779 B`) |
| Complete static dependency graph | `843` (`187,716 B`) | **`843`** (`187,716 B`) | **`+0 / -0`** |
| Complete verified compiled (`arm64` `MH_OBJECT`) | `843` (`187,716 B`) | **`843`** (`187,716 B`) | **`+0 / -0`** (`0` fail) |
| — Standard wrapper eligible (`<= 8` args / `72 B`) | `837` (`183,590 B`) | `837` (`183,590 B`) | `0 / 0` |
| — Wide-only eligible (`9..32` args / `73..264 B`) | `0` (6 ineligible) | **`6`** (`4,126 B`) | **`+6` newly eligible** |
| — Still exceeds `32` args (`> 264 B`) | — | **`0`** | — |
| `code_address` refused unique nodes | `413` | **`374`** | **`-39`** |
| Roots with any `code_address` blocker | `1,098` | **`1,016`** | **`-82`** |

Batch compile verification: `2,716` code + `15` import (`0` heap) = `2,731 / 2,731` unique units compiled cleanly across `43 / 43` temp ARM64 `MH_OBJECT` PCH batches (`0` emit/compile failures, `0` halvings, `0` foreign symbols, `0` missing defs, `0` unsatisfied undefs).

### Remaining Blocker Classes (Anonymous Aggregates, Target)

- **`code_address` (`374` nodes):** **`374 / 374` (`100%`)** are `lea_rip_exec_target_failed_proof` (`0` non-`lea` reads, `0` `DIR_BASERELOC`).
- **Indirect (deduped per occurrence):** `indirect_call` = **`1,762` nodes / `3,625` occ (`92.0%`)** vs `indirect_switch_or_jmp` = **`295` nodes / `317` occ (`8.0%`)** (`0` other).
- **`unsupported` (`1,112` nodes):** `segment_or_tls_access` (`646`), `system_or_hint` (`289`), `simd_vector` (`224`), `integer_or_other_unsupported` (`58`), `atomic_unsupported_form` (`11`).
- Top sole-blocker upper bounds (roots / bytes): `indirect_or_unproven_call_or_switch` (`997` / `355,737 B`), `code_address` (`438` / `65,242 B`), `unsupported` (`171` / `58,385 B`), `unknown_import` (`33` / `6,522 B`), `stack_mismatch` (`27` / `23,848 B`), `stack_abi` (`25` / `19,167 B`).

---

## Incremental Coverage: `closed-calls` Strict Argument Propagation (`rules={}`, No Shared Proofs)

Script: [check_closed_calls_coverage.py](check_closed_calls_coverage.py) | Report: [aggregate_report_closed_calls.json](aggregate_report_closed_calls.json)

```bash
nice -n 15 python3 static-recomp/unit-coverage/check_closed_calls_coverage.py
```

Recomputes `wide-entry(32)` + `address-values` v1.1 strict baseline once (`base_match=True`, `self=3,430`, `complete=843` / `187,716 B`), retries **all `321 / 321`** dependency-only sole-indirect roots independently via `prog.plan_closed([root])` (no truncation, `0` planner exceptions, identity-only verified PE SHA-256 cache, `406.818s`, `2,698.06 MiB` peak RSS, `hygiene_check.passed: true`).

- **Sole-indirect blocker split (`997` total):**
  - Blocked at **externally callable root**: **`676`** (`67.8%`; `10/10` sanity check -> `0` gains; external roots enter with `{}`).
  - Blocked **only at internal dependencies**: **`321`** (`32.2%`; all `321/321` retried).
- **Incremental result:** **`0` gained static / `0` gained compiled (`0 B`)** -> total remains **`843 / 5,000`** (`187,716 B`).
- **Why `0` gains — anonymous indirect forms (deduped per RVA):**
  - At dependencies (`1,036` sites): `call_virtual_or_obj_mem` **`834` (`80.5%`)**, `jmp_switch_or_indirect` `149` (`14.4%`), `call_nonarg_reg` `47` (`4.5%`), **`call_arg_reg` only `6` (`0.6%`)**, `call_rip_mem_slot` `0`.
  - At external roots (`1,555` sites): `call_virtual_or_obj_mem` **`1,341` (`86.2%`)**, `call_nonarg_reg` `108` (`6.9%`), `jmp_switch_or_indirect` `75` (`4.8%`), `call_arg_reg` `25` (`1.6%`), `call_rip_mem_slot` `6` (`0.4%`).
- **Unresolved retry outcomes (`321` roots):** `159` stayed sole-`indirect_or_unproven_call_or_switch`, `56` hit `closed_budget_exceeded` (`max_closed_functions=128` / steps), and `106` uncovered hidden downstream blockers (`unsupported: 88`, `absolute_address: 80`, `unknown_import: 77`, `loader_data: 69`, `exception_handler: 47`, `code_address: 33`, `stack_mismatch: 7`, `bad_flow: 3`, `stack_abi: 2`, `loader_reloc: 1`).

### Limitations
- Single-root `plan_closed([root])` with `rules={}` and no shared proofs across roots; external roots stay `{}`.
- Never sum with strict full-closure coverage (`767` static / `762` compiled). Zero linking/execution or runtime claims.
