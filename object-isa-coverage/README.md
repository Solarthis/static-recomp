# object-isa-coverage

Clean, read-only strict composition and measurement package layering **both** `isa-coverage/isa_extra.py` (`lzcnt`, `blsi`, `shld`, `btc`, `lock btr`, `vmovntps`, plus optional `set_pause(bool)`) **and** `object-calls/object_calls.py` (stack-frame object/vtable/function-pointer proof) on top of `address-values/` v1.1 — without modifying any sibling folder.

## Files

- `combined_strict.py` — Opt-in strict backend (`API_VERSION = "1.0"`, `Unproven = jump_tables.Unproven`, `set_pause(bool)`, `program`, `closed_program`, `check`, `check_ranges`, `translate`).
  - Installs `isa_extra` directly onto `object_calls`'s single private `address-values` stack.
  - Extends `ObjectCallAnalyzer._raw()` with `_RawIsaAnalyzer` so callees using `isa_extra` instructions are analyzed accurately during object proofs.
  - Extends `disagreement()` and `_STORES` to cover `x64ie_vmovntps*`, `x64ie_btc_mem_*`, `x64ie_lock_btr_*`, and `shld` memory writes in both directions.
  - Adds sound `Interpreter.step` handling for `pause`, `vmovntps`, `shld` (mem), `btc` (mem), and `lock btr` (mem) — including exact signed bit-offset word addressing when known, and conservative full-stack invalidation when the register bit offset is unknown.
  - Closes a lower-layer soundness gap in `jump_tables._Prover._compute` where `btc`/`lock btr mem, reg` previously dropped only `[base, base+size)` instead of all stack slots (a negative signed bit offset can reach earlier slots).
- `fixture_combined.s` + `harness_combined.c` — Original combined Win64 fixture + ARM64 differential reference exercising `lzcnt`, `blsi`, `shld`, `vmovntps`, `btc`, `lock btr`, `pause`, and local C++ virtual dispatch together (plus 10 fail-closed negative tests targeting the local object's vtable slot via `vmovntps`, `shld`, `btc`, `lock btr`, negative signed bit offsets, `int3`, and a clobbering callee).
- `test_combined_strict.py` + `run.sh` — Full regression suite (`./run.sh`).
- `measure_combined_coverage.py` -> `aggregate_report_object_isa_coverage.json` — Pinned SHA-256 read-only 5,000-range measurement (`nice -n 15`, 1 worker) with temporary `clang -arch arm64 -c` `MH_OBJECT` + `nm -g` verification of every newly gained complete-graph root and a deep anonymous blocker census across all remaining refused nodes in the same walk.

## Commands

```bash
./run.sh
nice -n 15 python3 -B measure_combined_coverage.py
# Or reuse verified Pass 2 (843) and Pass 3 (852) from the same session:
nice -n 15 python3 -B measure_combined_coverage.py --reuse-verified-p2-p3
```

## Test results

- `./run.sh`: **61 passed, 0 failed**
  - API parity & `disagreement()` unit tests: all passed (accepts valid `vmovntps`/`btc`/`lock btr`/`shld` store helpers; rejects missing or mismatched helpers).
  - `object-calls` regressions: all 6 compiler builds (`gcc_O0`, `gcc_O1`, `gcc_O2`, `gcc_plain`, `clang_O1`, `clang_O2`), all 15 unsound `no_*` refused in every build, `edge.exe` passed, `closed_program` passed, `modules.Program` passed, native ARM64 differential execution passed (`180,000` + `160,000` calls `-O2`, `1,800` + `1,600` calls ASan/UBSan).
  - `isa-coverage` regressions: `3,200` checks passed at `-O2` and ASan/UBSan, both unaligned `vmovntps` runtime traps fired, `bad_int3`, `bad_shld16_oob`, and `set_pause(False)` all refused.
  - Combined fixture: `cs_combo_vtable` (`object` proof) and `cs_combo_pause` (`set_pause`-gated) accepted and differentially verified (`2,000` checks `-O2` and `2,000` checks ASan/UBSan); all 10 negative cases failed closed for the expected reason (memory write invalidated object proof, or `int3` unsupported).

## Coverage table (5,000-range deterministic stride sample, 1,687,835 bytes)

Separate from strict full-closure coverage; zero linking or execution of target code; zero regressions (`lost_ranges == 0` in every configuration).

| Configuration | Self-compatible | Complete static | Delta vs 843 | Delta vs `isa-coverage` | Temp ARM64 `MH_OBJECT` verified |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline (`wide-entry 32` + `address-values v1.1`) | 3,430 | 843 (187,716 B) | — | — | reference |
| `object-calls` alone | 3,430 | 843 | +0 / -0 | — | 0 gained |
| `combined_strict` pure (`pause=False`) | 3,435 | 852 | +9 / -0 | 0 vs 852 | 9 / 9 gained |
| `combined_strict` full (`pause=True`) | 3,463 | 853 (191,416 B) | +10 / -0 (+3,700 B) | 0 vs 853 | 10 / 10 gained (164 unique units, 3 batches, 0 failures) |

- Complete roots carrying `object` proofs: **0** on the 5,000-range sample.
- Gained-root `new_mnemonics_used_in_gained_roots`: `lzcnt` (5), `shld` (2), `vmovntps` (2), `pause` (1), `blsi` (1).
- Cache stats on `combined_full_census`: `309,267` raw callee hits vs `23,161` misses (93.0% hit rate), `oc_ran=2,575`, `oc_skipped_fatal=2,147`.
- Note: Pass 2 (`object-calls`, 1,201s) and Pass 3 (`combined_pure`, 1,144s) completed in the initial run of the same script and were reused via `--reuse-verified-p2-p3` after fixing a 1-line `capstone.Cs` import for the Pass 4 census.

## Deep anonymous blocker census (`combined_full`, 4,147 refused roots / 4,760 unique refused nodes)

- **Top single-blocker-code roots**: `indirect_or_unproven_call_or_switch` (1,009), `code_address` (439), `unsupported` (96), `unknown_import` (33), `stack_mismatch` (27), `stack_abi` (25), `exception_handler` (11), `chained_unwind` (9), `loader_reloc` (3), `absolute_address` (1), `bad_flow` (1).
- **Top pair-blocker roots**: `absolute_address + unsupported` (746), `code_address + indirect_or_unproven_call_or_switch` (142), `indirect_or_unproven_call_or_switch + unsupported` (33), `indirect_or_unproven_call_or_switch + unknown_import` (12).
- **Exact TLS/TEB-only potential gain**:
  - **702 roots (209,634 bytes)** are blocked **only** by the single `gs` TLS slot-array read (`858` unique refused nodes, `6,718` blocked-root fan-in; zero other `gs`/`fs` offsets appear in any TLS-only root).
- **`code_address` (884 unique nodes, 1,448 fan-in, 439 sole-blocker roots)**:
  - **100% (884 / 884)** are `lea rip` targeting non-`.pdata` executable code; **0** target `.pdata` entries.
  - **100% (884 / 884)** disassemble cleanly as code ending in `ret`/`jmp` (1 also hit the 64-instruction limit).
  - Top reasons: `live_into_call` (452 nodes, 797 fan-in), `escape_store_to_memory` (384 nodes, 552 fan-in), `incomplete_cfg_or_indirect_branch` (33 nodes, 82 fan-in).
- **Dynamic control flow**:
  - `indirect_branch` (2,800 nodes, 6,902 fan-in), `unproven_call` (2,519 nodes, 5,927 fan-in), `unproven_switch` (380 nodes, 1,241 fan-in), `dynamic_sole_blocker_roots` (1,009).
  - Top `unproven_switch` reasons: `unbounded_index_range` (280 nodes, 1,056 fan-in), `object_proof_failed_dynamic_target` (83 nodes, 167 fan-in), `switch_unproven_other` (9 nodes, 11 fan-in), `table_or_analysis_limit_exceeded` (8 nodes, 8 fan-in).
- **Non-segment `unsupported` mnemonics** (all remaining besides debug trap `int3`):
  - `system_or_hint`: `int3` (388 nodes, 2,002 fan-in, 94 sole — skipped), `cpuid` (1 node, 4 fan-in), `prefetchnta` (2 nodes, 4 fan-in), `prefetcht1` (2 nodes, 2 fan-in).
  - `simd_vector`: `pext` (14 nodes, 27 fan-in, 0 sole).
  - `integer_or_other`: `xchg` (6 nodes, 23 fan-in), `adox` (13 nodes, 22 fan-in), `adcx` (13 nodes, 22 fan-in), `shrd` (8 nodes, 14 fan-in), `clzero` (1 node, 1 fan-in), `rep stosw` (1 node, 1 sole), `sarx` (1 node, 1 fan-in).
  - `atomic`: `lock cmpxchg16b` (5 nodes, 19 fan-in), `lock bts` (4 nodes, 19 fan-in), `lock sub` (1 node, 3 fan-in).
- **Stack & imports (counts only; no DLL/function names)**:
  - `stack_mismatch`: 62 nodes, 138 fan-in, 27 sole (`nonzero_stack_depth_at_ret`: 58, `conflicting_stack_depth_at_join`: 4).
  - `stack_abi`: 74 nodes, 143 fan-in, 25 sole (`call_stack_misaligned`: 74 / 74).
  - `unknown_import`: 33 sole-blocker roots (note: reported on calling code functions, not IAT nodes, so the IAT-slot counter in the JSON reads `0`).

## Hygiene verification

`aggregate_report_object_isa_coverage.json` passed automated hygiene checks:
- `hex_tokens_found == 0`
- `image_base_present == False`
- `local_path_present == False`
- `dll_name_present == False`
