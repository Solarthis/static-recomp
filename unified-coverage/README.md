# unified-coverage

Read-only strict composition and 5,000-range coverage measurement package combining all four independent capabilities on a single private `address-values` v1.1 stack — **without** modifying any sibling folder and **without** running `object_calls.Interpreter` by default:

1. `isa-coverage/isa_extra.py` (`lzcnt`, `blsi`, `shld`, `btc`, `lock btr`, `vmovntps`, optional `pause`)
2. `leaf-entries/leaf_entries.py` (verified Win64 leaf entries without `.pdata`)
3. `tls-runtime/tls_runtime.py` (`gs:[0x58]/[0x30]/[0x08]/[0x10]/[0x48]` + `DIR_TLS` validation & strict callbacks)
4. `win32-imports/win32_imports.py` (extended Win32/CRT import table)

## Files

- `unified_strict.py` — Opt-in unified strict backend (`API_VERSION = "1.0"`, `Unproven = jump_tables.Unproven`).
  - Layers `isa_extra` + `tls_runtime` + `leaf_entries` (`LeafVerifier`, `_Entries`, `_LeafLayer`) directly onto a single private `address-values` v1.1 stack and pairs it with `win32_imports.Program` (no `object_calls.Interpreter` overhead by default).
  - Keys `LeafVerifier` caches by `(tls_enabled, tls_deferred, pause_enabled)` so toggling modes never cross-contaminates cached leaf verdicts.
  - Strictly enforces `enable_tls=False` (refuses `gs:` reads and emits `X64TLS_PRESENT 0` with zero callback prototypes) and strictly enforces `allow_callbacks_deferred=True` as analysis-only (refuses `runtime_source()`, `support()`, `link()`, and `translate()` with `LiftError`).
  - Includes the `jump_tables._Prover._compute` soundness fix for signed register bit offsets in `btc`/`lock btr mem, reg`.
  - Hashes all mode flags into `X64M_TAG` so objects built with different modes cannot link together.
- `fixture_unified.c` + `fixture_unified_ops.S` + `fixture_unified_tls.S` + `harness_unified.c` — Original combined Win64 fixture and native ARM64 differential harness exercising ALL FOUR layers together in ONE executable (`lzcnt`, `blsi`, `shld`, `btc`, `lock btr`, `vmovntps`, `pause`, two distinct non-`.pdata` verified leaf callbacks via table call, `__declspec(thread)` static TLS + `gs:[0x48]` + `DIR_TLS` startup/detach callback, and Win32/CRT imports including `HeapAlloc`, `TlsAlloc`, `CRITICAL_SECTION`, `GetCurrentThreadId`, `strtod`, `fma`).
- `test_unified_strict.py` + `run.sh` — Full verification and regression suite (`./run.sh`).
- `measure_unified_coverage.py` -> `aggregate_report_unified_coverage.json` — Pinned SHA-256 read-only 5,000-range measurement (`nice -n 15`, 1 worker) with temporary `clang -arch arm64 -c` `MH_OBJECT` + `nm -g` verification of every newly gained root and anonymous remaining-blocker censuses after both Tier 1 and Tier 2.

## Commands

```bash
./run.sh
nice -n 15 python3 -B measure_unified_coverage.py
```

## Test results

- `./run.sh`: **42 passed, 0 failed**
  - All 21 `address-values/build/bad_addr.dll` negative cases stay refused (`code_address`) in both `enable_tls=True` and `enable_tls=False` modes.
  - Combined four-layer Win64 fixture verified differentially against native ARM64 under BOTH `-O2 -Wall -Wextra -Werror -pthread` AND ASan+UBSan (`OK 200 checks` each), including pre-attach runtime trap before `x64tls_attach_process()`.
  - Fail-closed negative checks all passed: `uf_pad_start` and leading `0xCC` refused (`starts with padding`), `bad_int3` refused (`unsupported`), invalid `gs:` refused (`unsupported`), unknown import refused (`unknown_import`), `enable_tls=False` refuses `gs:` and skips callbacks, `enable_leaves=False` refuses the leaf-table entry, `set_pause(False)` refuses `pause`, deferred callbacks refused at `runtime_source()`, `support()`, `link()`, and `translate()`, and all 4 mode tags are distinct.
  - Sibling regressions passed: `isa-coverage` (`3200 checks`, `bad_int3` refused), `leaf-entries` (`edge.exe` + `clang_O2.exe`), `tls-runtime` (`callbacks_O2.dll` + `bad_ops.dll`), and `win32-imports` (`clang_apiset.exe`, all imports supported).

## 5,000-range coverage results (1,687,835 sampled bytes)

> **Metric separation:** Tier 1 (strict, zero deferred callbacks) and Tier 2 (analysis-only, 2 deferred TLS callbacks, non-linkable until resolved) are strictly separate metrics. Never sum across tiers.

### Tier 1 — 100% STRICT, zero deferred callbacks (`enable_tls=False`, linkable)

| Configuration | Self-compatible | Complete static | % of 5,000 | Delta vs 843 | Walk time | Temp ARM64 `MH_OBJECT` verified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (`wide-entry 32` + `address-values v1.1`) | 3,430 (778,171 B) | 843 (187,716 B) | 16.86% | — | 161.2s | reference (`matches_843: true`) |
| `isa-coverage` (`pause=True`, prior run) | 3,463 | 853 (191,416 B) | 17.06% | +10 / -0 | — | 10 / 10 |
| **Tier 1a**: `win32-imports` + `isa-coverage(pause=True)` | 3,471 (802,401 B) | 865 (194,234 B) | 17.30% | **+22 / -0** (+12 vs 853) | 177.9s | subset of Tier 1b |
| **Tier 1b**: `win32-imports` + `isa-coverage(pause=True)` + `leaf-entries` | **3,664** (839,209 B) | **870** (194,695 B) | **17.40%** | **+27 / -0** (+5 vs 1a, +17 vs 853) | 191.9s | **27 / 27** (265 units, 83 leaf, 6 new win32, 5 batches, 0 failed) |

- Target PE import slots matched: **81 / 587** (up from 37 / 587, **+44** newly supported).
- Tier 1b composition: **25 / 27** gained roots touch a non-`.pdata` verified leaf; **12 / 27** touch a newly supported `win32-imports` slot; `isa_extra` hits: `lzcnt` (5), `shld` (2), `vmovntps` (2), `pause` (1), `blsi` (1).
- Eligible argument buckets (Tier 1b): `<= 8` args: **863**, `9..32` args: **7**, `> 32` args: **0**.
- Zero regressions (`lost_ranges == 0`), zero compile/emit failures, `batch_arch_mismatch == 0`, `batch_foreign_syms == 0`.

### Tier 2 — ANALYSIS-ONLY, TLS callbacks deferred (`enable_tls=True, allow_callbacks_deferred=True`, non-linkable)

| Configuration | Self-compatible | Complete static (analysis-only) | % of 5,000 | Delta vs Tier 1b | Walk time | Temp ARM64 `MH_OBJECT` verified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Tier 2**: Tier 1b + `tls-runtime(deferred)` | **3,825** (992,620 B, +161 / +153,411 B) | **879** (195,388 B) | **17.58%** | **+9 / -0** (+693 B) | 213.3s | **9 / 9** (50 units, 20 leaf, 1 new win32, 1 batch, 0 failed) |

- Target PE TLS directory metadata (counts only): `has_tls_directory: true`, raw/total size `5,248` bytes, zero-fill `0` bytes, `2` startup callbacks.
- All 9 gained Tier 2 roots touch a `gs:` TEB/TLS read; 8 touch a non-`.pdata` leaf; 1 touches a newly supported `win32-imports` slot; 1 uses `pause`.
- Eligible argument buckets (Tier 2): `<= 8` args: **872**, `9..32` args: **7**, `> 32` args: **0**.
- Total runtime for all 4 passes + compilation verification: **749.7s** (~12.5 min), peak RSS **3,004.5 MiB**, 1 worker.

## Remaining-blocker roadmap (anonymous counts)

Unlocking all **744** Tier 1 TLS-only roots (915 unique nodes) eliminated every `gs:` blocker (`tls_teb_5_only_blocked_roots: 744 -> 0`) and revealed the real downstream walls hiding behind them:

| Blocker | After Tier 1b (4,130 refused roots) | After Tier 2 (4,121 refused roots) | Notes |
| --- | ---: | ---: | --- |
| `indirect_or_unproven_call_or_switch` (sole) | 1,145 | **1,250** | Dominant wall (`indirect_branch` fan-in: 7,855 -> **17,731**, `unproven_call`: 6,646 -> **12,468**, `unproven_switch`: 1,497 -> **6,609**) |
| `code_address` (sole) | 228 (down from 439) | **229** | Down from 884 -> 369 unique nodes; 301 fail `leaf_rejected_body_issue`, 49 `enclosing_label`, 25 `no_leading_padding` |
| `unsupported` (sole) | 96 | **113** | Mostly `int3` (111 sole, fan-in jumped 2,331 -> **5,459**) |
| `exception_handler` (sole) | 11 | **91** | Exposed behind TLS callers (+80 sole) |
| `stack_mismatch` (sole) | 27 | **30** | 81 / 85 nodes `nonzero_stack_depth_at_ret` |
| `stack_abi` (sole) | 25 | **28** | 89 / 89 nodes `call_stack_misaligned` |
| `unknown_import` (sole) | 19 (down from 33) | **19** | `indirect + unknown_import` pair jumped 4 -> **40** |
| `chained_unwind` (sole) | 9 | **9** | Unchanged |
| `absolute_address + unsupported` (pair) | 789 | **0** | Cleared by `tls_runtime` |
| `indirect + unsupported` (pair) | 38 | **277** | Exposed behind TLS callers |

Top remaining non-segment `unsupported` mnemonics by blocked-root fan-in (after Tier 2): `int3` (5,459), `xchg` (71), `lock cmpxchg16b` (67), `lock bts` (66), `pext` (27), `prefetchnta` (27), `adcx` (22), `adox` (22), `shrd` (14).

## Hygiene verification

`aggregate_report_unified_coverage.json` passed automated zero-retention checks:
- `hex_tokens_found == 0`
- `image_base_present == False`
- `local_path_present == False`
- `dll_name_present == False`
