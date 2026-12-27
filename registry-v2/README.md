# registry-v2

Unified dynamic-dispatch and strict runtime stack built on a **single private `address-values` v1.1 stack**, strictly confined to `static-recomp/registry-v2/` with zero edits to any sibling directory:

1. `isa-coverage/isa_extra.py` (`lzcnt`, `blsi`, `shld`, `btc`, `lock btr`, `vmovntps`, optional `pause`)
2. `isa-extended/isa_extended.py` (`adcx`, `adox`, reg-reg `xchg`, `[lock] cmpxchg16b`/`8b`, `lock bts`/`btc`/`sub`/`xor`, `pext`, `pdep`, `sarx`, `shrd`, `prefetch*`, `rep stosb/w/d/q`, plus its 3 lower-layer soundness fixes)
3. `leaf-entries/leaf_entries.py` (verified non-`.pdata` Win64 leaf entries, including recognition in `registry` relocation/export/guard/code-address evidence)
4. `tls-runtime/tls_runtime.py` (five `gs:` TEB/TLS reads + `DIR_TLS` startup callbacks + atomic TLS RMW, strict `enable_tls`, analysis-only `allow_callbacks_deferred=True` refusal at `runtime_source()`, `support()`, `link()`, `translate()`)
5. `win32-imports/win32_imports.py` (185 functions / 561 DLL pairs + wide 32-arg entries + bounded guest heap)
6. `registry/registry.py` semantics (opt-in `dynamic_calls=True` guest-address `switch` dispatch registry at RVA `0`, strict runtime trapping, zero host pointers in guest state)

Default mode is **strict** (`dynamic_calls=False, enable_tls=True, enable_leaves=True, allow_callbacks_deferred=False`).

## Files

- `registry_v2.py` — Unified backend (`API_VERSION = "1.0"`, `Unproven = jump_tables.Unproven`).
- `fixture_v2.cpp`, `fixture_v2_ops.S`, `fixture_v2_tls.S`, `harness_v2.c` — Original full-stack C++ and assembly Win64 fixture and standalone native ARM64 differential/trap harness exercising all six capabilities in one zero-Wine executable (heap-allocated polymorphic C++ objects with virtual destructor, non-`.pdata` leaf virtual method in a relocated vtable and leaf callback taken via `lea`, `isa-extended` instructions, static `__declspec(thread)` + `gs:` TEB thread-ID read + `DIR_TLS` startup callback, `win32-imports` services, and a 12-argument wide entry).
- `test_registry_v2.py`, `run.sh` — Full verification suite (`./run.sh`).
- `measure_registry_v2_coverage.py` -> `aggregate_report_registry_v2_coverage.json` — Read-only 5,000-range measurement (`nice -n 15`, 1 worker) with strict metric separation and zero-retention hygiene checks.

## Commands

```bash
./run.sh
nice -n 15 python3 -B measure_registry_v2_coverage.py
```

## Test results

- `./run.sh`: **53 passed, 0 failed**
  - All 21 `bad_addr` negative cases refused (`code_address`) with both `enable_tls=True` and `enable_tls=False`.
  - Non-`.pdata` leaf virtual method verified via `relocation` evidence; non-`.pdata` leaf callback verified via `code address` evidence; leading-padding leaf rejected; unreferenced idle function excluded from registry; startup TLS callback included in plan; zero host pointer calls in generated C.
  - Full-stack native ARM64 differential execution matched the independent C reference model under both `-O2 -Wall -Wextra -Werror -pthread` (**OK 251 checks**) and ASan+UBSan (**OK 151 checks**, zero sanitizer diagnostics).
  - Fail-closed runtime traps passed: pre-attach TLS trap, bad heap handle returning NULL, null, mid-function, heap memory, file header, unregistered idle function, excluded export, and outside-image targets.
  - Static refusals passed: `dynamic_calls=False` refuses virtual heap calls; unexcluded bad exports block dynamic plans; invalid option combinations raise `ValueError`; deferred callbacks refused at `runtime_source()`, `support()`, `link()`, and `translate()`; `int3`, unsupported `gs:` read, and unknown import refused; `enable_tls=False` refuses `gs:` and emits `X64TLS_PRESENT 0`; `set_pause(False)` refuses `pause`; all 6 mode tags are distinct; `enable_leaves=False` drops the leaf virtual method from `known`.
  - Read-only sibling regressions passed on `registry` and `isa-extended` fixtures.

## 5,000-range coverage results (1,687,835 sampled bytes)

> **Metric separation:** Strict Tier 1c, Analysis-Only Deferred-TLS Tier 2b, and Conditional Dynamic-Dispatch are **three strictly separate metrics**. Never sum across tiers.

### 1. Strict Tier 1c (`dynamic_calls=False, enable_tls=False`, linkable, zero deferred callbacks)

| Configuration | Self-compatible | Complete static | % of 5,000 | Delta vs Tier 1b (870) | Delta vs Baseline (843) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Reference Tier 1b (`unified-coverage`) | 3,664 (839,209 B) | 870 (194,695 B) | 17.40% | — | +27 |
| **Strict Tier 1c (`registry-v2`)** | **3,665** (839,985 B) | **870** (194,695 B) | **17.40%** | +0 / -0 (self +1 / +776 B) | **+27** |

### 2. Separate Analysis-Only Deferred-TLS Tier 2b (`dynamic_calls=False, enable_tls=True, allow_callbacks_deferred=True`, non-linkable)

| Configuration | Self-compatible | Complete static (analysis-only) | % of 5,000 | Delta vs Tier 2 (879) |
| --- | ---: | ---: | ---: | ---: |
| Reference Tier 2 (`unified-coverage`) | 3,825 (992,620 B) | 879 (195,388 B) | 17.58% | — |
| **Deferred-TLS Tier 2b (`registry-v2`)** | **3,826** (993,396 B) | **879** (195,388 B) | **17.58%** | +0 / -0 (self +1 / +776 B) |

- Target TLS directory summary (counts only): `has_tls_directory: true`, raw/total size `5,248` B, zero-fill `0` B, `2` startup callbacks.
- All 8 previously top ordinary non-`int3` unsupported mnemonics from Tier 2 (`xchg`, `lock cmpxchg16b`, `lock bts`, `pext`, `prefetchnta`, `adcx`, `adox`, `shrd`) are completely cleared in both Tier 1c and Tier 2b; remaining non-segment unsupported mnemonics are only `int3`, `cpuid`, `clzero`, and `clwb`.

### 3. Separate Conditional Dynamic-Dispatch (`dynamic_calls=True`, NEVER_SUM_WITH_STRICT, no registry formed/linked)

| Configuration | Self-compatible | Dispatching units | Dynamic call / jump sites | Complete conditional graph | % of 5,000 | Dispatching roots | Temp ARM64 `MH_OBJECT` subsample |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Non-TLS (`enable_tls=False`) | **4,377** (1,165,596 B, 87.54%) | 710 | 1,603 / 73 | **1,356** (302,023 B) | **27.12%** | 484 | **200 / 200** (986 units, 316 leaf, 16 batches, 0 failed, 11.37s) |
| Deferred-TLS (`enable_tls=True, allow_callbacks_deferred=True`, analysis-only) | **4,564** (1,369,656 B, 91.28%) | 735 | 1,666 / 75 | **1,379** (304,201 B) | **27.58%** | 498 | **200 / 200** (1,061 units, 362 leaf, 17 batches, 0 failed, 15.77s) |

- Non-TLS conditional delta vs strict Tier 1c: **+486** complete conditional graph roots (+107,328 B), 0 lost, 5 over-cap.
- Deferred-TLS conditional delta vs deferred Tier 2b: **+500** complete conditional graph roots (+108,813 B), 0 lost, 79 over-cap.
- Both 200-root deterministic ARM64 compile subsamples passed with 0 emit failures, 0 compile failures, 0 arch mismatches, 0 missing symbols, and 0 foreign symbols.

### Remaining blockers after `dynamic_calls=True` + deferred TLS (anonymous counts)

With `dynamic_calls=True`, `indirect_or_unproven_call_or_switch` sole-blocker roots dropped from **1,251 -> 0** (`unproven_call` dropped from `2,974` nodes / `12,495` fan-in to `3` nodes / `3` fan-in). Remaining refused roots: **3,542** (`1,782` unique refused nodes):

| Blocker | Sole roots | Unique nodes | Blocked-root fan-in | Notes |
| --- | ---: | ---: | ---: | --- |
| `unsupported` (`int3` dominant) | 408 | 606 (`int3`) | 9,177 (`int3`) | Also 625 `exception_handler + unsupported` pair roots |
| `code_address` | 273 | 433 | 1,611 | 350 `leaf_rejected_body_issue`, 55 `enclosing_label`, 34 `no_leading_padding` |
| `exception_handler` | 106 | — | — | Dominant pair: `exception_handler + unsupported` (625) |
| `stack_mismatch` | 46 | 199 | 3,731 | 179 `nonzero_stack_depth_at_ret`, 20 other |
| `stack_abi` | 43 | 170 | 5,079 | 170 `call_stack_misaligned` |
| `unknown_import` | 27 | — | — | — |
| `no_dynamic_call` | 0 | 127 | 4,908 | 122 `tail_jmp_uncovered_bytes`, 5 `site_problem_other` |
| AES / CLMUL crypto | 0 | 1–4 each | 177–708 | `aesenc`/`aesenclast`/`vaesenc`/`vaesenclast`/`vpclmulqdq` (708 fan-in each), `aesdec`/`aesdeclast`/`pclmulqdq` (354), `vaesimc` (177) |

## Hygiene verification

Both `aggregate_report_registry_v2_coverage.json` and this `README.md` are verified zero-retention:
- `hex_tokens_found == 0`
- `image_base_present == False`
- `local_path_present == False`
- `dll_name_present == False`
