# Fast STRICT Coverage Runner (`static-recomp/fast-coverage/`)

Reusable, exact STRICT coverage runner for `dispatch/dispatch.py` and dispatch-compatible successor adapters (e.g., `atomics/atomics.py`, `vector-extra/vector_extra.py`) on the deterministic `5,000`-range FDS `.pdata` sample.

Fail-closed target checks verify Florida Driving Sim `launcher-state.json` `executablePath` (`game_scarlett_master.exe`) and pinned SHA-256 `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`. STRICT mode only: zero conditional rules, zero synthetic targets, zero linking/execution, zero retained title code/bytes/addresses/disassembly/objects.

## Usage

**Validate 5,000/5,000 root-by-root parity vs unmodified `check_dispatch_coverage.py`:**
```bash
nice -n 15 python3 static-recomp/fast-coverage/validate_5000.py
```

**Verify a non-baseline adapter (e.g., `vector-extra/vector_extra.py`) with exact range-by-range diff and changed-only temporary `clang -arch arm64 -c`:**
```bash
nice -n 15 python3 static-recomp/fast-coverage/fast_coverage.py \
  --adapter static-recomp/vector-extra/vector_extra.py \
  --compare-adapter static-recomp/dispatch/dispatch.py \
  --baseline-report static-recomp/linked-coverage/aggregate_report_dispatch.json \
  --samples 5000 \
  --parity-samples 30 \
  --compile-changed \
  --max-compiles 5000 \
  --output static-recomp/fast-coverage/aggregate_report_vector_extra.json
```

Key v2 safety rules:
- **Prover skipping disabled**: preserves exact decoded reachability, `sampled_instructions` (`405,211`), and self-issue histograms.
- **UNION mnemonic detection**: detects the union of `ATOMIC_MNEMONICS`, `NEW_MNEMONICS`, and `EXTRA_MNEMONICS` while keeping per-family attribution (`atomic_only`, `vector_only`, `both`, `neither_or_other`) across self and callees.
- **Fail-closed baseline & carry guards**: `--compile-changed` refuses missing/mismatched baselines, and for any non-baseline adapter **requires** `--compare-adapter` for exact in-memory range-by-range membership diff (`both`/`lost`/`gained`) rather than inferring carry from totals.
- **Honest parity status**: `--parity-samples 0` records `"status": "not_requested"` instead of `0 mismatches`.

## v2 Full 5,000/5,000 Validation vs. `dispatch` (Prover Skipping Disabled)

Earlier v1 reports ([aggregate_report_fast_dispatch.json](aggregate_report_fast_dispatch.json), [aggregate_report_fast_dispatch_noparity.json](aggregate_report_fast_dispatch_noparity.json)) are preserved untouched; v1's prover-skipping optimization shifted `sampled_instructions` (`401,569` vs `405,211`) and self-issue counts (`indirect` `850` vs `847`, `unsupported` `639` vs `641`, `absolute_address` `210` vs `211`).

With prover skipping removed in v2 ([aggregate_report_full5000_validation.json](aggregate_report_full5000_validation.json)):

| Pass | Strict Time | Speedup | Peak RSS | Functions Decoded | `self` | `full` (bytes) | `sampled_insns` | Root-by-Root Match |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Unmodified `check_dispatch_coverage.py` (same session) | `438.631s` | `1.00x` | `3,180.11 MiB` (shared process) | `56,465` | `3,198` | `673` (`103,665 B`) | `405,211` | reference |
| `fast_coverage.py` v2 (provers enabled) | **`97.051s`** | **`4.52x`** (`4.56x` vs prior `442.661s`) | `3,180.11 MiB` | **`11,242`** (`5.02x` fewer) | **`3,198`** | **`673` (`103,665 B`)** | **`405,211`** | **`5,000 / 5,000` (`0` mismatches)** |

All 5 fail-closed guard tests passed (`rejects_missing_baseline`, `rejects_bad_sha256`, `rejects_sample_mismatch`, `rejects_method_mismatch`, `rejects_unverified_sample_flag`), `self_issue_code_histograms_identical: true`, and `hygiene_check.passed: true`.

## Cumulative STRICT Results: `vector-extra` v1.0 (on `atomics` v1.1) vs. `dispatch`

Report: [aggregate_report_vector_extra.json](aggregate_report_vector_extra.json) (`--parity-samples 30`, exact in-memory diff vs `dispatch.py`, `UNION(ATOMIC_MNEMONICS,NEW_MNEMONICS)` = `18` mnemonics, `109.535s` target pass / `96.399s` ref pass / `335.183s` total, `3,527.22 MiB` peak RSS, `30/30` unmodified `check_ranges` parity match, `hygiene_check.passed: true`).

| Metric | `dispatch` Baseline | `vector-extra` Cumulative | Delta |
|---|---:|---:|---:|
| Sampled instructions | `405,211` | `405,211` | `0` |
| Self-compatible (static) | `3,198` (`638,341 B`) | **`3,404`** (`748,840 B`, `68.08%`) | **`+206` (`+110,499 B`)** |
| Full-closure (static) | `673` (`103,665 B`, `26,297` insns) | **`767`** (`132,817 B`, `7.87%`, `33,228` insns) | **`+94` (`+29,152 B`, `+6,931` insns)** |
| Regressions (`lost`) | — | **`0` self / `0` full** (`both=673`, `103,665 B`) | `0` |
| Freshly compiled `arm64 -c` | — | **`94 / 94`** (`29,152 B`, `6,931` insns) | **`+94` fresh** |
| Carried-forward `arm64 -c` | `668` (`100,433 B`) | `668` (`100,433 B`, justified: `lost=0`, exact `both=673`) | `0` |
| **Combined compiled total** | `668` (`100,433 B`) | **`762 / 5,000`** (`129,585 B`, `32,556` insns) | **`+94` (`+29,152 B`)** |

Self-issue code delta vs `dispatch`: `unsupported: -309` (`641` -> `332`), `stack_abi: +3` (`17` -> `20`), `stack_mismatch: +1` (`15` -> `16`) — the latter 4 are newly unblocked self ranges hitting later ABI checks (zero lost ranges).

### Breakdown of `94` Newly Accepted & Freshly Compiled Strict Candidates

| Family | Gained Static | Location (self / callee / both) | Fresh `arm64` `MH_OBJECT` | Bytes | Insns |
|---|---:|---|---:|---:|---:|
| `atomic_only` | `22` | `3` / `17` / `2` | **`22 / 22`** | `4,459` | `1,137` |
| `vector_only` | `72` | `35` / `35` / `2` | **`72 / 72`** | `24,693` | `5,794` |
| `both` | `0` | — | `0` | `0` | `0` |
| **Total** | **`94`** | — | **`94 / 94`** | **`29,152`** | **`6,931`** |

All `94/94` temporary compiles passed `-Wall -Wextra -Werror -c`, Mach-O `arm64` `MH_OBJECT` verification, `conditional=False`, `embedded_data_bytes=0`, zero `x64_ro_` embedded payload, pinned SHA-256 match, and mutable budget checks (`atomic_instructions_sum=39`, `fence_instructions_sum=0`, `vector_extra_instructions_sum=132`).

## Remaining Limitations

- `callee_first_witness_on_self_ok_ranges` records only the stopping non-`_DYNAMIC` callee blocker (not exhaustive transitive histograms).
- Baseline `668` compiled ranges (`100,433 B`) are carried forward (justified by `lost=0` and exact `both=673` against `dispatch.py`); the `5` uncompiled `dispatch` ranges remain excluded baseline `too_many_args` cases.
- `atomic` instructions not seen in newly accepted closures (`mfence`, `sfence`, `lfence`, `lock add`) and `vector` instructions not seen (`vpmaskmovq`, `vmaskmovps`) remain unexercised on the real target sample.
- Compile-only `arm64 -c` `.o` verification does not imply runtime execution, linking, or Win64 OS/API correctness.
