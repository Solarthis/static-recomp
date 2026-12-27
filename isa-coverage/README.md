# Ordinary SIMD/Integer ISA Extension & Measurement (`static-recomp/isa-coverage/`)

Lives solely inside `static-recomp/isa-coverage/`; zero sibling files modified.

1. **Anonymous census** over the `171` sole-`unsupported` ranges ([measure_unsupported.py](measure_unsupported.py) -> [aggregate_report_unsupported_census.json](aggregate_report_unsupported_census.json)).
2. **Strict opt-in backend extension** on `address-values` v1.1 ([isa_extra.py](isa_extra.py)): `lzcnt`, `blsi`, `shld`, `btc`, `lock btr`, `vmovntps`, plus optional `pause` spin-loop hint (`set_pause(bool)`). Exposes top-level `Unproven = jump_tables.Unproven`. Strictly skips `int3` (debug breakpoint/trap) and all system/privileged/security/TLS behavior.
3. **Differential native & sanitizer suite** ([fixture_isa.s](fixture_isa.s), [harness.c](harness.c), [test_isa_extra.py](test_isa_extra.py), [run.sh](run.sh)).
4. **Strict dependency-graph remeasurement vs `843`** ([check_isa_coverage.py](check_isa_coverage.py) -> [aggregate_report_isa_coverage.json](aggregate_report_isa_coverage.json)) with fresh temporary `clang -arch arm64 -c` verification of all newly gained complete-graph unique units.

## Reproduce

```bash
nice -n 15 python3 static-recomp/isa-coverage/measure_unsupported.py
./static-recomp/isa-coverage/run.sh
nice -n 15 python3 static-recomp/isa-coverage/check_isa_coverage.py
```

## Census of `171` Sole-`unsupported` Ranges (`58,385 B`; `85` root, `86` deps)

| Sole Blocker | Roots | Bytes | Action |
|---|---:|---:|---|
| `int3` (`+14` w/`pause`) | `80` (`94` any) | `24,010` | **Skipped** (debug breakpoint/trap) |
| `pause` | `60` (`74` any) | `24,478` | Optional hint (`set_pause`, ARM64 `yield`) |
| `lzcnt` (`+1` w/`blsi`) | `5` (`6` any) | `1,284` | Implemented |
| `shld` | `3` | `4,039` | Implemented |
| `lock btr` | `3` | `613` | Implemented (`__ATOMIC_SEQ_CST`) |
| `vmovntps` (`256`-bit) | `2` | `668` | Implemented (strict 16/32B aligned) |
| `btc` | `1` | `388` | Implemented (UB-free signed mem offset) |
| `rep stosw` / `adcx+adox+pext` | `1` / `1` | `776` / `101` | Out of scope |

## Differential Fixture Results (`./static-recomp/isa-coverage/run.sh`)

- **`8 passed, 0 failed`**
  - `isa_O2`: **`3,200 / 3,200`** checks (`200` rounds incl. edge values, negative signed bit offsets, `shld` count `0`/`1`/`63`/`64`/`65`, `lock btr` 16/32/64, `vmovntps` 128/256, `pause` flag preservation).
  - `isa_san` (ASan + UBSan): **`3,200 / 3,200`** checks.
  - Alignment traps pass (`trap_unaligned_vmovntps256`, `trap_unaligned_vmovntps128`).
  - Static refusals pass (`bad_int3`, `bad_shld16_oob` count `17`, `set_pause(False)`).

## Strict Dependency-Graph Results vs. `843` (`5,000` Ranges, `rules=None`)

> Separate metric — zero linking/execution or runtime claims; never sum with strict full-closure coverage.

| Configuration | `self` (`gained/lost`) | Complete Static (`gained/lost`) | Bytes | `<=8` / `9..32` / `>32` | Fresh `arm64 -c` Verification |
|---|---:|---:|---:|---:|---|
| Baseline (`wide-entry 32` + `av v1.1`) | `3,430` | `843` | `187,716` | `837` / `6` / `0` | prior report (`2,731/2,731`) |
| **Pure ISA (`set_pause(False)`)** | `3,435` (**`+5/-0`**) | **`852`** (**`+9/-0`**) | **`191,170`** (`+3,454`) | `845` / **`7`** / `0` | **`9 / 9` roots (`158/158` units, `3/3` batches)** |
| **Pure + `pause` (`set_pause(True)`)** | `3,463` (**`+33/-0`**) | **`853`** (**`+10/-0`**) | **`191,416`** (`+3,700`) | `846` / **`7`** / `0` | **`10 / 10` roots (`164/164` units, `3/3` batches)** |

- Zero emit failures, zero compile failures, zero arch mismatches, zero foreign symbols, zero missing defined symbols.
- Gained roots used: `lzcnt` (`5`), `shld` (`2`), `vmovntps` (`2`), `blsi` (`1`), `pause` (`1`).
- Runtime: `535.509s`, `2,877.33 MiB` peak RSS, `nice -n 15`, 1 worker, hygiene passed (`0` hex tokens, no DLL names, no paths, no image base).

## Limitations

- `pause` unblocked `+28` additional self-compatible functions (`+18,112 B`), but only `+1` full dependency graph (`+246 B`) because the remaining spin-wait functions reach downstream blockers behind `pause`.
- `btc` and `lock btr` yielded `0` full-graph gains in this sample (blocked downstream).
- `int3` (`94` roots) is strictly skipped.
- `vmovntps` assumes non-temporal cache hints are architecturally equivalent to aligned stores on ARM64; unaligned addresses trap.
- No linking, execution, or runtime correctness claims.
