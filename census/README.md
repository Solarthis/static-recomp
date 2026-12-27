# Full-Range Read-Only `.pdata` Census (`static-recomp/census/`)

Extends `static-recomp/coverage/` (read-only) and `static-recomp/inventory/` (read-only) to scan **all 299,257** validated executable `.pdata` ranges (`92,353,193` B, `22,434,097` decoded instructions) of the verified local Florida Driving Sim executable (`game_scarlett_master.exe`, SHA-256 `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`, matched against `coverage/aggregate_report.json` and `launcher-state.json`).

## Reproducible Command

```bash
./static-recomp/census/build.sh
nice -n 15 python3 static-recomp/census/run_census.py --xval-samples 1000
```

Produces [aggregate_report.json](aggregate_report.json) (`86,176` B). Execution took `8.67s` scanner time (`11.1s` total), `26.09 MiB` peak RSS, single-core (`nice -n 15`).

## Hygiene & Safety

- Target PE opened strictly read-only (`O_RDONLY`, `pread` into a reusable buffer); never executed, linked, or modified.
- Validated `.pdata` descriptors streamed in-memory over stdin; never persisted.
- Cross-validated against `static-recomp/pilot/lift_x86_64.py` `probe_bytes`: `1,000 / 1,000` (`100.0%`) acceptance and instruction-count agreement.
- Zero unique-target hash-set overflows (`any_overflow: false` across calls, out-of-range jumps, and RIP-relative targets).
- Automated hygiene check passed: `0` hex address tokens, no image base, no local paths, no game bytes, RVAs, operands, or disassembly retained.

## Actual Translator Support vs. Opportunity Bounds

| Layer | Status Today | Ranges | Bytes | Instructions |
|---|---|---:|---:|---:|
| `pilot/lift_x86_64.py` (SysV ABI, 131 mnem, syntactic `probe_bytes`) | Actual (syntactic only) | `927` (`0.31%`) | `173,446` (`0.19%`) | `53,235` (`0.24%`) |
| `pilot` restricted to stack/reg/imm memory only | Actual memory-model bound | `135` (`0.05%`) | `1,449` (`0.00%`) | `517` (`0.00%`) |
| `win64/`, `readonly-data/`, `mod-test/` | COFF `.obj` / single-slice demos only | `0` linked-PE ranges | `0` | `0` |
| + heap ptr + internal `.pdata` direct calls | **Opportunity bound (unimplemented)** | `16,752` (`5.60%`) | `1.53%` | `1.94%` |
| + `.rdata` RIP-relative | **Opportunity bound (unimplemented)** | `20,809` (`6.95%`) | `1.85%` | `2.31%` |
| + all RIP-rel + all direct/indirect calls | **Opportunity bound (unimplemented)** | `129,010` (`43.11%`) | `17.87%` | `20.25%` |
| + out-of-range ctrl + scalar FP (no vectors) | **Opportunity bound (unimplemented)** | `177,185` (`59.21%`) | `25.30%` | `28.88%` |
| All except 256-bit AVX/AVX2/FMA/512 | **Opportunity bound (unimplemented)** | `263,543` (`88.07%`) | `60.76%` | `65.76%` |

## Key Compiler-Planning Findings

- **`.pdata` overlaps**: `0` invalid, `0` unbacked, `0` non-exec, `0` overlaps across `299,257` entries (`499` `EHANDLER`, `593` `UHANDLER`, `515` `CHAININFO`). `0` oversized/unmapped ranges skipped; `6` decode-gap ranges.
- **Direct calls**: `788,229` sites (`167,227` unique) target exact `.pdata` starts vs. `653,654` sites (`57,384` unique) targeting executable bytes outside `.pdata` (leaf/thunk/cold code); `0` target `.pdata` interior or non-exec/OOB.
- **Indirect calls/jumps**: `109,131` indirect call sites (`87,326` non-RIP mem/vtable, `16,795` reg, `3,432` IAT RIP-rel, `1,230` `.rdata` non-IAT, `348` other). `64,177` direct out-of-range `jmp` (`36,747` tail calls to `.pdata` starts), `8,225` indirect `jmp` (`76` IAT thunks).
- **RIP-relative**: `181,620` ranges total (`51,328` `.rdata`-only, `123,093` touching `.data`/BSS, `100,297` touching unbacked BSS, `33,337` `.text`). Unique targets: `164,087` BSS, `89,639` other/text, `45,685` `.rdata`, `34,220` `.data` backed, `360` IAT slots.
- **SIMD**: `0` AVX-512, `0` x87/MMX. Dominated by AVX (`packed_fp_128_avx` `1.83M`, `scalar_fp_avx` `543K`, `packed_int_128_avx` `292K`, `fma_128` `197K`, `packed_fp_256_avx` `170K`, `packed_int_256_avx2` `72K`, `simd_state_misc` `50K`). `17` SSE4a sites, `13` crypto/CRC sites.
- **Segments, atomics, misc**: `53,051 / 53,053` segment overrides are `gs:[0x58]` TLS. `51,237` `lock` sites (atomics), only `6` `rep` sites. `92,035` BMI/bitmanip sites (`bextr`, `bt`, `andn`, `tzcnt`, `shlx`, `blsr`). `8,514` `int3` sites dominate system/trap.
- **Overlaps**: `direct_call_internal_start & direct_call_unresolved` co-occur in `140,477` ranges (`46.94%`); `direct_call_internal_start & rip_rel_other` in `106,632` (`35.63%`); `simd_scalar_fp & simd_vec_128` in `44,572` (`14.89%`).

## Limitations

Covers `.pdata` ranges only (`92.47%` of `.text`); leaf code outside `.pdata` is unmeasured. Opportunity bounds reflect syntactic instruction classes only and exclude Win64 ABI, runtime memory model, IAT/COM/HLE, TLS, SEH/unwind, D3D12.X/Metal, and RDNA2 shaders.
