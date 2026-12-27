# precision

Adds float64, half precision and the reciprocal estimates to [`../call-targets`](../call-targets/README.md). It refused these with
`unsupported_precision`. Same API, all or nothing, no stubs. Nothing outside this folder is changed.

## Why ranges were refused

Counted in the existing aggregate reports (no new coverage run). Instructions behind `unsupported_precision`:

| Group | Instructions | Here |
|---|---|---|
| `rcpps/ss`, `rsqrtps/ss` and VEX forms | 495 | translated, see the next section |
| half precision or x87 (the reports do not say which) | 81 | half precision translated, x87 refused |
| float64 | 44 | translated except the forms under Limits |

So the main blocker was the estimates, not float64.

## Estimates are not bit-identical

x86 only promises a relative error of at most 1.5 * 2^-12 for `rcp` and `rsqrt`; the bits differ between Intel and AMD.
This version returns the quotient rounded to float32, which is within the bound but **equals no particular CPU**. Code that hashes or
compares raw estimates, or needs lockstep with a PC, can behave differently. The documented special cases are exact (denormal input counts
as zero, +-0 gives +-infinity, tiny results become signed zero, negative `rsqrt` gives the default NaN).
`set_estimates(False)` or `--no-estimates` refuses them again. The manifest lists them under `estimate_opcodes`.

## Scope: 186 opcode names

- float64, scalar and packed, SSE and VEX: add, sub, mul, div, min, max, sqrt, round, horizontal and add/sub forms, all compares
  (`cmp<predicate>pd/sd`), `comisd`, `ucomisd`, `blendvpd`, `vpermilpd`, `vtestpd`, every FMA order.
- Conversions between float32, float64, int32 and int64, with rounding or truncation; out of range gives the x86 "indefinite" integer.
- `vcvtph2ps`, `vcvtps2ph` with all rounding modes.
- Legacy SSE keeps the upper half of the register and traps on a misaligned 16-byte operand; VEX clears it and does not trap.
- Default MXCSR is assumed: round to nearest, no flush to zero, exceptions masked. Code that reads or changes MXCSR is refused.

## Use

```python
sys.path.insert(0, ".../static-recomp/precision")
import precision as bo      # same names as call_targets, plus PRECISION_MNEMONICS, ESTIMATE_MNEMONICS, set_estimates
bo.check_ranges(image, ranges)
```

For a measurement, run once as is and once after `bo.set_estimates(False)`, in separate analyzers, to see how much depends on the estimates.

    python3 precision.py --check x.dll [--no-estimates]
    python3 precision.py --build test x.dll harness.c

## Tests

`./run.sh` (or one part: `opcodes`, `native`, `analysis`) uses only the C and assembly sources in this project.

- `opcodes`: every opcode name, 1,167 forms x 1,500 inputs, against the original x86 instruction under Rosetta, plus an ASan/UBSan build;
  every float16 value and the estimate bound against their definitions.
- `native`: `fixture.c` (float64 state in writable globals, constants, internal calls, a function table, a switch, float32/float16/integer
  conversions) from GCC and Clang, AVX2 and SSE4.1, compared with the same source on arm64; also sanitizer and unoptimized builds.
- `analysis`: 23 refusals, run-time alignment traps, identical results to call-targets where no new opcode occurs, subclassing as in
  `../linked-coverage`, module isolation.

Rosetta is not a real x86 CPU. It sets PF after `vtestpd`, Intel's manual clears it; the test follows the manual.
NaN payloads are compared exactly for basic arithmetic, but only as "NaN" for FMA and horizontal add/sub.

## Limits

- Refused: x87, MMX conversions, `ldmxcsr`/`stmxcsr`, AVX-512, `dppd`, `movntpd`, masked moves (`vmaskmovps/pd`; Clang `-Os` emits them for
  loop tails). Compares the decoder reports as plain
  `cmppd`/`cmpsd` instead of a named predicate are refused too.
- Floating-point exception flags are not modelled.
- `comisd` with a constant needs 16 readable bytes at that address although the CPU reads 8.
- All limits of the lower layers remain, such as an end-of-array pointer that falls exactly on a section end.
