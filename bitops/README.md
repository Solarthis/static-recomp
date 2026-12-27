# Integer Bit-Manipulation Support (`static-recomp/bitops/`)

Layers exact BMI1/BMI2/ABM/`bswap`/`movbe`/`bt` support read-only on top of
`../combined/combine.py` (no sibling modifications; all safety caps preserved).

## Reproduce

```bash
nice ./static-recomp/bitops/run.sh
```

## Supported Mnemonics (15)

| Mnemonic | Widths | Flags | Explicit Rejections |
|---|---|---|---|
| `rorx`, `mulx` | 32, 64 | Preserves all (incl. fused compare) | Non-32/64, wrong operand forms (`mulx`: same dst -> high wins) |
| `shlx`, `shrx` | 32, 64 | Preserves all (incl. fused compare) | Non-reg count or non-32/64 |
| `bextr` | 32, 64 | Defines `ZF`, `CF=0`, `OF=0`; `SF/PF/AF` undef | Non-reg ctrl or non-32/64 |
| `andn` | 32, 64 | Defines `ZF`, `SF`, `CF=0`, `OF=0`; `PF/AF` undef | Non-32/64 |
| `blsr`, `bzhi` | 32, 64 | Defines `ZF`, `SF`, `CF`, `OF=0`; `PF/AF` undef | Non-32/64 |
| `tzcnt` | 16, 32, 64 | Defines `CF=(src==0)`, `ZF=(res==0)`; `OF/SF/PF/AF` undef | Non-16/32/64 |
| `popcnt` | 16, 32, 64 | Defines all 6 (`ZF=(src==0)`, rest `0`) | Non-16/32/64 |
| `bswap` | 32, 64 | Preserves all (incl. fused compare) | **16-bit rejected** (x86 undefined) |
| `movbe` | 16, 32, 64 | Preserves all (incl. fused compare) | Reg/reg, `.rdata` write (`data_write`) |
| `bt` | 16, 32, 64 | Defines `CF`, preserves `ZF`; `OF/SF/PF/AF` undef | **`bt mem, reg` rejected** (signed memory offset) |
| `bts`, `btr` | 16, 32, 64 | Defines `CF`, preserves `ZF`; `OF/SF/PF/AF` undef | **`lock bts/btr`**, **`mem, reg`**, and `.rdata` write rejected |

All 32-bit writes zero-extend to 64 bits; all 16-bit writes preserve upper 48 bits.

## API (Compatible with `static-recomp/combined/`)

```python
import sys
sys.path.insert(0, "static-recomp/bitops")
import bitops as bo

issues = bo.check("x.dll", exports=["f"])
reps   = bo.check_ranges("x.dll", [(0x1000, 0x1040)])
res    = bo.translate("x.dll", exports=["f"])
bo.build("x.dll", ["harness.c"], "out/app", exports=["f"])
```

CLI: `python3 static-recomp/bitops/bitops.py x.dll --check|--output out.c|--build out/app harness.c`

## Results (Apple M5, `-Wall -Wextra -Werror`)

- **Fixture (`build/fixture_bitops.dll`)**: `46` functions, `242` instructions
  (`54` bitops covering all `15/15` mnemonics, `.rdata`/`.data`, flag preservation).
- **Differential & flag tests (`./build/harness`)**: `4,536 / 4,536` passed
  (`0` failed) incl. `mulx` 32/64 + same-dst (high wins) + flag preservation,
  `bzhi` 32/64 + `idx=0/31/32/63/64/255` + `ZF/SF/CF`, `bts`/`btr` 16/32/64
  reg/imm/`.data` + `CF` & preserved `ZF`, and all prior 11-mnemonic checks.
- **Rejection & regression tests (`test_bitops.py`)**: `23 / 23` passed
  (`0` failed): `combined/` unmodified, `bitops/` accepts `fixture_combined.dll`,
  `check_ranges()`, caps preserved, and all 17 `bad_bitops.dll` rejections
  (incl. `lock bts`/`btr`, `bts`/`btr mem,reg`, `bts`/`btr` `.rdata` write,
  undefined `PF`/`OF`/`SF` after `bzhi`/`bts`/`btr`).

## Limits

- Only the 15 listed mnemonics are added (not `sarx`, `lzcnt`, `blsi`, `blsmsk`,
  `pdep`, `pext`, `btc`).
- `lock bts`/`btr`, `bt`/`bts`/`btr mem, reg`, and `bswap16` are explicitly rejected.
- Reading undefined flags after `bextr`/`andn`/`blsr`/`bzhi`/`tzcnt`/`bt`/`bts`/`btr`
  is rejected at analysis time (`undefined_flags`).
- Inherits all `combined/` limits (`16 MiB` lazy-page budget, `512 MiB` virtual
  cap, float32/int SIMD subset, `DIR_BASERELOC` rejection, macOS `CC_SHA256` +
  `mmap`, native ARM64 reference only).
