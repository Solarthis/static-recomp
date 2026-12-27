# Extra SIMD Vector Support (`static-recomp/vector-extra/`)

Layers `vpsignb`, `vtestps`, `vpmaskmovd`, `vpmaskmovq`, `vmaskmovps`, and
`vpsadbw` read-only on top of frozen `../atomics/atomics.py` v1.1
(`API_VERSION = "1.0"`). Lives solely in `static-recomp/vector-extra/`; zero
sibling files modified.

## Reproduce

```bash
nice -n 15 ./static-recomp/vector-extra/run.sh
```

## Supported Forms (Pure VEX `0xC4`/`0xC5`, 128-bit XMM & 256-bit YMM)

| Mnemonic | Semantics & Flags | ARM64 Lowering |
|---|---|---|
| `vpsignb r, r, r/m` | Per signed byte: negate (`0u - a`, wraps `-128 → -128`), zero, or keep. 128-bit zeroes upper 128 of YMM. Preserves all flags. | `vcltzq_s8` + `vtstq_u8` + `vsubq_u8` + `vbslq_u8` + `vandq_u8` (`cmlt`/`bif`/`bit`) |
| `vpsadbw r, r, r/m` | Per 64-bit block: sum of `|u8 - u8|` across 8 bytes (`0..2040`), zero-extended to `uint64_t`. 128-bit zeroes upper 128. Preserves all flags. | `vabdq_u8` + 3× `vpaddlq_*` (`uabd` + `uaddlp`) |
| `vtestps r, r/m` | Sign-bit test (bit 31 only): `ZF = !(src & dst & msb)`, `CF = !(src & ~dst & msb)`, clears `OF=SF=AF=PF=0`. Leaves registers untouched. | `vandq_u32` + `vbicq_u32` + `vmaxvq_u32` → `x64i_ptest` (`bic`) |
| `vpmaskmovd` / `vmaskmovps` | 32-bit lanes, active iff mask bit 31 is 1. Load `(r, r, m)` zeroes masked-off lanes & captures `addr`/`mask` before writing `dst`; store `(m, r, r)` leaves masked-off memory untouched. 128-bit load zeroes upper 128. Preserves all flags. | Per-active-lane checked `x64_load32`/`x64_store32` |
| `vpmaskmovq` | Same as above with 64-bit lanes, active iff mask bit 63 is 1. | Per-active-lane checked `x64_load64`/`x64_store64` |

## Integration API (Drop-in for `atomics/` & `dispatch/`)

```python
import sys
sys.path.insert(0, "static-recomp/vector-extra")
import vector_extra as ve

ve.NEW_MNEMONICS     # frozenset({'vpsignb','vtestps','vpmaskmovd','vpmaskmovq','vmaskmovps','vpsadbw'})
ve.ATOMIC_MNEMONICS  # original 12-mnemonic set from atomics.py v1.1

reps = ve.check_ranges(img, ranges)
opps = ve.opportunities(img, ranges, strict=ve.cb.CombinedAnalyzer(img))
res  = ve.translate(img, exports=["f"])   # also dp, linked, cb, build, find_calls, ...
```

CLI: `python3 static-recomp/vector-extra/vector_extra.py x.dll --check|--calls|--output out.c|--build out/app harness.c`.

## Safety, Masking & Limitations

- **Active mask lanes only**: Masked-off lanes never invoke `x64_load*`/`x64_store*`
  (zero reads, zero writes, zero sparse `.bss` page allocations, no trap even on
  unmapped/OOB addresses or `.rdata` stores). Active lanes always invoke checked
  `x64_load32/64`/`x64_store32/64` and trap on OOB or immutable `.rdata` writes.
- **Unaligned masked accesses**: Allowed via `memcpy` inside `x64_load_n`/`x64_store_n`
  (matches x86-64 AVX/AVX2).
- **Strict encoding guard**: Requires `insn.bytes[0] in (0xC4, 0xC5)` to reject
  EVEX (`0x62`), XOP (`0x8F`), and invalid legacy prefixes (`0xF2`/`0xF3`/`0xF0`/`0x67`/seg)
  that Capstone 5.0.7 can otherwise leave zeroed in `insn.prefix`.
- **Fail-closed rejections**: Unhandled related ops (`vpsignw`, `vpsignd`, `vmaskmovpd`),
  non-XMM/YMM registers, mismatched 128/256 widths, invalid operand shapes,
  `DIR_BASERELOC`, and static RIP-relative operands failing `_data_problem()` or
  immutable `.rdata` stores (conservative: does not relax static RIP bounds even
  for masked ops).
- **Test reference**: Original Win64 fixtures executed natively on ARM64 (M5)
  against independent scalar C references; x86-64 binaries were not executed.

## Results (`nice -n 15 ./static-recomp/vector-extra/run.sh`)

- **Fixture (`build/fixture_vector_extra.dll`)**: `38` functions, `333` instructions,
  `39` new vector ops (`vpmaskmovd`: 10, `vpsignb`: 8, `vpsadbw`: 6, `vtestps`: 6,
  `vpmaskmovq`: 5, `vmaskmovps`: 4), `2` atomics (`1` `lock xadd`, `1` `mfence`).
- **Emitted ARM64 instructions** (`objdump -d`): `uaddlp` (24), `bic` (19),
  `cmlt` (11), `uabd` (8), `bif` (8), `bit` (1), `ldaddal` (1), `dmb` (1).
- **Differential, edge, masking, fuzz & isolation tests**: `1,008 / 1,008` passed
  (`0` failed) under `-O2 -Wall -Wextra -Werror` **and** `1,008 / 1,008` under
  ASan + UBSan (covers `-128` wrap, `8×255=2040`, `-0.0`/`±NaN`/`±Inf`/subnormals,
  dirty upper-128 zeroing, `dst==mask` & self aliasing, non-MSB mask bits, all-zero
  mask on unmapped & `.rdata`, strict `.bss`/`.rdata` boundary straddling,
  unaligned `+3` masked round-trip, sparse `.bss` page-edge allocation `<= 1` page,
  flag clearing/preservation, random fuzz, and two-instance mixed atomic+vector isolation).
- **Verification & regression (`test_vector_extra.py`)**: `44 / 44` passed (`0` failed):
  exact/disjoint `NEW_MNEMONICS` & `ATOMIC_MNEMONICS`, unmodified `atomics/` v1.1
  refusal, NEON lowering checks, `6` active-lane OOB/RO runtime traps, `10`
  `bad_vector_extra.dll` refusals (incl. `0xF2`-prefixed VEX `vpsignb` and EVEX
  `0x62`), API/`cb.CombinedAnalyzer` subclassing/`flag_step` checks, full
  translation of frozen `atomics/build/fixture_atomics.dll` (`36` fns, `38`
  atomics/fences), and read-only regression on `dispatch/build/clang_O1.exe`
  (`21` strict exports, identical `find_calls()` proofs).
