# Extended integer, ADX, BMI2, atomic, prefetch and string instructions (`static-recomp/isa-extended/`)

[isa_extended.py](isa_extended.py) (API 1.0) adds instructions on top of `isa-coverage/isa_extra.py` v1.0. It loads the layers below as a
private copy, so no other folder is changed. It has the same API as isa_extra (`set_pause`, `pause_enabled`, `Unproven`, `check`,
`check_ranges`, `translate`, …) plus `build` and the `*_conditional` functions.

```bash
./run.sh                                         # everything, 2 jobs, nice 15; ends with "SUMMARY: … passed, … failed"
python3 test_isa_extended.py fixtures            # then any single part, e.g.
python3 test_isa_extended.py native
```
```python
import isa_extended as ix
ix.check("x.exe", exports=["f"])                 # [] = translate() succeeds
ix.build("x.exe", ["harness.c"], "out/app", exports=["f"])
wide_entry.Program("x.exe", backend=".../isa-extended/isa_extended.py")   # same for modules, imports, heap, win32_imports
```

## Instructions

| Instruction | Forms | Flags | ARM64 |
|---|---|---|---|
| `adcx`, `adox` | r32/64, r/m | only CF / only OF, read and written | 128-bit add |
| `xchg` | reg, reg 8/16/32/64 incl. ah–dh; `87 C0` clears the upper half, `90` is nop | none | moves |
| `[lock] cmpxchg16b`, `cmpxchg8b` | m128 / m64 | only ZF | `caspal` / `casal` with lock, plain code without |
| `lock bts`, `lock btc` | m16/32/64, reg (signed bit offset) or imm8 | CF; ZF kept; rest undefined | `ldsetal` / `ldeoral` |
| `lock sub`, `lock xor` | m8–64, reg or imm | exact (`xor`: AF undefined) | `ldaddal` / `ldeoral` |
| `pext`, `pdep`, `sarx` | r32/64, VEX only | none | loops, shift |
| `shrd` | r/m16/32/64, reg, imm8 or cl | count 0: nothing changes; OF only for count 1; AF undefined | shifts |
| `prefetchnta/t0/t1/t2/w` | any address, never read | none | nothing |
| `rep stosb/w/d/q` | forward fill, every store checked | none | loop |

`_form()` decides on the raw bytes which encodings are accepted, for the check and the translation alike. Refused: segment overrides, 0x67,
redundant or repeated prefixes, `lock` where x86 forbids it, EVEX/XOP, absolute addresses, instructions with a base relocation, writes to
read-only data, unaligned RIP-relative atomics, 16-bit `shrd` by an immediate count above 16, reading a flag that is undefined, `int3`.

Stops at run time: unaligned atomics, any access outside guest memory, writes to read-only sections, 16-bit `shrd` by `cl` above 16, and
`rep stos` over more than 4 GiB (before the first store).

## Defects of lower layers, corrected only in the private copy

1. **`lock cmpxchg` could lose `rax`**: if nothing else in the function names `rax`, the generated code never loaded or stored it.
2. **Undefined ZF was accepted** after `btc`, `lock btr` and `shld …, cl`, which can leave older flags unchanged.
3. **`btc` / `lock btr` with a register offset** can change any stack slot; the prover assumed that values there stay the same.

Other users of `isa-coverage/` still have all three.

## Test results

`./run.sh` on 2026-12-27: **2409 passed, 0 failed** in 11 parts, 2 min 24 s. Only fixtures from this repository's own sources are used.

| Part | Passed | What |
|---|---|---|
| `native` | 256 | 285 instruction forms against an independent C model, `-O2 -Wall -Wextra -Werror`: 57,137 comparisons; 246 trap cases with exact message or normal return; ARM64 atomics in the object code |
| `sanitized` | 247 | the same under ASan + UBSan: 28,637 comparisons, 246 trap cases |
| `flags` | 1 | all six flags incl. AF after every form: 340,161 comparisons |
| `threads` | 3 | TSan, 6 threads: all atomic helpers on shared memory; separate instances; `cmpxchg16b` without lock is reported as a race, as it should be |
| `refusals` | 125 | 117 functions refused for the expected reason; stack slots changed by bit instructions |
| `rules` | 1701 | flag and register rules against the generated text for every form, base relocations, API |
| `broken` | 32 | 16 deliberate faults in the helpers, all noticed |
| `whole` | 10 | C fixture (256-bit mul/add with interleaved adcx/adox and more) from GCC -O2/-O0 and Clang against native ARM64: 44,000 comparisons each; 11,000 with ASan + UBSan |
| `programs` | 18 | the same through `modules`, `imports`, `heap`, `wide_entry`, `win32_imports` with separate objects; the last two also with ASan + UBSan and `malloc` |
| `regress` | 15 | fixtures of `isa-coverage` (3,200), `atomics` (4,033), `vector-extra` (1,008), each -O2 and ASan + UBSan, and `wide-entry` (2,252) |
| `fixtures` | 1 | assembles the fixture |

## Limitations

- The reference for the assembly forms is an independent C model, for the compiler-built code the same C source built for ARM64. Nothing was
  compared with a real x86 CPU; one attempt with Rosetta hung at launch and was dropped.
- `cmpxchg8b` stops on an unaligned address, which x86 allows. So does `lock` with any other unaligned operand.
- Reading just past the caller's buffer is not noticed, only a changed byte there (same as in the layers below). A `cmpxchg` that does not
  match there therefore returns.
- A 16-byte operand also needs a 16-byte aligned host address. A `.data` part that starts unaligned after a relocated pointer stops with
  "atomic host pointer alignment mismatch".
- Guest threads each have their own instance and memory, as in `atomics/`. The atomic helpers are correct on shared memory (tested), but no
  layer shares it yet.
- Not supported: `stos` without `rep`, `std`/`popf`, `prefetchwt1`, `bts m, reg` without lock, `lock` forms not listed.
