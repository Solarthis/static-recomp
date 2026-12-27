# Frame pointers, realigned stacks and stack probes (`static-recomp/frame-stack/`)

[frame_stack.py](frame_stack.py) (API 1.0) replaces the stack proof of `linked/` in a private copy of `isa-extended/` v1.0. No other folder is
changed. Same API as isa_extended, and a drop-in `backend=` for `modules`, `imports`, `heap`, `wide_entry` and `win32_imports`.

```bash
./run.sh                                     # everything, nice 15, at most 2 parts that compile; ends with "SUMMARY: … passed, … failed"
python3 test_frame_stack.py fixtures         # then any single part, e.g.
python3 test_frame_stack.py refusals
```
```python
import frame_stack as fs
fs.check("x.exe", exports=["f"])             # [] = translate() succeeds
wide_entry.Program("x.exe", backend=".../frame-stack/frame_stack.py")
```

## What is proven

Depths count bytes below the `rsp` at entry, E. Before each instruction the proof knows:

| | Known | Lost or refused |
|---|---|---|
| `rsp` | a range `lo..hi` of depths and `rsp % 16`; `lo == hi` is exact | any change not listed below: `dynamic_stack` |
| registers | which of them hold exactly `E - k` (`mov`, `lea`, `add`/`sub` with a constant), so `rbp`, and `r11`/`rax` as MSVC uses them | any other write, volatile ones at calls, paths with different values |
| `rax` | its constant, and whether a stack probe has seen it | any write, paths with different values |

- `rsp` may change by `push`, `pop`, `add`/`sub`/`lea` with a constant, `mov`/`lea`/`leave` from a known register, `and rsp, -16/-32/-64`, and
  `mov eax, N; call __chkstk; sub rsp, rax`. `and rsp, -8` (Clang `-mstackrealign`) has no effect.
- Because E % 16 is 8, `and rsp, -A` adds 8 to A-8 bytes if `rsp % 16` is 8, otherwise 0 to A-16. For A = 16 the depth therefore stays exact.
- Calls need `rsp % 16 == 0` and `lo >= 40`. `ret` and tail jumps need the exact depth 0. Realigned paths may meet if `rsp % 16` agrees; an exact and
  a realigned one may not. The stack check at function entry uses `hi`.
- Stack arguments read through any known register or a realigned `rsp` count for `reach`. A write that could touch the return address is
  `stack_access`.
- Code without `.pdata` must still leave `rsp` and `rbp` alone (`no_unwind`).

Checked again at run time: a register before `rsp` is taken from it ("frame pointer was changed", if a callee broke the ABI), the range after a
realignment, the size after a probe, and indexed or `rep stos` writes into the frame ("write over the return address").

Stack probes are recognized by all their bytes and left out, because the guest stack is always mapped: `___chkstk_ms` (libgcc 16.2) and
`__chkstk` with and without `bnd` prefixes.

## Defects of the layers below that this fixes

Found with the fixtures here; other users of `isa-extended/` still have them.

1. **More than 8 arguments read through `rbp` or a copy of `rsp` were not noticed.** `wide_sum16` at `-O0` had a reach of 8, so the
   8-argument entry accepted it. Now 136: refused there, right result with `wide_entries`.
2. **A direct write over the return address through a register** (`mov [rbp+8], rcx`) was accepted and stopped only at `ret`.

## Test results

`./run.sh` on 2026-12-27: **793 passed, 0 failed** in 15 parts, 68 s. Only fixtures from this repository's own sources.

| Part | Passed | What |
|---|---|---|
| `asm`, `asm_san` | 95 + 47 | 19 assembly functions against a C model: 76,000 comparisons at -O2 -Wall -Wextra -Werror, 19,000 with the plain emitter, 11,400 with ASan + UBSan; 46 trap cases each |
| `refusals` | 204 | 54 functions refused for the expected reason; 19 refused by isa-extended and accepted here; reach of 7 argument readers |
| `clang`, `gcc` | 90 + 92 | C/AVX2 fixture, -O0 and -O2, with and without `-mstackrealign`, against native ARM64: 7,200 or 8,000 comparisons each, and ASan + UBSan |
| `programs` | 27 | the same through all five Program classes with separate objects, 16 arguments, `malloc` and `HeapAlloc` from realigned frames; two with ASan + UBSan |
| `rules` | 96 | 201,707 random steps of the proof against a concrete machine; padding bounds against all real values; value prover, API |
| `broken` | 39 | 19 deliberate faults in the proof, all noticed |
| `wide` | 92 | `wide-entry` fixture: GCC -O0 and -O2 (2,252), -O0 with ASan + UBSan (902); exact reach for GCC and Clang |
| `regress_*` | 9 | isa-extended: 285 forms (57,137, also ASan + UBSan), same verdict for 443 functions and same code, C fixture (2 × 11,000); atomics (4,033), vector-extra (1,008) |
| `fixtures` | 1 | builds the fixtures |

## Limitations

- **GCC for Win64 (16.2) never emitted `and rsp`, `leave` or `lea rsp, [rbp+…]`** with any of these settings: it aligns a pointer into the frame and
  ends with `add rsp, N`. isa-extended accepted all of that already except the two functions with stack probes. The realignment results come
  from Clang and from assembly.
- No code built by MSVC was available. Its epilogues are assembly fixtures, and the `__chkstk` bytes were written down from memory of the published listing, not
  compared with an MSVC binary. Any other version is refused.
- No game code was measured, so how many of the 52 blocked roots this opens is unknown.
- Refused: `alloca`/VLAs, frames above 32 KiB, `and rsp` with 128 or more, and GCC's `lea r10, [rsp+8]` frames that reload `r10` from the stack.
- Not proven, as before: jump tables whose index is spilled to a slot addressed through `rbp` (Clang -O0 with frame pointers).
- Arguments reached through a computed pointer (`va_arg`, `(&a)[i]`) do not count for `reach`; with an index, only the first element does.
- Nothing was compared with a real x86 CPU. The references are C models and the same C source built for ARM64.
