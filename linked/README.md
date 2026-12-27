# Linked Win64 PE to ARM64: internal calls and immutable data together

Translates functions from a linked x86-64 PE (DLL or EXE) to C11, compiled for arm64. One translated program can
contain internal calls, tail calls, recursion and RIP-relative read-only data. Functions are found from the export
table, `.pdata` and call targets. No addresses are typed in and no stubs are generated. The input is parsed, never run.

    ./run.sh          # build fixtures with mingw GCC and Clang/lld, translate, test (about 15 s)
    ./run.sh bench    # also print timings
    SERIAL=1 nice ./run.sh   # one build at a time, low priority

## API

```python
import sys; sys.path.insert(0, "static-recomp/linked")
from lift_linked import PEImage, check_ranges, lift_linked

image = PEImage("x.dll")                                 # PEError if the file is unusable
for r in check_ranges(image, [(0x1000, 0x1030)]):        # RVAs, end exclusive; bad ranges are reported, not raised
    print(r.compatible, r.self_compatible, r.issues, r.callee_issues, r.data_refs)
result = lift_linked(image, exports=["lk_poly"])         # or ranges=[(start, end)]; LinkedLiftError if anything is refused
```

`compatible` covers the range and everything it calls; `self_compatible` covers the range alone. A range must be one
whole function (trailing padding is allowed). `python3 lift_linked.py --input x.dll --check 1000-1030` prints JSON.
Reusing one `PEImage` avoids parsing the file again.

## What is checked

- **Calls:** targets must be internal code at a function start. Code without `.pdata` must be a true Win64 leaf.
- **Stack:** `rsp` is proven at every instruction: 16-byte alignment and 32-byte shadow space at calls, balanced
  returns. Return addresses are verified at run time.
- **Data:** only file-backed, read-only, non-executable sections, minus slots the Windows loader patches (imports,
  delay imports, CFG pointers). Computed addresses are bounds-checked at run time.
- **Flags:** code that depends on architecturally undefined flags is refused.
- **Traps:** bad loads or stores, division faults and guest stack exhaustion print a message and abort.

## Results (Apple M5, 2026-12-26)

- 6 builds (GCC and Clang at O1, O2, Os), 25 functions each: 568,592 of 568,592 checks pass per build, covering the
  optimized and baseline translations. The optimized one also passes 284,299 of 284,299 with ASan/UBSan on its code.
- 54 of 54 rejection/API checks pass. 3,000 corrupted files gave 1,430 refusals, 1,570 translations and no crash. A
  translation of a corrupted file is valid C, but its behaviour is whatever the altered bytes say.

Best of 7 runs, measured before the sign-condition fixtures were added. Baseline is this tool with `--baseline`: pilot-style in-memory registers, flags and cleared stack.

| O2 build, workload | native | optimized | baseline |
|---|---|---|---|
| GCC, calls + tables, 1e6 iterations | 2.33 ms | 2.45 ms | 7.87 ms |
| GCC, recursive fib(20) | 9.4 us | 70.7 us | 89.2 us |
| GCC, sort of 16 values | 38 ns | 60 ns | 690 ns |
| Clang, calls + tables, 1e6 iterations | 2.33 ms | 2.34 ms | 6.95 ms |
| Clang, recursive fib(20) | 9.5 us | 33.3 us | 72.8 us |
| Clang, sort of 16 values | 38 ns | 49 ns | 977 ns |

The gains come from registers and flags in C locals, fused compare/branch, stack checks hoisted to function entry, a
fast 64-bit divide and no per-call stack clearing. Calls that are not inlined still pass registers through memory,
so call-heavy code stays 3.5 to 7.5 times slower than native.

## Limits

- Integer code only: no SSE/AVX, x87, string or atomic instructions, imports, indirect calls or jumps, jump tables,
  writable globals, `alloca`, exception handlers or split functions. Real programs use these heavily, so expect most
  larger functions to be refused.
- Up to 8 integer arguments. Pointers into host memory do not work; only the 64 KiB guest stack and embedded
  immutable data are addressable. A pointer into a section that is not referenced directly traps.
- A program that unprotects and changes its own read-only sections at run time is not detected.
- The reference is `fixture.c` compiled for arm64, not the x86-64 build running. Of the opcodes accepted from the
  pilot, only those listed in `build/*.json` were exercised. Untested examples: `neg`, `ror`, `setl`, parity conditions.
- Limits per translation: 4,096 functions, 1 MiB per function, 8 MiB of immutable data.

## Sign conditions

The pilot table once mapped condition `ns` to `s`, inverting `jns`, `setns` and `cmovns`. This folder found it and
used a private correction; the pilot is now fixed, so that is gone. `lk_sign32` and `lk_sign64` force `jns`, `setns`,
`cmovns`, `js`, `sets` and `cmovs` into every build and test them on zero, positive, negative and overflow operands.
Results from this folder were never affected.
