# Trap instructions, exception-handler flags and split functions (`static-recomp/unwind-trap/`)

[unwind_trap.py](unwind_trap.py) (API 1.0) is a layer on a private copy of `frame-stack/` v1.0. No other folder is changed. It has the API of
`frame_stack` and is a drop-in `backend=` for `modules`, `imports`, `heap`, `wide_entry` and `win32_imports`.

```bash
./run.sh                                     # everything, nice 15, at most 2 parts at a time; ends with "SUMMARY: … passed, … failed"
python3 -B test_unwind_trap.py fixtures      # then any single part, e.g.
python3 -B test_unwind_trap.py refusals
```
Needs mingw-w64 GCC, `lld-link`, Apple Clang, and Homebrew LLVM for the split fixture (`-fwinx64-eh-unwindv2`).

## Options

```python
import unwind_trap as ut
be = ut.instance(trap_insns=True, allow_eh_no_unwind=True)      # an independent copy with these options
be.check("x.exe", exports=["f"])                                # [] = translate() succeeds
wide_entry.Program("x.exe", backend=be)
```

**Give a Program the module object.** A path (`backend=".../unwind_trap.py"`) loads a new copy with the default options. Set options before
creating the Program or analyzer. They are written into the shared header, so `X64M_TAG` differs for each of the 8 combinations and objects made
with different options do not link.

| Option | Default | Accepts |
|---|---|---|
| `set_trap_insns` | off | exactly `CC` and `0F 0B`, as `x64_trap(st, "guest int3 trap")` / `"guest ud2 trap"`. No successor: the bytes behind are not decoded, any stack depth is fine |
| `set_allow_eh_no_unwind` | off | functions with `UNW_FLAG_EHANDLER`/`UHANDLER`, if their UNWIND_INFO is valid. The handler is not translated |
| `set_chained_unwind` | on | `UNW_FLAG_CHAININFO` fragments, as blocks of their primary function |

With all three off, the issues are exactly those of `frame-stack`. The manifest lists the options, `trap_terminators`, `split_functions`, and when used
`eh_model: "trap_on_fault_no_unwind"` with `eh_functions`. A Program has no manifest; `ut.features(source_text)` gives the same for its units.

## What is refused

| Code | Case |
|---|---|
| `unsupported` | any prefix on `int3`/`ud2`, `int 3` as `CD 03`, `int1`, `ud1`, `int 29h`, `hlt`; a function that starts with `int3`, also behind nops (padding) |
| `absolute_address` | a base relocation on the trap bytes |
| `invalid_bytes` | `lock int3`, `lock ud2` |
| `bad_unwind` | version other than 1 or 2, unknown flags or operations, codes cut off, out of order or outside the prologue, misaligned or writable unwind data; a handler outside read-only code or inside another function; a chain that is cyclic, longer than 16, or whose parent is not exactly an entry of `.pdata` |
| `chained_unwind` | a fragment as an entry, call target, tail-jump target or function pointer; a fragment of another function |
| `stack_mismatch` … | a fragment entered at the wrong depth or returning at one: the proofs of `frame-stack` run over all blocks together |
| `bad_target` | function and fragments together larger than `MAX_FUNCTION_BYTES` |
| `unknown_import` | in a Program: calls to `_CxxThrowException`, `__cxa_throw`, `RaiseException`, `RtlUnwindEx` |

## Test results

`./run.sh` on 2026-12-27: **2090 passed, 0 failed** in 26 parts: 1391 for this layer, 699 from the tests of `frame-stack` run on it. Only original fixtures.
"Native" is the same C/C++ source, or a C model of the assembly, built for ARM64. Expected traps run in a child process: `SIGABRT` and the exact message.

| Part | Passed | What |
|---|---|---|
| `asm`, `asm_san` | 58 + 4 | 25 assembly functions, refused by `frame-stack` and accepted here, against C models: -O2 -Wall -Wextra -Werror (179,566 comparisons), plain emitter (22,396), ASan + UBSan (13,488) |
| `c` | 132 | asserts, `__debugbreak`, checked division, switches and aligned frames: GCC, Clang for GNU and MSVC ABI, -O0 and -O2, each also with ASan + UBSan |
| `cpp` | 162 | RAII, nested guards, `try` blocks, virtual calls and aligned frames; handler flags confirmed in `.pdata` by a separate parser; same 12 builds |
| `chain` | 14 | two functions Clang splits with CHAININFO; fall-through and jumps between the parts; also ASan + UBSan |
| `programs` | 36 | all five Program classes with separate objects, `malloc`/`HeapAlloc` with C++ handlers for all 6 compilers, 16 arguments read from a fragment; 4 with ASan + UBSan |
| `refusals`, `refused_programs` | 202 + 144 | the reason for each refused function, relocations, size limit, fragments as entries, throw/raise imports, tags |
| `corrupt` | 138 | damaged unwind data; 700 random byte changes: refused (433) or the same code as before (267) |
| `defaults` | 449 | each option alone; the same issues as `frame-stack` for 231 functions |
| `broken` | 51 | 25 deliberate faults in the layer, all noticed |
| `fs_*` | 699 | the tests of `frame-stack` on this layer; for functions it accepts, the generated code is the same with all options off, default and on |

## Limitations

- **Exceptions stop the program.** A guest `__except` or `catch` never runs, so code that relies on catching an `int3`, a fault or a throw ends there.
  Only functions whose normal paths raise nothing behave as on Windows. Handler-specific data (scope tables) is not checked.
- **GCC's own cold blocks stay refused.** GCC 16.2 for Win64 does not emit CHAININFO: `f.cold` gets independent unwind data, and nothing shows which
  function owns it. With its default -O2 partitioning, 5 of the 10 C fixtures are refused. Splits with a separate `.text.cold` (return from cold, jump
  back, trap in cold, chains up to 16) are therefore assembly; the compiler-made fragments are Clang's and follow the hot part directly.
- GCC -O2 may end a function with a call that does not return and no trap behind it: `bad_flow`, as before.
- Functions with flags 0 are judged as by `frame-stack`, which does not check their unwind codes.
- `check()` without a Program reports import calls as unproven calls; `unknown_import` comes from `imports.Program` and those above it.
- Layers with their own private stack, such as `tls-runtime/`, do not get these options by themselves. They have to be given this backend.
- No binary built by MSVC was available, no game code was measured, and nothing was compared with a real x86 CPU.
