# imports: standard C library imports as native functions

A layer on `../modules/modules.py`. Named imports of the Microsoft C runtime become link units of their own: one small arm64
object per import, with the same calling convention as a translated function, that calls the native implementation.

    ./run.sh                                             # all tests, about 40 s, silent, nice 15, at most two jobs
    python3 -B imports.py --imports x.exe                # list imports; exit code 1 if one has no mapping
    python3 -B imports.py x.exe --plan --entry start     # units and refusals
    python3 -B imports.py x.exe --entry start --prefix tr_ --build out/app harness.c

```python
prog = imports.Program("x.exe")                          # or backend="../atomics/atomics.py"; same API as modules.Program
plan = prog.plan(["start"])                              # plan.refused: "unknown_import" for an import without a mapping
objs = prog.compile_each(plan.units.values(), "out/units", jobs=2)
prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"], prefix="tr_")
```

## What is mapped
The table `SUPPORTED` is keyed by exact (DLL, function). DLL names ignore case.

| Functions | DLLs |
|---|---|
| sqrt sin cos tan asin acos atan exp log log10 sinh cosh tanh floor ceil round trunc pow atan2 fmod, each also with `f`; fabs ldexp frexp modf modff | api-ms-win-crt-math-l1-1-0, ucrtbase, msvcrt |
| memcpy memmove memcmp memchr memset | api-ms-win-crt-private-l1-1-0, vcruntime140, ucrtbase, msvcrt |
| memset strlen | api-ms-win-crt-string-l1-1-0, ucrtbase, msvcrt |

Accepted call forms: `call`/`jmp qword ptr [rip+slot]` (also behind the linker's jump thunks), and a slot loaded into a register
that is proven to still hold it at `call reg`/`jmp reg`, as compilers do with `__declspec(dllimport)`.

## Rules
* The slot is never read. Its value is replaced by the slot's own guest address, a constant that only the generated `switch` knows.
* All guest memory goes through the checked access of modules.py. Null, code, import slots, constants (for writing), ranges past the
  end and ranges that wrap stop the program. A block inside the guest stack is checked once and then copied directly.
* Refused: unknown names or DLLs, ordinals, delay-loaded imports, an import stored, returned or mixed with another function pointer,
  malformed import directories. A missing import object is a `LinkError` with its name, and an undefined symbol for the plain linker.
* After a call the volatile registers hold a fixed pattern, so code that wrongly relies on them fails visibly.
* No DLL is loaded, nothing is looked up by name at run time.

## Limits
* sin, cos, tan, asin, acos, atan, atan2, sinh, cosh, tanh, exp, log, log10 and pow use Apple's libm. Last digits can differ from
  Microsoft's library. The tests compare with the same source built for arm64, which uses the same libm; the Windows result was not measured.
  sqrt, fabs, floor, ceil, round, trunc, fmod, ldexp, frexp and modf have exactly one correct result.
* No `errno`, no floating-point exception flags, default rounding only. A NaN made from ordinary numbers has the x86 sign.
* memcmp returns -1, 0 or 1; only the sign is specified. The exponent of frexp for infinity and NaN is unspecified and is 0 here.
* A copy that touches loader-relocated pointers in a data section stops, as any such access does in modules.py.
* No other functions (no malloc, stdio, strings beyond strlen), no CRT start-up code, no ApiSet versions other than l1-1-0.
* Fixtures come from GCC and Clang (MinGW import libraries); MSVC output is untested and the .exe files were not run on Windows.
* The backend must be `dispatch.py` or a layer above it; others raise ValueError.
