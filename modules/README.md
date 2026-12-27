# modules

Separate compilation for the Win64-to-arm64 translator. `../dispatch` accepts a function only together with everything it calls. Here one
function is one **unit**: it is translated and compiled alone, and each callee becomes an undefined symbol in its Mach-O `.o`. Units are then
linked into a native program. A missing function is a link error, never a stub.

    ./run.sh        # all tests, about 25 seconds, at most two compiler jobs, low priority

```python
import sys; sys.path.insert(0, "static-recomp/modules")
import modules as md

prog = md.Program("x.exe")                                       # or backend="static-recomp/atomics/atomics.py"
plan = prog.plan(["start"])                                      # .units, .refused {rva: issues}, .complete
objs = prog.compile_each(plan.units.values(), "out/units")       # one .o per function; compile([units], "x.o") groups several
print(prog.requirements(objs, ["start"]))                        # what is missing, and which object needs it; empty if nothing
prog.link(objs, "out/app", entries=["start"], c_files=["main.c"], prefix="md_")      # LinkError if incomplete
```

    python3 modules.py x.exe --entry start --plan | --objects DIR | --build EXE main.c   [--backend FILE.py]

`main.c` includes `TRANSLATED_H`, which declares `md_instance_init_file`, `md_start(&instance, &call)` and `md_addr_<export>`.

## ABI between objects

| Part | Rule |
|---|---|
| Function | `void x64m_<tag>_fn_<rva>(X64State *ctx, uint8_t *mem, uint64_t rsp, uint64_t ra)` |
| Registers | Before a call, the caller stores every register it changed in `ctx`; afterwards it reloads every register it uses. The callee does the same around its body. Flags do not survive a call. |
| `rsp`, stack | `rsp` is passed as an argument. The stack is one 64 KiB block per instance, `mem`; the return address is on it and is checked on return. |
| Data | `runtime.o` holds the only access to the image's sections. Globals belong to the instance (`ctx->inst`), so all objects see the same data. |
| Entry | `entries.o` has one wrapper per entry, as in the lower layers: up to 8 arguments and one caller buffer. |
| `tag` | Hash of the image's SHA-256, the ABI version, the shared header, the options and compiler flags. Objects that differ in any of them have different symbols and cannot be linked together. |

A complete program needs all functions reachable from its entries, plus `runtime.o` and `entries.o`. `prog.support(dir, entries)` makes these two for
a link by hand with `clang`. The linker alone finds missing, duplicate and foreign functions. Only `link()` and `requirements()` also check
the `.json` descriptions and the limit of 8 host arguments.

The translated image is still needed at run time and checked by its SHA-256.

## Measuring units

```python
for r in prog.measure(ranges, batch=64, jobs=1): ...     # compile=False: analysis only
```

One record per `(start_rva, end_rva)`, in order: `class` is `unit`, `refused` (with `issues`) or `compile_failed` (with `error`). Units also list
`requires`, `impossible` (targets inside another function, which can never be linked), `conditional` and `instructions`.

- **A unit is not strict coverage.** It says nothing about the callees. Report units separately from `check_ranges`, and never add them.
  `unit` corresponds to `self_compatible` there. Only a linked program whose objects are complete is a working result.
- Callees are not analyzed, and nothing is kept in memory or on disk between records.
- Units are compiled 64 to a file with a precompiled header. If a file fails, it is halved until the bad unit is found.
- On the small fixture, 38 ranges took 0.6 s in one batch and 1.1 s one by one. Large images are slower to analyze; pass
  `source=<backend.PEImage>`, `backend=<module>` to share a loaded image, and `analyzer_class=` for a `cb.CombinedAnalyzer` subclass with a faster
  `_data_problem`. It must take only the image, and must not clear `insns`.

## Backends

Any module with the dispatch API works: it needs `cb`, `linked`, `PEImage`, `Issue`, `LiftError` and `CFLAGS`. Additions to its runtime text go into the
shared header. Tested with `dispatch`, `precision` and `../atomics`. The strict API of the backend is not changed.

## Rules and proofs

- Calls with run-time targets stay refused unless you give `Program(rules=...)`, as in `translate_conditional`. The listed functions become link
  requirements, any other value stops the program, and the result is marked `conditional`.
- Proofs of kind `argument` need all callers, which a unit does not know. `argument_rules(backend, image, exports)` turns them into rules, checked
  at run time. Without that, such a function is refused as a unit although `../dispatch` accepts it with its callers.
- Unlike in `../dispatch`, a rule for a place without an open call is ignored.

## Tests (Apple M5, 2026-12-27)

- **End to end:** `fixture.c`, an original `.exe`: 19 functions in 19 objects with 24 link requirements, sharing globals, stack structures and caller buffers, with
  mutual recursion. GCC `-O1`, `-O2` and Clang `-O2`: 116,927 of 116,927 comparisons each with the same source on arm64. ASan/UBSan and
  unoptimized builds pass too.
- **Virtual methods and callbacks:** the program from `../dispatch`, 38 functions in 38 objects with rules: 150,164 of 150,164.
- **Atomics:** the 36 functions of `../atomics`' fixture as separate objects, with its own harness: 4,033 checks, 0 failed.
- **Missing parts:** each of the 19 functions left out in turn is reported. The plain linker refuses missing, duplicate and foreign objects as well.
- **Untranslatable callee:** the caller compiles, the callee is listed with its reason, and no program is linked.
- **Also:** identical objects and program from another folder, changed objects and images refused, bad pointers stopped.

The x86 programs were not run. MSVC output was not tested.

## Limits

- Exchanging all registers at each call costs more than a whole-program translation. Not measured.
- All data sections are mapped, not only those a function names. A computed pointer into another section therefore works instead of stopping.
- All limits of the backend remain: no imports, exceptions, or pointers in writable data that the loader sets.
- One host thread per instance.
