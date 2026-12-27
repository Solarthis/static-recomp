# registry: calls whose target is chosen at run time

A layer on `../heap/heap.py`. A call that cannot be proven is decided at run time among the translated functions of the same image,
with no list per call site. Opt-in, and always marked conditional.

    ./run.sh                    # all tests: silent, nice 15, at most two jobs, about a minute
    python3 -B registry.py x.exe --dynamic-calls --plan --entry start
    python3 -B registry.py x.exe --dynamic-calls --entry start --prefix tr_ --build out/app harness.c

```python
prog = registry.Program("x.exe", dynamic_calls=True)         # plus heap_size=, backend=, optimize= as in heap.Program
plan = prog.plan(["start"])                                  # plan.units[0] is the registry: .members, .unresolved, .excluded
objs = prog.compile_each(plan.units.values(), "out/units", jobs=2)
prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"], prefix="tr_")
```
Without `dynamic_calls=True` the program, its symbols and its refusals are those of heap.py.

## How it works
The registry is one more object: a C `switch` over exact guest addresses with one direct call per entry. A dispatching unit hands it
the guest address. No table of host pointers exists and no guest value is used as one.

| Evidence for an entry | Condition |
|---|---|
| export | code export at a known function start |
| relocation | a base-relocated pointer in a data section (method tables, callback tables, start values) |
| guard table | listed in the image's Control Flow Guard table |
| code address | translated code computes the address with `lea`, or loads a mapped import as a value |

A known function start is an export, a `.pdata` start, a guard table entry, or a jump thunk of a mapped import (so `sin` can be a
callback). The registry grows until everything its entries need is included. `evidence=` selects fewer kinds.

* **Complete or refused:** an entry that cannot be translated leaves the plan incomplete, and a missing object fails the link. The only
  way around it is `exclude=[...]`, which is written to the manifest; calling such a function stops the program.
* **Outdated registry:** the link fails if some object takes an address that the registry does not know.
* **At run time** everything else stops with the address and the reason: null, inside a function, data, heap, stack, file header, outside
  the image (host addresses, RVAs, other modules), or a known function whose address nothing takes.
* **Jumps:** `jmp` through a pointer counts as a tail call only if every byte of the function is decoded or padding, so that no case
  of an unproven switch can be hidden, and only with the stack back at the return address. Others stay refused (`no_dynamic_call`).
* Relocated pointers in writable data are readable and writable in this mode; the file holds their final values.
* The manifest lists entries with their evidence, dispatching sites, exclusions, and relocated code pointers that are not a known
  function start (`unresolved`; calling one stops the program).

## Tested
An event list with heap-allocated subscribers, merge sort with chosen comparisons, polymorphic objects made with new and removed with
delete (virtual destructors, objects that own others), callbacks that publish again or replace themselves, writable tables, library
functions as callbacks, seven arguments, vector kernels. Programs from GCC O1/O2 (Itanium object model) and Clang O2 (Microsoft object
model) against the same source built for arm64; also unoptimized, with ASan/UBSan, with `../vector-extra`, and with two instances in
parallel threads. 22 bad addresses through four call paths in six builds. Hand-written code for refused jumps, wrong forms, and entries
that cannot be translated.

## Limits
* Conditional is not strict coverage. The file shows which functions *can* be a target, not which one a site calls; a wrong but
  registered function of another type is called as x86 would do, and then misbehaves in guest code only.
* Not found: functions without `.pdata`, export or guard entry (small leaf functions of Clang and MSVC without `/guard:cf`), functions of
  other modules, code made at run time, addresses computed by other means than `lea` or relocation. Translation is refused, or the call stops.
* A mapped import used as a value is represented by the address of its import slot, so it differs from the address of its thunk, as on Windows.
* Exports count as entries by default, so one untranslatable export blocks the plan; use `evidence=` or `exclude=`.
* `measure()` reports dispatching units as conditional; it forms no registry and says nothing about whether a program would link.
* The limits of ../heap, ../imports and ../modules still apply. MSVC output is untested; the .exe files were not run on Windows. Only the
  fixtures here were analysed, so nothing is claimed about other programs.
