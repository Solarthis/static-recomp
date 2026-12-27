# object-calls: method calls on local objects, proven

Opt-in backend on top of `address-values/`. It proves C++ method calls and function-pointer calls whose table or pointer
passes through the function's own stack memory. The strict path refuses these because it forgets the stack at every call
and does not follow stack addresses held in registers. There are no rules, registry, stubs or host pointer calls, and no
other folder is changed.

    ./run.sh                                          # builds the fixtures, runs all tests (about half a minute)
    python3 -B test_object_calls.py fixtures          # one part: fixtures closed compatible edges patched random broken

    import object_calls as oc
    prog = oc.program("x.exe")                        # wide_entry.Program: plan, compile_each, link
    prog = oc.closed_program("x.exe")                 # closed_calls.Program: plan_closed, context
    modules.Program("x.exe", backend=".../object-calls/object_calls.py")

Proofs appear as `PointerCall(kind="object")` with the exact targets and the method table slots.

## What is proven

Only calls the layers below refuse are looked at. An abstract interpretation starts with every register and all memory
unknown, except that `rsp` is "entry rsp + 0". Each register, each half of an xmm register and each 8-byte stack slot holds
at most 64 exact values (numbers or "entry rsp + n") or is unknown.

- **Joins** are unions. A slot that is not known on every incoming path is unknown.
- **Writes** to a known slot replace it. If one of several slots is written, each keeps its old values as well. Partial or
  overlapping writes erase. A write to an unknown address erases all of stack memory.
- **Calls** are followed into the callee with the caller's state, for every possible target, up to 12 deep. So the effect of a
  constructor or method on the object is computed. If a callee cannot be followed (import, recursion, unsupported code,
  unproven call), stack memory and all registers except `rsp` become unknown.
- **Escapes**: once a value that may be derived from a frame address is written outside the stack, or code that is not followed
  could have seen one, no stack contents are trusted for the rest of the function.
- **Targets**: every possible value must be a known function start (export, `.pdata`, CFG table). Table slots must be read-only
  and relocated as whole pointers. Null, mid-function, writable or unrelocated entries refuse the call.

The generated `switch` still stops on any other value; this is a check, not part of the proof. It also covers what is
inherited from the layers below: index bounds come from the existing range analysis, which relies on callees preserving
nonvolatile registers.

## Tested

`fixture.cpp`, built with GCC (O0, O1, O2, O2 without devirtualization) and Clang (O1, O2):

| program | old strict path and closed-calls | here |
|---|---|---|
| `oc_pick` one object, one of three classes, three calls | refused | accepted except GCC O0 |
| `oc_factory` object made by another function | refused | accepted |
| `oc_loop` calls in a loop that change the object | refused | accepted except GCC O0 |
| `oc_copy` object copied with vector moves | refused | accepted except GCC O0 |
| `oc_renew` class replaced between calls | refused | accepted |
| `oc_table` indexed local array of function pointers | refused | accepted |
| `oc_job` function pointers in a local struct | accepted for GCC O1 only | accepted |
| `oc_either` one of two live objects | accepted for GCC O2 only | GCC O1, O2 and no-devirtualization |

- Accepted programs are compiled one function per object, linked and compared with separately compiled arm64 code; three builds
  also run with address and undefined-behaviour sanitizers.
- 15 unsound C++ programs stay refused in all six builds; 25 single-instruction assembly cases stay refused, and 8 harmless
  counterparts are accepted.
- Six changes to the file (mid-function, null, data and outside targets, writable table, missing relocation) are refused.
- 400 random frame programs: every accepted one runs on 16 inputs without leaving its proof. Three deliberately broken
  provers are caught by the same test.

## What remains refused

- **Objects from a caller**, which includes any method that calls a virtual method on its own `this`. Each function is still
  translated once for all callers. `closed_program` passes register values, not object contents, between functions.
- Objects in **globals or on the heap**, and any object whose address was stored outside the stack, even if harmless.
- **Which object belongs to which class** is not remembered when one pointer may mean two objects. If a method of one class
  writes far enough to reach the other object's table pointer, the call is refused (`oc_either` with Clang).
- With GCC O0, an **unset field** counts as a possible frame address, so storing a result computed from it in a global refuses
  later calls.
- Table pointers assembled from smaller parts or moved through ymm/VEX moves; recursion; more than 64 values; more than
  60,000 analysis steps.
- An address leaked only through comparison results is not tracked as an escape. This could matter only with a second guest
  thread writing to the frame; the generated check would then stop the program.
- The whole-image `translate()` API uses these proofs too, but its older argument propagation (`dispatch._closed`) runs without
  this layer.

Only original fixtures were used. Nothing here says how many calls of any other program would be proven.
