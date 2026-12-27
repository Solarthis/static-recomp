# dispatch

Translates calls whose target is chosen at run time: user callbacks, function pointers in objects, C++ virtual methods. Built on
[`../precision`](../precision/README.md); nothing outside this folder is changed. Two modes, kept strictly apart:

- **Strict (default).** `check`, `check_ranges`, `translate`, `build` accept a call only if the file proves every target.
  A call that is not proven is refused, as before.
- **Conditional.** `translate_conditional` and `build_conditional` also need **your** list of functions a call may reach. The
  generated code compares the run-time value with exactly those. Anything else, including null, stops the program with a message.

Translated code never calls a guest address: every dispatch is a C `switch` with direct calls to translated functions.

    ./run.sh                     # all tests, about 90 seconds, at most two jobs, low priority
    ./run.sh native | analysis   # one part

A native binary accepts only the exact `.exe` it was translated from (SHA-256). The `.exe` files are linked without timestamps and
replaced only if their content changes; `analysis` uses its own copies in `build/analysis`. Every run ends by checking that all 42
native binaries still match their `.exe` and run. After changing `fixture.*`, run `./run.sh native`.

## Strict: new proofs

| `kind` | Proof |
|---|---|
| `argument` | An internal function gets the function pointer, or the address of a read-only method table, from its callers, and every caller in the translated program is known. Followed through `rcx`, `rdx`, `r8`, `r9`, up to 64 values. |
| `checked` | The program compares the pointer with the addresses of its own functions before the call. |
| `constant`, `table` | As in `../call-targets`, now also for jumps at the end of a function (`jmp reg`, `jmp [memory]`). |

- `argument` holds only while all callers are known. The same function exported, or checked as a range by itself, is refused.
- Taking the address of a known function (`lea`) is no longer a refusal. The value is exact; calling it still needs a proof.

## Conditional: rules

```python
import sys; sys.path.insert(0, "static-recomp/dispatch")
import dispatch as bo

bo.find_calls("x.exe")                                  # call sites, with targets or the reason there is no proof
rules = {0x1234: ["cb_add", 0x1500], "*": ["cb_mul"]}   # call-site RVA -> export names or function RVAs
bo.build_conditional("x.exe", rules, ["harness.c"], "out/app")
```

    python3 dispatch.py x.exe --calls
    python3 dispatch.py x.exe --conditional rules.json --check | --output FILE.c | --build EXE FILE.c...

- Every target must be a known function start that can itself be translated, with everything it calls. One bad entry refuses all.
- `"*"` covers calls without a rule of their own. Jumps need their own rule, because an unproven one may be a `switch`.
- A rule for a place that has no unproven call in the translated code is an error. Proven calls ignore rules.
- Imports and pointers managed by the loader cannot be given a rule.
- `manifest["conditional"]` is true if any rule was used; those calls have `"proven": false`.
- To pass a callback, use the guest address from the header (`dp_addr_<export>`), never a host pointer.

## Measuring

Do this in a separate pass. No target lists are needed, and none should be made up.

1. **Strict coverage:** `import dispatch as bo` instead of `precision`, then `check_ranges` or a bounded subclass of
   `bo.cb.CombinedAnalyzer`, as before. A subclass that replaces `closure` loses the `argument` proofs. These functions take no
   rules, so conditional results cannot get into the count.
2. **Opportunities:** `bo.opportunities(image, ranges, strict_analyzer)` puts each range in one class:

| Class | Meaning |
|---|---|
| `strict` | translatable now; the only class that is coverage |
| `calls_only` | the only problem found is calls without a proof that could go to internal functions |
| `calls_and_jumps` | the same, but some are jumps, which may be unproven switches |
| `blocked` | something else is in the way too; see `other_blockers` |

`calls_only` and `calls_and_jumps` are **upper bounds**: the unknown callees are not examined, and nobody has shown which functions
they are. Report them separately and never add them to coverage. All other checks do run on this code.

## Tests (Apple M5, 2026-12-27)

`fixture.cpp` is an original program, built as a Win64 `.exe` with its own entry point and no imports. It has four classes with virtual
methods, callbacks passed as arguments, kept in globals and in caller-owned objects, a sort with a comparator, and float64 state.
The same source built for arm64 is the reference.

- **Native:** GCC (`-O1`, `-O2`, SSE2, tail calls) and Clang (`-O1`, `-O2`, tail calls): 300,284 of 300,284 checks in each of the 7
  conditional builds, 84,000 (GCC) or 72,000 (Clang) in each strict build. ASan/UBSan and unoptimized builds pass too.
- **Rejected at run time:** null, a function outside the list, the middle of a function, a data address, a host pointer, a truncated
  address and random values, through four routes. Each stops before the call with the right message.
- **Rejected at translation:** 14 invalid rules, 12 hand-written unproven calls, callees with an unknown caller.
- **Unchanged:** for 5 earlier fixtures without new proofs, reports and C are identical to `../precision`.
- **The comparison works:** with two callees swapped in the generated code it fails.

The x86 program itself was not run. MSVC output was not tested.

## Limits

- Real virtual calls and stored callbacks stay unproven: the pointer comes from writable memory. They need rules.
- A list that lacks a legitimate target gives a program that stops there. The list is your claim; nothing here verifies it.
- A rejected value ends the process; there is no error return.
- Not supported: imports as targets, calls through the Control Flow Guard dispatcher, writable data with pointers set by the loader
  (such as a statically initialized callback variable), exceptions, C++ runtime features.
- `argument` proofs: closures up to 128 functions, no stack arguments, nothing stored in memory in between. Two separate address
  checks merged into one flag (Clang does this) are not recognised as `checked`.
