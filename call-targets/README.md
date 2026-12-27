# Internal function-pointer calls

Adds `call reg` and `call [memory]` to the Win64 PE to Apple Silicon translator, when the file itself proves every function
the call can reach. All other indirect calls stay refused. `../switch/adapter.py` (switches, bit operations, SIMD, globals) is
used as a library and is not modified. The input is parsed, never run.

    ./run.sh              # everything, about 25 seconds, at most two jobs at once
    ./run.sh native       # or one part: native comparisons, or
    ./run.sh analysis     # refusals, unchanged behaviour, altered files

## API

Same calls as `switch/adapter.py` and `bitops.py`, so it can replace either:

```python
import sys; sys.path.insert(0, "static-recomp/call-targets")
import call_targets as bo

bo.PEImage(path)                                  # PEError if the file is unusable
bo.check_ranges(src, [(start_rva, end_rva)])      # [RangeReport], end exclusive; bad ranges are reported, not raised
bo.translate(src, exports=None, ranges=(), prefix="ct_", header_name="call_targets.h", optimize=True)
                                                  # Result(c_source, h_source, manifest) or LiftError(.issues)
bo.check(src, exports=None, ranges=())            # [Issue(code, rva, detail)]; [] means translate() will succeed
bo.find_calls(src, exports=None, ranges=())       # dicts: function, call, proven, then kind/entries/targets or reason
bo.find_switches(src, exports=None, ranges=())
bo.build(src, c_files, output, exports=None, prefix="ct_", flags=(), optimize=True)
bo.API_VERSION, bo.CFLAGS, bo.BITOP_MNEMONICS, bo.Issue, bo.RangeReport, bo.LiftError, bo.Result, bo.cb, bo.linked
```

`src` is a path, bytes or a `PEImage` from this module. The generated C needs `-lm`.

    python3 call_targets.py x.dll --calls             # JSON; exit code 1 if any indirect call is unproven
    python3 call_targets.py x.dll --check | --output FILE.c | --build EXE FILE.c...

### For measurements

- **`RangeReport`:** `self_compatible` is true once all pointer calls in the range are proven. `callees`, `callee_issues` and
  `compatible` include every function those calls can reach, so one unsupported table entry makes the range incompatible.
- **Counting:** a proven call has no issue. An unproven one gives `indirect_branch` (detail starts with `call `) and
  `unproven_call` with the reason, at the same RVA. Count one of them, as with `unproven_switch`.
- **Independent of other blockers:** calls are also proven in functions refused for another reason, so the `indirect_branch`
  count is meaningful there too.
- **Scans:** subclass `bo.cb.CombinedAnalyzer`. `insns`, `stmts` and `states` may be cleared after `function()` returns.
  Proofs stay in `fn.pointer_calls`: `{call_rva: PointerCall(call, kind, entries, targets)}`.
- **Manifest:** `pointer_calls` lists the proofs; `api_version` is this module's, `switch_api_version` the adapter's.

## What is accepted

1. **The target set is closed.** On every path to the call, the target is one of
   - the address of a function, from `lea reg, [rip + function]`, or a choice between several;
   - an entry of a function table in read-only data that the loader does not patch, with an index bounded to at most 1,024
     entries. Tables of structures, 64-bit pointers and 32-bit offsets all work. Null entries are allowed if the code tests
     the loaded pointer before the call.
2. **A 64-bit entry is a real pointer:** exactly one base relocation covers it.
3. **Every target is a known entry point:** an export, the start of a `.pdata` function, or listed in the linker's Control Flow
   Guard table. An address inside another `.pdata` function is never one.
4. **Every target can be translated,** and so can everything it calls.
5. **The checks for direct calls hold:** stack alignment, 32-byte shadow space, no use of flags after the call, volatile
   registers and stack copies forgotten.

The generated C is a `switch` over the proven addresses that calls the translated functions directly. No guest address is ever
called. The default arm stops the program; it can only be reached if the proof is wrong or a callee breaks the Win64 rules on
preserved registers. It never fired in the tests.

`lea` of a function address is accepted only when a proven call uses it. Storing it, passing it on or reading from it is refused.

## What stays refused

- Function pointers from arguments, caller memory, writable globals, return values or integers, including an internal callback
  passed to an internal function. There is no analysis across functions.
- Imports and import thunks, writable tables, tables in code, unchecked indexes, untested null entries.
- Leaf functions without `.pdata`, unless exported or in the Control Flow Guard table. The reason says so. Clang omits `.pdata`
  for them, so without `/guard:cf` most of the Clang fixture is refused.
- Tail calls through pointers (`jmp reg`, `jmp [memory]`). Use `-fno-optimize-sibling-calls`.
- Calls through the Control Flow Guard dispatcher: its pointer is filled in by the loader.
- C++ virtual calls on objects in memory: the table pointer is not constant. A method table chosen in the code itself works.
- Some correct programs: pointers or indexes kept only in stack memory across calls (Clang `-O0`), holes skipped with a bit
  mask instead of a null test (Clang), and GCC's default `-fipa-ra`, which may keep a value in a volatile register across a call.

## Results (Apple M5, 2026-12-26)

- **Native against source:** 16 exports, GCC `-O1 -O2 -O3 -Os` and Clang `-O0 -O1 -O2 -Os`. Every check passes in all 8 builds:
  937,517 each for GCC, 697,517 for Clang `-O0`, 877,517 for the other Clang builds. Shorter runs pass with ASan and UBSan, and
  with unoptimized output. State in writable globals, words around caller buffers and reset are compared too.
- **Accepted exports:** GCC 16 of 16 in each build; Clang 12 (`-O0`) and 15 (others). The rest are in the list above.
- **Refusals:** 44 hand-written variants with one flaw each are refused and 13 correct ones accepted. 12 compiled programs per
  compiler without a proof are refused.
- **Altered files:** 500 changed tables or code bytes: 386 refused, 114 translated with known entry points only, no crash.
- **Unchanged:** without a newly proven call, reports and generated C are the same as from `switch/adapter.py` (68 exports).
- The x86 fixtures were not run; the reference is the same source built for arm64. MSVC output was not tested.

If `switch/adapter.py` changes its version, or the emitter's text changes, loading or translating fails and this needs a review.
