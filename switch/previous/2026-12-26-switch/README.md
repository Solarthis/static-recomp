# Switch statements with jump tables

Adds compiler-generated `switch` jump tables to the Win64 PE to Apple Silicon translator. An indirect jump is translated
only when the file itself proves every place it can go; all others stay refused. `../integrated` is used as a library and
is not modified. The input is parsed, never run.

    ./run.sh              # everything, at most two jobs at once
    ./run.sh native       # or one part: native comparisons, or
    ./run.sh analysis     # acceptance, refusal and corruption tests

## API

```python
import sys; sys.path.insert(0, "static-recomp/switch")
import translate as tr

tr.find_switches("x.dll")                       # every indirect jump: table, entry count and targets, or the reason
tr.check("x.dll", exports=["f"])                # [] means translate() will succeed
tr.check_ranges("x.dll", [(0x1000, 0x1040)])
tr.translate("x.dll", exports=["f"]).write("out.c")          # manifest gains "switches"
tr.build("x.dll", ["harness.c"], "out/app", exports=["f"])   # native arm64 executable
```

    python3 translate.py --switches x.dll       # JSON; exit code 1 if any jump is unproven
    python3 translate.py x.dll --check | --output FILE.c | --build EXE FILE.c...

Everything else is as in `../integrated`. `jump_tables.install(linked, AnalyzerClass)` adds the same support to another
translator built on `../linked`. It is tested with `../combined`:

```python
cb.CombinedAnalyzer = tr.jump_tables.install(cb.linked, cb.CombinedAnalyzer)
```

## What is accepted

`jmp register`, when all of this is proven from the machine code:

1. The register holds values computed from entries of a table in read-only data that the loader does not patch.
2. The index is bounded on every path to the jump, to at most 1,024 entries.
3. Every entry the index can select leads to an instruction inside the same function, after its first byte.
4. The stack, flag and data checks of `../linked` hold for every case label.

The bound may come from `cmp`/`sub` with a constant followed by an unsigned branch (or a signed one when neither side can
be negative), from `and`, from the width of a zero-extended value, or from the values the code assigns to a state variable.
It may be on a copy of the index, on the value before a constant is added, or on a copy kept in the stack frame. Out-of-range
values follow the compiler's own branch to the default case.

This covers GCC and Clang's 32-bit relative tables: `lea base` / `movsxd` / `add` / `jmp`, also with `base` set up outside
a loop.

## How the proof works

`jump_tables.py` tracks value ranges and equal copies through the function's control flow, reads the entries, decodes the new
case labels, and repeats until the result holds for the complete control flow. A second pass then checks every edge against
the finished result. Reading memory that may have been overwritten, a call, or an unknown instruction discards what was known.

The generated C is a `switch` over the proven addresses. Its default arm stops the program; it can only be reached if the
proof is wrong or a called function breaks the Win64 rule on preserved registers. It never fired in the final tests.

The decoder, flow check and emitter of `../linked` are reused with small insertions. If their text changes, loading fails.

## Results (Apple M5, 2026-12-26)

- **Native against source:** 615,180 of 615,180 checks in each of 8 builds: GCC `-O1 -O2 -O3 -Os`, Clang `-O0 -O1 -O2 -Os`.
  All pass again with ASan and UBSan. Selectors cover 230 values either side of every label range, the 8, 16, 32 and 64-bit
  limits, and random values, with junk in the undefined upper register bits.
- **Fixture:** 13 functions: holes, fallthrough, negative labels, labels ending at `UINT32_MAX` or starting at `INT32_MIN`,
  8, 16 and 64-bit selectors, a mask instead of a check, nested switches, two tables on one index, 200 cases, float cases,
  cases that end in calls, a bytecode interpreter and a state machine. 14 to 16 tables per build, all proven.
- **Refusals:** 29 hand-written variants with one flaw each are refused, such as a missing, signed, off-by-one or wrong-register
  check, a path around the check, an index changed afterwards, and writable, absolute or damaged tables. 9 correct variants
  are accepted. Function-pointer calls and tables stay refused.
- **Corruption:** 600 altered files: 458 refused, 142 translated with all labels inside the function, no crash.
- Code without switches translates to exactly the same C as with `../integrated`.

## Limits

- **GCC's cold-code splitting** (on by default at `-O2`) can move a case into a separate fragment, which `../linked` refuses.
  Use `-fno-reorder-blocks-and-partition`. Unaffected functions work without it.
- **GCC's `-fipa-ra`** (also on by default) may keep the index in a volatile register across a call. That is refused, because
  Win64 does not guarantee it. Use `-fno-ipa-ra`.
- **No check in the machine code,** for example after `__builtin_unreachable()` or `x % 7` in Clang: refused, even if the
  program is right.
- Refused: `jmp [memory]`, absolute 64-bit tables, tables in code or writable sections (as MSVC emits them in code), function
  pointers, and case labels outside the function. MSVC output was not tested.
- Functions without `.pdata` have no recorded end; labels must then come before the next exported function.
- The other limits of `../integrated` apply. The x86 fixtures were not run; the reference is the same source built for arm64.
