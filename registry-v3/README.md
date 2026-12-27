# registry-v3

`registry-v2` (leaf entries, TLS, Win32 imports, dynamic calls) together with `frame-stack` and `unwind-trap` on one private analyzer stack, with a place for further instruction layers. Offline, original fixtures only.

```
./run.sh                 # everything from source in a temporary folder, one process after another at nice 15, about 50 s
./run.sh fixtures isa    # some parts (fixtures first); by hand: RV3_BUILD=DIR python3 test_registry_v3.py PART…
```

`run.sh` removes its folder and stops its processes on exit, Ctrl-C and TERM. Needs Apple Clang, `lld-link`, `x86_64-w64-mingw32-gcc`, Python 3.9 with Capstone, and the sibling folders, which are only read.

## Use

```python
import registry_v3 as v3
prog = v3.Program("x.dll")                       # same Program API as registry-v2; default prefix rv3_
plan = prog.plan(["entry"])                      # plan.complete, plan.refused, plan.units
objs = prog.compile_each(plan.units.values(), "objs")
m = prog.link(objs, "app", entries=["entry"], c_files=["main.c"], prefix="rv3_")
m["registry_v3"]["report"]                       # what the program uses of each option
```

| Option | Default | Effect |
| --- | --- | --- |
| `trap_insns` | off | `int3`/`ud2` stop the program with a message |
| `allow_eh_no_unwind` | off | accepts functions with unwind handlers; handlers never run and a fault stops the program |
| `chained_unwind` | on | split functions (`UNW_FLAG_CHAININFO`) are translated as one function |
| `noop_hints` | off | accepts instructions that a layer only models as doing nothing (cache hints) |
| `dynamic_calls`, `enable_leaves`, `enable_tls`, … | as in registry-v2 | |

- Every option is part of the tag, so objects made with different options do not link together.
- Leaf proofs are cached per set of options: a leaf with `ud2` is a leaf only with `trap_insns`.
- **TLS callbacks are never skipped.** With `allow_callbacks_deferred=True`, or `enable_tls=False` on an image that has callbacks, `translate`, `runtime_source`, `support` and `link` raise. Only analysis works. registry-v2 still links the `enable_tls=False` case.
- A jump through a register is not taken for a tail call if the function owns a split fragment that nothing explains.
- The address of a split fragment is only a number. Together with dynamic calls in the same program it is refused (`chained_unwind`).
- `translate()`/`build()` know no imports, as in registry-v2: use `Program` for images that import functions.

`report` has separate sections `trap`, `nonthrowing_eh`, `noop_hints`, `dynamic`, `split_functions` and `isa_layers`. `strict` is true only if none of the relaxed options was on.

## Adding an instruction layer

```python
mod = v3.instance(isa=[v3.crypto_isa_layer()])   # independent copy; v3 itself stays as it was
mod.Program("x.dll")                             # AES and carry-less multiplication
mod.Program("x.dll", noop_hints=True)            # also clwb, clflush, clflushopt, reported apart
layer = v3.IsaLayer("my_isa.py", "_private_unwind_trap", "MY_MNEMONICS", noop="MY_HINTS", below="unwind_trap", sha256="…")
```

A layer is a module like `isa-extended/`: it gets the module below from one function without arguments (`loader`), extends that stack in `_install()` and publishes `API_VERSION`, `Analyzer` and its mnemonics. `demo_isa.py` is the smallest one (`crc32 r64, r64`). Nothing is loaded unless it is given to `instance()`. A layer is refused if it adds something undeclared, control-flow or privileged instructions, removes instructions, replaces runtime helpers, changes an option, has another version or hash, or does not extend the analyzer. These checks catch mistakes; the lifting code itself still needs its own review.

`instance(...)` is also a drop-in `backend=` for the `Program` classes of the lower folders.

## Interface for measuring coverage

```python
v3.coverage(image, [(begin, end), …], mode="strict", noop_hints=False)
```

Modes: `strict`, `trap`, `nonthrowing`, `trap+nonthrowing`, `dynamic`, `dynamic+trap+nonthrowing`. The result holds counts only, without addresses, names or bytes: `alone` (the function itself), `complete` (with everything it calls), `complete_strictly`, `complete_using` per option, refusal codes, `linkable` and `analysis_only`. Numbers of different modes must not be added. In dynamic modes the targets of dispatched calls are not counted, so `complete` does not mean that a registry could be formed. Exclude fragments from the ranges. It was run only on the fixture here.

## Results (2026-12-27, Apple Silicon): 981 passed, 0 failed

"Comparisons" are return values and buffers against the same C++ built for ARM64 (the assembly parts against C++ models).

| Part | Checks | |
| --- | --- | --- |
| `fixtures` | 4 | shape of the test DLL |
| `full`, `full_more` | 31 | one Win64 DLL with all capabilities at -O2 (29,200 comparisons, 96 expected traps), -O0 (11,668 / 93) and -O2 with ASan + UBSan (2,304 / 48); a call before the TLS callbacks stops; 14 bad dispatch targets stop |
| `modes` | 28 | separate programs: strict 4,000 comparisons (+960 with sanitizers), trap 4,918 with 24 traps, nonthrowing 6,000 |
| `refusals`, `callbacks`, `tags`, `backend` | 79 | refusal codes, no output with skipped callbacks, no mixing of objects |
| `isa` | 25 | crypto-isa + demo layer in the full program (7,070 / 65), cache hints alone (1,200), 11 bad layers refused |
| `coverage` | 22 | counts agree with `plan()` |
| `broken` | 23 | 11 deliberate faults in `registry_v3.py` are all noticed |
| `old_registry`, `old_unwind`, `old_frames` | 702 | tests of registry-v2 and the assembly tests of unwind-trap and frame-stack, run on this module |
| `same` | 67 | registry-v2 against v3 with default options, see below |

`same`, over exports of the fixtures: 30 functions give the same code (3 of them with stricter stack checks), 259 the same refusal, 117 are still refused, 35 are newly accepted, 11 newly refused. The 11 write over their return address or read more than 8 arguments, which frame-stack closed.

Two expectations of the old tests are changed on purpose: `enable_tls=False` gives no runtime for an image with callbacks, and `no_probe_other` is refused as `no_unwind`.

## Limits

- `allow_eh_no_unwind` is not exception handling: a thrown exception or a fault stops the program, and no handler or destructor runs for it. A trap also ends the program.
- Split functions as GCC writes them (cold parts without CHAININFO) are refused.
- Cache hints do nothing; persistence and cache timing are not modelled.
- Not tested: files built by MSVC, comparison with a real x86 processor, threads beyond what tls-runtime tests, any code other than the fixtures.
- The compiler-specific C++ parts of `unwind-trap` and `frame-stack` tests are not repeated here.
- `registry_v2.py`, `frame_stack.py`, `unwind_trap.py` and `crypto_isa.py` are pinned by SHA-256. After a change there, loading fails until this folder is reviewed. The deeper layers are not pinned here.
