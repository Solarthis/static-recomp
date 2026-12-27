# Closed-Program Argument Propagation (`static-recomp/closed-calls/`)

Opt-in closed-program planner on top of `../wide-entry/wide_entry.py` + `../address-values/address_values.py` v1.1 (exposing `Unproven` via a local non-mutating proxy inside `closed_calls.py`). Lives solely inside `static-recomp/closed-calls/`; zero sibling files modified. **Original source-built fixtures only — zero target/game measurements.**

## Usage

```python
import sys
sys.path.insert(0, "static-recomp/closed-calls")
import closed_calls as cc

prog = cc.Program("fixture.exe", max_args=32, max_closed_functions=128, max_arg_values=64)
plan = prog.plan_closed(["entry_a", "entry_b"])
assert plan.complete, plan.refused

ctx = prog.context(plan)
objs = ctx.compile_each(plan.units.values(), "out/units")
ctx.link(objs, "out/app", entries=["entry_a"], wide_entries=["entry_b"], c_files=["harness.c"], prefix="cc_")
```

## Soundness Guarantees

1. **Full layered stack preserved:** runs the bounded fixed-point argument prover over `self._analyzer_class` (`ImportAnalyzer` -> `AddressValuesAnalyzer` -> `VectorExtraAnalyzer` -> `AtomicAnalyzer` -> `DispatchAnalyzer` -> ...), avoiding `dispatch._closed()`'s hardcoded `DispatchAnalyzer` instantiation which would drop upper layers.
2. **Strict proofs only:** `rules={}` always; no conditional rules or registry accepted. Any `conditional` or `probe` proof fails closed.
3. **External roots stay unknown:** every root in `entries` enters with `{}` (unknown args) permanently — even if another function in the closure also calls it.
4. **All incoming edges covered:** fixed point joins argument values (`_join_args_bounded`) across direct calls, direct tail jumps, `pointer_calls`, `pointer_tails`, and recursion, enforcing `max_closed_functions` (`128`), `max_arg_values` (`64`), and `16 * max_closed_functions` steps (fail-closed `closed_budget_exceeded`).
5. **Context-bound specialized objects & plan provenance:** `ClosedPlan` stores immutable `MappingProxyType` mappings (`entries`, `units`, `refused`), origin fields (`base_tag`, `pe_sha256`, `max_args`, `max_closed_functions`, `max_arg_values`, `optimize`, `heap_size`), and per-unit `unit_digests`. `ClosedContext.__init__()` rejects empty roots, cross-image or cross-settings plans, and recomputes `proofs_digest`, `closure_tag`, and `unit_digests` fresh. `compile()` / `compile_each()` reject foreign or modified `Unit` objects before writing any file.
6. **Authoritative reach/tails & strict `.json` verification:** `requirements()`, `support()`, and `link()` derive `reach` and `tails` strictly from the authoritative proven plan (never from `.json` metadata). Every `.o` sidecar must match exact defined symbols and authoritative unit records verbatim (no missing, duplicate, malformed, unexpected, or altered `reach`/`tails` records).
7. **Public `support()` guarded:** rejects empty entries, extra entry points outside `plan.roots`, and standard/wide reach overflows **before** writing any files.
8. **Imports composed cleanly:** supported CRT/heap imports become specialized `ImportUnit`s inside the closed context; unmapped imports fail closed with `unknown_import`.

## Run Tests

```bash
./static-recomp/closed-calls/run.sh
```

Latest result (`nice -n 15`, silent, 1 worker): **`70 passed, 0 failed`**
- **Self-authored Win64 fixture (`fixture_closed.c` with `ucrtbase.dll` `sin` & `toupper`):**
  - `gcc_O2`: **`1,400 / 1,400`** checks (`200` rounds, strict `-ffp-contract=off` vs ARM64).
  - `gcc_O1`: **`700 / 700`** checks (`100` rounds) + real recursive `rec_apply` fixed-point widening to `kind='argument'` (`2` targets).
  - `gcc_O2_san` (ASan + UBSan): **`700 / 700`** checks (`100` rounds).
  - Covers direct arg propagation, shared helper across two roots, indirect tail jump (`pointer_tails`), recursive widening (`{op_add}` -> `{op_add, op_xor}`), indirect call + supported CRT import (`sin`), and 12-arg wide root (`cc_wide_12`).
- **Existing source-built Win64 fixtures (`../dispatch/build/` read-only):**
  - `gcc_O2.exe` (`st_fold`, `st_methods`, `st_checked`), `gcc_tail.exe` (`st_fold`, `st_methods`, `st_checked`), and `clang_O2.exe` (`st_fold`, `st_methods`): complete strict plans with `argument` proofs and verified specialized objects; `dp_apply` refused on all three; `clang_O2.exe` `st_checked` refused identically to `dispatch.py`.
- **Negative & review-regression tests (all passed):** unknown root param, mixed/uncertain caller, unknown import, widened roots exposing helper (`exposed_apply_alias` & direct helper RVA), extra entry rejected, standard 8-arg rejecting `cc_wide_12`, mixed contexts, missing object, tampered `proofs_digest`, stale/corrupted `.o` SHA-256, `max_closed_functions=1`, `max_arg_values=1`, plain `wide_entry` objects rejected, cross-image plan (`gcc_O2` -> `gcc_O1`), cross-settings plans (`max_args=16`, `max_closed_functions=64`, `max_arg_values=32`, `optimize=False`, `heap_size=32MiB`), empty `plan_closed([])`, immutable `plan.units`/`plan.entries`, `reach=0` tamper (still refuses `cc_wide_12` as standard AND flags altered metadata), altered `tails`, duplicate/missing/malformed/unexpected `.json` unit records, modified/foreign units rejected at `compile()`, and `support()` rejecting extra entry / `cc_wide_12` as standard / empty entries without writing files.

## Limits

- Tracks integer/pointer argument registers `rcx`, `rdx`, `r8`, `r9` only (same scope as `dispatch.py`); stack arguments (`[rsp+0x28..]`) and heap/memory-stored function pointers are not propagated.
- Bounded to `max_closed_functions = 128`, `max_arg_values = 64`, `16 * max_closed_functions` steps.
- `address_values.py` v1.1 omits top-level `Unproven`; proxied non-mutatingly inside `closed_calls.py`.
- `clang_O2.exe`'s `st_checked` remains refused (matching upstream `dispatch.py`).
- Zero target/game measurements performed in this milestone.
