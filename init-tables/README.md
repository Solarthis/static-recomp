# Bounded immutable init-table loop proofs (`static-recomp/init-tables/`)

[init_tables.py](init_tables.py) (API 1.0) composes read-only on top of a private copy of `../registry-v3/registry_v3.py` v1.0 **without conditional rules** (`rules=` is rejected with `ValueError`). No sibling folder is modified.

## What is proven per indirect call inside a loop

1. **Immutable table bounds**: Every 8-byte slot in `[table_start, table_end)` is 8-byte aligned, count in `[1, 1024]`, inside a single `sect.is_immutable` section, and wholly contained within `image.immutable_regions(sect)`. Writable (`.data`/`.bss`) tables are refused.
2. **Exact entries & targets**: Every non-zero slot has a single full 8-byte base relocation (`_is_pointer_slot`) and targets a code-section entry in `analyzer._entries()`. Unrelocated integers, data targets, mid-function addresses, and unknown targets are refused. All-null tables are refused.
3. **Null checks**: If any slot is NULL (0, unrelocated), the call site MUST be dominated by an explicit null check (`test reg, reg; je/jne`, `cmp reg, 0; je/jne`, or `cmp [ptr], 0; je/jne`). Unchecked tables with NULL slots are refused.
4. **Dependencies**: All slot RVAs are recorded in `fn.data`; all unique non-null target RVAs are emitted in `fn.pointer_calls[r] = PointerCall(r, "init_table", entries, targets)` so `Program.plan()` compiles every target and its transitive callees, and `emit_function()` emits a closed `switch` with `default: x64_trap(...)`.
5. **Loop forms**: Pointer cursor (`<`, `<=`, `!=` end, step `+8`), index (`<`, `<=`, `!=` N, step `+1`), byte-offset (`<`, `<=`, `!=` 8N, step `+8`), direct memory call after `cmp [ptr], 0`, and reverse pointer loops (`>=` / `>`, step `-8`). Volatile GPRs are cleared across every `call`; non-volatile GPRs are preserved per Win64 ABI.
6. **Composition with `registry-v3`**: In strict mode (`dynamic_calls=False`), proven init-table loops produce `report["strict"] == True`. When `dynamic_calls=True`, `InitTableAnalyzer` runs *below* dynamic dispatch so proven init-table loops stay statically proven and are never downgraded to dispatch.

Proof records are stored on `fn.init_tables`, in unit sidecar `.json`, and in the linked manifest under `init_tables` (`conditional_rules: false`, `table_calls_proven`, `proofs`).

## Commands

```bash
python3 test_init_tables.py static   # lightweight static + unit tests only (no compiler invoked)
./run.sh                             # sequential nice -n 15 full build+run (static + build_run, auto temp-dir cleanup)
```

## Verification results

`./run.sh` (2026-12-27, sequential, `nice -n 15`, owned `TemporaryDirectory` cleanup with graceful `INT`/`TERM` forwarding, zero wildcard `rm -rf`, zero dependency on sibling builds):
- `[static]` **31 passed, 0 failed** (API v1.0, `registry-v3` subclassing, no-conditional-rules check, `_validate_table` positive + 8 refusal cases, null-check & pointer-bound branch refinement, conservative join, path-sensitive `guarded_mem` join & clearing)
- `[build_run]` **22 passed, 0 failed**:
  - `strict_o2` (`-O2 -Wall -Wextra -Werror`, `report["strict"] == True`, `conditional_rules == False`): **9/9** in-harness checks, **8/8** indirect init-table calls proven (9th export `it_single_entry` is inlined by GCC `-O2` to a direct call)
  - `strict_san` (`-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined`): **9/9** in-harness checks, **8/8** indirect init-table calls proven
  - `with_dynamic_o2` (`dynamic_calls=True`): **9/9** in-harness checks, **8/8** indirect init-table calls proven, `dynamic.calls == 0` (no proven init-table call downgraded to dynamic dispatch)
  - `refusals`: **7/7** negative exports refused (`bad_writable_table`, `bad_null_unchecked`, `bad_unbounded_loop`, `bad_unknown_target`, `bad_data_target`, `bad_asm_mid_func_target`, `bad_asm_misaligned_stride`)

## Limitations

- Fixed-point abstract interpretation caps at `MAX_STEPS = 4096` and `MAX_TABLE_ENTRIES = 1024`; very large tables or unusual compiler-generated loop shapes (e.g., complex induction transforms or spilled table cursors across stack slots) fail closed as `unproven_init_table` / `unproven_call`.
- Table bounds must be provable inside the function itself (RIP-relative start/end or immediate count); caller-supplied `(begin, end)` pairs fail closed.
- Reverse/index loops require constant step (`+8`, `-8`, `+1`) and 8-byte aligned slots; arbitrary strides or mixed writable tables fail closed.
- Not tested against MSVC binaries or physical x86-64 hardware.
