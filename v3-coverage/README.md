# v3-coverage

Reproducible, read-only 5,000-range coverage measurement driver for [`registry_v3.py`](../registry-v3/registry_v3.py), compared against the prior [`registry-v2`](../registry-v2/aggregate_report_registry_v2_coverage.json) baseline (strict `870` / `194,695 B`, self `3,665` / `839,985 B`).

## Status (this phase)

Source development and lightweight synthetic unit checks only. **No census run and no access to the game executable or `launcher-state.json` has been performed.**

## Files

- `measure_v3_coverage.py`: Mode-separated coverage driver with read-only region/data-problem caching, conservative incomplete-graph accounting, anonymous TLS/callback status, optional temp `clang -arch arm64 -c` PCH batch verification, and zero-retention hygiene checks.
- `test_v3_coverage.py`: Lightweight synthetic unit checks (no game/launcher access).

## Metric Separation (never sum across modes)

Each mode is reported separately under `results_by_mode` with `never_sum_across_modes: true`:

- `strict`: `dynamic_calls=False, enable_tls=False, trap_insns=False, allow_eh_no_unwind=False, noop_hints=False` (compared vs `registry-v2` strict `870`)
- `deferred_tls`: `enable_tls=True, allow_callbacks_deferred=True` (analysis-only, non-linkable when callbacks exist; compared vs `879`)
- `trap`: `trap_insns=True` (`int3`/`ud2` stop execution)
- `nonthrowing`: `allow_eh_no_unwind=True`
- `trap+nonthrowing`: both enabled
- `dynamic`: `dynamic_calls=True, enable_tls=False` (conditional; `registry_formed: false`, `linkable: false`; compared vs `1,356`)
- `dynamic+trap+nonthrowing`: conditional dynamic + trap + nonthrowing
- `dynamic+deferred_tls`: conditional dynamic + deferred TLS (preset `dynamic_only`; compared vs `1,379`)

Optional flags `--with-crypto` (loads isolated `crypto_isa_layer()` via `registry_v3.instance()`), `--noop-hints`, and `--no-chained-unwind` are recorded separately in `configuration` and `options`.

## Anonymous Callback Status & Incomplete Graphs

- Callback status records only counts and booleans (`has_tls_directory`, `tls_parse_error`, raw/zero/total sizes, `tls_callback_count`, `callbacks_deferred`, `deferred_callback_count`, `tls_linkable`, `linkable`, `analysis_only`) — zero RVAs, addresses, or names.
- Following `registry-v3`'s contract, whenever callbacks exist and are deferred or TLS is disabled, `tls_linkable` is `false` and `analysis_only` is `true`.
- Incomplete graphs fail closed: `over_graph_node_limit`, `over_total_node_cap`, `impossible_target`, `self_refused`, and `dep_refused` roots are never counted as complete. Cyclic closures with all nodes resolved are counted in `cycle_complete_graphs`.

## Commands

Run lightweight synthetic unit checks (offline, no game access):

```sh
python3 -m py_compile static-recomp/v3-coverage/measure_v3_coverage.py static-recomp/v3-coverage/test_v3_coverage.py
nice -n 15 python3 -B static-recomp/v3-coverage/test_v3_coverage.py
```

Run the full read-only measurement in a later phase (single low-priority worker):

```sh
nice -n 15 python3 -B static-recomp/v3-coverage/measure_v3_coverage.py \
  --modes all --samples 5000 --compile-check \
  --output static-recomp/v3-coverage/aggregate_report_v3_coverage.json
```

Optional isolated ISA layer run:

```sh
nice -n 15 python3 -B static-recomp/v3-coverage/measure_v3_coverage.py \
  --modes strict,trap+nonthrowing,dynamic+trap+nonthrowing --with-crypto --samples 5000 \
  --output static-recomp/v3-coverage/aggregate_report_v3_crypto.json
```

## Limits & Hygiene

- Target path (`launcher-state.json` `executablePath`), basename, `coverage/aggregate_report.json` SHA-256, and streamed PE SHA-256 are enforced fail-closed only during an actual run.
- `--compile-check` compiles inside `tempfile.TemporaryDirectory()`, verifies Mach-O 64-bit `arm64` `MH_OBJECT` headers and `nm -g` symbols (allowing standard libc/libm/compiler-rt prefixes), halves failing batches, unlinks per batch, and retains zero `.c`, `.o`, `.pch`, or raw diagnostics.
- Dynamic modes treat registry target `0` as conditional dispatch only; no registry is formed or linked.
- `chained_unwind` defaults to `True` (matching `registry-v3` strict mode).
- Output JSON fails closed if hygiene detects any hex token (outside the pinned SHA-256), image base `140000000`, local path, or dynamic-library filename.
