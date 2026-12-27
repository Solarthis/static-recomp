# Static Win64 Compiler TLS Support (`static-recomp/thread-local/`)

Layers ordinary Win64 C/C++ compiler static TLS (`__declspec(thread)`) support
read-only on top of `../vector-extra/vector_extra.py` (compatible with
`../modules/modules.py` separate compilation). Lives solely in
`static-recomp/thread-local/`; zero sibling files modified.

## Reproduce

```bash
nice -n 15 ./static-recomp/thread-local/run.sh
```

## Memory Model & Semantics

- Matches **only** the canonical compiler-generated sequence:
  `mov r64, qword ptr gs:[0x58]` (pure `0x65` prefix, 64-bit GPR except `rsp`,
  no base/index reg, no `DIR_BASERELOC`). Preserves all flags.
- **No host pointers in guest state**:
  - `X64_TLS_ARRAY_BASE = 0x7ff100000000ULL` (8 bytes, **read-only**): `slot[0] = X64_TLS_BLOCK_BASE`.
  - `X64_TLS_BLOCK_BASE = 0x7ff100010000ULL` (`total_size` bytes, **read/write**): backed by per-instance `inst->tls_block`.
- Each `X64MutInstance` allocates its own isolated `tls_block` from the
  SHA-256-verified PE `.tls` raw template (`raw_size`) plus `SizeOfZeroFill`
  tail. `instance_reset()` restores `tls_block` to the initial template + zeros
  and frees dirty pages. Independent instances run safely in parallel on native
  POSIX threads with zero shared mutable state.
- Nonzero pre-loader `_tls_index` placeholders (e.g. `0xFFFFFFFFU` in `.data`,
  even sharing a 4 KiB page with another writable global) are masked to `0` on
  both unallocated reads (`x64_load_n`) and lazy page materialization
  (`x64_mut_ensure_page`).

## Integration Interface

```python
import sys
sys.path.insert(0, "static-recomp/thread-local")
import thread_local as tl

# Direct dispatch-compatible API (also exposes ve, at, dp, linked, cb,
# NEW_MNEMONICS, ATOMIC_MNEMONICS, check, check_ranges, find_calls, opportunities, build):
info = tl.get_tls_info(tl.PEImage(path))
res  = tl.translate(path, exports=["..."])

# Separate compilation via modules/:
import modules as md
prog = md.Program(path, backend="static-recomp/thread-local/thread_local.py")
plan = prog.plan(sorted(prog.image.exports))
objs = prog.compile_each(plan.units.values(), "out/units")
prog.link(objs, "out/app", entries=sorted(prog.image.exports), prefix="tl_", c_files=["harness.c"], flags=["-pthread"])
```

CLI: `python3 static-recomp/thread-local/thread_local.py x.dll --check|--calls|--output out.c|--build out/app harness.c`.

## Limitations & Fail-Closed Refusals

- **Empty callbacks only**: Any nonempty `AddressOfCallBacks` list (first qword
  `!= 0`) is refused across both API and CLI, even on exports without `gs:[0x58]`.
- **Single-module slot 0 only**: Nonzero `tls_index` slot lookups trap.
- **No arbitrary segment access**: `fs:`, non-`0x58` `gs:` displacements, indexed
  `gs:`, writes to `gs:[0x58]`, 32-bit destinations, `rsp`, `lock`/`rep`/`0x67`,
  and images without `DIR_TLS` are all refused.
- **Template limits**: `raw_size <= 1 MiB`, `total_size <= 16 MiB`, `align <= 4096`,
  PE32+ (`0x20B`) only, writable/aligned/non-reloc `AddressOfIndex`, disjoint
  synthetic VAs from image and stack.
- Atomic RMW instructions (`lock cmpxchg`/`xadd`/etc.) targeting synthetic TLS
  VAs are not modeled (fail closed with runtime trap).
- Original Win64 MSVC-target fixtures built via `clang -target x86_64-pc-windows-msvc`
  + `lld-link` and executed natively on ARM64 (M5); x86-64 binaries were not executed.

## Results (`nice -n 15 ./static-recomp/thread-local/run.sh`)

- **Fixture (`build/fixture_tls.dll`)**: `17` functions, `99` instructions;
  `DIR_TLS` at `0x2000`, `raw_size=144`, `zero_fill=64`, `total_size=208`,
  `align=16`, `index_va=0x180003008` (`index_raw_nonzero=true`, `0xFFFFFFFFU`
  sharing `.data` page with `g_shared_counter`), empty callback list at `0x180004000`.
- **Differential, reset, bounds, isolation & pthread tests**: `41 / 41` passed
  (`0` failed) under `-O2 -Wall -Wextra -Werror -pthread` **and** `41 / 41` under
  ASan + UBSan (incl. 4 concurrent `pthread`s × 200 cross-function steps + reset,
  mixed TLS + `lock xadd` + `vpsignb`, and synthetic VA no-host-pointer checks).
- **Verification, traps, `modules/` & regressions (`test_thread_local.py`)**:
  `39 / 39` passed (`0` failed): unmodified `vector-extra/` refuses
  `fixture_tls.dll`, `5` runtime traps (OOB read, straddle write, RO TLS array
  write, nonzero slot 1, negative offset), `bad_tls_callbacks.dll` refused
  (API + CLI), `7` invalid segment/`gs:`/`fs:` forms refused, `6` synthetic
  corrupt/oversized `DIR_TLS` checks refused, `modules/` 17-object separate
  compilation passes all `41` checks (incl. pthreads) and traps `1..5`, and
  read-only regressions on frozen `vector-extra/` (`39` ops) & `atomics/` (`38` ops).
