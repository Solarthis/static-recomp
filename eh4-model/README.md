# Bounded MSVC C++ FrameHandler4 (FH4) cleanup-only support (`static-recomp/eh4-model/`)

[eh4_model.py](eh4_model.py) (API 1.0) layers read-only on top of a private copy of `../eh-model/eh_model.py` v1.0. No sibling folder is modified.

Defaults are **never relaxed**:
- `eh4_model` defaults to `False` (identical behavior to `eh_model.Program`; `__CxxFrameHandler4` remains refused).
- `eh4_noexcept` defaults to `False` (`NoExcept=1` remains refused unless explicitly opted in).
- `eh4_model=True` requires `eh_model=True`; `eh4_noexcept=True` requires `eh4_model=True` (raises `ValueError` otherwise).

## Format reference

Implemented directly from Microsoft's documented/mirrored `vcruntime` `ehdata4_export.h` layout (no guessing):
- Handler: `vcruntime140_1.dll!__CxxFrameHandler4`
- `ReadUnsigned` / `ReadInt`: exact `s_negLengthTab` / `s_shiftTab` 1..5 byte varint codec (bounds-checked, no underflow reads)
- `FuncInfoHeader` bitfield (LSB → MSB): `isCatch`, `isSeparated`, `BBT`, `UnwindMap`, `TryBlockMap`, `EHs`, `NoExcept`, `reserved`
- `UWMap4` / `UnwindMapEntry4`: `NoUW (0)`, `DtorWithObj (1)`, `DtorWithPtrToObj (2)`, `RVA (3)`, packed `(nextOffset << 2) | type` with exact earlier-entry walkback validation (`0` → `-1`)
- `IPtoStateMap4` / `IPtoStateMapEntry4`: delta-encoded IP relative to `funcStart`, state encoded as `ehState + 1`

## Supported vs refused

| Feature | Status |
|---|---|
| `vcruntime140_1.dll!__CxxFrameHandler4` cleanup-only (`EHs=1`, `NoExcept=0`, `isCatch=0`, `isSeparated=0`, `TryBlockMap=0`, `reserved=0`, `BBT=0` or `bbtFlags==0`) | Supported (opt-in `eh4_model=True`) |
| `UW4_NO_UW` (0), `UW4_RVA` (3, `rdx = frame`), `UW4_DTOR_WITH_OBJ` (1, `rcx = frame + obj_off`), `UW4_DTOR_WITH_PTR_TO_OBJ` (2, `rcx = *(frame + ptr_off)`, traps on NULL) | Supported (opt-in `eh4_model=True`) |
| `vcruntime140.dll!__CxxFrameHandler3` | Preserved unchanged via `eh_model.py` |
| `vcruntime140_1.dll!__CxxFrameHandler4` simple `noexcept` (`NoExcept=1`, `UnwindMap=0`, `TryBlockMap=0`, `EHs=1`, `isCatch=0`, `isSeparated=0`, `reserved=0`, `BBT=0` or `bbtFlags==0`, `dispIPtoStateMap==0` or all states `-1`) | Supported (opt-in `eh4_noexcept=True`); traps at every call boundary if an exception escapes (including nested callees & host `try_`) |
| `isCatch=1`, `isSeparated=1`, `TryBlockMap=1`, `NoExcept=1` with `eh4_noexcept=False` or with `UnwindMap=1`, `reserved=1`, `EHs=0` (`/EHa`), non-zero `BBT`, missing `UnwindMap` when `NoExcept=0` | Refused (`eh_unsupported`) |
| Writable/relocated/out-of-bounds metadata, bad `nextOffset` walkback, out-of-frame object offsets, non-ascending/OOB IP map, unknown/flagged cleanup funclet | Refused (`bad_unwind` / `eh_unsupported`) |
| Unhandled throw, throw during cleanup (`std::terminate`), NULL `DtorWithPtrToObj`, clobbered NV registers | Runtime trap |

## Commands

```bash
python3 test_eh4_model.py unit    # pure-Python codec, parser, and negative checks
./run.sh                          # sequential nice -n 15 full unit + synthetic exec (O2 + ASan/UBSan + traps)
```

## Verification results

`./run.sh` (2026-12-27, sequential, `nice -n 15`, owned `TemporaryDirectory` cleanup with graceful `INT`/`TERM` forwarding, zero `rm` commands, zero dependency on sibling builds):
- `[unit]` **63 passed, 0 failed** (all 5 `ReadUnsigned`/`encode_unsigned` byte-width tiers + truncation refusals, all 4 `UWMap4` types, `state_at`/`cleanups4`, simple `noexcept` with `ip_rva=0` and all-`-1` maps, 30+ negative refusals including `noexcept` with `UnwindMap=1` or non-empty state, and default guards)
- `[exec]` **29 passed, 0 failed** (synthetic FH4 Win64 PE DLL + native C++17 `ref_noexcept.cpp` reference):
  - Native C++17 reference: `normal` OK, `direct` & `nested` escapes call `std::terminate` without running outer catch
  - `default_refuses_fh4`, `default_refuses_noexcept`, `report_accepts_5_fh4_with_noexcept`, `tag_differs_for_noexcept`
  - `o2` (`-O2 -Wall -Wextra -Werror`): **9/9** in-harness checks + **6/6** runtime traps (`unhandled`, `NULL` `DtorWithPtrToObj`, `throw_in_cleanup`, `noexcept_direct`, `noexcept_nested`, `noexcept_leaf_try`)
  - `san` (`-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined`): **9/9** in-harness checks + **6/6** runtime traps

## Synthetic vs authentic compiler validation & exact gap

- **Validated**: All tests in `test_eh4_model.py` use **original synthetic FH4 metadata** encoded with `eh4_model.encode_unsigned()` into immutable `.rdata` inside an original Win64 PE DLL built by `x86_64-w64-mingw32-gcc` + `dlltool`.
- **Gap (not validated)**: No MSVC (`cl.exe`) compiler is installed on this macOS ARM64 host, so **authentic MSVC-emitted FH4 binaries were NOT tested**.
- `eh4_model` records `"authentic_msvc_tested": false` in the link manifest and stays **off by default**.
- Simple `noexcept` support covers only `NoExcept=1` with `UnwindMap=0` (and `dispIPtoStateMap == 0` or all states `-1`); `noexcept` functions with an unwind map remain refused.
- Whether inner callees run their cleanups before `std::terminate()` fires at the `noexcept` boundary is implementation-defined in C++ (`[except.terminate]`); here, inner cleanups run as frames unwind up to the `noexcept` function, where execution immediately traps without running outer cleanups or host `try_`.
