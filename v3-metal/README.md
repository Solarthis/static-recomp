# `static-recomp/v3-metal/`

Self-contained incremental integration of the original `frame-runtime` C++
fixture with `registry-v3.Program` and the existing offscreen Metal verification
host (`../frame-runtime/host.m` + `../shader-bridge/hlsl_pipeline.py`).

Reads sibling **SOURCES only**; zero dependency on preexisting `build/` outputs
and zero edits outside `static-recomp/v3-metal/`.

## Commands

```bash
# Lightweight static checks only (no compile, no Metal):
nice -n 15 ./static-recomp/v3-metal/run.sh --static-check

# Full serialized build + offscreen Metal verification (temp dir, auto-cleanup):
nice -n 15 ./static-recomp/v3-metal/run.sh

# Optional: save last frame PPM / summary JSON outside the cleaned temp dir:
V3_METAL_KEEP_PPM=/path/last.ppm V3_METAL_KEEP_JSON=/path/summary.json \
  nice -n 15 ./static-recomp/v3-metal/run.sh
```

## Design

- **Unique temp build dir with cleanup**: `run.sh` creates `mktemp -d
  "${TMPDIR:-/tmp}/v3-metal.XXXXXX"` and removes it on `EXIT`/`INT`/`TERM`/`HUP`
  (killing any child compiler process group via `set -m`).
- **Sequential single compiler at `nice 15`**: `run.sh` compiles `gcc_O2.exe`,
  `vector.exe` (`-mavx2`), and `clang_O2.exe` (`/guard:cf` with
  `../call-targets/loadcfg.s`) one at a time. `v3_metal.py` passes `jobs=1` to
  `prog.compile_each(...)` and compiles `host.m` and `fixture.cpp` sequentially.
- **Conditional dynamic calls explicitly marked**:
  - Verifies `registry_v3.Program(exe, dynamic_calls=False)` refuses all three
    Win64 builds (`gcc_O2`, `clang_O2`, `vector`).
  - Translates all 5 builds (`gcc_O2`, `clang_O2`, `vector`, `gcc_O2_san`,
    `clang_O2_san`) with `registry_v3.Program(exe, dynamic_calls=True, heap_size=1<<20)`.
  - Asserts `m["conditional"] is True`, `report["strict"] is False`,
    `report["dynamic"]["enabled"] is True`, default options only (no `trap`,
    `nonthrowing_eh`, or `noop_hints` waivers), and matching `dynamic_calls`
    counts between `registry` and `registry_v3.report`.
  - Labels output and `summary.json` as `conditional_dynamic` (`strict: false`).
- **Validation preserved**: keeps every check from `frame-runtime` — 240-frame
  bit-exact state/draw diff vs native ARM64, CPU raster diff (`<= 1/255`),
  frame-to-frame change check, 10 guest-damage traps, 39 invalid + 6 valid CLI
  argument checks, cross-build pixel-hash equality, cross-build image mismatch
  refusal, `otool`/`lipo` arm64/system-lib check, `sandbox-exec` fork refusal,
  and sequential 2000-frame timing + 3-slot overlap check.

## Current Phase & Verification Status

- **Phase 1 (completed)**: source files written + `--static-check` only.
- **Not yet run**: full compile and Metal execution are deferred until
  serialized verification runs `./static-recomp/v3-metal/run.sh`.

## Limits

- Original small 2D fixture only; results are **CONDITIONAL**
  (`dynamic_calls=True`), never strict coverage.
- Fail-closed if an image ever contains TLS callbacks, because
  `../frame-runtime/host.m` does not invoke `x64tls_attach_process()`.
- Does not enable or exercise `trap_insns`, `allow_eh_no_unwind`, `noop_hints`,
  or optional `crypto-isa` layers.
- Expects `clang`, `clang++`, `x86_64-w64-mingw32-gcc`/`g++`, `lld-link`,
  `otool`, `lipo`, `sandbox-exec`, `glslangValidator`, `spirv-val`, and
  `MoltenVKShaderConverter` on `PATH`.
- No Direct3D, DXGI, DXBC/DXIL, window, audio, threads, or Windows execution.
- Single-compiler sequential execution (`jobs=1`) will take longer than
  `frame-runtime/run.sh` (`jobs=2`).
