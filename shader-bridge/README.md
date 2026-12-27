# Offline HLSL → SPIR-V → MSL → Metal Bridge (`static-recomp/shader-bridge/`)

Reusable offline HLSL source pipeline using installed Khronos/MoltenVK tools
resolved via `PATH` (or env overrides `GLSLANG`, `SPIRV_VAL`, `MVK_SHADER_CONVERTER`):

```
shaders*.hlsl
  ── glslangValidator (-D -V)        ──▶ *.spv
  ── spirv-val                       ──▶ validated SPIR-V
  ── MoltenVKShaderConverter (-Iv)   ──▶ *.metal
  ── hlsl_pipeline.py reflection     ──▶ build/shaders_manifest.json (relative paths)
  ── Apple M5 Metal                  ──▶ 128×128 RGBA8Unorm + Depth32Float
```

Reuses `../metal-bridge/fixture_scene.c` read-only (translated via `../modules` +
`../vector-extra` into 4 individual ARM64 Mach-O `.o` units). Lives solely in
`static-recomp/shader-bridge/`; zero sibling files modified. **No D3D runtime or
DXBC/DXIL support is claimed.**

## Reproduce (Clean Build & Relocated Execution)

```bash
# Clean build from source (wipes build/, resolves tools via PATH, relative manifest):
nice -n 15 ./static-recomp/shader-bridge/run.sh

# Run standalone from any relocated directory containing the built artifacts:
./shader_host fixture_scene.dll shaders_manifest.json
```

## Pass-5 Root Cause & Fix (Zero Tolerance Loosening)

Previously Pass 5 (`multi_draw_alpha_comp`) had **8 over-tolerance pixels** with
**`max_err=32(A)`**:
- Exact failing coords: `(92,35), (91,36), (90,37), (89,38), (88,39), (87,40), (86,41), (85,42)` — all lie on **`x + y == 127`**, the shared diagonal of Quad 1 (`{4,5,6}` / `{4,6,7}`).
- Evidence: GPU wrote `(24,157,85,191)` (`alpha = 255 × 0.75 = 191.25 → 191`, blended **once**); CPU wrote `(28,175,98,159)` (`alpha = 255 × 0.625 = 159.375 → 159`, **double-blended**, `191 - 159 = 32`).
- **Two compounding CPU reference bugs** in `cpu_draw`:
  1. `w0/w1/w2 >= -1e-5f` accepted shared-diagonal pixels in **both** triangles instead of enforcing the top-left rasterization rule.
  2. Interpolating `z = w0*v0->z + w1*v1->z + w2*v2->z` caused a 1-ULP dip on the second triangle of constant-`z = 0.25f` Quad 1, allowing `z < depth[pi]` to pass twice.
- **Fix** (geometry untouched, tolerances **tightened**):
  - `cpu_draw` normalizes winding to `area > 0`, computes edge functions in `double`, applies the exact **top-left edge rule** (`dy == 0 && dx > 0` or `dy < 0`), and preserves **exact constant depth** (`const_z ? v0->z : ...`).
  - Added regression self-test verifying `(24,157,85,191)` vs `(28,175,98,159)` fails with `over_tol_px=1, max_err=32(A)`.

## Verified Results (`nice -n 15 ./static-recomp/shader-bridge/run.sh`)

- **Pipeline negative, stale-output & reflection checks (`test_pipeline_negatives.py`)**: **`8 / 8` passed** + Metal `invalid-MSL` rejected.
- **Self-tests**: **`5 / 5` passed** (`1-LSB A`, `2-LSB R`, `3-LSB G`, Pass-5 double-blend regression, `NULL` frame guard).
- **Relative manifest & relocated clean-dir run**: zero `/Users/` or `/opt/homebrew/` paths in `build/shaders_manifest.json`; relocated `./shader_host fixture_scene.dll shaders_manifest.json` passed identically.
- **Both `shader_host` (`-O2`) and `shader_host_asan` (ASan + UBSan) on `Apple M5`**:
  - Pass 0 (`scene0_ps_textured`): `byte_diff_px=0`, `over_tol_px=0`, `max_err=0` (`allow<=0`) — **PASS**
  - Pass 1 (`scene1_depth_flip`): `byte_diff_px=0`, `over_tol_px=0`, `max_err=0` (`allow<=0`) — **PASS**
  - Pass 2 (`scene0_ps_alt_bgr`): `byte_diff_px=0`, `over_tol_px=0`, `max_err=0` (`allow<=0`) — **PASS**
  - Pass 3 (`scene0_cb_uv_zoom`): `byte_diff_px=0`, `over_tol_px=0`, `max_err=0` (`allow<=0`) — **PASS**
  - Pass 4 (`scene0_multi_two_tex`, moved bindings, 2 distinct 4×4 textures, `alpha=0.75`): `byte_diff_px=2464`, `over_tol_px=0`, `max_err=1(R)` (`allow<=1`, pure 1-LSB `mix()` rounding; alpha `191` exact) — **PASS**
  - Pass 5 (`multi_draw_alpha_comp`, 2 separate indexed draws, `SourceAlpha`/`OneMinusSourceAlpha`): **`byte_diff_px=0`, `over_tol_px=0`, `max_err=0`** (`allow<=1`, `p5_diag(92,35) = (24,157,85,191)` exact) — **PASS**
  - Distinct pass pairs: **`15 / 15`**.

## Limitations

- Source HLSL only (no DXBC/DXIL bytecode, no `dxc`, no D3D runtime).
- Regex reflection of `MoltenVKShaderConverter` MSL output (fails closed on `array<...>`, duplicate slots, unrecognized params, missing entry points); `molten-vk/1.4.2` ships `libSPIRVCross.a` without public `spirv_cross_c.h`/`spirv_msl.hpp` headers.
- Pass 4 explicitly reports 1-LSB `mix()` rounding (`byte_diff_px=2464`, `over_tol_px=0`, `max_err=1(R)`).
- `run.sh` resolves tools via `PATH` (requires `glslangValidator`, `spirv-val`, `MoltenVKShaderConverter`, `x86_64-w64-mingw32-gcc`, `clang`, and Python 3).
