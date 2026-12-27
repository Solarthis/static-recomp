# Offline Win64 → ARM64 → Metal Bridge (`static-recomp/metal-bridge/`)

End-to-end offline proof connecting freestanding Win64 C geometry/color/indexed-scene
code, separate compilation via `../modules` with the `../vector-extra` backend,
and a native macOS Objective-C/Metal offscreen render pipeline on Apple M5. Lives
solely in `static-recomp/metal-bridge/`; zero sibling files modified.

**Does NOT implement or claim Direct3D (D3D11/D3D12) support.**

## Reproduce

```bash
nice -n 15 ./static-recomp/metal-bridge/run.sh
```

## Pipeline & Validation

1. **Original Win64 PE fixture** (`fixture_scene.c` → `build/fixture_scene.dll`,
   `x86_64-w64-mingw32-gcc -O2 -mavx2 -ffreestanding -nostdlib`):
   - `mb_apply_transform`, `mb_shade_color` (full- & partial-mask AVX `vmaskmovps`), `mb_build_scene`: transformed 1- or 2-triangle clip-space geometry + RGBA colors.
   - `mb_build_indexed_scene`: indexed 2-quad (8 verts, 12 `uint16_t` indices) overlapping scene drawn in order Quad 0 then Quad 1 with flipped depths (`scene 0`: `z0=0.25 < z1=0.75`; `scene 1`: `z1=0.25 < z0=0.75`).
2. **Separate ARM64 compilation & linking** (`build_units.py`):
   - Translates via `../modules/modules.py` + `../vector-extra/vector_extra.py` into **4 individual ARM64 Mach-O units** (`fn_1000.o`, `fn_1080.o`, `fn_11a0.o`, `fn_12a0.o`) with `2` cross-function link requirements; verifies `vmaskmovps` (`x64ve_maskstore32_128`).
   - Builds both `build/metal_host` (`-O2 -Wall -Wextra -Werror`) and `build/metal_host_asan` (`-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wall -Wextra -Werror`).
3. **Hardened native Metal host** (`host.m`):
   - Checks full 64-bit guest `c.rax <= out_cap` (448 bytes) **before** any payload access, and passes `buf_cap` explicitly into `mb_validate_draw` and `mb_validate_indexed`.
   - Independently computes expected headers, positions, and RGBA colors from `MbParams` in pure C (`ref_build_scene`), verifies guest output matches (`mb_verify_against_ref`, `eps = 1e-5f`), and drives the CPU reference rasterizer from the **independent** geometry (never guest bytes).
   - Guards `NULL` frame buffers in `compare_frame_pairs` and checks `MTLBuffer`, `MTLCommandQueue`, `MTLCommandBuffer`, `MTLRenderCommandEncoder`, `MTLTexture`, `MTLDepthStencilState`, and `malloc` results.
   - Renders offscreen on `Apple M5` (no window, AppKit, display, audio, or persistent process):
     - Prior 4-frame transformed/colored `128×128 RGBA8Unorm` scene.
     - Indexed, textured (`4×4 RGBA8Unorm`, nearest sampler), depth-tested (`MTLPixelFormatDepth32Float`, `MTLCompareFunctionLess`, `depthWriteEnabled=YES`) 2-quad overlapping scene with deterministic pixel probes.

## Results (`nice -n 15 ./static-recomp/metal-bridge/run.sh`)

Both `metal_host` (`-O2`) and `metal_host_asan` (ASan + UBSan) passed identically:
- **Units**: `4` ARM64 Mach-O `.o` units, `2` cross-function link requirements, `vmaskmovps` active.
- **Host boundary & ref negative checks**: `19 / 19` passed cleanly:
  - Draw validator: `null_buffer`, `oversized_len`, `uint64_wrap_len`, `truncated_header`, `truncated_payload`, `bad_magic`, `bad_stride`, `zero_verts`, `non_mult3_verts`, `exceeds_max_verts`, `nan_position`, `oob_color`.
  - Independent ref perturbation: `ref_catches_bad_vertex`, `ref_catches_bad_color`, `ref_catches_bad_frame_id`.
  - Indexed validator: `idx_oversized_len`, `idx_oob_index`, `idx_non_mult3`.
  - Missing-frame guard: `null_frame_pair_guard`.
- **4-frame render vs independent native reference (`ref_verified=1`)**:
  - Frame 0 (3 verts): `gpu_lit=2826`, `ref_lit=2826`, `diff_px=0`, bbox `[26..101,23..95]`, centroid `(63.50,70.96)`, mean RGB `(224.4,76.5,71.4)` — **PASS**
  - Frame 1 (3 verts, rotated): `gpu_lit=2042`, `ref_lit=2043`, `diff_px=1`, bbox `[54..117,42..110]`, centroid `(78.83,74.93)`, mean RGB `(63.7,160.6,219.3)` — **PASS**
  - Frame 2 (3 verts, shifted/scaled): `gpu_lit=853`, `ref_lit=853`, `diff_px=0`, bbox `[16..54,23..66]`, centroid `(39.68,46.89)`, mean RGB `(229.5,204.0,51.0)` — **PASS**
  - Frame 3 (6 verts, 2 tris): `gpu_lit=1764`, `ref_lit=1764`, `diff_px=0`, bbox `[38..103,19..93]`, centroid `(67.36,58.12)`, mean RGB `(204.0,66.3,209.1)` — **PASS**
  - Distinct frame pairs: `6 / 6`.
- **Indexed / textured / depth-tested 2-quad scene**:
  - Scene 0 (`z0=0.25 < z1=0.75`): `bg=(0,0,0)`, `q0=(255,128,128)`, `q1=(128,128,255)`, `overlap=(255,128,128)` — **PASS**
  - Scene 1 (`z1=0.25 < z0=0.75`): `bg=(0,0,0)`, `q0=(255,128,128)`, `q1=(128,128,255)`, `overlap=(128,128,255)` — **PASS**
  - Depth order flip verified at overlap `(64,64)`: **PASS**.

## Limitations

- Not a D3D/DXGI/HLSL translator, swapchain, blend/stencil pipeline, or multi-pass renderer.
- Indexed textured scene samples a uniform white `4×4 RGBA8Unorm` texture with per-quad tint tags (isolates depth & index correctness; does not verify UV orientation flipping across distinct texels).
- Fixed `128×128 RGBA8Unorm` + `Depth32Float`, `MB_MAX_VERTS=64`, `MB_MAX_INDICES=192`, synchronous command buffers.
- Guest Win64 code ran translated on ARM64 M5 only (no x86-64 execution).
- Metal host uses `prog.support()` + separate `host.m` compile + link because `modules.Program.link()` forwards `flags` to C-only runtime compilation under `-Werror`.
