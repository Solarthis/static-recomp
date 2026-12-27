# ARM64 Render Test (`static-recomp/native-demo/`)

Standalone, relocatable, ad-hoc-signed native ARM64 macOS diagnostic app bundle:
**`build/ARM64 Render Test.app`**.

Demonstrates the integrated original compiler pipeline end-to-end with zero
runtime dependencies on the checkout, Python, Wine, or Windows execution:
- Original Win64 fixture (`../metal-bridge/fixture_scene.c`, read-only) compiled to `fixture_scene.dll` and translated via `../modules` + `../vector-extra` into 4 individual ARM64 Mach-O `.o` units linked directly into the app binary.
- Original HLSL shaders (`../shader-bridge/shaders*.hlsl`, read-only) compiled offline via `../shader-bridge/hlsl_pipeline.py` (`glslangValidator → spirv-val → MoltenVKShaderConverter -Iv`) into 5 `.metal` files + relative `shaders_manifest.json` bundled in `Contents/Resources/`.
- Shared headless `render_engine.m` runs the 6 offscreen Metal passes (`128×128 RGBA8Unorm + Depth32Float`) against an independent pure-C CPU reference (exact top-left rule + constant depth). Both `--self-test` and the interactive AppKit window use the exact same code.

**Clearly labeled as an original compiler demo — zero game assets, branding, or D3D/DXIL claims.**

## Commands

```bash
# Clean build, ad-hoc sign, inspect, and run headless --self-test (in-place & relocated):
nice -n 15 ./static-recomp/native-demo/run.sh

# Headless verification directly on the built bundle:
"static-recomp/native-demo/build/ARM64 Render Test.app/Contents/MacOS/ARM64 Render Test" --self-test

# To inspect the native window manually (do NOT run automatically in CI):
open "static-recomp/native-demo/build/ARM64 Render Test.app"
```

## App Controls (when opened manually)

- **P0 – P5**: switch between all 6 offscreen passes (`Scene 0 Textured`, `Scene 1 Depth Flip`, `Channel Swizzle (BGR)`, `CBuffer UV Zoom`, `Dual Texture + Alpha`, `Multi-Draw Alpha Comp`).
- **GPU Output / CPU Ref**: compare actual Metal GPU texture output against the independent CPU reference (rendered crisp with `NSImageInterpolationNone`).
- **Re-run Self-Test**: re-executes all 6 passes, self-tests, and pairwise checks live.

## Verified Results (`nice -n 15 ./static-recomp/native-demo/run.sh`)

- **Build**: zero compiler warnings, zero linker warnings (`-mmacosx-version-min=13.0`).
- **Signature**: `codesign --verify --strict --verbose=2` — **valid on disk, satisfies Designated Requirement** (ad-hoc signed).
- **Architecture**: `lipo -archs` → `arm64`; `Mach-O 64-bit executable arm64`.
- **Linked libraries (`otool -L`)**: system frameworks/dylibs only (`Cocoa`, `Metal`, `Foundation`, `AppKit`, `CoreFoundation`, `libSystem.B.dylib`, `libobjc.A.dylib`).
- **Bundled `Contents/Resources/`**: 72 KiB total (`fixture_scene.dll` as read-only SHA-256-verified data template, `shaders_manifest.json` with relative filenames only — zero `/Users/` or `/opt/homebrew/` paths, and 5 generated `.metal` files).
- **Headless `--self-test` (in-place AND copied to clean temp dir on `Apple M5`)**:
  - `Self-tests: 5/5  |  Invalid-MSL rejected: PASS  |  Distinct pairs: 15/15`
  - `P0 Scene 0 Textured      : byte_diff=   0 over_tol=0 max_err=0(-) [allow<=0] PASS`
  - `P1 Scene 1 Depth Flip    : byte_diff=   0 over_tol=0 max_err=0(-) [allow<=0] PASS`
  - `P2 Channel Swizzle (BGR) : byte_diff=   0 over_tol=0 max_err=0(-) [allow<=0] PASS`
  - `P3 CBuffer UV Zoom       : byte_diff=   0 over_tol=0 max_err=0(-) [allow<=0] PASS`
  - `P4 Dual Texture + Alpha  : byte_diff=2464 over_tol=0 max_err=1(R) [allow<=1] PASS`
  - `P5 Multi-Draw Alpha Comp : byte_diff=   0 over_tol=0 max_err=0(-) [allow<=1] PASS`

## Practical Limitations

- Ad-hoc signed for local Apple Silicon use only (not notarized / Developer ID signed).
- Original compiler demo fixture only: fixed `128×128 RGBA8Unorm + Depth32Float`, 6 diagnostic passes, no D3D runtime or DXBC/DXIL bytecode support.
- `fixture_scene.dll` is bundled solely as read-only PE data verified by SHA-256 at init; no Windows executable code is run.
- GUI window was compiled with `-Wall -Wextra -Werror` and shares the verified `render_engine.m`, but was **not** launched during automated testing (only headless `--self-test` was run).
