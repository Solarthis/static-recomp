# frame-runtime: a headless frame loop from a Win64 .exe to Metal

An original C++ program (`fixture.cpp`) is built as a freestanding Win64 `.exe`, translated with `../registry/registry.py` into one
arm64 object per function, and linked with a host (`host.m`) that runs it frame by frame and draws its output offscreen with Metal.

    ./run.sh                    # builds and tests everything: about 30 s, silent, nice 15, at most two compilers, no window
    build/gcc_O2 build/gcc_O2.exe build/shaders.json verify 240 frame.ppm      # after run.sh: one run, with the last picture
    build/gcc_O2 build/gcc_O2.exe build/shaders.json time 2000                 # timing only

The host checks its arguments before it loads the image or uses Metal: `verify` takes 240 to 100000 frames, `time` 100 to 4096, `break` a kind
from 0 to 3 and a value. Anything else, trailing characters and signs included, prints the usage and returns 64 (39 cases tested).

Needs clang/Xcode, `x86_64-w64-mingw32-g++`, `lld-link`, `glslangValidator`, `spirv-val` and `MoltenVKShaderConverter` in PATH.

## One frame
1. The host makes an input from the frame number and calls the translated `fr_update` and `fr_draw`.
2. The program updates heap objects of six classes through virtual methods (player, bouncers, orbiters, chains that own linked nodes,
   particles that are created and deleted, a wave field), handles collisions, sorts with a chosen comparison and fills vertices,
   indices, a 16x16 texture and a tint. These calls go through the registry, their memory is the bounded guest heap.
3. The host copies the draw data out in pieces of at most 4096 bytes and checks counts, ranges, finite values and indices.
4. Metal draws it: textured background, solid quads with depth test, blended quads. 256x256 RGBA8 with Depth32Float. The shaders are
   original HLSL (`shaders.hlsl`), converted by `../shader-bridge/hlsl_pipeline.py`. All 26 Metal objects are made once and reused.

## Tested
Five builds: GCC O2, Clang O2 with the Microsoft object model, GCC AVX2 with `../vector-extra`, and the first two with ASan/UBSan.

* **Every one of 240 updates:** a hash of the simulation state, the header, vertices, indices and texture equal those of the same source
  built for arm64, bit for bit.
* **Every picture:** read back and compared with a CPU rasterizer that uses the arm64 build's data, whole numbers for coverage and doubles
  for colour. Tolerance: 1 of 255 per channel, no pixel exempt. 61 of 15,728,640 pixels differ, all by 1; 186 pictures are exact.
  Each picture differs from the one before. All five builds make the same pictures. Used buffers are overwritten with 0xFF first.
* **Refused without a change of state:** wrong order of calls, bad time steps, NaN or out-of-range input, seven kinds of bad handles, bad
  read ranges. The host refuses 13 kinds of damaged draw data and a stale frame before Metal sees them.
* **Damage inside the program stops it with a message** (ten cases per build): function pointers that are null, inside a function, in
  data, on the heap or in the host; bad method tables; an object used after delete; a vertex buffer that is too small.
* **The comparison itself:** a difference of two levels in one pixel and a quad moved by one pixel are both found.
* The guest heap is empty and consistent after destroy, instances are separate, and the image of another build is refused.

**No Wine:** the `.exe` is only read as data and is not marked executable. The hosts contain arm64 code only and link system libraries only;
the loaded libraries are checked while running, and the process is not under Rosetta. They run in a sandbox that forbids new processes,
the network and reading any path with wine, crossover, gameporting or d3dmetal in its name.

## Timing, this fixture only (Apple M5, nice 15, 2000 frames, up to about 76 quads)
`../fast-runtime` makes the translated program about 4.8 times faster; the numbers here are without it.

| | GCC O2 | Clang O2 | AVX2 |
|---|---|---|---|
| program, arm64 build | 4.2 us | 4.5 us | 4.5 us |
| program, translated | 119 us (28x) | 103 us (23x) | 115 us (26x) |
| Metal, submit to finish | 186 us | 187 us | 187 us |
| three frames overlapping | 7942 fps | 8269 fps | 7942 fps |

Medians per frame; they change by some percent between runs. The overlapping run's last three pictures are checked too.

## Limits
* A small 2D program of our own: no conclusion about the speed or coverage of any other program.
* Translated code is 23 to 29 times slower than the arm64 build here. The causes were not measured, apart from 14 to 17 us per frame for copying.
* The expected pixels are independent of the translation and of Metal, not of `fixture.cpp`: a logic error there would be in both.
* No Direct3D, DXGI, DXBC/DXIL, window, presentation, sound, threads or real input. The host calls exports; it does not run a Windows
  message loop. Tested features only: one render target, w = 1, corners on a 1/16 pixel grid, constant depth per quad.
* Fixed maximum of 160 quads; more are left out by the program. Guest heap 1 MiB.
* Results are conditional in the sense of `../registry`, whose limits and those of `../heap`, `../imports` and `../modules` apply.
* sin, cos and sqrt come from macOS, so results may differ from Windows in the last bits. The `.exe` files were not run on Windows, and
  MSVC output is untested.
