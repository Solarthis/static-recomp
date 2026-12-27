# Integrated Win64 PE to Apple Silicon: calls, data, branches and float32 SIMD in one program

Translates functions from a linked x86-64 PE to C11 with NEON and links them into a native arm64 executable. One call
graph may mix internal calls, tail calls, recursion, conditional branches, integer code, read-only data and scalar or
vector float32 math. Everything is found from the file; no addresses are typed in and no placeholder functions are
generated. The input is parsed, never run.

    ./run.sh     # build fixtures, translate, link, run every check (about 20 s, at most two jobs)

## How it fits together

- `../linked`: PE parsing, function discovery, stack and flag proofs, data rules, code generation.
- `../vector`: SSE, AVX and FMA semantics. `../pilot`: integer semantics.
- `translate.py`: loads private instances of those modules and joins them on one register state and one memory model.
  The originals are not modified, on disk or for other importers. If their generated-code layout changes, loading
  fails with an error instead of guessing.

## API

```python
import sys; sys.path.insert(0, "static-recomp/integrated")
import translate as tr

image = tr.PEImage("x.dll")                                  # PEError if unusable
tr.check(image, exports=["fx_step"])                         # [] or a list of issues (code, rva, detail)
tr.check_ranges(image, [(0x1000, 0x1040)])                   # per-range reports; bad ranges are reported, not raised
result = tr.translate(image, exports=["fx_step"])            # or ranges=[...]; LiftError lists every problem
result.write("out.c")                                        # out.c, out.h, out.json
tr.build("x.dll", ["harness.c"], "out/app", exports=["fx_step"])   # native arm64 executable
```

    python3 translate.py x.dll --check
    python3 translate.py x.dll --build out/app harness.c

Each entry point is `void translated_<name>(IntegratedCall *call)`, declared in the generated header:

```c
IntegratedCall c = {0};
float v[8] = {1, 2, 3, 4, 5, 6, 7, 8};
c.buffer = v; c.buffer_size = sizeof v;       /* copied in, and back out on return */
c.arg[0] = INTEGRATED_BUFFER;                 /* pointer argument */
c.arg[1] = 8;                                 /* integer argument; a float in position n < 4 goes in ymm[n][0] */
translated_fx_fold(&c);                       /* result in c.ymm0[0], or c.rax for integers */
```

## Checked on every translated call

- `rbx rbp rsi rdi r12-r15` and the low halves of `xmm6-xmm15` are preserved.
- Return addresses are intact, and nothing outside the caller's buffer, home space and stack arguments was written.
- Registers and vector lanes that Win64 leaves undefined start as junk, so code relying on them shows up.
- Loads and stores are bounds-checked; misaligned `movaps`-style accesses trap as on x86.

Stack alignment, shadow space, balanced returns and data targets are proven before translation.

## Results (Apple M5, 2026-12-26)

`fx_step` is the connected graph: 11 functions and 259 instructions in the GCC SSE build. Each DLL is translated whole.

| Build | Functions | Instructions (SIMD) | Differential checks passed |
|---|---|---|---|
| GCC, SSE | 17 | 393 (171) | 700,005 of 700,005 |
| GCC, AVX + FMA | 17 | 373 (148) | 700,005 of 700,005 |
| Clang, SSE | 18 | 564 (242) | 740,005 of 740,005 |
| Clang, AVX + FMA | 18 | 455 (183) | 740,005 of 740,005 |

- Every build passes the same checks again with ASan and UBSan. Inputs include zeros, denormals, infinities and NaNs.
- Results must match bit for bit, except that a NaN only has to match a NaN (about 140,000 values per run).
- 50 of 50 refusal, API and ABI checks pass. Two edited DLLs that fail to restore `xmm6` and `rbx` are caught.
- 1,500 corrupted files: 1,020 refused, 480 translated, no crash. A sample of 24 translations is still valid C.
- A deliberately wrong reference (no FMA against the FMA build) makes the harness fail, as it should.

## Limits

- **SIMD is float32 only.** Refused: double precision, integer SIMD, integer/float conversion, `movsd`/`movlps`,
  `extractps`/`insertps`, `rcpps`/`rsqrtps`, streaming stores, MXCSR access, AVX2 integer, AVX-512. Compilers use these
  in ordinary code, so the fixture is written in float32 and built with `-mno-sse2` (SSE) and without Clang's SLP
  vectorizer. Expect real code to be refused often until the vector library covers them.
- 56 of the 199 accepted SIMD opcode names occur in these tests; `build/*.json` lists them. No 256-bit math does; the
  rest rely on the tests in `../vector`.
- NaN sign and payload follow ARM. Code that inspects NaN bits, for example with `movmskps`, can differ from x86.
- Rounding is to nearest with denormals kept. Floating-point exceptions and flags are not modelled.
- Also refused: imports, indirect calls and jumps, jump tables, writable globals, atomics, string instructions,
  `alloca`, exception handlers, and more than 8 arguments.
- Pointer arguments must point into one buffer of up to 4,096 bytes. The guest stack is 64 KiB.
- The reference is the same source compiled for arm64. The x86-64 builds were not run.
