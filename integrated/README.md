# Integrated Win64 PE to Apple Silicon: calls, data, branches, float32 and integer SIMD in one program

Translates functions from a linked x86-64 PE to C11 with NEON and links them into a native arm64 executable. One call
graph may mix internal calls, tail calls, recursion, conditional branches, integer code, read-only data, scalar or
vector float32 math, integer SIMD and int/float conversion. Ordinary GCC and Clang `-O2` output of the fixtures works,
with the compiler choosing what to vectorize. Everything is found from the file; no addresses are typed in and no placeholder functions are
generated. The input is parsed, never run.

    ./run.sh            # build fixtures, translate, link, run every check (under two minutes, at most two jobs)
    ./run.sh builds     # or one part: builds, refusal (needs builds first), opcodes

## How it fits together

- `../linked`: PE parsing, function discovery, stack and flag proofs, data rules, code generation.
- `../vector`: float32 SSE, AVX and FMA semantics. `../pilot`: integer semantics.
- `simd.py`: integer SIMD, 64-bit lane moves, shuffles, and int/float conversion, for 128 and 256 bits.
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

Whole DLLs are translated and compared with the same source compiled for arm64. Every build passes, and passes again
under ASan and UBSan. Results must match bit for bit, except that a NaN only has to match a NaN.

| Build | Functions | Instructions (SIMD) | Checks passed |
|---|---|---|---|
| `mixed.c`, GCC `-O2` | 14 | 495 (303) | 350,000 of 350,000 |
| `mixed.c`, GCC `-O2`, AVX2 | 14 | 422 (249) | 350,000 of 350,000 |
| `mixed.c`, Clang `-O2` | 14 | 1,160 (769) | 350,000 of 350,000 |
| `mixed.c`, Clang `-O2`, AVX2 | 14 | 811 (422) | 350,000 of 350,000 |
| `fixture.c`, GCC, 4 builds | 17 | 373 to 393 | 700,005 of 700,005 each |
| `fixture.c`, Clang, 4 builds | 18 | 455 to 564 | 740,005 of 740,005 each |

- `mixed.c` is plain C without intrinsics: audio-like frames (int16 to float to int16), histogram, integer arrays, scalar
  conversions, small structs, matrix product. In the AVX2 builds `mx_frame` and what it calls do 256-bit float multiply,
  int-to-float conversion and integer add and multiply.
- The four `fixture.c` builds of the float32 milestone (`-mno-sse2`, no Clang vectorizer) are kept; four use normal flags.
- 109 of 109 refusal, API and ABI checks pass. 2,000 corrupted files: 1,352 refused, 648 translated, no crash.

**Flags still needed.** `-ffreestanding -fno-stack-protector -fno-math-errno` for all builds, because imports such as
`memcpy` and `sqrtf` are not supported. With `-mfma`, `-ffp-contract=off`, or the compiler fuses operations that the arm64
reference does not; that is a limit of the comparison, not of the translator. `fixture.c` needs `-fno-strict-aliasing`.

## Which instructions are tested

Every accepted SIMD opcode name (480) is run on its own by `test_opcodes.py`: 3,500 forms (register, memory, overlapping
operands, 128 and 256 bits, chosen immediates) with 1,000 inputs each, 3,500,000 of 3,500,000 correct. The reference is the
same machine code in an x86_64 program under Rosetta. Not every immediate value is tried. A smaller set (717 forms, every
opcode name) also runs under ASan and UBSan.

Rosetta departs from Intel's manual in two places, where the translator follows the manual and the test does too:
`vpsllvq`/`vpsrlvq` with a count of 2^32 or more, and the PF and SF flags after `ptest`. No Intel or AMD CPU was used.

120 names also occur in the compiled fixtures. Those from `simd.py` (many also as `v...`) are:

- Conversion: `cvtsi2ss cvttss2si cvtdq2ps cvttps2dq`
- Moves: `movq movsd movlps`, `vextracti128 vinsertps vpbroadcastd vpermq`
- Arithmetic and logic: `paddd psubd pmuludq vpmulld vpminsd vpmaxsd pand pandn por pxor pcmpeqd pcmpgtd`
- Shifts and shuffles: `pslld psrld psrad psraw psrldq pshufd pshuflw pshufhw vpshufb punpckldq punpcklwd punpckhwd
  vpmovsxwd`

The rest is tested only opcode by opcode. The full list is `translate.VECTOR_MNEMONICS`.

## Limits

- **Refused as `unsupported_precision`,** with the reason: double precision and every conversion to or from it, half
  precision, x87, MXCSR access, approximate `rcp`/`rsqrt`, AVX-512. Any use of `double` in a function is enough.
- Also refused: MMX registers, streaming stores, string instructions, atomics, imports, indirect calls and jumps, jump
  tables, writable globals, `alloca`, exception handlers, and more than 8 arguments.
- Rounding is always to nearest-even with denormals kept, the Win64 default. Floating-point exceptions are not modelled.
- Float-to-int of NaN or an out-of-range value gives 0x80000000 (or the 64-bit equivalent), as on x86.
- NaN sign and payload of arithmetic results follow ARM. Code that inspects those bits can differ from x86.
- Pointer arguments must point into one buffer of up to 4,096 bytes. The guest stack is 64 KiB.
- The fixture DLLs themselves were not run on x86; their reference is the same source compiled for arm64.

`previous/2026-12-26-float32/` holds the files as they were before integer SIMD and conversions were added.
