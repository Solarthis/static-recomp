# x86-64 SSE / AVX / FMA Float32 → Apple Silicon NEON Static Lifter

Lives solely inside `static-recomp/vector/`. Addresses the `simd_sse_avx` blocker
reported by `static-recomp/pilot` and `static-recomp/coverage` without modifying
any sibling directory, installed app, or game binary.

## What It Does

1. Decodes real x86-64 machine code (Win64 COFF `.obj` files or raw bytes) with
   **Capstone 5.0.7** (`CS_ARCH_X86`, `CS_MODE_64`, Intel syntax, detail mode)
   requiring exact byte-by-byte coverage and zero hardcoded addresses.
2. Reuses `static-recomp/pilot/lift_x86_64.py` for integer GPR/control-flow
   instructions and exception classes.
3. Resolves **only** validated `IMAGE_REL_AMD64_REL32` relocations:
   - Direct internal `call` / tail-call `jmp` within the closure
   - RIP-relative reads targeting read-only `.rdata` / `.rdata$*` sections
     (bounds-checked; writable `.data`/`.bss` and external targets fail closed)
4. Emits self-contained **C11 + Apple Silicon NEON (`<arm_neon.h>`)** with
   explicit `X64VecState` (`16 x YMM` as `{ float32x4_t lo, hi }`, `16 x GPR`,
   `RFLAGS`, 64 KiB stack, embedded `.rdata` pool, and up to 8 bounds-checked
   host memory regions).
5. Fails closed (`exit 1`, zero output written) on unsupported instructions,
   double-precision `*pd`, approximate `rcp*`/`rsqrt*`, EVEX/`zmm`/`k`, x87,
   `lock`/`rep`/`repne`, segment overrides (`fs:`/`gs:`), indirect branches,
   unresolved external calls, writable `.data` RIP-relative loads, non-`REL32`
   relocations, and invalid/truncated bytes.

## Reproduce

```bash
./static-recomp/vector/run_vector.sh
```

## Callable Interface (CLI, Python API, & C ABI for Win64 PE Integration)

### CLI

```text
python3 static-recomp/vector/lift_vector.py --input <win64.obj> --output <out.c> [--header <out.h>] [--manifest <out.json>] [--functions a,b] [--prefix v64l_] [--json]
python3 static-recomp/vector/lift_vector.py --raw-hex "<bytes>" --name <fn> --output <out.c> [--header <out.h>] [--manifest <out.json>] [--prefix v64l_] [--json]
python3 static-recomp/vector/lift_vector.py --probe --input <win64.obj> [--functions a,b] [--json]
python3 static-recomp/vector/lift_vector.py --probe --raw-hex "<bytes>" --name <fn> [--json]
python3 static-recomp/vector/lift_vector.py --list-supported [--json]
```

### Python API (`lift_vector.py`, `VECTOR_API_VERSION = "1.0"`)

```python
import sys
sys.path.insert(0, "static-recomp/vector")
import lift_vector as lv

obj = lv.parse_coff_object("path/to/win64.obj")           # -> CoffObject (code + .rdata)
reports = lv.probe_coff("path/to/win64.obj")              # -> list[ProbeReport]
res = lv.lift_coff_vector("path/to/win64.obj", prefix="v64l_", header_name="lifted_vec.h")
fn_res = lv.lift_bytes(code_bytes, "my_vec_fn", base_address=0, prefix="v64l_")
lv.SUPPORTED_VECTOR_MNEMONICS                             # frozenset[str] (199 names incl. cmp aliases)
```

### Generated C ABI (Win64 PE Test Integration)

Each lifted TU header (safe to include multiple generated headers in one C file)
exports:

```c
void x64v_init(X64VecState *st);
void x64v_add_region(X64VecState *st, uint64_t base_va, void *ptr, uint64_t size, int writable);
void <prefix><sanitized_name>_body(X64VecState *st);
void <prefix><sanitized_name>_call(X64VecState *st);  /* pushes sentinel return address & calls _body */
```

- **Register args (`__vectorcall` / Win64)**: integer args in `rcx, rdx, r8, r9`,
  float/SIMD args in `st->ymm[0..3]`, return in `st->rax` or `st->ymm[0]`.
- **Pointer args (standard Win64 cdecl)**: map caller host buffers with
  `x64v_add_region(&st, synthetic_va, host_ptr, byte_size, writable)` (never
  overlapping `[0, 0x10000)` stack or `[<PFX>_RODATA_VA_BASE, +<PFX>_RODATA_BYTE_SIZE)`
  `.rdata`), then place `synthetic_va` in `rcx/rdx/r8/r9`.
- **Runtime traps**: unmapped/out-of-bounds read or write, write to `.rdata` or
  read-only region, unexpected return target, or falling off end without `ret`
  prints a diagnostic to `stderr` and calls `abort()`.

## Supported SIMD Float32 Subset (199 Mnemonic Names incl. `cmp*` Aliases)

- **Moves / broadcasts / lane ops**: `movaps`, `movups`, `movdqa`, `movdqu`,
  `movss`, `movhlps`, `movlhps`, `movsldup`, `movshdup`, `unpcklps`, `unpckhps`,
  `movd`, `movmskps` (SSE + VEX `v*` 128/256-bit), `vbroadcastss`,
  `vbroadcastf128`, `vpermilps` (imm8 & var), `vinsertf128`, `vextractf128`,
  `vperm2f128`, `vzeroupper`
- **Arithmetic**: `addps`, `subps`, `mulps`, `divps`, `minps`, `maxps`,
  `sqrtps`, `haddps`, `hsubps`, `dpps`, scalar `*ss` (SSE + VEX `v*` 128/256)
- **FMA3 (single-rounded IEEE-754)**: `vfmadd/vfmsub/vfnmadd/vfnmsub`
  `132/213/231` (`ps` 128/256 & `ss`), plus `vfmaddsub/vfmsubadd` `132/213/231ps`
- **Bitwise / shuffles / blends**: `xorps`, `andps`, `andnps`, `orps`, `shufps`,
  `blendps`, `blendvps` (handles Capstone's implicit `xmm0` 2-op SSE form)
- **Comparisons**: `ucomiss`/`vucomiss`/`comiss`/`vcomiss`, `cmpps`/`cmpss`
  (8 predicates), `vcmpps`/`vcmpss` (all 32 predicates incl. Capstone aliases)

## Known Limits (Precision, Upper Lanes, NaNs, MXCSR)

- **Default QNaN bit pattern**: ARM64 produces positive QNaN `0x7FC00000` for
  invalid operations (`sqrt(-4)`, `0/0`, `inf - inf`), while x86 produces
  negative indefinite QNaN `0xFFC00000`. The differential harness explicitly
  logs this limit.
- **NaN payload propagation & signaling**: `cmpps`/`vcmpps` ignore the Q vs S
  MXCSR `#IE` exception bit (`pred & 15`). FMA NaN payload selection follows
  ARM64 NEON rules rather than x86 source-order rules when multiple NaNs are
  present.
- **`minps`/`maxps` exactness**: NEON `vminq_f32`/`vmaxq_f32` propagate NaNs, so
  this lifter intentionally emits `vbslq_f32(vcltq_f32(a,b), a, b)` /
  `vcgtq_f32` to match exact x86 semantics (returns the second operand `b` on
  NaN or `±0.0` equality).
- **FMA rounding**: FMA3 lowers to `vfmaq_f32`/`vfmsq_f32`/`fmaf` (single
  rounding). Test harnesses must compile reference non-fused expressions with
  `-ffp-contract=off` (5,023 FMA-vs-nonfused rounding diffs observed in our run).
- **Upper lanes (bits 128..255)**: Legacy SSE preserves `ymm[dst].hi`; VEX
  128-bit zeroes `ymm[dst].hi`; VEX 256-bit computes both halves; `vzeroupper`
  zeroes `ymm[0..15].hi`. All four behaviors are verified.
- **MXCSR / FPCR**: assumes default IEEE-754 round-to-nearest-even with
  gradual underflow (subnormals preserved). Dynamic `ldmxcsr`/`stmxcsr` FTZ/DAZ
  modes are not modeled.
- **Coverage note**: `fixtures_vec.obj` and `fixtures_sse.obj` exercise 31 + 11
  distinct opcodes emitted by Apple Clang 21 (`-target x86_64-pc-windows-msvc`).
  `test_negative.py` additionally compiles and differentially executes all 16
  canonical `jcc`/`setcc`/`cmovcc` predicates (incl. `jns`, `js`, `je`, `setns`,
  `cmovns`, 32-bit `cmovcc` zero-extension), `vucomiss` (ordered & NaN), and
  mixed Win64 COFF vector+conditional functions (`vec_mix_cond`,
  `vec_ucomiss_branch`). Remaining unexercised lane/conversion forms
  (`vinsertf128`, `vextractf128`, `vpermilps`, `movd`, `movhlps`, `movlhps`,
  `hsubps`, etc.) should be tested specifically when hit in PE slices.
- **Shared scalar helpers & probe guard**: scalar ALU/flag/`div`/`idiv` and all
  16 `x64_cond_*` helpers are extracted directly from
  `pilot._runtime_preamble()` (fixing prior missing `x64_cond_*`/`x64_adc`/
  `x64_sbb` and `x64_add`/`x64_sub` signature mismatches). Both `probe_bytes`
  and lifting validate every emitted `x64_*`/`x64v_*` call against the runtime
  preamble so missing helpers fail closed at probe time.
- **Verification scope**: references are compiled directly for native ARM64
  (M5) with `-ffp-contract=off`, not executed on physical x86-64 hardware.

## Latest Results (`./run_vector.sh`)

- **Lifted (Win64 COFF AVX/FMA)**: 16 functions, 88 instructions, 415 bytes,
  80 B validated `.rdata`, 31 distinct opcodes
- **Lifted (Win64 COFF legacy SSE4.1)**: 4 functions, 20 instructions, 64 bytes,
  11 distinct opcodes
- **Differential tests**: `391,013 / 391,013` passed (`0` failed; 5,023 observed
  FMA-vs-nonfused diffs; `sqrt(-4)` ARM64 QNaN `0x7fc00000` vs x86 `0xFFC00000`
  logged)
- **Negative, fail-closed, `vzeroupper`, all-32 `vcmpps`, all-16 cond/`vucomiss`,
  mixed COFF, & runtime trap tests**: `44 / 44` passed (`0` failed)
