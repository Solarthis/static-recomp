# Combined Win64 PE → Apple Silicon Translator (`static-recomp/combined/`)

Brings together `../integrated` (calls, tail calls, conditional branches,
float32 + integer SIMD, Win64 ABI checks, alignment traps) and
`../mutable-view` (SHA-256-verified read-only `.rdata` PE view + isolated
per-instance sparse lazy-page `.data`/`.bss`) inside `static-recomp/combined/`.
Zero sibling files modified; zero stubs generated; all safety limits preserved.

## Reproduce

```bash
nice ./static-recomp/combined/run.sh
```

## API (Coverage Remeasurement & Native Builds)

```python
import sys
sys.path.insert(0, "static-recomp/combined")
import combine as cb

img    = cb.PEImage("x.dll")
issues = cb.check(img, exports=["f"])                 # [] means translate() succeeds
reps   = cb.check_ranges(img, [(0x1000, 0x1040)])     # per-range RangeReport list
res    = cb.translate(img, exports=["f"])             # Result(.c_source, .h_source, .manifest)
res.write("out/lifted.c")                             # writes .c, .h, .json
cb.build("x.dll", ["harness.c"], "out/app", exports=["f"])
```

CLI:

```text
python3 static-recomp/combined/combine.py x.dll --check [--exports a,b]
python3 static-recomp/combined/combine.py x.dll --output out.c [--exports a,b] [--prefix cb_] [--baseline]
python3 static-recomp/combined/combine.py x.dll --build out/app harness.c [--exports a,b] [--prefix cb_]
```

Generated C API (no global or TLS mutable state):

```c
int    <prefix>instance_init(X64MutInstance *inst, const uint8_t *pe, size_t sz, char *err, size_t cap);
int    <prefix>instance_init_file(X64MutInstance *inst, const char *path, char *err, size_t cap);
int    <prefix>instance_reset(X64MutInstance *inst);
void   <prefix>instance_free(X64MutInstance *inst);
size_t <prefix>instance_allocated_bytes(const X64MutInstance *inst);
size_t <prefix>instance_allocated_pages(const X64MutInstance *inst);
size_t <prefix>instance_virtual_bytes(const X64MutInstance *inst);
void   <prefix><export>(X64MutInstance *inst, IntegratedCall *call);
```

## Safety Limits (Preserved)

- `MAX_MUTABLE_BYTES = 16 MiB` (`4,096 x 4 KiB` lazy pages per instance)
- `MAX_MUTABLE_VIRTUAL_BYTES = 512 MiB` bounded sparse virtual span
- `BUFFER_SIZE = 4,096 B` caller buffer (`INTEGRATED_BUFFER`)
- `STACK_SIZE = 64 KiB` per-instance guest stack
- Zero embedded PE payload bytes (`embedded_data_bytes = 0`); read-only PE view
  re-verified via `CC_SHA256` on init; `DIR_BASERELOC` slots and loader-managed
  (`img.protected`) slots excluded.

## Results (Apple M5)

- **Fixture (`build/fixture_combined.dll`)**: `13` functions, `96` instructions
  (`29` SIMD), `embedded=0B`, `.rdata=224B`, sparse `.data/.bss=64,787,904 B`
  virtual (`120 B` file-backed prefix + `64,787,864 B` zero-fill tail).
- **Differential & isolation tests (`./build/harness`)**: `104 / 104` passed
  (`0` failed) — `0` pages on reads, `2` pages (`8 KiB`) on cross-page 16-byte
  SIMD writes, repeated calls + tail call + `.rdata` + `.data` + far `.bss` +
  caller buffer, two independent instances, `reset()`, and exact `4,096`-page
  budget pass.
- **Negative & verification tests (`test_combined.py`)**: `20 / 20` passed
  (`0` failed) — original DLL SHA-256 unchanged, traps (NULL, `.rdata` write,
  OOB `.bss` read, `4,097`th-page budget trap, post-free call), `bad_combined.dll`
  rejections (`loader_reloc`, `indirect_branch` import & indirect call,
  `data_write`, `unsupported_precision` on `rsqrtps`/`addpd`), and
  `check_ranges()` smoke.

## Limits

- Inherits `integrated/` SIMD limits (float32 + int SIMD subset; no float64,
  `rcp*`/`rsqrt*`, AVX-512, MXCSR changes, NaN payload matches ARM) and
  `mutable-view/` limits (`DIR_BASERELOC` pointers rejected, slice-level bounds,
  ~`128 KiB` NULL page directory per `64 MiB` slice, macOS `CC_SHA256` + `mmap`,
  native ARM64 reference only).
