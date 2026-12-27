# Read-Only PE Backing View Adapter for `static-recomp/linked/`

Lives solely inside `static-recomp/region-view/`. Imports
`static-recomp/linked/` as an unmodified library (`linked.MAX_DATA_BYTES` stays
`8 MiB = 8,388,608 B`) and provides an alternate emitter/adapter that resolves
checked immutable reads against a **validated, caller-provided read-only view
of the original PE** instead of embedding multi-MiB `.rdata` arrays into C.

## Reproduce

```bash
nice ./static-recomp/region-view/run.sh
```

## API

### CLI

```text
python3 static-recomp/region-view/region_view.py --input <x.dll> --output <out.c> [--exports a,b] [--prefix rv_] [--baseline]
```

Writes `<out.c>`, `<out.h>`, and `<out.json>` (manifest recording `pe_file_size`,
`pe_sha256`, `embedded_data_bytes: 0`, and `immutable_slices`).

### Python API (`region_view.py`, `VIEW_API_VERSION = "1.0"`)

```python
import sys
sys.path.insert(0, "static-recomp/region-view")
from region_view import lift_linked_view

res = lift_linked_view("fixture_bigro.dll", exports=["rv_multi_probe"], prefix="rvl_")
```

Returns `linked.LinkedResult(c_source, h_source, manifest)`. Raises `PEError` on
unusable PEs and `linked.LinkedLiftError` on any code/data/address issue.

### Generated C API

```c
typedef struct X64PEView {
    const uint8_t *bytes;
    size_t size;
    int mapped;
    int validated;
} X64PEView;

int  <prefix>view_init(X64PEView *view, const uint8_t *pe_bytes, size_t pe_size,
                       char *errbuf, size_t errcap);
int  <prefix>view_init_file(X64PEView *view, const char *path,
                            char *errbuf, size_t errcap);   /* mmap(PROT_READ, MAP_PRIVATE) */
void <prefix>view_close(X64PEView *view);
void <prefix>bind_view(const X64PEView *view);   /* always re-verifies size + SHA-256 */
void <prefix>unbind_view(void);
uint64_t <prefix><export>(uint64_t a0, ..., uint64_t a7);
```

Error codes from `view_init*`: `-1` NULL/empty/open/mmap failure, `-2` file size
mismatch, `-3` SHA-256 mismatch, `-4` slice raw bounds exceed backing size.

- **Exact protection preservation**: reuses `linked.Analyzer` and
  `PEImage.immutable_regions()` (file-backed, read-only, initialized,
  non-executable, non-discardable, minus IAT / delay-import / CFG loader-patched
  slots). `x64_store_n` only permits the 64 KiB guest stack; writes to `.rdata`
  trap and abort.
- **Zero-fill tails**: for slices with `raw_size < vsize`, bytes past `raw_size`
  return `0` without reading past `raw_off + raw_size`.
- **Anti-forgery**: `bind_view` re-verifies size + SHA-256 via Apple
  CommonCrypto (`CC_SHA256`), defeating forged `X64PEView` structs with
  `validated = 1`. Subsequent function calls do zero hashing.

## Verification Results (Apple M5)

- **Fixture**: original Win64 DLL (`build/fixture_bigro.dll`, `8,920,229 B`)
  with deterministic `8.5 MiB` (`8,912,896 B`) `.rdata` table, `.pdata`,
  internal calls, tail call, and `.refptr` indirection.
- **Upstream cap check**: `linked.MAX_DATA_BYTES == 8,388,608` (untouched);
  `linked.lift_linked()` refuses `fixture_bigro.dll` with `data_limit`.
- **Generated C**: `8` functions, `103` instructions, **`embedded_data_bytes = 0`**,
  `immutable_virtual_bytes_total = 8,913,040 B`, generated `.c` size `45,546 B`
  (vs >25 MiB if embedded).
- **Differential tests (`./build/harness`)**: `21,593 / 21,593` passed (`0`
  failed) against native ARM64 compiled from `fixture_bigro.c` +
  `big_rodata_arm64.S`.
- **Negative & verification tests (`test_region_view.py`)**: `16 / 16` passed
  (`0` failed) covering upstream refusal, zero leaked payload bytes, zero-fill
  tail slice math, `NULL`/truncated/extended/1-bit-flip/missing-file rejections,
  unbound call trap, OOB past-end & before-start traps, write-to-`.rdata` trap,
  post-`unbind_view` trap, forged `X64PEView` trap, and bad PE rejection.

## Limits

- **Platform dependency**: uses macOS `<CommonCrypto/CommonDigest.h>`
  (`CC_SHA256`) and POSIX `mmap(PROT_READ, MAP_PRIVATE)`; non-macOS hosts need
  an alternate SHA-256 provider. Rejects PEs `>= 4 GiB` (`CC_LONG` limit).
- **Whole-file identity**: validates SHA-256 of the entire PE file (no partial
  per-section digest mode yet). Binding hashes the full PE once per
  `bind_view()` call per thread (`_Thread_local`).
- **Slice granularity**: bounds checks enforce immutable PE slice boundaries
  (minus loader-patched slots), matching `linked/`, not intra-section C symbol
  boundaries (e.g., `.refptr.k_big_rodata` adjacent to `k_big_rodata` in
  `.rdata` is readable).
- **TOCTOU on caller heap buffers**: prefer `view_init_file()` (`PROT_READ`
  mapping) over mutable heap buffers so bytes cannot change after `bind_view`.
- **Inherited `linked/` limits**: integer-only x86-64 subset (no SSE/AVX,
  imports, indirect calls, writable globals), 64 KiB guest stack, up to 8 args,
  no host-pointer arguments; native reference is compiled for ARM64.
