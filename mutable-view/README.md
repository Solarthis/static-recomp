# Per-Instance Mutable `.data` / `.bss` Model (`static-recomp/mutable-view/`)

Lives solely inside `static-recomp/mutable-view/`. Imports
`static-recomp/linked/` read-only (no sibling edits) and adds an **isolated,
caller-owned per-instance memory model** for writable PE `.data` (file-backed
initialized bytes) and `.bss` (zero-initialized bytes), while keeping `.rdata`
reads served from a validated read-only PE backing view (zero embedded payload).

## Reproduce

```bash
nice ./static-recomp/mutable-view/run.sh
```

## API

### CLI

```text
python3 static-recomp/mutable-view/mutable_view.py --input <x.dll> --output <out.c> [--exports a,b] [--prefix mv_] [--baseline]
python3 static-recomp/mutable-view/mutable_view.py --input <x.dll> --check START-END
```

### Python API (`mutable_view.py`, `MUTABLE_API_VERSION = "1.1"`)

```python
import sys
sys.path.insert(0, "static-recomp/mutable-view")
from mutable_view import MutableAnalyzer, lift_mutable_view

res = lift_mutable_view("fixture_mut.dll", exports=["mv_step", "mv_run_batch"], prefix="mvl_")
```

### Generated C API

```c
typedef struct X64MutInstance { uint8_t _opaque[320]; } X64MutInstance;

int    <prefix>instance_init(X64MutInstance *inst, const uint8_t *pe_bytes, size_t pe_size,
                             char *errbuf, size_t errcap);
int    <prefix>instance_init_file(X64MutInstance *inst, const char *path,
                                  char *errbuf, size_t errcap);  /* mmap(PROT_READ, MAP_PRIVATE) */
int    <prefix>instance_reset(X64MutInstance *inst);             /* O(allocated pages); no full memset */
void   <prefix>instance_free(X64MutInstance *inst);
size_t <prefix>instance_allocated_bytes(const X64MutInstance *inst);
size_t <prefix>instance_allocated_pages(const X64MutInstance *inst);
size_t <prefix>instance_virtual_bytes(const X64MutInstance *inst);

uint64_t <prefix><export>(X64MutInstance *inst, uint64_t a0, ..., uint64_t a7);
```

- **Zero global or TLS mutable state**: `inst` is stored on `X64State` and
  propagated through every internal call, tail call, and recursion (including
  in optimized mode). Two `X64MutInstance` objects are completely independent.
- **Protection rules**:
  - `.data` / `.bss`: readable + writable, non-executable, non-discardable,
    minus `img.protected` (IAT/import/delay/loadcfg) and minus 8-byte
    base-relocation slots (`_carve_reloc_holes`).
  - `.rdata`: strictly read-only via `inst->ro_bytes` (validated by size +
    SHA-256 via CommonCrypto `CC_SHA256`). Any store targeting `.rdata` traps.
  - Stack: per-instance 64 KiB buffer; OOB/cross-slice reads and writes,
    NULL/freed instances, and unmapped accesses trap and abort.
- **Rejections at probe/lift time**: `loader_data` (loader-managed slots),
  `loader_reloc` (base-relocated pointers in `.data`), `data_write` (direct
  writes into `.rdata`), `indirect_branch` (imports/indirect calls),
  `unsupported_section` (RWX/discardable), and `unsupported` (SSE/AVX/etc.).

## Verification Results (Apple M5)

- **Sparse lazy-page mutable model (`4 KiB` pages)**:
  - `MAX_MUTABLE_BYTES = 16 MiB` (`4,096` pages) stays the hard per-instance
    allocated data-page budget (not raised or removed).
  - Separate bounded virtual span: `MAX_MUTABLE_VIRTUAL_BYTES = 512 MiB`.
  - **Reads never allocate pages**: unallocated bytes return `ro_bytes[raw_off + o]`
    for `o < raw_size` and `0` past `raw_size`.
  - **Writes lazily materialize pages**: allocates one zeroed 4 KiB page (traps
    if exceeding 16 MiB budget), copies any overlapping file-backed prefix from
    the validated PE view, and records `(slice, page)` in a dirty list so
    `reset()` / `free()` run in O(allocated pages) with zero full-size `memset`.
  - Cross-page-boundary reads/writes chunk cleanly at 4 KiB boundaries.
- **Fixture (`build/fixture_mut.dll`)**: `14` functions, `96` instructions,
  `embedded_data_bytes = 0`, `.rdata = 128 B`, `.data = 32 B`, `.bss = 96 B`.
- **Large-BSS fixture (`build/fixture_large_bss.dll`)**: `5` functions, `40`
  instructions, `mut = 64,788,000 B` virtual (`120 B` file-backed prefix +
  `64,787,864 B` zero-fill tail). Untouched & read-only instances allocate `0`
  pages; cross-page 8-byte write allocates `2` pages (`8 KiB`); `4,096` pages
  (`16 MiB`) succeeds; `4,097`th page traps.
- **Differential & isolation harness (`./build/harness`)**: `142 / 142` passed (`0` failed).
- **Sparse large-BSS harness (`./build/harness_sparse`)**: `24 / 24` passed (`0` failed).
- **Negative & verification tests (`test_mutable_view.py`)**: `29 / 29` passed
  (`0` failed) incl. exact `120 B` prefix + `64,787,984 B` mixed slice check,
  16 MiB page-budget trap, large-BSS OOB read/write traps, and all prior checks.

## Limits

- **Flat page directory overhead**: a `64 MiB` slice uses ~`128 KiB` of `NULL`
  pointers (`ceil(vsize/4096) * 8`), separate from the 16 MiB data-page budget.
- **Base-relocated pointers in `.data`**: slots with `DIR_BASERELOC` entries
  are carved out and rejected (`loader_reloc`).
- **No dynamic CRT / TLS / imports / atomics / SSE**: inherits `linked/`'s
  integer-only x86-64 subset, 64 KiB guest stack, up to 8 args, and no host
  pointer arguments.
- **Slice-level bounds**: checks enforce slice bounds (minus loader/reloc holes),
  not intra-section C symbol bounds.
- **Platform**: macOS CommonCrypto `CC_SHA256` + `mmap(PROT_READ)` (`<4 GiB` PEs).
  `MAX_MUTABLE_BYTES = 16 MiB` data-page budget, `MAX_MUTABLE_VIRTUAL_BYTES = 512 MiB`.
- **Verification scope**: native ARM64 (M5) reference only.
