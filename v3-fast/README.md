# v3-fast: memory checks compiled into registry-v3's translated code

`../fast-runtime` ported to `../registry-v3`, opt-in. Original fixtures only; the siblings are only read.

**State (2026-12-27):** the full suite ran with 231 passed and 1 failed: the probe did not notice that the guard for `_tls_index` was removed.
That was a gap in the probe, `v3_fast.py` was right and is unchanged. After the repair `static`, `probe` and `weak` ran again: 105 passed, 0 failed.
`timing` and `metal` were not repeated, as nothing they use has changed.

```
./run.sh --static   # about a second: generated text and syntax, no program is built or run
./run.sh            # everything: one process after another, nice 15, temporary folder, removed on exit, Ctrl-C and TERM
./run.sh timing     # some parts: static probe weak timing metal
```

```python
import v3_fast
prog = v3_fast.Program("x.exe", dynamic_calls=True, fast=True)      # otherwise used like registry_v3.Program
prog = v3_fast.Program("x.exe", dynamic_calls=True)                 # default: exactly registry_v3.Program
```

## What is inline
* **Stack:** as before. **Heap:** the allocator's shadow bytes, so the access must lie inside one live block, to the byte.
* **Image data:** a table with one entry per 4096 bytes says which bytes may be read or written directly. It is updated when a page is first written.
* **Everything else goes to registry-v3's own functions,** which decide and report as before: invalid accesses, page and section borders, bytes
  the file does not contain.
* After a host call the untouched stack is compared in blocks, not byte by byte (normal entries; wide entries keep the byte loop).

## TLS
* The TLS block, the TLS array and the TEB are never accessed inline. Their bounds and read-only rules stay in one place.
* The loader sets `_tls_index` to 0, but the file may hold another value. The table ends before it until the page has its own copy. This is new
  compared with `../fast-runtime`, which would have shown the value in the file.
* Entries before `x64tls_attach_process` and after detach stop as before. Skipped callbacks still give no program.

## Refused with `fast=True`
`trap_insns`, `allow_eh_no_unwind`, `noop_hints`, `chained_unwind=False`, `optimize=False`, `enable_tls=False`, `allow_callbacks_deferred`, another
`backend`, ISA layers. Some of these may well work; they were not reviewed. It also refuses if one of the 17 reviewed source files has changed
(`REVIEWED`), because a new check there would not reach the inline path by itself. `fast=False` is not affected.

Fast and normal objects have different tags and do not link with each other. The manifest of a fast program has a `v3_fast` entry.

## Tests
| Part | Result | |
|---|---|---|
| `static` | 70 passed | on small images made in Python, with and without TLS, callbacks and dynamic calls: default equals registry-v3 byte for byte (tag, header, runtime, units); fast has the same function code, and the shared C loses only the two access functions and the byte loop; refusals; syntax of all C |
| `probe` | 12 passed | the same accesses through both translations: value, stop and message, at every offset around sections, pages, heap blocks, TLS block, TEB and `_tls_index`; callbacks, reset, freed instances; once with ASan + UBSan |
| `weak` | 23 passed | ten weakened checks must be noticed. The two for `_tls_index` also by name: the TLS callback and direct reads must see 0, in both translations |
| `timing` | in the full run | CPU time per frame for arm64, registry-v3 and inline, in one process and changing order, all output compared, three builds |
| `metal` | in the full run | the checks of `../v3-metal` with its unchanged offscreen host: 240 frames, damage tests, one ASan + UBSan build, the same pixels as a registry-v3 build |

The probe image keeps its TLS index in the middle of a page without pointers. With relocated pointers on the page (strict mode divides the data
there) the table covers only the largest piece; the index was in a small one, always took the slow way, and its guard was never needed. The
test now checks this layout before it relies on it.

## Limits
* Frame loop and Metal results are conditional (`dynamic_calls=True`), as in `../v3-metal`.
* TLS accesses get no faster, probably slightly slower: they take one more call.
* The table needs 32 bytes per 4096 bytes of image and instance. Above 256 MB it is not made and image data takes the old way.
* One thread per instance at a time.
