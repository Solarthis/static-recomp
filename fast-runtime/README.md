# fast-runtime: memory checks compiled into the translated code

An opt-in layer on `../registry/registry.py`. On the frame loop of `../frame-runtime`, translated code runs about 4.8 times faster, with the
same results and the same refusals.

    ./run.sh                              # all tests, about three minutes: silent, nice 15, at most two jobs
    ./run.sh timing                       # only the paired timing; parts: probe fixtures frame timing options
    python3 -B fast.py x.exe --dynamic-calls --entry start --prefix tr_ --build out/app harness.c

```python
prog = fast.Program("x.exe", dynamic_calls=True)              # otherwise used like registry.Program; fast=False gives exactly that
```

## What was slow
CPU samples in the GCC O2 build with calls: 80% in the runtime functions for loads and stores, including the C library's memcpy they call,
10% in entering and leaving host calls, 10% in the translated functions. Only stack accesses were inline. Every other access was a
call that searched the image's data sections and copied a variable number of bytes.

## What changed
* **Heap:** the allocator's shadow bytes are tested inline: the access must lie inside one live block, to the byte.
* **Image data:** a table per instance has one entry per 4096 bytes with the range that may be read or written directly. It is filled from
  the same section data as before, and updated when a page is written for the first time.
* **Everything else goes to the old functions,** which decide and report as before: invalid accesses, accesses across two pages or
  sections, the first access of an instance, bytes the file does not contain.
* 16-byte loads and stores need one check instead of two. After a host call, the untouched stack is compared in blocks, not byte by byte.

The generated C per function is the same; only the shared header and the runtime differ. No fixture is known to `fast.py`.
Objects made with and without it have different symbol tags and do not link with each other.

## Timing (Apple M5, nice 15, this fixture only)
The three programs run the same 3000 frames in one process, in changing order, and all their output is compared. Microseconds per frame for
update, draw and copying the draw data out: median of 7 runs, smallest and largest run in brackets.

| | arm64 build | calls (before) | inline checks | faster by | 99% before | 99% now |
|---|---|---|---|---|---|---|
| GCC O2 | 2.7 | 114.7 (111.0 to 127.1) | 23.7 (23.6 to 23.8) | 4.77 (4.61 to 4.95) | 171.7 | 31.5 |
| Clang O2 | 2.7 | 104.0 (98.2 to 113.9) | 21.3 (21.3 to 21.6) | 4.75 (4.55 to 5.08) | 152.5 | 28.7 |
| GCC AVX2 | 2.7 | 118.4 (110.9 to 123.7) | 23.7 (23.6 to 24.2) | 4.84 (4.57 to 4.92) | 178.1 | 31.8 |

"Faster by" is the median of the ratio in each frame.

## Tested
* **probe:** 99,881 operations on each of four programs, compared with the version with calls: value, whether it stops, and the message.
  All sizes from 1 to 32 bytes at every offset around section ends, pages, relocated pointers, heap blocks and the stack; freed and moved
  blocks; reset and freed instances; the number of allocated pages. Eight deliberately weakened checks are all noticed.
* **fixtures:** the comparison and misuse tests of `../heap` and `../registry` on programs made with inline checks: 19 builds, same counts.
* **frame:** the tests of `../frame-runtime` with its unchanged host: 240 frames, state, draw data, rejections and pixels. The pixels
  equal those of a build with calls.
* ASan/UBSan builds are part of all three. **options:** `fast=False` gives the same header, runtime and units as registry.py.

## Limits
* Still about 8 to 9 times slower than the arm64 build here. What remains is mostly inside the translated functions; it was not split further.
* One small program. Programs that rarely leave the stack gain less, and nothing is claimed about other programs.
* The translated functions are 2.8 times larger (226 instead of 80 KB here).
* The table needs 32 bytes per 4096 bytes of image, per instance. Above 256 MB of image it is not made; image data then takes the old way.
* Tried without gain: link-time optimization, -O3, a CPU-specific build. Not used.
* The rare paths use clang's `preserve_most`. `preserve_all` was a little faster, but Apple clang 21 stores the return address below the
  stack pointer there; a build with link-time optimization crashed. A test checks the compiled code for this.
* The limits of `../registry`, `../heap`, `../imports` and `../modules` apply. One thread per instance at a time.

`profile.c` and `profile.py` take the CPU samples: link `profile.c`, set `FAST_PROFILE=file`, then `profile.py PROGRAM file`.
