# heap: bounded guest heap for malloc, calloc, realloc and free

A layer on `../imports/imports.py`. The four C runtime functions become native link units like the other imports. Their memory is a
private range of guest addresses in each instance, reachable from every separately translated function.

    ./run.sh                                                      # all tests: silent, nice 15, at most two jobs, under a minute
    python3 -B heap.py x.exe --plan --entry start                 # units and refusals
    python3 -B heap.py x.exe --entry start --prefix tr_ --heap-size 16777216 --build out/app harness.c

```python
prog = heap.Program("x.exe", heap_size=64 << 20)                  # backend=".../vector_extra.py" etc. as in imports.Program
plan = prog.plan(["start"])
objs = prog.compile_each(plan.units.values(), "out/units", jobs=2)
prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"], prefix="tr_")
```
The host may call `tr_instance_heap_blocks`, `tr_instance_heap_bytes` (live blocks, requested bytes) and `tr_instance_heap_check`
(walks the whole heap, 0 = consistent). Objects built for another heap size do not link.

## Behaviour
* Known names: malloc, calloc, realloc, free of `api-ms-win-crt-heap-l1-1-0.dll`, `ucrtbase.dll`, `msvcrt.dll`.
* Guest addresses start at `0x100000000000`; the size is 64 KiB to 1 GiB in steps of 64 KiB, 64 MiB by default. The guest never sees a
  host address. The host memory is mapped at the first allocation; if that fails, malloc returns null.
* Results are aligned to 16 bytes. Each block needs 16 bytes more plus rounding to 16; the largest is `heap_size - 48`.
* Null is returned for sizes that do not fit, `count * size` overflow and exhaustion. A failed realloc leaves the old block unchanged.
* As in the Microsoft runtime, `realloc(p, 0)` frees and returns null, `malloc(0)` returns a distinct address, `free(NULL)` does nothing.
* Every load, store, memcpy-like import and atomic instruction must lie inside one live block, to the byte. Reading past the end, between
  blocks, in freed memory or after a reset stops the program, as does free/realloc of anything but the start of a live block.
* New memory holds 0xCD, never old contents. Freed neighbours merge at once, and freed places are used again.
* `instance_reset` and `instance_free` drop the whole heap. Instances use equal addresses but never share memory.
* The allocator's own records lie outside what the guest can reach, so guest code cannot damage them.

## Tested
Programs from GCC O1/O3 and Clang O2 against the same source built for arm64: a growing hash table, realloc arrays, matrices of row
pointers, text building, a recursive tree, 64 random blocks and `start`. The allocator is also checked against a model (addresses,
distance, contents, counters), at its exact limits, with 1 MiB, 4 MiB and 64 MiB heaps, unoptimized, with ASan/UBSan, and with two
instances in parallel threads. Backends: dispatch, `../vector-extra` (masked AVX2 and interlocked operations on heap memory) and
`../thread-local`. 59 kinds of misuse stop with a message in three builds, and with three atomic ones added in a fourth.

## Limits
* A stale pointer is only caught until its place is given out again; then it reaches the new block. The same holds for a pointer of
  another instance that happens to match a live block.
* Blocks are found first fit in size classes; a heavily fragmented heap can make malloc slow.
* No errno, _msize, _expand, _aligned_malloc, _recalloc, HeapAlloc, operator new or strdup: such imports are refused.
* One host thread per instance at a time. There is no locking.
* Addresses differ from Windows, so programs whose results depend on pointer values, or on how much memory is left, differ too.
* Memory freed by the guest goes back to the system only at reset or free of the instance.
* MSVC output is untested and the .exe files were not run on Windows. The limits of `../imports` and `../modules` still apply.
