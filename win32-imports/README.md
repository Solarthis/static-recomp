# win32-imports: more of Win32 and the Microsoft C runtime, native

A layer on `../wide-entry/wide_entry.py` (and so `heap/`, `imports/`, `modules/`). It maps 130 more imported functions to native
ARM64 code, for the classic DLLs and the API-set DLLs. Nothing is loaded or looked up at run time, and no host address is written to
guest registers or guest memory. No other folder is changed.

    ./run.sh                                     # everything, two jobs, about two minutes
    python3 -B test_win32_imports.py PART...     # programs backends broken refuse regress

    python3 -B win32_imports.py --imports x.exe  # import slots with "supported"
    python3 -B win32_imports.py x.exe --plan --entry start [--heap-size N] [--max-args N] [--clock-mode deterministic|monotonic]

    import win32_imports as wi                   # API_VERSION "1.0"
    prog = wi.Program("x.exe", backend=".../tls-runtime/tls_runtime.py", heap_size=1 << 24, max_args=32, clock_mode="deterministic")

`Program` is used like `wide_entry.Program`. `wi.SUPPORTED[(dll, name)]` is the C code of a function, with the DLL in lower case;
`wi.ADDED` is the part from this layer. The complete table has 185 functions in 561 DLL/function pairs, of which 130 and 390 are new.
The layers below had 55 functions, not 37 as the task says.

## Supported functions

CRT functions are in `ucrtbase.dll`, `msvcrt.dll` and `api-ms-win-crt-*-l1-1-0.dll`, Win32 functions in `kernel32.dll` and
`api-ms-win-core-*.dll`. The names behind each heading are those API sets.

- **math**: fmin fmax fma copysign _copysign _chgsign cbrt hypot log2 exp2 expm1 log1p acosh asinh atanh rint nearbyint lrint llrint
  scalbn nextafter _finite _isnan, each also with `f`; ldexpf frexpf _dclass _fdclass
- **string**: strcmp strncmp strcpy strncpy strcat strncat strnlen strspn strcspn strpbrk _stricmp _strnicmp _strdup
  wcslen wcscmp wcsncmp wcscpy wcsncpy wcsnlen _wcsdup wmemcpy wmemmove wmemcmp wmemset wmemchr
- **private** (and `vcruntime140.dll`): strchr strrchr strstr wcschr wcsrchr wcsstr
- **utility**: abs labs llabs. **convert**: atoi atol atoll strtol strtoul strtoll strtoull strtod strtof
- **heap** (CRT): _msize _recalloc _aligned_malloc _aligned_free _aligned_realloc
- **heap-l1-1-0, l1-2-0**: GetProcessHeap HeapAlloc HeapReAlloc HeapFree HeapSize HeapValidate
- **processthreads-l1-1-0, l1-1-1**: TlsAlloc TlsFree TlsGetValue TlsSetValue GetCurrentThreadId GetCurrentProcessId
- **errorhandling-l1-1-0**: GetLastError SetLastError
- **synch-l1-1-0, l1-2-0**: InitializeSRWLock, Acquire/TryAcquire/ReleaseSRWLockExclusive, Acquire/TryAcquire/ReleaseSRWLockShared,
  InitializeCriticalSection, -AndSpinCount, -Ex, Enter/TryEnter/Leave/DeleteCriticalSection
- **profile-l1-1-0**: QueryPerformanceCounter QueryPerformanceFrequency. **sysinfo-l1-1-0**: GetTickCount GetTickCount64

From below: memory functions, strlen, basic math (`../imports`), malloc calloc realloc free (`../heap`).
`api-ms-win-crt-runtime-l1-1-0.dll` was named in the task, but none of the functions asked for lives there: its imports are refused.

## Behaviour worth knowing

- **Numbers**: a NaN argument comes back quiet with its sign and payload; a newly made NaN is negative, as on x86. `lrint` has 32
  bits; out of range gives 0x80000000 (`llrint`: 0x8000000000000000). `strtod` and `strtof` round correctly for any number of digits.
- **Heap**: `malloc` and `HeapAlloc` blocks are interchangeable. Aligned blocks live in the same heap but are marked on the host side,
  so freeing one with the wrong function stops the program. The process heap handle is the number 0x7F000001. A wrong handle fails
  with error 6, no memory with error 8.
- **TLS, last error, ids** belong to the instance: 1088 slots, then 0xFFFFFFFF with error 259; an unused slot gives 0 with error 87.
  Ids are small made-up numbers, or those of the TEB with `tls_runtime`. A reset clears everything except the ids.
- **Locks**: an instance is one guest thread, so waiting for a lock it holds itself is a deadlock and stops the program. An SRWLOCK is
  only the guest's 8 bytes. A CRITICAL_SECTION also has a host-side entry; if it was moved, overwritten, deleted or never initialized,
  its use stops the program.
- **Clocks**: `deterministic` starts at 10 s and advances 0.1 ms per query, so runs repeat exactly; `monotonic` is the clock of the Mac.
  The counter frequency is 10 MHz in both. Objects of different modes do not link together.

## Results

`./run.sh` on 2026-12-27: **673 of 673 checks passed, 0 failed** (programs 204, refuse 362, regress 45, backends 47, broken 15).
One check can be a whole program with up to 790,810 comparisons of its own.

- **Comparison with an independent native model** (`ref_win32.c`): one fixture that uses all 130 functions, from GCC (-O1, -O2,
  -O3 AVX2) and Clang/lld-link, with real import tables for classic DLLs, msvcrt, MinGW's own libraries and all API sets. Eight programs
  of this kind: normal (`-O2 -Wall -Wextra -Werror -pthread`), monotonic, address + undefined-behaviour
  sanitizers (two) and thread sanitizer. Included: numeric edge cases, 83 texts with exactly computed `strtod`/`strtof` bits,
  alignments 16 to 4096, TLS exhaustion, reset, and four instances on four threads.
- **Misuse**: 81 kinds stop with their own message, in the normal and the sanitizer build.
- **No host addresses**: registers, stack, written data pages, heap and TLS slots are searched for addresses of the process at every byte
  offset; addresses planted as a control are found. Not counted: in the range of the system's library cache, values at offsets that
  are no multiple of 8 or within 64 KiB of 0x200000000 (two small numbers side by side look the same); the heap's own block records.
  Values below 8 GiB at such offsets are compared between two runs, because a real address moves and a coincidence does not.
- **Backends**: dispatch, vector_extra, address_values, object_calls, leaf_entries, tls_runtime, thread_local; plus callbacks without
  `.pdata` for leaf_entries and TLS callbacks with thread ids for tls_runtime, normal and with sanitizers.
- **Refused**: 20 unknown or misplaced imports, ordinals, delay-loaded imports, imports used as values, incomplete links, mixed objects.
- **Broken on purpose**: 15 of 15 faults put into the layer are noticed.
- **Regressions**: the harnesses of `imports/`, `heap/` and `wide-entry/` pass on this layer, normal and with sanitizers.

## Limitations

- One guest thread per instance. Locks, critical sections and TLS are not shared between instances; there are no threads or events.
- "C" locale only. `errno` is never set (`_errno` is not mapped). Invalid input that calls the invalid-parameter handler on Windows,
  such as base 1 for `strtol`, stops the program.
- An unallocated TLS slot fails, where Windows only checks the range. Unknown heap flags stop the program.
- Math results are those of the macOS library; the last bit can differ from Microsoft's.
- GCC `-O3` with `dllimport` keeps import addresses in the stack or registers across branches. The layers below cannot prove such
  calls and refuse them. Calls through import thunks, and Clang's `dllimport` code, work. GCC's split cold blocks are refused too.
- **Found in `wide-entry/`, not changed**: `reach` does not see arguments read through `rbp`. For `-O0` code, a function with 16
  arguments is accepted as a standard entry (`reach` 8 instead of 136) and then reads the fill pattern 0xC3... as arguments 9 to 16:
  a wrong result without an error. Optimized code is refused correctly.
