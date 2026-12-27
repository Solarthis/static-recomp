/* For ../leaf-entries: callbacks that Clang leaves out of .pdata, reached through pointers, between Win32 calls. */
#include "fixture.h"
typedef u64 (*Op)(u64, u64);
#define KEEP __attribute__((noinline))
KEEP static u64 leaf_add(u64 a, u64 b) { return a + b + 1; }
KEEP static u64 leaf_mix(u64 a, u64 b) { return (a ^ b << 7) * 0x9E3779B97F4A7C15ull; }
KEEP static u64 leaf_max(u64 a, u64 b) { return a > b ? a : b; }
static const Op k_ops[4] = {leaf_add, leaf_mix, leaf_max, leaf_add};
API u64 lf_run(u64 kind, u64 x) {
    Section cs;
    const u64 heap = GetProcessHeap();
    u64 *p = HeapAlloc(heap, 8, 4 * sizeof *p);
    if (!p) return 0;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    p[0] = k_ops[kind & 3](x, kind);
    p[1] = leaf_mix(p[0], p[3] + (u32)cs.depth);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    const u64 r = p[0] + p[1] + HeapSize(heap, 0, p);
    HeapFree(heap, 0, p);
    return r;
}
API u64 start(void) { return lf_run(1, 2); }
