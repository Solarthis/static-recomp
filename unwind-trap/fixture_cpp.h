#pragma once
#include "fixture.h"
struct Guard {                          /* construction and destruction are visible in m */
    u64 *m, key;
    Guard(u64 *m, u64 key);
    ~Guard();
};
u64 work(u64 *m, u64 x);                /* defined elsewhere: the compiler must assume that it throws */
template <class T, u32 N> struct Buffer {
    alignas(64) T v[N];
    u64 *m;
    explicit Buffer(u64 *p) : m(p) { for (u32 i = 0; i < N; i++) v[i] = T(work(p, i) & 0xFFFF); }
    ~Buffer() { for (u32 i = 0; i < N; i++) m[32 + i % 16] += u64(v[i]); }
};
#if defined(_MSC_VER)
#define IMPORT C_API __declspec(dllimport)
#else
#define IMPORT C_API                    /* called through the import thunks of the linker */
#endif
#ifdef HEAP
#ifdef __aarch64__
#include <stdlib.h>
static inline void *GetProcessHeap() { return nullptr; }
static inline void *HeapAlloc(void *, u32, u64 n) { return calloc(1, n); }
static inline void HeapFree(void *, u32, void *p) { free(p); }
#else
IMPORT void *malloc(u64);
IMPORT void free(void *);
IMPORT void *GetProcessHeap(void);
IMPORT void *HeapAlloc(void *, u32, u64);
IMPORT int HeapFree(void *, u32, void *);
#endif
#endif
