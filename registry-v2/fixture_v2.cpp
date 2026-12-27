/* Original full-stack C++ Win64 fixture for registry-v2.
 * Exercises ALL SIX capabilities in one standalone zero-Wine ARM64 executable:
 *   1. registry-v2 dynamic dispatch over heap-allocated polymorphic C++ objects (virtual methods + virtual dtor)
 *   2. Non-.pdata verified leaf virtual method (in relocated vtable) AND non-.pdata leaf callback (via lea)
 *   3. isa-extended instructions (adcx/adox, lock cmpxchg16b, pext, shrd, xchg, prefetchnta)
 *   4. tls-runtime (__declspec(thread) + gs:[0x48] + DIR_TLS startup callback cb_v2_tls)
 *   5. win32-imports (HeapAlloc/HeapFree, TlsAlloc/TlsSetValue/TlsGetValue/TlsFree,
 *                     CRITICAL_SECTION, GetCurrentThreadId, QueryPerformanceCounter, fma, strtod)
 *   6. Wide entry (>8 arguments: 12 args in v2_run_wide)
 */
#include <stdint.h>
#include <stddef.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef int32_t i32;
typedef struct { u64 debug; i32 locks, depth; u64 owner, semaphore, spin; } Section;
typedef u64 (*V2LeafFn)(u64, u64);

struct LeafVTable {
    u64 (*eval)(u64 self_val, u64 x, u64 y);
};

struct LeafObj {
    const LeafVTable *vptr;
    u64 seed;
};

#define API extern "C" __declspec(dllexport) __attribute__((noinline))
#define IMP extern "C" __declspec(dllimport)

IMP u64 GetProcessHeap(void);
IMP void *HeapAlloc(u64 heap, u32 flags, u64 size);
IMP i32 HeapFree(u64 heap, u32 flags, void *ptr);
IMP u32 TlsAlloc(void);
IMP i32 TlsFree(u32 slot);
IMP u64 TlsGetValue(u32 slot);
IMP i32 TlsSetValue(u32 slot, u64 val);
IMP u32 GetCurrentThreadId(void);
IMP i32 InitializeCriticalSectionEx(Section *cs, u32 spin, u32 flags);
IMP void EnterCriticalSection(Section *cs);
IMP void LeaveCriticalSection(Section *cs);
IMP void DeleteCriticalSection(Section *cs);
IMP i32 QueryPerformanceCounter(u64 *out);
IMP double strtod(const char *s, char **end);
IMP double fma(double x, double y, double z);
IMP u64 mystery_v2_unknown_import(u64 x);

extern "C" {
    int _fltused;
    extern u32 _tls_index;
    u64 v2_isa_ext_ops(u64 a, u64 b, u64 *cell16_aligned);
    u64 v2_leaf_vmethod(u64 self_val, u64 x, u64 y);
    u64 v2_leaf_cb(u64 a, u64 b);
    u64 v2_leaf_alt(u64 a, u64 b);
    u64 v2_call_any(u64 fn_addr, u64 a, u64 b);
    u64 v2_idle_fn(u64 a, u64 b);
    void cb_v2_tls(void *image, u32 reason, void *reserved);
}

/* Custom placement/heap operators backed strictly by win32-imports HeapAlloc/HeapFree */
void *operator new(size_t n) noexcept {
    return HeapAlloc(GetProcessHeap(), 8U /* HEAP_ZERO_MEMORY */, n ? n : 1);
}
void operator delete(void *p) noexcept {
    if (p) HeapFree(GetProcessHeap(), 0U, p);
}
void operator delete(void *p, size_t) noexcept {
    if (p) HeapFree(GetProcessHeap(), 0U, p);
}

static __declspec(thread) u64 t_v2_accum = 23ULL;
static Section g_v2_cs;
static u32 g_v2_tls_slot;
static u32 g_v2_attach_count;
static V2LeafFn g_v2_cb_slot;

/* Relocated read-only vtable holding a NON-.pdata verified leaf virtual method! */
static const LeafVTable k_leaf_vtable = { v2_leaf_vmethod };

/* Heap-allocated polymorphic C++ class hierarchy (Microsoft C++ object model, relocated vtables). */
struct V2Node {
    u64 base;
    explicit V2Node(u64 b) : base(b) {}
    virtual ~V2Node() = default;
    virtual u64 eval(u64 x, u64 y) { return base ^ x ^ y; }
    virtual u64 kind() { return 1ULL; }
};

struct V2ExtNode : V2Node {
    u64 *pair;
    u64 mask;
    V2ExtNode(u64 b, u64 m) : V2Node(b), pair(nullptr), mask(m) {
        pair = (u64 *)HeapAlloc(GetProcessHeap(), 8U, 32U);
        if (pair) {
            /* Ensure 16-byte aligned interior slot for lock cmpxchg16b */
            uintptr_t p = (uintptr_t)pair;
            u64 *a = (u64 *)((p + 15ULL) & ~15ULL);
            a[0] = b;
            a[1] = m;
        }
    }
    ~V2ExtNode() override {
        if (pair) {
            HeapFree(GetProcessHeap(), 0U, pair);
            pair = nullptr;
        }
    }
    u64 eval(u64 x, u64 y) override {
        u64 *a = pair ? (u64 *)(((uintptr_t)pair + 15ULL) & ~15ULL) : nullptr;
        u64 ext = a ? v2_isa_ext_ops(x ^ base, y ^ mask, a) : (x + y);
        return ext ^ (a ? a[0] ^ a[1] : 0ULL);
    }
    u64 kind() override { return 0x11ULL; }
};

struct V2LeafBridgeNode : V2Node {
    V2LeafFn cb;
    LeafObj lobj;
    V2LeafBridgeNode(u64 b, V2LeafFn f) : V2Node(b), cb(f) {
        lobj.vptr = &k_leaf_vtable;
        lobj.seed = b ^ 0xA5A5A5A5ULL;
    }
    u64 eval(u64 x, u64 y) override {
        u64 lv = lobj.vptr->eval(lobj.seed, x, y);
        u64 cv = cb ? cb(lv, x ^ base) : lv;
        return cv ^ (y << 3);
    }
    u64 kind() override { return 0x22ULL; }
};

static V2Node *__attribute__((noinline)) make_node(u32 sel, u64 b, u64 m) {
    if (sel & 1U) {
        return new V2ExtNode(b, m);
    }
    /* Take address of non-.pdata leaf callback v2_leaf_cb with lea (code address evidence) */
    g_v2_cb_slot = (sel & 2U) ? v2_leaf_cb : v2_leaf_alt;
    return new V2LeafBridgeNode(b, g_v2_cb_slot);
}

extern "C" void cb_v2_tls(void *image, u32 reason, void *reserved) {
    (void)image;
    (void)reserved;
    if (reason == 1U) {
        g_v2_attach_count++;
        g_v2_tls_slot = TlsAlloc();
        InitializeCriticalSectionEx(&g_v2_cs, 32U, 0U);
        u64 *buf = (u64 *)HeapAlloc(GetProcessHeap(), 8U, 64U);
        if (buf) buf[0] = 200ULL;
        TlsSetValue(g_v2_tls_slot, (u64)(uintptr_t)buf);
    } else if (reason == 0U) {
        void *buf = (void *)(uintptr_t)TlsGetValue(g_v2_tls_slot);
        if (buf) HeapFree(GetProcessHeap(), 0U, buf);
        TlsFree(g_v2_tls_slot);
        DeleteCriticalSection(&g_v2_cs);
    }
}

/* 12-argument wide entry combining ALL SIX capabilities! */
API u64 v2_run_wide(
    u64 a0, u64 a1, u64 a2, u64 a3,
    u64 a4, u64 a5, u64 a6, u64 a7,
    u64 a8, u64 a9, u64 a10, u64 a11
) {
    u64 teb_tid = 0;
    __asm__ volatile("mov %%gs:0x48, %0" : "=r"(teb_tid));
    if (teb_tid != (u64)GetCurrentThreadId()) return 0xDEAD1001ULL;

    EnterCriticalSection(&g_v2_cs);
    u64 *tls_buf = (u64 *)(uintptr_t)TlsGetValue(g_v2_tls_slot);
    if (!tls_buf || g_v2_cs.owner != teb_tid) {
        LeaveCriticalSection(&g_v2_cs);
        return 0xDEAD1002ULL;
    }

    /* Heap-allocated polymorphic C++ objects (virtual methods + virtual destructors) */
    V2Node *n0 = make_node((u32)(a0 & 3ULL) | 1U, a1, a2);
    V2Node *n1 = make_node((u32)(a3 & 2ULL), a4, a5);
    u64 v0 = n0->eval(a6, a7) ^ n0->kind();
    u64 v1 = n1->eval(a8, a9) ^ n1->kind();
    delete n0;
    delete n1;

    /* Win32 QueryPerformanceCounter (deterministic clock) + CRT strtod + fma */
    u64 qpc = 0;
    QueryPerformanceCounter(&qpc);
    static const char k_num[] = "3.25";
    double parsed = strtod(k_num, (char **)0);
    double fused = fma(parsed, 4.0, (double)(a10 & 0xFFULL));
    u64 fp_val = (u64)(int64_t)(fused * 16.0);

    /* Mix wide arguments a10, a11 + static TLS + dynamic TLS buffer */
    t_v2_accum += (a11 & 0xFFULL) + 1ULL;
    *tls_buf += (a0 & 0xFFULL);
    u64 wide_mix = ((a4 * 3ULL) ^ (a5 * 5ULL) ^ (a6 * 7ULL) ^ (a7 * 11ULL) ^ (a8 * 13ULL) ^ (a9 * 17ULL) ^ (a10 * 19ULL) ^ (a11 * 23ULL));
    u64 out = v0 ^ v1 ^ wide_mix ^ fp_val ^ qpc ^ (*tls_buf) ^ (t_v2_accum << 7) ^ (u64)g_v2_attach_count;

    LeaveCriticalSection(&g_v2_cs);
    return out;
}

API u64 v2_dispatch_addr(u64 addr, u64 a, u64 b) {
    return v2_call_any(addr, a, b);
}

API u64 v2_bad_unknown_imp(u64 x) {
    return mystery_v2_unknown_import(x);
}

API u64 v2_idle_export(u64 a, u64 b) {
    return v2_idle_fn(a, b);
}

API u64 v2_get_leaf_vmethod_addr(void) {
    return (u64)(uintptr_t)&v2_leaf_vmethod;
}

API u64 v2_get_leaf_cb_addr(void) {
    return (u64)(uintptr_t)&v2_leaf_cb;
}

API u64 v2_get_bad_handle_test(u64 bad_heap) {
    /* Non-process heap handle must return NULL (0) under win32-imports */
    void *p = HeapAlloc(bad_heap, 0U, 16U);
    return (u64)(uintptr_t)p;
}
