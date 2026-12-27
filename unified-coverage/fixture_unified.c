/* Original Win64 unified fixture exercising ALL FOUR layers together:
 *   1. isa_extra   (lzcnt, blsi, shld, btc, lock btr, vmovntps, pause) via fixture_unified_ops.S
 *   2. leaf_entries (non-.pdata verified leaf callback uf_leaf_mix) via fixture_unified_ops.S
 *   3. tls_runtime (__declspec(thread) static TLS + gs:[0x48] + DIR_TLS callback)
 *   4. win32_imports (HeapAlloc, HeapFree, TlsAlloc, TlsSetValue, TlsGetValue, TlsFree,
 *                     CRITICAL_SECTION, GetCurrentThreadId, strtod, fma)
 */
#include <stdint.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef int32_t i32;
typedef struct { u64 debug; i32 locks, depth; u64 owner, semaphore, spin; } Section;
typedef u64 (*LeafOp)(u64, u64);

#define API __declspec(dllexport) __attribute__((noinline))
#define IMP __declspec(dllimport)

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
IMP double strtod(const char *s, char **end);
IMP double fma(double x, double y, double z);
IMP u64 mystery_unknown_import(u64 x);

extern u64 uf_isa_ops(u64 a, u64 b, float *out16);
extern u64 uf_leaf_mix(u64 a, u64 b);
extern u64 uf_leaf_alt(u64 a, u64 b);

int _fltused;
extern u32 _tls_index;

/* Nonzero initial value in .tls template */
static __declspec(thread) u64 t_counter = 11ULL;
static Section g_cs;
static u32 g_tls_slot;
static u32 g_cb_attach_count;

/* Read-only table containing two distinct non-.pdata leaf entries */
static const LeafOp k_leaf_tbl[2] = { uf_leaf_mix, uf_leaf_alt };

void cb_unified(void *image, u32 reason, void *reserved) {
    (void)image;
    (void)reserved;
    if (reason == 1U) {
        g_cb_attach_count++;
        g_tls_slot = TlsAlloc();
        InitializeCriticalSectionEx(&g_cs, 64U, 0U);
        u64 *buf = (u64 *)HeapAlloc(GetProcessHeap(), 8U /* HEAP_ZERO_MEMORY */, 64U);
        if (buf) buf[0] = 100ULL;
        TlsSetValue(g_tls_slot, (u64)(uintptr_t)buf);
    } else if (reason == 0U) {
        void *buf = (void *)(uintptr_t)TlsGetValue(g_tls_slot);
        if (buf) HeapFree(GetProcessHeap(), 0U, buf);
        TlsFree(g_tls_slot);
        DeleteCriticalSection(&g_cs);
    }
}

API u64 uf_run(u64 a, u64 b, const char *num_text) {
    u64 teb_tid = 0;
    __asm__ volatile("mov %%gs:0x48, %0" : "=r"(teb_tid));
    if (teb_tid != (u64)GetCurrentThreadId()) return 0xDEAD0001ULL;

    EnterCriticalSection(&g_cs);
    u64 *tls_buf = (u64 *)(uintptr_t)TlsGetValue(g_tls_slot);
    if (!tls_buf) { LeaveCriticalSection(&g_cs); return 0xDEAD0002ULL; }
    if (g_cs.owner != teb_tid) { LeaveCriticalSection(&g_cs); return 0xDEAD0003ULL; }

    /* Temporary aligned 16-byte buffer for vmovntps128 */
    float __attribute__((aligned(16))) vec_out[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    u64 isa_val = uf_isa_ops(a, b, vec_out);

    /* Call non-.pdata verified leaf through a relocated table pointer */
    u64 leaf_val = k_leaf_tbl[a & 1ULL](isa_val, b);

    /* CRT strtod + fma */
    double parsed = strtod(num_text, (char **)0);
    double fused = fma(parsed, 2.5, (double)(u32)vec_out[0]);
    u64 fp_bits = (u64)(int64_t)(fused * 100.0);

    /* Static __declspec(thread) + dynamic TLS buffer accumulation */
    t_counter += 1ULL;
    *tls_buf += (a & 0xFFFFULL);
    u64 out = leaf_val ^ (fp_bits * 0x10001ULL) ^ (*tls_buf) ^ (t_counter << 8) ^ (u64)g_cb_attach_count;

    LeaveCriticalSection(&g_cs);
    return out;
}

API u64 bad_unknown_imp(u64 x) {
    return mystery_unknown_import(x);
}
