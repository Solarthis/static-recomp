/* For ../tls-runtime: static TLS, two startup callbacks and dynamic TLS, locks and heap in one image. */
#include "fixture.h"
int _fltused;
extern u32 _tls_index;
static __declspec(thread) u64 t_count = 5;
static Section g_section;
static u32 g_slot;
void cb_first(void *image, u32 reason, void *reserved) {
    (void)image; (void)reserved;
    if (reason == 1) {
        g_slot = TlsAlloc();
        InitializeCriticalSectionEx(&g_section, 100, 0);
        TlsSetValue(g_slot, (u64)(uintptr_t)HeapAlloc(GetProcessHeap(), 8, 64));
    } else if (reason == 0) {
        HeapFree(GetProcessHeap(), 0, (void *)(uintptr_t)TlsGetValue(g_slot));
        TlsFree(g_slot);
        DeleteCriticalSection(&g_section);
    }
}
void cb_second(void *image, u32 reason, void *reserved) {
    (void)image; (void)reserved;
    if (reason == 1) { EnterCriticalSection(&g_section); *(u64 *)(uintptr_t)TlsGetValue(g_slot) = 100; LeaveCriticalSection(&g_section); }
}
API u64 tl_add(u64 v) {
    EnterCriticalSection(&g_section);
    u64 *p = (u64 *)(uintptr_t)TlsGetValue(g_slot), r = (*p += v) + ++t_count;
    LeaveCriticalSection(&g_section);
    return r;
}
API u64 tl_ids(void) {                                  /* the thread id of the TEB, of kernel32 and of a lock owner */
    u64 teb;
    __asm__ volatile("mov %%gs:0x48, %0" : "=r"(teb));
    EnterCriticalSection(&g_section);
    const u64 owner = g_section.owner;
    LeaveCriticalSection(&g_section);
    return teb == GetCurrentThreadId() && owner == teb ? teb : 0;
}
