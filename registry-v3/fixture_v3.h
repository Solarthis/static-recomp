/* One Win64 DLL that uses every layer of registry-v3 together. The same C++ is the native reference when compiled for ARM64. */
#pragma once
typedef unsigned long long u64;
typedef unsigned int u32;
#define NI __attribute__((noinline))
#ifdef __aarch64__
#define API extern "C"
#define THREAD static __thread
extern "C" __attribute__((noreturn)) void guest_trap(const char *);
#define UD2() guest_trap("ud2")
#define BREAK() guest_trap("int3")
#define IMP extern "C"
#else
#define API extern "C" __declspec(dllexport)
#define THREAD static __declspec(thread)
#define UD2() __builtin_trap()
#define BREAK() __debugbreak()
#define IMP extern "C" __declspec(dllimport)
#endif
IMP u64 GetProcessHeap(void);
IMP void *HeapAlloc(u64, u32, u64);
IMP int HeapFree(u64, u32, void *);
IMP u32 TlsAlloc(void);
IMP int TlsFree(u32);
IMP void *TlsGetValue(u32);
IMP int TlsSetValue(u32, void *);
IMP u32 GetCurrentThreadId(void);
IMP int QueryPerformanceCounter(u64 *);
IMP double fma(double, double, double);
typedef u64 (*Leaf)(u64, u64);
extern "C" {                                            /* fixture_v3_ops.S, or ref_v3.cpp */
u64 v3_leaf_method(u64 self, u64 x, u64 y);             /* the first five have no .pdata */
u64 v3_leaf_cb(u64 a, u64 b);
u64 v3_leaf_cb2(u64 a, u64 b);
u64 v3_leaf_check(u64 a, u64 b);                        /* ud2 if a % 64 is 13 */
u64 v3_leaf_tid(void);
u64 v3_isa(u64 a, u64 b, u64 *cell);
#ifdef __aarch64__
u64 v3_split(u64 *, u64, u64, u64);                     /* a fragment that returns and jumps back */
u64 v3_split_all(u64 *, u64, u64, u64);                 /* also a handler, int3 in the fragment and rbp */
u64 v3_aes(u64 *, u64, u64, u64);
u64 v3_aes_flush(u64 *, u64, u64, u64);
u64 v3_crc(u64 *, u64, u64, u64);
#else
__declspec(dllexport) u64 v3_split(u64 *, u64, u64, u64);
__declspec(dllexport) u64 v3_split_all(u64 *, u64, u64, u64);
u64 v3_call_any(u64, u64, u64);
#endif
}
