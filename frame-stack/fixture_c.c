/* Compiled to Win64 by GCC and Clang (translated) and to ARM64 (the reference). Every function is u64 f(u64 *m, u64 a, u64 b, u64 c)
 * with m[64]; fc_wide16 and the heap functions have their own shape. Results never depend on addresses. */
typedef unsigned long long u64;
typedef unsigned int u32;
typedef __UINTPTR_TYPE__ uptr;
typedef float v8f __attribute__((vector_size(32)));
typedef float v4f __attribute__((vector_size(16)));
typedef u32 v8u __attribute__((vector_size(32)));
#ifdef __x86_64__
#define API __declspec(dllexport)
#include <immintrin.h>
#else
#define API
#endif
#define NI __attribute__((noinline))
void start(void) {}
#ifdef _WIN32
void *memset(void *p, int v, unsigned long long n) { volatile unsigned char *d = p; while (n--) *d++ = (unsigned char)v; return p; }
void *memcpy(void *p, const void *q, unsigned long long n) { volatile unsigned char *d = p; const unsigned char *s = q; while (n--) *d++ = *s++; return p; }
int _fltused = 0;
#endif

static float small(u64 v) { return (float)(int)(v & 1023) - 500.0f; }

/* ---- leaf callees */
NI static u64 mix(u64 a, u64 b, u64 c, u64 d) { return (a ^ b * 0x9E3779B97F4A7C15ULL) + (c ^ d >> 7) * 31; }
NI static u64 mix9(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i) { return a + 2 * b + 3 * c + 5 * d + 7 * e + 11 * f + 13 * g + 17 * h + 19 * i; }
NI static void scale(float *p, float k) {                                        /* aligned loads and stores: misaligned p traps */
    v8f *v = (v8f *)p;
    for (int i = 0; i < 4; i++) v[i] = v[i] * (v8f){k, k, k, k, k, k, k, k} + (v8f){1, 2, 3, 4, 5, 6, 7, 8};
}
NI static u64 sum(const float *p, int n) { float s = 0; for (int i = 0; i < n; i++) s += p[i]; return (u64)(long long)s; }
NI static int misaligned(const void *p, uptr mask) { return ((uptr)p & mask) != 0; }

/* ---- frame pointers */
API u64 fc_locals(u64 *m, u64 a, u64 b, u64 c) {
    u64 t[8], s = 0;
    for (int i = 0; i < 8; i++) t[i] = m[i] + a * (u64)i;
    t[b & 7] ^= c;
    for (int i = 7; i >= 0; i--) s = s * 33 + t[i];
    m[9] = s;
    return mix(s, t[c & 7], b, a);
}
API u64 fc_exits(u64 *m, u64 a, u64 b, u64 c) {
    if (a & 1) return b;
    u64 s = mix(a, b, c, m[0]);
    if (s & 2) return mix9(a, b, c, m[1], m[2], m[3], m[4], m[5], s);
    for (u64 i = 0; i < (b & 15); i++) if ((s = mix(s, i, a, c)) & 1024) return s + i;
    return s;
}
API u64 fc_recurse(u64 *m, u64 a, u64 b, u64 c) {
    u64 t[4] = {a, b, c, m[a & 63]};
    if ((a & 15) == 0) return t[b & 3] + 1;
    return fc_recurse(m, a - 1, b + t[3], c ^ a) * 3 + t[c & 3];
}
API u64 fc_switch(u64 *m, u64 a, u64 b, u64 c) {
    u64 t[4] = {b, c, m[1], m[2]};
    switch (a & 7) {
    case 0: return mix(b, c, t[1], 0);
    case 1: t[0] += c; break;
    case 2: t[1] *= 3; break;
    case 3: t[2] ^= b; break;
    case 4: t[3] = mix(t[0], t[1], t[2], t[3]); break;
    case 5: t[0] = t[1] + t[2]; break;
    case 6: return c - b;
    default: t[1] = ~t[1];
    }
    return mix(t[0], t[1], t[2], t[3]);
}
API u64 fc_wide16(u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6, u64 a7, u64 a8, u64 a9, u64 a10, u64 a11, u64 a12, u64 a13, u64 a14, u64 a15) {
    return a0 + a1 * 3 + a2 * 5 + a3 * 7 + a4 * 11 + a5 * 13 + a6 * 17 + a7 * 19 + a8 * 23 + a9 * 29 + a10 * 31 + a11 * 37 + a12 * 41 + a13 * 43 + a14 * 47 + a15 * 53;
}

/* ---- realigned frames */
API u64 fc_avx32(u64 *m, u64 a, u64 b, u64 c) {
    _Alignas(32) float t[32];
    for (int i = 0; i < 32; i++) t[i] = small(m[i] + a);
    scale(t, small(b));
    u64 r = sum(t, 32) + (u64)misaligned(t, 31) * 1000000007;
    return mix(r, b, c, m[3]);
}
API u64 fc_avx64(u64 *m, u64 a, u64 b, u64 c) {
    _Alignas(64) float t[32];
    u64 keep = mix(a, b, c, m[0]);
    for (int i = 0; i < 32; i++) t[i] = small(m[i] ^ b);
    scale(t, 0.5f);
    scale(t, small(c));
    m[5] = keep;
    return mix9(sum(t, 32), a, b, c, m[6], m[7], m[8], (u64)misaligned(t, 63), keep);
}
API u64 fc_nested(u64 *m, u64 a, u64 b, u64 c) {
    _Alignas(32) float t[32];
    for (int i = 0; i < 32; i++) t[i] = small(m[i + 16]);
    u64 r = fc_avx32(m, b, c, a) + fc_avx64(m, c, a, b);
    scale(t, small(r));
    r ^= sum(t, 32) + (u64)misaligned(t, 31);
    return (a & 3) ? r + fc_nested(m, a - 1, b + 1, r) : r;
}
API u64 fc_big(u64 *m, u64 a, u64 b, u64 c) {                                     /* needs a stack probe */
    u32 t[1500];
    for (u32 i = 0; i < 1500; i++) t[i] = (u32)(m[i & 63] >> (i & 31)) + i;
    t[a % 1500] = (u32)c;
    u64 s = mix(a, b, c, t[b % 1500]);
    for (u32 i = 0; i < 1500; i += 7) s = s * 5 + t[i];
    return s;
}
API u64 fc_big_avx(u64 *m, u64 a, u64 b, u64 c) {                                 /* probe and realignment */
    _Alignas(64) float t[1200];
    for (u32 i = 0; i < 1200; i++) t[i] = small(m[i & 63] + i);
    scale(t + 16 * (a % 60), small(b));
    return mix(sum(t, 1200), a, b, c) + (u64)misaligned(t, 63);
}

/* ---- instructions of isa-extended in a realigned frame */
#ifdef __x86_64__
#define PEXT(v, k) _pext_u64(v, k)
#define PDEP(v, k) _pdep_u64(v, k)
#else
static u64 PEXT(u64 v, u64 k) { u64 r = 0; for (u64 o = 1; k; k &= k - 1, o <<= 1) if (v & k & (0 - k)) r |= o; return r; }
static u64 PDEP(u64 v, u64 k) { u64 r = 0; for (; k; k &= k - 1, v >>= 1) if (v & 1) r |= k & (0 - k); return r; }
#endif
API u64 fc_isa(u64 *m, u64 a, u64 b, u64 c) {
    _Alignas(32) u64 t[8];
    for (int i = 0; i < 8; i++) t[i] = PDEP(m[i], a) ^ PEXT(m[i + 8], b);
    __atomic_fetch_sub(&t[a & 7], c, __ATOMIC_SEQ_CST);
    __atomic_fetch_xor(&t[b & 7], a, __ATOMIC_SEQ_CST);
    u64 s = (u64)misaligned(t, 31);
    for (int i = 0; i < 8; i++) s = mix(s, t[i], a, b);
    return s;
}

#ifdef HEAP
/* ---- imports called from realigned frames */
#ifdef __x86_64__
__declspec(dllimport) void *malloc(u64);
__declspec(dllimport) void free(void *);
#ifdef HEAPALLOC
__declspec(dllimport) void *GetProcessHeap(void);
__declspec(dllimport) void *HeapAlloc(void *, u32, u64);
__declspec(dllimport) int HeapFree(void *, u32, void *);
#endif
#else
#include <stdlib.h>
#define GetProcessHeap() ((void *)0)
#define HeapAlloc(h, f, n) calloc(1, n)
#define HeapFree(h, f, p) (free(p), 1)
#endif
API u64 fc_heap(u64 *m, u64 a, u64 b, u64 c) {
    _Alignas(32) float t[32];
    u64 *p = malloc(64 * 8), s = 0;
#ifdef HEAPALLOC
    u64 *q = HeapAlloc(GetProcessHeap(), 8, 64 * 8);
#else
    u64 *q = malloc(64 * 8);
    for (int i = 0; i < 64; i++) q[i] = 0;
#endif
    for (int i = 0; i < 64; i++) p[i] = m[i] * a;
    for (int i = 0; i < 32; i++) t[i] = small(p[i]);
    scale(t, small(b));
    for (int i = 0; i < 32; i++) q[i * 2] += p[63 - i] ^ c;
    s = fc_avx32(q, a, b, c) + sum(t, 32) + (u64)misaligned(t, 31);
    for (int i = 0; i < 64; i++) s = s * 7 + q[i];
    free(p);
#ifdef HEAPALLOC
    s += (u64)HeapFree(GetProcessHeap(), 0, q) != 0;
#else
    free(q);
    s += 1;
#endif
    return s;
}
#endif
