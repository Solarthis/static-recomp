/* Ordinary C built with GCC and Clang for Win64, and natively for arm64 as the reference. Every function works on m[64] only. */
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned __int128 u128;
#ifdef __x86_64__
#define API __declspec(dllexport)
#else
#define API
#endif
#define NI static __attribute__((noinline))

/* r[0..7] = a[0..3] * b[0..3], two interleaved carry chains */
NI void mul256(u64 *r, const u64 *a, const u64 *b) {
    for (int i = 0; i < 8; i++) r[i] = 0;
    for (int i = 0; i < 4; i++) {
#ifdef __x86_64__
        u64 r0 = r[i], r1 = r[i + 1], r2 = r[i + 2], r3 = r[i + 3], r4 = 0, lo, hi;
        __asm__("xorl %k[hi], %k[hi]\n\t"
                "mulxq 0(%[a]), %[lo], %[hi]\n\t"  "adcxq %[lo], %[r0]\n\t" "adoxq %[hi], %[r1]\n\t"
                "mulxq 8(%[a]), %[lo], %[hi]\n\t"  "adcxq %[lo], %[r1]\n\t" "adoxq %[hi], %[r2]\n\t"
                "mulxq 16(%[a]), %[lo], %[hi]\n\t" "adcxq %[lo], %[r2]\n\t" "adoxq %[hi], %[r3]\n\t"
                "mulxq 24(%[a]), %[lo], %[hi]\n\t" "adcxq %[lo], %[r3]\n\t" "adoxq %[hi], %[r4]\n\t"
                "movl $0, %k[lo]\n\t" "adcxq %[lo], %[r4]\n\t"
                : [r0] "+r"(r0), [r1] "+r"(r1), [r2] "+r"(r2), [r3] "+r"(r3), [r4] "+r"(r4), [lo] "=&r"(lo), [hi] "=&r"(hi)
                : [a] "r"(a), "d"(b[i]), "m"(*(const u64(*)[4])a) : "cc");
        r[i] = r0; r[i + 1] = r1; r[i + 2] = r2; r[i + 3] = r3; r[i + 4] = r4;
#else
        u64 carry = 0;
        for (int j = 0; j < 4; j++) {
            const u128 t = (u128)a[j] * b[i] + r[i + j] + carry;
            r[i + j] = (u64)t; carry = (u64)(t >> 64);
        }
        r[i + 4] = carry;
#endif
    }
}
/* x += y and z += w at the same time, x in CF and z in OF; returns carry(x) | carry(z) << 1 */
NI u64 add_twice(u64 *x, const u64 *y, u64 *z, const u64 *w) {
#ifdef __x86_64__
    unsigned char c, o;
    u64 t, i;
#define STEP(n) "movq " #n "(%[x]), %[t]\n\t" "adcxq " #n "(%[y]), %[t]\n\t" "movq %[t], " #n "(%[x])\n\t" \
                "movq " #n "(%[z]), %[t]\n\t" "adoxq " #n "(%[w]), %[t]\n\t" "movq %[t], " #n "(%[z])\n\t"
    __asm__ volatile("xorl %k[i], %k[i]\n\t" STEP(0) STEP(8) STEP(16) STEP(24) "setc %[c]\n\t" "seto %[o]\n\t"
            : [t] "=&r"(t), [i] "=&r"(i), [c] "=&q"(c), [o] "=&q"(o) : [x] "r"(x), [y] "r"(y), [z] "r"(z), [w] "r"(w) : "cc", "memory");
    return c | (u64)o << 1;
#else
    u64 c = 0, o = 0;
    for (int k = 0; k < 4; k++) {
        const u128 a = (u128)x[k] + y[k] + c, b = (u128)z[k] + w[k] + o;
        x[k] = (u64)a; c = (u64)(a >> 64); z[k] = (u64)b; o = (u64)(b >> 64);
    }
    return c | o << 1;
#endif
}
/* the same with 32-bit limbs */
NI u64 add_twice32(u32 *x, const u32 *y, u32 *z, const u32 *w) {
#ifdef __x86_64__
    unsigned char c, o;
    u32 t, i;
#define STEP32(n) "movl " #n "(%[x]), %[t]\n\t" "adcxl " #n "(%[y]), %[t]\n\t" "movl %[t], " #n "(%[x])\n\t" \
                  "movl " #n "(%[z]), %[t]\n\t" "adoxl " #n "(%[w]), %[t]\n\t" "movl %[t], " #n "(%[z])\n\t"
    __asm__ volatile("xorl %[i], %[i]\n\t" STEP32(0) STEP32(4) STEP32(8) STEP32(12) "setc %[c]\n\t" "seto %[o]\n\t"
            : [t] "=&r"(t), [i] "=&r"(i), [c] "=&q"(c), [o] "=&q"(o) : [x] "r"(x), [y] "r"(y), [z] "r"(z), [w] "r"(w) : "cc", "memory");
    return c | (u64)o << 1;
#else
    u64 c = 0, o = 0;
    for (int k = 0; k < 4; k++) {
        const u64 a = (u64)x[k] + y[k] + c, b = (u64)z[k] + w[k] + o;
        x[k] = (u32)a; c = a >> 32; z[k] = (u32)b; o = b >> 32;
    }
    return c | o << 1;
#endif
}
API u64 fx_mul256(u64 *m, u64 a, u64 b, u64 c) {
    m[a & 7] = b; m[c & 7] = ~0ull;
    mul256(m + 16, m, m + 4);
    return m[16] ^ m[23];
}
API u64 fx_add2(u64 *m, u64 a, u64 b, u64 c) {
    for (int i = 0; i < 4; i++) if (a >> i & 1) m[i + 4] = ~m[i];             /* long carry chains, separately in both sums */
    for (int i = 0; i < 4; i++) if (b >> i & 1) m[i + 12] = ~m[i + 8];
    m[4] += c & 1; m[12] += c >> 1 & 1;
    const u64 r = add_twice(m, m + 4, m + 8, m + 12);
    return r | add_twice32((u32 *)m, (const u32 *)(m + 2), (u32 *)(m + 8), (const u32 *)(m + 10)) << 2;
}

API u64 fx_cas(u64 *m, u64 a, u64 b, u64 c) {
    u128 *p = (u128 *)(m + 2 * (a & 7));
    const u128 want = c & 1 ? *p : *p ^ (u128)1 << (b & 127), old = __sync_val_compare_and_swap(p, want, (u128)b << 64 | c);
    m[32] = (u64)old; m[33] = (u64)(old >> 64);
    for (int i = 0; i < 3; i++) {                                           /* 128-bit counter with a carry across the halves */
        u128 now = *p, seen;
        while ((seen = __sync_val_compare_and_swap(p, now, now + ~0ull)) != now) now = seen;
    }
    return __sync_bool_compare_and_swap(p, *p, *p + 1);
}
API u64 fx_bits(u64 *m, u64 a, u64 b, u64 c) {
    u64 r = 0;
    u32 *w = (u32 *)(m + 20);
    for (int i = 0; i < 12; i++, a = a >> 5 | a << 59, b = b >> 7 | b << 57) {
        const u64 k = a & 63;
        const u32 j = b & 31;
        const u64 q = 1ull << k;
        const u32 e = 1u << j;
        r = r * 2 + ((__atomic_fetch_or(m + (c & 15), q, __ATOMIC_SEQ_CST) & q) != 0);
        r = r * 2 + ((__atomic_fetch_xor(m + (c >> 4 & 15), q, __ATOMIC_SEQ_CST) & q) != 0);
        r = r * 2 + ((__atomic_fetch_or(w + i, e, __ATOMIC_SEQ_CST) & e) != 0);
        if (__atomic_fetch_xor(w + (i & 3), 1u << 9, __ATOMIC_SEQ_CST) & 1u << 9) r += 77;
    }
    return r;
}
API u64 fx_subxor(u64 *m, u64 a, u64 b, u64 c) {
    u64 r = 0;
    __atomic_fetch_sub((unsigned char *)m + (a & 63), (unsigned char)b, __ATOMIC_SEQ_CST);
    __atomic_fetch_xor((u16 *)m + (a & 31), (u16)c, __ATOMIC_SEQ_CST);
    m[9] = b;
    if (__atomic_sub_fetch(m + 9, c & 1 ? b : c, __ATOMIC_SEQ_CST) == 0) r |= 1;
    ((u32 *)m)[21] = (u32)c;
    if ((int)__atomic_sub_fetch((u32 *)m + 21, (u32)b, __ATOMIC_SEQ_CST) < 0) r |= 2;
    m[11] = a;
    if (__atomic_xor_fetch(m + 11, c & 2 ? a : b, __ATOMIC_SEQ_CST) == 0) r |= 4;
    __atomic_fetch_sub((u16 *)(m + 12), 0x1234, __ATOMIC_SEQ_CST);
    return r;
}
API u64 fx_shift(u64 *m, u64 a, u64 b, u64 c) {
    const u128 v = (u128)a << 64 | b;
    const u32 n = c & 63;
    m[0] = (u64)(v >> n); m[1] = (u64)(v >> 13); m[2] = (u64)(v >> (n | 64)); m[3] = (u64)(v >> 1);
    m[4] = (u64)((long long)a >> n); m[5] = (u64)((int)b >> (c & 31)); m[6] = (u64)((long long)m[6] >> (b & 63));
    return (u64)(((__int128)v >> n) >> 5);
}

#ifndef __x86_64__
static u64 gather(u64 s, u64 k, int put) {
    u64 r = 0;
    for (int i = 0, n = 0; i < 64; i++) if (k >> i & 1) { r |= put ? (s >> n & 1) << i : (s >> i & 1) << n; n++; }
    return r;
}
#define __builtin_ia32_pext_di(s, k) gather(s, k, 0)
#define __builtin_ia32_pdep_di(s, k) gather(s, k, 1)
#define __builtin_ia32_pext_si(s, k) (u32)gather(s, k, 0)
#define __builtin_ia32_pdep_si(s, k) (u32)gather(s, k, 1)
#endif
API u64 fx_pext(u64 *m, u64 a, u64 b, u64 c) {
    const u64 k = a > b ? a & b : a | c;                                      /* a compare whose flags live across the BMI2 code */
    m[0] = __builtin_ia32_pext_di(m[1], k); m[2] = __builtin_ia32_pdep_di(m[3], k);
    ((u32 *)m)[8] = __builtin_ia32_pext_si((u32)a, (u32)b); ((u32 *)m)[9] = __builtin_ia32_pdep_si((u32)c, (u32)m[5]);
    return __builtin_ia32_pdep_di(__builtin_ia32_pext_di(c, b), b) == (c & b) && __builtin_ia32_pext_si(0x12345678, 0xFF00FFF0) == 0x12567
        && __builtin_ia32_pdep_si(0x12567, 0xFF00FFF0) == 0x12005670;
}
typedef u16 __attribute__((aligned(1))) u16u;
NI void fill16(void *to, u16 v, u64 n) {
    u16u *p = to;
#ifdef __x86_64__
    __asm__ volatile("rep stosw" : "+D"(p), "+c"(n) : "a"(v) : "memory");
#else
    while (n--) *p++ = v;
#endif
}
API u64 fx_fill(u64 *m, u64 a, u64 b, u64 c) {
    fill16((u16 *)m + (a & 127), (u16)c, b & 127);
    fill16((char *)m + 401, (u16)a, c & 31);
    return m[0] + m[63];
}
API u64 fx_swap(u64 *m, u64 a, u64 b, u64 c) {
    u32 x = (u32)a, y = (u32)b;
    u64 s = c, t = a;
#ifdef __x86_64__
    __asm__("xchgb %h0, %b0\n\t" "xchgl %0, %1\n\t" "xchgw %w0, %w1\n\t" "xchgq %2, %3\n\t" "xchgb %b0, %h1" : "+Q"(x), "+Q"(y), "+r"(s), "+r"(t));
#else
    x = (x & 0xFFFF0000u) | (x & 0xFF) << 8 | (x >> 8 & 0xFF);
    { const u32 z = x; x = y; y = z; }
    { const u32 z = x ^ y; x ^= z & 0xFFFF; y ^= z & 0xFFFF; }
    { const u64 z = s; s = t; t = z; }
    { const u32 z = x & 0xFF; x = (x & ~0xFFu) | (y >> 8 & 0xFF); y = (y & ~0xFF00u) | z << 8; }
#endif
    m[7] = x; m[8] = y; m[9] = s;
    return t;
}
API u64 fx_hint(u64 *m, u64 a, u64 b, u64 c) {
    u64 r = 0;
    for (u64 i = 0; i < 64; i++) {
        __builtin_prefetch(m + i + a % 100000, 0, 0); __builtin_prefetch((const char *)m - i * 4096, 0, 1); __builtin_prefetch(m + i * 512, 0, 2);
        __builtin_prefetch(m + i + 8, 0, 3); __builtin_prefetch(m + i + 1, 1, 3);
        r = r * 31 + (m[i] > b ? m[i] : c);
    }
    return r;
}

/* everything once, on overlapping parts of the memory, through internal calls */
API u64 fx_run(u64 *m, u64 a, u64 b, u64 c) {
    u64 r = fx_mul256(m, a, b, c);
    r = r * 3 + fx_add2(m, r, b, c); r = r * 3 + fx_cas(m, a, r, c); r = r * 3 + fx_bits(m, a, b, r); r = r * 3 + fx_subxor(m, r, b, c);
    r = r * 3 + fx_shift(m, a, r, b); r = r * 3 + fx_pext(m, r, a, b); r = r * 3 + fx_fill(m, c, r, a); r = r * 3 + fx_swap(m, r, c, a);
    return r * 3 + fx_hint(m, a, r, b);
}

#ifdef HEAP
#ifdef __x86_64__
__declspec(dllimport) void *malloc(u64);
__declspec(dllimport) void free(void *);
#else
#include <stdlib.h>
#endif
API u64 fx_heap(u64 *m, u64 a, u64 b, u64 c) {
    u64 *p = malloc(512), r;
    if (!p) return 0;
    for (int i = 0; i < 64; i++) p[i] = m[i];
    r = fx_run(p, a, b, c);
    for (int i = 0; i < 64; i++) m[i] = p[i];
    free(p);
    return r;
}
/* c = 0: a 24-byte block, and a 16-byte exchange half outside of it */
API u64 fx_heap_end(u64 *m, u64 a, u64 b, u64 c) {
    u64 *p = malloc(24 + c);
    if (!p) return 0;
    p[0] = a; p[1] = b;
    const u64 r = __sync_bool_compare_and_swap((u128 *)(p + 2), (u128)a, (u128)b);
    free(p);
    return r + m[0];
}
#endif
int start(void) { return 0; }
