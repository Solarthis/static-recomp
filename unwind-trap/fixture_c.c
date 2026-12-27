/* Assertions as compilers emit them: __builtin_trap() is ud2, __debugbreak() is int3. */
#include "fixture.h"
#define F(n) EX u64 n(u64 *m, u64 a, u64 b, u64 c); EX u64 n(u64 *m, u64 a, u64 b, u64 c)
#ifndef __aarch64__
EX void start(void);
EX void start(void) {}
#ifdef _MSC_VER
int _fltused = 0;                      /* the linker wants it where floats are used */
#endif
#endif

NI static u64 mix(u64 *m, u64 a, u64 b) { m[a & 7] ^= b * 0x9E3779B97F4A7C15ULL; return (a << 7 | a >> 57) + m[b & 7]; }
NI static __attribute__((noreturn)) void fail(u64 *m, u64 code) { m[63] = code; TRAP(); }
NI static u64 checked(u64 *m, u64 i) { if (i > 40) BREAK(); return m[i % 41]; }

F(uc_assert) { if (a % 23 == 5) TRAP(); return mix(m, a, b) + c; }
F(uc_break) { u64 r = mix(m, a, b); if ((r ^ c) % 11 == 3) BREAK(); return r - c; }
F(uc_divide) { if ((c & 7) == 0) TRAP(); m[1] = a / (c & 7); return b % (c & 7); }
F(uc_loop) {
    volatile u64 t[24];
    u64 r = c;
    for (u32 i = 0; i < 24; i++) t[i] = mix(m, a + i, b);
    for (u32 i = 0; i < 24; i++) { if (t[i] % 97 == 13) TRAP(); r = r * 31 + t[i]; }
    return r;
}
F(uc_switch) {
    switch (a % 9) {
    case 0: return b + c;
    case 1: return b ^ c;
    case 2: return mix(m, b, c);
    case 3: return b * 3 - c;
    case 4: BREAK(); return 0;
    case 5: return c >> (b & 31);
    case 6: return b | c;
    case 7: return m[b & 63];
    default: TRAP();
    }
}
F(uc_fail) { if ((b ^ c) % 13 == 1) fail(m, a); return mix(m, a, c) * 5 + b; }
F(uc_callee) { return checked(m, a % 44) + checked(m, b % 43) * c; }
F(uc_overflow) {
    u64 r;
    if (__builtin_add_overflow(a << 40, b << 38, &r) || __builtin_mul_overflow((c & 0xFFFF) + 1, (r >> 20) | 1, &r)) TRAP();
    return m[2] = r;
}
F(uc_recurse) {
    u64 t[4] = {a, b, c, 0};
    if ((a & 15) == 15) BREAK();
    if ((a & 15) > 11) return mix(m, b, c);
    t[3] = uc_recurse(m, a + 1 + (b & 2), b >> 1, c + 1);
    return t[0] * 3 + t[1] + (t[2] ^ t[3]);
}
F(uc_aligned) {
    _Alignas(64) volatile float v[16];
    float s = 0;
    for (u32 i = 0; i < 16; i++) v[i] = (float)((a >> i & 0xFF) + (b & 3));
    if (((u64)(__UINTPTR_TYPE__)v & 63) || (c & 31) == 7) TRAP();
    for (u32 i = 0; i < 16; i++) s += v[i];
    m[5] = (u64)s;
    return c + (u64)(s * 4.0f);
}
