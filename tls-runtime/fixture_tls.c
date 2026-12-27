/* Static TLS without callbacks: plain and atomic access by compiled code. Every function is u64 f(u64 a, u64 b). */
#include "fixture.h"

TLS int32_t t_i32 = 0x12345678;
TLS u64 t_arr[8] = {11, 22, 33, 44, 55, 66, 77, 88};
TLS uint8_t t_bytes[24] = "static thread template";
TLS u64 t_counter = 1000;
TLS uint32_t t_c32 = 0xFFFFFFF0u;
TLS uint16_t t_c16 = 65530;
TLS uint8_t t_c8 = 250;
TLS u64 t_zero[16];
TLS u64 t_bits;
GLOBAL u64 g_counter = 500;

static KEEP u64 leaf(u64 v) { t_zero[v & 15] += v; return t_zero[v & 15]; }

API(ft_get)(u64 i, u64 b) { (void)b; return t_arr[i & 7]; }
API(ft_set)(u64 i, u64 v) { t_arr[i & 7] = v; return t_arr[(i + 1) & 7]; }
API(ft_i32)(u64 a, u64 b) { t_i32 = (int32_t)((uint32_t)t_i32 * 3u + (uint32_t)a); return (u64)(int64_t)t_i32 ^ b; }
API(ft_byte)(u64 i, u64 v) { u64 old = t_bytes[i % 24]; t_bytes[i % 24] = (uint8_t)(old + v); return old; }
API(ft_cross)(u64 a, u64 b) { u64 x = leaf(a) + leaf(b); t_arr[a & 7] ^= x; return x + leaf(x); }
static KEEP u64 down(u64 n, u64 v) { t_arr[n & 7] += v; return n ? down(n - 1, v * 3 + 1) + t_arr[n & 7] : v; }
API(ft_depth)(u64 a, u64 b) { return down(a & 15, b); }
API(ft_xadd64)(u64 v, u64 b) { return __atomic_fetch_add(&t_counter, v, __ATOMIC_SEQ_CST) + b; }
API(ft_xadd32)(u64 v, u64 b) { return __atomic_fetch_add(&t_c32, (uint32_t)v, __ATOMIC_SEQ_CST) + b; }
API(ft_xadd16)(u64 v, u64 b) { return (u64)__atomic_fetch_add(&t_c16, (uint16_t)v, __ATOMIC_SEQ_CST) + b; }
API(ft_xadd8)(u64 v, u64 b) { return (u64)__atomic_fetch_add(&t_c8, (uint8_t)v, __ATOMIC_SEQ_CST) + b; }
API(ft_swap)(u64 i, u64 v) { return __atomic_exchange_n(&t_arr[i & 7], v, __ATOMIC_SEQ_CST); }
API(ft_cas)(u64 v, u64 hit) {
    u64 want = (hit & 1) ? t_counter : v;
    int ok = __atomic_compare_exchange_n(&t_counter, &want, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return want * 2 + (u64)ok;
}
API(ft_fetch_or)(u64 v, u64 b) { return __atomic_fetch_or(&t_bits, v, __ATOMIC_SEQ_CST) ^ b; }       /* cmpxchg loop */
API(ft_quiet)(u64 v, u64 b) {                                                                        /* results unused */
    __atomic_fetch_or(&t_bits, v, __ATOMIC_SEQ_CST);
    __atomic_fetch_and(&t_bits, ~b, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&t_zero[3], v, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&t_zero[4], 1, __ATOMIC_SEQ_CST);
    __atomic_fetch_sub(&t_zero[5], 1, __ATOMIC_SEQ_CST);
    return t_bits;
}
API(ft_global)(u64 v, u64 b) { return __atomic_fetch_add(&g_counter, v, __ATOMIC_SEQ_CST) + __atomic_fetch_add(&t_counter, b, __ATOMIC_SEQ_CST); }
API(ft_digest)(u64 a, u64 b) {
    u64 h = a ^ b;
    for (int i = 0; i < 8; i++) h = h * 31 + t_arr[i];
    for (int i = 0; i < 16; i++) h = h * 31 + t_zero[i];
    for (int i = 0; i < 24; i++) h = h * 31 + t_bytes[i];
    return (((((h * 31 + (uint32_t)t_i32) * 31 + t_counter) * 31 + t_c32) * 31 + t_c16) * 31 + t_c8) * 31 + t_bits + g_counter;
}

#ifdef REFERENCE
#include <string.h>
void ref_reset(void) {
    static const u64 arr[8] = {11, 22, 33, 44, 55, 66, 77, 88};
    t_i32 = 0x12345678; memcpy(t_arr, arr, sizeof arr); memcpy(t_bytes, "static thread template", 23); t_bytes[23] = 0;
    t_counter = 1000; t_c32 = 0xFFFFFFF0u; t_c16 = 65530; t_c8 = 250; memset(t_zero, 0, sizeof t_zero); t_bits = 0; g_counter = 500;
}
#endif
