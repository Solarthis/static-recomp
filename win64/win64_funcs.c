/* Original small connected Win64 integer functions (freestanding, no SDK headers). */

typedef unsigned long long w_u64;
typedef long long w_i64;
typedef unsigned int w_u32;

__attribute__((noinline))
w_u64 w64_leaf_mix(w_u64 a, w_u64 b) {
    w_u64 x = (a ^ (b << 11)) + (b >> 5);
    return x ^ (a * 0x9E3779B97F4A7C15ULL);
}

__attribute__((noinline))
w_i64 w64_clamp_i64(w_i64 x, w_i64 lo, w_i64 hi) {
    if (lo > hi) {
        w_i64 t = lo;
        lo = hi;
        hi = t;
    }
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

__attribute__((noinline))
w_u64 w64_gcd_u64(w_u64 a, w_u64 b) {
    while (b != 0) {
        w_u64 r = a % b;
        a = b;
        b = r;
    }
    return a;
}

__attribute__((noinline))
w_u64 w64_combine4(w_u64 a, w_u64 b, w_u64 c, w_u64 d) {
    w_u64 t0 = w64_leaf_mix(a, b);
    w_u64 t1 = w64_leaf_mix(c, d);
    return (t0 + t1) ^ (t0 >> 7);
}

__attribute__((noinline))
w_u64 w64_sum6(w_u64 a, w_u64 b, w_u64 c, w_u64 d, w_u64 e, w_u64 f) {
    w_u64 mid = w64_combine4(a + e, b ^ f, c - e, d + f);
    return mid + (e * 13ULL) - (f * 7ULL);
}

w_u64 w64_pipeline(w_u64 a, w_u64 b, w_u64 c, w_u64 d, w_u64 e, w_u64 f) {
    w_u64 s = w64_sum6(a, b, c, d, e, f);
    w_i64 clamped = w64_clamp_i64((w_i64)s, (w_i64)e, (w_i64)f);
    w_u64 g = w64_gcd_u64(a | 1ULL, b | 1ULL);
    return w64_leaf_mix((w_u64)clamped ^ g, s + e);
}
