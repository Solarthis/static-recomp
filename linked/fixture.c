/* Source-built Win64 fixture for static-recomp/linked.
 * Linked into a CRT-free PE32+ DLL by mingw-w64 and also compiled natively
 * for arm64 as the differential reference. Integer-only, no libc. */
#include <stdint.h>

#ifdef _WIN32
#define LK_EXPORT __declspec(dllexport)
#else
#define LK_EXPORT __attribute__((noinline))
#endif
#define LK_NOINLINE __attribute__((noinline))

/* ---- immutable data (.rdata) ---- */
static const int64_t k_poly[6] = {7, -3, 11, -13, 17, 5};
static const int16_t k_lut16[16] = {-32768, -1, 0, 1, 2, 3, 100, -100,
                                    32767, 12, -12, 999, -999, 4096, -4096, 7};
static const uint8_t k_crc8[256] = {
#define C8(i) (uint8_t)((((i) * 0x1Du) ^ ((i) >> 3) ^ ((i) << 5)) & 0xFFu)
#define C8x8(b) C8(b), C8(b + 1), C8(b + 2), C8(b + 3), C8(b + 4), C8(b + 5), C8(b + 6), C8(b + 7)
#define C8x64(b) C8x8(b), C8x8(b + 8), C8x8(b + 16), C8x8(b + 24), C8x8(b + 32), C8x8(b + 40), C8x8(b + 48), C8x8(b + 56)
    C8x64(0), C8x64(64), C8x64(128), C8x64(192)};
static const char k_text[] = "Static recompilation: x86-64 PE -> arm64, no stubs!";
static const uint32_t k_thresh[4] = {10u, 1000u, 100000u, 0x80000000u};
static const uint32_t k_divs[8] = {3, 7, 10, 13, 255, 1000, 65537, 0x7FFFFFFF};

static const char *const k_names[4] = {"alpha", "bravo-2", "charlie", ""}; /* pointers into .rdata */

/* ---- internal (non-exported) helpers ---- */
LK_NOINLINE static int64_t poly_eval(int64_t x) {
    uint64_t acc = 0;
    for (int i = 0; i < 6; i++) acc = acc * (uint64_t)x + (uint64_t)k_poly[i];
    return (int64_t)acc;
}

LK_NOINLINE static uint32_t crc_step(uint32_t crc, uint32_t byte) {
    return (uint32_t)k_crc8[(crc ^ byte) & 0xFFu] ^ (crc << 3) ^ (crc >> 29);
}

LK_NOINLINE static uint64_t mix6(uint64_t a, uint64_t b, uint64_t c,
                                 uint64_t d, uint64_t e, uint64_t f) {
    uint64_t x = (a ^ (b << 7)) + (c * 31u) - (d >> 3);
    x ^= (e + 0x9E3779B97F4A7C15ull) * (f | 1u);
    return x ^ (x >> 29);
}

LK_NOINLINE static uint32_t fib_rec(uint32_t n) {
    return n < 2 ? n : fib_rec(n - 1) + fib_rec(n - 2);
}

LK_NOINLINE static int class_of(uint32_t v) {
    int c = 0;
    for (int i = 0; i < 4; i++) c += v >= k_thresh[i];
    return c;
}

/* ---- exported entry points ---- */
LK_EXPORT int64_t lk_poly(int64_t x, int64_t y) {
    return poly_eval(x) ^ poly_eval(y + 1);
}

LK_EXPORT int32_t lk_lookup(int32_t idx, int32_t bias) {
    if ((uint32_t)idx >= 16u) return -1;
    return (int32_t)k_lut16[idx] * 3 + bias;
}

LK_EXPORT uint32_t lk_text_crc(uint32_t seed, uint32_t rounds) {
    uint32_t crc = seed;
    rounds &= 63u;
    for (uint32_t r = 0; r <= rounds; r++)
        for (const char *p = k_text; *p; p++) crc = crc_step(crc, (uint8_t)*p + r);
    return crc;
}

LK_EXPORT uint64_t lk_many(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                           uint64_t e, uint64_t f, uint64_t g) {
    uint64_t r = mix6(a, b, c, d, e, f);
    r += mix6(g, a, b, c, d, e) * 3u;
    return r ^ mix6(f, g, a ^ 1u, b, c, d);
}

LK_EXPORT uint32_t lk_fib(uint32_t n) {
    return fib_rec(n % 21u);
}

LK_EXPORT int32_t lk_sort_sum(uint32_t seed) {
    int32_t a[16];
    for (int i = 0; i < 16; i++) {
        seed = seed * 1103515245u + 12345u;
        a[i] = (int32_t)k_lut16[(seed >> 16) & 15u] ^ (int32_t)(seed >> 20);
    }
    for (int i = 1; i < 16; i++) {
        int32_t key = a[i];
        int j = i - 1;
        while (j >= 0 && a[j] > key) { a[j + 1] = a[j]; j--; }
        a[j + 1] = key;
    }
    uint32_t h = 0;
    for (int i = 0; i < 16; i++) h = h * 33u + (uint32_t)a[i];
    return (int32_t)h;
}

LK_EXPORT int32_t lk_classify(uint32_t v, int32_t w) {
    int c = class_of(v);
    int32_t lo = w < -5 ? -5 : w;
    int32_t hi = lo > 500 ? 500 : lo;
    return c * 1000 + hi + (v > (uint32_t)w ? 1 : 0);
}

LK_EXPORT uint64_t lk_divmix(uint64_t a, int32_t b) {
    uint64_t acc = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t d = k_divs[i];
        acc += (a / d) ^ (a % d);
        int32_t q = b / (int32_t)(d | 1u);
        acc += (uint64_t)(int64_t)q;
    }
    return acc;
}

/* Sign-flag branches/sets, 8/16-bit arithmetic and narrow stack arguments. */
LK_EXPORT int32_t lk_signs(int32_t a, int32_t b, int32_t c, int32_t d, int16_t e, int8_t f) {
    int32_t r = (a >= 0) * 5 + ((int32_t)((uint32_t)a - (uint32_t)b) >= 0 ? c : d);
    if ((a & b) >= 0) r ^= e;
    if ((int8_t)(f + (int8_t)c) < 0) r += 77;
    uint16_t s = (uint16_t)(e * 3 + f);
    uint8_t t = (uint8_t)(s >> 3);
    return (int32_t)((uint32_t)r + s - (uint32_t)(t ^ (uint8_t)d));
}

/* Every use of the sign flag after a - b, one result bit each. On Windows the exact opcodes are
 * forced, since compilers rarely emit jns/setns; elsewhere this is the plain C meaning. */
#ifdef _WIN32
#define LK_SIGN(name, T, op, reg) \
    LK_EXPORT uint32_t name(T a, T b) { \
        uint32_t r, t, one = 1; \
        __asm__("xorl %0, %0\n\t" \
                op " %" reg "4, %" reg "3\n\t" \
                "movl $0, %1\n\t" "setns %b0\n\t" \
                "cmovnsl %2, %1\n\t" "leal (%k0,%k1,2), %0\n\t" \
                "movl $0, %1\n\t" "sets %b1\n\t" "leal (%k0,%k1,4), %0\n\t" \
                "movl $0, %1\n\t" "cmovsl %2, %1\n\t" "leal (%k0,%k1,8), %0\n\t" \
                "movl $0, %1\n\t" "js 1f\n\t" "movl $16, %1\n" "1:\n\t" "leal (%k0,%k1), %0\n\t" \
                "movl $0, %1\n\t" "jns 2f\n\t" "movl $32, %1\n" "2:\n\t" "leal (%k0,%k1), %0" \
                : "=&q"(r), "=&q"(t) : "r"(one), "r"(a), "r"(b) : "cc"); \
        return r; \
    }
#else
#define LK_SIGN(name, T, op, reg) \
    LK_EXPORT uint32_t name(T a, T b) { \
        int neg = (T)(a - b) >> (sizeof(T) * 8 - 1) & 1; \
        return neg ? 4u | 8u | 32u : 1u | 2u | 16u; \
    }
#endif
LK_SIGN(lk_sign32, uint32_t, "cmpl", "k")
LK_SIGN(lk_sign64, uint64_t, "cmpq", "q")

/* Load a pointer from immutable data, then follow it. */
LK_EXPORT uint32_t lk_names(uint32_t i, uint32_t seed) {
    for (const char *p = k_names[i & 3u]; *p; p++) seed = crc_step(seed, (uint8_t)*p);
    return seed;
}

/* Helper that writes through a pointer to its caller's frame. */
LK_NOINLINE static void split(uint64_t v, uint32_t *lo, uint32_t *hi) {
    *lo = (uint32_t)v;
    *hi = (uint32_t)(v >> 32);
}
LK_EXPORT uint64_t lk_outparam(uint64_t v) {
    uint32_t lo, hi;
    split(v * 0x9E3779B97F4A7C15ull, &lo, &hi);
    return ((uint64_t)lo << 32 | hi) + lo;
}

/* Deliberately unsafe for some inputs: the translation must trap, not misbehave. */
LK_EXPORT int32_t lk_raw_index(int64_t i) { return k_lut16[i]; }
LK_EXPORT uint32_t lk_raw_write(uint32_t i) {
    ((volatile uint8_t *)(uintptr_t)k_crc8)[i] = 1;
    return i;
}
LK_EXPORT uint64_t lk_raw_div(uint64_t a, uint64_t b) { return a / b; }
LK_NOINLINE static void deep(uint64_t n, uint64_t *out) {
    uint64_t t = 1;
    if (n) deep(n - 1, &t);
    *out = t * 3u + n;
}
LK_EXPORT uint64_t lk_deep(uint64_t n) { uint64_t r; deep(n, &r); return r + 1; }

/* Compute-heavy export for the efficiency benchmark. */
LK_EXPORT uint64_t lk_bench(uint32_t n) {
    uint64_t acc = 0;
    for (uint32_t i = 0; i < n; i++) {
        acc += (uint64_t)crc_step((uint32_t)acc, i);
        acc ^= (uint64_t)k_lut16[i & 15u];
        acc += (uint64_t)class_of(i * 2654435761u);
    }
    return acc;
}
