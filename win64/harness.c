/* Native arm64 differential harness for Win64 COFF lifted functions. */
#include <stdint.h>
#include <stdio.h>

#include "build/lifted_win64.h"

typedef unsigned long long w_u64;
typedef long long w_i64;

w_u64 w64_leaf_mix(w_u64 a, w_u64 b);
w_i64 w64_clamp_i64(w_i64 x, w_i64 lo, w_i64 hi);
w_u64 w64_gcd_u64(w_u64 a, w_u64 b);
w_u64 w64_combine4(w_u64 a, w_u64 b, w_u64 c, w_u64 d);
w_u64 w64_sum6(w_u64 a, w_u64 b, w_u64 c, w_u64 d, w_u64 e, w_u64 f);
w_u64 w64_pipeline(w_u64 a, w_u64 b, w_u64 c, w_u64 d, w_u64 e, w_u64 f);

static uint64_t g_rng = 0x9E3779B97F4A7C15ULL;
static uint64_t next_u64(void) {
    uint64_t z = (g_rng += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static const uint64_t EDGES[] = {
    0ULL, 1ULL, 2ULL, 7ULL, 31ULL, 63ULL, 64ULL,
    0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
    0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL,
    0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
    0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL,
};
static const size_t N_EDGES = sizeof(EDGES) / sizeof(EDGES[0]);
static const size_t RANDOM_TRIALS = 10000;

static size_t g_total = 0, g_fails = 0;

static void check(const char *fn, uint64_t got, uint64_t exp, size_t *p, size_t *f) {
    g_total++;
    if (got == exp) {
        (*p)++;
    } else {
        (*f)++;
        g_fails++;
        if (*f <= 5) {
            fprintf(stderr, "FAIL %s: got 0x%llx exp 0x%llx\n",
                    fn, (unsigned long long)got, (unsigned long long)exp);
        }
    }
}

int main(void) {
    size_t p, f;

    p = f = 0;
    for (size_t i = 0; i < N_EDGES; i++)
        for (size_t j = 0; j < N_EDGES; j++)
            check("w64_leaf_mix", w64l_w64_leaf_mix(EDGES[i], EDGES[j], 0, 0, 0, 0),
                  w64_leaf_mix(EDGES[i], EDGES[j]), &p, &f);
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t a = next_u64(), b = next_u64();
        check("w64_leaf_mix", w64l_w64_leaf_mix(a, b, 0, 0, 0, 0), w64_leaf_mix(a, b), &p, &f);
    }
    printf("  [w64_leaf_mix]  %6zu passed, %zu failed\n", p, f);

    p = f = 0;
    for (size_t i = 0; i < N_EDGES; i += 2)
        for (size_t j = 0; j < N_EDGES; j += 2) {
            w_i64 x = (w_i64)EDGES[i], lo = (w_i64)EDGES[j], hi = (w_i64)EDGES[(i + j) % N_EDGES];
            check("w64_clamp_i64", w64l_w64_clamp_i64((uint64_t)x, (uint64_t)lo, (uint64_t)hi, 0, 0, 0),
                  (uint64_t)w64_clamp_i64(x, lo, hi), &p, &f);
        }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        w_i64 x = (w_i64)next_u64(), lo = (w_i64)next_u64(), hi = (w_i64)next_u64();
        check("w64_clamp_i64", w64l_w64_clamp_i64((uint64_t)x, (uint64_t)lo, (uint64_t)hi, 0, 0, 0),
              (uint64_t)w64_clamp_i64(x, lo, hi), &p, &f);
    }
    printf("  [w64_clamp_i64] %6zu passed, %zu failed\n", p, f);

    p = f = 0;
    for (size_t i = 0; i < N_EDGES; i++)
        for (size_t j = 0; j < N_EDGES; j++)
            check("w64_gcd_u64", w64l_w64_gcd_u64(EDGES[i], EDGES[j], 0, 0, 0, 0),
                  w64_gcd_u64(EDGES[i], EDGES[j]), &p, &f);
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t a = next_u64(), b = next_u64();
        if ((i & 3U) == 0U) { a &= 0xFFFFFFFFULL; b &= 0xFFFFFFFFULL; }
        check("w64_gcd_u64", w64l_w64_gcd_u64(a, b, 0, 0, 0, 0), w64_gcd_u64(a, b), &p, &f);
    }
    printf("  [w64_gcd_u64]   %6zu passed, %zu failed\n", p, f);

    p = f = 0;
    for (size_t i = 0; i < N_EDGES; i += 2)
        for (size_t j = 0; j < N_EDGES; j += 2) {
            uint64_t a = EDGES[i], b = EDGES[j], c = EDGES[(i + 3) % N_EDGES], d = EDGES[(j + 5) % N_EDGES];
            check("w64_combine4", w64l_w64_combine4(a, b, c, d, 0, 0),
                  w64_combine4(a, b, c, d), &p, &f);
        }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t a = next_u64(), b = next_u64(), c = next_u64(), d = next_u64();
        check("w64_combine4", w64l_w64_combine4(a, b, c, d, 0, 0), w64_combine4(a, b, c, d), &p, &f);
    }
    printf("  [w64_combine4]  %6zu passed, %zu failed\n", p, f);

    p = f = 0;
    for (size_t i = 0; i < N_EDGES; i += 2)
        for (size_t j = 0; j < N_EDGES; j += 2) {
            uint64_t a = EDGES[i], b = EDGES[j], c = EDGES[(i + 1) % N_EDGES];
            uint64_t d = EDGES[(j + 2) % N_EDGES], e = EDGES[(i + 7) % N_EDGES], fv = EDGES[(j + 9) % N_EDGES];
            check("w64_sum6", w64l_w64_sum6(a, b, c, d, e, fv),
                  w64_sum6(a, b, c, d, e, fv), &p, &f);
        }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t a = next_u64(), b = next_u64(), c = next_u64();
        uint64_t d = next_u64(), e = next_u64(), fv = next_u64();
        check("w64_sum6", w64l_w64_sum6(a, b, c, d, e, fv), w64_sum6(a, b, c, d, e, fv), &p, &f);
    }
    printf("  [w64_sum6]      %6zu passed, %zu failed\n", p, f);

    p = f = 0;
    for (size_t i = 0; i < N_EDGES; i += 2)
        for (size_t j = 0; j < N_EDGES; j += 2) {
            uint64_t a = EDGES[i], b = EDGES[j], c = EDGES[(i + 4) % N_EDGES];
            uint64_t d = EDGES[(j + 6) % N_EDGES], e = EDGES[(i + 11) % N_EDGES], fv = EDGES[(j + 13) % N_EDGES];
            check("w64_pipeline", w64l_w64_pipeline(a, b, c, d, e, fv),
                  w64_pipeline(a, b, c, d, e, fv), &p, &f);
        }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t a = next_u64(), b = next_u64(), c = next_u64();
        uint64_t d = next_u64(), e = next_u64(), fv = next_u64();
        check("w64_pipeline", w64l_w64_pipeline(a, b, c, d, e, fv), w64_pipeline(a, b, c, d, e, fv), &p, &f);
    }
    printf("  [w64_pipeline]  %6zu passed, %zu failed\n", p, f);

    printf("WIN64 TOTAL: %zu cases, %zu passed, %zu failed\n", g_total, g_total - g_fails, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
