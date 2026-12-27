/* Native arm64 differential test harness comparing lifted x86-64 functions
 * against reference behavior compiled directly from test_funcs.c.
 */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "build/lifted_x86_64.h"

/* Reference implementations from test_funcs.c */
int64_t  add_sub_mix(int64_t a, int64_t b, int64_t c);
uint64_t bitwise_mix(uint64_t a, uint64_t b);
uint64_t shift_mix(uint64_t x, uint32_t n);
int64_t  branch_clamp(int64_t x, int64_t lo, int64_t hi);
uint32_t u32_ops(uint32_t a, uint32_t b, uint32_t c);
uint64_t mul_hash64(uint64_t x);
uint32_t popcount64_loop(uint64_t x);
uint64_t gcd_u64(uint64_t a, uint64_t b);
int64_t  signed_div_mod_mix(int64_t a, int64_t b);
uint32_t collatz_steps(uint32_t n, uint32_t max_steps);
int64_t  helper_step(int64_t x, int64_t y);
int64_t  nested_eval(int64_t a, int64_t b, int64_t c);
int64_t  signed_ext_mix(int32_t a, int16_t b, uint8_t c);
int64_t  stack_frame_mix(int64_t a, int64_t b, int64_t c, int64_t d);

/* Deterministic SplitMix64 PRNG */
static uint64_t g_rng = 0xD1B54A32D192ED03ULL;
static uint64_t next_u64(void) {
    uint64_t z = (g_rng += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static const uint64_t EDGE_U64[] = {
    0ULL, 1ULL, 2ULL, 3ULL, 7ULL, 15ULL, 31ULL, 32ULL, 63ULL, 64ULL, 65ULL, 127ULL, 128ULL,
    0xFFULL, 0x100ULL, 0x7FFFULL, 0x8000ULL, 0xFFFFULL,
    0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL, 0x100000000ULL,
    0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL,
    0x0F0F0F0F0F0F0F0FULL, 0xF0F0F0F0F0F0F0F0ULL,
    0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
    0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL,
};
static const size_t N_EDGE = sizeof(EDGE_U64) / sizeof(EDGE_U64[0]);

static const uint32_t EDGE_U32[] = {
    0U, 1U, 2U, 3U, 7U, 15U, 31U, 32U, 63U, 64U, 65U, 127U, 255U, 256U,
    0x7FFFU, 0x8000U, 0xFFFFU, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFFEU, 0xFFFFFFFFU,
};
static const size_t N_EDGE32 = sizeof(EDGE_U32) / sizeof(EDGE_U32[0]);

static size_t g_total_tests = 0;
static size_t g_total_fails = 0;
static const size_t RANDOM_TRIALS = 10000;

static void check64(const char *fn, uint64_t got, uint64_t exp, size_t *pass, size_t *fail,
                    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    g_total_tests++;
    if (got == exp) {
        (*pass)++;
    } else {
        (*fail)++;
        g_total_fails++;
        if (*fail <= 5) {
            fprintf(stderr, "FAIL %s(0x%llx, 0x%llx, 0x%llx, 0x%llx): got 0x%llx, expected 0x%llx\n",
                    fn,
                    (unsigned long long)a0, (unsigned long long)a1,
                    (unsigned long long)a2, (unsigned long long)a3,
                    (unsigned long long)got, (unsigned long long)exp);
        }
    }
}

static void check32(const char *fn, uint32_t got, uint32_t exp, size_t *pass, size_t *fail,
                    uint64_t a0, uint64_t a1, uint64_t a2) {
    check64(fn, (uint64_t)got, (uint64_t)exp, pass, fail, a0, a1, a2, 0);
}

static void report_fn(const char *fn, size_t pass, size_t fail) {
    printf("  [%-20s] %6zu passed, %zu failed\n", fn, pass, fail);
}

int main(void) {
    size_t pass, fail;

    printf("Running differential tests (edge + %zu random per function):\n", RANDOM_TRIALS);

    /* 1. add_sub_mix */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        for (size_t j = 0; j < N_EDGE; j += 3) {
            int64_t a = (int64_t)EDGE_U64[i], b = (int64_t)EDGE_U64[j], c = (int64_t)EDGE_U64[(i + j) % N_EDGE];
            check64("add_sub_mix", lifted_add_sub_mix((uint64_t)a, (uint64_t)b, (uint64_t)c, 0, 0, 0),
                    (uint64_t)add_sub_mix(a, b, c), &pass, &fail, (uint64_t)a, (uint64_t)b, (uint64_t)c, 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        int64_t a = (int64_t)next_u64(), b = (int64_t)next_u64(), c = (int64_t)next_u64();
        check64("add_sub_mix", lifted_add_sub_mix((uint64_t)a, (uint64_t)b, (uint64_t)c, 0, 0, 0),
                (uint64_t)add_sub_mix(a, b, c), &pass, &fail, (uint64_t)a, (uint64_t)b, (uint64_t)c, 0);
    }
    report_fn("add_sub_mix", pass, fail);

    /* 2. bitwise_mix */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        for (size_t j = 0; j < N_EDGE; j++) {
            uint64_t a = EDGE_U64[i], b = EDGE_U64[j];
            check64("bitwise_mix", lifted_bitwise_mix(a, b, 0, 0, 0, 0),
                    bitwise_mix(a, b), &pass, &fail, a, b, 0, 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t a = next_u64(), b = next_u64();
        check64("bitwise_mix", lifted_bitwise_mix(a, b, 0, 0, 0, 0),
                bitwise_mix(a, b), &pass, &fail, a, b, 0, 0);
    }
    report_fn("bitwise_mix", pass, fail);

    /* 3. shift_mix */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        for (size_t j = 0; j < N_EDGE32; j++) {
            uint64_t x = EDGE_U64[i];
            uint32_t n = EDGE_U32[j];
            check64("shift_mix", lifted_shift_mix(x, n, 0, 0, 0, 0),
                    shift_mix(x, n), &pass, &fail, x, n, 0, 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t x = next_u64();
        uint32_t n = (uint32_t)next_u64();
        check64("shift_mix", lifted_shift_mix(x, n, 0, 0, 0, 0),
                shift_mix(x, n), &pass, &fail, x, n, 0, 0);
    }
    report_fn("shift_mix", pass, fail);

    /* 4. branch_clamp */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i += 2) {
        for (size_t j = 0; j < N_EDGE; j += 5) {
            for (size_t k = 0; k < N_EDGE; k += 5) {
                int64_t x = (int64_t)EDGE_U64[i], lo = (int64_t)EDGE_U64[j], hi = (int64_t)EDGE_U64[k];
                check64("branch_clamp", lifted_branch_clamp((uint64_t)x, (uint64_t)lo, (uint64_t)hi, 0, 0, 0),
                        (uint64_t)branch_clamp(x, lo, hi), &pass, &fail, (uint64_t)x, (uint64_t)lo, (uint64_t)hi, 0);
            }
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        int64_t x = (int64_t)next_u64(), lo = (int64_t)next_u64(), hi = (int64_t)next_u64();
        check64("branch_clamp", lifted_branch_clamp((uint64_t)x, (uint64_t)lo, (uint64_t)hi, 0, 0, 0),
                (uint64_t)branch_clamp(x, lo, hi), &pass, &fail, (uint64_t)x, (uint64_t)lo, (uint64_t)hi, 0);
    }
    report_fn("branch_clamp", pass, fail);

    /* 5. u32_ops (verify 32-bit return is zero-extended cleanly in upper bits too) */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE32; i++) {
        for (size_t j = 0; j < N_EDGE32; j += 3) {
            uint32_t a = EDGE_U32[i], b = EDGE_U32[j], c = EDGE_U32[(i + j) % N_EDGE32];
            /* Pass dirty upper 32 bits to verify 32-bit ops ignore upper garbage. */
            uint64_t ga = a | 0xDEADBEEF00000000ULL;
            uint64_t gb = b | 0xCAFEBABE00000000ULL;
            uint64_t gc = c | 0x1234567800000000ULL;
            check32("u32_ops", (uint32_t)lifted_u32_ops(ga, gb, gc, 0, 0, 0),
                    u32_ops(a, b, c), &pass, &fail, a, b, c);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint32_t a = (uint32_t)next_u64(), b = (uint32_t)next_u64(), c = (uint32_t)next_u64();
        check32("u32_ops", (uint32_t)lifted_u32_ops(a, b, c, 0, 0, 0),
                u32_ops(a, b, c), &pass, &fail, a, b, c);
    }
    report_fn("u32_ops", pass, fail);

    /* 6. mul_hash64 */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        uint64_t x = EDGE_U64[i];
        check64("mul_hash64", lifted_mul_hash64(x, 0, 0, 0, 0, 0),
                mul_hash64(x), &pass, &fail, x, 0, 0, 0);
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t x = next_u64();
        check64("mul_hash64", lifted_mul_hash64(x, 0, 0, 0, 0, 0),
                mul_hash64(x), &pass, &fail, x, 0, 0, 0);
    }
    report_fn("mul_hash64", pass, fail);

    /* 7. popcount64_loop */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        uint64_t x = EDGE_U64[i];
        check32("popcount64_loop", (uint32_t)lifted_popcount64_loop(x, 0, 0, 0, 0, 0),
                popcount64_loop(x), &pass, &fail, x, 0, 0);
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t x = next_u64();
        check32("popcount64_loop", (uint32_t)lifted_popcount64_loop(x, 0, 0, 0, 0, 0),
                popcount64_loop(x), &pass, &fail, x, 0, 0);
    }
    report_fn("popcount64_loop", pass, fail);

    /* 8. gcd_u64 */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        for (size_t j = 0; j < N_EDGE; j++) {
            uint64_t a = EDGE_U64[i], b = EDGE_U64[j];
            check64("gcd_u64", lifted_gcd_u64(a, b, 0, 0, 0, 0),
                    gcd_u64(a, b), &pass, &fail, a, b, 0, 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint64_t a = next_u64(), b = next_u64();
        if ((i & 3U) == 0U) { a &= 0xFFFFFFFFULL; b &= 0xFFFFFFFFULL; } /* exercise 32-bit div path */
        check64("gcd_u64", lifted_gcd_u64(a, b, 0, 0, 0, 0),
                gcd_u64(a, b), &pass, &fail, a, b, 0, 0);
    }
    report_fn("gcd_u64", pass, fail);

    /* 9. signed_div_mod_mix */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        for (size_t j = 0; j < N_EDGE; j++) {
            int64_t a = (int64_t)EDGE_U64[i], b = (int64_t)EDGE_U64[j];
            check64("signed_div_mod_mix", lifted_signed_div_mod_mix((uint64_t)a, (uint64_t)b, 0, 0, 0, 0),
                    (uint64_t)signed_div_mod_mix(a, b), &pass, &fail, (uint64_t)a, (uint64_t)b, 0, 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        int64_t a = (int64_t)next_u64(), b = (int64_t)next_u64();
        if ((i & 3U) == 0U) { a &= 0xFFFFFFFFLL; b &= 0xFFFFFFFFLL; } /* exercise 32-bit div fast path */
        check64("signed_div_mod_mix", lifted_signed_div_mod_mix((uint64_t)a, (uint64_t)b, 0, 0, 0, 0),
                (uint64_t)signed_div_mod_mix(a, b), &pass, &fail, (uint64_t)a, (uint64_t)b, 0, 0);
    }
    report_fn("signed_div_mod_mix", pass, fail);

    /* 10. collatz_steps */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE32; i++) {
        uint32_t max_s[] = {0U, 1U, 2U, 10U, 100U, 1000U};
        for (size_t j = 0; j < sizeof(max_s) / sizeof(max_s[0]); j++) {
            uint32_t n = EDGE_U32[i];
            check32("collatz_steps", (uint32_t)lifted_collatz_steps(n, max_s[j], 0, 0, 0, 0),
                    collatz_steps(n, max_s[j]), &pass, &fail, n, max_s[j], 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        uint32_t n = (uint32_t)next_u64();
        uint32_t max_s = (uint32_t)(next_u64() % 500U);
        check32("collatz_steps", (uint32_t)lifted_collatz_steps(n, max_s, 0, 0, 0, 0),
                collatz_steps(n, max_s), &pass, &fail, n, max_s, 0);
    }
    report_fn("collatz_steps", pass, fail);

    /* 11. helper_step */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i++) {
        for (size_t j = 0; j < N_EDGE; j += 3) {
            int64_t x = (int64_t)EDGE_U64[i], y = (int64_t)EDGE_U64[j];
            check64("helper_step", lifted_helper_step((uint64_t)x, (uint64_t)y, 0, 0, 0, 0),
                    (uint64_t)helper_step(x, y), &pass, &fail, (uint64_t)x, (uint64_t)y, 0, 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        int64_t x = (int64_t)next_u64(), y = (int64_t)next_u64();
        check64("helper_step", lifted_helper_step((uint64_t)x, (uint64_t)y, 0, 0, 0, 0),
                (uint64_t)helper_step(x, y), &pass, &fail, (uint64_t)x, (uint64_t)y, 0, 0);
    }
    report_fn("helper_step", pass, fail);

    /* 12. nested_eval (intra-object call + relocation + callee-saved push/pop) */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i += 2) {
        for (size_t j = 0; j < N_EDGE; j += 4) {
            int64_t a = (int64_t)EDGE_U64[i], b = (int64_t)EDGE_U64[j], c = (int64_t)EDGE_U64[(i + j) % N_EDGE];
            check64("nested_eval", lifted_nested_eval((uint64_t)a, (uint64_t)b, (uint64_t)c, 0, 0, 0),
                    (uint64_t)nested_eval(a, b, c), &pass, &fail, (uint64_t)a, (uint64_t)b, (uint64_t)c, 0);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        int64_t a = (int64_t)next_u64(), b = (int64_t)next_u64(), c = (int64_t)next_u64();
        check64("nested_eval", lifted_nested_eval((uint64_t)a, (uint64_t)b, (uint64_t)c, 0, 0, 0),
                (uint64_t)nested_eval(a, b, c), &pass, &fail, (uint64_t)a, (uint64_t)b, (uint64_t)c, 0);
    }
    report_fn("nested_eval", pass, fail);

    /* 13. signed_ext_mix (SysV AMD64 caller ABI sign-extends int16_t -> 32-bit, zero-extends uint8_t) */
    pass = fail = 0;
    int16_t e16[] = {0, 1, -1, 127, -128, 32767, -32768, 0x1234, -0x5678};
    uint8_t e8[] = {0, 1, 2, 127, 128, 254, 255};
    for (size_t i = 0; i < N_EDGE32; i++) {
        for (size_t j = 0; j < sizeof(e16) / sizeof(e16[0]); j++) {
            for (size_t k = 0; k < sizeof(e8) / sizeof(e8[0]); k++) {
                int32_t a = (int32_t)EDGE_U32[i];
                int16_t b = e16[j];
                uint8_t c = e8[k];
                uint64_t r = lifted_signed_ext_mix(
                    (uint64_t)(uint32_t)a,
                    (uint64_t)(uint32_t)(int32_t)b,
                    (uint64_t)c, 0, 0, 0);
                check64("signed_ext_mix", r, (uint64_t)signed_ext_mix(a, b, c),
                        &pass, &fail, (uint64_t)(uint32_t)a, (uint64_t)(uint16_t)b, c, 0);
            }
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        int32_t a = (int32_t)(uint32_t)next_u64();
        int16_t b = (int16_t)(uint16_t)next_u64();
        uint8_t c = (uint8_t)next_u64();
        uint64_t r = lifted_signed_ext_mix(
            (uint64_t)(uint32_t)a,
            (uint64_t)(uint32_t)(int32_t)b,
            (uint64_t)c, 0, 0, 0);
        check64("signed_ext_mix", r, (uint64_t)signed_ext_mix(a, b, c),
                &pass, &fail, (uint64_t)(uint32_t)a, (uint64_t)(uint16_t)b, c, 0);
    }
    report_fn("signed_ext_mix", pass, fail);

    /* 14. stack_frame_mix (simulated stack frame rbp/rsp memory ops) */
    pass = fail = 0;
    for (size_t i = 0; i < N_EDGE; i += 2) {
        for (size_t j = 0; j < N_EDGE; j += 4) {
            int64_t a = (int64_t)EDGE_U64[i], b = (int64_t)EDGE_U64[j];
            int64_t c = (int64_t)EDGE_U64[(i + 5) % N_EDGE], d = (int64_t)EDGE_U64[(j + 7) % N_EDGE];
            check64("stack_frame_mix",
                    lifted_stack_frame_mix((uint64_t)a, (uint64_t)b, (uint64_t)c, (uint64_t)d, 0, 0),
                    (uint64_t)stack_frame_mix(a, b, c, d),
                    &pass, &fail, (uint64_t)a, (uint64_t)b, (uint64_t)c, (uint64_t)d);
        }
    }
    for (size_t i = 0; i < RANDOM_TRIALS; i++) {
        int64_t a = (int64_t)next_u64(), b = (int64_t)next_u64();
        int64_t c = (int64_t)next_u64(), d = (int64_t)next_u64();
        check64("stack_frame_mix",
                lifted_stack_frame_mix((uint64_t)a, (uint64_t)b, (uint64_t)c, (uint64_t)d, 0, 0),
                (uint64_t)stack_frame_mix(a, b, c, d),
                &pass, &fail, (uint64_t)a, (uint64_t)b, (uint64_t)c, (uint64_t)d);
    }
    report_fn("stack_frame_mix", pass, fail);

    printf("TOTAL: %zu cases, %zu passed, %zu failed\n",
           g_total_tests, g_total_tests - g_total_fails, g_total_fails);
    return (g_total_fails == 0) ? 0 : 1;
}
