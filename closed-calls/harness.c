#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H

uint64_t cc_direct_arg(uint32_t, uint64_t, uint64_t);
uint64_t cc_two_roots_a(uint64_t, uint64_t);
uint64_t cc_two_roots_b(uint64_t, uint64_t);
uint64_t cc_tail_arg(uint32_t, uint64_t, uint64_t);
uint64_t cc_recurse_arg(uint64_t, uint64_t, uint64_t);
double cc_with_import(uint32_t, double);
uint64_t cc_wide_12(uint32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

static uint64_t rng = 0xCAFEBABE12345678ULL;
static uint64_t xs(void) { uint64_t x = rng; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return rng = x; }
static uint64_t f64_bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static double ymm0_f64(const float y[8]) { double d; memcpy(&d, y, 8); return d; }

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *exe = argv[1];
    int rounds = (argc >= 3) ? atoi(argv[2]) : 200;

    X64MutInstance inst;
    char err[256] = {0};
    if (cc_instance_init_file(&inst, exe, err, sizeof err) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 3;
    }

    int checks = 0;
    for (int r = 0; r < rounds; r++) {
        uint64_t a = xs(), b = xs();
        uint32_t k = (uint32_t)r;

        IntegratedCall ic;
        /* 1. cc_direct_arg */
        memset(&ic, 0, sizeof ic);
        ic.arg[0] = k; ic.arg[1] = a; ic.arg[2] = b;
        cc_cc_direct_arg(&inst, &ic);
        if (ic.rax != cc_direct_arg(k, a, b)) return 10;
        checks++;

        /* 2. cc_two_roots_a & cc_two_roots_b */
        memset(&ic, 0, sizeof ic);
        ic.arg[0] = a; ic.arg[1] = b;
        cc_cc_two_roots_a(&inst, &ic);
        if (ic.rax != cc_two_roots_a(a, b)) return 11;
        checks++;

        memset(&ic, 0, sizeof ic);
        ic.arg[0] = a; ic.arg[1] = b;
        cc_cc_two_roots_b(&inst, &ic);
        if (ic.rax != cc_two_roots_b(a, b)) return 12;
        checks++;

        /* 3. cc_tail_arg */
        memset(&ic, 0, sizeof ic);
        ic.arg[0] = k; ic.arg[1] = a; ic.arg[2] = b;
        cc_cc_tail_arg(&inst, &ic);
        if (ic.rax != cc_tail_arg(k, a, b)) return 13;
        checks++;

        /* 4. cc_recurse_arg */
        uint64_t depth = (uint64_t)(r % 12);
        memset(&ic, 0, sizeof ic);
        ic.arg[0] = depth; ic.arg[1] = a; ic.arg[2] = b;
        cc_cc_recurse_arg(&inst, &ic);
        if (ic.rax != cc_recurse_arg(depth, a, b)) return 14;
        checks++;

        /* 5. cc_with_import */
        double x = (double)((int32_t)(a & 0xFFFF) - 32768) / 1024.0;
        memset(&ic, 0, sizeof ic);
        ic.arg[0] = k;
        memcpy(&ic.ymm[1][0], &x, 8);
        cc_cc_with_import(&inst, &ic);
        double got_d = ymm0_f64(ic.ymm0);
        double ref_d = cc_with_import(k, x);
        if (f64_bits(got_d) != f64_bits(ref_d)) {
            fprintf(stderr, "cc_with_import mismatch r=%d got=%.17g ref=%.17g\n", r, got_d, ref_d);
            return 15;
        }
        checks++;

        /* 6. cc_wide_12 via wide wrapper */
        IntegratedWideCall wc;
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 12;
        wc.arg[0] = k;
        for (int i = 1; i < 12; i++) wc.arg[i] = xs();
        cc_wide_cc_wide_12(&inst, &wc);
        uint64_t ref_w = cc_wide_12(k, wc.arg[1], wc.arg[2], wc.arg[3], wc.arg[4], wc.arg[5],
                                    wc.arg[6], wc.arg[7], wc.arg[8], wc.arg[9], wc.arg[10], wc.arg[11]);
        if (wc.rax != ref_w) return 16;
        checks++;
    }

    cc_instance_free(&inst);
    printf("PASS %d checks (%d rounds)\n", checks, rounds);
    return 0;
}
