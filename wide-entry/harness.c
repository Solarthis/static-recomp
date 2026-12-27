#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H

/* Native ARM64 reference prototypes (compiled directly from fixture_wide.c on arm64). */
uint64_t std_sum8(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t wide_sum16(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t wide_sum32(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
double wide_mix16(uint64_t, double, float, uint64_t, double, uint64_t, float, double,
                  uint64_t, float, double, uint64_t, double, float, uint64_t, double);
uint64_t wide_shadow_align(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                           uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t wide_recurse(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                      uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t wide_buffer_mix(uint32_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                         uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                         uint64_t, const uint32_t *, uint64_t, uint64_t);
uint64_t wide_tail_20(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                      uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                      uint64_t, uint64_t, uint64_t, uint64_t);

static uint64_t rng_state = 0x123456789ABCDEF0ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng_state = x;
}

static uint64_t f64_bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static uint64_t f32_bits(float f) { uint32_t u = 0; memcpy(&u, &f, 4); return u; }
static double ymm0_f64(const float y[8]) { double d; memcpy(&d, y, 8); return d; }

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *exe = argv[1];
    const char *mode = (argc >= 3) ? argv[2] : "all";

    X64MutInstance inst;
    char err[256] = {0};
    if (we_instance_init_file(&inst, exe, err, sizeof err) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 3;
    }

    /* Negative trap modes (invoked by test_wide_entry.py expecting non-zero exit). */
    if (strcmp(mode, "trap_arg_count") == 0) {
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        c.arg_count = INTEGRATED_WIDE_MAX_ARGS + 1u;
        we_wide_wide_sum16(&inst, &c);
        return 0;
    }
    if (strcmp(mode, "trap_arg_count_neg") == 0) {
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        c.arg_count = (uint32_t)-1;
        we_wide_wide_sum16(&inst, &c);
        return 0;
    }
    if (strcmp(mode, "trap_buf_too_big") == 0) {
        uint8_t tmp[16] = {0};
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        c.buffer = tmp;
        c.buffer_size = INTEGRATED_BUFFER_SIZE + 1u;
        we_wide_wide_sum16(&inst, &c);
        return 0;
    }
    if (strcmp(mode, "trap_buf_null") == 0) {
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        c.buffer = NULL;
        c.buffer_size = 16u;
        we_wide_wide_sum16(&inst, &c);
        return 0;
    }
    if (strcmp(mode, "trap_call_null") == 0) {
        we_wide_wide_sum16(&inst, NULL);
        return 0;
    }
    if (strcmp(mode, "trap_inst_null") == 0) {
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        we_wide_wide_sum16(NULL, &c);
        return 0;
    }
    if (strcmp(mode, "trap_inst_freed") == 0) {
        we_instance_free(&inst);
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        we_wide_wide_sum16(&inst, &c);
        return 0;
    }
    if (strcmp(mode, "trap_oob_canary") == 0) {
        uint8_t small[16] = {0};
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        c.buffer = small;
        c.buffer_size = sizeof small;
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = sizeof small; /* 1 byte past end -> hits 0xC3 canary! */
        we_wide_wide_oob_buf(&inst, &c);
        return 0;
    }
    if (strcmp(mode, "trap_oob_before_buf") == 0) {
        uint8_t small[16] = {0};
        IntegratedWideCall c;
        memset(&c, 0, sizeof c);
        c.buffer = small;
        c.buffer_size = sizeof small;
        c.arg[0] = INTEGRATED_BUFFER - 1ULL; /* 1 byte before buffer -> hits 192B canary gap! */
        c.arg[1] = 0;
        we_wide_wide_oob_buf(&inst, &c);
        return 0;
    }

    int checks = 0;
    const int rounds = (argc >= 4) ? atoi(argv[3]) : 200;

    for (int r = 0; r < rounds; r++) {
        uint64_t a[32];
        for (int i = 0; i < 32; i++) a[i] = xorshift64();

        /* 1. Standard 8-arg wrapper compatibility */
        IntegratedCall ic;
        memset(&ic, 0, sizeof ic);
        memcpy(ic.arg, a, 8 * sizeof(uint64_t));
        we_std_sum8(&inst, &ic);
        uint64_t ref8 = std_sum8(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
        if (ic.rax != ref8) { fprintf(stderr, "std_sum8 mismatch r=%d\n", r); return 10; }
        checks++;

        /* 2. Same 8-arg function via wide wrapper with explicit arg_count=8 */
        IntegratedWideCall wc;
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 8;
        memcpy(wc.arg, a, 8 * sizeof(uint64_t));
        we_wide_std_sum8(&inst, &wc);
        if (wc.rax != ref8) { fprintf(stderr, "wide_std_sum8 mismatch r=%d\n", r); return 11; }
        checks++;

        /* 3. 16-arg integer (arg_count=16) */
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 16;
        memcpy(wc.arg, a, 16 * sizeof(uint64_t));
        we_wide_wide_sum16(&inst, &wc);
        uint64_t ref16 = wide_sum16(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
                                    a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]);
        if (wc.rax != ref16) { fprintf(stderr, "wide_sum16 mismatch r=%d\n", r); return 12; }
        checks++;

        /* 4. 32-arg integer (exact boundary; test both arg_count=0 default and arg_count=32) */
        memset(&wc, 0, sizeof wc);
        wc.arg_count = (r & 1) ? 0u : 32u;
        memcpy(wc.arg, a, 32 * sizeof(uint64_t));
        we_wide_wide_sum32(&inst, &wc);
        uint64_t ref32 = wide_sum32(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
                                    a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15],
                                    a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23],
                                    a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]);
        if (wc.rax != ref32) { fprintf(stderr, "wide_sum32 mismatch r=%d\n", r); return 13; }
        checks++;

        /* 5. 16-arg mixed int/double/float across regs and stack */
        double d1 = (double)((int32_t)(a[1] & 0xFFFF) - 32768) / 16.0;
        float f2 = (float)((int32_t)(a[2] & 0xFFFF) - 32768) / 32.0f;
        double d4 = (double)((int32_t)(a[4] & 0xFFFF) - 32768) / 8.0;
        float f6 = (float)((int32_t)(a[6] & 0xFFFF) - 32768) / 4.0f;
        double d7 = (double)((int32_t)(a[7] & 0xFFFF) - 32768) / 16.0;
        float f9 = (float)((int32_t)(a[9] & 0xFFFF) - 32768) / 8.0f;
        double d10 = (double)((int32_t)(a[10] & 0xFFFF) - 32768) / 32.0;
        double d12 = (double)((int32_t)(a[12] & 0xFFFF) - 32768) / 16.0;
        float f13 = (float)((int32_t)(a[13] & 0xFFFF) - 32768) / 4.0f;
        double d15 = (double)((int32_t)(a[15] & 0xFFFF) - 32768) / 8.0;
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 16;
        wc.arg[0] = a[0];
        memcpy(&wc.ymm[1][0], &d1, 8);
        memcpy(&wc.ymm[2][0], &f2, 4);
        wc.arg[3] = a[3];
        wc.arg[4] = f64_bits(d4);
        wc.arg[5] = a[5];
        wc.arg[6] = f32_bits(f6);
        wc.arg[7] = f64_bits(d7);
        wc.arg[8] = a[8];
        wc.arg[9] = f32_bits(f9);
        wc.arg[10] = f64_bits(d10);
        wc.arg[11] = a[11];
        wc.arg[12] = f64_bits(d12);
        wc.arg[13] = f32_bits(f13);
        wc.arg[14] = a[14];
        wc.arg[15] = f64_bits(d15);
        we_wide_wide_mix16(&inst, &wc);
        double ref_m = wide_mix16(a[0], d1, f2, a[3], d4, a[5], f6, d7, a[8], f9, d10, a[11], d12, f13, a[14], d15);
        double got_m = ymm0_f64(wc.ymm0);
        if (f64_bits(got_m) != f64_bits(ref_m)) {
            fprintf(stderr, "wide_mix16 mismatch r=%d got=%.17g ref=%.17g\n", r, got_m, ref_m);
            return 14;
        }
        checks++;

        /* 6. Shadow space + 16-byte stack alignment check (RSP % 16 == 8) */
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 16;
        memcpy(wc.arg, a, 16 * sizeof(uint64_t));
        we_wide_wide_shadow_align(&inst, &wc);
        uint64_t ref_sa = wide_shadow_align(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
                                            a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]);
        if (wc.rax != ref_sa) { fprintf(stderr, "wide_shadow_align mismatch r=%d\n", r); return 15; }
        checks++;

        /* 7. Recursive 16-arg call */
        uint64_t depth = (uint64_t)(r % 20);
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 16;
        wc.arg[0] = depth;
        memcpy(wc.arg + 1, a + 1, 15 * sizeof(uint64_t));
        we_wide_wide_recurse(&inst, &wc);
        uint64_t ref_rec = wide_recurse(depth, a[1], a[2], a[3], a[4], a[5], a[6], a[7],
                                        a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]);
        if (wc.rax != ref_rec) { fprintf(stderr, "wide_recurse mismatch r=%d depth=%llu\n", r, (unsigned long long)depth); return 16; }
        checks++;

        /* 8. 20-arg with caller buffers (reg pointer + stack pointer) */
        uint32_t gbuf[64], rbuf[64];
        memset(gbuf, 0, sizeof gbuf);
        memset(rbuf, 0, sizeof rbuf);
        const uint64_t n_el = 16;
        for (uint64_t i = 0; i < n_el; i++) {
            gbuf[32 + i] = rbuf[32 + i] = (uint32_t)(a[i] ^ (i * 0x9e3779b9u));
        }
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 20;
        wc.buffer = gbuf;
        wc.buffer_size = sizeof gbuf;
        wc.arg[0] = INTEGRATED_BUFFER;               /* out_a at offset 0 */
        wc.arg[1] = n_el;
        for (int i = 2; i < 17; i++) wc.arg[i] = a[i];
        wc.arg[17] = INTEGRATED_BUFFER + 32 * 4ULL;  /* in_b at offset 128 */
        wc.arg[18] = a[18];
        wc.arg[19] = a[19];
        we_wide_wide_buffer_mix(&inst, &wc);
        uint64_t ref_bm = wide_buffer_mix(rbuf, n_el, a[2], a[3], a[4], a[5], a[6], a[7],
                                          a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15],
                                          a[16], rbuf + 32, a[18], a[19]);
        if (wc.rax != ref_bm || memcmp(gbuf, rbuf, sizeof gbuf) != 0) {
            fprintf(stderr, "wide_buffer_mix mismatch r=%d\n", r);
            return 17;
        }
        checks++;

        /* 9. 20-arg tail-jump wrapper */
        memset(&wc, 0, sizeof wc);
        wc.arg_count = 20;
        memcpy(wc.arg, a, 20 * sizeof(uint64_t));
        we_wide_wide_tail_20(&inst, &wc);
        uint64_t ref_t20 = wide_tail_20(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
                                        a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15],
                                        a[16], a[17], a[18], a[19]);
        if (wc.rax != ref_t20) { fprintf(stderr, "wide_tail_20 mismatch r=%d\n", r); return 18; }
        checks++;
    }

    /* 10. Exact boundary: 4096-byte buffer + partial arg_count=8 poison check + NULL/0 buffer */
    {
        uint8_t fullbuf[INTEGRATED_BUFFER_SIZE];
        for (size_t i = 0; i < sizeof fullbuf; i++) fullbuf[i] = (uint8_t)(i & 0xFFu);
        IntegratedWideCall wc;
        memset(&wc, 0, sizeof wc);
        wc.buffer = fullbuf;
        wc.buffer_size = INTEGRATED_BUFFER_SIZE;
        wc.arg_count = 20;
        wc.arg[0] = INTEGRATED_BUFFER;
        wc.arg[1] = 8;
        wc.arg[17] = INTEGRATED_BUFFER + INTEGRATED_BUFFER_SIZE - 64ULL;
        we_wide_wide_buffer_mix(&inst, &wc);
        checks++;

        memset(&wc, 0, sizeof wc);
        wc.buffer = NULL;
        wc.buffer_size = 0;
        wc.arg_count = 8; /* slots 8..31 MUST stay 0xC3 junk on guest stack */
        wc.arg[15] = 0x1122334455667788ULL;
        we_wide_wide_read_slot15(&inst, &wc);
        if (wc.rax != 0xC3C3C3C3C3C3C3C3ULL) {
            fprintf(stderr, "partial arg_count poison mismatch: got %llx\n", (unsigned long long)wc.rax);
            return 19;
        }
        checks++;
    }

    we_instance_free(&inst);
    printf("PASS %d checks (%d rounds)\n", checks, rounds);
    return 0;
}
