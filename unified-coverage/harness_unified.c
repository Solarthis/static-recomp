/* Differential native ARM64 harness for fixture_unified.dll (all 4 layers in 1 executable). */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H

static uint64_t ref_isa_ops(uint64_t a, uint64_t b, float *out16) {
    uint64_t word = 0xFF00FF00FF00FF00ULL;
    uint64_t r9 = (a == 0ULL) ? 64ULL : (uint64_t)__builtin_clzll(a);
    uint64_t r10 = (0ULL - b) & b;
    uint64_t rax = (a << 5) | (b >> 59);
    word ^= (1ULL << 8);
    word &= ~(1ULL << 9);
    out16[0] = (float)(int32_t)(uint32_t)(r9 + 1ULL);
    out16[1] = 0.0f; out16[2] = 0.0f; out16[3] = 0.0f;
    return (rax ^ r10 ^ word) + r9;
}

static uint64_t ref_leaf_mix(uint64_t a, uint64_t b) {
    return (a ^ (b << 7)) * 0x9E3779B97F4A7C15ULL + 17ULL;
}

static uint64_t ref_leaf_alt(uint64_t a, uint64_t b) {
    return (a + b * 4ULL + 31ULL) ^ b;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = (argc >= 3) ? argv[2] : "normal";
    X64MutInstance inst;
    char err[256] = {0};
    if (uf_instance_init_file(&inst, argv[1], err, sizeof err) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 1;
    }

    if (strcmp(mode, "expect_trap_before_attach") == 0) {
        IntegratedCall c;
        memset(&c, 0, sizeof c);
        char buf[16] = "1.0";
        c.arg[0] = 7; c.arg[1] = 3; c.arg[2] = INTEGRATED_BUFFER;
        c.buffer = buf; c.buffer_size = sizeof buf;
        uf_uf_run(&inst, &c);
        uf_instance_free(&inst);
        return 0; /* should have trapped! */
    }

    if (x64tls_attach_process(&inst) != 0) {
        fprintf(stderr, "attach failed\n");
        uf_instance_free(&inst);
        return 1;
    }

    const char *nums[] = { "1.25", "-3.5", "0.1", "42.75", "1e2" };
    uint64_t ref_t_counter = 11ULL;
    uint64_t ref_tls_buf = 100ULL;
    uint64_t checks = 0;

    for (uint64_t i = 0; i < 200; i++) {
        uint64_t a = (i == 0) ? 0ULL : (i * 0x123456789ABCDEFULL) ^ (i << 3);
        uint64_t b = (i == 1) ? 0ULL : (i * 0x0FEDCBA987654321ULL) + 19ULL;
        const char *nt = nums[i % 5];

        float vec[4] = { 0 };
        uint64_t isa_v = ref_isa_ops(a, b, vec);
        uint64_t leaf_v = (a & 1ULL) ? ref_leaf_alt(isa_v, b) : ref_leaf_mix(isa_v, b);
        double parsed = strtod(nt, NULL);
        double fused = fma(parsed, 2.5, (double)(uint32_t)vec[0]);
        uint64_t fp_bits = (uint64_t)(int64_t)(fused * 100.0);
        ref_t_counter += 1ULL;
        ref_tls_buf += (a & 0xFFFFULL);
        uint64_t expect = leaf_v ^ (fp_bits * 0x10001ULL) ^ ref_tls_buf ^ (ref_t_counter << 8) ^ 1ULL;

        IntegratedCall c;
        memset(&c, 0, sizeof c);
        c.arg[0] = a;
        c.arg[1] = b;
        c.arg[2] = INTEGRATED_BUFFER;
        char buf[64];
        memset(buf, 0, sizeof buf);
        size_t slen = strlen(nt) + 1;
        memcpy(buf, nt, slen);
        c.buffer = buf;
        c.buffer_size = (uint32_t)slen;
        uf_uf_run(&inst, &c);
        if (c.rax != expect) {
            fprintf(stderr, "MISMATCH at i=%llu got=%llu expect=%llu\n",
                    (unsigned long long)i, (unsigned long long)c.rax, (unsigned long long)expect);
            uf_instance_free(&inst);
            return 3;
        }
        checks++;
    }

    if (x64tls_detach_process(&inst) != 0) {
        fprintf(stderr, "detach failed\n");
        uf_instance_free(&inst);
        return 4;
    }
    uf_instance_free(&inst);
    printf("OK %llu checks\n", (unsigned long long)checks);
    return 0;
}
