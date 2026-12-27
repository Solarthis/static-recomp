/* Native Apple Silicon (arm64) differential test harness for static-recomp/address-values/. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include TRANSLATED_H

static int g_checks = 0;
static int g_fails = 0;

static void chk(const char *tag, uint64_t got, uint64_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL %s: got 0x%llx exp 0x%llx\n",
                tag, (unsigned long long)got, (unsigned long long)exp);
        g_fails++;
    }
}

int main(int argc, char **argv) {
    const char *dll = (argc > 1) ? argv[1] : "build/fixture_addr.dll";
    uint64_t va_a = (argc > 2) ? strtoull(argv[2], NULL, 0) : 0ULL;
    uint64_t va_b = (argc > 3) ? strtoull(argv[3], NULL, 0) : 0ULL;
    uint64_t va_c = (argc > 4) ? strtoull(argv[4], NULL, 0) : 0ULL;
    if (!va_a || !va_b || !va_c) {
        fprintf(stderr, "usage: %s dll va_a va_b va_c\n", argv[0]);
        return 2;
    }

    X64MutInstance inst;
    char err[256] = {0};
    if (av_instance_init_file(&inst, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 2;
    }

    IntegratedCall c = {0};
    av_av_eq_same_label(&inst, &c);    chk("eq_same", c.rax, 1ULL);
    av_av_eq_diff_labels(&inst, &c);   chk("eq_diff", c.rax, 0ULL);
    av_av_ord_labels(&inst, &c);       chk("ord_a_lt_b", c.rax, (va_a < va_b) ? 1ULL : 0ULL);
    av_av_diff_labels(&inst, &c);      chk("diff_b_a", c.rax, va_b - va_a);
    av_av_nonnull_label(&inst, &c);    chk("nonnull", c.rax, 1ULL);
    av_av_self_sub_label(&inst, &c);   chk("self_sub", c.rax, 0ULL);

    c.arg[0] = 0; av_av_cmov_select_diff(&inst, &c); chk("cmov_0", c.rax, 0ULL);
    c.arg[0] = 1; av_av_cmov_select_diff(&inst, &c); chk("cmov_1", c.rax, va_c - va_a);

    c.arg[0] = 0; av_av_branch_copy_diff(&inst, &c); chk("branch_0", c.rax, va_b - va_a);
    c.arg[0] = 1; av_av_branch_copy_diff(&inst, &c); chk("branch_1", c.rax, va_c - va_a);

    c.arg[0] = va_a;       av_av_cmp_param(&inst, &c); chk("cmp_param_eq", c.rax, 1ULL);
    c.arg[0] = va_b;       av_av_cmp_param(&inst, &c); chk("cmp_param_ne_b", c.rax, 0ULL);
    c.arg[0] = 0ULL;       av_av_cmp_param(&inst, &c); chk("cmp_param_0", c.rax, 0ULL);

    /* Mixed vpsignb + opaque code-label diff */
    uint8_t buf[48] = {0};
    uint8_t a[16] = {0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    uint8_t b[16] = {0xFF, 0, 1, 0xFF, 1, 0, 0x80, 1, 0xFF, 0, 1, 0xFF, 0, 1, 0xFF, 1};
    uint8_t exp[16];
    for (int i = 0; i < 16; i++) {
        int8_t sb = (int8_t)b[i];
        exp[i] = (sb < 0) ? (uint8_t)(0u - a[i]) : (sb == 0 ? 0u : a[i]);
    }
    memcpy(buf, a, 16); memcpy(buf + 16, b, 16);
    IntegratedCall mc = {0};
    mc.buffer = buf; mc.buffer_size = sizeof(buf);
    mc.arg[0] = INTEGRATED_BUFFER; mc.arg[1] = INTEGRATED_BUFFER + 16; mc.arg[2] = INTEGRATED_BUFFER + 32;
    av_av_mixed_vec_addr(&inst, &mc);
    chk("mixed_diff_c_a", mc.rax, va_c - va_a);
    g_checks++;
    if (memcmp(buf + 32, exp, 16) != 0) { fprintf(stderr, "FAIL mixed_vpsignb\n"); g_fails++; }

    av_instance_free(&inst);
    printf("address-values differential tests: %d checks, %d failed\n", g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
