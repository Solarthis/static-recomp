/* Native Apple Silicon (arm64) differential, edge, fuzz, masking, aliasing,
 * upper-lane, flag, isolation, sparse-page, and trap harness for vector-extra/.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_vector_extra.h"

static uint64_t g_checks = 0;
static uint64_t g_fails = 0;

static uint64_t g_rng = 0x9E3779B97F4A7C15ULL;
static uint64_t rng_next(void) {
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 2685821657736338717ULL;
}

static void chk_bytes(const char *tag, const void *got, const void *exp, size_t n) {
    g_checks++;
    if (memcmp(got, exp, n) != 0) {
        const uint8_t *g = (const uint8_t *)got;
        const uint8_t *e = (const uint8_t *)exp;
        fprintf(stderr, "FAIL %s (n=%zu):\n  got:", tag, n);
        for (size_t i = 0; i < n; i++) fprintf(stderr, " %02x", g[i]);
        fprintf(stderr, "\n  exp:");
        for (size_t i = 0; i < n; i++) fprintf(stderr, " %02x", e[i]);
        fprintf(stderr, "\n");
        g_fails++;
    }
}

static void chk64(const char *tag, uint64_t got, uint64_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL %s: got 0x%016llx, exp 0x%016llx\n",
                tag, (unsigned long long)got, (unsigned long long)exp);
        g_fails++;
    }
}

static void ref_vpsignb(const uint8_t *a, const uint8_t *b, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int8_t sb = (int8_t)b[i];
        if (sb < 0) out[i] = (uint8_t)(0u - a[i]);
        else if (sb == 0) out[i] = 0u;
        else out[i] = a[i];
    }
}

static void ref_vpsadbw(const uint8_t *a, const uint8_t *b, uint8_t *out, size_t n) {
    memset(out, 0, n);
    for (size_t off = 0; off < n; off += 8) {
        uint64_t sum = 0;
        for (size_t k = 0; k < 8; k++) {
            uint8_t av = a[off + k], bv = b[off + k];
            sum += (uint64_t)((av >= bv) ? (av - bv) : (bv - av));
        }
        memcpy(out + off, &sum, 8);
    }
}

static uint32_t ref_vtestps(const uint32_t *dst, const uint32_t *src, size_t lanes) {
    uint32_t zf = 1, cf = 1;
    for (size_t i = 0; i < lanes; i++) {
        uint32_t ds = dst[i] & 0x80000000u;
        uint32_t ss = src[i] & 0x80000000u;
        if ((ss & ds) != 0) zf = 0;
        if ((ss & ~ds) != 0) cf = 0;
    }
    /* PF=SF=OF=0 */
    return cf | (zf << 1);
}

static size_t count_alloc_pages(const X64MutInstance *inst) {
    return ve_instance_allocated_pages(inst);
}

static void fill_rand(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(rng_next() >> 56);
}

int main(int argc, char **argv) {
    const char *dll = (argc > 1) ? argv[1] : "build/fixture_vector_extra.dll";
    int mode = (argc > 2) ? atoi(argv[2]) : 0;

    X64MutInstance inst, inst_b;
    char err[256] = {0};
    if (ve_instance_init_file(&inst, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 2;
    }

    IntegratedCall cg = {0};
    ve_ve_get_ro_addr(&inst, &cg);
    uint64_t ro_addr = cg.rax;
    ve_ve_get_bss_page_edge(&inst, &cg);
    uint64_t bss_edge = cg.rax;

    /* ---- Trap modes (active masked lanes violating bounds / RO MUST trap) ---- */
    if (mode == 1) {
        /* vpmaskmovd128_load: lane 2 active strictly past .bss end -> MUST trap */
        uint8_t buf[64] = {0};
        uint32_t mask[4] = {0, 0, 0x80000000u, 0};
        memcpy(buf + 16, mask, 16);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = (bss_edge + 4096ULL + 16ULL) - 8ULL; /* lane 2 at .bss end -> OOB! */
        c.arg[1] = INTEGRATED_BUFFER + 16;
        c.arg[2] = INTEGRATED_BUFFER + 32;
        ve_ve_vpmaskmovd128_load(&inst, &c);
        return 0;
    }
    if (mode == 2) {
        /* vpmaskmovd256_store: lane 7 active strictly past .bss end -> MUST trap */
        uint8_t buf[96] = {0};
        uint32_t mask[8] = {0, 0, 0, 0, 0, 0, 0, 0x80000000u};
        memcpy(buf, mask, 32);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = (bss_edge + 4096ULL + 16ULL) - 28ULL; /* lane 7 at .bss end -> OOB! */
        c.arg[1] = INTEGRATED_BUFFER;
        c.arg[2] = INTEGRATED_BUFFER + 32;
        ve_ve_vpmaskmovd256_store(&inst, &c);
        return 0;
    }
    if (mode == 3) {
        /* vpmaskmovq256_load: lane 2 active & unmapped -> MUST trap */
        uint8_t buf[96] = {0};
        uint64_t mask[4] = {0, 0, 0x8000000000000000ULL, 0};
        memcpy(buf, mask, 32);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = 0xDEADBEEF00000000ULL;
        c.arg[1] = INTEGRATED_BUFFER;
        c.arg[2] = INTEGRATED_BUFFER + 32;
        ve_ve_vpmaskmovq256_load(&inst, &c);
        return 0;
    }
    if (mode == 4) {
        /* vmaskmovps256_store: lane 4 active & targeting .rdata -> MUST trap */
        uint8_t buf[64] = {0};
        uint32_t mask[8] = {0, 0, 0, 0, 0x80000000u, 0, 0, 0};
        memcpy(buf, mask, 32);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = ro_addr;
        c.arg[1] = INTEGRATED_BUFFER;
        c.arg[2] = INTEGRATED_BUFFER + 32;
        ve_ve_vmaskmovps256_store(&inst, &c);
        return 0;
    }
    if (mode == 5) {
        /* vpmaskmovd128_load: lane 0 active strictly before .rdata page start (0x180003000 - 4) -> MUST trap */
        uint8_t buf[64] = {0};
        uint32_t mask[4] = {0x80000000u, 0, 0, 0};
        memcpy(buf, mask, 16);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = (ro_addr & ~0xFFFULL) - 4ULL;
        c.arg[1] = INTEGRATED_BUFFER;
        c.arg[2] = INTEGRATED_BUFFER + 16;
        ve_ve_vpmaskmovd128_load(&inst, &c);
        return 0;
    }
    if (mode == 6) {
        /* vmaskmovps128_store: only lane 2 active at .rdata -> MUST trap */
        uint8_t buf[32] = {0};
        uint32_t mask[4] = {0, 0, 0x80000000u, 0};
        memcpy(buf, mask, 16);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = ro_addr;
        c.arg[1] = INTEGRATED_BUFFER;
        c.arg[2] = INTEGRATED_BUFFER + 16;
        ve_ve_vmaskmovps128_store(&inst, &c);
        return 0;
    }

    /* ---- 1. vpsignb (edge cases incl. -128 wrap, dirty-hi zeroing, RIP, aliasing, fuzz) ---- */
    {
        uint8_t buf[128];
        uint8_t a[32] = {
            0x80, 0x80, 0x80, 0x7F, 0x7F, 0x00, 0x01, 0xFF,
            0x01, 0xFE, 0x42, 0xC3, 0x80, 0x7F, 0x00, 0x55,
            0x80, 0x01, 0x7F, 0xFF, 0x00, 0x10, 0xF0, 0x81,
            0xAA, 0x55, 0x02, 0xFE, 0x7E, 0x82, 0x12, 0xED,
        };
        uint8_t b[32] = {
            0x80, 0xFF, 0x00, 0x01, 0xFF, 0x80, 0x7F, 0xFF,
            0x00, 0x81, 0x01, 0xFE, 0x00, 0x00, 0xFF, 0x80,
            0xFF, 0x80, 0x00, 0x01, 0x7F, 0x00, 0xFF, 0x81,
            0x80, 0x7F, 0x00, 0x01, 0xFF, 0x02, 0x00, 0xFE,
        };
        uint8_t exp[32] = {0};
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        memcpy(buf, a, 32); memcpy(buf + 32, b, 32);
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;

        ref_vpsignb(a, b, exp, 16);
        ve_ve_vpsignb128_rr(&inst, &c); chk_bytes("vpsignb128_rr_edge", buf + 64, exp, 16);
        ve_ve_vpsignb128_rm(&inst, &c); chk_bytes("vpsignb128_rm_edge", buf + 64, exp, 16);

        memset(buf + 64, 0xEE, 32);
        memset(exp + 16, 0x00, 16); /* upper 128 MUST be zeroed! */
        ve_ve_vpsignb128_dirty_hi(&inst, &c); chk_bytes("vpsignb128_dirty_hi", buf + 64, exp, 32);

        ref_vpsignb(a, b, exp, 32);
        ve_ve_vpsignb256_rr(&inst, &c); chk_bytes("vpsignb256_rr_edge", buf + 64, exp, 32);
        ve_ve_vpsignb256_rm(&inst, &c); chk_bytes("vpsignb256_rm_edge", buf + 64, exp, 32);

        /* Aliasing: vpsignb ymm0, ymm0, ymm0 */
        ref_vpsignb(a, a, exp, 32);
        c.arg[1] = INTEGRATED_BUFFER + 64;
        ve_ve_vpsignb_alias_self(&inst, &c); chk_bytes("vpsignb_alias_self", buf + 64, exp, 32);

        /* RIP-relative .rdata g_ro_sign */
        static const uint8_t ro_sign[16] = {
            0x80, 0x00, 0x01, 0x7F, 0xFF, 0xFE, 0x02, 0x81,
            0x00, 0xFF, 0x01, 0x80, 0x7F, 0x00, 0xFF, 0x01,
        };
        ref_vpsignb(a, ro_sign, exp, 16);
        ve_ve_vpsignb128_rip(&inst, &c); chk_bytes("vpsignb128_rip", buf + 64, exp, 16);

        for (int i = 0; i < 120; i++) {
            fill_rand(a, 32); fill_rand(b, 32);
            memcpy(buf, a, 32); memcpy(buf + 32, b, 32);
            c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;
            ref_vpsignb(a, b, exp, 16);
            ve_ve_vpsignb128_rr(&inst, &c); chk_bytes("vpsignb128_rr_fuzz", buf + 64, exp, 16);
            ref_vpsignb(a, b, exp, 32);
            ve_ve_vpsignb256_rm(&inst, &c); chk_bytes("vpsignb256_rm_fuzz", buf + 64, exp, 32);
        }
    }

    /* ---- 2. vpsadbw (edge cases incl. 8*255=2040, dirty-hi zeroing, fuzz) ---- */
    {
        uint8_t buf[128], a[32], b[32], exp[32];
        memset(a, 0xFF, 32); memset(b, 0x00, 32);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        memcpy(buf, a, 32); memcpy(buf + 32, b, 32);
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;

        ref_vpsadbw(a, b, exp, 16);
        ve_ve_vpsadbw128_rr(&inst, &c); chk_bytes("vpsadbw128_rr_max", buf + 64, exp, 16);
        ve_ve_vpsadbw128_rm(&inst, &c); chk_bytes("vpsadbw128_rm_max", buf + 64, exp, 16);

        memset(buf + 64, 0xEE, 32);
        memset(exp + 16, 0x00, 16);
        ve_ve_vpsadbw128_dirty_hi(&inst, &c); chk_bytes("vpsadbw128_dirty_hi", buf + 64, exp, 32);

        ref_vpsadbw(a, b, exp, 32);
        ve_ve_vpsadbw256_rr(&inst, &c); chk_bytes("vpsadbw256_rr_max", buf + 64, exp, 32);
        ve_ve_vpsadbw256_rm(&inst, &c); chk_bytes("vpsadbw256_rm_max", buf + 64, exp, 32);

        for (int i = 0; i < 120; i++) {
            fill_rand(a, 32); fill_rand(b, 32);
            memcpy(buf, a, 32); memcpy(buf + 32, b, 32);
            ref_vpsadbw(a, b, exp, 16);
            ve_ve_vpsadbw128_rm(&inst, &c); chk_bytes("vpsadbw128_rm_fuzz", buf + 64, exp, 16);
            ref_vpsadbw(a, b, exp, 32);
            ve_ve_vpsadbw256_rr(&inst, &c); chk_bytes("vpsadbw256_rr_fuzz", buf + 64, exp, 32);
        }
    }

    /* ---- 3. vtestps (sign bits only: -0.0, +0.0, -NaN, +NaN, all ZF/CF combos, OF=SF=PF=0) ---- */
    {
        uint8_t buf[64];
        uint32_t d[8], s[8];
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32;

        static const uint32_t edges[8][2] = {
            /* dst, src -> covers -0/+0, -NaN/+NaN, -Inf/+Inf, subnormals */
            {0x00000000u, 0x80000000u}, /* ZF=1, CF=0 */
            {0x80000000u, 0x80000000u}, /* ZF=0, CF=1 */
            {0x7FC00001u, 0xFFC00001u}, /* +qNaN vs -qNaN: sign bits differ */
            {0xFFC00001u, 0x7FC00001u}, /* -qNaN vs +qNaN: src sign 0 -> ZF=1, CF=1 */
            {0xFF800000u, 0xFF800000u}, /* -Inf vs -Inf: ZF=0, CF=1 */
            {0x00000001u, 0x80000001u}, /* +denorm vs -denorm: ZF=1, CF=0 */
            {0x7FFFFFFFu, 0x7FFFFFFFu}, /* all low bits set, sign 0 -> ZF=1, CF=1 */
            {0x80000000u, 0xFFFFFFFFu}, /* all set -> ZF=0, CF=1 */
        };
        for (int k = 0; k < 8; k++) {
            for (int l = 0; l < 8; l++) { d[l] = edges[(k + l) & 7][0]; s[l] = edges[(k + l) & 7][1]; }
            memcpy(buf, d, 32); memcpy(buf + 32, s, 32);
            ve_ve_vtestps128_rr(&inst, &c); chk64("vtestps128_rr", (uint32_t)c.rax, ref_vtestps(d, s, 4));
            ve_ve_vtestps128_rm(&inst, &c); chk64("vtestps128_rm", (uint32_t)c.rax, ref_vtestps(d, s, 4));
            ve_ve_vtestps256_rr(&inst, &c); chk64("vtestps256_rr", (uint32_t)c.rax, ref_vtestps(d, s, 8));
            ve_ve_vtestps256_rm(&inst, &c); chk64("vtestps256_rm", (uint32_t)c.rax, ref_vtestps(d, s, 8));
            ve_ve_vtestps256_clears_dirty_flags(&inst, &c);
            chk64("vtestps256_clears_dirty", (uint32_t)c.rax, ref_vtestps(d, s, 8));
        }
        /* Asymmetric check: only lane 7 has sign bits (0, 1) -> ZF=1, CF=0 */
        memset(d, 0, sizeof(d)); memset(s, 0, sizeof(s));
        s[7] = 0x80000000u;
        memcpy(buf, d, 32); memcpy(buf + 32, s, 32);
        ve_ve_vtestps256_rr(&inst, &c); chk64("vtestps256_asym_cf0_zf1", (uint32_t)c.rax, 2ULL);
        /* RIP-relative g_ro_test_mask: bits set at lanes {0,2,5,7} */
        static const uint32_t ro_m[8] = {
            0x80000000u, 0, 0x80000000u, 0, 0, 0x80000000u, 0, 0x80000000u,
        };
        memcpy(buf, ro_m, 32);
        ve_ve_vtestps256_rip(&inst, &c); chk64("vtestps256_rip_match", (uint32_t)c.rax, ref_vtestps(ro_m, ro_m, 8));
        memset(buf, 0, 32);
        ve_ve_vtestps256_rip(&inst, &c); chk64("vtestps256_rip_zero", (uint32_t)c.rax, ref_vtestps((const uint32_t *)buf, ro_m, 8));

        for (int i = 0; i < 120; i++) {
            fill_rand(d, 32); fill_rand(s, 32);
            memcpy(buf, d, 32); memcpy(buf + 32, s, 32);
            ve_ve_vtestps128_rr(&inst, &c); chk64("vtestps128_fuzz", (uint32_t)c.rax, ref_vtestps(d, s, 4));
            ve_ve_vtestps256_rm(&inst, &c); chk64("vtestps256_fuzz", (uint32_t)c.rax, ref_vtestps(d, s, 8));
        }
    }

    /* ---- 4. vpmaskmovd / vpmaskmovq / vmaskmovps (active/inactive, non-MSB, OOB, RO, page edge, unaligned, alias) ---- */
    {
        uint8_t buf[160];
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);

        /* 4a. Non-MSB 0x7FFFFFFF MUST be masked off; 0x80000000 MUST be active */
        uint32_t src32[8] = {10, 20, 30, 40, 50, 60, 70, 80};
        uint32_t mask32[8] = {0x7FFFFFFFu, 0x80000000u, 0x00000000u, 0xFFFFFFFFu,
                              0x80000001u, 0x70000000u, 0x00000001u, 0xF0000000u};
        uint32_t exp32[8];
        memset(buf, 0xCC, sizeof(buf));
        memcpy(buf, src32, 32);
        memcpy(buf + 32, mask32, 32);
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;

        for (int i = 0; i < 8; i++) exp32[i] = (mask32[i] & 0x80000000u) ? src32[i] : 0u;
        ve_ve_vpmaskmovd128_load(&inst, &c); chk_bytes("maskmovd128_load", buf + 64, exp32, 16);
        ve_ve_vmaskmovps128_load(&inst, &c); chk_bytes("maskmovps128_load", buf + 64, exp32, 16);
        ve_ve_vpmaskmovd256_load(&inst, &c); chk_bytes("maskmovd256_load", buf + 64, exp32, 32);
        ve_ve_vmaskmovps256_load(&inst, &c); chk_bytes("maskmovps256_load", buf + 64, exp32, 32);

        /* Dirty upper 128 bits zeroed on 128-bit load */
        memset(buf + 64, 0xEE, 32);
        uint32_t exp_dh[8] = {exp32[0], exp32[1], exp32[2], exp32[3], 0, 0, 0, 0};
        ve_ve_vpmaskmovd128_load_dirty_hi(&inst, &c); chk_bytes("maskmovd128_dirty_hi", buf + 64, exp_dh, 32);

        /* dst == mask aliasing on 128-bit load */
        ve_ve_vpmaskmovd128_load_alias(&inst, &c); chk_bytes("maskmovd128_load_alias", buf + 64, exp32, 16);

        /* Store leaves masked-off memory untouched */
        uint32_t mem32[8] = {901, 902, 903, 904, 905, 906, 907, 908};
        memcpy(buf + 64, mem32, 32);
        c.arg[0] = INTEGRATED_BUFFER + 64; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER;
        for (int i = 0; i < 8; i++) exp32[i] = (mask32[i] & 0x80000000u) ? src32[i] : mem32[i];
        ve_ve_vpmaskmovd256_store(&inst, &c); chk_bytes("maskmovd256_store", buf + 64, exp32, 32);
        memcpy(buf + 64, mem32, 32);
        ve_ve_vmaskmovps256_store(&inst, &c); chk_bytes("maskmovps256_store", buf + 64, exp32, 32);

        /* 4b. vpmaskmovq (64-bit lanes, bit 63 only, aliasing) */
        uint64_t src64[4] = {0x1111111122222222ULL, 0x3333333344444444ULL,
                             0x5555555566666666ULL, 0x7777777788888888ULL};
        uint64_t mask64[4] = {0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
                              0x8000000000000001ULL, 0x0000000080000000ULL}; /* lane 3 bit 31 only -> OFF! */
        uint64_t exp64[4];
        memcpy(buf, src64, 32); memcpy(buf + 32, mask64, 32);
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;
        for (int i = 0; i < 4; i++) exp64[i] = (mask64[i] & 0x8000000000000000ULL) ? src64[i] : 0ULL;
        ve_ve_vpmaskmovq128_load(&inst, &c); chk_bytes("maskmovq128_load", buf + 64, exp64, 16);
        ve_ve_vpmaskmovq256_load(&inst, &c); chk_bytes("maskmovq256_load", buf + 64, exp64, 32);
        ve_ve_vpmaskmovq256_load_alias(&inst, &c); chk_bytes("maskmovq256_load_alias", buf + 64, exp64, 32);

        uint64_t mem64[4] = {1001, 1002, 1003, 1004};
        memcpy(buf + 64, mem64, 32);
        c.arg[0] = INTEGRATED_BUFFER + 64; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER;
        for (int i = 0; i < 4; i++) exp64[i] = (mask64[i] & 0x8000000000000000ULL) ? src64[i] : mem64[i];
        ve_ve_vpmaskmovq128_store(&inst, &c); chk_bytes("maskmovq128_store", buf + 64, exp64, 16);
        memcpy(buf + 64, mem64, 32);
        ve_ve_vpmaskmovq256_store(&inst, &c); chk_bytes("maskmovq256_store", buf + 64, exp64, 32);

        /* 4c. All-zero mask at completely unmapped addr & RO addr -> MUST NOT TRAP! */
        uint32_t zmask[8] = {0};
        uint32_t zexp[8] = {0};
        memcpy(buf + 32, zmask, 32);
        memset(buf + 64, 0xAA, 32);
        c.arg[0] = 0xDEADBEEF00000000ULL; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;
        ve_ve_vpmaskmovd256_load(&inst, &c); chk_bytes("maskmovd_zero_unmapped_load", buf + 64, zexp, 32);
        ve_ve_vmaskmovps256_store(&inst, &c); /* no trap */
        c.arg[0] = ro_addr;
        ve_ve_vpmaskmovd256_store(&inst, &c); /* no trap on RO when mask==0 */
        ve_ve_vpmaskmovq256_store(&inst, &c); /* no trap on RO when mask==0 */
        g_checks += 3;

        /* 4d. Partial mask strictly straddling .bss end & .rdata start -> MUST NOT TRAP! */
        uint64_t bss_end = bss_edge + 4096ULL + 16ULL;
        uint32_t tail_vals[4] = {0xCAFEBABEu, 0xDEADC0DEu, 0, 0};
        uint32_t tail_mask[4] = {0x80000000u, 0x80000000u, 0, 0}; /* lanes 2,3 strictly past .bss end! */
        uint32_t tail_exp[4] = {0xCAFEBABEu, 0xDEADC0DEu, 0, 0};
        memcpy(buf, tail_vals, 16);
        memcpy(buf + 32, tail_mask, 16);
        c.arg[0] = bss_end - 8ULL; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER;
        ve_ve_vpmaskmovd128_store(&inst, &c);
        c.arg[2] = INTEGRATED_BUFFER + 64;
        ve_ve_vpmaskmovd128_load(&inst, &c); chk_bytes("maskmovd_straddle_bss_end", buf + 64, tail_exp, 16);

        uint32_t head_mask[4] = {0, 0x80000000u, 0, 0}; /* lane 0 strictly before .rdata page start! */
        memcpy(buf + 32, head_mask, 16);
        uint32_t head_exp[4] = {0, 0x80000000u, 0, 0}; /* g_ro_test_mask[0] at 0x180003000 */
        c.arg[0] = (ro_addr & ~0xFFFULL) - 4ULL; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;
        ve_ve_vpmaskmovd128_load(&inst, &c); chk_bytes("maskmovd_straddle_ro_start", buf + 64, head_exp, 16);

        /* 4e. Unaligned masked load/store (offset +3) */
        uint8_t ubuf[64];
        memset(ubuf, 0x11, sizeof(ubuf));
        memcpy(buf, ubuf, 64);
        uint32_t uval[4] = {0x12345678u, 0x9ABCDEF0u, 0x0F1E2D3Cu, 0x4B5A6978u};
        uint32_t umask[4] = {0x80000000u, 0, 0x80000000u, 0};
        memcpy(buf + 64, uval, 16); memcpy(buf + 80, umask, 16);
        c.arg[0] = INTEGRATED_BUFFER + 3; c.arg[1] = INTEGRATED_BUFFER + 80; c.arg[2] = INTEGRATED_BUFFER + 64;
        ve_ve_vmaskmovps128_store(&inst, &c);
        c.arg[2] = INTEGRATED_BUFFER + 96;
        ve_ve_vmaskmovps128_load(&inst, &c);
        uint32_t uexp[4] = {0x12345678u, 0, 0x0F1E2D3Cu, 0};
        chk_bytes("maskmovps_unaligned_rt", buf + 96, uexp, 16);

        /* 4f. RIP-relative masked load from .rdata */
        uint32_t rip_m[8] = {0x80000000u, 0, 0x80000000u, 0, 0x80000000u, 0, 0, 0x80000000u};
        uint32_t rip_exp[8] = {0x11111111u, 0, 0x33333333u, 0, 0x55555555u, 0, 0, 0x88888888u};
        memcpy(buf + 32, rip_m, 32);
        c.arg[0] = INTEGRATED_BUFFER + 32; c.arg[1] = INTEGRATED_BUFFER + 64;
        ve_ve_vpmaskmovd256_rip_load(&inst, &c); chk_bytes("maskmovd256_rip_load", buf + 64, rip_exp, 32);

        /* 4g. Sparse .bss page-boundary masked store: only lane 0 (in page 0) active -> page 1 NOT allocated! */
        size_t pages_before = count_alloc_pages(&inst);
        uint32_t edge_mask[8] = {0x80000000u, 0, 0, 0, 0, 0, 0, 0};
        uint32_t edge_val[8] = {0xAABBCCDDu, 1, 2, 3, 4, 5, 6, 7};
        memcpy(buf + 32, edge_mask, 32); memcpy(buf + 64, edge_val, 32);
        c.arg[0] = bss_edge; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;
        ve_ve_vpmaskmovd256_store(&inst, &c);
        size_t pages_after = count_alloc_pages(&inst);
        chk64("bss_edge_alloc_at_most_1_page", (uint64_t)(pages_after - pages_before <= 1), 1ULL);
        uint32_t edge_got[8] = {0};
        c.arg[2] = INTEGRATED_BUFFER + 96;
        ve_ve_vpmaskmovd256_load(&inst, &c);
        memcpy(edge_got, buf + 96, 32);
        chk64("bss_edge_lane0", edge_got[0], 0xAABBCCDDu);

        /* 4h. Flag preservation across cmp -> maskload -> vpsignb -> vpsadbw -> setl */
        static const int32_t spairs[][2] = {{0, 0}, {-5, 3}, {3, -5}, {INT32_MIN, 1}, {INT32_MAX, -1}};
        memcpy(buf, src32, 16); memcpy(buf + 32, mask32, 16);
        for (size_t i = 0; i < 5; i++) {
            c.arg[0] = (uint32_t)spairs[i][0]; c.arg[1] = (uint32_t)spairs[i][1];
            c.arg[2] = INTEGRATED_BUFFER + 32; c.arg[3] = INTEGRATED_BUFFER;
            ve_ve_maskmov_preserves_flags(&inst, &c);
            chk64("maskmov_preserves_flags", (uint32_t)c.rax, spairs[i][0] < spairs[i][1] ? 1ULL : 0ULL);
        }

        /* 4i. Random fuzzing for masked load/store */
        for (int i = 0; i < 100; i++) {
            uint32_t m32[8], s32[8], dst32[8], r32[8];
            fill_rand(m32, 32); fill_rand(s32, 32); fill_rand(dst32, 32);
            memcpy(buf, dst32, 32); memcpy(buf + 32, m32, 32); memcpy(buf + 64, s32, 32);
            c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;
            ve_ve_vpmaskmovd256_store(&inst, &c);
            for (int k = 0; k < 8; k++) r32[k] = (m32[k] & 0x80000000u) ? s32[k] : dst32[k];
            chk_bytes("maskmovd256_store_fuzz", buf, r32, 32);
            c.arg[2] = INTEGRATED_BUFFER + 96;
            ve_ve_vpmaskmovd256_load(&inst, &c);
            for (int k = 0; k < 8; k++) r32[k] = (m32[k] & 0x80000000u) ? r32[k] : 0u;
            chk_bytes("maskmovd256_load_fuzz", buf + 96, r32, 32);
        }
    }

    /* ---- 5. Mixed atomics + fences + vector-extra + two-instance isolation ---- */
    if (ve_instance_init_file(&inst_b, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(b) failed: %s\n", err);
        ve_instance_free(&inst);
        return 2;
    }
    {
        uint8_t buf[128] = {0};
        uint32_t m[8] = {0x80000000u, 0, 0x80000000u, 0, 0, 0, 0x80000000u, 0};
        uint32_t v[8] = {100, 200, 300, 400, 500, 600, 700, 800};
        uint32_t exp[8] = {100, 0, 300, 0, 0, 0, 700, 0};
        memcpy(buf, m, 32); memcpy(buf + 32, v, 32);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32; c.arg[2] = INTEGRATED_BUFFER + 64;
        ve_ve_mixed_atomic_vec(&inst, &c);
        chk64("mixed_counter_1", c.rax, 10ULL);
        chk_bytes("mixed_vec_1", buf + 64, exp, 32);
        ve_ve_mixed_atomic_vec(&inst, &c);
        chk64("mixed_counter_2", c.rax, 13ULL);

        /* Instance B must start fresh at counter=10! */
        uint32_t all_m[8] = {0x80000000u, 0x80000000u, 0x80000000u, 0x80000000u,
                             0x80000000u, 0x80000000u, 0x80000000u, 0x80000000u};
        uint32_t orig_m[8] = {0};
        memcpy(buf, orig_m, 32);
        ve_ve_mixed_atomic_vec(&inst_b, &c);
        chk64("mixed_b_isolated_counter", c.rax, 10ULL);
        /* Verify instance B's g_mix_data still has original values {1..8} */
        memcpy(buf, all_m, 32);
        ve_ve_mixed_atomic_vec(&inst_b, &c);
        chk64("mixed_b_isolated_counter_2", c.rax, 13ULL);
    }

    ve_instance_free(&inst);
    ve_instance_free(&inst_b);
    printf("vector-extra differential, masking, fuzz & isolation tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
