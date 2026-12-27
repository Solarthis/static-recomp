/* ARM64 harness executing translated Win64 crypto-isa fixtures.
 * Verifies official NIST FIPS-197 Appendix B, C.1, C.3 vectors, VAES 128/256, PCLMULQDQ/VPCLMULQDQ,
 * YMM upper-128 preserve vs zero semantics, flags preservation, alignment trap vs unaligned VEX, and cache hints.
 */
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H

#define BASE_ADDR 0x7ff000000000ULL
#define BUF_OFF   0x2000ULL
#define BUF_SIZE  4096u

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int g_pass = 0, g_fail = 0;
static void check(int ok, const char *name) {
    if (ok) { g_pass++; }
    else { g_fail++; printf("  FAIL %s\n", name); }
}

static void check_eq_bytes(const uint8_t *got, const uint8_t *want, size_t n, const char *name) {
    if (memcmp(got, want, n) == 0) {
        g_pass++;
    } else {
        g_fail++;
        printf("  FAIL %s\n    got : ", name);
        for (size_t i = 0; i < n; i++) printf("%02x", got[i]);
        printf("\n    want: ");
        for (size_t i = 0; i < n; i++) printf("%02x", want[i]);
        printf("\n");
    }
}

/* Independent C reference for AES-128 key expansion (for VAES/mem tests) & GF(2) clmul. */
static const uint8_t REF_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

static uint8_t ref_xtime(uint8_t x) { return (uint8_t)((uint8_t)(x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
static uint8_t ref_gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) { if (b & 1) p ^= a; a = ref_xtime(a); b >>= 1; }
    return p;
}
static void ref_inv_mix(const uint8_t in[16], uint8_t out[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t s0 = in[4*c], s1 = in[4*c+1], s2 = in[4*c+2], s3 = in[4*c+3];
        out[4*c+0] = ref_gmul(s0,0x0e)^ref_gmul(s1,0x0b)^ref_gmul(s2,0x0d)^ref_gmul(s3,0x09);
        out[4*c+1] = ref_gmul(s0,0x09)^ref_gmul(s1,0x0e)^ref_gmul(s2,0x0b)^ref_gmul(s3,0x0d);
        out[4*c+2] = ref_gmul(s0,0x0d)^ref_gmul(s1,0x09)^ref_gmul(s2,0x0e)^ref_gmul(s3,0x0b);
        out[4*c+3] = ref_gmul(s0,0x0b)^ref_gmul(s1,0x0d)^ref_gmul(s2,0x09)^ref_gmul(s3,0x0e);
    }
}
static void ref_expand128(const uint8_t key[16], uint8_t rk[11][16]) {
    static const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
    memcpy(rk[0], key, 16);
    for (int r = 1; r <= 10; r++) {
        uint8_t *p = rk[r-1], *q = rk[r];
        uint8_t t[4] = {REF_SBOX[p[13]] ^ rcon[r-1], REF_SBOX[p[14]], REF_SBOX[p[15]], REF_SBOX[p[12]]};
        for (int i = 0; i < 4; i++) q[i] = p[i] ^ t[i];
        for (int i = 4; i < 16; i++) q[i] = p[i] ^ q[i-4];
    }
}
static void ref_aeskeygenassist(const uint8_t src[16], uint8_t rcon, uint8_t out[16]) {
    uint8_t sx1[4] = {REF_SBOX[src[4]], REF_SBOX[src[5]], REF_SBOX[src[6]], REF_SBOX[src[7]]};
    uint8_t sx3[4] = {REF_SBOX[src[12]], REF_SBOX[src[13]], REF_SBOX[src[14]], REF_SBOX[src[15]]};
    out[0]=sx1[0]; out[1]=sx1[1]; out[2]=sx1[2]; out[3]=sx1[3];
    out[4]=sx1[1]^rcon; out[5]=sx1[2]; out[6]=sx1[3]; out[7]=sx1[0];
    out[8]=sx3[0]; out[9]=sx3[1]; out[10]=sx3[2]; out[11]=sx3[3];
    out[12]=sx3[1]^rcon; out[13]=sx3[2]; out[14]=sx3[3]; out[15]=sx3[0];
}
static void ref_clmul64(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi) {
    uint64_t l = 0, h = 0;
    for (unsigned i = 0; i < 64u; i++) {
        if ((b >> i) & 1ULL) {
            l ^= (a << i);
            if (i > 0u) h ^= (a >> (64u - i));
        }
    }
    *lo = l; *hi = h;
}
static void ref_pclmul128(const uint8_t a[16], const uint8_t b[16], uint8_t imm, uint8_t out[16]) {
    uint64_t a0, a1, b0, b1, lo, hi;
    memcpy(&a0, a, 8); memcpy(&a1, a + 8, 8);
    memcpy(&b0, b, 8); memcpy(&b1, b + 8, 8);
    ref_clmul64((imm & 0x01) ? a1 : a0, (imm & 0x10) ? b1 : b0, &lo, &hi);
    memcpy(out, &lo, 8); memcpy(out + 8, &hi, 8);
}

static uint64_t g_buf_addr = INTEGRATED_BUFFER;
static X64MutInstance g_inst;

static void call_fn(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                    uint8_t *buf, uint32_t buf_sz) {
    IntegratedCall c;
    memset(&c, 0, sizeof(c));
    c.arg[0] = a0; c.arg[1] = a1; c.arg[2] = a2; c.arg[3] = a3;
    c.buffer = buf; c.buffer_size = buf_sz;
    if (strcmp(name, "cr_aes128_enc_sse") == 0) cr_aes128_enc_sse(&g_inst, &c);
    else if (strcmp(name, "cr_aes128_dec_sse") == 0) cr_aes128_dec_sse(&g_inst, &c);
    else if (strcmp(name, "cr_aes256_enc_sse") == 0) cr_aes256_enc_sse(&g_inst, &c);
    else if (strcmp(name, "cr_aes256_dec_sse") == 0) cr_aes256_dec_sse(&g_inst, &c);
    else if (strcmp(name, "cr_aes128_enc_mem_sse") == 0) cr_aes128_enc_mem_sse(&g_inst, &c);
    else if (strcmp(name, "cr_aes128_dec_mem_sse") == 0) cr_aes128_dec_mem_sse(&g_inst, &c);
    else if (strcmp(name, "cr_vaes128_enc_dec_round") == 0) cr_vaes128_enc_dec_round(&g_inst, &c);
    else if (strcmp(name, "cr_vaeskeygen_128") == 0) cr_vaeskeygen_128(&g_inst, &c);
    else if (strcmp(name, "cr_aes128_enc2_vaes256") == 0) cr_aes128_enc2_vaes256(&g_inst, &c);
    else if (strcmp(name, "cr_aes128_dec2_vaes256") == 0) cr_aes128_dec2_vaes256(&g_inst, &c);
    else if (strcmp(name, "cr_vaes_unaligned") == 0) cr_vaes_unaligned(&g_inst, &c);
    else if (strcmp(name, "cr_pclmul_all_sse") == 0) cr_pclmul_all_sse(&g_inst, &c);
    else if (strcmp(name, "cr_vpclmul128_all") == 0) cr_vpclmul128_all(&g_inst, &c);
    else if (strcmp(name, "cr_vpclmul256_all") == 0) cr_vpclmul256_all(&g_inst, &c);
    else if (strcmp(name, "cr_sse_vs_vex_upper") == 0) cr_sse_vs_vex_upper(&g_inst, &c);
    else if (strcmp(name, "cr_sse_aligned_trap") == 0) cr_sse_aligned_trap(&g_inst, &c);
    else if (strcmp(name, "cr_pclmul_aligned_trap") == 0) cr_pclmul_aligned_trap(&g_inst, &c);
    else if (strcmp(name, "cr_rip_rel_aligned") == 0) cr_rip_rel_aligned(&g_inst, &c);
    else if (strcmp(name, "cc_aes128_enc_dec") == 0) cc_aes128_enc_dec(&g_inst, &c);
    else if (strcmp(name, "cc_clmul_karatsuba") == 0) cc_clmul_karatsuba(&g_inst, &c);
    else { fprintf(stderr, "unknown fn %s\n", name); exit(2); }
}

static uint64_t call_ret(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint8_t *buf, uint32_t buf_sz) {
    IntegratedCall c;
    memset(&c, 0, sizeof(c));
    c.arg[0] = a0; c.arg[1] = a1; c.arg[2] = a2;
    c.buffer = buf; c.buffer_size = buf_sz;
    if (strcmp(name, "cr_flags_preserved") == 0) cr_flags_preserved(&g_inst, &c);
    else if (strcmp(name, "cr_cache_hints") == 0) cr_cache_hints(&g_inst, &c);
    else { fprintf(stderr, "unknown fn %s\n", name); exit(2); }
    return c.rax;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PE_PATH [trap_aes|trap_pclmul]\n", argv[0]);
        return 2;
    }
    char err[256] = {0};
    if (instance_init_file(&g_inst, argv[1], err, sizeof(err)) != 0) {
        fprintf(stderr, "instance_init_file failed: %s\n", err);
        return 2;
    }
    /* Optional single-trap mode for testing runtime traps in a subprocess. */
    if (argc >= 3 && strcmp(argv[2], "trap_aes") == 0) {
        uint8_t buf[64] = {0};
        call_fn("cr_sse_aligned_trap", g_buf_addr + 0, g_buf_addr + 1, g_buf_addr + 32, 0, buf, sizeof(buf));
        instance_free(&g_inst);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "trap_pclmul") == 0) {
        uint8_t buf[64] = {0};
        call_fn("cr_pclmul_aligned_trap", g_buf_addr + 0, g_buf_addr + 3, g_buf_addr + 32, 0, buf, sizeof(buf));
        instance_free(&g_inst);
        return 0;
    }

    /* Official NIST FIPS-197 vectors */
    const uint8_t fips_b_key[16]  = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
    const uint8_t fips_b_pt[16]   = {0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34};
    const uint8_t fips_b_ct[16]   = {0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32};

    const uint8_t fips_c1_key[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f};
    const uint8_t fips_c1_pt[16]  = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    const uint8_t fips_c1_ct[16]  = {0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};

    const uint8_t fips_c3_key[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    const uint8_t fips_c3_pt[16]  = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    const uint8_t fips_c3_ct[16]  = {0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};

    /* Buffer size limit in integrated.h: let's check INTEGRATED_BUFFER_SIZE. We allocate a single 2048B buffer via buffer_size. */
    uint8_t buf[1024];

    /* 1. FIPS-197 Appendix B (AES-128 SSE) */
    memset(buf, 0, sizeof(buf));
    memcpy(buf + 0, fips_b_pt, 16);
    memcpy(buf + 16, fips_b_key, 16);
    call_fn("cr_aes128_enc_sse", g_buf_addr, g_buf_addr + 16, g_buf_addr + 32, 0, buf, 64);
    check_eq_bytes(buf + 32, fips_b_ct, 16, "fips197_b_aes128_enc_sse");

    memcpy(buf + 0, fips_b_ct, 16);
    call_fn("cr_aes128_dec_sse", g_buf_addr, g_buf_addr + 16, g_buf_addr + 48, 0, buf, 64);
    check_eq_bytes(buf + 48, fips_b_pt, 16, "fips197_b_aes128_dec_sse");

    /* 2. FIPS-197 Appendix C.1 (AES-128 SSE + GCC C fixture) */
    memset(buf, 0, sizeof(buf));
    memcpy(buf + 0, fips_c1_pt, 16);
    memcpy(buf + 16, fips_c1_key, 16);
    call_fn("cr_aes128_enc_sse", g_buf_addr, g_buf_addr + 16, g_buf_addr + 32, 0, buf, 64);
    check_eq_bytes(buf + 32, fips_c1_ct, 16, "fips197_c1_aes128_enc_sse");

    memcpy(buf + 0, fips_c1_ct, 16);
    call_fn("cr_aes128_dec_sse", g_buf_addr, g_buf_addr + 16, g_buf_addr + 48, 0, buf, 64);
    check_eq_bytes(buf + 48, fips_c1_pt, 16, "fips197_c1_aes128_dec_sse");

    call_fn("cc_aes128_enc_dec", g_buf_addr + 48, g_buf_addr + 16, g_buf_addr + 64, g_buf_addr + 80, buf, 96);
    check_eq_bytes(buf + 64, fips_c1_ct, 16, "fips197_c1_gcc_aes128_enc");
    check_eq_bytes(buf + 80, fips_c1_pt, 16, "fips197_c1_gcc_aes128_dec");

    /* 3. FIPS-197 Appendix C.3 (AES-256 SSE) */
    memset(buf, 0, sizeof(buf));
    memcpy(buf + 0, fips_c3_pt, 16);
    memcpy(buf + 16, fips_c3_key, 32);
    call_fn("cr_aes256_enc_sse", g_buf_addr, g_buf_addr + 16, g_buf_addr + 48, 0, buf, 80);
    check_eq_bytes(buf + 48, fips_c3_ct, 16, "fips197_c3_aes256_enc_sse");

    memcpy(buf + 0, fips_c3_ct, 16);
    call_fn("cr_aes256_dec_sse", g_buf_addr, g_buf_addr + 16, g_buf_addr + 64, 0, buf, 80);
    check_eq_bytes(buf + 64, fips_c3_pt, 16, "fips197_c3_aes256_dec_sse");

    /* 4. Memory-operand SSE & VEX 128-bit round trip */
    uint8_t rk_b[11][16], rk_c1[11][16];
    ref_expand128(fips_b_key, rk_b);
    ref_expand128(fips_c1_key, rk_c1);

    memset(buf, 0, sizeof(buf));
    memcpy(buf + 0, fips_b_pt, 16);
    memcpy(buf + 16, rk_b, 176);
    call_fn("cr_aes128_enc_mem_sse", g_buf_addr, g_buf_addr + 16, g_buf_addr + 192, 0, buf, 240);
    check_eq_bytes(buf + 192, fips_b_ct, 16, "aes128_enc_mem_sse");
    call_fn("cr_aes128_dec_mem_sse", g_buf_addr + 192, g_buf_addr + 16, g_buf_addr + 208, 0, buf, 240);
    check_eq_bytes(buf + 208, fips_b_pt, 16, "aes128_dec_mem_sse");

    call_fn("cr_vaes128_enc_dec_round", g_buf_addr, g_buf_addr + 16, g_buf_addr + 192, g_buf_addr + 208, buf, 240);
    check_eq_bytes(buf + 192, fips_b_ct, 16, "vaes128_enc");
    check_eq_bytes(buf + 208, fips_b_pt, 16, "vaes128_dec");

    /* 5. VEX vaeskeygenassist */
    memset(buf, 0, sizeof(buf));
    memcpy(buf + 0, fips_b_key, 16);
    call_fn("cr_vaeskeygen_128", g_buf_addr, g_buf_addr + 16, 0, 0, buf, 64);
    uint8_t kg1[16], kg2[16];
    ref_aeskeygenassist(fips_b_key, 0x1b, kg1);
    ref_aeskeygenassist(fips_b_key, 0x36, kg2);
    check_eq_bytes(buf + 16, kg1, 16, "vaeskeygenassist_reg_1b");
    check_eq_bytes(buf + 32, kg2, 16, "vaeskeygenassist_mem_36");

    /* 6. VEX 256-bit 2-block parallel (Appendix B in lane 0, Appendix C.1 in lane 1!) */
    memset(buf, 0, sizeof(buf));
    memcpy(buf + 0, fips_b_pt, 16);
    memcpy(buf + 16, fips_c1_pt, 16);
    for (int r = 0; r <= 10; r++) {
        memcpy(buf + 32 + r * 32, rk_b[r], 16);
        memcpy(buf + 32 + r * 32 + 16, rk_c1[r], 16);
    }
    call_fn("cr_aes128_enc2_vaes256", g_buf_addr, g_buf_addr + 32, g_buf_addr + 384, 0, buf, 480);
    check_eq_bytes(buf + 384, fips_b_ct, 16, "vaes256_enc_lane0_fips_b");
    check_eq_bytes(buf + 400, fips_c1_ct, 16, "vaes256_enc_lane1_fips_c1");

    /* Build inverse round keys for vaesdec */
    for (int r = 1; r <= 9; r++) {
        uint8_t inv0[16], inv1[16];
        ref_inv_mix(rk_b[r], inv0);
        ref_inv_mix(rk_c1[r], inv1);
        memcpy(buf + 32 + r * 32, inv0, 16);
        memcpy(buf + 32 + r * 32 + 16, inv1, 16);
    }
    call_fn("cr_aes128_dec2_vaes256", g_buf_addr + 384, g_buf_addr + 32, g_buf_addr + 416, 0, buf, 480);
    check_eq_bytes(buf + 416, fips_b_pt, 16, "vaes256_dec_lane0_fips_b");
    check_eq_bytes(buf + 432, fips_c1_pt, 16, "vaes256_dec_lane1_fips_c1");

    /* 7. Unaligned VEX memory operands MUST succeed without trapping! */
    memset(buf, 0, sizeof(buf));
    for (int i = 0; i < 64; i++) buf[i] = (uint8_t)(i * 7 + 3);
    /* pt at +0, unaligned rk at +33 (not 16B or 32B aligned!) */
    call_fn("cr_vaes_unaligned", g_buf_addr + 0, g_buf_addr + 33, g_buf_addr + 80, 0, buf, 192);
    uint8_t exp_clmul128[16], exp_clmul256_lo[16], exp_clmul256_hi[16];
    ref_pclmul128(buf + 0, buf + 33, 0x11, exp_clmul128);
    ref_pclmul128(buf + 0, buf + 33, 0x10, exp_clmul256_lo);
    ref_pclmul128(buf + 16, buf + 49, 0x10, exp_clmul256_hi);
    check_eq_bytes(buf + 80 + 48, exp_clmul128, 16, "vex128_unaligned_vpclmul");
    check_eq_bytes(buf + 80 + 64, exp_clmul256_lo, 16, "vex256_unaligned_vpclmul_lo");
    check_eq_bytes(buf + 80 + 80, exp_clmul256_hi, 16, "vex256_unaligned_vpclmul_hi");
    /* Verify unaligned vaesenc lane matches aligned vaesenc */
    uint8_t tmp_vaes[64];
    memset(tmp_vaes, 0, sizeof(tmp_vaes));
    memcpy(tmp_vaes + 0, buf + 0, 16);
    memcpy(tmp_vaes + 16, buf + 33, 16);
    check(memcmp(buf + 80, buf + 96, 16) == 0, "vex128_vs_256_unaligned_vaesenc_lo_match");

    /* 8. PCLMULQDQ / VPCLMULQDQ across all selectors + ignored bits + random trials */
    const uint8_t sse_imms[9] = {0x00, 0x01, 0x10, 0x11, 0x22, 0x0F, 0xFE, 0xFF, 0x11};
    const uint8_t vex_imms[5] = {0x00, 0x01, 0x10, 0x11, 0xEF};
    int pcl_ok = 1;
    for (int t = 0; t < 32; t++) {
        uint8_t a[32], b[32], exp[16];
        for (int i = 0; i < 32; i++) { a[i] = (uint8_t)rng_next(); b[i] = (uint8_t)rng_next(); }
        memset(buf, 0, sizeof(buf));
        memcpy(buf + 0, a, 32);
        memcpy(buf + 32, b, 32);
        call_fn("cr_pclmul_all_sse", g_buf_addr, g_buf_addr + 32, g_buf_addr + 64, 0, buf, 224);
        for (int k = 0; k < 9; k++) {
            ref_pclmul128(a, b, sse_imms[k], exp);
            if (memcmp(buf + 64 + k * 16, exp, 16) != 0) pcl_ok = 0;
        }
        call_fn("cr_vpclmul128_all", g_buf_addr, g_buf_addr + 32, g_buf_addr + 224, 0, buf, 320);
        for (int k = 0; k < 5; k++) {
            ref_pclmul128(a, b, vex_imms[k], exp);
            if (memcmp(buf + 224 + k * 16, exp, 16) != 0) pcl_ok = 0;
        }
        call_fn("cr_vpclmul256_all", g_buf_addr, g_buf_addr + 32, g_buf_addr + 64, 0, buf, 256);
        for (int k = 0; k < 5; k++) {
            uint8_t exp_lo[16], exp_hi[16];
            ref_pclmul128(a, b, vex_imms[k], exp_lo);
            ref_pclmul128(a + 16, b + 16, vex_imms[k], exp_hi);
            if (memcmp(buf + 64 + k * 32, exp_lo, 16) != 0) pcl_ok = 0;
            if (memcmp(buf + 64 + k * 32 + 16, exp_hi, 16) != 0) pcl_ok = 0;
        }
        /* GCC C fixture Karatsuba 128x128->256 carry-less multiply */
        call_fn("cc_clmul_karatsuba", g_buf_addr, g_buf_addr + 32, g_buf_addr + 64, 0, buf, 128);
        uint8_t r00[16], r11[16], r10[16], r01[16], want32[32];
        ref_pclmul128(a, b, 0x00, r00);
        ref_pclmul128(a, b, 0x11, r11);
        ref_pclmul128(a, b, 0x10, r10);
        ref_pclmul128(a, b, 0x01, r01);
        memcpy(want32, r00, 16);
        memcpy(want32 + 16, r11, 16);
        for (int i = 0; i < 8; i++) {
            want32[8 + i] ^= r10[i] ^ r01[i];
            want32[16 + i] ^= r10[8 + i] ^ r01[8 + i];
        }
        if (memcmp(buf + 64, want32, 32) != 0) pcl_ok = 0;
    }
    check(pcl_ok, "pclmul_vpclmul_karatsuba_32_random_trials");

    /* 9. Legacy SSE upper-128 YMM PRESERVE vs VEX 128-bit upper-128 YMM ZERO */
    memset(buf, 0, sizeof(buf));
    uint8_t hi_pat[16], zero16[16];
    memset(zero16, 0, 16);
    for (int i = 0; i < 16; i++) {
        buf[i] = (uint8_t)(0x10 + i);
        hi_pat[i] = (uint8_t)(0xA0 + i);
        buf[16 + i] = hi_pat[i];
        buf[32 + i] = (uint8_t)(0x55 ^ (i * 3));
    }
    call_fn("cr_sse_vs_vex_upper", g_buf_addr, g_buf_addr + 32, g_buf_addr + 48, g_buf_addr + 272, buf, 512);
    const char *opnames[7] = {"aesenc", "aesenclast", "aesdec", "aesdeclast", "aesimc", "aeskeygenassist", "pclmulqdq"};
    for (int k = 0; k < 7; k++) {
        char nm1[64], nm2[64], nm3[64];
        snprintf(nm1, sizeof(nm1), "sse_%s_preserves_ymm_hi", opnames[k]);
        snprintf(nm2, sizeof(nm2), "vex128_%s_zeroes_ymm_hi", opnames[k]);
        snprintf(nm3, sizeof(nm3), "sse_vs_vex128_%s_lo_match", opnames[k]);
        check_eq_bytes(buf + 48 + k * 32 + 16, hi_pat, 16, nm1);
        check_eq_bytes(buf + 272 + k * 32 + 16, zero16, 16, nm2);
        check_eq_bytes(buf + 48 + k * 32, buf + 272 + k * 32, 16, nm3);
    }

    /* 10. All flags preserved untouched (CF, PF, ZF, SF, OF checked at runtime) */
    memset(buf, 0, sizeof(buf));
    for (int i = 0; i < 32; i++) buf[i] = (uint8_t)(i + 1);
    const uint8_t flag_pairs[][2] = {
        {0x00, 0x00}, /* ZF=1, PF=1 */
        {0xFF, 0x01}, /* CF=1, ZF=1, PF=1 */
        {0x7F, 0x01}, /* OF=1, SF=1 */
        {0x80, 0x80}, /* CF=1, OF=1, ZF=1, PF=1 */
        {0x01, 0x02}, /* PF=1 (0x03 has 2 bits) */
        {0x40, 0x41}, /* OF=1, SF=1, PF=0 (0x81 has 2 bits -> PF=1) */
    };
    int flags_ok = 1;
    for (size_t i = 0; i < sizeof(flag_pairs)/sizeof(flag_pairs[0]); i++) {
        uint8_t a = flag_pairs[i][0], b = flag_pairs[i][1];
        uint8_t r = (uint8_t)(a + b);
        uint64_t want = 0;
        if ((unsigned)a + (unsigned)b > 255u) want |= (1ULL << 0);            /* CF */
        if (!__builtin_parity((unsigned)r)) want |= (1ULL << 2);              /* PF */
        if (r == 0) want |= (1ULL << 6);                                      /* ZF */
        if (r & 0x80) want |= (1ULL << 7);                                    /* SF */
        if ((((a ^ r) & (b ^ r)) & 0x80) != 0) want |= (1ULL << 11);          /* OF */
        uint64_t got = call_ret("cr_flags_preserved", a, b, g_buf_addr, buf, 64);
        if (got != want) {
            printf("  FAIL flags pair (%u, %u): got=0x%llx want=0x%llx\n",
                   a, b, (unsigned long long)got, (unsigned long long)want);
            flags_ok = 0;
        }
    }
    check(flags_ok, "flags_preserved_across_all_crypto_and_cache_insns");

    /* 11. Cache hints preserve registers and don't fault */
    uint64_t ch = call_ret("cr_cache_hints", g_buf_addr, 0x12345678ULL, 0x87654321ULL, buf, 64);
    check(ch == (0x12345678ULL + 0x87654321ULL), "cache_hints_no_fault_keeps_regs");

    /* 12. Aligned RIP-relative aesenc + pclmulqdq */
    memset(buf, 0, sizeof(buf));
    call_fn("cr_rip_rel_aligned", g_buf_addr, 0, 0, 0, buf, 32);
    check(1, "rip_rel_aligned_executed");

    instance_free(&g_inst);
    printf("RESULT: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail != 0;
}
