/* Native Apple Silicon (arm64) differential, flag, width, alignment, bounds,
 * and sanitizer test harness for static-recomp/atomics/.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_atomics.h"

static uint64_t g_checks = 0;
static uint64_t g_fails = 0;

static void chk64(const char *tag, uint64_t got, uint64_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL %s: got 0x%016llx, exp 0x%016llx\n",
                tag, (unsigned long long)got, (unsigned long long)exp);
        g_fails++;
    }
}

static uint8_t parity8(uint8_t x) {
    x ^= (uint8_t)(x >> 4);
    x ^= (uint8_t)(x >> 2);
    x ^= (uint8_t)(x >> 1);
    return (uint8_t)((~x) & 1U);
}

static uint32_t expected_sub_flags(uint64_t a, uint64_t b, int bits) {
    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    a &= m; b &= m;
    uint64_t r = (a - b) & m;
    uint32_t cf = (a < b) ? 1U : 0U;
    uint32_t pf = parity8((uint8_t)(r & 0xFFU));
    uint32_t zf = (r == 0) ? 1U : 0U;
    uint32_t sf = (uint32_t)((r >> (bits - 1)) & 1ULL);
    uint32_t of = (uint32_t)((((a ^ b) & (a ^ r)) >> (bits - 1)) & 1ULL);
    return cf | (pf << 1) | (zf << 2) | (sf << 3) | (of << 4);
}

static uint32_t expected_incdec_flags(uint64_t old, int is_dec, int bits, uint32_t init_cf) {
    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    old &= m;
    uint64_t b = 1ULL;
    uint64_t r = is_dec ? ((old - b) & m) : ((old + b) & m);
    uint32_t pf = parity8((uint8_t)(r & 0xFFU));
    uint32_t zf = (r == 0) ? 1U : 0U;
    uint32_t sf = (uint32_t)((r >> (bits - 1)) & 1ULL);
    uint32_t of = is_dec
        ? (uint32_t)((((old ^ b) & (old ^ r)) >> (bits - 1)) & 1ULL)
        : (uint32_t)(((~(old ^ b) & (old ^ r)) >> (bits - 1)) & 1ULL);
    return (init_cf & 1U) | (pf << 1) | (zf << 2) | (sf << 3) | (of << 4);
}

static void run_cas_test(X64MutInstance *inst, int bits, uint64_t mem_init, uint64_t init_rax, uint64_t desired) {
    uint8_t buf[32];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, &mem_init, (size_t)(bits / 8));
    IntegratedCall c = {0};
    c.buffer = buf; c.buffer_size = sizeof(buf);
    c.arg[0] = INTEGRATED_BUFFER;
    c.arg[1] = init_rax;
    c.arg[2] = desired;
    c.arg[3] = INTEGRATED_BUFFER + 16;

    if (bits == 8)       at_at_cas8_cfzf(inst, &c);
    else if (bits == 16) at_at_cas16_flags(inst, &c);
    else if (bits == 32) at_at_cas32_flags(inst, &c);
    else                 at_at_cas64_flags(inst, &c);

    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t old = mem_init & m;
    uint64_t acc = init_rax & m;
    int match = (old == acc);
    uint64_t exp_mem = match ? (desired & m) : old;
    uint64_t exp_rax;
    if (match) exp_rax = init_rax;
    else if (bits == 64) exp_rax = old;
    else if (bits == 32) exp_rax = (uint32_t)old;
    else exp_rax = (init_rax & ~m) | old;
    uint32_t exp_f = expected_sub_flags(acc, old, bits);

    uint64_t got_mem = 0, got_rax = 0;
    memcpy(&got_mem, buf, (size_t)(bits / 8));
    memcpy(&got_rax, buf + 16, 8);
    chk64("cas_mem",   got_mem, exp_mem);
    chk64("cas_rax",   got_rax, exp_rax);
    chk64("cas_flags", (uint32_t)c.rax, exp_f);
}

static void run_id_test(X64MutInstance *inst, int bits, int is_dec, uint64_t mem_init, uint32_t init_cf) {
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, &mem_init, (size_t)(bits / 8));
    IntegratedCall c = {0};
    c.buffer = buf; c.buffer_size = sizeof(buf);
    c.arg[0] = INTEGRATED_BUFFER;
    c.arg[1] = init_cf;
    if (bits == 8)       (is_dec ? at_at_dec8_flags  : at_at_inc8_flags)(inst, &c);
    else if (bits == 16) (is_dec ? at_at_dec16_flags : at_at_inc16_flags)(inst, &c);
    else if (bits == 32) (is_dec ? at_at_dec32_flags : at_at_inc32_flags)(inst, &c);
    else                 (is_dec ? at_at_dec64_flags : at_at_inc64_flags)(inst, &c);

    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t exp_mem = (is_dec ? (mem_init - 1ULL) : (mem_init + 1ULL)) & m;
    uint64_t got_mem = 0;
    memcpy(&got_mem, buf, (size_t)(bits / 8));
    chk64("id_mem",   got_mem, exp_mem);
    chk64("id_flags", (uint32_t)c.rax, expected_incdec_flags(mem_init, is_dec, bits, init_cf));
}

int main(int argc, char **argv) {
    const char *dll = (argc > 1) ? argv[1] : "build/fixture_atomics.dll";
    int mode = (argc > 2) ? atoi(argv[2]) : 0;

    X64MutInstance inst, inst_b;
    char err[256] = {0};
    if (at_instance_init_file(&inst, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 2;
    }

    if (mode == 1) {
        /* Unaligned computed lock cmpxchg (offset +1 for 64-bit) -> MUST trap */
        uint8_t buf[16] = {0};
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = INTEGRATED_BUFFER + 1;
        c.arg[3] = INTEGRATED_BUFFER + 8;
        at_at_cas64_flags(&inst, &c);
        return 0;
    }
    if (mode == 2) {
        /* Unaligned computed lock inc (offset +2 for 32-bit) -> MUST trap */
        uint8_t buf[16] = {0};
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = INTEGRATED_BUFFER + 2;
        at_at_inc32_flags(&inst, &c);
        return 0;
    }
    if (mode == 3) {
        /* Unaligned computed xchg (offset +1 for 16-bit) -> MUST trap */
        uint8_t buf[16] = {0};
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = INTEGRATED_BUFFER + 1;
        at_at_xchg16_keep_hi(&inst, &c);
        return 0;
    }
    if (mode == 4) {
        /* OOB atomic access past caller buffer -> MUST trap */
        uint8_t buf[16] = {0};
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = INTEGRATED_BUFFER + 0x2000;
        at_at_inc32_flags(&inst, &c);
        return 0;
    }

    /* 1. lock cmpxchg at 8/16/32/64 (match, mismatch, signed overflow, upper-bit rules) */
    static const uint64_t vals[] = {
        0ULL, 1ULL, 0x7FULL, 0x80ULL, 0xFFULL, 0x7FFFULL, 0x8000ULL, 0xFFFFULL,
        0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL,
    };
    const size_t nv = sizeof(vals) / sizeof(vals[0]);
    for (size_t i = 0; i < nv; i++) {
        for (size_t j = 0; j < nv; j++) {
            uint64_t hi = 0x1122334455667700ULL;
            run_cas_test(&inst, 8,  vals[i], hi | (vals[j] & 0xFFULL), 0xABULL);
            run_cas_test(&inst, 16, vals[i], (hi & ~0xFFFFULL) | (vals[j] & 0xFFFFULL), 0xBEEFULL);
            run_cas_test(&inst, 32, vals[i], 0xDEADBEEF00000000ULL | (vals[j] & 0xFFFFFFFFULL), 0xCAFEBABEULL);
            run_cas_test(&inst, 64, vals[i], vals[j], 0x0123456789ABCDEFULL);
        }
    }

    /* 2. lock inc / lock dec at 8/16/32/64 with BOTH CF=0 and CF=1 (CF must be preserved!) */
    for (size_t i = 0; i < nv; i++) {
        for (uint32_t cf = 0; cf <= 1; cf++) {
            run_id_test(&inst, 8,  0, vals[i], cf);
            run_id_test(&inst, 8,  1, vals[i], cf);
            run_id_test(&inst, 16, 0, vals[i], cf);
            run_id_test(&inst, 16, 1, vals[i], cf);
            run_id_test(&inst, 32, 0, vals[i], cf);
            run_id_test(&inst, 32, 1, vals[i], cf);
            run_id_test(&inst, 64, 0, vals[i], cf);
            run_id_test(&inst, 64, 1, vals[i], cf);
        }
    }

    /* 3. Implicit xchg (no lock prefix) & explicit lock xchg, incl. high-byte AH & 16b keep-hi & 32b zext */
    {
        uint8_t b8 = 0x5AU;
        IntegratedCall c = {0};
        c.buffer = &b8; c.buffer_size = 1;
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = 0x11223344556677AAULL;
        at_at_xchg8_keep_hi(&inst, &c);
        chk64("xchg8_mem", b8, 0xAAU);
        chk64("xchg8_rax", c.rax, 0x112233445566775AULL);

        b8 = 0x33U;
        c.arg[1] = 0xAABBCCDDEEFF9911ULL;
        at_at_xchg8_ah(&inst, &c);
        chk64("xchg8_ah_mem", b8, 0x99U);
        chk64("xchg8_ah_rax", c.rax, 0xAABBCCDDEEFF3311ULL);

        uint16_t b16 = 0x4567U;
        c.buffer = &b16; c.buffer_size = 2;
        c.arg[1] = 0x11223344556689ABULL;
        at_at_xchg16_keep_hi(&inst, &c);
        chk64("xchg16_mem", b16, 0x89ABU);
        chk64("xchg16_rax", c.rax, 0x1122334455664567ULL);

        uint32_t b32 = 0x12345678U;
        c.buffer = &b32; c.buffer_size = 4;
        c.arg[1] = 0xFFFFFFFFDEADBEEFULL;
        at_at_xchg32_zext(&inst, &c);
        chk64("xchg32_mem", b32, 0xDEADBEEFU);
        chk64("xchg32_rax_zext", c.rax, 0x0000000012345678ULL); /* 32-bit zero-ext! */

        uint64_t b64 = 0x0102030405060708ULL;
        c.buffer = &b64; c.buffer_size = 8;
        c.arg[1] = 0xF0E0D0C0B0A09080ULL;
        at_at_xchg64_explicit_lock(&inst, &c);
        chk64("xchg64_mem", b64, 0xF0E0D0C0B0A09080ULL);
        chk64("xchg64_rax", c.rax, 0x0102030405060708ULL);
    }

    /* 4. xchg preserves ALL flags including fused cmp -> xchg -> setl */
    static const int32_t spairs[][2] = {
        {0, 0}, {-1, 1}, {1, -1}, {INT32_MIN, 1}, {INT32_MAX, -1},
    };
    for (size_t i = 0; i < sizeof(spairs) / sizeof(spairs[0]); i++) {
        uint64_t slot = 0x55ULL;
        IntegratedCall c = {0};
        c.buffer = &slot; c.buffer_size = 8;
        c.arg[0] = (uint32_t)spairs[i][0]; c.arg[1] = (uint32_t)spairs[i][1];
        c.arg[2] = INTEGRATED_BUFFER; c.arg[3] = 0xAAULL;
        at_at_xchg_preserves_flags(&inst, &c);
        chk64("xchg_flags_lt", (uint32_t)c.rax, spairs[i][0] < spairs[i][1] ? 1ULL : 0ULL);
        chk64("xchg_flags_mem", slot, 0xAAULL);
    }

    /* 5. RIP-relative .data/.bss atomics + two-instance isolation! */
    if (at_instance_init_file(&inst_b, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(b) failed: %s\n", err);
        at_instance_free(&inst);
        return 2;
    }
    {
        IntegratedCall c = {0};
        c.arg[0] = 100ULL; at_at_bss_cas_add(&inst, &c); chk64("bss_cas_add_1", c.rax, 100ULL);
        c.arg[0] = 250ULL; at_at_bss_cas_add(&inst, &c); chk64("bss_cas_add_2", c.rax, 350ULL);
        at_at_inc_data32(&inst, &c); chk64("inc_data32", (uint32_t)c.rax, 0xCAFEBABFU);
        at_at_dec_data64(&inst, &c); chk64("dec_data64", c.rax, 0x1122334455667787ULL);
        c.arg[0] = 0x9988776655443322ULL;
        at_at_xchg_data64(&inst, &c); chk64("xchg_data64_old", c.rax, 0x1122334455667787ULL);

        /* Instance B MUST be completely untouched! */
        c.arg[0] = 1ULL; at_at_bss_cas_add(&inst_b, &c); chk64("b_isolated_bss", c.rax, 1ULL);
        at_at_inc_data32(&inst_b, &c); chk64("b_isolated_data32", (uint32_t)c.rax, 0xCAFEBABFU);
        c.arg[0] = 0ULL; at_at_xchg_data64(&inst_b, &c); chk64("b_isolated_data64", c.rax, 0x1122334455667788ULL);
    }

    /* 6. Explicit 32-bit CMPXCHG upper-RAX check (nonzero high bits preserved on SUCCESS, zeroed on FAIL) */
    {
        uint32_t slot = 0x12345678U;
        uint64_t out_rax = 0;
        uint8_t buf[32] = {0};
        memcpy(buf, &slot, 4);
        IntegratedCall c = {0};
        c.buffer = buf; c.buffer_size = sizeof(buf);
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 0xABCDEF0112345678ULL; /* MATCH: high 32 bits MUST be preserved! */
        c.arg[2] = 0x99887766U;
        c.arg[3] = INTEGRATED_BUFFER + 16;
        at_at_cas32_flags(&inst, &c);
        memcpy(&out_rax, buf + 16, 8);
        chk64("cas32_success_preserves_hi_rax", out_rax, 0xABCDEF0112345678ULL);
        chk64("cas32_success_zf", (c.rax >> 2) & 1ULL, 1ULL);

        /* Now mismatch: upper 32 bits MUST be zero-extended! */
        c.arg[1] = 0xABCDEF0100000000ULL;
        at_at_cas32_flags(&inst, &c);
        memcpy(&out_rax, buf + 16, 8);
        chk64("cas32_fail_zext_rax", out_rax, 0x0000000099887766ULL);
        chk64("cas32_fail_zf", (c.rax >> 2) & 1ULL, 0ULL);
    }

    /* 7. lock xadd (8/16/32/64, high byte ah, 32b zext, aliasing [rcx], ecx, exact ADD flags) */
    {
        for (size_t i = 0; i < nv; i++) {
            for (size_t j = 0; j < nv; j++) {
                uint8_t buf[32] = {0};
                uint64_t mval = vals[i], sval = vals[j], out_rax = 0;
                memcpy(buf, &mval, 8);
                IntegratedCall c = {0};
                c.buffer = buf; c.buffer_size = sizeof(buf);
                c.arg[0] = INTEGRATED_BUFFER;
                c.arg[1] = 0xAABBCCDDEEFF0000ULL | (sval & 0xFFFFULL);
                c.arg[2] = INTEGRATED_BUFFER + 16;
                at_at_xadd8_flags(&inst, &c);
                uint8_t got_m8 = buf[0];
                memcpy(&out_rax, buf + 16, 8);
                chk64("xadd8_mem", got_m8, (uint8_t)(mval + sval));
                chk64("xadd8_rax", out_rax, (c.arg[1] & ~0xFFULL) | (mval & 0xFFULL));
                uint32_t exp_cf = ((uint8_t)mval + (uint8_t)sval > 0xFFU) ? 1U : 0U;
                uint8_t r8 = (uint8_t)(mval + sval);
                uint32_t exp_f8 = exp_cf | ((uint32_t)parity8(r8) << 1) | ((r8 == 0 ? 1U : 0U) << 2) |
                                  ((uint32_t)(r8 >> 7) << 3) |
                                  ((uint32_t)((((~(mval ^ sval)) & (mval ^ r8)) >> 7) & 1ULL) << 4);
                chk64("xadd8_flags", (uint32_t)c.rax, exp_f8);

                memcpy(buf, &mval, 8);
                c.arg[1] = sval;
                at_at_xadd64_flags(&inst, &c);
                uint64_t got_m64 = 0;
                memcpy(&got_m64, buf, 8);
                memcpy(&out_rax, buf + 16, 8);
                uint64_t r64 = mval + sval;
                chk64("xadd64_mem", got_m64, r64);
                chk64("xadd64_rax", out_rax, mval);
                uint32_t exp_f64 = (r64 < mval ? 1U : 0U) | ((uint32_t)parity8((uint8_t)r64) << 1) |
                                   ((r64 == 0 ? 1U : 0U) << 2) | ((uint32_t)(r64 >> 63) << 3) |
                                   ((uint32_t)((((~(mval ^ sval)) & (mval ^ r64)) >> 63) & 1ULL) << 4);
                chk64("xadd64_flags", (uint32_t)c.rax, exp_f64);
            }
        }
        /* ah high-byte & 16-bit keep-hi & base/src aliasing [rcx], ecx */
        uint8_t b8 = 0x10U;
        IntegratedCall c = {0};
        c.buffer = &b8; c.buffer_size = 1;
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = 0xAABBCCDDEEFF2099ULL;
        at_at_xadd8_ah(&inst, &c);
        chk64("xadd8_ah_mem", b8, 0x30U);
        chk64("xadd8_ah_rax", c.rax, 0xAABBCCDDEEFF1099ULL);

        uint16_t b16 = 0x4000U;
        c.buffer = &b16; c.buffer_size = 2;
        c.arg[1] = 0x1122334455660123ULL;
        at_at_xadd16_keep_hi(&inst, &c);
        chk64("xadd16_mem", b16, 0x4123U);
        chk64("xadd16_rax", c.rax, 0x1122334455664000ULL);

        uint32_t b32 = 0x00001000U;
        c.buffer = &b32; c.buffer_size = 4;
        c.arg[0] = INTEGRATED_BUFFER;
        at_at_xadd32_alias_rcx(&inst, &c);
        chk64("xadd32_alias_mem", b32, (uint32_t)(0x00001000U + (uint32_t)INTEGRATED_BUFFER));
        chk64("xadd32_alias_rcx_zext", c.rax, 0x0000000000001000ULL);
    }

    /* 8. lock add / or / and (reg + sign-extended imm8/imm32) */
    {
        uint32_t b32 = 0x7FFFFFFFU;
        IntegratedCall c = {0};
        c.buffer = &b32; c.buffer_size = 4;
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = 1U;
        at_at_ladd32_flags(&inst, &c);
        chk64("ladd32_mem", b32, 0x80000000U);
        chk64("ladd32_of_sf", ((c.rax >> 3) & 3ULL), 3ULL); /* sf=1, of=1 */

        uint64_t b64 = 0ULL;
        c.buffer = &b64; c.buffer_size = 8;
        at_at_ladd64_imm8_neg(&inst, &c);
        chk64("ladd64_imm8_neg_mem", b64, 0xFFFFFFFFFFFFFFFFULL);
        chk64("ladd64_imm8_neg_cf_of", (c.rax & 1ULL) | ((c.rax >> 4) & 1ULL), 0ULL);

        b64 = 0x80000000ULL;
        at_at_ladd64_imm32_min(&inst, &c);
        chk64("ladd64_imm32_min_mem", b64, 0x0000000000000000ULL);
        chk64("ladd64_imm32_min_cf_zf", (c.rax & 1ULL) | ((c.rax >> 2) & 1ULL), 1ULL);
        b64 = 0x0000000000000001ULL;
        at_at_ladd64_imm32_min(&inst, &c);
        chk64("ladd64_imm32_min_sext_hi", b64, 0xFFFFFFFF80000001ULL);

        b64 = 0x0F0F000000000000ULL;
        c.arg[1] = 0xF0F0000000000001ULL;
        at_at_lor64_flags(&inst, &c);
        chk64("lor64_mem", b64, 0xFFFF000000000001ULL);
        chk64("lor64_cf_of_zero", (c.rax & 1ULL) | ((c.rax >> 4) & 1ULL), 0ULL);
        chk64("lor64_sf", (c.rax >> 3) & 1ULL, 1ULL);

        b32 = 0xFFFF00FFU;
        c.buffer = &b32; c.buffer_size = 4;
        c.arg[1] = 0x0000FFFFU;
        at_at_land32_flags(&inst, &c);
        chk64("land32_mem", b32, 0x000000FFU);
        chk64("land32_cf_of_zero", (c.rax & 1ULL) | ((c.rax >> 4) & 1ULL), 0ULL);

        b64 = 0x10ULL;
        c.buffer = &b64; c.buffer_size = 8;
        at_at_lor64_imm8_neg2(&inst, &c);
        chk64("lor64_imm8_neg2", b64, 0xFFFFFFFFFFFFFFFEULL);
        b64 = 0x123456789ABCDEF1ULL;
        at_at_land64_imm8_neg2(&inst, &c);
        chk64("land64_imm8_neg2", b64, 0x123456789ABCDEF0ULL);
    }

    /* 9. mfence / sfence / lfence preserve flags (fused cmp -> fences -> setl) */
    for (size_t i = 0; i < sizeof(spairs) / sizeof(spairs[0]); i++) {
        IntegratedCall c = {0};
        c.arg[0] = (uint32_t)spairs[i][0]; c.arg[1] = (uint32_t)spairs[i][1];
        at_at_fences_preserve_flags(&inst, &c);
        chk64("fences_flags_lt", (uint32_t)c.rax, spairs[i][0] < spairs[i][1] ? 1ULL : 0ULL);
    }

    at_instance_free(&inst);
    at_instance_free(&inst_b);
    printf("Atomics differential, flag & isolation tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
