/* Native Apple Silicon (arm64) differential & edge-value test harness
 * for static-recomp/bitops/.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_bitops.h"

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

static uint64_t ref_bextr(uint64_t src, uint64_t ctrl, int bits) {
    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t start = ctrl & 0xFFULL;
    uint64_t len = (ctrl >> 8) & 0xFFULL;
    if (len == 0 || start >= (uint64_t)bits) return 0;
    uint64_t sh = (src & m) >> start;
    uint64_t avail = (uint64_t)bits - start;
    return (len >= avail) ? sh : (sh & ((1ULL << len) - 1ULL));
}

static uint64_t call2(void (*fn)(X64MutInstance*, IntegratedCall*), X64MutInstance *inst, uint64_t a0, uint64_t a1) {
    IntegratedCall c = {0};
    c.arg[0] = a0; c.arg[1] = a1;
    fn(inst, &c);
    return c.rax;
}

static uint64_t call3(void (*fn)(X64MutInstance*, IntegratedCall*), X64MutInstance *inst, uint64_t a0, uint64_t a1, uint64_t a2) {
    IntegratedCall c = {0};
    c.arg[0] = a0; c.arg[1] = a1; c.arg[2] = a2;
    fn(inst, &c);
    return c.rax;
}

static uint64_t g_rng = 0x9E3779B97F4A7C15ULL;
static uint64_t rng64(void) {
    uint64_t x = g_rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

int main(int argc, char **argv) {
    const char *dll = (argc > 1) ? argv[1] : "build/fixture_bitops.dll";
    X64MutInstance inst;
    char err[256] = {0};
    if (bo_instance_init_file(&inst, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 2;
    }

    static const uint64_t edges64[] = {
        0ULL, 1ULL, 2ULL, 0x80ULL, 0xFFFFULL, 0x10000ULL,
        0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL,
        0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL,
    };
    const size_t n_e = sizeof(edges64) / sizeof(edges64[0]);

    /* 1. rorx 32 & 64 */
    for (size_t i = 0; i < n_e; i++) {
        uint64_t x = edges64[i];
        uint32_t x32 = (uint32_t)x;
        chk64("rorx32", call2(bo_bo_rorx32, &inst, x32, 0), (uint32_t)((x32 >> 7) | (x32 << 25)));
        chk64("rorx64", call2(bo_bo_rorx64, &inst, x, 0), (x >> 37) | (x << 27));
    }

    /* 2. bextr 32 & 64 + ZF flag */
    static const uint64_t ctrls[] = {
        0x0000, 0x0100, 0x0800, 0x2000, 0x4000, 0xFF00,
        0x0404, 0x081F, 0x101F, 0x013F, 0x203F, 0x0140, 0xFFFF,
    };
    for (size_t i = 0; i < n_e; i++) {
        for (size_t j = 0; j < sizeof(ctrls) / sizeof(ctrls[0]); j++) {
            uint64_t s = edges64[i], c = ctrls[j];
            chk64("bextr32", call2(bo_bo_bextr32, &inst, (uint32_t)s, (uint32_t)c), ref_bextr(s, c, 32));
            uint64_t e64 = ref_bextr(s, c, 64);
            chk64("bextr64", call2(bo_bo_bextr64, &inst, s, c), e64);
            chk64("bextr64_zf", call2(bo_bo_bextr64_zf, &inst, s, c), e64 == 0 ? 1ULL : 0ULL);
        }
    }

    /* 3. andn 32 & 64 + ZF/SF/CF flags */
    for (size_t i = 0; i < n_e; i++) {
        for (size_t j = 0; j < n_e; j++) {
            uint64_t a = edges64[i], b = edges64[j];
            uint32_t r32 = (~(uint32_t)a) & (uint32_t)b;
            uint64_t r64 = (~a) & b;
            chk64("andn32", call2(bo_bo_andn32, &inst, a, b), r32);
            uint64_t ef = (r64 == 0 ? 1ULL : 0ULL) | ((r64 >> 63) << 1); /* CF always 0 */
            chk64("andn64_flags", call2(bo_bo_andn64_flags, &inst, a, b), ef);
        }
    }

    /* 4. blsr 32 & 64 + ZF/SF/CF flags */
    for (size_t i = 0; i < n_e; i++) {
        uint64_t x = edges64[i];
        uint32_t r32 = (uint32_t)x & ((uint32_t)x - 1U);
        uint64_t r64 = x & (x - 1ULL);
        chk64("blsr32", call2(bo_bo_blsr32, &inst, x, 0), r32);
        uint64_t ef = (r64 == 0 ? 1ULL : 0ULL) | ((r64 >> 63) << 1) | ((x == 0 ? 1ULL : 0ULL) << 2);
        chk64("blsr64_flags", call2(bo_bo_blsr64_flags, &inst, x, 0), ef);
    }

    /* 5. shlx / shrx 32 & 64 (incl. masked counts >= width) */
    static const uint64_t cnts[] = {0, 1, 7, 31, 32, 33, 63, 64, 65, 255};
    for (size_t i = 0; i < n_e; i++) {
        for (size_t j = 0; j < sizeof(cnts) / sizeof(cnts[0]); j++) {
            uint64_t x = edges64[i], c = cnts[j];
            chk64("shlx32", call2(bo_bo_shlx32, &inst, x, c), (uint32_t)((uint32_t)x << (c & 31U)));
            chk64("shrx32", call2(bo_bo_shrx32, &inst, x, c), (uint32_t)((uint32_t)x >> (c & 31U)));
            chk64("shlx64", call2(bo_bo_shlx64, &inst, x, c), x << (c & 63U));
            chk64("shrx64", call2(bo_bo_shrx64, &inst, x, c), x >> (c & 63U));
        }
    }

    /* 6. tzcnt 16/32/64 + upper-48 preservation + CF/ZF */
    for (size_t i = 0; i < n_e; i++) {
        uint64_t x = edges64[i];
        uint32_t x32 = (uint32_t)x;
        uint16_t x16 = (uint16_t)x;
        uint64_t e32 = x32 ? (uint64_t)__builtin_ctz(x32) : 32ULL;
        uint64_t e64 = x ? (uint64_t)__builtin_ctzll(x) : 64ULL;
        uint64_t e16 = x16 ? (uint64_t)__builtin_ctz((uint32_t)x16) : 16ULL;
        chk64("tzcnt32", call2(bo_bo_tzcnt32, &inst, x32, 0), e32);
        uint64_t ef64 = e64 | ((x == 0 ? 1ULL : 0ULL) << 8) | ((e64 == 0 ? 1ULL : 0ULL) << 9);
        chk64("tzcnt64_flags", call2(bo_bo_tzcnt64_flags, &inst, x, 0), ef64);
        chk64("tzcnt16_keep_hi", call2(bo_bo_tzcnt16_keep_hi, &inst, x16, 0), 0x1122334455660000ULL | e16);
    }

    /* 7. popcnt 16/32/64 + all 6 flags + upper-48 preservation */
    for (size_t i = 0; i < n_e; i++) {
        uint64_t x = edges64[i];
        uint32_t x32 = (uint32_t)x;
        uint16_t x16 = (uint16_t)x;
        uint64_t e32 = (uint64_t)__builtin_popcount(x32);
        uint64_t e64 = (uint64_t)__builtin_popcountll(x);
        uint64_t e16 = (uint64_t)__builtin_popcount((uint32_t)x16);
        chk64("popcnt32", call2(bo_bo_popcnt32, &inst, x32, 0), e32);
        uint64_t ef64 = e64 | ((x == 0 ? 1ULL : 0ULL) << 8); /* cf=of=sf=pf=0 */
        chk64("popcnt64_flags", call2(bo_bo_popcnt64_flags, &inst, x, 0), ef64);
        chk64("popcnt16_keep_hi", call2(bo_bo_popcnt16_keep_hi, &inst, x16, 0), 0xAABBCCDDEEFF0000ULL | e16);
    }

    /* 8. bswap 32 & 64 */
    for (size_t i = 0; i < n_e; i++) {
        uint64_t x = edges64[i];
        chk64("bswap32", call2(bo_bo_bswap32, &inst, x, 0), (uint32_t)__builtin_bswap32((uint32_t)x));
        chk64("bswap64", call2(bo_bo_bswap64, &inst, x, 0), __builtin_bswap64(x));
    }

    /* 9. movbe 16/32/64 (buffer load, .rdata load, .data store roundtrip) */
    for (int t = 0; t < 200; t++) {
        uint64_t v = rng64();
        IntegratedCall c16 = {0}, c32 = {0};
        uint16_t v16 = (uint16_t)v;
        uint32_t v32 = (uint32_t)v;
        c16.buffer = &v16; c16.buffer_size = 2; c16.arg[0] = INTEGRATED_BUFFER;
        bo_bo_movbe_load16(&inst, &c16);
        chk64("movbe_load16", (uint16_t)c16.rax, __builtin_bswap16(v16));
        c32.buffer = &v32; c32.buffer_size = 4; c32.arg[0] = INTEGRATED_BUFFER;
        bo_bo_movbe_load32(&inst, &c32);
        chk64("movbe_load32", (uint32_t)c32.rax, __builtin_bswap32(v32));
        chk64("movbe_store_rt", call2(bo_bo_movbe_store_roundtrip, &inst, v, 0), __builtin_bswap64(v));
    }
    chk64("movbe_load64_ro", call2(bo_bo_movbe_load64_ro, &inst, 0, 0), __builtin_bswap64(0x8001000000000021ULL));

    /* 10. bt reg64, imm32, .rdata mem/imm */
    for (size_t i = 0; i < n_e; i++) {
        uint64_t x = edges64[i];
        chk64("bt_imm32", call2(bo_bo_bt_imm32, &inst, x, 0), (uint32_t)((x >> 31) & 1ULL));
        for (size_t j = 0; j < sizeof(cnts) / sizeof(cnts[0]); j++) {
            chk64("bt_reg64", call2(bo_bo_bt_reg64, &inst, x, cnts[j]), (x >> (cnts[j] & 63U)) & 1ULL);
        }
    }
    /* k_ro_bits = 0x8001000000000021 -> bits 0=1, 5=1, 63=1, 1=0 -> 0b0111 = 7 */
    chk64("bt_ro_imm", call2(bo_bo_bt_ro_imm, &inst, 0, 0), 7ULL);

    /* 11. Flag preservation across rorx/shlx/shrx/bswap after cmp */
    static const int32_t spairs[][2] = {
        {0, 0}, {-1, 1}, {1, -1}, {INT32_MIN, 1}, {INT32_MAX, -1}, {5, 5}, {3, 4},
    };
    for (size_t i = 0; i < sizeof(spairs) / sizeof(spairs[0]); i++) {
        int32_t a = spairs[i][0], b = spairs[i][1];
        chk64("flags_preserved", call3(bo_bo_flags_preserved, &inst, (uint32_t)a, (uint32_t)b, 0x123456789ABCDEF0ULL), a < b ? 1ULL : 0ULL);
    }

    /* 12. mulx 32/64, same-dst (high half wins!), flag preservation */
    for (size_t i = 0; i < n_e; i++) {
        for (size_t j = 0; j < n_e; j++) {
            uint64_t a = edges64[i], b = edges64[j];
            uint64_t p32 = (uint64_t)(uint32_t)a * (uint64_t)(uint32_t)b;
            chk64("mulx32_full", call2(bo_bo_mulx32_full, &inst, (uint32_t)a, (uint32_t)b), p32);
            chk64("mulx32_same", call2(bo_bo_mulx32_same_dst, &inst, (uint32_t)a, (uint32_t)b), (uint32_t)(p32 >> 32));
            __uint128_t p64 = (__uint128_t)a * (__uint128_t)b;
            uint64_t hi64 = (uint64_t)(p64 >> 64);
            uint64_t lo64 = (uint64_t)p64;
            chk64("mulx64_hi",   call2(bo_bo_mulx64_hi, &inst, a, b), hi64);
            chk64("mulx64_lo",   call2(bo_bo_mulx64_lo, &inst, a, b), lo64);
            chk64("mulx64_same", call2(bo_bo_mulx64_same_dst, &inst, a, b), hi64);
        }
    }
    for (size_t i = 0; i < sizeof(spairs) / sizeof(spairs[0]); i++) {
        int32_t a = spairs[i][0], b = spairs[i][1];
        IntegratedCall c = {0};
        c.arg[0] = (uint32_t)a; c.arg[1] = (uint32_t)b;
        c.arg[2] = 0xFFFFFFFFFFFFFFFFULL; c.arg[3] = 2ULL;
        bo_bo_mulx_preserves_flags(&inst, &c);
        chk64("mulx_preserves_flags", (uint32_t)c.rax, a > b ? 1ULL : 0ULL);
    }

    /* 13. bzhi 32/64 + ZF/SF/CF flags */
    static const uint64_t bz_idx[] = {0, 1, 7, 31, 32, 33, 63, 64, 65, 255, 256, 257};
    for (size_t i = 0; i < n_e; i++) {
        for (size_t j = 0; j < sizeof(bz_idx) / sizeof(bz_idx[0]); j++) {
            uint64_t x = edges64[i], idx = bz_idx[j];
            uint64_t c8 = idx & 0xFFULL;
            uint32_t e32 = (c8 >= 32) ? (uint32_t)x : (c8 == 0 ? 0U : ((uint32_t)x & ((1U << c8) - 1U)));
            uint64_t e64 = (c8 >= 64) ? x : (c8 == 0 ? 0ULL : (x & ((1ULL << c8) - 1ULL)));
            chk64("bzhi32", call2(bo_bo_bzhi32, &inst, (uint32_t)x, (uint32_t)idx), e32);
            chk64("bzhi64", call2(bo_bo_bzhi64, &inst, x, idx), e64);
            uint64_t ef = (e64 == 0 ? 1ULL : 0ULL) | ((e64 >> 63) << 1) | ((c8 >= 64 ? 1ULL : 0ULL) << 2);
            chk64("bzhi64_flags", call2(bo_bo_bzhi64_flags, &inst, x, idx), ef);
        }
    }

    /* 14. bts / btr (16/32/64 reg/reg, reg/imm8, .data mem/imm8, CF & preserved ZF) */
    for (size_t i = 0; i < n_e; i++) {
        uint64_t x = edges64[i];
        chk64("bts_imm32", call2(bo_bo_bts_imm32, &inst, (uint32_t)x, 0), (uint32_t)x | (1U << 19));
        chk64("btr_imm32", call2(bo_bo_btr_imm32, &inst, (uint32_t)x, 0), (uint32_t)x & ~(1U << 19));
        for (size_t j = 0; j < sizeof(cnts) / sizeof(cnts[0]); j++) {
            uint64_t idx = cnts[j], bit = idx & 63ULL;
            uint64_t old = (x >> bit) & 1ULL;
            chk64("bts_reg64", call2(bo_bo_bts_reg64, &inst, x, idx), x | (1ULL << bit));
            chk64("btr_reg64", call2(bo_bo_btr_reg64, &inst, x, idx), x & ~(1ULL << bit));
            /* bts_reg64_flags sets ZF=1 before bts; btr_reg64_flags sets ZF=0 before btr */
            chk64("bts_reg64_flags", call2(bo_bo_bts_reg64_flags, &inst, x, idx), old | 2ULL);
            chk64("btr_reg64_flags", call2(bo_bo_btr_reg64_flags, &inst, x, idx), old);
        }
        uint64_t b16 = x & 15ULL;
        uint64_t exp16 = 0x1122334455660000ULL | ((1ULL | (1ULL << b16)) & ~1ULL);
        chk64("bts_btr_16_keep_hi", call2(bo_bo_bts_btr_16_keep_hi, &inst, (uint16_t)x, 0), exp16);
        /* .data mem/imm8 */
        uint64_t exp_m = ((x | (1ULL << 7)) & ~(1ULL << 63)) ^ (((x >> 7) & 1ULL) << 1) ^ (((x >> 63) & 1ULL) << 2);
        chk64("bts_btr_mem", call2(bo_bo_bts_btr_mem, &inst, x, 0), exp_m);
    }

    bo_instance_free(&inst);
    printf("Bitops differential & flag tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
