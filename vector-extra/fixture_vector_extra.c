/* Original deterministic Win64 DLL fixture exercising:
 *   vpsignb, vtestps, vpmaskmovd, vpmaskmovq, vmaskmovps, vpsadbw
 * (128-bit & 256-bit, reg/mem, RIP-relative .rdata, aliasing, upper-lane zeroing,
 *  flag semantics, masked-off non-faulting accesses, and mixed atomics + sparse .bss).
 */
#include <stdint.h>

#define EXPORT __declspec(dllexport)

__attribute__((aligned(32), used)) const uint32_t g_ro_table[8] = {
    0x11111111U, 0x22222222U, 0x33333333U, 0x44444444U,
    0x55555555U, 0x66666666U, 0x77777777U, 0x88888888U,
};

__attribute__((aligned(32), used)) const uint8_t g_ro_sign[32] = {
    0x80, 0x00, 0x01, 0x7F, 0xFF, 0xFE, 0x02, 0x81,
    0x00, 0xFF, 0x01, 0x80, 0x7F, 0x00, 0xFF, 0x01,
    0xFF, 0x80, 0x00, 0x01, 0x7F, 0x00, 0x81, 0xFE,
    0x01, 0x00, 0xFF, 0x7F, 0x80, 0x01, 0x00, 0xFF,
};

__attribute__((aligned(32), used)) const uint32_t g_ro_test_mask[8] = {
    0x80000000U, 0x00000000U, 0x80000000U, 0x00000000U,
    0x00000000U, 0x80000000U, 0x00000000U, 0x80000000U,
};

__attribute__((aligned(32), used)) uint64_t g_mix_counter = 10ULL;
__attribute__((aligned(32), used)) uint32_t g_mix_data[8] = {
    1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U,
};
__attribute__((aligned(4096), used)) uint8_t g_big_bss[8192];

EXPORT uint64_t ve_get_ro_addr(void) {
    return (uint64_t)(uintptr_t)&g_ro_table[0];
}

EXPORT uint64_t ve_get_bss_page_edge(void) {
    return (uint64_t)(uintptr_t)&g_big_bss[4096 - 16];
}

/* ---- 1. vpsignb (128/256, reg/mem, RIP-rel, aliasing, dirty-hi zeroing) ---- */
EXPORT void ve_vpsignb128_rr(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vmovdqu (%1), %%xmm1\n\t"
        "vpsignb %%xmm1, %%xmm0, %%xmm2\n\t"
        "vmovdqu %%xmm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "xmm0", "xmm1", "xmm2", "memory"
    );
}

EXPORT void ve_vpsignb128_rm(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vpsignb (%1), %%xmm0, %%xmm0\n\t"
        "vmovdqu %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "xmm0", "memory"
    );
}

EXPORT void ve_vpsignb128_dirty_hi(const uint8_t *a, const uint8_t *b, uint8_t *out32) {
    /* Dirties upper 128 bits of ymm2, runs 128-bit vpsignb, then stores full 256-bit ymm2. */
    __asm__ volatile(
        "vmovdqu (%0), %%ymm2\n\t"
        "vmovdqu (%0), %%xmm0\n\t"
        "vmovdqu (%1), %%xmm1\n\t"
        "vpsignb %%xmm1, %%xmm0, %%xmm2\n\t"
        "vmovdqu %%ymm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out32)
        : "ymm0", "ymm1", "ymm2", "memory"
    );
}

EXPORT void ve_vpsignb256_rr(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm0\n\t"
        "vmovdqu (%1), %%ymm1\n\t"
        "vpsignb %%ymm1, %%ymm0, %%ymm2\n\t"
        "vmovdqu %%ymm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "ymm0", "ymm1", "ymm2", "memory"
    );
}

EXPORT void ve_vpsignb256_rm(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm0\n\t"
        "vpsignb (%1), %%ymm0, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "ymm0", "memory"
    );
}

EXPORT void ve_vpsignb128_rip(const uint8_t *a, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vpsignb g_ro_sign(%%rip), %%xmm0, %%xmm1\n\t"
        "vmovdqu %%xmm1, (%1)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(out)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void ve_vpsignb_alias_self(const uint8_t *a, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm0\n\t"
        "vpsignb %%ymm0, %%ymm0, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%1)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(out)
        : "ymm0", "memory"
    );
}

/* ---- 2. vpsadbw (128/256, reg/mem, dirty-hi zeroing) ---- */
EXPORT void ve_vpsadbw128_rr(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vmovdqu (%1), %%xmm1\n\t"
        "vpsadbw %%xmm1, %%xmm0, %%xmm2\n\t"
        "vmovdqu %%xmm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "xmm0", "xmm1", "xmm2", "memory"
    );
}

EXPORT void ve_vpsadbw128_rm(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vpsadbw (%1), %%xmm0, %%xmm0\n\t"
        "vmovdqu %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "xmm0", "memory"
    );
}

EXPORT void ve_vpsadbw128_dirty_hi(const uint8_t *a, const uint8_t *b, uint8_t *out32) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm2\n\t"
        "vmovdqu (%0), %%xmm0\n\t"
        "vmovdqu (%1), %%xmm1\n\t"
        "vpsadbw %%xmm1, %%xmm0, %%xmm2\n\t"
        "vmovdqu %%ymm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out32)
        : "ymm0", "ymm1", "ymm2", "memory"
    );
}

EXPORT void ve_vpsadbw256_rr(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm0\n\t"
        "vmovdqu (%1), %%ymm1\n\t"
        "vpsadbw %%ymm1, %%ymm0, %%ymm2\n\t"
        "vmovdqu %%ymm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "ymm0", "ymm1", "ymm2", "memory"
    );
}

EXPORT void ve_vpsadbw256_rm(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm0\n\t"
        "vpsadbw (%1), %%ymm0, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "ymm0", "memory"
    );
}

/* ---- 3. vtestps (128/256, reg/mem, RIP-rel, clears OF/SF/PF) ---- */
EXPORT uint32_t ve_vtestps128_rr(const float *dst, const float *src) {
    uint8_t cf, zf, pf, sf, of;
    __asm__ volatile(
        "vmovups (%5), %%xmm0\n\t"
        "vmovups (%6), %%xmm1\n\t"
        "vtestps %%xmm1, %%xmm0\n\t"
        "setc %0; setz %1; setp %2; sets %3; seto %4\n\t"
        "vzeroupper"
        : "=q"(cf), "=q"(zf), "=q"(pf), "=q"(sf), "=q"(of)
        : "r"(dst), "r"(src)
        : "xmm0", "xmm1", "cc"
    );
    return (uint32_t)cf | ((uint32_t)zf << 1) | ((uint32_t)pf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t ve_vtestps128_rm(const float *dst, const float *src) {
    uint8_t cf, zf, pf, sf, of;
    __asm__ volatile(
        "vmovups (%5), %%xmm0\n\t"
        "vtestps (%6), %%xmm0\n\t"
        "setc %0; setz %1; setp %2; sets %3; seto %4\n\t"
        "vzeroupper"
        : "=q"(cf), "=q"(zf), "=q"(pf), "=q"(sf), "=q"(of)
        : "r"(dst), "r"(src)
        : "xmm0", "cc"
    );
    return (uint32_t)cf | ((uint32_t)zf << 1) | ((uint32_t)pf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t ve_vtestps256_rr(const float *dst, const float *src) {
    uint8_t cf, zf, pf, sf, of;
    __asm__ volatile(
        "vmovups (%5), %%ymm0\n\t"
        "vmovups (%6), %%ymm1\n\t"
        "vtestps %%ymm1, %%ymm0\n\t"
        "setc %0; setz %1; setp %2; sets %3; seto %4\n\t"
        "vzeroupper"
        : "=q"(cf), "=q"(zf), "=q"(pf), "=q"(sf), "=q"(of)
        : "r"(dst), "r"(src)
        : "ymm0", "ymm1", "cc"
    );
    return (uint32_t)cf | ((uint32_t)zf << 1) | ((uint32_t)pf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t ve_vtestps256_rm(const float *dst, const float *src) {
    uint8_t cf, zf, pf, sf, of;
    __asm__ volatile(
        "vmovups (%5), %%ymm0\n\t"
        "vtestps (%6), %%ymm0\n\t"
        "setc %0; setz %1; setp %2; sets %3; seto %4\n\t"
        "vzeroupper"
        : "=q"(cf), "=q"(zf), "=q"(pf), "=q"(sf), "=q"(of)
        : "r"(dst), "r"(src)
        : "ymm0", "cc"
    );
    return (uint32_t)cf | ((uint32_t)zf << 1) | ((uint32_t)pf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t ve_vtestps256_clears_dirty_flags(const float *dst, const float *src) {
    uint8_t cf, zf, pf, sf, of;
    uint32_t a = 0x7FFFFFFFU, b = 1U;
    __asm__ volatile(
        "addl %6, %5\n\t"  /* sets OF=1, SF=1, PF=1 */
        "vmovups (%7), %%ymm0\n\t"
        "vtestps (%8), %%ymm0\n\t"
        "setc %0; setz %1; setp %2; sets %3; seto %4\n\t"
        "vzeroupper"
        : "=q"(cf), "=q"(zf), "=q"(pf), "=q"(sf), "=q"(of), "+r"(a)
        : "r"(b), "r"(dst), "r"(src)
        : "ymm0", "cc"
    );
    return (uint32_t)cf | ((uint32_t)zf << 1) | ((uint32_t)pf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t ve_vtestps256_rip(const float *dst) {
    uint8_t cf, zf;
    __asm__ volatile(
        "vmovups (%2), %%ymm0\n\t"
        "vtestps g_ro_test_mask(%%rip), %%ymm0\n\t"
        "setc %0; setz %1\n\t"
        "vzeroupper"
        : "=q"(cf), "=q"(zf)
        : "r"(dst)
        : "ymm0", "cc"
    );
    return (uint32_t)cf | ((uint32_t)zf << 1);
}

/* ---- 4. vpmaskmovd / vpmaskmovq / vmaskmovps (128/256, load/store, alias, dirty-hi) ---- */
EXPORT void ve_vpmaskmovd128_load(const uint32_t *mem, const uint32_t *mask, uint32_t *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vpmaskmovd (%0), %%xmm1, %%xmm0\n\t"
        "vmovdqu %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void ve_vpmaskmovd128_load_dirty_hi(const uint32_t *mem, const uint32_t *mask, uint32_t *out8) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm0\n\t"
        "vmovdqu (%1), %%xmm1\n\t"
        "vpmaskmovd (%0), %%xmm1, %%xmm0\n\t"
        "vmovdqu %%ymm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out8)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void ve_vpmaskmovd128_load_alias(const uint32_t *mem, const uint32_t *mask, uint32_t *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm0\n\t"
        "vpmaskmovd (%0), %%xmm0, %%xmm0\n\t"
        "vmovdqu %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "xmm0", "memory"
    );
}

EXPORT void ve_vpmaskmovd128_store(uint32_t *mem, const uint32_t *mask, const uint32_t *src) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmovdqu (%2), %%xmm0\n\t"
        "vpmaskmovd %%xmm0, %%xmm1, (%0)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(src)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void ve_vpmaskmovd256_load(const uint32_t *mem, const uint32_t *mask, uint32_t *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm1\n\t"
        "vpmaskmovd (%0), %%ymm1, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void ve_vpmaskmovd256_store(uint32_t *mem, const uint32_t *mask, const uint32_t *src) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm1\n\t"
        "vmovdqu (%2), %%ymm0\n\t"
        "vpmaskmovd %%ymm0, %%ymm1, (%0)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(src)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void ve_vpmaskmovd256_rip_load(const uint32_t *mask, uint32_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm1\n\t"
        "vpmaskmovd g_ro_table(%%rip), %%ymm1, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%1)\n\t"
        "vzeroupper"
        :: "r"(mask), "r"(out)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void ve_vpmaskmovq128_load(const uint64_t *mem, const uint64_t *mask, uint64_t *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vpmaskmovq (%0), %%xmm1, %%xmm0\n\t"
        "vmovdqu %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void ve_vpmaskmovq128_store(uint64_t *mem, const uint64_t *mask, const uint64_t *src) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmovdqu (%2), %%xmm0\n\t"
        "vpmaskmovq %%xmm0, %%xmm1, (%0)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(src)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void ve_vpmaskmovq256_load(const uint64_t *mem, const uint64_t *mask, uint64_t *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm1\n\t"
        "vpmaskmovq (%0), %%ymm1, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void ve_vpmaskmovq256_load_alias(const uint64_t *mem, const uint64_t *mask, uint64_t *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm0\n\t"
        "vpmaskmovq (%0), %%ymm0, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "ymm0", "memory"
    );
}

EXPORT void ve_vpmaskmovq256_store(uint64_t *mem, const uint64_t *mask, const uint64_t *src) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm1\n\t"
        "vmovdqu (%2), %%ymm0\n\t"
        "vpmaskmovq %%ymm0, %%ymm1, (%0)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(src)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void ve_vmaskmovps128_load(const float *mem, const uint32_t *mask, float *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmaskmovps (%0), %%xmm1, %%xmm0\n\t"
        "vmovups %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void ve_vmaskmovps128_store(float *mem, const uint32_t *mask, const float *src) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmovups (%2), %%xmm0\n\t"
        "vmaskmovps %%xmm0, %%xmm1, (%0)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(src)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void ve_vmaskmovps256_load(const float *mem, const uint32_t *mask, float *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm1\n\t"
        "vmaskmovps (%0), %%ymm1, %%ymm0\n\t"
        "vmovups %%ymm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void ve_vmaskmovps256_store(float *mem, const uint32_t *mask, const float *src) {
    __asm__ volatile(
        "vmovdqu (%1), %%ymm1\n\t"
        "vmovups (%2), %%ymm0\n\t"
        "vmaskmovps %%ymm0, %%ymm1, (%0)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(src)
        : "ymm0", "ymm1", "memory"
    );
}

/* ---- 5. Flag preservation across non-vtestps vector ops ---- */
EXPORT uint32_t ve_maskmov_preserves_flags(int32_t a, int32_t b, const uint32_t *mem, const uint32_t *mask) {
    uint8_t lt;
    __asm__ volatile(
        "vmovdqu (%3), %%xmm1\n\t"
        "cmp %k2, %k1\n\t"
        "vpmaskmovd (%4), %%xmm1, %%xmm0\n\t"
        "vpsignb %%xmm1, %%xmm0, %%xmm0\n\t"
        "vpsadbw %%xmm1, %%xmm0, %%xmm0\n\t"
        "setl %0\n\t"
        "vzeroupper"
        : "=q"(lt)
        : "r"((uint64_t)(uint32_t)a), "r"((uint64_t)(uint32_t)b), "r"(mask), "r"(mem)
        : "xmm0", "xmm1", "cc"
    );
    return lt;
}

/* ---- 6. Mixed atomics + fences + vector-extra + persistent .data/.bss ---- */
EXPORT uint64_t ve_mixed_atomic_vec(const uint32_t *mask, const uint32_t *vals, uint32_t *out32) {
    uint64_t delta = 3ULL;
    __asm__ volatile(
        "lock xaddq %0, g_mix_counter(%%rip)\n\t"
        "mfence\n\t"
        "vmovdqu (%1), %%ymm1\n\t"
        "vmovdqu (%2), %%ymm0\n\t"
        "vpmaskmovd %%ymm0, %%ymm1, g_mix_data(%%rip)\n\t"
        "vpmaskmovd g_mix_data(%%rip), %%ymm1, %%ymm2\n\t"
        "vmovdqu %%ymm2, (%3)\n\t"
        "vzeroupper"
        : "+r"(delta)
        : "r"(mask), "r"(vals), "r"(out32)
        : "ymm0", "ymm1", "ymm2", "memory", "cc"
    );
    return delta;
}
