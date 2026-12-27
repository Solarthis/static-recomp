/* Negative Win64 DLL fixture: every export MUST be rejected by vector_extra.py. */
#include <stdint.h>

#define EXPORT __declspec(dllexport)

__attribute__((aligned(32), used)) const uint32_t g_ro_ro[8] = {
    1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U,
};

EXPORT void bad_vpsignw(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vmovdqu (%1), %%xmm1\n\t"
        "vpsignw %%xmm1, %%xmm0, %%xmm2\n\t"
        "vmovdqu %%xmm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "xmm0", "xmm1", "xmm2", "memory"
    );
}

EXPORT void bad_vpsignd(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vmovdqu (%1), %%xmm1\n\t"
        "vpsignd %%xmm1, %%xmm0, %%xmm2\n\t"
        "vmovdqu %%xmm2, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b), "r"(out)
        : "xmm0", "xmm1", "xmm2", "memory"
    );
}

EXPORT void bad_rep_vpsignb(void) {
    /* Raw 0xF2 prefix on vpsignb xmm0, xmm1, xmm2 (c4 e2 71 08 c2) */
    __asm__ volatile(".byte 0xf2, 0xc4, 0xe2, 0x71, 0x08, 0xc2");
}

EXPORT void bad_evex_vpmaskmov(void) {
    /* Raw EVEX prefix 0x62 sequence (must fail closed) */
    __asm__ volatile(".byte 0x62, 0xf2, 0x7d, 0x48, 0x8c, 0x01");
}

EXPORT void bad_vmaskmovpd(const double *mem, const uint64_t *mask, double *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmaskmovpd (%0), %%xmm1, %%xmm0\n\t"
        "vmovupd %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void bad_rip_maskstore_ro(const uint32_t *mask, const uint32_t *src) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm1\n\t"
        "vmovdqu (%1), %%xmm0\n\t"
        "vpmaskmovd %%xmm0, %%xmm1, g_ro_ro(%%rip)\n\t"
        "vzeroupper"
        :: "r"(mask), "r"(src)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void bad_rip_oob_maskload(const uint32_t *mask, uint32_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%ymm1\n\t"
        "vpmaskmovd g_ro_ro+256(%%rip), %%ymm1, %%ymm0\n\t"
        "vmovdqu %%ymm0, (%1)\n\t"
        "vzeroupper"
        :: "r"(mask), "r"(out)
        : "ymm0", "ymm1", "memory"
    );
}

EXPORT void bad_seg_vpmaskmovd(const uint32_t *mem, const uint32_t *mask, uint32_t *out) {
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vpmaskmovd %%fs:(%0), %%xmm1, %%xmm0\n\t"
        "vmovdqu %%xmm0, (%2)\n\t"
        "vzeroupper"
        :: "r"(mem), "r"(mask), "r"(out)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void bad_addr32_vpsadbw(const uint8_t *a, uint32_t b32, uint8_t *out) {
    __asm__ volatile(
        "vmovdqu (%0), %%xmm0\n\t"
        "vpsadbw (%k1), %%xmm0, %%xmm1\n\t"
        "vmovdqu %%xmm1, (%2)\n\t"
        "vzeroupper"
        :: "r"(a), "r"(b32), "r"(out)
        : "xmm0", "xmm1", "memory"
    );
}

EXPORT void bad_lock_vtestps(const float *a, const float *b) {
    /* Raw 0xF0 prefix on vtestps xmm0, xmm1 (c4 e2 79 0e c1) */
    (void)a; (void)b;
    __asm__ volatile(".byte 0xf0, 0xc4, 0xe2, 0x79, 0x0e, 0xc1" ::: "cc");
}
