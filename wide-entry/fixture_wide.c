#include <stdint.h>

#define API __declspec(dllexport)

/* Note: compiled with x86_64-w64-mingw32-gcc -ffreestanding -fno-builtin -nostdlib.
 * All exports exercise real Win64 calling convention, 32-byte shadow space,
 * 16-byte stack alignment (RSP % 16 == 8 at entry), recursion, int/float mix,
 * caller buffers, and exact upper-bound enforcement.
 */

/* Standard 8-argument function (compatible with both IntegratedCall and IntegratedWideCall). */
API uint64_t std_sum8(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
    return a0 * 3ULL + a1 * 5ULL + a2 * 7ULL + a3 * 11ULL
         + a4 * 13ULL + a5 * 17ULL + a6 * 19ULL + a7 * 23ULL;
}

/* 16 integer arguments. */
API uint64_t wide_sum16(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15)
{
    uint64_t s = 0;
    s += a0 * 3ULL + a1 * 5ULL + a2 * 7ULL + a3 * 11ULL;
    s += a4 * 13ULL + a5 * 17ULL + a6 * 19ULL + a7 * 23ULL;
    s += a8 * 29ULL + a9 * 31ULL + a10 * 37ULL + a11 * 41ULL;
    s += a12 * 43ULL + a13 * 47ULL + a14 * 53ULL + a15 * 59ULL;
    return s;
}

/* 32 integer arguments (exact boundary: arg[31] at [rsp + 0x100], reach = 0x108 = 264 B). */
API uint64_t wide_sum32(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15,
    uint64_t a16, uint64_t a17, uint64_t a18, uint64_t a19,
    uint64_t a20, uint64_t a21, uint64_t a22, uint64_t a23,
    uint64_t a24, uint64_t a25, uint64_t a26, uint64_t a27,
    uint64_t a28, uint64_t a29, uint64_t a30, uint64_t a31)
{
    uint64_t acc = 0;
    acc += a0 * 2ULL + a1 * 3ULL + a2 * 5ULL + a3 * 7ULL;
    acc += a4 * 11ULL + a5 * 13ULL + a6 * 17ULL + a7 * 19ULL;
    acc += a8 * 23ULL + a9 * 29ULL + a10 * 31ULL + a11 * 37ULL;
    acc += a12 * 41ULL + a13 * 43ULL + a14 * 47ULL + a15 * 53ULL;
    acc += a16 * 59ULL + a17 * 61ULL + a18 * 67ULL + a19 * 71ULL;
    acc += a20 * 73ULL + a21 * 79ULL + a22 * 83ULL + a23 * 89ULL;
    acc += a24 * 97ULL + a25 * 101ULL + a26 * 103ULL + a27 * 107ULL;
    acc += a28 * 109ULL + a29 * 113ULL + a30 * 127ULL + a31 * 131ULL;
    return acc;
}

/* 16 mixed integer / double / float arguments across registers and stack. */
API double wide_mix16(
    uint64_t i0, double d1, float f2, uint64_t i3,
    double d4, uint64_t i5, float f6, double d7,
    uint64_t i8, float f9, double d10, uint64_t i11,
    double d12, float f13, uint64_t i14, double d15)
{
    double sum = (double)(i0 & 0xFFFFULL) + d1 * 2.0 + (double)f2 * 3.0 + (double)(i3 & 0xFFFFULL) * 4.0;
    sum += d4 * 5.0 + (double)(i5 & 0xFFFFULL) * 6.0 + (double)f6 * 7.0 + d7 * 8.0;
    sum += (double)(i8 & 0xFFFFULL) * 9.0 + (double)f9 * 10.0 + d10 * 11.0 + (double)(i11 & 0xFFFFULL) * 12.0;
    sum += d12 * 13.0 + (double)f13 * 14.0 + (double)(i14 & 0xFFFFULL) * 15.0 + d15 * 16.0;
    return sum;
}

/* Verify Win64 32-byte shadow space and 16-byte stack alignment (RSP % 16 == 8 at entry). */
API uint64_t wide_shadow_align(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15)
{
#if defined(__x86_64__)
    /* In Win64 ABI, entry RSP % 16 == 8, so home slot 0 (&a0 == entry_rsp + 8) is 16-byte aligned,
     * and &a4 - &a0 == 4 qwords (32-byte shadow space). True at -O0, -O1, -O2, and -O3! */
    volatile uint64_t *slot0 = &a0;
    volatile uint64_t *slot4 = &a4;
    uint64_t entry_rsp_mod16 = (((uint64_t)slot0 - 8ULL) & 15ULL);
    uint64_t shadow_bytes = (uint64_t)((const uint8_t *)slot4 - (const uint8_t *)slot0);
    /* Write all 4 register args into the 32-byte shadow space without touching arg[4..15] */
    slot0[0] = a0 ^ 0x1111ULL;
    slot0[1] = a1 ^ 0x2222ULL;
    slot0[2] = a2 ^ 0x3333ULL;
    slot0[3] = a3 ^ 0x4444ULL;
    uint64_t shadow_check = slot0[0] + slot0[1] + slot0[2] + slot0[3];
    uint64_t rest = a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11 + a12 + a13 + a14 + a15;
    return (entry_rsp_mod16 << 60) ^ (shadow_bytes << 52) ^ (shadow_check + rest);
#else
    /* Native ARM64 reference computes exact expected value: RSP%16==8, shadow_bytes==32. */
    uint64_t shadow_check = (a0 ^ 0x1111ULL) + (a1 ^ 0x2222ULL) + (a2 ^ 0x3333ULL) + (a3 ^ 0x4444ULL);
    uint64_t rest = a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11 + a12 + a13 + a14 + a15;
    return (8ULL << 60) ^ (32ULL << 52) ^ (shadow_check + rest);
#endif
}

/* Recursive 16-argument function testing deep stack preservation. */
API uint64_t wide_recurse(
    uint64_t depth, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15)
{
    uint64_t cur = a1 + a2 * 2ULL + a3 * 3ULL + a4 * 5ULL + a5 * 7ULL + a6 * 11ULL
                 + a7 * 13ULL + a8 * 17ULL + a9 * 19ULL + a10 * 23ULL + a11 * 29ULL
                 + a12 * 31ULL + a13 * 37ULL + a14 * 41ULL + a15 * 43ULL;
    if (depth == 0) {
        return cur;
    }
    return cur + wide_recurse(
        depth - 1ULL, a1 + 1ULL, a2, a3, a4, a5, a6, a7,
        a8, a9, a10, a11, a12, a13, a14, a15 + depth
    );
}

/* 20 arguments mixing register pointer, stack pointer, scalars, and caller buffer mutation. */
API uint64_t wide_buffer_mix(
    uint32_t *out_a, uint64_t n, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15,
    uint64_t a16, const uint32_t *in_b, uint64_t a18, uint64_t a19)
{
    uint64_t acc = a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11
                 + a12 + a13 + a14 + a15 + a16 + a18 + a19;
    for (uint64_t i = 0; i < n; i++) {
        uint32_t v = (uint32_t)(in_b[i] + (uint32_t)acc + (uint32_t)(i * 13ULL));
        out_a[i] = v;
        acc = (acc * 33ULL) ^ v;
    }
    return acc;
}

/* 20-arg callee and tail-jump wrapper (tests tail-reach enforcement in requirements()). */
__attribute__((noinline))
static uint64_t wide_callee_20(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15,
    uint64_t a16, uint64_t a17, uint64_t a18, uint64_t a19)
{
    return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9
         + a10 + a11 + a12 + a13 + a14 + a15 + a16 + a17 + a18 + a19 * 97ULL;
}

API uint64_t wide_tail_20(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15,
    uint64_t a16, uint64_t a17, uint64_t a18, uint64_t a19)
{
    return wide_callee_20(
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9,
        a10, a11, a12, a13, a14, a15, a16, a17, a18, a19
    );
}

/* 33-argument function: MUST be refused by max_args=32 at link time! */
API uint64_t wide_over33(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15,
    uint64_t a16, uint64_t a17, uint64_t a18, uint64_t a19,
    uint64_t a20, uint64_t a21, uint64_t a22, uint64_t a23,
    uint64_t a24, uint64_t a25, uint64_t a26, uint64_t a27,
    uint64_t a28, uint64_t a29, uint64_t a30, uint64_t a31,
    uint64_t a32)
{
    return a0 + a31 + a32 * 137ULL;
}

/* Writes 1 byte past caller's buffer (for canary guard trap test). */
API uint64_t wide_oob_buf(uint8_t *buf, uint64_t off)
{
    buf[off] ^= 0xFFu;
    return buf[off];
}

/* Returns arg[15] directly so test can verify partial arg_count fills unused slots with 0xC3. */
API uint64_t wide_read_slot15(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11,
    uint64_t a12, uint64_t a13, uint64_t a14, uint64_t a15)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    (void)a8; (void)a9; (void)a10; (void)a11; (void)a12; (void)a13; (void)a14;
    return a15;
}
