/* Original Win64 COFF AVX/FMA float32 vector math fixtures.
 * Compiled with:
 *   clang -target x86_64-pc-windows-msvc -march=haswell -O2 \
 *     -fno-asynchronous-unwind-tables -fno-stack-protector -ffreestanding -c
 */
#include <immintrin.h>

static const __m128 k_weights4 = {0.125f, 0.25f, 0.375f, 0.25f};
static const float k_bias = 1.5f;

/* 1. Linear interpolation (vbroadcastss, vsubps, vfmadd231ps) */
__m128 __vectorcall vec4_lerp(__m128 a, __m128 b, float t) {
    __m128 tv = _mm_set1_ps(t);
    return _mm_fmadd_ps(_mm_sub_ps(b, a), tv, a);
}

/* 2. 4D dot product via horizontal add (vmulps, vhaddps) */
float __vectorcall vec4_dot(__m128 a, __m128 b) {
    __m128 p = _mm_mul_ps(a, b);
    __m128 h = _mm_hadd_ps(p, p);
    h = _mm_hadd_ps(h, h);
    return _mm_cvtss_f32(h);
}

/* 3. 4D dot product via dpps (vdpps) */
__m128 __vectorcall vec4_dot_dpps(__m128 a, __m128 b) {
    return _mm_dp_ps(a, b, 0xFF);
}

/* 4. 256-bit fused multiply-add (vfmadd213ps) */
__m256 __vectorcall vec8_fma(__m256 a, __m256 b, __m256 c) {
    return _mm256_fmadd_ps(a, b, c);
}

/* 5. 256-bit arithmetic: ((a + b) * (a - b)) / sqrt(c) */
__m256 __vectorcall vec8_arith(__m256 a, __m256 b, __m256 c) {
    __m256 sum = _mm256_add_ps(a, b);
    __m256 diff = _mm256_sub_ps(a, b);
    __m256 prod = _mm256_mul_ps(sum, diff);
    __m256 rt = _mm256_sqrt_ps(c);
    return _mm256_div_ps(prod, rt);
}

/* 6. 256-bit clamp + compare + conditional blend */
__m256 __vectorcall vec8_clamp_blend(__m256 x, __m256 lo, __m256 hi) {
    __m256 c = _mm256_min_ps(_mm256_max_ps(x, lo), hi);
    __m256 mask = _mm256_cmp_ps(x, lo, _CMP_LT_OQ);
    return _mm256_blendv_ps(c, lo, mask);
}

/* 7. 256-bit horizontal add, shuffle, blend, and cross-lane permute */
__m256 __vectorcall vec8_shuf_perm(__m256 a, __m256 b) {
    __m256 h = _mm256_hadd_ps(a, b);
    __m256 s = _mm256_shuffle_ps(a, b, 0xB1);
    __m256 bl = _mm256_blend_ps(h, s, 0xA5);
    return _mm256_permute2f128_ps(bl, a, 0x21);
}

/* 8. All four FMA sign variants combined */
__m128 __vectorcall vec4_fma_signs(__m128 a, __m128 b, __m128 c) {
    __m128 r0 = _mm_fmadd_ps(a, b, c);
    __m128 r1 = _mm_fmsub_ps(a, b, c);
    __m128 r2 = _mm_fnmadd_ps(a, b, c);
    __m128 r3 = _mm_fnmsub_ps(a, b, c);
    return _mm_add_ps(_mm_blend_ps(r0, r1, 0x0A), _mm_blend_ps(r2, r3, 0x0C));
}

/* 9. Bitwise ops (xor, and, andnot, or) */
__m128 __vectorcall vec4_bit_ops(__m128 a, __m128 b, __m128 mask) {
    __m128 p1 = _mm_and_ps(a, mask);
    __m128 p2 = _mm_andnot_ps(mask, b);
    __m128 p3 = _mm_or_ps(p1, p2);
    return _mm_xor_ps(p3, mask);
}

/* 10. RIP-relative .rdata constant pool multiply + broadcast add */
__m256 __vectorcall vec8_rodata_bias(__m256 x) {
    __m256 w = _mm256_set_m128(k_weights4, k_weights4);
    __m256 scaled = _mm256_mul_ps(x, w);
    return _mm256_add_ps(scaled, _mm256_set1_ps(k_bias));
}

/* 11. Scalar compare (vucomiss) + conditional branch */
float __vectorcall vec_scalar_select(float a, float b, float x, float y) {
    if (a < b) {
        return x;
    }
    return y;
}

/* 12. Standard Win64 cdecl pointer-passing: lerp a->b by t into out */
void vec_ptr_lerp4(const float *a, const float *b, float t, float *out) {
    __m128 va = _mm_loadu_ps(a);
    __m128 vb = _mm_loadu_ps(b);
    __m128 tv = _mm_set1_ps(t);
    __m128 vr = _mm_fmadd_ps(_mm_sub_ps(vb, va), tv, va);
    _mm_storeu_ps(out, vr);
}

/* 13. Standard Win64 cdecl pointer-passing + .rdata weights dot product */
float vec_ptr_weighted_dot4(const float *a) {
    __m128 va = _mm_loadu_ps(a);
    __m128 p = _mm_mul_ps(va, k_weights4);
    __m128 h = _mm_hadd_ps(p, p);
    h = _mm_hadd_ps(h, h);
    return _mm_cvtss_f32(h);
}

/* 14. Standard Win64 cdecl 256-bit pointer-passing (uses standard Win64 ABI) */
void vec_ptr_fma8(const float *a, const float *b, const float *c, float *out) {
    __m256 va = _mm256_loadu_ps(a);
    __m256 vb = _mm256_loadu_ps(b);
    __m256 vc = _mm256_loadu_ps(c);
    _mm256_storeu_ps(out, _mm256_fmadd_ps(va, vb, vc));
}

/* 15. Movmskps sign-bit mask extraction (128-bit and 256-bit) */
int __vectorcall vec8_signmask(__m256 a) {
    return _mm256_movemask_ps(a);
}

/* 16. Exact x86 minps/maxps NaN and +/-0 behavior */
__m128 __vectorcall vec4_minmax(__m128 a, __m128 b) {
    __m128 mn = _mm_min_ps(a, b);
    __m128 mx = _mm_max_ps(a, b);
    return _mm_blend_ps(mn, mx, 0x0C);
}
