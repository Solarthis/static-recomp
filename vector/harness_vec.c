/* Native Apple Silicon (arm64) differential test harness for static-recomp/vector.
 *
 * Tests lifted NEON C11 code generated directly from Win64 COFF .obj files
 * against native IEEE-754 arm64 reference implementations across:
 *   - Edge cases (0, -0, +inf, -inf, qNaN, sNaN payloads, subnormals, large/tiny)
 *   - Deterministic PRNG random trials (5,000 trials per function)
 *   - Upper-lane semantics (VEX-128 zeroing vs legacy SSE preservation vs vzeroupper)
 *   - Exact x86 minps/maxps NaN & signed-zero behavior
 *   - FMA vs non-fused multiply-add rounding delta
 *   - RIP-relative .rdata constant pool loads
 *   - Bounds-checked mapped host memory regions (standard Win64 pointer ABI)
 *   - Default QNaN bit-pattern limit documentation (x86 0xFFC00000 vs ARM64 0x7FC00000)
 */
#include <arm_neon.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_vec.h"
#include "build/lifted_sse.h"

/* Deterministic xorshift32 PRNG */
static uint32_t g_rng = 0xC0FFEE42U;
static uint32_t rng_u32(void) {
    uint32_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng = x;
    return x;
}

static float u32_to_f32(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
static uint32_t f32_to_u32(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }

static float rng_finite_f32(void) {
    /* Range roughly [-100, 100] with occasional small/subnormal values */
    uint32_t r = rng_u32();
    if ((r & 0x3FU) == 0U) {
        static const uint32_t specials[] = {
            0x00000000U, 0x80000000U, /* +0, -0 */
            0x00000001U, 0x80000001U, /* min subnormal */
            0x007FFFFFU, 0x807FFFFFU, /* max subnormal */
            0x3F800000U, 0xBF800000U, /* +1, -1 */
            0x33800000U, 0x4B800000U, /* 2^-24, 2^24 */
        };
        return u32_to_f32(specials[(r >> 8) % (sizeof(specials) / sizeof(specials[0]))]);
    }
    int32_t s = (int32_t)(r % 20001U) - 10000;
    return (float)s * 0.01f;
}

static float rng_pos_f32(void) {
    float v = fabsf(rng_finite_f32());
    return (v < 0.001f) ? (v + 0.25f) : v;
}

static uint64_t g_checks = 0;
static uint64_t g_fails = 0;
static uint64_t g_nan_bit_diffs = 0;
static uint64_t g_fma_vs_muladd_diffs = 0;

static void check_u32(const char *label, uint32_t got, uint32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL %s: got 0x%08x (%.9g), exp 0x%08x (%.9g)\n",
                label, got, (double)u32_to_f32(got), exp, (double)u32_to_f32(exp));
        g_fails++;
    }
}

static void check_f32_exact(const char *label, float got, float exp) {
    uint32_t ug = f32_to_u32(got), ue = f32_to_u32(exp);
    g_checks++;
    if (isnan(got) && isnan(exp)) {
        if (ug != ue) g_nan_bit_diffs++;
        return;
    }
    if (ug != ue) {
        fprintf(stderr, "FAIL %s: got 0x%08x (%.9g), exp 0x%08x (%.9g)\n",
                label, ug, (double)got, ue, (double)exp);
        g_fails++;
    }
}

static void check_f32_ulp(const char *label, float got, float exp, uint32_t max_ulp) {
    uint32_t ug = f32_to_u32(got), ue = f32_to_u32(exp);
    g_checks++;
    if (isnan(got) && isnan(exp)) {
        if (ug != ue) g_nan_bit_diffs++;
        return;
    }
    if (ug == ue) return;
    if ((ug ^ ue) & 0x80000000U) {
        fprintf(stderr, "FAIL %s sign mismatch: got 0x%08x, exp 0x%08x\n", label, ug, ue);
        g_fails++;
        return;
    }
    uint32_t d = (ug > ue) ? (ug - ue) : (ue - ug);
    if (d > max_ulp) {
        fprintf(stderr, "FAIL %s ulp=%u > %u: got 0x%08x (%.9g), exp 0x%08x (%.9g)\n",
                label, d, max_ulp, ug, (double)got, ue, (double)exp);
        g_fails++;
    }
}

static void set_xmm(X64VecState *st, int idx, const float v[4]) {
    st->ymm[idx].lo = vld1q_f32(v);
}

static void get_xmm(const X64VecState *st, int idx, float v[4]) {
    vst1q_f32(v, st->ymm[idx].lo);
}

static void set_ymm(X64VecState *st, int idx, const float v[8]) {
    st->ymm[idx].lo = vld1q_f32(&v[0]);
    st->ymm[idx].hi = vld1q_f32(&v[4]);
}

static void get_ymm(const X64VecState *st, int idx, float v[8]) {
    vst1q_f32(&v[0], st->ymm[idx].lo);
    vst1q_f32(&v[4], st->ymm[idx].hi);
}

static void poison_upper(X64VecState *st, int idx, float val) {
    st->ymm[idx].hi = vdupq_n_f32(val);
}

static void check_upper_zero(const char *label, const X64VecState *st, int idx) {
    float hi[4];
    vst1q_f32(hi, st->ymm[idx].hi);
    for (int i = 0; i < 4; i++) check_u32(label, f32_to_u32(hi[i]), 0U);
}

static void check_upper_val(const char *label, const X64VecState *st, int idx, float val) {
    float hi[4];
    vst1q_f32(hi, st->ymm[idx].hi);
    for (int i = 0; i < 4; i++) check_u32(label, f32_to_u32(hi[i]), f32_to_u32(val));
}

static const float SENTINEL_UPPER = 1234.5f;
static const int TRIALS = 5000;

int main(void) {
    X64VecState st;

    /* 1. vec4_lerp (VEX 128-bit: must zero upper 128 bits) */
    for (int t = 0; t < TRIALS; t++) {
        float a[4], b[4], out[4], s = rng_finite_f32();
        for (int i = 0; i < 4; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); }
        x64v_init(&st);
        set_xmm(&st, 0, a); poison_upper(&st, 0, SENTINEL_UPPER);
        set_xmm(&st, 1, b);
        st.ymm[2].lo = vsetq_lane_f32(s, vdupq_n_f32(0.0f), 0);
        v64l_vec4_lerp__40_call(&st);
        get_xmm(&st, 0, out);
        for (int i = 0; i < 4; i++) {
            float exp = fmaf(b[i] - a[i], s, a[i]);
            float nonfused = (b[i] - a[i]) * s + a[i];
            if (f32_to_u32(exp) != f32_to_u32(nonfused)) g_fma_vs_muladd_diffs++;
            check_f32_exact("vec4_lerp", out[i], exp);
        }
        check_upper_zero("vec4_lerp.hi", &st, 0);
    }

    /* 2. vec4_dot (vhaddps) */
    for (int t = 0; t < TRIALS; t++) {
        float a[4], b[4], out[4];
        for (int i = 0; i < 4; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); }
        x64v_init(&st);
        set_xmm(&st, 0, a); poison_upper(&st, 0, SENTINEL_UPPER);
        set_xmm(&st, 1, b);
        v64l_vec4_dot__32_call(&st);
        get_xmm(&st, 0, out);
        float p0 = a[0] * b[0], p1 = a[1] * b[1], p2 = a[2] * b[2], p3 = a[3] * b[3];
        float exp = (p0 + p1) + (p2 + p3);
        check_f32_exact("vec4_dot", out[0], exp);
        check_upper_zero("vec4_dot.hi", &st, 0);
    }

    /* 3. vec4_dot_dpps (vdpps 0xFF) */
    for (int t = 0; t < TRIALS; t++) {
        float a[4], b[4], out[4];
        for (int i = 0; i < 4; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); }
        x64v_init(&st);
        set_xmm(&st, 0, a); poison_upper(&st, 0, SENTINEL_UPPER);
        set_xmm(&st, 1, b);
        v64l_vec4_dot_dpps__32_call(&st);
        get_xmm(&st, 0, out);
        float exp = ((a[0] * b[0]) + (a[1] * b[1])) + ((a[2] * b[2]) + (a[3] * b[3]));
        for (int i = 0; i < 4; i++) check_f32_exact("vec4_dot_dpps", out[i], exp);
        check_upper_zero("vec4_dot_dpps.hi", &st, 0);
    }

    /* 4. vec8_fma (256-bit vfmadd213ps) */
    for (int t = 0; t < TRIALS; t++) {
        float a[8], b[8], c[8], out[8];
        for (int i = 0; i < 8; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); c[i] = rng_finite_f32(); }
        x64v_init(&st);
        set_ymm(&st, 0, a); set_ymm(&st, 1, b); set_ymm(&st, 2, c);
        v64l_vec8_fma__96_call(&st);
        get_ymm(&st, 0, out);
        for (int i = 0; i < 8; i++) check_f32_exact("vec8_fma", out[i], fmaf(a[i], b[i], c[i]));
    }

    /* 5. vec8_arith (256-bit add/sub/mul/div/sqrt) */
    for (int t = 0; t < TRIALS; t++) {
        float a[8], b[8], c[8], out[8];
        for (int i = 0; i < 8; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); c[i] = rng_pos_f32(); }
        x64v_init(&st);
        set_ymm(&st, 0, a); set_ymm(&st, 1, b); set_ymm(&st, 2, c);
        v64l_vec8_arith__96_call(&st);
        get_ymm(&st, 0, out);
        for (int i = 0; i < 8; i++) {
            float exp = ((a[i] + b[i]) * (a[i] - b[i])) / sqrtf(c[i]);
            check_f32_exact("vec8_arith", out[i], exp);
        }
    }

    /* 6. vec8_clamp_blend (vmaxps/vminps/vcmpltps/vblendvps) */
    for (int t = 0; t < TRIALS; t++) {
        float x[8], lo[8], hi[8], out[8];
        for (int i = 0; i < 8; i++) {
            x[i] = rng_finite_f32();
            float u = rng_finite_f32(), v = rng_finite_f32();
            lo[i] = (u < v) ? u : v;
            hi[i] = (u < v) ? v : u;
        }
        x64v_init(&st);
        set_ymm(&st, 0, x); set_ymm(&st, 1, lo); set_ymm(&st, 2, hi);
        v64l_vec8_clamp_blend__96_call(&st);
        get_ymm(&st, 0, out);
        for (int i = 0; i < 8; i++) {
            float mx = (x[i] > lo[i]) ? x[i] : lo[i];
            float mn = (mx < hi[i]) ? mx : hi[i];
            float exp = (x[i] < lo[i]) ? lo[i] : mn;
            check_f32_exact("vec8_clamp_blend", out[i], exp);
        }
    }

    /* 7. vec8_shuf_perm (vhaddps + vshufps + vblendps + vperm2f128) */
    for (int t = 0; t < TRIALS; t++) {
        float a[8], b[8], out[8];
        for (int i = 0; i < 8; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); }
        x64v_init(&st);
        set_ymm(&st, 0, a); set_ymm(&st, 1, b);
        v64l_vec8_shuf_perm__64_call(&st);
        get_ymm(&st, 0, out);
        float h[8] = {
            a[0] + a[1], a[2] + a[3], b[0] + b[1], b[2] + b[3],
            a[4] + a[5], a[6] + a[7], b[4] + b[5], b[6] + b[7],
        };
        float s[8] = {
            a[1], a[0], b[3], b[2],
            a[5], a[4], b[7], b[6],
        };
        float bl[8];
        for (int i = 0; i < 8; i++) bl[i] = (0xA5 & (1 << i)) ? s[i] : h[i];
        /* perm2f128(bl, a, 0x21): lo = bl.hi, hi = a.lo */
        for (int i = 0; i < 4; i++) check_f32_exact("vec8_shuf_perm.lo", out[i], bl[i + 4]);
        for (int i = 0; i < 4; i++) check_f32_exact("vec8_shuf_perm.hi", out[i + 4], a[i]);
    }

    /* 8. vec4_fma_signs (vfmadd/fmsub/fnmadd/fnmsub/vfmsubadd) */
    for (int t = 0; t < TRIALS; t++) {
        float a[4], b[4], c[4], out[4];
        for (int i = 0; i < 4; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); c[i] = rng_finite_f32(); }
        x64v_init(&st);
        set_xmm(&st, 0, a); set_xmm(&st, 1, b); set_xmm(&st, 2, c);
        v64l_vec4_fma_signs__48_call(&st);
        get_xmm(&st, 0, out);
        for (int i = 0; i < 4; i++) {
            float r0 = fmaf(a[i], b[i], c[i]);
            float r1 = fmaf(a[i], b[i], -c[i]);
            float r2 = fmaf(-a[i], b[i], c[i]);
            float r3 = fmaf(-a[i], b[i], -c[i]);
            float p0 = (0x0A & (1 << i)) ? r1 : r0;
            float p1 = (0x0C & (1 << i)) ? r3 : r2;
            check_f32_exact("vec4_fma_signs", out[i], p0 + p1);
        }
    }

    /* 9. vec4_bit_ops (and/andnot/or/xor) */
    for (int t = 0; t < TRIALS; t++) {
        uint32_t ua[4], ub[4], um[4];
        float a[4], b[4], m[4], out[4];
        for (int i = 0; i < 4; i++) {
            ua[i] = rng_u32(); ub[i] = rng_u32(); um[i] = rng_u32();
            a[i] = u32_to_f32(ua[i]); b[i] = u32_to_f32(ub[i]); m[i] = u32_to_f32(um[i]);
        }
        x64v_init(&st);
        set_xmm(&st, 0, a); set_xmm(&st, 1, b); set_xmm(&st, 2, m);
        v64l_vec4_bit_ops__48_call(&st);
        get_xmm(&st, 0, out);
        for (int i = 0; i < 4; i++) {
            uint32_t exp = ((ua[i] & um[i]) | ((~um[i]) & ub[i])) ^ um[i];
            check_u32("vec4_bit_ops", f32_to_u32(out[i]), exp);
        }
    }

    /* 10. vec8_rodata_bias (RIP-relative .rdata pool!) */
    for (int t = 0; t < TRIALS; t++) {
        static const float k_w[4] = {0.125f, 0.25f, 0.375f, 0.25f};
        float x[8], out[8];
        for (int i = 0; i < 8; i++) x[i] = rng_finite_f32();
        x64v_init(&st);
        set_ymm(&st, 0, x);
        v64l_vec8_rodata_bias__32_call(&st);
        get_ymm(&st, 0, out);
        for (int i = 0; i < 8; i++) {
            check_f32_exact("vec8_rodata_bias", out[i], x[i] * k_w[i & 3] + 1.5f);
        }
    }

    /* 11. vec_scalar_select (vucomiss + branch, including NaN!) */
    {
        static const float pairs[][2] = {
            {1.0f, 2.0f}, {2.0f, 1.0f}, {1.0f, 1.0f}, {0.0f, -0.0f},
            {-INFINITY, INFINITY}, {NAN, 1.0f}, {1.0f, NAN}, {NAN, NAN},
        };
        for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
            float a = pairs[i][0], b = pairs[i][1], x = 11.0f, y = -22.0f;
            x64v_init(&st);
            st.ymm[0].lo = vsetq_lane_f32(a, vdupq_n_f32(0.0f), 0);
            st.ymm[1].lo = vsetq_lane_f32(b, vdupq_n_f32(0.0f), 0);
            st.ymm[2].lo = vsetq_lane_f32(x, vdupq_n_f32(0.0f), 0);
            st.ymm[3].lo = vsetq_lane_f32(y, vdupq_n_f32(0.0f), 0);
            v64l_vec_scalar_select__32_call(&st);
            float got = vgetq_lane_f32(st.ymm[0].lo, 0);
            float exp = (a < b) ? x : y;
            check_f32_exact("vec_scalar_select", got, exp);
        }
    }

    /* 12-14. Standard Win64 pointer-passing ABI via bounded mapped host regions */
    for (int t = 0; t < 1000; t++) {
        float a[8], b[8], c[8], out[8], s = rng_finite_f32();
        for (int i = 0; i < 8; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); c[i] = rng_finite_f32(); }
        const uint64_t VA_A = 0x200000ULL, VA_B = 0x201000ULL, VA_C = 0x202000ULL, VA_OUT = 0x203000ULL;

        /* vec_ptr_lerp4 */
        x64v_init(&st);
        x64v_add_region(&st, VA_A, a, sizeof(a), 0);
        x64v_add_region(&st, VA_B, b, sizeof(b), 0);
        x64v_add_region(&st, VA_OUT, out, sizeof(out), 1);
        st.rcx = VA_A; st.rdx = VA_B;
        st.ymm[2].lo = vsetq_lane_f32(s, vdupq_n_f32(0.0f), 0);
        st.r9 = VA_OUT;
        v64l_vec_ptr_lerp4_call(&st);
        for (int i = 0; i < 4; i++) check_f32_exact("vec_ptr_lerp4", out[i], fmaf(b[i] - a[i], s, a[i]));

        /* vec_ptr_weighted_dot4 (pointer + .rdata weights) */
        x64v_init(&st);
        x64v_add_region(&st, VA_A, a, sizeof(a), 0);
        st.rcx = VA_A;
        v64l_vec_ptr_weighted_dot4_call(&st);
        float wd = ((a[0] * 0.125f) + (a[1] * 0.25f)) + ((a[2] * 0.375f) + (a[3] * 0.25f));
        check_f32_exact("vec_ptr_weighted_dot4", vgetq_lane_f32(st.ymm[0].lo, 0), wd);

        /* vec_ptr_fma8 */
        x64v_init(&st);
        x64v_add_region(&st, VA_A, a, sizeof(a), 0);
        x64v_add_region(&st, VA_B, b, sizeof(b), 0);
        x64v_add_region(&st, VA_C, c, sizeof(c), 0);
        x64v_add_region(&st, VA_OUT, out, sizeof(out), 1);
        st.rcx = VA_A; st.rdx = VA_B; st.r8 = VA_C; st.r9 = VA_OUT;
        v64l_vec_ptr_fma8_call(&st);
        for (int i = 0; i < 8; i++) check_f32_exact("vec_ptr_fma8", out[i], fmaf(a[i], b[i], c[i]));
    }

    /* 15. vec8_signmask (vmovmskps) */
    for (int t = 0; t < 1000; t++) {
        float a[8];
        int exp = 0;
        for (int i = 0; i < 8; i++) {
            uint32_t u = rng_u32();
            a[i] = u32_to_f32(u);
            if (u & 0x80000000U) exp |= (1 << i);
        }
        x64v_init(&st);
        set_ymm(&st, 0, a);
        v64l_vec8_signmask__32_call(&st);
        check_u32("vec8_signmask", (uint32_t)st.rax, (uint32_t)exp);
    }

    /* 16. Exact x86 minps/maxps NaN and +/-0 semantics */
    {
        float a[4] = { u32_to_f32(0x7FC01234U), u32_to_f32(0x00000000U), 1.0f, u32_to_f32(0x80000000U) };
        float b[4] = { 5.0f, u32_to_f32(0x80000000U), u32_to_f32(0x7FC05678U), 0.0f };
        float out[4];
        x64v_init(&st);
        set_xmm(&st, 0, a); set_xmm(&st, 1, b);
        v64l_vec4_minmax__32_call(&st);
        get_xmm(&st, 0, out);
        /* Lanes 0,1 = minps(a,b) -> MUST return b on NaN and +/-0! */
        check_u32("vec4_minmax.min_nan", f32_to_u32(out[0]), f32_to_u32(b[0]));
        check_u32("vec4_minmax.min_sz",  f32_to_u32(out[1]), f32_to_u32(b[1]));
        /* Lanes 2,3 = maxps(a,b) -> MUST return b on NaN and +/-0! */
        check_u32("vec4_minmax.max_nan", f32_to_u32(out[2]), f32_to_u32(b[2]));
        check_u32("vec4_minmax.max_sz",  f32_to_u32(out[3]), f32_to_u32(b[3]));
    }

    /* 17. Legacy SSE upper-lane preservation checks (non-VEX encoding!) */
    for (int t = 0; t < 1000; t++) {
        float a[4], b[4], c[4], out[4];
        for (int i = 0; i < 4; i++) { a[i] = rng_finite_f32(); b[i] = rng_finite_f32(); c[i] = rng_finite_f32(); }

        /* sse_add_mul */
        x64v_init(&st);
        set_xmm(&st, 0, a); poison_upper(&st, 0, SENTINEL_UPPER);
        set_xmm(&st, 1, b); set_xmm(&st, 2, c);
        ssel_sse_add_mul__48_call(&st);
        get_xmm(&st, 0, out);
        for (int i = 0; i < 4; i++) check_f32_exact("sse_add_mul", out[i], a[i] * b[i] + c[i]);
        check_upper_val("sse_add_mul.hi_preserved", &st, 0, SENTINEL_UPPER);

        /* sse_blendv (tests Capstone implicit xmm0 mask quirk!) */
        float mask[4] = { -1.0f, 1.0f, -0.0f, 0.0f };
        x64v_init(&st);
        set_xmm(&st, 0, a); poison_upper(&st, 0, SENTINEL_UPPER);
        set_xmm(&st, 1, b); set_xmm(&st, 2, mask);
        ssel_sse_blendv__48_call(&st);
        get_xmm(&st, 0, out);
        for (int i = 0; i < 4; i++) {
            uint32_t exp = (f32_to_u32(mask[i]) & 0x80000000U) ? f32_to_u32(b[i]) : f32_to_u32(a[i]);
            check_u32("sse_blendv", f32_to_u32(out[i]), exp);
        }
        check_upper_val("sse_blendv.hi_preserved", &st, 0, SENTINEL_UPPER);

        /* sse_hadd_shuf */
        x64v_init(&st);
        set_xmm(&st, 0, a); poison_upper(&st, 0, SENTINEL_UPPER);
        set_xmm(&st, 1, b);
        ssel_sse_hadd_shuf__32_call(&st);
        get_xmm(&st, 0, out);
        float h[4] = { a[0] + a[1], a[2] + a[3], b[0] + b[1], b[2] + b[3] };
        /* shufps h, a, 0x4E -> [h[2], h[3], a[0], a[1]] */
        check_f32_exact("sse_hadd_shuf[0]", out[0], h[2]);
        check_f32_exact("sse_hadd_shuf[1]", out[1], h[3]);
        check_f32_exact("sse_hadd_shuf[2]", out[2], a[0]);
        check_f32_exact("sse_hadd_shuf[3]", out[3], a[1]);
        check_upper_val("sse_hadd_shuf.hi_preserved", &st, 0, SENTINEL_UPPER);

        /* sse_min_max */
        x64v_init(&st);
        set_xmm(&st, 0, a); poison_upper(&st, 0, SENTINEL_UPPER);
        set_xmm(&st, 1, b);
        ssel_sse_min_max__32_call(&st);
        get_xmm(&st, 0, out);
        for (int i = 0; i < 2; i++) check_f32_exact("sse_min", out[i], (a[i] < b[i]) ? a[i] : b[i]);
        for (int i = 2; i < 4; i++) check_f32_exact("sse_max", out[i], (a[i] > b[i]) ? a[i] : b[i]);
        check_upper_val("sse_min_max.hi_preserved", &st, 0, SENTINEL_UPPER);
    }

    /* 18. Documented NaN bit-pattern limit check (0/0 and sqrt(-1) on ARM64 vs x86 default QNaN) */
    {
        float a[8] = { -1.0f, 0.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f };
        float b[8] = {  1.0f, 0.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f };
        float c[8] = { -4.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f };
        float out[8];
        x64v_init(&st);
        set_ymm(&st, 0, a); set_ymm(&st, 1, b); set_ymm(&st, 2, c);
        v64l_vec8_arith__96_call(&st);
        get_ymm(&st, 0, out);
        uint32_t got_sqrt_neg = f32_to_u32(out[0]);
        /* x86 produces indefinite QNaN 0xFFC00000; ARM64 produces 0x7FC00000. */
        check_f32_exact("limit.sqrt_neg_is_nan", out[0], NAN);
        if (got_sqrt_neg != 0xFFC00000U) {
            printf("INFO limit(NaN): sqrt(-4) produced ARM64 default QNaN 0x%08x (x86 produces 0xFFC00000)\n",
                   got_sqrt_neg);
        }
    }

    /* Suppress unused helper warning */
    (void)check_f32_ulp;

    printf("Differential tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    printf("Observed FMA-vs-nonfused rounding diffs: %llu\n",
           (unsigned long long)g_fma_vs_muladd_diffs);
    printf("Observed NaN bit-pattern diffs (still NaN): %llu\n",
           (unsigned long long)g_nan_bit_diffs);
    return (g_fails == 0) ? 0 : 1;
}
