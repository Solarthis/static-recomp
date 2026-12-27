/* Original Win64 DLL fixture combining:
 *   - Real internal calls & tail calls
 *   - Float32 SIMD (SSE/AVX/FMA)
 *   - Immutable .rdata float4 table
 *   - Initialized .data prefix (120 bytes) + large zero-initialized .bss tail (64,787,864 bytes)
 *   - Cross-page unaligned SIMD vector reads & writes
 *   - Caller pointer buffer (IntegratedCall.buffer)
 */
#include <immintrin.h>
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

#define LARGE_BSS_TAIL_BYTES 64787864ULL

/* Immutable .rdata float4 weight table */
static const float k_ro_w[4] = { 0.25f, 0.5f, 0.75f, 1.25f };
static const float k_ro_bias[4] = { 1.0f, -0.5f, 0.25f, -1.5f };

/* 120-byte initialized writable .data prefix (float4 state + counters + padding) */
static float g_state_vec[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
static uint32_t g_step_count = 7U;
static uint32_t g_pad_init[25] = {
    1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25
};

/* Large zero-initialized .bss tail (0 bytes on disk) */
static uint8_t g_large_bss[LARGE_BSS_TAIL_BYTES];

static __attribute__((noinline)) __m128 vec_blend_scale(__m128 cur, __m128 inp) {
    __m128 w = _mm_loadu_ps(k_ro_w);
    __m128 b = _mm_loadu_ps(k_ro_bias);
    __m128 scaled = _mm_mul_ps(inp, w);
    __m128 sum = _mm_add_ps(_mm_add_ps(cur, scaled), b);
    return sum;
}

static __attribute__((noinline)) float vec_dot4(__m128 a, __m128 b) {
    __m128 p = _mm_mul_ps(a, b);
    __m128 h = _mm_hadd_ps(p, p);
    h = _mm_hadd_ps(h, h);
    return _mm_cvtss_f32(h);
}

EXPORT float cb_step(const float *inp4, uint64_t bss_off) {
    __m128 inp = _mm_loadu_ps(inp4);
    __m128 cur = _mm_loadu_ps(g_state_vec);
    __m128 next = vec_blend_scale(cur, inp);
    _mm_storeu_ps(g_state_vec, next);
    uint32_t n = g_step_count;
    g_step_count = n + 1U;
    /* Persist unaligned float4 vector into sparse large .bss (supports cross-page!) */
    if (bss_off + 16ULL <= LARGE_BSS_TAIL_BYTES) {
        _mm_storeu_ps((float *)(g_large_bss + bss_off), next);
    }
    __m128 w = _mm_loadu_ps(k_ro_w);
    return vec_dot4(next, w);
}

EXPORT void cb_cross_page_write(uint64_t bss_off, const float *in4, float *out4) {
    __m128 v = _mm_loadu_ps(in4);
    __m128 w = _mm_loadu_ps(k_ro_w);
    __m128 res = _mm_add_ps(_mm_mul_ps(v, w), _mm_loadu_ps(g_state_vec));
    _mm_storeu_ps((float *)(g_large_bss + bss_off), res);
    __m128 rd = _mm_loadu_ps((const float *)(g_large_bss + bss_off));
    _mm_storeu_ps(out4, rd);
}

EXPORT uint32_t cb_get_step_count(void) {
    return g_step_count;
}

EXPORT uint32_t cb_get_prefix_pad(uint64_t idx) {
    return g_pad_init[idx % 25ULL];
}

EXPORT void cb_read_bss_vec(uint64_t bss_off, float *out4) {
    __m128 v = _mm_loadu_ps((const float *)(g_large_bss + bss_off));
    _mm_storeu_ps(out4, v);
}

EXPORT void cb_write_state_buf(const float *in4) {
    __m128 v = _mm_loadu_ps(in4);
    _mm_storeu_ps(g_state_vec, v);
}

EXPORT void cb_read_state_buf(float *out4) {
    __m128 v = _mm_loadu_ps(g_state_vec);
    _mm_storeu_ps(out4, v);
}

/* Tail call into vec_dot4 using .rdata + .data */
EXPORT float cb_tail_state_dot(void) {
    return vec_dot4(_mm_loadu_ps(g_state_vec), _mm_loadu_ps(k_ro_w));
}

/* Touch count distinct pages at stride bytes (tests 16 MiB budget cap) */
EXPORT uint64_t cb_touch_pages(uint64_t count, uint64_t stride) {
    uint64_t acc = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint64_t off = i * stride;
        uint64_t v = 0x1234000000000000ULL ^ i;
        *(uint64_t *)(g_large_bss + off) = v;
        acc ^= v;
    }
    return acc;
}

/* Intentionally unchecked access for negative trap tests */
EXPORT uint64_t cb_raw_read_oob(uint64_t bss_off) {
    return *(const uint64_t *)(g_large_bss + bss_off);
}

EXPORT void cb_raw_write_ro_f32(uint64_t idx, float val) {
    volatile float *p = (volatile float *)k_ro_w;
    p[idx] = val;
}
