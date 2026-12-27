/* Original fixture: a small particle step. Built as a CRT-free Win64 DLL (input) and for arm64 (reference).
 *
 *   fx_step -> step_one -> integrate -> transform (matrix table)
 *                       -> bounce    -> clampf
 *                       -> shade     -> weight (float + int tables), clampf, length3
 *           -> hash_vec -> hash_word (int table)
 */
#include <stdint.h>

#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((noinline))
#endif
#define INTERNAL __attribute__((noinline)) static
typedef float v4 __attribute__((vector_size(16)));
typedef float v4u __attribute__((vector_size(16), aligned(4)));
typedef int32_t i4 __attribute__((vector_size(16)));

/* The same operation spelled for each side, so that x86 compilers stay with float32 opcodes. */
#ifdef __x86_64__
#include <immintrin.h>
#define V_MIN(a, b) _mm_min_ps(a, b)
#define V_MAX(a, b) _mm_max_ps(a, b)
#define V_GT(a, b) _mm_cmpgt_ps(a, b)
#define V_PICK(m, a, b) _mm_or_ps(_mm_and_ps(m, a), _mm_andnot_ps(m, b))
#define V_SIGNS(m) ((uint32_t)_mm_movemask_ps(m))
#else
#define V_PICK(m, a, b) ((v4)(((i4)(m) & (i4)(a)) | (~(i4)(m) & (i4)(b))))
#define V_GT(a, b) ((v4)((a) > (b)))
#define V_MIN(a, b) V_PICK((a) < (b), a, b)
#define V_MAX(a, b) V_PICK((a) > (b), a, b)
static uint32_t V_SIGNS(v4 m) {
    i4 s = (i4)m < 0;
    return (uint32_t)-(s[0] + s[1] * 2 + s[2] * 4 + s[3] * 8);
}
#endif

/* The FMA build must round once, the others twice; the reference is built the same way. */
#ifdef FX_FMA
#define MADD(a, b, c) __builtin_fmaf(a, b, c)
#else
#define MADD(a, b, c) ((a) * (b) + (c))
#endif

static const v4 k_matrix[3][4] = {
    {{1, 0, 0, 0}, {0, 1, 0, 0}, {0, 0, 1, 0}, {0, 0, 0, 1}},
    {{0.8f, 0.6f, 0, 0}, {-0.6f, 0.8f, 0, 0}, {0, 0, 1, 0}, {0.5f, -0.25f, 2, 1}},
    {{0.5f, 0, -0.5f, 0.125f}, {0, 1.5f, 0, -1}, {0.75f, 0, 0.25f, 0}, {-3, 7, 0.1f, 1}}};
static const float k_weight[8] = {0.125f, 0.25f, 0.375f, 0.5f, 0.75f, 1.0f, 1.5f, -2.0f};
static const uint8_t k_remap[16] = {3, 1, 4, 1, 5, 7, 2, 6, 5, 3, 5, 0, 7, 7, 2, 3};
static const uint8_t k_bits[16] = {0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4};
static const uint32_t k_mix[4] = {0x9E3779B1u, 0x85EBCA77u, 0xC2B2AE3Du, 0x27D4EB2Fu};
static const v4 k_gravity = {0, -9.81f, 0, 0};
static const v4 k_high = {10, 5, 10, 1e30f}, k_low = {-10, -5, -10, -1e30f};

INTERNAL float clampf(float x, float lo, float hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x; /* NaN falls through both branches */
}

INTERNAL float weight(uint32_t i, float scale) {
    float w = k_weight[k_remap[i & 15u] & 7u];
    return i & 16u ? w * scale : w - scale;
}

INTERNAL float length3(const float *v) {
    return __builtin_sqrtf(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
}

INTERNAL void transform(uint32_t which, const v4u *in, v4u *out) {
    const v4 *m = k_matrix[which % 3u];
    v4 v = *in;
    *out = m[0] * __builtin_shufflevector(v, v, 0, 0, 0, 0) + m[1] * __builtin_shufflevector(v, v, 1, 1, 1, 1) +
           m[2] * __builtin_shufflevector(v, v, 2, 2, 2, 2) + m[3];
}

INTERNAL void integrate(v4u *pos, v4u *vel, float dt, uint32_t mode) {
    v4 step = {dt, dt, dt, dt};
    v4 v = *vel + k_gravity * step;
    v4u p = *pos + v * step;
    *vel = v;
    transform(mode, &p, pos);
}

/* Clamp to the box and reflect every component that left it; returns how many did. */
INTERNAL uint32_t bounce(v4u *pos, v4u *vel, float damping) {
    v4 p = *pos, v = *vel;
    float d = -clampf(damping, 0.0f, 1.0f);
    v4 dv = {d, d, d, d};
    v4 high = V_GT(p, k_high), low = V_GT(k_low, p);
    v4 turned = V_PICK(high, v * dv, V_PICK(low, v * dv, v));
    *vel = turned;
    *pos = V_MIN(k_high, V_MAX(k_low, p)); /* operand order keeps NaN, as minps/maxps do */
    return k_bits[V_SIGNS(high)] + (uint32_t)k_bits[V_SIGNS(low)];
}

INTERNAL float shade(const v4u *vel, uint32_t i, float gain) {
    float len = length3((const float *)vel);
    float w = weight(i, gain);
    float s = MADD(len, w, gain);
    if (s == 0.0f) return weight(i + 3u, len);
    return clampf(s / (len + 1.0f), -4.0f, 4.0f) + w;
}

INTERNAL uint32_t hash_word(uint32_t h, uint32_t w, uint32_t lane) {
    h ^= w * k_mix[lane & 3u];
    return (h << 13 | h >> 19) * 5u + 0xE6546B64u;
}

INTERNAL uint32_t hash_vec(uint32_t h, const uint32_t *v) {
    for (uint32_t i = 0; i < 4; i++) {
        uint32_t w = v[i];
        if ((w & 0x7FFFFFFFu) > 0x7F800000u) w = 0x7FC00000u; /* NaN bits differ between CPUs: hash one value */
        h = hash_word(h, w, i);
    }
    return h;
}

INTERNAL float step_one(float *p, float dt, uint32_t i, uint32_t mode, uint32_t *bounces) {
    v4u *pos = (v4u *)p, *vel = (v4u *)(p + 4);
    integrate(pos, vel, dt, mode);
    *bounces += bounce(pos, vel, dt * 4.0f);
    return shade(vel, i, dt);
}

/* p: count particles of 8 floats, updated in place; shades: count floats. Returns a hash of everything. */
API uint32_t fx_step(float *p, float *shades, uint32_t count, float dt, float limit, uint32_t mode) {
    uint32_t h = mode * 0x9E3779B1u, bounces = 0;
    float total = 0.0f;
    for (uint32_t i = 0; i < count; i++) {
        float s = step_one(p + i * 8u, dt, i, mode + i, &bounces);
        shades[i] = s;
        total += s;
        if (total > limit) { h ^= 0x55555555u; total = -limit; }
        h = hash_vec(hash_vec(h, (const uint32_t *)p + i * 8u), (const uint32_t *)p + i * 8u + 4);
    }
    return h + bounces * 1000003u;
}

/* Float result; exercises mixed integer/float argument positions and stack-passed floats. */
API float fx_mix(uint32_t i, float a, uint32_t j, float b, float c, uint32_t k, float d) {
    float r = weight(i, a) * b;
    if (r >= c || (j & 1u)) r = clampf(r, -d, d);
    return MADD(r, weight(j + k, d), c);
}

/* Six floats alive across calls: forces xmm6 and up to be saved and restored. */
API float fx_nonvolatile(float a, float b, float c, float d) {
    float e = a * b, f = c - d;
    float x = weight(1, a), y = weight(2, b), z = weight(19, c);
    return ((a + x) * (b - y) + (c * z)) - ((d + e) * f) + clampf(e, x, y);
}

API int32_t fx_compare(float a, float b) {
    int32_t r = 0;
    if (a < b) r |= 1;
    if (a <= b) r |= 2;
    if (a == b) r |= 4;
    if (a != b) r |= 8;
    if (!(a > b)) r |= 16;
    if (!(a >= b)) r |= 32;
    return r + (int32_t)k_remap[(uint32_t)r & 15u] * 256;
}

/* Recursion with a float in flight. */
INTERNAL float fold(const float *v, uint32_t n) {
    if (n == 1) return v[0];
    uint32_t half = n / 2;
    float l = fold(v, half), r = fold(v + half, n - half);
    return l > r ? l - r * 0.5f : r + l * 0.25f;
}
API float fx_fold(const float *v, uint32_t n) { return n ? fold(v, n) : k_weight[7]; }

/* v4 promises 16-byte alignment, so this uses movaps and must trap on other addresses. */
API void fx_aligned_mul(const v4 *v, v4 *out) { *out = v[0] * v[1]; }

#if defined(__clang__) || !defined(_WIN32)
#ifdef _WIN32
#define VCALL __vectorcall
#else
#define VCALL
#endif
API v4 VCALL fx_lerp(v4 a, v4 b, float t) {
    v4 tv = {t, t, t, t};
    return a + (b - a) * tv + k_gravity;
}
#endif
