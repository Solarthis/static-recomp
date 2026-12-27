/* Original fixture for precision.py, plain C with a few intrinsics: a small orbit simulation, statistics and packed vertices.
 *   px_step    -> accelerate() -> softened inverse square law; bodies in writable globals, masses in read-only data
 *   px_energy  -> pair_energy()         px_solve -> function table (df, d2f) -> poly() with coefficients in .rdata
 *   px_stats   -> float32 input, float64 accumulation, float32 results in the caller's buffer
 *   px_pack / px_unpack -> float16 vertices       px_unit -> reciprocal square root estimate plus one Newton step */
#include <stdint.h>
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((noinline))
#endif
#define INTERNAL __attribute__((noinline)) static
#define SQRT __builtin_sqrt
#ifdef WITH_FMA
#define MADD(a, b, c) __builtin_fma(a, b, c)
#else
#define MADD(a, b, c) ((a) * (b) + (c))
#endif
#define BODIES 4

typedef struct { double p[3], v[3]; } Body;
static const double k_mass[BODIES] = {1000.0, 1.25, 0.0123, 3e-6};
static const double k_poly[3][6] = {{-1.5, 2.0, 0.25, -0.75, 0.0625, 1.0}, {1e-3, -4.0, 0.0, 1.0, 0.0, 0.5}, {-7.0, 0.1, 0.2, 0.3, 0.4, 0.5}};
/* one unused entry: the end pointer of the loops stays inside the section, others are refused */
static Body g_body[BODIES + 1] = {{{0, 0, 0}, {0, 0, 0}}, {{10, 0, 0}, {0, 10, 0}}, {{0, 20.5, 1}, {-7, 0, 0.5}}, {{-31, 2, 0.25}, {0.125, -5.5, 0}}};
static double g_time, g_drift = 1e-3;
static float g_last[4];
static uint32_t g_steps;

INTERNAL double accelerate(int i, int axis) {
    double sum = 0;
    for (int j = 0; j < BODIES; j++) {
        if (j == i) continue;
        double dx = g_body[j].p[0] - g_body[i].p[0], dy = g_body[j].p[1] - g_body[i].p[1], dz = g_body[j].p[2] - g_body[i].p[2];
        double r2 = dx * dx + dy * dy + dz * dz + 1e-9;
        sum += k_mass[j] * (axis == 0 ? dx : axis == 1 ? dy : dz) / (r2 * SQRT(r2));
    }
    return sum;
}
API double px_step(float dt, uint32_t n) {                          /* float32 step, float64 state */
    double h = dt;
    for (n &= 7; n; n--) {
        for (int i = 0; i < BODIES; i++) for (int a = 0; a < 3; a++) g_body[i].v[a] += h * accelerate(i, a);
        for (int i = 0; i < BODIES; i++) for (int a = 0; a < 3; a++) g_body[i].p[a] += h * g_body[i].v[a];
        g_time += h; g_steps++;
    }
    for (int a = 0; a < 3; a++) g_last[a] = (float)g_body[1].p[a];
    return g_time;
}
INTERNAL double pair_energy(const Body *a, const Body *b, double m) {
    double s = 0;
    for (int i = 0; i < 3; i++) s = MADD(a->p[i] - b->p[i], a->p[i] - b->p[i], s);
    return m / SQRT(s + 1e-9);
}
API double px_energy(void) {
    double e = 0;
    for (int i = 0; i < BODIES; i++) {
        const double *v = g_body[i].v;
        e += 0.5 * k_mass[i] * (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
        for (int j = i + 1; j < BODIES; j++) e -= pair_energy(&g_body[i], &g_body[j], k_mass[i] * k_mass[j]);
    }
    return e + g_drift;
}
API double px_state(uint32_t i) {
    return i < 24 ? ((const double *)g_body)[i] : i == 24 ? g_time : i == 25 ? g_steps : i < 30 ? g_last[i - 26] : 0;
}
API void px_set(uint32_t i, double v) { if (i < 24) ((double *)g_body)[i] = v; else g_drift = v; }

INTERNAL double poly(const double *c, double x) {
    double r = c[5];
    for (int i = 4; i >= 0; i--) r = MADD(r, x, c[i]);
    return r;
}
INTERNAL double df(const double *c, double x) { return (poly(c, x + 1e-6) - poly(c, x - 1e-6)) * 5e5; }
INTERNAL double secant(const double *c, double x) { return (poly(c, x + 0.5) - poly(c, x)) / 0.5; }
static double (*const k_slope[2])(const double *, double) = {df, secant};
API double px_solve(uint32_t which, double x, uint32_t mode) {     /* Newton steps, clamped */
    if (which > 2) return -1.0;
    for (int i = 0; i < 6; i++) {
        double d = k_slope[mode & 1](k_poly[which], x);
        if (d == 0 || d != d) return x;
        double s = poly(k_poly[which], x) / d;
        s = s > 4.0 ? 4.0 : s < -4.0 ? -4.0 : s;
        x -= s;
    }
    return x;
}
API uint32_t px_stats(const float *x, uint32_t n, float *out) {     /* mean, deviation, minimum, maximum; returns the count */
    double sum = 0, sq = 0, lo = 1e300, hi = -1e300;
    for (uint32_t i = 0; i < n; i++) {
        double v = x[i];
        sum += v; sq += v * v;
        if (v < lo) lo = v;
        if (v > hi) hi = v;
    }
    if (!n) return 0;
    double mean = sum / n, var = sq / n - mean * mean;
    out[0] = (float)mean; out[1] = (float)SQRT(var > 0 ? var : 0); out[2] = (float)lo; out[3] = (float)hi;
    return n;
}
/* every scalar conversion and rounding mode, chosen by a switch */
API int64_t px_convert(uint32_t op, double x, int64_t i) {
    switch (op) {
    case 0: return (int32_t)(x > 2e9 ? 2e9 : x > -2e9 ? x : -2e9);
    case 1: return x > -9e18 && x < 9e18 ? (int64_t)x : i;
    case 2: x = (double)i; break;
    case 3: x = (double)(int32_t)i; break;
    case 4: x = (float)x; break;
    case 5: x = __builtin_floor(x); break;
    case 6: x = __builtin_ceil(x); break;
    case 7: x = __builtin_trunc(x); break;
    case 8: x = __builtin_fabs(x) + 1; break;
    case 9: x = (double)(uint32_t)i / 3.0; break;
    default: return x < (double)i ? -1 : x > (double)i;
    }
    union { double d; int64_t i; } u = {x};
    return u.i;
}
API void px_transform(const double *m, const float *p, double *out, uint32_t n) {    /* 3x4 matrix on float32 points; vectorizes */
    for (uint32_t i = 0; i < n; i++)
        for (int r = 0; r < 3; r++) out[3 * i + (uint32_t)r] = m[4 * r] * p[3 * i] + m[4 * r + 1] * p[3 * i + 1] + m[4 * r + 2] * p[3 * i + 2] + m[4 * r + 3];
}
API void px_ints(const int32_t *a, double *d, float *f, int32_t *back, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) { d[i] = a[i] * 0.25; f[i] = (float)d[i]; back[i] = (int32_t)(d[i] * 1.5); }
}
#ifdef WITH_HALF
#ifdef _WIN32
#include <immintrin.h>
API void px_pack(const float *p, uint16_t *h) {
    __m256 v = _mm256_loadu_ps(p);
    _mm_storeu_si128((__m128i *)h, _mm256_cvtps_ph(v, 0));
    _mm_storel_epi64((__m128i *)(h + 8), _mm_cvtps_ph(_mm256_castps256_ps128(v), 3));
}
API void px_unpack(const uint16_t *h, float *p) { _mm256_storeu_ps(p, _mm256_cvtph_ps(_mm_loadu_si128((const __m128i *)h))); }
#else
API void px_pack(const float *p, uint16_t *h) {
    for (int i = 0; i < 8; i++) { __fp16 v = (__fp16)p[i]; __builtin_memcpy(h + i, &v, 2); }
    for (int i = 0; i < 4; i++) {
        __fp16 v = (__fp16)p[i]; uint16_t u;
        __builtin_memcpy(&u, &v, 2);
        if (__builtin_fabsf((float)v) > __builtin_fabsf(p[i])) u--;              /* toward zero */
        h[8 + i] = u;
    }
}
API void px_unpack(const uint16_t *h, float *p) { for (int i = 0; i < 8; i++) { __fp16 v; __builtin_memcpy(&v, h + i, 2); p[i] = v; } }
#endif
#endif
#ifdef _WIN32
#include <xmmintrin.h>
INTERNAL __m128 inverse_length(__m128 l2) {
    __m128 e = _mm_rsqrt_ps(l2);
    return _mm_mul_ps(e, _mm_sub_ps(_mm_set1_ps(1.5f), _mm_mul_ps(_mm_mul_ps(_mm_set1_ps(0.5f), l2), _mm_mul_ps(e, e))));
}
/* xyzw -> unit vector; out[4]: raw estimate of 1/x, out[5]: of 1/sqrt(x) */
API void px_unit(const float *p, float *out) {
    __m128 v = _mm_loadu_ps(p), s = _mm_mul_ps(v, v);
    float t[4];
    _mm_storeu_ps(t, s);
    _mm_storeu_ps(out, _mm_mul_ps(v, inverse_length(_mm_set1_ps(t[0] + t[1] + t[2] + t[3]))));
    out[4] = _mm_cvtss_f32(_mm_rcp_ss(_mm_load_ss(p)));
    out[5] = _mm_cvtss_f32(_mm_rsqrt_ss(_mm_load_ss(p)));
}
#endif
