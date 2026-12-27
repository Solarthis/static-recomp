/* Original fixture for ordinary -O2 builds: plain C loops that compilers vectorize as they like, with
 * int/float conversion, integer and float arrays, and calls between them. No intrinsics.
 * With -mavx2 the same loops become 256-bit code.
 *
 *   mx_frame -> load_samples (int16 -> float) -> mix_gain
 *            -> envelope (scalar conversions, table)  -> store_samples (float -> int16, clamped)
 *            -> histogram (float -> int index)        -> stats (int sums, min/max)  -> finish
 */
#include <stdint.h>

#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((noinline))
#endif
#define INTERNAL __attribute__((noinline)) static
#define N 32

static const float k_window[N] = {0.0f, 0.01f, 0.04f, 0.09f, 0.15f, 0.22f, 0.3f, 0.39f, 0.48f, 0.57f, 0.66f, 0.74f, 0.82f,
    0.89f, 0.94f, 0.98f, 1.0f, 0.98f, 0.94f, 0.89f, 0.82f, 0.74f, 0.66f, 0.57f, 0.48f, 0.39f, 0.3f, 0.22f, 0.15f, 0.09f,
    0.04f, 0.01f};
static const int32_t k_curve[8] = {0, 3, 9, 20, 40, 75, 120, 200};
static const uint8_t k_perm[16] = {7, 2, 13, 4, 0, 9, 15, 1, 11, 6, 3, 8, 14, 5, 10, 12};

typedef struct { int32_t sum, lo, hi, count[8]; float peak, mean, energy; uint32_t hash; } Stats;

INTERNAL void load_samples(const int16_t *in, float *out) {
    for (int i = 0; i < N; i++) out[i] = (float)in[i] * (1.0f / 32768.0f);
}
INTERNAL void mix_gain(float *x, const float *y, float gain, float bias) {
    for (int i = 0; i < N; i++) x[i] = x[i] * gain * k_window[i] + y[i] * bias;
}
INTERNAL float envelope(uint32_t frame, int32_t level, float rate) {
    float t = (float)(int32_t)(frame & 1023u) * rate;
    int32_t whole = (int32_t)t;               /* truncation toward zero */
    float part = t - (float)whole;
    float a = (float)k_curve[whole & 7], b = (float)k_curve[(whole + 1) & 7];
    return (a + (b - a) * part) / 200.0f + (float)level * 0.001f;
}
INTERNAL void store_samples(const float *x, int16_t *out) {
    for (int i = 0; i < N; i++) {
        float v = x[i] * 32767.0f;
        v = v > 32767.0f ? 32767.0f : v;
        v = v > -32768.0f ? v : -32768.0f;    /* NaN becomes -32768 */
        out[i] = (int16_t)(int32_t)v;
    }
}
INTERNAL void histogram(const float *x, int32_t *count) {
    for (int i = 0; i < N; i++) {
        float m = x[i] < 0 ? -x[i] : x[i];
        int32_t bin = m < 1.0f ? (int32_t)(m * 8.0f) : 7;
        count[bin & 7]++;
    }
}
INTERNAL void stats(const int16_t *x, Stats *s) {
    int32_t sum = 0, lo = 32767, hi = -32768;
    for (int i = 0; i < N; i++) {
        sum += x[i];
        lo = x[i] < lo ? x[i] : lo;
        hi = x[i] > hi ? x[i] : hi;
    }
    s->sum = sum; s->lo = lo; s->hi = hi;
}
INTERNAL uint32_t finish(const uint32_t *w, uint32_t n, uint32_t seed) {
    uint32_t h = seed, x = 0;
    for (uint32_t i = 0; i < n; i++) { h += w[i] ^ (w[i] >> 15); x ^= w[i] * 0x9E3779B1u; }
    return h ^ (x << 7 | x >> 25);
}

/* pcm: N int16 in, N int16 out; side: N floats; s: result. */
API uint32_t mx_frame(int16_t *pcm, const float *side, Stats *s, uint32_t frame, float gain, int32_t level) {
    float x[N], peak = 0.0f, energy = 0.0f;
    for (int i = 0; i < 8; i++) s->count[i] = 0;
    load_samples(pcm, x);
    mix_gain(x, side, gain, envelope(frame, level, 0.05f));
    for (int i = 0; i < N; i++) {
        float m = x[i] < 0 ? -x[i] : x[i];
        if (m > peak) peak = m;
        energy += x[i] * x[i];
    }
    histogram(x, s->count);
    store_samples(x, pcm);
    stats(pcm, s);
    s->peak = peak; s->energy = energy;
    s->mean = (float)s->sum / (float)N;
    s->hash = finish((const uint32_t *)pcm, N / 2, frame);
    return s->hash + (uint32_t)s->count[7];
}

/* Scalar conversions of every common width. Out-of-range inputs are excluded by the caller (C leaves them undefined). */
API float mx_from_int(int32_t a, uint32_t b, int64_t c, uint8_t d, int16_t e) {
    return (float)a * 0.5f + (float)b + (float)c * 0.25f - (float)d / (float)e;
}
API int64_t mx_to_int(float a, float b, float c) {
    int32_t i = (int32_t)a; uint32_t u = (uint32_t)b; int64_t l = (int64_t)c;
    return (int64_t)i * 3 + (int64_t)u + (l ^ i);
}

/* Integer arrays: arithmetic, comparison, selection, shifts, widening, byte tables. */
API void mx_ints(int32_t *a, const int32_t *b, uint8_t *c, uint32_t shift) {
    for (int i = 0; i < 16; i++) a[i] = (a[i] > b[i] ? a[i] - b[i] : b[i] + 7) ^ (int32_t)((uint32_t)b[i] >> 3);
    for (int i = 0; i < 16; i++) a[i] = (int32_t)(((uint32_t)a[i] << (shift & 15)) + (uint32_t)(a[i] >> 9) + c[i]);
    for (int i = 0; i < 16; i++) c[i] = (uint8_t)(c[k_perm[i]] + (uint8_t)a[i]);
}

/* Small structs, the source of insertps/extractps/movlps/unpcklpd and friends. */
typedef struct { float x, y, z; } Vec3;
API void mx_cross(const Vec3 *a, const Vec3 *b, Vec3 *out, float scale) {
    Vec3 r = {a->y * b->z - a->z * b->y, a->z * b->x - a->x * b->z, a->x * b->y - a->y * b->x};
    float d = r.x * r.x + r.y * r.y + r.z * r.z;
    float k = d > 0.0f ? scale / __builtin_sqrtf(d) : 0.0f;
    out->x = r.x * k; out->y = r.y * k; out->z = r.z * k;
}
API void mx_convert_arrays(const int32_t *in, float *mid, int32_t *out, float scale) {
    for (int i = 0; i < 16; i++) mid[i] = (float)in[i] * scale;
    for (int i = 0; i < 16; i++) out[i] = (int32_t)(mid[i] * 0.5f);
}
API void mx_matmul(const float *a, const float *b, float *out) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            out[r * 4 + c] = a[r * 4] * b[c] + a[r * 4 + 1] * b[4 + c] + a[r * 4 + 2] * b[8 + c] + a[r * 4 + 3] * b[12 + c];
}
