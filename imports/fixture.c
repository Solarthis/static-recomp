/* Original fixture for imports.py: ordinary C that uses the standard library through DLL imports. */
#include "fixture.h"
typedef unsigned long long size;
#define D1(X) X(sqrt) X(sin) X(cos) X(tan) X(asin) X(acos) X(atan) X(exp) X(log) X(log10) X(sinh) X(cosh) X(tanh) X(floor) X(ceil) X(round) X(trunc) X(fabs)
#define F1(X) X(sqrtf) X(sinf) X(cosf) X(tanf) X(asinf) X(acosf) X(atanf) X(expf) X(logf) X(log10f) X(sinhf) X(coshf) X(tanhf) X(floorf) X(ceilf) X(roundf) X(truncf)
#ifdef DIRECT
#define LIB __declspec(dllimport)
#else
#define LIB extern
#endif
#define DECL(n) LIB double n(double);
D1(DECL)
#undef DECL
#define DECL(n) LIB float n(float);
F1(DECL)
LIB double pow(double, double); LIB double atan2(double, double); LIB double fmod(double, double);
LIB float powf(float, float); LIB float atan2f(float, float); LIB float fmodf(float, float);
LIB double frexp(double, int *); LIB double ldexp(double, int); LIB double modf(double, double *); LIB float modff(float, float *);
/* `size` is unsigned long on arm64 macOS and unsigned long long on Windows: same width */
LIB void *memcpy(void *, const void *, __SIZE_TYPE__); LIB void *memmove(void *, const void *, __SIZE_TYPE__);
LIB void *memset(void *, int, __SIZE_TYPE__); LIB int memcmp(const void *, const void *, __SIZE_TYPE__);
LIB void *memchr(const void *, int, __SIZE_TYPE__); LIB __SIZE_TYPE__ strlen(const char *);
LIB int toupper(int);

#define COUNT(n) +1
enum { N_D1 = 0 D1(COUNT), N_F1 = 0 F1(COUNT) };
static uint32_t g_calls, g_events;
static double g_last = 1.0, g_peak;
static uint8_t g_history[333], g_old[333];                    /* not a multiple of 8 */
static char g_name[40] = "original fixture";
static const char *const k_dummy = 0;
static const uint8_t k_pattern[24] = {1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 7, 6, 5, 4, 3, 2, 1, 0, 99, 98, 97};

#define CASE(n) case __COUNTER__ - BASE: r = n(x); break;
API double im_math1(uint32_t f, double x) {
    double r = x;
    enum { BASE = __COUNTER__ + 1 };
    switch (f) { D1(CASE) }
    g_calls++;
    return r;
}
#undef CASE
#define CASE(n) case __COUNTER__ - BASEF: r = n(x); break;
API float im_math1f(uint32_t f, float x) {
    float r = x;
    enum { BASEF = __COUNTER__ + 1 };
    switch (f) { F1(CASE) }
    g_calls++;
    return r;
}
API double im_math2(uint32_t f, double x, double y) { g_calls += 2; return f == 0 ? pow(x, y) : f == 1 ? atan2(x, y) : fmod(x, y); }
API float im_math2f(uint32_t f, float x, float y) { g_calls += 2; return f == 0 ? powf(x, y) : f == 1 ? atan2f(x, y) : fmodf(x, y); }
API double im_parts(double x, int n, uint32_t *bits) {
    int e = 77;
    double whole = -1;
    float whole_f = -1;
    double m = frexp(x, &e), rest = modf(x, &whole);
    float rest_f = modff((float)x, &whole_f);
    memcpy(bits, &whole_f, 4);
    memcpy(bits + 1, &rest_f, 4);
    bits[2] = (uint32_t)e;
    g_last = whole;
    return ldexp(m, e) == x ? ldexp(m, n) + rest : -1.0;
}
/* values stay in nonvolatile xmm registers across the calls */
API double im_wave(double phase, uint32_t n, float *out) {
    double energy = 0, step = 0.1 + fabs(sin(phase)) * 0.05, a = fmod(phase, 6.283185307179586);
    for (uint32_t i = 0; i < n; i++) {
        double s = sin(a), c = cos(a * 0.5), v = s * c + exp(-0.1 * (double)i);
        out[i] = (float)v + sqrtf((float)(v * v) + 1.0f);
        energy += v * v;
        a = fmod(a + step, 6.283185307179586);
    }
    if (energy > g_peak) g_peak = energy;
    g_last = atan2(energy, step);
    return sqrt(energy);
}
API uint32_t im_norm(Item *v, uint32_t n) {
    uint32_t bad = 0;
    for (uint32_t i = 0; i < n; i++) {
        double *p = v[i].pos, len = sqrt(p[0] * p[0] + p[1] * p[1] + p[2] * p[2]);
        if (len < 1e-3) { memset(p, 0, sizeof v[i].pos); bad++; continue; }
        for (int k = 0; k < 3; k++) p[k] /= len;
        v[i].len = len;
        v[i].w = powf(fabs(p[0]) > 0.5 ? 1.5f : v[i].w, 0.75f);
    }
    g_events += bad;
    return bad;
}
API uint64_t im_history(const uint8_t *p, uint32_t n) {
    uint8_t local[64];
    if (n > 64) n = 64;
    memset(local, 0xEE, sizeof local);
    memcpy(local, p, n);
    memcpy(g_old, g_history, sizeof g_history);
    memmove(g_history + n, g_history, sizeof g_history - n);   /* overlaps, towards higher addresses */
    memcpy(g_history, local, n);
    if (n & 1) memmove(g_history + 100, g_history + 103, 200);  /* overlaps, towards lower addresses */
    if (n & 2) memcpy(g_history + 7, k_pattern, sizeof k_pattern);
    if (n & 4) memset(g_history + 61, (int)n * 131, 67);
    int c = memcmp(g_old, g_history, sizeof g_history), d = memcmp(local, p, n);
    g_events += c < 0 ? 1u : c > 0 ? 2u : 0u;
    return ((uint64_t)g_history[332] << 8) + local[63] + (d ? 1000000u : 0u) + (uint64_t)(c < 0) * 7;
}
API uint32_t im_sort(Item *v, uint32_t n) {
    uint32_t moves = 0;
    for (uint32_t i = 1; i < n; i++) {
        Item t;
        uint32_t k = i;
        memcpy(&t, v + i, sizeof t);
        while (k && v[k - 1].id > t.id) k--;
        if (k == i) continue;
        memmove(v + k + 1, v + k, (i - k) * sizeof t);
        memcpy(v + k, &t, sizeof t);
        moves += i - k;
    }
    return moves;
}
API uint64_t im_text(uint8_t *p, uint32_t n, uint32_t c) {
    size len = strlen(g_name), r = len;
    const uint8_t *at = memchr(p, (int)c, n);
    if (at) {
        size o = (size)(at - p);
        memmove(p, at, n - o);
        r += o << 8;
    }
    g_name[(c + n) % 38] = (char)(c | 1);
    if (n % 11 == 0) g_name[n % 23] = 0;
    return r ^ (uint64_t)strlen(g_name) << 32;
}
API double im_tail(double x, double y) { g_calls++; return x < y ? atan2(y, x) : sqrt(x - y); }
API uint64_t im_state(uint32_t i) {
    uint64_t v = 0;
    if (i < 41) memcpy(&v, g_history + i * 8, 8);
    else if (i < 46) memcpy(&v, g_name + (i - 41) * 8, 8);
    else if (i == 46) v = (uint64_t)g_calls << 32 | g_events;
    else if (i == 47) memcpy(&v, &g_last, 8);
    else if (i == 48) memcpy(&v, &g_peak, 8);
    else if (i == 49) memcpy(&v, g_history + 325, 8);
    return v;
}
API void im_reset(void) {
    memset(g_history, 0, sizeof g_history); memset(g_old, 0, sizeof g_old); memset(g_name, 0, sizeof g_name);
    g_calls = g_events = 0; g_last = 1.0; g_peak = 0;
}
API uint64_t start(void) {
    float out[16];
    Item v[4];
    uint32_t bits[4] = {0, 0, 0, 0};
    memset(v, 0, sizeof v);
    for (uint32_t i = 0; i < 4; i++) { v[i].pos[i % 3] = 1.0 + g_last; v[i].pos[1] += 0.25; v[i].id = 9 - i * 2; v[i].w = 0.5f; }
    double e = im_wave(g_last, 16, out);
    uint64_t h = im_norm(v, 4);
    h = h * 31 + im_sort(v, 4);
    h = h * 31 + im_history((const uint8_t *)out, 61);
    e += im_parts(e, 3, bits);
    e += im_tail(e, 2.0);
    h = h * 31 + im_text(g_history, 99, 5);
    uint64_t b;
    memcpy(&b, &e, 8);
    for (int i = 0; i < 4; i++) h = h * 31 + bits[i] + v[i].id;
    return h ^ b ^ (uint64_t)(k_dummy != 0);
}
API void *im_copy(void *d, const void *s, uint64_t n) { return memcpy(d, s, n); }
API void *im_move(void *d, const void *s, uint64_t n) { return memmove(d, s, n); }
API void *im_fill(void *d, int v, uint64_t n) { return memset(d, v, n); }
API int im_compare(const void *a, const void *b, uint64_t n) { return memcmp(a, b, n); }
API const void *im_find(const void *p, int v, uint64_t n) { return memchr(p, v, n); }
API uint64_t im_length(const char *s) { return strlen(s); }
API double im_split(double x, int *e) { return frexp(x, e); }
API int im_unknown(int c) { return toupper(c); }
API uint64_t im_unknown_mixed(uint8_t *p, uint32_t n) { for (uint32_t i = 0; i < n; i++) p[i] = (uint8_t)toupper(p[i]); return strlen((char *)p); }
