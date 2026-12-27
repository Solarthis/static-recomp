/* Original fixture for modules.py: functions that depend on each other through calls, globals, the stack and caller buffers. */
#include "fixture.h"
#define INTERNAL __attribute__((noinline)) static
static uint64_t g_seed = 0x1234567;
static uint32_t g_log[32], g_events;
static double g_sum, g_scale = 1.5;
static const uint32_t k_step[8] = {1, 3, 7, 13, 29, 53, 97, 193};
static const double k_poly[4] = {0.5, -0.25, 0.125, 1.75};
typedef struct { double total, low, high; uint32_t count, *order; } Stats;

INTERNAL void log_event(uint32_t kind, uint32_t v) { g_log[g_events++ & 31] ^= v * k_step[kind & 7] + kind; }
API uint64_t md_mix(uint64_t x) {
    g_seed = g_seed * 6364136223846793005u + (x | 1);
    log_event((uint32_t)x, (uint32_t)(g_seed >> 40));
    return (g_seed ^ x) >> 7;
}
/* two functions that call each other */
API uint32_t md_even(uint32_t n) { if (!n) { log_event(1, g_events); return 1; } return md_odd(n - 1) + (n & 2); }
API uint32_t md_odd(uint32_t n) { if (!n) { g_sum += 0.5; return 0; } return md_even(n - 1) ^ (n & 5); }
/* the callee writes a structure on the caller's stack */
INTERNAL void add_stat(Stats *s, double v, uint32_t key) {
    s->total += v * g_scale;
    if (v < s->low) s->low = v;
    if (v > s->high) s->high = v;
    s->order[s->count++] = key;
}
INTERNAL void visit(Node *t, uint32_t i, Stats *s, uint32_t depth) {
    if (i >= 16 || depth > 6) return;
    visit(t, t[i].left, s, depth + 1);
    if (s->count < 40) add_stat(s, t[i].weight, t[i].key);
    t[i].key += depth;
    visit(t, t[i].right, s, depth + 1);
}
API double md_tree(Node *t, uint32_t root, uint32_t *order) {
    Stats s = {0, 1e9, -1e9, 0, order};
    visit(t, root, &s, 0);
    g_sum = g_sum * 0.5 + s.total;
    return s.count ? s.total + s.high - s.low : -1.0;
}
/* float32 and float64 arguments and results; values live across calls */
INTERNAL double poly(double x) { double r = 0; for (int i = 0; i < 4; i++) r = r * x + k_poly[i]; return r; }
INTERNAL float soften(float a, float b, double w) { return a * (float)w + b * (1.0f - (float)w); }
API float md_curve(float x, double y, uint32_t n) {
    float r = x;
    double w = 0.25;
    for (uint32_t i = 0; i < (n & 7); i++) { double p = poly(y); r = soften(r, (float)p, w); y = y * 0.5 + p * 0.125; w += 0.0625; }
    g_scale = g_scale * 0.875 + 0.125 * (double)(n & 3);
    return r;
}
/* constant function table: the callees are proven and become link requirements */
INTERNAL uint64_t t_not(uint64_t x) { return ~x; }
INTERNAL uint64_t t_log(uint64_t x) { log_event(5, (uint32_t)x); return x + g_events; }
static uint64_t (*const k_table[4])(uint64_t) = {t_not, md_mix, t_log, t_not};
API uint64_t md_table(uint32_t i, uint64_t x) { return i < 4 ? k_table[i](x) * 3 : x; }
API uint64_t md_tail(uint64_t x, uint32_t k) { g_events += k & 1; return k & 2 ? md_mix(x + k) : md_table(k & 3, x); }
API uint64_t md_eight(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) {
    return a + 3 * b + 5 * c + 7 * d + (e ^ f) * 11 + (g - h) * 13;
}
API uint64_t md_nine(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) {
    return md_eight(b, c, d, e, f, g, h, i) ^ a * 17;
}
API double md_state(uint32_t i) {
    return i < 32 ? g_log[i] : i == 32 ? g_events : i == 33 ? g_sum : i == 34 ? g_scale : i == 35 ? (double)(g_seed >> 11) : (double)(uint32_t)g_seed;
}
API void md_reset(void) { g_seed = 0x1234567; g_events = 0; g_sum = 0; g_scale = 1.5; for (int i = 0; i < 32; i++) g_log[i] = 0; }
API uint64_t start(void) {
    Node t[16];
    uint32_t order[40];
    uint64_t r = 1;
    md_reset();
    for (uint32_t i = 0; i < 16; i++) t[i] = (Node){i * 7, 2 * i + 1, 2 * i + 2, (float)i * 0.75f - 3.0f};
    for (uint32_t i = 0; i < 12; i++) {
        r = md_mix(r);               /* one call per statement: the order of the effects is fixed */
        r += md_even(i);
        r += md_table(i & 7, r) * 5;
        r ^= md_tail(r, i);
        r ^= (uint64_t)(int64_t)(md_tree(t, i & 1, order) * 256.0);
        r += order[i & 3];
        r += (uint64_t)(int64_t)(md_curve((float)i, 0.5 + i * 0.0625, i) * 65536.0f);
        r = md_nine(r, i, 2, 3, r >> 9, 5, 6, i * i, 8);
    }
    return r ^ (uint64_t)(int64_t)(g_sum * 1024.0);
}
#ifdef _WIN32
INTERNAL uint32_t cpu_level(void) { uint32_t a = 0, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return a; }
#else
INTERNAL uint32_t cpu_level(void) { return 0; }
#endif
API uint64_t md_query(uint32_t mode, uint64_t x) { return mode ? cpu_level() + md_mix(x) : md_mix(x) + 1; }
