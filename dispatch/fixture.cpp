// Original fixture for dispatch.py: a small scene with virtual methods, listeners and user-supplied callbacks.
// Built as a Win64 .exe with its own entry point, no runtime library and no imports, and for arm64 as the reference.
#include "fixture.h"
#define INTERNAL __attribute__((noinline)) static
#ifdef _WIN32
#define METHOD __declspec(dllexport)        // exported so that rules can name the methods
#else
#define METHOD
#endif
using size_type = decltype(sizeof 0);
inline void *operator new(size_type, void *p) noexcept { return p; }

static double g_blend = 0.25, g_total;
static uint32_t g_events, g_count;
static Callback g_slots[4];

// ---- virtual methods; which one runs depends on objects made at run time
struct Shape {
    double size, speed, pos;
    uint32_t hits;
    Shape(double s, double v) : size(s), speed(v), pos(0), hits(0) {}
    METHOD virtual double area() const { return size * size; }
    METHOD virtual void move(double dt) { pos += speed * dt; }
    METHOD virtual uint32_t touch(uint32_t x) { hits += x; return hits; }
};
struct Disc : Shape {
    explicit Disc(double s) : Shape(s, 1.5) {}
    METHOD double area() const override { return 3.141592653589793 * size * size; }
    METHOD uint32_t touch(uint32_t x) override { hits = hits * 31 + x; return hits ^ 0x55; }
};
struct Spring : Shape {
    float k;
    explicit Spring(double s) : Shape(s, 0.5), k(4.0f) {}
    METHOD double area() const override { return size * (1.0 + pos * pos); }
    METHOD void move(double dt) override { speed -= k * pos * dt; pos += speed * dt; if (pos > size) { pos = size; speed = -speed; } }
};
struct Swarm : Spring {                     // its methods call other virtual methods
    explicit Swarm(double s) : Spring(s * 0.5) {}
    METHOD void move(double dt) override { for (int i = 0; i < 3; i++) Spring::move(dt / 3); touch(1); }
    METHOD uint32_t touch(uint32_t x) override { g_events++; return Shape::touch(x + 2); }
};
alignas(16) static unsigned char g_room[8][64];
static Shape *g_shapes[8];

API uint32_t dp_spawn(uint32_t kind, double size) {
    if (g_count >= 8) return ~0u;
    void *at = g_room[g_count];
    Shape *s;
    switch (kind & 3) {
    case 0: s = new (at) Shape(size, 1.0); break;
    case 1: s = new (at) Disc(size); break;
    case 2: s = new (at) Spring(size); break;
    default: s = new (at) Swarm(size); break;
    }
    g_shapes[g_count] = s;
    return g_count++;
}
API double dp_step(double dt) {
    double sum = 0;
    for (uint32_t i = 0; i < g_count; i++) {
        g_shapes[i]->move(dt);
        sum += g_shapes[i]->area();
        g_total += g_shapes[i]->touch(i) & 7;
    }
    return sum;
}
API double dp_object(uint32_t i, uint32_t what) {
    if (i >= g_count) return -1;
    Shape *s = g_shapes[i];
    return what == 0 ? s->area() : what == 1 ? s->pos : what == 2 ? s->speed : s->hits;
}

// ---- callbacks chosen by the caller
API double cb_add(double a, double b) { return a + b; }
API double cb_mul(double a, double b) { return a * b; }
API double cb_blend(double a, double b) { g_blend = g_blend * 0.5 + 0.125; g_events++; return a + (b - a) * g_blend; }
API double cb_other(double a, double b) { return a - b; }
API double cb_nested(double a, double b) { return g_slots[0] && g_slots[0] != cb_nested ? g_slots[0](a, b) + 1 : a; }
API int32_t cmp_up(const uint32_t *a, const uint32_t *b) { return *a < *b ? -1 : *a > *b; }
API int32_t cmp_down(const uint32_t *a, const uint32_t *b) { return *a > *b ? -1 : *a < *b; }
API int32_t cmp_low_byte(const uint32_t *a, const uint32_t *b) { return (int32_t)(*a & 255) - (int32_t)(*b & 255); }

API double dp_apply(Callback f, double a, double b) { double r = f(a, b); g_events++; return r * 0.5 + g_blend; }
API uint32_t dp_register(uint32_t slot, Callback f) { if (slot > 3) return 0; g_slots[slot] = f; return slot + 1; }
API double dp_fire(uint32_t slot, double x) {
    if (slot > 3 || !g_slots[slot]) return x;
    double r = g_slots[slot](x, g_total);
    g_total = g_total * 0.75 + r * 0.001;
    return r;
}
API double dp_notify(Listener *l, uint32_t n, double x) {
    for (uint32_t i = 0; i < n; i++) { x = l[i].fn(x, l[i].weight); l[i].uses++; l[i].tag ^= g_events; }
    return x;
}
API void dp_sort(uint32_t *v, uint32_t n, Compare c) {              // stable insertion sort; the comparator reads the buffer
    for (uint32_t i = 1; i < n; i++)
        for (uint32_t j = i; j && c(&v[j - 1], &v[j]) > 0; j--) { uint32_t t = v[j]; v[j] = v[j - 1]; v[j - 1] = t; }
}

// ---- provable: the program checks the pointer, or passes only its own functions and tables to internal functions
API double st_checked(Callback f, double a, double b) { return f == cb_add || f == cb_mul ? f(a, b) + 1 : 0.0; }
INTERNAL double f_max(double a, double b) { return a < b ? b : a; }
INTERNAL double f_sum(double a, double b) { g_events++; return a + b; }
INTERNAL double f_rss(double a, double b) { return __builtin_sqrt(a * a + b * b); }
INTERNAL double fold(Callback f, const double *v, uint32_t n) {
    double r = 0;
    for (uint32_t i = 0; i < n; i++) r = f(r, v[i]);
    return r;
}
API double st_fold(uint32_t kind, const double *v, uint32_t n) {
    return kind == 0 ? fold(f_max, v, n) : kind == 1 ? fold(f_sum, v, n) : fold(f_rss, v, n) + 1;
}
struct Methods { double (*open)(double, double); double (*close)(double, double); double scale; };
static const Methods k_plain = {f_sum, f_max, 2.0}, k_round = {f_rss, f_sum, 0.5};
INTERNAL double drive(const Methods *m, double a) { double r = m->open(a, m->scale); return m->close(r, 1.0) * m->scale; }
INTERNAL double drive_twice(const Methods *m, double a) { return drive(m, a) + drive(m, a + 1); }
API double st_methods(uint32_t kind, double a) { return kind & 1 ? drive_twice(&k_plain, a) : drive(&k_round, a) - 1; }

API void st_reset(void) {
    g_blend = 0.25; g_total = 0; g_events = g_count = 0;
    for (int i = 0; i < 4; i++) g_slots[i] = nullptr;
}
API double st_state(uint32_t i) { return i == 0 ? g_blend : i == 1 ? g_total : i == 2 ? g_events : g_count; }
// a proven table call and a user callback in one function
static const Callback k_steps[3] = {f_max, f_sum, f_rss};
API double dp_mixed(uint32_t i, Callback f, double x) { return i < 3 ? f(k_steps[i](x, 2.0), x) : -x; }

API uint32_t start(void) {
    static const Callback k_user[4] = {cb_add, cb_mul, cb_blend, cb_nested};
    double sum = 0;
    uint32_t seed = 7, v[12];
    st_reset();
    for (uint32_t i = 0; i < 8; i++) dp_spawn(i * 5 >> 1, 1.0 + i * 0.25);
    for (uint32_t i = 0; i < 24; i++) {
        seed = seed * 1103515245u + 12345u;
        dp_register(i & 3, k_user[seed >> 16 & 3]);
        sum += dp_step(0.0625) + dp_fire(seed >> 20 & 3, sum * 0.01);
        sum = dp_apply(k_user[seed >> 24 & 3], sum, 0.5) + dp_object(seed >> 28 & 7, i & 3);
        if (sum > 1e6) sum *= 1e-3;
        v[i % 12] = seed;
    }
    dp_sort(v, 12, seed & 1 ? cmp_up : cmp_low_byte);
    for (uint32_t i = 0; i < 12; i++) sum += (v[i] & 1023) * (i + 1);
    return (uint32_t)(int64_t)(sum * 4096.0) ^ g_events << 20;
}
