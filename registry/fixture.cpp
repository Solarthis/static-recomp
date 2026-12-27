// Original fixture for registry.py: an event list, sorting and a polymorphic scene, with callbacks chosen at run time.
#include "fixture.h"
#define INTERNAL __attribute__((noinline)) static
using size_type = decltype(sizeof 0);
extern "C" {
void *malloc(size_type); void *calloc(size_type, size_type); void free(void *);
void *memcpy(void *, const void *, size_type); void *memmove(void *, const void *, size_type);
double sin(double); double cos(double); double sqrt(double); double floor(double); double fabs(double);
}
#if defined(__AVX2__)
#include <immintrin.h>
#endif
static uint32_t g_live;
void *operator new(size_type n) { g_live++; return malloc(n); }
void operator delete(void *p) noexcept { if (p) g_live--; free(p); }
void operator delete(void *p, size_type) noexcept { if (p) g_live--; free(p); }

// ---- events
struct Subscriber { Handler fn; Subscriber *next; double gain, sum; uint32_t id, hits; };
static Subscriber *g_first;
static uint32_t g_next_id = 1, g_depth, g_log;

INTERNAL uint32_t on_sum(void *self, uint32_t event, double amount) { Subscriber *s = (Subscriber *)self; s->sum += s->gain * amount; return event + ++s->hits; }
INTERNAL uint32_t on_peak(void *self, uint32_t event, double amount) { Subscriber *s = (Subscriber *)self; if (amount > s->sum) { s->sum = amount; s->hits++; } return s->hits ^ event; }
INTERNAL uint32_t on_wave(void *self, uint32_t event, double amount) { Subscriber *s = (Subscriber *)self; s->sum = sin(s->sum + amount) * s->gain; return s->hits += event & 3; }
INTERNAL uint32_t on_once(void *self, uint32_t event, double) {       // replaces its own callback
    Subscriber *s = (Subscriber *)self;
    s->fn = on_sum;
    return event * 3 + s->id;
}
API uint32_t cb_count(void *self, uint32_t event, double) { Subscriber *s = (Subscriber *)self; g_log = g_log * 31 + event; return ++s->hits; }
API uint32_t cb_nested(void *self, uint32_t event, double amount) {
    Subscriber *s = (Subscriber *)self;
    s->hits++;
    return g_depth < 3 ? rg_publish(event + 1, amount * 0.5) : event;
}
API uint32_t rg_subscribe_with(Handler f, double gain) {
    Subscriber *s = new Subscriber;
    s->fn = f; s->gain = gain; s->sum = 0; s->hits = 0; s->id = g_next_id++; s->next = g_first;
    g_first = s;
    return s->id;
}
API uint32_t rg_subscribe(uint32_t kind, double gain) {
    Handler f = on_sum;
    if (kind == 1) f = on_peak; else if (kind == 2) f = on_wave; else if (kind == 3) f = on_once;
    return rg_subscribe_with(f, gain);
}
API uint32_t rg_unsubscribe(uint32_t id) {
    for (Subscriber **p = &g_first; *p; p = &(*p)->next)
        if ((*p)->id == id) { Subscriber *s = *p; *p = s->next; delete s; return 1; }
    return 0;
}
API uint32_t rg_publish(uint32_t event, double amount) {
    uint32_t r = 0;
    g_depth++;
    for (Subscriber *s = g_first; s; s = s->next) r = r * 17 + s->fn(s, event, amount);
    g_depth--;
    return r + g_log;
}
API double rg_subscriber(uint32_t id) { for (Subscriber *s = g_first; s; s = s->next) if (s->id == id) return s->sum + s->hits; return -1; }

// ---- sorting
INTERNAL int32_t by_key(const Row *a, const Row *b) { return a->key < b->key ? -1 : a->key > b->key; }
INTERNAL int32_t by_tag_down(const Row *a, const Row *b) { return a->tag > b->tag ? -1 : a->tag < b->tag ? 1 : by_key(a, b); }
API int32_t cmp_weight(const Row *a, const Row *b) { return a->weight < b->weight ? -1 : a->weight > b->weight ? 1 : by_key(a, b); }
INTERNAL uint32_t merge_sort(Row *v, Row *room, uint32_t n, Compare c) {
    if (n < 2) return 0;
    uint32_t h = n / 2, calls = merge_sort(v, room, h, c) + merge_sort(v + h, room, n - h, c), i = 0, j = h, k = 0;
    memcpy(room, v, n * sizeof *v);
    while (i < h && j < n) { calls++; v[k++] = c(room + j, room + i) < 0 ? room[j++] : room[i++]; }
    while (i < h) v[k++] = room[i++];
    while (j < n) v[k++] = room[j++];
    return calls;
}
API uint32_t rg_sort_with(Row *v, uint32_t n, Compare c) {
    Row *room = (Row *)malloc(n * sizeof *v + 1);
    uint32_t calls = merge_sort(v, room, n, c);
    free(room);
    return calls;
}
API uint32_t rg_sort(Row *v, uint32_t n, uint32_t order) { return rg_sort_with(v, n, order == 0 ? by_key : order == 1 ? by_tag_down : cmp_weight); }

// ---- virtual methods
struct Shape {
    double size, pos, speed;
    Shape(double s, double v) : size(s), pos(0), speed(v) {}
    virtual ~Shape() { g_log += 1; }
    virtual double area() const { return size * size; }
    virtual void step(double dt) { pos += speed * dt; }
    virtual uint32_t weight(uint32_t a, double b) { return a + (uint32_t)(int32_t)(b + size); }
};
struct Disc : Shape {
    explicit Disc(double s) : Shape(s, 1.5) {}
    double area() const override { return 3.141592653589793 * size * size; }
};
struct Spring : Shape {
    double k;
    explicit Spring(double s) : Shape(s, 0.5), k(4) {}
    double area() const override { return sqrt(fabs(size * pos)) + cos(pos); }
    void step(double dt) override { speed -= k * pos * dt; Shape::step(dt); if (pos > size) { pos = size; speed = -speed; } }
};
struct Group : Shape {                      // owns other objects and calls their methods
    Shape *part[3];
    explicit Group(double s) : Shape(s, 0.1) { part[0] = new Disc(s * 0.5); part[1] = new Spring(s); part[2] = new Shape(1, s); }
    ~Group() override { for (Shape *p : part) delete p; g_log += 10; }
    double area() const override { double a = 0; for (const Shape *p : part) a += p->area(); return a; }
    void step(double dt) override { for (Shape *p : part) p->step(dt * 0.5); }
    uint32_t weight(uint32_t a, double b) override { for (Shape *p : part) a = p->weight(a, b) * 3; return a; }
};
static Shape *g_scene[16];
API uint32_t rg_spawn(uint32_t kind, double size) {
    for (uint32_t i = 0; i < 16; i++) {
        if (g_scene[i]) continue;
        switch (kind & 3) {
        case 0: g_scene[i] = new Shape(size, 1); break;
        case 1: g_scene[i] = new Disc(size); break;
        case 2: g_scene[i] = new Spring(size); break;
        default: g_scene[i] = new Group(size); break;
        }
        return i;
    }
    return ~0u;
}
API uint32_t rg_remove(uint32_t i) { Shape *s = g_scene[i & 15]; g_scene[i & 15] = nullptr; delete s; return g_log; }
API double rg_update(double dt) {
    double sum = 0;
    for (Shape *s : g_scene) if (s) { s->step(dt); sum += s->area() * 0.5 + s->pos; }
    return sum;
}
API double rg_measure(uint32_t i, uint32_t what) {                       // the first arm is a tail call through the method table
    Shape *s = g_scene[i & 15];
    if (!s) return -1;
    if (what == 0) return s->area();
    return (double)s->weight(what, s->pos) + s->size;
}

// ---- pointers in writable data, library functions
API double un_half(double x) { return x * 0.5; }
INTERNAL double un_square(double x) { return x * x; }
INTERNAL double un_shift(double x) { return x + g_live; }
INTERNAL double un_twice(double x) { return rg_filter(x) + rg_filter(x + 1); }
static Unary g_table[4] = {un_half, un_square, un_shift, un_twice};
static Unary g_filter = un_square;
static const Unary k_library[4] = {sin, cos, sqrt, floor};
API uint32_t rg_select(uint32_t slot, uint32_t f) {
    static const Unary choice[5] = {un_half, un_square, un_shift, fabs, floor};
    if (slot < 4) g_table[slot] = choice[f % 5]; else g_filter = choice[f % 5];
    return slot;
}
API double rg_apply(uint32_t slot, double x) { return g_table[slot & 3](x); }
API double rg_filter(double x) { return g_filter(x) * 0.5; }
INTERNAL double iterate(Unary f, double x, uint32_t n) { double s = 0; for (uint32_t i = 0; i < n; i++) s += f(x + i); return s; }
API double rg_library(uint32_t f, double x, uint32_t n) { return iterate(f < 4 ? k_library[f] : f == 4 ? fabs : un_square, x, n); }
typedef double (*Seven)(double, double, double, uint64_t, double, double, double *);
INTERNAL double seven_sum(double a, double b, double c, uint64_t d, double e, double f, double *out) { *out = a - f; return a + 2 * b + 3 * c + (double)d + 5 * e + 6 * f; }
INTERNAL double seven_mix(double a, double b, double c, uint64_t d, double e, double f, double *out) { *out = b * e; return a * b - c * (double)d + e * f; }
static Seven g_seven[2] = {seven_sum, seven_mix};
API double rg_seven(uint32_t f, const double *v) { double extra = 0, r = g_seven[f & 1](v[0], v[1], v[2], f, v[3], v[4], &extra); return r + extra; }

// ---- vector kernels chosen at run time, on heap memory
typedef float (*Kernel)(const float *, uint32_t);
INTERNAL float kernel_plain(const float *v, uint32_t n) { float s = 0; for (uint32_t i = 0; i < n; i++) s += (float)(int32_t)v[i]; return s; }
INTERNAL float kernel_masked(const float *v, uint32_t n) {
#if defined(__AVX2__)
    __m256 sum = _mm256_setzero_ps();
    const __m256i index = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
    for (uint32_t i = 0; i < n; i += 8)
        sum = _mm256_add_ps(sum, _mm256_maskload_ps(v + i, _mm256_cmpgt_epi32(_mm256_set1_epi32((int)(n - i)), index)));
    float t[8];
    _mm256_storeu_ps(t, sum);
#else
    float t[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (uint32_t i = 0; i < n; i++) t[i & 7] += v[i];
#endif
    float s = 0;
    for (float x : t) s = s * 0.5f + x;
    return s;
}
static Kernel g_kernel[2] = {kernel_plain, kernel_masked};
API double rg_kernel(uint32_t f, const float *v, uint32_t n) {
    float *copy = (float *)calloc(n + 1, sizeof *copy);                  // the masked loads may not pass its end
    memmove(copy, v, n * sizeof *copy);
    double r = g_kernel[f & 1](copy, n);
    free(copy);
    return r;
}
API uint32_t rg_live(void) { return g_live; }
API void rg_clear(void) {
    while (g_first) rg_unsubscribe(g_first->id);
    for (uint32_t i = 0; i < 16; i++) rg_remove(i);
    g_table[0] = un_half; g_table[1] = un_square; g_table[2] = un_shift; g_table[3] = un_twice; g_filter = un_square;
    g_next_id = 1; g_log = 0;
}
API double rg_call(Unary f, double x) { return f(x) + 1; }
API double rg_tail(Unary f, double x) { return f(x * 2); }
INTERNAL double never_taken(double x) { return x * 7 + g_log; }          // called directly only
API uint64_t start(void) {
    Row v[20];
    uint64_t h = 5;
    double d = 0;
    for (uint32_t i = 0; i < 12; i++) { rg_subscribe(i & 3, i * 0.25); rg_spawn(i, 1.0 + i); }
    rg_subscribe_with(cb_nested, 2);
    for (uint32_t i = 0; i < 20; i++) { v[i].key = i * 7919 % 23; v[i].tag = i % 4; v[i].weight = sin(i); }
    for (uint32_t i = 0; i < 9; i++) {
        h = h * 31 + rg_publish(i, i * 0.5) + rg_sort(v, 20, i % 3) * 7 + v[i].key;
        d += rg_update(0.125) + rg_measure(i, i & 1) + rg_apply(i, i) + rg_library(i % 6, i, 4);
    }
    d += never_taken(d);
    h ^= (uint64_t)(int64_t)(d * 1024);
    rg_clear();
    return h + rg_live();
}
