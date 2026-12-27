/* Shared by the offline test programs: inputs, comparison and calls with junk in undefined registers. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H

static uint64_t rng = 0x13198A2E03707344ull;
static uint64_t rnd(void) {
    uint64_t z = (rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static uint32_t bits(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static float from_bits(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
/* 0, denormals, ones, box limits, huge, infinities, quiet NaNs; both signs */
static const uint32_t EDGE[] = {0, 1, 0x007FFFFF, 0x00800000, 0x3F000000, 0x3F7FFFFF, 0x3F800000, 0x40A00000, 0x41200000,
    0x41200001, 0x7F7FFFFF, 0x7F800000, 0x7FC00000, 0x7FC12345};
#define NE (sizeof EDGE / sizeof *EDGE)
static float edge(uint64_t i) { return from_bits(EDGE[i % NE] | (uint32_t)(i / NE % 2) << 31); }
static float tame(void) { return (float)(int32_t)rnd() * (20.0f / 2147483648.0f); }
static float pick(unsigned wild) {
    uint64_t r = rnd();
    if (r % 100 >= wild) return tame();
    uint32_t u = (uint32_t)(r >> 32);
    return r & 128 ? edge(r >> 8) : from_bits((u & 0x7FFFFFFF) > 0x7F800000 ? u | 0x00400000 : u);
}

static unsigned long total, failed, nan_results;
static int same(float a, float b) {
    if (a != a && b != b) { nan_results++; return 1; } /* NaN sign/payload is outside the contract */
    return bits(a) == bits(b);
}
static void expect(int ok, const char *what, unsigned long n) {
    total++;
    if (!ok && failed++ < 10) printf("  FAIL %s, case %lu\n", what, n);
}
/* Everything Win64 leaves undefined starts as junk: unused registers, upper halves, vector lanes above a scalar. */
static IntegratedCall junk(void) {
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();
    c.buffer = 0; c.buffer_size = 0;
    return c;
}
static void set_u32(IntegratedCall *c, int n, uint32_t v) { c->arg[n] = (c->arg[n] & ~0xFFFFFFFFull) | v; }
static void set_f32(IntegratedCall *c, int n, float v) { if (n < 4) c->ymm[n][0] = v; else set_u32(c, n, bits(v)); }
