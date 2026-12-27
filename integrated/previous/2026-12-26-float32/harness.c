/* Offline test program: fixture.c compiled for arm64 against its translated Win64 build. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fixture.c"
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

#define MAX_COUNT 24
typedef struct { float shades[MAX_COUNT], p[MAX_COUNT * 8]; } Buffer;

static void call_step(Buffer *b, uint32_t count, float dt, float limit, uint32_t mode, uint32_t *result) {
    IntegratedCall c = junk();
    c.buffer = b; c.buffer_size = sizeof *b;
    c.arg[0] = INTEGRATED_BUFFER + offsetof(Buffer, p);
    c.arg[1] = INTEGRATED_BUFFER;
    set_u32(&c, 2, count); set_f32(&c, 3, dt); set_f32(&c, 4, limit); set_u32(&c, 5, mode);
    translated_fx_step(&c);
    *result = (uint32_t)c.rax;
}

static void test_step(void) {
    for (unsigned long n = 0; n < 20000; n++) {
        static Buffer a, b;
        unsigned wild = n % 4 == 0 ? 30 : n % 4 == 1 ? 3 : 0;
        for (int i = 0; i < MAX_COUNT * 8; i++) a.p[i] = pick(wild);
        for (int i = 0; i < MAX_COUNT; i++) a.shades[i] = tame();
        b = a;
        uint32_t count = (uint32_t)(rnd() % (MAX_COUNT + 1)), mode = (uint32_t)rnd(), h;
        float dt = pick(wild) * 0.05f, limit = pick(wild);
        call_step(&b, count, dt, limit, mode, &h);
        int ok = fx_step(a.p, a.shades, count, dt, limit, mode) == h;
        for (int i = 0; i < MAX_COUNT * 8; i++) ok &= same(a.p[i], b.p[i]);
        for (int i = 0; i < MAX_COUNT; i++) ok &= same(a.shades[i], b.shades[i]);
        expect(ok, "fx_step", n);
    }
}

static void test_scalars(void) {
    for (unsigned long n = 0; n < 200000; n++) {
        unsigned wild = n & 1 ? 40 : 0;
        float a = pick(wild), b = pick(wild), x = pick(wild), y = pick(wild);
        if (n < 4 * NE * NE) { a = edge(n % (2 * NE)); b = edge(n / (2 * NE)); }
        uint32_t i = (uint32_t)rnd(), j = (uint32_t)rnd(), k = (uint32_t)rnd();
        IntegratedCall c = junk();
        set_f32(&c, 0, a); set_f32(&c, 1, b);
        translated_fx_compare(&c);
        expect((int32_t)c.rax == fx_compare(a, b), "fx_compare", n);
        c = junk();
        set_u32(&c, 0, i); set_f32(&c, 1, a); set_u32(&c, 2, j); set_f32(&c, 3, b);
        set_f32(&c, 4, x); set_u32(&c, 5, k); set_f32(&c, 6, y);
        translated_fx_mix(&c);
        expect(same(c.ymm0[0], fx_mix(i, a, j, b, x, k, y)), "fx_mix", n);
        c = junk();
        set_f32(&c, 0, a); set_f32(&c, 1, b); set_f32(&c, 2, x); set_f32(&c, 3, y);
        translated_fx_nonvolatile(&c);
        expect(same(c.ymm0[0], fx_nonvolatile(a, b, x, y)), "fx_nonvolatile", n);
    }
}

static void test_pointers(void) {
    for (unsigned long n = 0; n < 40000; n++) {
        unsigned wild = n & 1 ? 20 : 0;
        float v[64]; _Alignas(16) float in[12] = {0}, want[4];
        for (int i = 0; i < 64; i++) v[i] = pick(wild);
        uint32_t count = (uint32_t)(n % 65);
        IntegratedCall c = junk();
        c.buffer = v; c.buffer_size = sizeof v;
        c.arg[0] = INTEGRATED_BUFFER; set_u32(&c, 1, count);
        translated_fx_fold(&c);
        expect(same(c.ymm0[0], fx_fold(v, count)), "fx_fold", n);
        memcpy(in, v, 32);
        fx_aligned_mul((const v4 *)in, (v4 *)want);
        c = junk();
        c.buffer = in; c.buffer_size = sizeof in;
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32;
        translated_fx_aligned_mul(&c);
        int ok = 1;
        for (int i = 0; i < 4; i++) ok &= same(in[8 + i], want[i]);
        expect(ok, "fx_aligned_mul", n);
#ifdef HAS_VECTORCALL
        c = junk();
        memcpy(c.ymm[0], v, 16); memcpy(c.ymm[1], v + 4, 16); c.ymm[2][0] = v[8];
        translated_fx_lerp__40(&c);
        v4 a, b; memcpy(&a, v, 16); memcpy(&b, v + 4, 16);
        v4 w = fx_lerp(a, b, v[8]);
        for (int i = ok = 1; i < 5; i++) ok &= same(c.ymm0[i - 1], w[i - 1]);
        expect(ok, "fx_lerp", n);
#endif
    }
}

static void fault(int which) {
    float v[8] = {0}; uint32_t h; static Buffer b;
    IntegratedCall c = junk();
    c.buffer = v; c.buffer_size = sizeof v;
    c.arg[0] = c.arg[1] = INTEGRATED_BUFFER;
    switch (which) {
    case 0: c.arg[0] += 4; translated_fx_aligned_mul(&c); break;       /* movaps on a misaligned address */
    case 1: set_u32(&c, 1, 9); c.arg[0] = 0; translated_fx_fold(&c); break;   /* null pointer */
    case 2: call_step(&b, 60, 0.1f, 1, 0, &h); break;                  /* count larger than the caller's buffer */
    case 3: c.arg[1] = 1ull << 40; translated_fx_aligned_mul(&c); break;
    case 4: c.buffer_size = INTEGRATED_BUFFER_SIZE + 1; translated_fx_fold(&c); break;
    }
}
static const char *const FAULTS[] = {"misaligned", "load outside", "outside the caller's buffer", "store outside", "too large"};

static void test_faults(void) {
    for (int i = 0; i < 5; i++) {
        int p[2], st; char msg[512] = {0};
        fflush(stdout);
        if (pipe(p)) _exit(3);
        pid_t pid = fork();
        if (pid == 0) { dup2(p[1], 2); fault(i); _exit(0); }
        close(p[1]);
        for (ssize_t n, len = 0; (n = read(p[0], msg + len, sizeof msg - 1 - (size_t)len)) > 0;) len += n;
        close(p[0]); waitpid(pid, &st, 0);
        expect(!(WIFEXITED(st) && WEXITSTATUS(st) == 0) && strstr(msg, FAULTS[i]), FAULTS[i], (unsigned long)i);
    }
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) { /* one call each, for the ABI-violation tests */
        IntegratedCall c = junk();
        set_f32(&c, 0, 1); set_f32(&c, 1, 2); set_f32(&c, 2, 3); set_f32(&c, 3, 4);
        translated_fx_nonvolatile(&c);
        static Buffer b; uint32_t h;
        call_step(&b, 3, 0.1f, 1, 0, &h);
        return 0;
    }
    test_step(); test_scalars(); test_pointers(); test_faults();
    printf("  %lu/%lu passed (%lu NaN values matched as NaN only)\n", total - failed, total, nan_results);
    return failed != 0;
}
