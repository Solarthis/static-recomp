/* Offline test program: fixture.c compiled for arm64 against its translated Win64 build. State is kept across calls.
 * HAVE_<name> is defined for every export that was translated. Usage: exe x.dll [rounds] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fixture.c"
#include TRANSLATED_H

static uint64_t rng = 0x243F6A8885A308D3ull;
static uint64_t rnd(void) {
    uint64_t z = (rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static unsigned long total, failed;
static void expect(int ok, const char *what, uint64_t x) {
    total++;
    if (!ok && failed++ < 10) printf("  FAIL %s, 0x%llx\n", what, (unsigned long long)x);
}
static IntegratedCall junk(void) {        /* everything Win64 leaves undefined is junk */
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();
    c.buffer = 0; c.buffer_size = 0;
    return c;
}
static uint64_t mix32(uint32_t v) { return rnd() << 32 | v; }
static X64MutInstance in;

static void state(const char *what) {
    for (uint32_t i = 0; i < 10; i++) {
        IntegratedCall c = junk();
        c.arg[0] = mix32(i); ct_ct_state(&in, &c);
        expect(c.rax == ct_state(i), what, i);
    }
}
static uint64_t value(void) {
    static const uint64_t E[] = {0, 1, 2, 63, 64, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, ~0ull, 0xFFFFFFFF, 0x100000000};
    return rnd() & 3 ? rnd() >> (rnd() & 63) : E[rnd() % 10];
}
static void round_trip(uint32_t i) {
    uint64_t a = value(), b = value(), d = value(), e = value(), f = value();
    IntegratedCall c;
#define CALL(fn, A0, ...) do { c = junk(); c.arg[0] = A0; c.arg[1] = a; c.arg[2] = b; c.arg[3] = d; c.arg[4] = e; c.arg[5] = f; \
                               ct_##fn(&in, &c); expect(c.rax == fn(__VA_ARGS__), #fn, i); } while (0)
#ifdef HAVE_ct_constant
    c = junk(); c.arg[0] = a; c.arg[1] = b; ct_ct_constant(&in, &c); expect(c.rax == ct_constant(a, b), "ct_constant", a);
#endif
#ifdef HAVE_ct_loop
    c = junk(); c.arg[0] = a; c.arg[1] = b; ct_ct_loop(&in, &c); expect(c.rax == ct_loop(a, b), "ct_loop", a);
#endif
#ifdef HAVE_ct_choice
    CALL(ct_choice, mix32(i), i, a, b);
#endif
#ifdef HAVE_ct_repeat
    CALL(ct_repeat, mix32(i), i, a);
#endif
#ifdef HAVE_ct_table
    CALL(ct_table, mix32(i), i, a, b);
#endif
#ifdef HAVE_ct_masked
    CALL(ct_masked, d, d, a, b);
#endif
#ifdef HAVE_ct_offset
    CALL(ct_offset, mix32(i), (int32_t)i, a, b);
#endif
#ifdef HAVE_ct_holes
    CALL(ct_holes, mix32(i), i, a, b);
#endif
#ifdef HAVE_ct_six
    CALL(ct_six, mix32(i), i, a, b, d, e, f);
#endif
#ifdef HAVE_ct_methods
    CALL(ct_methods, mix32(i), i, a, b);
#endif
#ifdef HAVE_ct_record
    CALL(ct_record, mix32(i), i, a);
#endif
#ifdef HAVE_ct_branch
    CALL(ct_branch, mix32(i), i, a, b);
#endif
#ifdef HAVE_ct_tree
    uint32_t code = (uint32_t)(rnd() >> (32 + rnd() % 24));
    CALL(ct_tree, mix32(code), code, a);
#endif
#ifdef HAVE_ct_float
    float x = (float)(int32_t)a * 1e-3f, y = rnd() & 7 ? (float)(int32_t)b * 1e-3f : 0.0f, want = ct_float(i, x, y);
    c = junk(); c.arg[0] = mix32(i); c.ymm[1][0] = x; c.ymm[2][0] = y; ct_ct_float(&in, &c);
    expect(!memcmp(&want, &c.ymm0[0], 4), "ct_float", i);
#endif
#ifdef HAVE_ct_buffer
    uint32_t p[12], q[12], at = (uint32_t)(rnd() % 8);           /* the words around the four in use must not change */
    for (int k = 0; k < 12; k++) p[k] = q[k] = (uint32_t)rnd();
    ct_buffer(i, p + at, (uint32_t)a);
    c = junk(); c.buffer = q; c.buffer_size = sizeof q;
    c.arg[0] = mix32(i); c.arg[1] = INTEGRATED_BUFFER + 4 * at; c.arg[2] = mix32((uint32_t)a); ct_ct_buffer(&in, &c);
    expect(!memcmp(p, q, sizeof p), "ct_buffer", i);
#endif
}

int main(int argc, char **argv) {
    static const uint32_t EDGE[] = {0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC, 0xFFFFFFFB, 0x100, 0x10000};
    char err[256] = "";
    int rounds = argc > 2 ? atoi(argv[2]) : 20000;
    if (ct_instance_init_file(&in, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    for (int r = 0; r < rounds; r++) {
        round_trip(rnd() & 7 ? (uint32_t)(rnd() % 12) : rnd() & 1 ? EDGE[rnd() % 9] : (uint32_t)rnd());
        if (r % 16 == 0) state("state");
    }
    state("state at the end");
    for (int i = 0; i < 4; i++) expect(ct_state((uint32_t)i) > (uint64_t)rounds / 8, "every simple callee was used", (uint64_t)i);
    expect(ct_instance_reset(&in) == 0, "reset", 0);
    IntegratedCall c = junk();
    c.arg[0] = 8; ct_ct_state(&in, &c); expect(c.rax == 3, "accumulator after reset", c.rax);
    c = junk(); c.arg[0] = 2; ct_ct_state(&in, &c); expect(c.rax == 0, "counter after reset", c.rax);
    ct_instance_free(&in);
    printf("  %s: %lu/%lu passed\n", argv[0], total - failed, total);
    return failed != 0;
}
