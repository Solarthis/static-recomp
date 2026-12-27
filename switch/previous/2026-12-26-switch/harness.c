/* Offline test program: fixture.c compiled for arm64 against its translated Win64 build. */
#include <math.h>
#include <stddef.h>
#include <stdio.h>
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
    if (!ok && failed++ < 10) printf("  FAIL %s, selector 0x%llx\n", what, (unsigned long long)x);
}
static IntegratedCall junk(void) {    /* everything Win64 leaves undefined, such as the upper half of an int, is junk */
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();
    c.buffer = 0; c.buffer_size = 0;
    return c;
}
static void put32(IntegratedCall *c, int n, uint32_t v) { c->arg[n] = (c->arg[n] & ~0xFFFFFFFFull) | v; }

/* Selectors: a window around every label range, its wrap-arounds in 8, 16 and 32 bits, integer limits, random. */
static const int64_t CENTRE[] = {0, 8, 199, 5000000000, 5000000007, INT32_MIN, INT32_MAX, UINT32_MAX, INT64_MIN, INT64_MAX,
                                 0x100000000, 0x100000003, 256, 65536, -65536, 127, -128, 32767, -32768};
#define NC (int)(sizeof CENTRE / sizeof *CENTRE)
#define WINDOW 230

static void selectors(uint64_t x) {
    IntegratedCall c;
    uint32_t x32 = (uint32_t)x, a = (uint32_t)rnd(), b = (uint32_t)rnd();
    uint64_t w = rnd();
#define CALL32(fn, ...) do { c = junk(); put32(&c, 0, x32); put32(&c, 1, a); put32(&c, 2, b); translated_##fn(&c); \
                                     expect((uint32_t)c.rax == (uint32_t)fn(__VA_ARGS__), #fn, x); } while (0)
    CALL32(sw_dense, x32, a, b);
    CALL32(sw_negative, (int32_t)x32, (int32_t)a, (int32_t)b);
    CALL32(sw_top, x32, a);
    CALL32(sw_lowest, (int32_t)x32, a);
    CALL32(sw_tail, x32, a);
    CALL32(sw_large, x32, a);
    c = junk(); c.arg[0] = (c.arg[0] & ~0xFFFFull) | (x & 0xFFFF); put32(&c, 1, a);
    translated_sw_short(&c); expect((uint32_t)c.rax == sw_short((int16_t)x, a), "sw_short", x);
    c = junk(); c.arg[0] = (c.arg[0] & ~0xFFull) | (x & 0xFF); c.arg[1] = w;
    translated_sw_masked(&c); expect(c.rax == sw_masked((uint8_t)x, w), "sw_masked", x);
    c = junk(); c.arg[0] = x; c.arg[1] = w;
    translated_sw_wide(&c); expect(c.rax == sw_wide((int64_t)x, w), "sw_wide", x);
    for (uint32_t y = 8; y < 18; y++) {
        c = junk(); put32(&c, 0, x32); put32(&c, 1, y); put32(&c, 2, a);
        translated_sw_nested(&c); expect((uint32_t)c.rax == sw_nested(x32, y, a), "sw_nested", x);
    }
    float f = (float)(int32_t)a * 1e-6f, g = (float)(int32_t)b * 1e-6f, want = sw_float(x32, f, g);
    c = junk(); put32(&c, 0, x32); c.ymm[1][0] = f; c.ymm[2][0] = g;
    translated_sw_float(&c);
    expect((isnan(want) && isnan(c.ymm0[0])) || !memcmp(&want, c.ymm0, 4), "sw_float", x);
}
static void programs(unsigned long n) {
    uint8_t code[256];
    uint32_t len = (uint32_t)(rnd() % 257), acc = (uint32_t)rnd();
    for (int i = 0; i < 256; i++) code[i] = (uint8_t)(n % 3 == 0 ? rnd() : rnd() % 14);   /* any byte, or mostly opcodes */
    IntegratedCall c = junk();
    c.buffer = code; c.buffer_size = sizeof code;
    c.arg[0] = INTEGRATED_BUFFER; put32(&c, 1, len); put32(&c, 2, acc);
    translated_sw_interpret(&c);
    expect((uint32_t)c.rax == sw_interpret(code, len, acc), "sw_interpret", n);
    for (int i = 0; i < 256; i++) code[i] = (uint8_t)rnd();
    c = junk();
    c.buffer = code; c.buffer_size = sizeof code;
    c.arg[0] = INTEGRATED_BUFFER; put32(&c, 1, len);
    translated_sw_machine(&c);
    expect((uint32_t)c.rax == sw_machine(code, len), "sw_machine", n);
}
int main(void) {
    for (int i = 0; i < NC; i++)
        for (int64_t d = -WINDOW; d <= WINDOW; d++) selectors((uint64_t)CENTRE[i] + (uint64_t)d);
    for (int i = 0; i < 20000; i++) selectors(rnd() >> rnd() % 64);
    for (unsigned long n = 0; n < 20000; n++) programs(n);
    printf("  %lu/%lu passed\n", total - failed, total);
    return failed != 0;
}
