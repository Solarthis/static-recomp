/* Offline test: fixture.c built for arm64 against the program linked from separately translated objects. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fixture.h"
#include TRANSLATED_H
static uint64_t rng = 0x243F6A8885A308D3ull;
static uint64_t rnd(void) { uint64_t z = (rng += 0x9E3779B97F4A7C15ull); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static unsigned long total, failed;
static void expect(int ok, const char *what) { total++; if (!ok && failed++ < 10) printf("  FAIL %s\n", what); }
static X64MutInstance in, other;
static uint8_t buf[1024];
static IntegratedCall call(void) {
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();
    c.buffer = buf; c.buffer_size = sizeof buf;
    return c;
}
#define AT(off) (INTEGRATED_BUFFER + (off))
static void state(void) {
    for (uint32_t i = 0; i < 37; i++) { double d = md_state(i); IntegratedCall c = call(); c.arg[0] = i; tr_md_state(&in, &c); expect(!memcmp(&d, c.ymm0, 8), "state"); }
}
int main(int argc, char **argv) {
    char err[256] = "";
    int rounds = argc > 2 ? atoi(argv[2]) : 10000;
    if (tr_instance_init_file(&in, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    if (argc > 3) {                                      /* a bad pointer must stop in the shared runtime */
        IntegratedCall c = call(); c.arg[0] = strtoull(argv[3], 0, 0); c.arg[1] = 0; c.arg[2] = AT(0); tr_md_tree(&in, &c); return 0;
    }
    IntegratedCall c;
    for (int n = 0; n < rounds; n++) {
        uint64_t x = rnd() >> (rnd() & 63), r;
        uint32_t k = (uint32_t)rnd();
        r = md_mix(x); c = call(); c.arg[0] = x; tr_md_mix(&in, &c); expect(c.rax == r, "md_mix");
        r = md_even(k & 63); c = call(); c.arg[0] = k & 63; tr_md_even(&in, &c); expect((uint32_t)c.rax == r, "md_even");
        r = md_odd(k & 31); c = call(); c.arg[0] = k & 31; tr_md_odd(&in, &c); expect((uint32_t)c.rax == r, "md_odd");
        r = md_table(k % 5, x); c = call(); c.arg[0] = k % 5; c.arg[1] = x; tr_md_table(&in, &c); expect(c.rax == r, "md_table");
        r = md_tail(x, k); c = call(); c.arg[0] = x; c.arg[1] = k; tr_md_tail(&in, &c); expect(c.rax == r, "md_tail");
        c = call(); uint64_t *a = c.arg; r = md_eight(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]); tr_md_eight(&in, &c); expect(c.rax == r, "md_eight");
        float fx = (float)(int32_t)rnd() * 0x1p-28f, f; double y = (double)(int32_t)rnd() * 0x1p-29;
        f = md_curve(fx, y, k); c = call(); c.ymm[0][0] = fx; memcpy(c.ymm[1], &y, 8); c.arg[2] = k; tr_md_curve(&in, &c); expect(!memcmp(&f, c.ymm0, 4), "md_curve");
        static _Alignas(16) uint8_t ref[sizeof buf];
        for (size_t i = 0; i < sizeof buf / 8; i++) { uint64_t v = rnd(); memcpy(buf + 8 * i, &v, 8); }
        for (uint32_t i = 0; i < 16; i++) { Node t = {(uint32_t)rnd(), (uint32_t)rnd() % 18, (uint32_t)rnd() % 18, (float)(int32_t)rnd() * 0x1p-20f}; memcpy(buf + 16 * i, &t, 16); }
        memcpy(ref, buf, sizeof buf);
        y = md_tree((Node *)ref, k & 15, (uint32_t *)(ref + 512));
        c = call(); c.arg[0] = AT(0); c.arg[1] = k & 15; c.arg[2] = AT(512); tr_md_tree(&in, &c);
        expect(!memcmp(&y, c.ymm0, 8), "md_tree"); expect(!memcmp(ref, buf, sizeof buf), "md_tree buffer");
        if (n % 16 == 0) state();
        if (n % 100 == 99) { r = start(); c = call(); tr_start(&in, &c); expect(c.rax == r, "start"); state(); }
    }
    /* instances share code, not data */
    expect(!tr_instance_init_file(&other, argv[1], err, sizeof err), "second instance");
    md_reset(); c = call(); c.arg[0] = 35; tr_md_state(&other, &c); { double d = md_state(35); expect(!memcmp(&d, c.ymm0, 8), "fresh globals"); }
    tr_instance_free(&other); tr_instance_free(&in);
    printf("  %s: %lu/%lu passed\n", argv[0], total - failed, total);
    return failed != 0;
}
