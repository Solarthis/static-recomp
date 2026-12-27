/* Offline test: fixture.c built for arm64 against the program translated from the .exe, with imports linked to native code. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fixture.h"
#include TRANSLATED_H
static uint64_t rng = 0x13198A2E03707344ull;
static uint64_t rnd(void) { uint64_t z = (rng += 0x9E3779B97F4A7C15ull); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static unsigned long total, failed;
static void expect(int ok, const char *what) { total++; if (!ok && failed++ < 10) printf("  FAIL %s\n", what); }
static X64MutInstance in, other;
static _Alignas(16) uint8_t buf[1024], ref[1024];
static IntegratedCall call(void) {
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();
    c.buffer = buf; c.buffer_size = sizeof buf;
    return c;
}
#define AT(off) (INTEGRATED_BUFFER + (off))
static void setd(IntegratedCall *c, int n, double v) { memcpy(c->ymm[n], &v, 8); }
/* A NaN made from ordinary numbers must be the x86 one; otherwise every bit must agree. */
static int same(double want, const IntegratedCall *c, int nan_in) {
    uint64_t g; memcpy(&g, c->ymm0, 8);
    return want != want ? (nan_in ? (g << 1) > 0xFFE0000000000000ull : g == 0xFFF8000000000000ull) : !memcmp(&want, &g, 8);
}
static int samef(float want, const IntegratedCall *c, int nan_in) {
    uint32_t g; memcpy(&g, c->ymm0, 4);
    return want != want ? (nan_in ? (g << 1) > 0xFF000000u : g == 0xFFC00000u) : !memcmp(&want, &g, 4);
}
static double value(void) {
    static const double special[] = {0.0, -0.0, 1.0, -1.0, 0.5, -2.5, 2.5, INFINITY, -INFINITY, NAN, 1e308, 5e-324, -4.5, 1e-310, 3.0, 709.9};
    uint64_t r = rnd(), b = rnd();
    double d;
    if (r % 8 == 0) return special[(r >> 8) & 15];
    if (r % 8 == 1) { memcpy(&d, &b, 8); return d != d ? NAN : d; }
    return (double)(int64_t)b * (r & 8 ? 0x1p-62 : 0x1p-57);
}
static void fill(void) { for (size_t i = 0; i < sizeof buf / 8; i++) { uint64_t v = rnd(); memcpy(buf + 8 * i, &v, 8); } memcpy(ref, buf, sizeof buf); }
static void items(void) {
    fill();
    for (int i = 0; i < 12; i++) {
        Item t = {{(double)(int32_t)rnd() * 0x1p-28, (double)(int32_t)rnd() * 0x1p-28, (double)(int32_t)rnd() * 0x1p-28}, 0, (uint32_t)rnd() % 9, (float)(rnd() >> 45) * 0x1p-10f};
        if (rnd() % 8 == 0) t.pos[0] = t.pos[1] = t.pos[2] = 0;
        memcpy(buf + 40 * i, &t, 40);
    }
    memcpy(ref, buf, sizeof buf);
}
static void state(void) {
    for (uint32_t i = 0; i < 51; i++) { IntegratedCall c = call(); c.arg[0] = i; tr_im_state(&in, &c); expect(c.rax == im_state(i), "guest state"); }
    expect(!memcmp(buf, ref, sizeof buf), "buffer");
}
int main(int argc, char **argv) {
    char err[256] = "";
    int rounds = argc > 2 ? atoi(argv[2]) : 5000;
    if (tr_instance_init_file(&in, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    IntegratedCall c;
    if (argc > 6) {                                   /* one import with chosen arguments; "b+123" is an offset in the buffer */
        c = call(); memset(buf, 0x11, sizeof buf);
        for (int i = 0; i < 3; i++) c.arg[i] = argv[4 + i][0] == 'b' ? AT(strtoull(argv[4 + i] + 1, 0, 0)) : strtoull(argv[4 + i], 0, 0);
        setd(&c, 0, 6.0);
        switch (argv[3][0]) {
        case 'c': tr_im_copy(&in, &c); break;
        case 'm': tr_im_move(&in, &c); break;
        case 'f': tr_im_fill(&in, &c); break;
        case 'k': tr_im_compare(&in, &c); break;
        case 'h': tr_im_find(&in, &c); break;
        case 'l': tr_im_length(&in, &c); break;
        case 's': tr_im_split(&in, &c); break;
        }
        printf("returned 0x%llx\n", (unsigned long long)c.rax);
        return 0;
    }
    for (int n = 0; n < rounds; n++) {
        double x = value(), y = value(), r;
        float fx = (float)x, fy = (float)y, f;
        uint32_t k = n % 18, a = (uint32_t)rnd();
        uint64_t u;
        r = im_math1(k, x); c = call(); c.arg[0] = k; setd(&c, 1, x); tr_im_math1(&in, &c); expect(same(r, &c, x != x), "math1");
        f = im_math1f(k, fx); c = call(); c.arg[0] = k; c.ymm[1][0] = fx; tr_im_math1f(&in, &c); expect(samef(f, &c, fx != fx), "math1f");
        k = n % 3;
        r = im_math2(k, x, y); c = call(); c.arg[0] = k; setd(&c, 1, x); setd(&c, 2, y); tr_im_math2(&in, &c); expect(same(r, &c, x != x || y != y), "math2");
        f = im_math2f(k, fx, fy); c = call(); c.arg[0] = k; c.ymm[1][0] = fx; c.ymm[2][0] = fy; tr_im_math2f(&in, &c); expect(samef(f, &c, fx != fx || fy != fy), "math2f");
        double fin = (double)(int64_t)rnd() * 0x1p-50;
        fill(); r = im_parts(fin, (int)(a % 99) - 50, (uint32_t *)(ref + 32));
        c = call(); setd(&c, 0, fin); c.arg[1] = (a % 99) - 50; c.arg[2] = AT(32); tr_im_parts(&in, &c); expect(same(r, &c, 0), "parts"); expect(!memcmp(buf, ref, sizeof buf), "parts buffer");
        double g = (double)(int32_t)rnd() * 0x1p-26, h = (double)(int32_t)rnd() * 0x1p-26;
        fill(); r = im_wave(g, a & 31, (float *)(ref + 16)); c = call(); setd(&c, 0, g); c.arg[1] = a & 31; c.arg[2] = AT(16); tr_im_wave(&in, &c); expect(same(r, &c, 0), "wave"); expect(!memcmp(buf, ref, sizeof buf), "wave buffer");
        r = im_tail(g, h); c = call(); setd(&c, 0, g); setd(&c, 1, h); tr_im_tail(&in, &c); expect(same(r, &c, 0), "tail");
        items(); u = im_norm((Item *)ref, 12); c = call(); c.arg[0] = AT(0); c.arg[1] = 12; tr_im_norm(&in, &c); expect((uint32_t)c.rax == u, "norm"); expect(!memcmp(buf, ref, sizeof buf), "norm buffer");
        u = im_sort((Item *)ref, a % 13); c = call(); c.arg[0] = AT(0); c.arg[1] = a % 13; tr_im_sort(&in, &c); expect((uint32_t)c.rax == u, "sort"); expect(!memcmp(buf, ref, sizeof buf), "sort buffer");
        u = im_history(ref + (a & 15), a >> 8 & 127); c = call(); c.arg[0] = AT(a & 15); c.arg[1] = a >> 8 & 127; tr_im_history(&in, &c); expect(c.rax == u, "history");
        uint32_t len = a >> 16 & 511, ch = a >> 3 & 255;
        u = im_text(ref + 5, len, ch); c = call(); c.arg[0] = AT(5); c.arg[1] = len; c.arg[2] = ch; tr_im_text(&in, &c); expect(c.rax == u, "text"); expect(!memcmp(buf, ref, sizeof buf), "text buffer");
        /* the imports themselves: returned pointers, overlap in both directions, sign of memcmp */
        uint32_t d = a & 127, s = a >> 7 & 127, m = a >> 14 & 255;
        memmove(ref + d, ref + s, m); c = call(); c.arg[0] = AT(d); c.arg[1] = AT(s); c.arg[2] = m; tr_im_move(&in, &c); expect(c.rax == AT(d) && !memcmp(buf, ref, sizeof buf), "memmove");
        memcpy(ref + 512 + d, ref + s, m); c = call(); c.arg[0] = AT(512 + d); c.arg[1] = AT(s); c.arg[2] = m; tr_im_copy(&in, &c); expect(c.rax == AT(512 + d) && !memcmp(buf, ref, sizeof buf), "memcpy");
        ref[512 + d + m / 2] ^= (uint8_t)(a >> 24) & 0x81; memcpy(buf, ref, sizeof buf);
        int q = memcmp(ref + 512 + d, ref + s, m); c = call(); c.arg[0] = AT(512 + d); c.arg[1] = AT(s); c.arg[2] = m; tr_im_compare(&in, &c); expect((q > 0) - (q < 0) == ((int32_t)c.rax > 0) - ((int32_t)c.rax < 0), "memcmp");
        memset(ref + d, (int)a, m); c = call(); c.arg[0] = AT(d); c.arg[1] = a; c.arg[2] = m; tr_im_fill(&in, &c); expect(c.rax == AT(d) && !memcmp(buf, ref, sizeof buf), "memset");
        const uint8_t *z = memchr(ref + s, (int)ch, m); c = call(); c.arg[0] = AT(s); c.arg[1] = ch | (rnd() << 8); c.arg[2] = m; tr_im_find(&in, &c); expect(c.rax == (z ? AT((uint64_t)(z - ref)) : 0), "memchr");
        ref[1023] = buf[1023] = 0; c = call(); c.arg[0] = AT(s); tr_im_length(&in, &c); expect(c.rax == strlen((char *)ref + s), "strlen");
        if (n % 16 == 0) state();
        if (n % 100 == 99) { u = start(); c = call(); tr_start(&in, &c); expect(c.rax == u, "start"); state(); }
        if (n % 1000 == 500) { im_reset(); c = call(); tr_im_reset(&in, &c); state(); }
    }
    /* instances share code, not data */
    im_reset(); c = call(); tr_im_reset(&in, &c); state();
    expect(!tr_instance_init_file(&other, argv[1], err, sizeof err), "second instance");
    c = call(); c.arg[0] = 41; tr_im_state(&other, &c); expect(!memcmp(&c.rax, "original", 8), "fresh globals");
    c = call(); c.arg[0] = 41; tr_im_state(&in, &c); expect(c.rax == 0, "separate globals");
    tr_instance_free(&other); tr_instance_free(&in);
    printf("  %s: %lu/%lu passed\n", argv[0], total - failed, total);
    return failed != 0;
}
