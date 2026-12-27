/* Offline test program: fixture.c compiled for arm64 against its translated Win64 build. Usage: exe x.dll [rounds] */
#include <math.h>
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
static void expect(int ok, const char *what, double got, double want) {
    total++;
    if (!ok && failed++ < 10) printf("  FAIL %s: got %.17g, expected %.17g\n", what, got, want);
}
static int same(double a, double b) { return !memcmp(&a, &b, 8) || (isnan(a) && isnan(b)); }     /* arm64 makes other NaN bits */
static int samef(float a, float b) { return !memcmp(&a, &b, 4) || (isnan(a) && isnan(b)); }
static X64MutInstance in;
static uint8_t buf[2048];
static IntegratedCall call(void) {
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();                                       /* undefined upper parts are junk */
    c.buffer = buf; c.buffer_size = sizeof buf;
    return c;
}
#define AT(off) (INTEGRATED_BUFFER + (off))
static void arg(IntegratedCall *c, int n, double d) { memcpy(c->ymm[n], &d, 8); }
static double ret(const IntegratedCall *c) { double d; memcpy(&d, c->ymm0, 8); return d; }
static double wide(void) {
    static const double E[] = {0.0, -0.0, 0.5, 1.5, 2.5, -2.5, 0x1p-1074, 0x1p-1022, 0x1.fffffffffffffp1023, INFINITY, -INFINITY, NAN, 2147483647.5,
                               -2147483648.5, 0x1p63, -0x1p63, 0x1.000001p0, 0x1.000003p0, 0x1.fffffefffffffp127, 0x1.ffffffp127, 1e-46, 0x1.8p-149};
    uint64_t r = rnd();
    double d;
    if (r % 4 == 0) return E[(r >> 8) % (sizeof E / sizeof *E)];
    if (r % 4 == 1) { r = rnd(); memcpy(&d, &r, 8); return isnan(d) ? NAN : d; }   /* clang's own arm64 code for px_convert
        differs from the C source for signalling NaNs (fmaxnm); test_opcodes.py covers those */
    return (double)(int64_t)rnd() * (r & 8 ? 0x1p-60 : 0x1p-30);
}
static float narrow(void) { return (float)(int32_t)rnd() * (rnd() & 1 ? 1e-6f : 0x1p-24f); }

int main(int argc, char **argv) {
    char err[256] = "";
    int rounds = argc > 2 ? atoi(argv[2]) : 20000;
    if (pr_instance_init_file(&in, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    for (int n = 0; n < rounds; n++) {
        IntegratedCall c;
        double x = wide(), want;
        uint32_t u = (uint32_t)rnd();
        /* state is carried from call to call; now and then it is disturbed */
        if (n % 64 == 63) {
            uint32_t i = u % 25; double v = n % 128 == 63 ? narrow() : 0.001;
            px_set(i, v); c = call(); c.arg[0] = i; arg(&c, 1, v); pr_px_set(&in, &c);
        }
        float dt = 0x1p-10f * (float)(1 + u % 9);
        want = px_step(dt, u); c = call(); c.ymm[0][0] = dt; c.arg[1] = rnd() << 32 | u; pr_px_step(&in, &c);
        expect(same(ret(&c), want), "px_step", ret(&c), want);
        want = px_energy(); c = call(); pr_px_energy(&in, &c); expect(same(ret(&c), want), "px_energy", ret(&c), want);
        if (n % 8 == 0)
            for (uint32_t i = 0; i < 31; i++) {
                want = px_state(i); c = call(); c.arg[0] = i; pr_px_state(&in, &c); expect(same(ret(&c), want), "px_state", ret(&c), want);
            }
        double y = u & 7 ? narrow() : x;
        want = px_solve(u % 4, y, u >> 8); c = call(); c.arg[0] = rnd() << 32 | u % 4; arg(&c, 1, y); c.arg[2] = u >> 8; pr_px_solve(&in, &c);
        expect(same(ret(&c), want), "px_solve", ret(&c), want);
        for (uint32_t op = 0; op < 11; op++) {
            int64_t i = (int64_t)(rnd() >> (rnd() & 63)) * (rnd() & 1 ? 1 : -1), r = px_convert(op, x, i);
            c = call(); c.arg[0] = rnd() << 32 | op; arg(&c, 1, x); c.arg[2] = (uint64_t)i; pr_px_convert(&in, &c);
            double a, b; memcpy(&a, &c.rax, 8); memcpy(&b, &r, 8);
            expect((int64_t)c.rax == r || (op >= 2 && op < 10 && same(a, b)), "px_convert", a, b);
        }
        /* buffers: input, output and the bytes between them */
        uint32_t cnt = u % 60, off = 256 + 4 * (u >> 8 & 3);
        for (size_t i = 0; i < sizeof buf / 4; i++) { float f = narrow(); memcpy(buf + 4 * i, &f, 4); }
        static _Alignas(16) uint8_t ref[2048];
        memcpy(ref, buf, sizeof buf);
        px_stats((float *)ref, cnt, (float *)(ref + off)); c = call(); c.arg[0] = AT(0); c.arg[1] = cnt; c.arg[2] = AT(off); pr_px_stats(&in, &c);
        expect(!memcmp(ref, buf, sizeof buf) && (uint32_t)c.rax == cnt, "px_stats", cnt, cnt);
        for (int i = 0; i < 12; i++) { double d = narrow(); memcpy(buf + 8 * i, &d, 8); memcpy(ref + 8 * i, &d, 8); }
        cnt = u % 20;
        px_transform((double *)ref, (float *)(ref + 96), (double *)(ref + 512), cnt);
        c = call(); c.arg[0] = AT(0); c.arg[1] = AT(96); c.arg[2] = AT(512); c.arg[3] = cnt; pr_px_transform(&in, &c);
        expect(!memcmp(ref, buf, sizeof buf), "px_transform", cnt, cnt);
        for (int i = 0; i < 40; i++) { int32_t v = (int32_t)rnd() >> (rnd() & 31); memcpy(buf + 4 * i, &v, 4); memcpy(ref + 4 * i, &v, 4); }
        cnt = u % 40;
        px_ints((int32_t *)ref, (double *)(ref + 256), (float *)(ref + 600), (int32_t *)(ref + 800), cnt);
        c = call(); c.arg[0] = AT(0); c.arg[1] = AT(256); c.arg[2] = AT(600); c.arg[3] = AT(800); c.arg[4] = cnt; pr_px_ints(&in, &c);
        expect(!memcmp(ref, buf, sizeof buf), "px_ints", cnt, cnt);
#ifdef WITH_HALF
        for (int i = 0; i < 8; i++) {
            float f = rnd() & 3 ? narrow() : (float)wide();
            if (isnan(f)) f = 1.0f;
            memcpy(buf + 4 * i, &f, 4); memcpy(ref + 4 * i, &f, 4);
        }
        px_pack((float *)ref, (uint16_t *)(ref + 64)); c = call(); c.arg[0] = AT(0); c.arg[1] = AT(64); pr_px_pack(&in, &c);
        expect(!memcmp(ref, buf, sizeof buf), "px_pack", 0, 0);
        px_unpack((uint16_t *)(ref + 64), (float *)(ref + 128)); c = call(); c.arg[0] = AT(64); c.arg[1] = AT(128); pr_px_unpack(&in, &c);
        expect(!memcmp(ref, buf, sizeof buf), "px_unpack", 0, 0);
#endif
        /* estimates: against exact values, with the documented bound; the refined result is good to a few float32 steps */
        float p[4], q[6]; double l = 0;
        for (int i = 0; i < 4; i++) { p[i] = narrow() + 0x1p-20f; l += (double)p[i] * p[i]; }
        p[0] = fabsf(p[0]) + 0x1p-20f; l = 0;
        for (int i = 0; i < 4; i++) l += (double)p[i] * p[i];
        memcpy(buf, p, 16); c = call(); c.arg[0] = AT(0); c.arg[1] = AT(16); pr_px_unit(&in, &c); memcpy(q, buf + 16, 24);
        for (int i = 0; i < 4; i++) expect(fabs(q[i] - p[i] / sqrt(l)) <= 6e-7, "px_unit", q[i], p[i] / sqrt(l));
        expect(fabs((double)q[4] * p[0] - 1) <= 1.5 * 0x1p-12, "reciprocal estimate", q[4], 1.0 / p[0]);
        expect(fabs(q[5] * sqrt((double)p[0]) - 1) <= 1.5 * 0x1p-12, "root estimate", q[5], 1.0 / sqrt((double)p[0]));
        (void)samef;
    }
    expect(px_state(25) > rounds, "steps were made", px_state(25), rounds);
    IntegratedCall c = call();
    expect(pr_instance_reset(&in) == 0, "reset", 0, 0);
    c.arg[0] = 6; pr_px_state(&in, &c); expect(ret(&c) == 10.0, "float64 global after reset", ret(&c), 10);
    c = call(); c.arg[0] = 24; pr_px_state(&in, &c); expect(ret(&c) == 0.0, "time after reset", ret(&c), 0);
    pr_instance_free(&in);
    printf("  %s: %lu/%lu passed\n", argv[0], total - failed, total);
    return failed != 0;
}
