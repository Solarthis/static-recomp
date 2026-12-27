/* Offline test program: mixed.c compiled for arm64 against its translated Win64 build. */
#include "mixed.c"
#include "testlib.h"

static int same_all(const float *a, const float *b, int n) {
    int ok = 1;
    for (int i = 0; i < n; i++) ok &= same(a[i], b[i]);
    return ok;
}
/* Integers of every magnitude, and the ones that round when converted to float. */
static int32_t any_int(void) {
    static const int32_t e[] = {0, 1, -1, INT32_MAX, INT32_MIN, 16777216, 16777217, 16777219, -16777217, 2147483583, 255, -32768};
    uint64_t r = rnd();
    return r % 4 == 0 ? e[(r >> 8) % (sizeof e / sizeof *e)] : (int32_t)(uint32_t)(r >> 32) >> (r >> 3) % 32;
}
#define P(field) (INTEGRATED_BUFFER + offsetof(__typeof__(b), field))

static void test_frame(unsigned long n) {
    struct { float side[N]; Stats s; int16_t pcm[N]; } a, b;
    unsigned wild = n % 4 == 0 ? 20 : 0;
    memset(&a, 0x5A, sizeof a);
    for (int i = 0; i < N; i++) { a.pcm[i] = (int16_t)any_int(); a.side[i] = pick(wild); }
    b = a;
    uint32_t frame = (uint32_t)rnd(); float gain = pick(wild) * 0.1f; int32_t level = any_int() >> (n % 3 * 10);
    IntegratedCall c = junk();
    c.buffer = &b; c.buffer_size = sizeof b;
    c.arg[0] = P(pcm); c.arg[1] = P(side); c.arg[2] = P(s);
    set_u32(&c, 3, frame); set_f32(&c, 4, gain); set_u32(&c, 5, (uint32_t)level);
    translated_mx_frame(&c);
    int ok = mx_frame(a.pcm, a.side, &a.s, frame, gain, level) == (uint32_t)c.rax;
    ok &= !memcmp(a.pcm, b.pcm, sizeof a.pcm) && !memcmp(a.s.count, b.s.count, sizeof a.s.count);
    ok &= a.s.sum == b.s.sum && a.s.lo == b.s.lo && a.s.hi == b.s.hi && a.s.hash == b.s.hash;
    ok &= same(a.s.peak, b.s.peak) && same(a.s.mean, b.s.mean) && same(a.s.energy, b.s.energy);
    expect(ok, "mx_frame", n);
}
static float in_range(float limit) { /* convertible values: large, small, fractional */
    static const float s[] = {1.0f, 0.001f, 1e-6f, 1e-9f};
    return (float)(int32_t)rnd() * (1.0f / 2147483648.0f) * limit * s[rnd() % 4];
}
static void test_scalars(unsigned long n) {
    int32_t a = any_int(); uint32_t b = (uint32_t)any_int(); int64_t d = (int64_t)rnd() >> rnd() % 64;
    uint8_t e = (uint8_t)rnd(); int16_t f = (int16_t)any_int();
    IntegratedCall c = junk();
    set_u32(&c, 0, (uint32_t)a); set_u32(&c, 1, b); c.arg[2] = (uint64_t)d;
    c.arg[3] = (c.arg[3] & ~0xFFull) | e; c.arg[4] = (c.arg[4] & ~0xFFFFull) | (uint16_t)f;
    translated_mx_from_int(&c);
    expect(same(c.ymm0[0], mx_from_int(a, b, d, e, f)), "mx_from_int", n);
    float x = in_range(2147483000.0f), y = in_range(4294960000.0f), z = in_range(9.22e18f);
    if (y < 0) y = -y;
    c = junk();
    set_f32(&c, 0, x); set_f32(&c, 1, y); set_f32(&c, 2, z);
    translated_mx_to_int(&c);
    expect((int64_t)c.rax == mx_to_int(x, y, z), "mx_to_int", n);
}
static void test_arrays(unsigned long n) {
    {
        struct { int32_t a[16], b[16]; uint8_t c[16]; } a, b;
        for (int i = 0; i < 16; i++) { a.a[i] = any_int() >> 1; a.b[i] = any_int() >> 1; a.c[i] = (uint8_t)rnd(); }
        b = a;
        IntegratedCall c = junk();
        c.buffer = &b; c.buffer_size = sizeof b;
        c.arg[0] = P(a); c.arg[1] = P(b); c.arg[2] = P(c); set_u32(&c, 3, (uint32_t)n);
        translated_mx_ints(&c); mx_ints(a.a, a.b, a.c, (uint32_t)n);
        expect(!memcmp(&a, &b, sizeof a), "mx_ints", n);
    }
    {
        struct { int32_t in[16]; float mid[16]; int32_t out[16]; } a, b;
        memset(&a, 0, sizeof a);
        for (int i = 0; i < 16; i++) a.in[i] = any_int();
        b = a;
        float scale = in_range(1.9f);
        IntegratedCall c = junk();
        c.buffer = &b; c.buffer_size = sizeof b;
        c.arg[0] = P(in); c.arg[1] = P(mid); c.arg[2] = P(out); set_f32(&c, 3, scale);
        translated_mx_convert_arrays(&c); mx_convert_arrays(a.in, a.mid, a.out, scale);
        expect(!memcmp(&a, &b, sizeof a), "mx_convert_arrays", n);
    }
    unsigned wild = n & 1 ? 10 : 0;
    {
        struct { float a[16], b[16], out[16]; } a, b;
        for (int i = 0; i < 16; i++) { a.a[i] = pick(wild); a.b[i] = pick(wild); a.out[i] = 0; }
        b = a;
        IntegratedCall c = junk();
        c.buffer = &b; c.buffer_size = sizeof b;
        c.arg[0] = P(a); c.arg[1] = P(b); c.arg[2] = P(out);
        translated_mx_matmul(&c); mx_matmul(a.a, a.b, a.out);
        expect(same_all(a.out, b.out, 16), "mx_matmul", n);
    }
    {
        struct { Vec3 a, b, out; } a, b;
        float v[7];
        for (int i = 0; i < 7; i++) v[i] = pick(wild);
        a.a = (Vec3){v[0], v[1], v[2]}; a.b = (Vec3){v[3], v[4], v[5]}; a.out = (Vec3){0, 0, 0};
        b = a;
        IntegratedCall c = junk();
        c.buffer = &b; c.buffer_size = sizeof b;
        c.arg[0] = P(a); c.arg[1] = P(b); c.arg[2] = P(out); set_f32(&c, 3, v[6]);
        translated_mx_cross(&c); mx_cross(&a.a, &a.b, &a.out, v[6]);
        expect(same_all(&a.out.x, &b.out.x, 3), "mx_cross", n);
    }
}

int main(void) {
    for (unsigned long n = 0; n < 50000; n++) { test_frame(n); test_scalars(n); test_arrays(n); }
    printf("  %lu/%lu passed (%lu NaN values matched as NaN only)\n", total - failed, total, nan_results);
    return failed != 0;
}
