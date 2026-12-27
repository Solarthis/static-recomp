/* One generated function per opcode form, run on the same inputs in two programs: the original machine code (x86_64 program,
 * under Rosetta) streams its results to the arm64 program, which runs the translated code.
 * registers xmm/ymm0-5 | 192: memory operand | 224: r8 | 232: rax | 240: flags | 256: memory result
 * kind of comparison: 0 every bit; 1 any NaN equals any NaN; 2 estimate, see near() */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { _Alignas(64) uint8_t b[320]; } Block;
#ifdef __x86_64__
typedef __attribute__((ms_abi)) void Fn(void *);
#define X(n, name, kind) extern Fn op_##n;
#include "build/opcodes_all.inc"
#undef X
#define X(n, name, kind) {op_##n, name, n, kind},
#else
#include ARM_H
typedef void Fn(X64MutInstance *, IntegratedCall *);
#define X(n, name, kind) {pr_op_##n, name, n, kind},
#endif
static const struct { Fn *fn; const char *name; int number, kind; } forms[] = {
#include "build/opcodes_all.inc"
};
#define FORMS (sizeof forms / sizeof *forms)

static uint64_t rng;
static uint64_t rnd(void) {
    uint64_t z = (rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static uint32_t f32(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static uint64_t f64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static uint64_t lane(int kind) {
    /* zeros, denormals, halves and other rounding ties, float32 and integer limits with neighbours, infinities, NaNs */
    static const uint64_t D[] = {0, 1, 0x000FFFFFFFFFFFFF, 0x0010000000000000, 0x3FDFFFFFFFFFFFFF, 0x3FE0000000000000, 0x3FF0000000000000,
        0x3FF8000000000000, 0x4004000000000000, 0x3FF0000010000000, 0x3FF0000030000000, 0x3FF0000010000001, 0x369FFFFFFFFFFFFF,
        0x36A0000000000000, 0x36A0000000000001, 0x380FFFFFFFFFFFFF, 0x3810000000000000, 0x47EFFFFFE0000000, 0x47EFFFFFEFFFFFFF, 0x47EFFFFFF0000000,
        0x41DFFFFFFFC00000, 0x41DFFFFFFFDFFFFF, 0x41DFFFFFFFE00000, 0x41E0000000000000, 0x41E0000000100000, 0x41E0000000200000, 0x43DFFFFFFFFFFFFF, 0x43E0000000000000, 0x43E0000000000001,
        0x4330000000000001, 0x4320000000000001, 0x7FEFFFFFFFFFFFFF, 0x7FF0000000000000, 0x7FF8000000000000, 0x7FF8123456789ABC, 0x7FF0000000000001, 0x7FF4000000001234, 0x7FFFFFFFFFFFFFFF};
    static const uint32_t S[] = {0, 1, 0x007FFFFF, 0x00800000, 0x3EFFFFFF, 0x3F000000, 0x3F800000, 0x33000000, 0x33000001, 0x33800000, 0x387FC000, 0x387FE000, 0x38800000, 0x477FE000, 0x477FEFFF, 0x477FF000,
        0x477FF001, 0x4EFFFFFF, 0x4F000000, 0x7E800000, 0x7EFFD000, 0x7F000C00, 0x7F7FFFFF, 0x7F800000, 0x7FC00000, 0x7FC12345, 0x7F812345, 0x7FFFFFFF, 0x3F801000, 0x3F803000};
    uint64_t r = rnd(), s = r << 63;
    switch (kind) {
    case 0: return rnd();
    case 1: return D[(r >> 8) % (sizeof D / 8)] ^ s;
    case 2: return f64((double)(int64_t)rnd() * (r & 2 ? 0x1p-60 : r & 4 ? 0x1p-32 : 0x1p-1)) ^ s;
    case 3: return (uint64_t)(S[(r >> 8) % (sizeof S / 4)] ^ (uint32_t)(r & 1) << 31) << 32 | (S[(r >> 24) % (sizeof S / 4)] ^ (uint32_t)(r >> 1 & 1) << 31);
    case 4: return (uint64_t)f32((float)(int32_t)rnd() * 1e-6f) << 32 | f32((float)(uint32_t)rnd() * 0x1p-20f);
    default: return f64((double)((int64_t)(r >> 8) % 9 - 4) * 0.5);                 /* small values: equal operands, exact ties */
    }
}
static void inputs(Block *k, int form, int n) {
    rng = (uint64_t)form * 1000003u + (uint64_t)n * 7919u;
    int same = (int)(rnd() % 12);
    for (int r = 0; r < 10; r++) {
        int kind = same < 6 ? same : (int)(rnd() % 6);
        for (int i = 0; i < 4; i++) { uint64_t v = lane(kind); memcpy(k->b + r * 32 + i * 8, &v, 8); }
        if (r && rnd() % 8 == 0) memcpy(k->b + r * 32, k->b + 32, 32);
    }
    memset(k->b + 240, 0, 16);
}
#ifndef __x86_64__
static X64MutInstance inst;
static unsigned long extra, extra_bad;
static void also(int ok, const char *what, uint32_t x, uint32_t got, uint32_t want) {
    extra++;
    if (!ok && extra_bad++ < 10) printf("  FAIL %s of %08x: got %08x, expected %08x\n", what, x, got, want);
}
/* both within the documented bound of 1.5 * 2^-12, so within 3 * 2^-12 of each other; special results match exactly */
static int near(uint32_t a, uint32_t b) {
    float x, y;
    memcpy(&x, &a, 4); memcpy(&y, &b, 4);
    if (a == b) return 1;
    if (isnan(x) || isnan(y) || isinf(x) || isinf(y)) return 0;
    if (fabsf(x) < 0x1.01p-126f && fabsf(y) < 0x1.01p-126f) return signbit(x) == signbit(y);  /* CPU-dependent: may be flushed to zero */
    return fabs((double)x - y) <= fabs((double)y) * 3.01 * 0x1p-12;
}
static Block call(const char *name, const Block *in) {
    static IntegratedCall c;
    Block out = *in;
    for (size_t f = 0; f < FORMS; f++)
        if (!strcmp(forms[f].name, name)) {
            memset(&c, 0x5C, sizeof c);
            c.buffer = &out; c.buffer_size = sizeof out; c.arg[0] = INTEGRATED_BUFFER;
            forms[f].fn(&inst, &c);
            return out;
        }
    printf("  no form %s\n", name); exit(2);
}
/* float32 -> float16 from the definition, with exact float64 arithmetic */
static uint32_t half_of(uint32_t u, int mode) {
    float x; memcpy(&x, &u, 4);
    uint32_t s = u >> 31, m = u & 0x7FFFFF;
    if (isnan(x)) return s << 15 | 0x7E00 | m >> 13;
    if (isinf(x)) return s << 15 | 0x7C00;
    double a = fabs((double)x);
    int e = a > 0 ? ilogb(a) : -14, away = (mode == 1 && s) || (mode == 2 && !s);
    if (e < -14) e = -14;
    if (e > 15) return s << 15 | (mode == 0 || away ? 0x7C00 : 0x7BFF);
    double n = ldexp(a, 10 - e);
    n = mode == 0 ? rint(n) : away ? ceil(n) : floor(n);
    return s << 15 | (uint32_t)(((e + 14) << 10) + (int)n);
}
static void definitions(void) {
    static Block in, out;
    for (uint32_t h = 0; h < 65536; h += 8) {                    /* every float16 */
        uint16_t w[8]; float f[8];
        for (uint32_t i = 0; i < 8; i++) w[i] = (uint16_t)(h + i);
        memcpy(in.b + 64, w, 16);
        out = call("vcvtph2ps ymm1, xmm2", &in);
        memcpy(f, out.b + 32, 32);
        for (int i = 0; i < 8; i++) {
            uint32_t e = w[i] >> 10 & 31, m = w[i] & 1023, s = (uint32_t)(w[i] >> 15) << 31;
            uint32_t want = e == 31 ? s | 0x7F800000 | m << 13 | (m ? 0x400000 : 0)
                                    : s | f32((float)ldexp(e ? 1024.0 + m : m, (int)(e ? e : 1) - 25));
            also(f32(f[i]) == want, "float16 to float32", w[i], f32(f[i]), want);
        }
    }
    static const char *N[] = {"vcvtps2ph xmm1, ymm2, 0", "vcvtps2ph xmm1, ymm2, 1", "vcvtps2ph xmm1, ymm2, 2", "vcvtps2ph xmm1, ymm2, 3", "vcvtps2ph xmm1, ymm2, 4"};
    for (uint32_t n = 0; n < 40000; n++) {
        uint32_t u[8]; uint16_t h[8];
        for (uint32_t i = 0; i < 8; i++) {                       /* around every float16 and every midpoint, then random */
            uint32_t base = half_of((uint32_t)rnd(), 0);
            u[i] = n < 20000 ? (0x33000000u + ((n * 8 + i) * 0x1000u)) + (uint32_t)(rnd() % 3) - 1 : i & 1 ? (uint32_t)rnd() : base << 13;
            u[i] ^= (uint32_t)(rnd() & 1) << 31;
        }
        memcpy(in.b + 64, u, 32);
        for (int k = 0; k < 5; k++) {
            out = call(N[k], &in);
            memcpy(h, out.b + 32, 16);
            for (int i = 0; i < 8; i++) also(h[i] == half_of(u[i], k & 3), N[k], u[i], h[i], half_of(u[i], k & 3));
        }
    }
    for (uint32_t n = 0; n < 200000; n++) {                      /* the documented contract of the estimates, not Rosetta's */
        uint32_t u[8], r[8], q[8];
        for (int i = 0; i < 8; i++) u[i] = n < 20000 ? (n * 8 + (uint32_t)i) * 0x6A3Fu : (uint32_t)rnd();
        memcpy(in.b + 64, u, 32);
        out = call("vrcpps ymm1, ymm2", &in); memcpy(r, out.b + 32, 32);
        out = call("vrsqrtps ymm1, ymm2", &in); memcpy(q, out.b + 32, 32);
        for (int i = 0; i < 8; i++) {
            float x, y, z; uint32_t s = u[i] & 0x80000000, quiet = u[i] | 0x400000;
            memcpy(&x, &u[i], 4); memcpy(&y, &r[i], 4); memcpy(&z, &q[i], 4);
            double a = fabs((double)x), bound = 1.5 * 0x1p-12;
            int zero = a < 0x1p-126;
            if (isnan(x)) { also(r[i] == quiet && q[i] == quiet, "estimate", u[i], r[i], quiet); continue; }
            if (zero) { also(r[i] == (s | 0x7F800000) && q[i] == (s | 0x7F800000), "estimate", u[i], r[i], s | 0x7F800000); continue; }
            if (isinf(x) || a >= 0x1.0006p126) also(r[i] == s, "rcp", u[i], r[i], s);
            else if (a > 0x1.ffep125) also(r[i] == s || fabs(y * (double)x - 1) <= bound, "rcp", u[i], r[i], 0);
            else also(fabs(y * (double)x - 1) <= bound, "rcp", u[i], r[i], 0);
            if (s) also(q[i] == 0xFFC00000, "rsqrt", u[i], q[i], 0xFFC00000);
            else if (isinf(x)) also(q[i] == 0, "rsqrt", u[i], q[i], 0);
            else also(fabs(z * sqrt((double)x) - 1) <= bound, "rsqrt", u[i], q[i], 0);
        }
    }
    printf("  float16 and estimates against their definitions: %lu/%lu passed\n", extra - extra_bad, extra);
}
#endif

int main(int argc, char **argv) {
    int cases = argc > 1 ? atoi(argv[1]) : 1000;
    static Block in, out;
#ifdef __x86_64__
    for (size_t f = 0; f < FORMS; f++)
        for (int n = 0; n < cases; n++) {
            inputs(&out, forms[f].number, n);
            forms[f].fn(&out);
            if (fwrite(&out, sizeof out, 1, stdout) != 1) return 1;
        }
    (void)in;
    return fflush(stdout) != 0;
#else
    static Block want;
    static IntegratedCall c;
    unsigned long bad = 0, bad_forms = 0, nans = 0;
    char cmd[64], err[200] = "";
    if (pr_instance_init_file(&inst, "build/opcodes.dll", err, sizeof err)) { puts(err); return 2; }
    snprintf(cmd, sizeof cmd, "./build/opcodes_x86 %d", cases);
    FILE *ref = popen(cmd, "r");
    if (!ref) return 2;
    for (size_t f = 0; f < FORMS; f++) {
        unsigned long wrong = 0;
        for (int n = 0; n < cases; n++) {
            if (fread(&want, sizeof want, 1, ref) != 1) { printf("  reference stopped at %s\n", forms[f].name); return 2; }
            inputs(&in, forms[f].number, n);
            /* vtestpd clears PF and SF (Intel's manual); Rosetta sets PF, as it does for ptest */
            if (!strncmp(forms[f].name, "vtestpd", 7)) want.b[242] = want.b[244] = 0;
            out = in;
            memset(&c, 0x5C, sizeof c);
            c.buffer = &out; c.buffer_size = sizeof out; c.arg[0] = INTEGRATED_BUFFER;
            forms[f].fn(&inst, &c);
            int at = -1;
            for (int i = 0; i < 320 && at < 0; i += 8) {
                uint64_t a, b;
                memcpy(&a, out.b + i, 8); memcpy(&b, want.b + i, 8);
                if (a == b) continue;
                const uint64_t inf = 0x7FF0000000000000;
                if (forms[f].kind == 1 && (a & ~(1ull << 63)) > inf && (b & ~(1ull << 63)) > inf) { nans++; continue; }
                if (forms[f].kind == 2 && near((uint32_t)a, (uint32_t)b) && near((uint32_t)(a >> 32), (uint32_t)(b >> 32))) continue;
                at = i;
            }
            if (at >= 0 && wrong++ == 0 && bad_forms < 25) {
                uint64_t a, b, p, q;
                memcpy(&a, out.b + at, 8); memcpy(&b, want.b + at, 8); memcpy(&p, in.b + 32 + at % 32, 8); memcpy(&q, in.b + 64 + at % 32, 8);
                printf("  FAIL %s, case %d, byte %d: got %016llx, x86 gives %016llx (reg1 %016llx, reg2 %016llx)\n", forms[f].name, n, at,
                       (unsigned long long)a, (unsigned long long)b, (unsigned long long)p, (unsigned long long)q);
            }
        }
        bad += wrong; bad_forms += wrong != 0;
    }
    if (pclose(ref) != 0) { puts("  reference program failed"); return 2; }
    printf("  opcodes: %zu forms x %d inputs, %lu/%lu passed, %lu forms wrong (%lu NaN values matched as NaN only)\n",
           FORMS, cases, FORMS * (unsigned long)cases - bad, FORMS * (unsigned long)cases, bad_forms, nans);
    definitions();
    return bad != 0 || extra_bad != 0;
#endif
}
