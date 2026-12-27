/* Offline test: the fixture translated from a Win64 .exe against the same source built for arm64 on ref_win32.c.
 *   app IMAGE [rounds]        everything
 *   app IMAGE bad NAME        one mistake that must stop the program */
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "fixture.h"
#include TRANSLATED_H
#include "float_cases.h"
void ref_reset(void);
u64 ref_live_blocks(void);
#ifdef SCAN
long host_scan(const X64MutInstance *inst);
extern long host_scan_maybe;
#endif
typedef void Entry(X64MutInstance *, IntegratedCall *);
static _Atomic unsigned long total, failed;
#define expect(ok, ...) do { total++; if (!(ok) && failed++ < 15) { printf("  FAIL line %d: ", __LINE__); printf(__VA_ARGS__); putchar('\n'); } } while (0)
static const char *g_image;
static _Thread_local X64MutInstance *in;                 /* the instance that belongs to this thread */
static _Thread_local u64 rng;
static _Thread_local _Alignas(16) uint8_t buf[4096], ref[4096];
static _Thread_local IntegratedCall k;
static u64 rnd(void) { u64 z = (rng += 0x9E3779B97F4A7C15ull); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
#define AT(off) (INTEGRATED_BUFFER + (u64)(off))
static void setup(void) {                                /* junk in every register the callee may not rely on */
    u64 *w = (u64 *)&k;
    for (size_t i = 0; i < sizeof k / 8; i++) w[i] = rnd() | 1ull << 63;
    k.buffer = buf; k.buffer_size = sizeof buf;
}
static u64 call(Entry *f, u64 a, u64 b, u64 c, u64 d) { setup(); k.arg[0] = a; k.arg[1] = b; k.arg[2] = c; k.arg[3] = d; f(in, &k); return k.rax; }
#define WIN(...) WIN_(__VA_ARGS__, 0, 0, 0, 0)
#define WIN_(op, a, b, c, d, ...) call(tr_wi_win, V_##op, (u64)(a), (u64)(b), (u64)(c)) /* see win4 for four arguments */
static u64 win4(u32 op, u64 a, u64 b, u64 c, u64 d) { setup(); k.arg[0] = op; k.arg[1] = a; k.arg[2] = b; k.arg[3] = c; k.arg[4] = d; tr_wi_win(in, &k); return k.rax; }
static u64 peek(u64 p, u32 n) { return call(tr_wi_peek, p, n, 0, 0); }
static void poke(u64 p, u64 v, u32 n) { call(tr_wi_poke, p, v, n, 0); }
static u64 where(u32 n) { return call(tr_wi_where, n, 0, 0, 0); }
static u64 last_error(void) { return WIN(ERR); }
static void scan(const char *what) {
#ifdef SCAN
    const long n = host_scan(in);
    expect(n == 0, "%s: %ld host addresses are visible to the guest", what, n);
#else
    (void)what;
#endif
}
static u64 dbits(double x) { u64 b; memcpy(&b, &x, 8); return b; }
static u32 fbits(float x) { u32 b; memcpy(&b, &x, 4); return b; }
static double dval(u64 b) { double x; memcpy(&x, &b, 8); return x; }
static float fval(u32 b) { float x; memcpy(&x, &b, 4); return x; }

/* ---- math: every result bit, including the sign and payload of NaN ---- */
static double value(void) {
    static const u64 special[] = {0, 1ull << 63, 1, 0x800FFFFFFFFFFFFFull, 0x0010000000000000ull, 0x7FEFFFFFFFFFFFFFull, 0x7FF0000000000000ull, 0xFFF0000000000000ull,
        0x7FF8000000000000ull, 0xFFF8000000000000ull, 0x7FF8000000001234ull, 0xFFFC000000005678ull, 0x7FF0000000000001ull, 0xFFF4000000000042ull,
        0x3FF0000000000000ull, 0xBFF0000000000000ull, 0x3FE0000000000000ull, 0x4004000000000000ull, 0xC00C000000000000ull, 0x41DFFFFFFFC00000ull, 0x41DFFFFFFFE00000ull,
        0x41E0000000000000ull, 0xC1E0000000000000ull, 0xC1E0000000200000ull, 0x43E0000000000000ull, 0xC3E0000000000000ull, 0x43DFFFFFFFFFFFFFull, 0x432FFFFFFFFFFFFFull, 0x3FDFFFFFFFFFFFFFull};
    const u64 r = rnd(), b = rnd();
    if (r % 4 == 0) return dval(special[(r >> 8) % (sizeof special / 8)]);
    if (r % 4 == 1) return dval(b);
    if (r % 4 == 2) return (double)(int64_t)(b >> 40) * 0.5 - 0x1p22;                  /* halfway cases for rounding */
    return (double)(int64_t)b * 0x1p-60;
}
static float valuef(void) {
    static const u32 special[] = {0, 0x80000000u, 1, 0x807FFFFFu, 0x00800000u, 0x7F7FFFFFu, 0x7F800000u, 0xFF800000u, 0x7FC00000u, 0xFFC00000u, 0x7FC01234u, 0x7F800001u, 0xFFA00042u,
        0x3F800000u, 0xBF800000u, 0x3F000000u, 0x40200000u, 0xC0600000u, 0x4F000000u, 0xCF000000u, 0x4EFFFFFFu, 0x5F000000u, 0xDF000000u, 0x4B000001u, 0x3EFFFFFFu};
    const u64 r = rnd();
    if (r % 4 == 0) return fval(special[(r >> 8) % (sizeof special / 4)]);
    if (r % 4 == 1) return fval((u32)(r >> 20));
    return (float)(int32_t)(r >> 32) * (r & 4 ? 0x1p-28f : 0.5f);
}
static void put(int n, double x) { memcpy(k.ymm[n], &x, 8); }
static void putf(int n, float x) { memcpy(k.ymm[n], &x, 4); }
static void same(const char *what, u32 op, u64 want, double x, double y) {
    u64 got; memcpy(&got, k.ymm0, 8);
    expect(got == want, "%s %u(%a [%llx], %a): %016llx, want %016llx", what, op, x, dbits(x), y, got, want);
}
static void samef(const char *what, u32 op, u32 want, float x, float y) {
    u32 got; memcpy(&got, k.ymm0, 4);
    expect(got == want, "%s %u(%a [%x], %a): %08x, want %08x", what, op, (double)x, fbits(x), (double)y, got, want);
}
static void math(int rounds) {
    for (int r = 0; r < rounds; r++) {
        const double x = value(), y = value(), z = value();
        const float a = valuef(), b = valuef(), c = valuef();
        const i32 n = r % 3 ? (i32)(rnd() % 4400) - 2200 : (i32)rnd();
        for (u32 i = 0; i < 11; i++) {
            setup(); k.arg[0] = i; put(1, x); tr_wi_d1(in, &k); same("d1", i, dbits(wi_d1(i, x)), x, 0);
            setup(); k.arg[0] = i; putf(1, a); tr_wi_f1(in, &k); samef("f1", i, fbits(wi_f1(i, a)), a, 0);
        }
        for (u32 i = 0; i < 6; i++) {
            setup(); k.arg[0] = i; put(1, x); put(2, y); tr_wi_d2(in, &k); same("d2", i, dbits(wi_d2(i, x, y)), x, y);
            setup(); k.arg[0] = i; putf(1, a); putf(2, b); tr_wi_f2(in, &k); samef("f2", i, fbits(wi_f2(i, a, b)), a, b);
        }
        setup(); put(0, x); put(1, y); put(2, z); tr_wi_d3(in, &k); same("fma", 0, dbits(wi_d3(x, y, z)), x, y);
        setup(); putf(0, a); putf(1, b); putf(2, c); tr_wi_f3(in, &k); samef("fmaf", 0, fbits(wi_f3(a, b, c)), a, b);
        setup(); put(0, x); k.arg[1] = (u32)n | rnd() << 32; tr_wi_scale(in, &k); same("scalbn", 0, dbits(wi_scale(x, n)), x, n);
        for (u32 i = 0; i < 2; i++) { setup(); k.arg[0] = i; putf(1, a); k.arg[2] = (u32)(n / 8) | rnd() << 32; tr_wi_scalef(in, &k); samef("scalef", i, fbits(wi_scalef(i, a, n / 8)), a, (float)(n / 8)); }
        i32 e = 9, g; memcpy(buf + 64, &e, 4);
        setup(); putf(0, a); k.arg[1] = AT(64); tr_wi_split(in, &k); samef("frexpf", 0, fbits(wi_split(a, &e)), a, 0); memcpy(&g, buf + 64, 4); expect(g == e, "frexpf exponent %d, want %d", g, e);
        for (u32 i = 0; i < 5; i++) {
            u64 want = wi_dk(i, x); setup(); k.arg[0] = i; put(1, x); tr_wi_dk(in, &k); expect(k.rax == want, "dk %u(%a): %llx, want %llx", i, x, k.rax, want);
            want = wi_fk(i, a); setup(); k.arg[0] = i; putf(1, a); tr_wi_fk(in, &k); expect(k.rax == want, "fk %u(%a): %llx, want %llx", i, (double)a, k.rax, want);
        }
    }
    /* fixed values, so that a mistake shared with the reference would show */
    static const struct { u32 op; double x, y; u64 want; } two[] = {
        {0, -0.0, 0.0, 1ull << 63}, {0, 0.0, -0.0, 1ull << 63}, {1, -0.0, 0.0, 0}, {1, 0.0, -0.0, 0}, {0, NAN, 3.0, 0x4008000000000000ull}, {1, 3.0, NAN, 0x4008000000000000ull},
        {2, 1.0, -0.0, 0xBFF0000000000000ull}, {4, -INFINITY, NAN, 0x7FF0000000000000ull}, {4, 3.0, 4.0, 0x4014000000000000ull}, {5, 0.0, -1.0, 0x8000000000000001ull}, {5, 1.0, 2.0, 0x3FF0000000000001ull}};
    for (size_t i = 0; i < sizeof two / sizeof *two; i++) { setup(); k.arg[0] = two[i].op; put(1, two[i].x); put(2, two[i].y); tr_wi_d2(in, &k); same("fixed", two[i].op, two[i].want, two[i].x, two[i].y); }
    static const struct { u32 op; double x; u64 want; } one[] = {
        {1, -1.0, 0xFFF8000000000000ull}, {5, 0.5, 0xFFF8000000000000ull}, {7, 2.0, 0xFFF8000000000000ull}, {4, -2.0, 0xFFF8000000000000ull}, {1, 8.0, 0x4008000000000000ull},
        {8, 2.5, 0x4000000000000000ull}, {8, -0.25, 1ull << 63}, {9, 3.5, 0x4010000000000000ull}, {0, -27.0, 0xC008000000000000ull}, {2, -1074.0, 1}, {4, -1.0, 0xFFF0000000000000ull}};
    for (size_t i = 0; i < sizeof one / sizeof *one; i++) { setup(); k.arg[0] = one[i].op; put(1, one[i].x); tr_wi_d1(in, &k); same("fixed", one[i].op, one[i].want, one[i].x, 0); }
    static const struct { u32 op; double x; u64 want; } whole[] = {
        {0, 2.5, 2}, {0, -1.5, 0xFFFFFFFEu}, {0, 2147483647.4, 0x7FFFFFFF}, {0, 2147483647.5, 0x80000000u}, {0, -2147483648.5, 0x80000000u}, {0, NAN, 0x80000000u}, {1, 3e9, 3000000000ull}, {1, 0x1p63, 1ull << 63},
        {4, NAN, 2}, {4, INFINITY, 1}, {4, -INFINITY, 1}, {4, -0.0, 0}, {4, 1.0, 0xFFFFFFFFu}, {4, 5e-324, 0xFFFFFFFEu}, {2, 1e308, 1}, {2, INFINITY, 0}, {3, NAN, 1}, {3, INFINITY, 0}};
    for (size_t i = 0; i < sizeof whole / sizeof *whole; i++) { setup(); k.arg[0] = whole[i].op; put(1, whole[i].x); tr_wi_dk(in, &k); expect(k.rax == whole[i].want, "fixed dk %u(%a): %llx", whole[i].op, whole[i].x, k.rax); }
    setup(); put(0, INFINITY); put(1, 0.0); put(2, dval(0x7FF8000000000077ull)); tr_wi_d3(in, &k); same("fma: the NaN addend comes back", 0, 0x7FF8000000000077ull, INFINITY, 0);
    setup(); put(0, INFINITY); put(1, 0.0); put(2, 1.0); tr_wi_d3(in, &k); same("fma: a new NaN is negative", 0, 0xFFF8000000000000ull, INFINITY, 0);
    setup(); put(0, 1 + 0x1p-52); put(1, 1 - 0x1p-52); put(2, -1.0); tr_wi_d3(in, &k); same("fma rounds once", 0, dbits(-0x1p-104), 0, 0);
}

/* ---- strings: results, returned positions and the whole buffer ---- */
static u64 place(u64 r, int pointer) { return !pointer ? r : r ? AT(r - (u64)(uintptr_t)ref) : 0; }
static const uint8_t letters[] = "abAB.e z\x80\xC1\xE1[`{@Z";
static void text(u32 at, u32 n) { for (u32 i = 0; i < n; i++) ref[at + i] = letters[rnd() % 16]; ref[at + n] = 0; }
static void compare_buffers(const char *what, u32 op) { expect(!memcmp(buf, ref, sizeof buf), "%s %u: buffer", what, op); }
static void strings(int rounds) {
    for (int r = 0; r < rounds; r++) {
        for (size_t i = 0; i < sizeof ref / 8; i++) { u64 v = rnd() | 0x0101010101010101ull; memcpy(ref + 8 * i, &v, 8); }
        const u32 a = (u32)rnd() % 64, la = (u32)rnd() % 48, b = 1024 + (u32)rnd() % 64, lb = rnd() % 3 ? (u32)rnd() % 4 : (u32)rnd() % 48;
        text(a, la);
        if (rnd() % 3 && la) {                                                         /* something related, perhaps in another case */
            const u32 from = rnd() % 2 ? 0 : (u32)rnd() % la;
            memcpy(ref + b, ref + a + from, la - from + 1);
            if (rnd() % 2) ref[b + rnd() % (la - from)] = 0;
            if (rnd() % 2) ref[b + rnd() % (la - from)] ^= 0x20;
        } else text(b, lb);
        ref[b + 60] = 0;
        for (u32 op = 0; op < S_COUNT; op++) {
            const u64 n = op == S_CHR || op == S_RCHR ? (rnd() << 8 | letters[rnd() % 17]) : rnd() % 9 ? rnd() % 52 : 200;
            uint8_t keep[4096]; memcpy(keep, ref, sizeof keep); memcpy(buf, ref, sizeof buf);
            const int pointer = op == S_CPY || op == S_NCPY || op == S_CAT || op == S_NCAT || op == S_CHR || op == S_RCHR || op == S_STR || op == S_PBRK;
            const u64 want = place(wi_str(op, (char *)ref + a, (char *)ref + b, n), pointer), got = call(tr_wi_str, op, AT(a), AT(b), n);
            expect(got == want, "str %u: %llx, want %llx", op, got, want); compare_buffers("str", op);
            memcpy(ref, keep, sizeof ref);
        }
        /* UTF-16: a few letters, half a surrogate pair and characters whose low byte is zero */
        static const wch wide[] = {'a', 'A', 0x100, 0x4E00, 0xD83D, 0xFFFF, 'b', 0x3000};
        wch *wa = (wch *)(ref + 2 * a), *wb = (wch *)(ref + 2 * b);
        for (u32 i = 0; i < la; i++) wa[i] = wide[rnd() % 8];
        wa[la] = 0;
        const u32 from = la ? (u32)rnd() % la : 0;
        memcpy(wb, wa + from, 2 * (la - from + 1));
        if (la > from) { if (rnd() % 2) wb[rnd() % (la - from)] = 0; if (rnd() % 3 == 0) wb[rnd() % (la - from)] = wide[rnd() % 8]; }
        for (u32 op = 0; op < X_COUNT; op++) {
            u64 n = rnd() % 9 ? rnd() % (la + 3) : 90, second = 2 * b;
            if (op == X_CHR || op == X_RCHR) n = wide[rnd() % 8] * (rnd() % 8 != 0);
            uint8_t keep[4096]; memcpy(keep, ref, sizeof keep); memcpy(buf, ref, sizeof buf);
            const int pointer = op == X_CPY || op == X_NCPY || op == X_CHR || op == X_RCHR || op == X_STR || op >= X_MCPY, fill = op == X_MSET || op == X_MCHR;
            if (op == X_MCMP) second = rnd() % 2 ? second : 2 * a;
            if (op == X_MMOVE) second = 2 * (a + rnd() % 40);                          /* overlaps in either direction */
            const u64 v = wide[rnd() % 8];
            const u64 want = place(wi_wstr(op, wa, fill ? (wch *)(uintptr_t)v : (wch *)(ref + second), n), pointer && op != X_MCMP);
            const u64 got = call(tr_wi_wstr, op, AT(2 * a), fill ? v : AT(second), n);
            expect(got == want, "wstr %u: %llx, want %llx", op, got, want); compare_buffers("wstr", op);
            memcpy(ref, keep, sizeof ref);
        }
    }
}
/* Strings that end exactly with their heap block: one character too many would stop the program. */
static void exact_blocks(void) {
    for (u32 n = 1; n < 40; n++) {
        const u64 a = WIN(MALLOC, n + 1), b = WIN(MALLOC, n + 1), w = WIN(MALLOC, 2 * n), z = WIN(MALLOC, 2 * n);
        for (u32 i = 0; i <= n; i++) poke(a + i, i < n ? 'a' + i % 20 : 0, 1);
        expect(call(tr_wi_str, S_CPY, b, a, 0) == b && !(u32)call(tr_wi_str, S_CMP, a, b, 0) && !(u32)call(tr_wi_str, S_NICMP, a, b, 1000), "copy into an exact block");
        expect(call(tr_wi_str, S_NLEN, a, 0, 1 << 20) == n && call(tr_wi_str, S_STR, a, b, 0) == a && call(tr_wi_str, S_NCPY, b, a, n + 1) == b, "exact block");
        expect(call(tr_wi_str, S_RCHR, a, 0, 0) == a + n && call(tr_wi_str, S_SPN, a, b, 0) == n && !call(tr_wi_str, S_CHR, a, 0, 'z'), "search in an exact block");
        for (u32 i = 0; i < n; i++) poke(w + 2 * i, i + 1 < n ? 0x100 * (i % 9 + 1) : 0, 2);
        expect(call(tr_wi_wstr, X_CPY, z, w, 0) == z && call(tr_wi_wstr, X_LEN, z, 0, 0) == n - 1 && !(u32)call(tr_wi_wstr, X_MCMP, w, z, n) && !call(tr_wi_wstr, X_CHR, z, 0, 7), "exact wide block");
        const u64 d = WIN(STRDUP, a), e = WIN(WCSDUP, w);
        expect(WIN(MSIZE, d) == n + 1 && WIN(MSIZE, e) == 2 * n && !(u32)call(tr_wi_str, S_CMP, a, d, 0) && !(u32)call(tr_wi_wstr, X_CMP, w, e, 0), "duplicates");
        WIN(FREE, a); WIN(FREE, b); WIN(FREE, w); WIN(FREE, z); WIN(FREE, d); WIN(FREE, e);
    }
    expect(!WIN(STRDUP, 0) && !WIN(WCSDUP, 0), "duplicate of null");
    expect(call(tr_wi_str, S_CMP, where(3), where(3), 0) == 0 && call(tr_wi_wstr, X_LEN, where(4), 0, 0) == 9, "read-only strings");
    expect(!tr_instance_heap_blocks(in) && !tr_instance_heap_check(in), "strings leave nothing");
}

/* ---- numbers in text ---- */
static void number(u32 op, int is_float, u64 base) {
    enum { T = 8, E = 4080 };
    const int with_end = rnd() % 4 != 0;
    char *end = (char *)ref + 1; u64 g_end = 0;
    memcpy(buf, ref, sizeof buf);
    const u64 want = is_float ? wi_flt(op, (char *)ref + T, with_end ? &end : 0) : wi_int(op, (char *)ref + T, with_end ? &end : 0, base);
    const u64 got = is_float ? call(tr_wi_flt, op, AT(T), with_end ? AT(E) : 0, 0) : call(tr_wi_int, op, AT(T), with_end ? AT(E) : 0, base);
    const int nan = is_float && (op ? isnan(fval((u32)want)) : isnan(dval(want)));
    const int ok = !nan ? got == want : op ? isnan(fval((u32)got)) && (u32)got >> 31 == (u32)want >> 31 : isnan(dval(got)) && got >> 63 == want >> 63;
    expect(ok, "%s %u(\"%.60s\", %llu): %llx, want %llx", is_float ? "flt" : "int", op, ref + T, base, got, want);
    if (with_end && (is_float || op <= N_TOULL)) { memcpy(&g_end, buf + E, 8); expect(g_end == AT((uint8_t *)end - ref), "%s %u(\"%.60s\", %llu): end %lld, want %td", is_float ? "flt" : "int", op, ref + T, base, (long long)(g_end - AT(T)), end - (char *)ref - T); }
}
static void numbers(int rounds) {
    static const char blank[] = " \t\n\v\f\r", soup[] = "0123456789.eE+-xXpPinfINFaAtTyY 00..99";
    for (int r = 0; r < rounds; r++) {
        char *p = (char *)ref + 8;
        for (u64 n = rnd() % 3; n; n--) *p++ = blank[rnd() % 6];
        if (rnd() % 2) *p++ = "+-"[rnd() % 2];
        static const char *const prefix[] = {"", "", "0", "0x", "0X", "0x0", "0xg"};
        u64 base = (const u64[]){0, 0, 10, 16, 8, 2, 36, 2 + rnd() % 35}[rnd() % 8];
        p = stpcpy(p, prefix[rnd() % 7]);
        for (u64 n = rnd() % 4 ? rnd() % 12 : rnd() % 70; n; n--) { const u32 d = (u32)rnd() % (u32)(base ? base : rnd() % 2 ? 10 : 8); *p++ = (char)(d < 10 ? '0' + d : (rnd() & 1 ? 'a' : 'A') + d - 10); }
        strcpy(p, (const char *[]){"", "z", " 1", "-", ".5", "\x80"}[rnd() % 6]);
        for (u32 op = 0; op < N_COUNT; op++) number(op, 0, op <= N_TOULL ? base : rnd() % 5 ? rnd() : 1ull << 63 | 1u << 31);
        p = (char *)ref + 8;
        const u64 bits = rnd();
        switch (rnd() % 6) {
        case 0: snprintf(p, 2000, "%.*g", (int)(rnd() % 25), dval(bits)); break;
        case 1: snprintf(p, 2000, "%a", dval(bits)); break;
        case 2: snprintf(p, 2000, "%.*f", (int)(rnd() % 1200), dval((bits & ~(0x7FFull << 52)) | (1023 - 30 + rnd() % 80) << 52)); break;
        case 3: snprintf(p, 2000, "%.*e", (int)(rnd() % 40), (double)fval((u32)bits)); break;
        case 4: for (u64 n = rnd() % 1500; n; n--) *p++ = (char)('0' + rnd() % 10); snprintf(p, 60, ".%llue%d", bits, (int)(rnd() % 700) - 1500 + (int)(rnd() % 1200)); break;
        default: for (u64 n = rnd() % 14; n; n--) *p++ = soup[rnd() % (sizeof soup - 1)]; *p = 0;
        }
        number(0, 1, 0); number(1, 1, 0);
    }
    /* exact values worked out by the test script with fractions, not by a C library */
    for (size_t i = 0; i < sizeof k_float_cases / sizeof *k_float_cases; i++) {
        const FloatCase *c = &k_float_cases[i];
        u64 end;
        memset(buf, 0, sizeof buf); memcpy(buf, c->text, strlen(c->text) + 1);
        u64 d = call(tr_wi_flt, 0, AT(0), AT(4080), 0); memcpy(&end, buf + 4080, 8);
        expect(d == c->d && end == AT(c->used), "strtod(\"%.50s\"): %016llx, want %016llx, end %lld", c->text, d, c->d, (long long)(end - AT(0)));
        d = call(tr_wi_flt, 1, AT(0), AT(4080), 0); memcpy(&end, buf + 4080, 8);
        expect(d == c->f && end == AT(c->used), "strtof(\"%.50s\"): %08llx, want %08x", c->text, d, c->f);
    }
    static const struct { u32 op; const char *text; u64 base, want; u32 used; } fixed[] = {
        {N_TOL, "2147483648", 10, 0x7FFFFFFF, 10}, {N_TOL, "-2147483649", 10, 0x80000000u, 11}, {N_TOL, "-2147483648x", 0, 0x80000000u, 11}, {N_TOUL, "-1", 10, 0xFFFFFFFFu, 2}, {N_TOUL, "4294967296", 10, 0xFFFFFFFFu, 10},
        {N_TOUL, "-4294967296", 10, 0xFFFFFFFFu, 11}, {N_TOULL, "-18446744073709551616", 10, ~0ull, 21}, {N_TOULL, "-2", 0, ~0ull - 1, 2}, {N_TOLL, "-9223372036854775809", 10, 1ull << 63, 20}, {N_TOL, "0x", 16, 0, 1}, {N_TOL, "0xg", 0, 0, 1},
        {N_TOL, "0b1", 0, 0, 1}, {N_TOL, "  +", 10, 0, 0}, {N_TOL, "", 0, 0, 0}, {N_TOL, "zZ", 36, 35 * 36 + 35, 2}, {N_TOL, "089", 0, 0, 1}, {N_ATOI, "99999999999", 0, 0x7FFFFFFF, 0}, {N_ATOL, "-99999999999", 0, 0x80000000u, 0}, {N_ATOLL, "4294967297", 0, 4294967297ull, 0}};
    for (size_t i = 0; i < sizeof fixed / sizeof *fixed; i++) {
        u64 end;
        strcpy((char *)buf, fixed[i].text);
        const u64 v = call(tr_wi_int, fixed[i].op, AT(0), AT(4080), fixed[i].base); memcpy(&end, buf + 4080, 8);
        expect(v == fixed[i].want && (fixed[i].op > N_TOULL || end == AT(fixed[i].used)), "\"%s\": %llx, end %lld", fixed[i].text, v, (long long)(end - AT(0)));
    }
}

/* ---- heap: all kinds of blocks against a model of position, size and contents ---- */
#define END (tr_HEAP_BASE + tr_HEAP_SIZE)
#define HP 0x7F000001ull
typedef struct { u64 at, n, align; uint8_t first, last; int kind; } Block;             /* kind 0 malloc, 1 HeapAlloc, 2 _recalloc, 3 aligned */
static void mark(Block *b) { b->first = (uint8_t)rnd(); b->last = b->n > 1 ? (uint8_t)rnd() : b->first; if (b->n) { poke(b->at, b->first, 1); poke(b->at + b->n - 1, b->last, 1); } }
static void intact(const Block *b, u64 n) { if (b->n && n) { expect((n == 1 && b->n > 1) || peek(b->at, 1) == b->first, "first byte"); if (n == b->n) expect(peek(b->at + n - 1, 1) == b->last, "last byte"); } }
static void zeros(u64 p, u64 from, u64 to) { for (u64 i = from; i < to; i += 1 + (to - from) / 9) expect(peek(p + i, 1) == 0, "zeroed memory"); if (to > from) expect(peek(p + to - 1, 1) == 0, "zeroed to the end"); }
static u64 release(const Block *b) { return b->kind == 1 ? WIN(HFREE, HP, 0, b->at) : (b->kind == 3 ? WIN(AFREE, b->at) : WIN(FREE, b->at)) + 1; }
static void model(int rounds) {
    enum { N = 80 };
    static _Thread_local Block block[N];
    static const u64 aligns[] = {1, 8, 16, 32, 64, 256, 4096, 65536};
    u64 live = 0, bytes = 0, full = 0, moved = 0, grown = 0;
    memset(block, 0, sizeof block);
    for (int r = 0; r < rounds; r++) {
        Block *b = &block[rnd() % N], old = *b;
        const u64 n = rnd() % 4 ? rnd() % 300 : rnd() % (tr_HEAP_SIZE / 40);
        if (!b->at) {
            *b = (Block){0, n, aligns[rnd() % 8], 0, 0, (int)(b - block) % 4};
            const int zero = rnd() & 1;
            b->at = b->kind == 0 ? WIN(MALLOC, n) : b->kind == 1 ? WIN(HALLOC, HP, zero * 8, n) : b->kind == 2 ? WIN(RECALLOC, 0, 1, n) : WIN(AMALLOC, n, b->align);
            if (!b->at) { full++; if (b->kind == 1) expect(last_error() == 8, "ERROR_NOT_ENOUGH_MEMORY"); *b = (Block){0}; continue; }
            if (b->kind == 2 || (b->kind == 1 && zero)) zeros(b->at, 0, n); else if (n) expect(peek(b->at + n - 1, 1) == 0xCD, "fresh pattern");
            live++; bytes += n; mark(b);
        } else if (rnd() % 3) {
            const u64 in_place = b->kind == 1 && rnd() % 3 == 0;
            if (!n && b->kind != 1) continue;
            const u64 p = b->kind == 0 ? WIN(REALLOC, b->at, n) : b->kind == 1 ? win4(V_HREALLOC, HP, in_place ? 0x18 : 8, b->at, n) : b->kind == 2 ? WIN(RECALLOC, b->at, n, 1) : WIN(AREALLOC, b->at, n, b->align);
            if (!p) { full++; intact(b, b->n); expect(b->kind != 1 || last_error() == 8, "failed HeapReAlloc"); continue; }
            expect(!in_place || p == b->at, "HEAP_REALLOC_IN_PLACE_ONLY");
            moved += p != b->at; grown += p == b->at && n > b->n + 16;
            b->at = p; intact(b, n < old.n ? (n ? 2 * (n > 1) + (n == 1) : 0) : old.n);
            if (b->kind == 1 || b->kind == 2) zeros(p, old.n < n ? old.n : n, n);
            b->n = n; bytes += n - old.n; mark(b);
        } else { intact(b, b->n); expect((u32)release(b) == 1, "release"); live--; bytes -= b->n; *b = (Block){0}; }
        if (b->at) {
            expect(b->at % (b->kind == 3 && b->align > 16 ? b->align : 16) == 0 && b->at >= tr_HEAP_BASE && b->at + b->n <= END, "alignment %llu and range of %llx", b->align, b->at);
            for (int i = 0; i < N; i++) if (&block[i] != b && block[i].at) expect(b->at + b->n + 16 <= block[i].at || block[i].at + block[i].n + 16 <= b->at, "blocks are apart");
            if (b->kind == 3) expect(WIN(HSIZE, HP, 0, b->at) == ~0ull && last_error() == 87 && !(u32)WIN(HVALID, HP, 0, b->at), "aligned blocks are no HeapAlloc blocks");
            else expect(WIN(HSIZE, HP, 0, b->at) == b->n && WIN(MSIZE, b->at) == b->n && (u32)WIN(HVALID, HP, 0, b->at) == 1, "size of a block");
        }
        expect(tr_instance_heap_blocks(in) == live && tr_instance_heap_bytes(in) == bytes, "counters");
        if (r % 8 == 0) expect(tr_instance_heap_check(in) == 0, "heap bookkeeping: %d", tr_instance_heap_check(in));
    }
    expect(rounds < 1000 || (moved && grown && (full || tr_HEAP_SIZE > 4 << 20)), "moves, growth in place and refusals all happened");
    scan("heap model");
    for (int i = 0; i < N; i++) if (block[i].at) { intact(&block[i], block[i].n); release(&block[i]); }
    expect(!tr_instance_heap_blocks(in) && !tr_instance_heap_bytes(in) && !tr_instance_heap_check(in), "everything was freed");
}
static void heap_edges(void) {
    const u64 much[] = {tr_HEAP_SIZE, 1ull << 32, 1ull << 63, ~0ull - 15, ~0ull}, all = tr_HEAP_SIZE - 48;
    expect(WIN(HEAP) == HP, "GetProcessHeap");
    u64 p = WIN(HALLOC, HP, 8, 40), a = WIN(AMALLOC, 40, 64), q;
    for (int i = 0; i < 5; i++) {
        WIN(SETERR, 0); expect(!WIN(HALLOC, HP, 0, much[i]) && last_error() == 8, "too large for HeapAlloc");
        expect(!win4(V_HREALLOC, HP, 0, p, much[i]) && WIN(MSIZE, p) == 40 && !WIN(AMALLOC, much[i], 16) && !WIN(AREALLOC, a, much[i], 64) && !WIN(RECALLOC, p, much[i], 1), "too large");
    }
    expect(!WIN(AMALLOC, 8, tr_HEAP_SIZE * 2) && !WIN(AMALLOC, 8, 1ull << 63) && !WIN(RECALLOC, p, 1ull << 33, 1ull << 33) && !WIN(RECALLOC, 0, 1ull << 33, 1ull << 33), "impossible requests");
    expect(tr_instance_heap_blocks(in) == 2 && tr_instance_heap_bytes(in) == 80, "failures change nothing");
    /* wrong handles: refused with an error, nothing is touched */
    for (u64 h = 0; h < 3; h++) {
        const u64 bad = (const u64[]){0, HP + 1, tr_HEAP_BASE}[h];
        WIN(SETERR, 0); expect(!WIN(HALLOC, bad, 0, 8) && last_error() == 6, "HeapAlloc: wrong heap"); WIN(SETERR, 0); expect(!(u32)WIN(HFREE, bad, 0, p) && last_error() == 6, "HeapFree: wrong heap");
        WIN(SETERR, 0); expect(!win4(V_HREALLOC, bad, 0, p, 80) && last_error() == 6, "HeapReAlloc: wrong heap"); WIN(SETERR, 0); expect(WIN(HSIZE, bad, 0, p) == ~0ull && last_error() == 6, "HeapSize: wrong heap");
        expect(!(u32)WIN(HVALID, bad, 0, p) && !(u32)WIN(HVALID, bad, 0, 0), "HeapValidate: wrong heap");
    }
    expect(WIN(HSIZE, HP, 0, p + 16) == ~0ull && WIN(HSIZE, HP, 0, 0) == ~0ull && WIN(HSIZE, HP, 0, 5) == ~0ull && last_error() == 87, "HeapSize of no block");
    expect(!(u32)WIN(HVALID, HP, 0, p + 8) && !(u32)WIN(HVALID, HP, 0, END) && (u32)WIN(HVALID, HP, 0, 0) == 1, "HeapValidate");
    expect((u32)WIN(HFREE, HP, 0, 0) == 1 && !win4(V_HREALLOC, HP, 0, 0, 8) && last_error() == 87, "null blocks");
    q = win4(V_HREALLOC, HP, 0, p, 0); expect(q && WIN(HSIZE, HP, 0, q) == 0, "HeapReAlloc to nothing keeps a block"); WIN(HFREE, HP, 0, q);
    expect(!WIN(AREALLOC, a, 0, 64) && !tr_instance_heap_blocks(in), "_aligned_realloc to nothing frees");
    p = WIN(AREALLOC, 0, 24, 256); expect(p % 256 == 0 && peek(p + 23, 1) == 0xCD, "_aligned_realloc of null allocates"); WIN(AFREE, p); WIN(AFREE, 0);
    p = WIN(RECALLOC, 0, 4, 4); expect(!WIN(RECALLOC, p, 0, 4) && !tr_instance_heap_blocks(in), "_recalloc to nothing frees");
    p = WIN(AMALLOC, 0, 32); q = WIN(AMALLOC, 0, 32); expect(p && q && p != q && p % 32 == 0 && q % 32 == 0, "aligned blocks of no size"); WIN(AFREE, p); WIN(AFREE, q);
    /* shared heap: what one family frees, another can use */
    p = WIN(HALLOC, HP, 0, all); expect(p && !WIN(MALLOC, 1) && !WIN(AMALLOC, 1, 16), "one heap for everything"); WIN(FREE, p);
    for (u64 al = 16; al <= 65536 && al * 4 < tr_HEAP_SIZE; al *= 2) {
        u64 list[400]; u32 n = 0;
        while (n < 400 && (list[n] = WIN(AMALLOC, al / 2 + 8, al))) { expect(list[n] % al == 0, "alignment %llu", al); n++; }
        expect(n > 2 && !tr_instance_heap_check(in), "aligned blocks until the heap is full: %d", tr_instance_heap_check(in));
        for (u32 i = 0; i < n; i += 2) WIN(AFREE, list[i]);
        expect(!tr_instance_heap_check(in), "holes");
        for (u32 i = 1; i < n; i += 2) WIN(AFREE, list[i]);
        p = WIN(MALLOC, all); expect(p && !tr_instance_heap_check(in), "holes merge again"); WIN(FREE, p);
    }
    expect(!tr_instance_heap_blocks(in) && !tr_instance_heap_check(in), "edges leave nothing");
}

/* ---- slots, last error, identity, locks and clocks ---- */
static void slots(void) {
    WIN(SETERR, 77);
    for (u32 i = 0; i < 1088; i++) { const u64 s = WIN(TALLOC); expect(s == i, "slot %u: %llu", i, s); expect(WIN(TGET, s) == 0 && last_error() == 0, "a new slot is empty"); expect((u32)WIN(TSET, s, i * 0x100000001ull) == 1, "TlsSetValue"); }
    expect(last_error() == 0 && WIN(TALLOC) == 0xFFFFFFFFu && last_error() == 259 && WIN(TALLOC) == 0xFFFFFFFFu, "TLS_OUT_OF_INDEXES");
    for (u32 i = 0; i < 1088; i++) expect(WIN(TGET, i) == i * 0x100000001ull, "slot %u keeps its value", i);
    for (u32 i = 5; i < 1088; i += 300) {
        expect((u32)WIN(TFREE, i) == 1 && !WIN(TGET, i) && last_error() == 87, "a freed slot is gone"); WIN(SETERR, 0);
        expect(!(u32)WIN(TFREE, i) && last_error() == 87, "TlsFree twice"); WIN(SETERR, 0); expect(!(u32)WIN(TSET, i, 1) && last_error() == 87, "TlsSetValue after TlsFree");
        expect(WIN(TALLOC) == i && WIN(TGET, i) == 0 && last_error() == 0, "a slot is used again, empty");
    }
    static const u32 bad[] = {1088, 0xFFFFFFFFu, 0x80000000u, 1u << 20};
    for (int i = 0; i < 4; i++) { WIN(SETERR, 0); expect(!WIN(TGET, bad[i]) && last_error() == 87, "bad slot"); WIN(SETERR, 0); expect(!(u32)WIN(TSET, bad[i], 1) && last_error() == 87, "bad slot"); WIN(SETERR, 0); expect(!(u32)WIN(TFREE, bad[i]) && last_error() == 87, "bad slot"); }
    WIN(SETERR, 0xFEDCBA98u); expect(last_error() == 0xFEDCBA98u, "last error");
    const u64 tid = WIN(TID), pid = WIN(PID);
    expect(tid && pid && tid <= ~0u && pid <= ~0u && tid != pid && tid == WIN(TID) && pid == WIN(PID), "ids");
    scan("slots");
    expect(!tr_instance_reset(in), "reset"); ref_reset();
    expect(last_error() == 0 && WIN(TID) == tid && WIN(PID) == pid, "a reset clears the last error and keeps the ids");
    expect(!WIN(TGET, 3) && last_error() == 87 && WIN(TALLOC) == 0 && WIN(TGET, 0) == 0, "a reset clears all slots");
    expect(!tr_instance_reset(in), "reset");
}
static void locks(void) {
    const u64 srw = where(1), cs = where(0), old = WIN(MALLOC, 64);
    for (int i = 0; i < 2; i++) {                                                      /* a global one and one in the heap, 8 bytes in */
        const u64 l = i ? old + 8 : srw;
        if (i) WIN(SRWINIT, l);                                                        /* a zeroed global needs no initialization */
        expect(peek(l, 8) == 0 && WIN(TRYLOCK, l) == 1 && peek(l, 8) == 1 && !WIN(TRYLOCK, l) && !WIN(TRYSHARE, l), "exclusive"); WIN(UNLOCK, l);
        WIN(LOCK, l); expect(peek(l, 8) == 1, "exclusive"); WIN(UNLOCK, l); expect(peek(l, 8) == 0, "free");
        for (u32 n = 1; n < 20; n++) { if (n & 1) WIN(SHARE, l); else expect(WIN(TRYSHARE, l) == 1, "shared"); expect(peek(l, 8) == n * 16 + 1 && !WIN(TRYLOCK, l), "readers"); }
        for (u32 n = 19; n--;) { WIN(UNSHARE, l); expect(peek(l, 8) == (n ? n * 16 + 1 : 0), "readers leave"); }
        expect(WIN(TRYLOCK, l) == 1, "free again"); WIN(UNLOCK, l);
    }
    const u64 tid = WIN(TID);
    for (int i = 0; i < 6; i++) {
        const u64 c = i % 2 ? old + 16 : cs, spin = i < 2 ? 0 : 1000 + i;
        u64 r = 1;
        if (i < 2) WIN(CSINIT, c); else r = i < 4 ? WIN(CSSPIN, c, spin | 0x80000000u) : WIN(CSEX, c, spin, 0x01000000);
        expect(r == 1 && peek(c, 8) == ~0ull && peek(c + 8, 4) == 0xFFFFFFFFu && !peek(c + 12, 4) && !peek(c + 16, 8) && peek(c + 24, 8) >> 48 == 0xC5C5 && peek(c + 32, 8) == spin, "initialized section");
        for (u32 n = 1; n < 12; n++) { if (n % 3) WIN(ENTER, c); else expect(WIN(TRYENTER, c) == 1, "enter"); expect(peek(c + 12, 4) == n && peek(c + 8, 4) == 0xFFFFFFFEu && peek(c + 16, 8) == tid, "owner"); }
        for (u32 n = 11; n--;) { WIN(LEAVE, c); expect(peek(c + 12, 4) == n && peek(c + 16, 8) == (n ? tid : 0), "leave"); }
        const u64 token = peek(c + 24, 8);
        WIN(CSINIT, c); expect(peek(c + 24, 8) > token, "a second initialization gives a new token"); WIN(ENTER, c); WIN(LEAVE, c);
        WIN(DELETE, c); for (u32 o = 0; o < 40; o += 8) expect(peek(c + o, 8) == 0, "deleted section");
    }
    WIN(SETERR, 0); expect(!(u32)WIN(CSEX, cs, 0xFF000000u, 0) && last_error() == 87, "spin count"); WIN(SETERR, 0); expect(!(u32)WIN(CSEX, cs, 0, 1) && last_error() == 87, "flags");
    expect(peek(cs, 8) == 0, "a refused initialization writes nothing");
    /* many sections, deleted in another order; memory that is used again without DeleteCriticalSection */
    const u64 many = WIN(MALLOC, 40 * 3000);
    for (u32 i = 0; i < 3000; i++) { WIN(CSINIT, many + 40 * i); if (i % 3 == 0) WIN(ENTER, many + 40 * i); }
    for (u32 i = 0; i < 3000; i++) { const u64 c = many + 40ull * (i * 7 % 3000); if (i * 7 % 3000 % 3 == 0) WIN(LEAVE, c); WIN(DELETE, c); }
    scan("locks");
    WIN(CSINIT, many); WIN(ENTER, many); WIN(FREE, many);
    const u64 again = WIN(MALLOC, 40 * 3000); expect(again == many, "the same place"); WIN(CSINIT, again); WIN(ENTER, again); WIN(LEAVE, again); WIN(DELETE, again); WIN(FREE, again); WIN(FREE, old);
    expect(!tr_instance_heap_blocks(in) && !tr_instance_heap_check(in), "locks leave nothing");
}
static void clocks(void) {
    u64 t[2], f, ms;
    memset(buf, 0, sizeof buf);
    expect((u32)WIN(QPF, AT(8)) == 1, "QueryPerformanceFrequency"); memcpy(&f, buf + 8, 8); expect(f == 10000000, "10 MHz");
#ifdef MONOTONIC
    struct timespec h;
    clock_gettime(CLOCK_MONOTONIC, &h);
    const u64 host = (u64)h.tv_sec * 10000000 + (u64)h.tv_nsec / 100;
    WIN(QPC, AT(8)); memcpy(&t[0], buf + 8, 8); expect(t[0] >= host && t[0] < host + 50000000, "the host clock");
    nanosleep(&(struct timespec){0, 30000000}, 0);
    WIN(QPC, AT(8)); memcpy(&t[1], buf + 8, 8); expect(t[1] - t[0] >= 290000 && t[1] - t[0] < 50000000, "30 ms passed: %llu", t[1] - t[0]);
    ms = WIN(TICK64); expect(ms >= t[1] / 10000 && ms < t[1] / 10000 + 5000, "GetTickCount64"); expect((u32)WIN(TICK) - (u32)ms < 5000, "GetTickCount");
#else
    tr_instance_reset(in); ref_reset();
    for (int turn = 0; turn < 2; turn++) {                                             /* the same after a reset */
        WIN(QPC, AT(8)); memcpy(&t[0], buf + 8, 8); WIN(QPC, AT(8)); memcpy(&t[1], buf + 8, 8);
        expect(t[0] == 100001000 && t[1] == 100002000, "deterministic clock");
        ms = 0; for (int i = 0; i < 20; i++) { const u64 now = WIN(TICK64); expect(now >= ms, "time does not go back"); ms = now; }
        expect(ms == 10002 && WIN(TICK) == 10002, "0.1 ms per question: %llu", ms);
        tr_instance_reset(in); ref_reset();
    }
#endif
}

/* ---- whole programs ---- */
static void programs(int rounds) {
#ifdef MONOTONIC
    (void)rounds;
#else
    static const char *const vocabulary[] = {"the", "The", "apple", "END", "end", "a", "tree", "e", "x1", "Zebra", "zebra!", "theta"};
    tr_instance_reset(in); ref_reset();
    for (int r = 0; r < rounds; r++) {
        memset(ref, 0, sizeof ref);
        char *p = (char *)ref + 16;
        for (u64 n = rnd() % 25; n; n--) p = stpcpy(stpcpy(p, vocabulary[rnd() % 12]), (const char *[]){" ", ", ", ";", ". "}[rnd() % 4]);
        const u32 seed = (u32)rnd(), room = 40 + (u32)rnd() % 300, n = (u32)rnd() % 120;
        memcpy(buf, ref, sizeof buf);
        u64 want = wi_words((char *)ref + 16, (char *)ref + 2048, room), got = call(tr_wi_words, AT(16), AT(2048), room, 0);
        expect(got == want && !memcmp(buf, ref, sizeof buf), "words(\"%s\")", ref + 16);
        want = wi_wide((char *)ref + 16, seed); got = call(tr_wi_wide, AT(16), seed, 0, 0); expect(got == want, "wide(\"%s\", %u)", ref + 16, seed);
        want = wi_blocks(seed, n); got = call(tr_wi_blocks, seed, n, 0, 0); expect(got == want, "blocks(%u, %u): %llx, want %llx", seed, n, got, want);
        want = wi_session(seed, n); got = call(tr_wi_session, seed, n, 0, 0); expect(got == want, "session(%u, %u): %llx, want %llx", seed, n, got, want);
        want = wi_numbers(seed); got = call(tr_wi_numbers, seed, 0, 0, 0); expect(got == want, "numbers(%u): %llx, want %llx", seed, got, want);
        expect(tr_instance_heap_blocks(in) == 0 && ref_live_blocks() == 0 && tr_instance_heap_check(in) == 0, "programs leave nothing");
        if (r % 8 == 0) scan("programs");
        if (r % 16 == 0) { want = start(); expect(call(tr_start, 0, 0, 0, 0) == want, "start"); }
        if (r % 32 == 31) { tr_instance_reset(in); ref_reset(); }
    }
    tr_instance_reset(in); ref_reset();
#endif
}
/* ---- one instance per thread, all at once ---- */
typedef struct { u64 seed, tid, pid; int rounds; } Job;
static void *thread(void *arg) {
    Job *j = arg;
    char err[256] = "";
    in = calloc(1, sizeof *in); rng = j->seed;
    if (tr_instance_init_file(in, g_image, err, sizeof err)) { expect(0, "thread instance: %s", err); return 0; }
    j->tid = WIN(TID); j->pid = WIN(PID);
    WIN(SETERR, j->seed); WIN(TALLOC); WIN(TSET, 0, j->seed); WIN(LOCK, where(1)); poke(where(2), j->seed, 8);
    model(j->rounds * 8);
    expect(WIN(TGET, 0) == j->seed && !WIN(TRYLOCK, where(1)) && peek(where(2), 8) == j->seed, "state of another thread");
    expect(!tr_instance_reset(in), "reset");
    slots(); locks(); clocks(); programs(j->rounds); strings(j->rounds); numbers(j->rounds);
    expect(j->tid == WIN(TID), "thread id");
    tr_instance_free(in); free(in);
    ref_reset();
    return 0;
}
static void isolation(int rounds) {
    X64MutInstance *a = in, *b = calloc(1, sizeof *b);
    char err[256];
    expect(!tr_instance_init_file(b, g_image, err, sizeof err), "second instance");
    const u64 p = WIN(MALLOC, 32), s = WIN(TALLOC), ta = WIN(TID), pa = WIN(PID);
    poke(p, 1111, 8); WIN(TSET, s, 2222); WIN(SETERR, 33); WIN(CSINIT, where(0)); WIN(ENTER, where(0)); WIN(LOCK, where(1));
    in = b;
    expect(!WIN(TGET, s) && last_error() == 87 && peek(where(0) + 12, 4) == 0 && WIN(TRYLOCK, where(1)) == 1, "the second instance is untouched");
    expect(WIN(MALLOC, 32) == p && peek(p, 8) != 1111 && WIN(TALLOC) == s && WIN(TID) != ta && WIN(PID) != pa, "the same guest addresses, other state");
    poke(p, 4444, 8); WIN(TSET, s, 5555); WIN(SETERR, 66);
    in = a;
    expect(last_error() == 33 && peek(p, 8) == 1111 && WIN(TGET, s) == 2222 && peek(where(0) + 12, 4) == 1, "the first instance is untouched");
    scan("two instances");
    tr_instance_reset(a);                                                              /* drops locks, slots and heap of this one only */
    WIN(LOCK, where(1)); WIN(CSINIT, where(0)); WIN(ENTER, where(0)); expect(tr_instance_heap_blocks(a) == 0 && WIN(TALLOC) == 0, "after the reset");
    in = b; expect(peek(p, 8) == 4444 && WIN(TGET, s) == 5555 && tr_instance_heap_blocks(b) == 1, "the other keeps everything");
    tr_instance_free(b); tr_instance_free(b); free(b);
    in = a; tr_instance_reset(a);
    enum { T = 4 };
    pthread_t t[T]; Job j[T];
    for (int i = 0; i < T; i++) { j[i] = (Job){1000 + (u64)i, 0, 0, rounds}; pthread_create(&t[i], 0, thread, &j[i]); }
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    for (int i = 0; i < T; i++) for (int n = 0; n < i; n++) expect(j[i].tid != j[n].tid && j[i].pid != j[n].pid, "ids of threads differ");
}

/* ---- mistakes: each must stop the program ---- */
static int mistake(const char *m) {
#define IS(name) if (!strcmp(m, name))
    const u64 p = WIN(MALLOC, 40), a = WIN(AMALLOC, 40, 64), h = WIN(HALLOC, HP, 8, 40), cs = where(0), srw = where(1), text_ = where(3), zero = where(5);
    strcpy((char *)buf, "twenty characters...");
    if (!strncmp(m, "cs_", 3) && strcmp(m, "cs_never")) WIN(CSINIT, cs);
    IS("free_aligned") WIN(FREE, a);
    else IS("aligned_free_malloc") WIN(AFREE, p);
    else IS("aligned_free_twice") { WIN(AFREE, a); WIN(AFREE, a); }
    else IS("aligned_free_inside") WIN(AFREE, a + 16);
    else IS("aligned_free_wild") WIN(AFREE, 0x1000);
    else IS("realloc_aligned") WIN(REALLOC, a, 80);
    else IS("recalloc_aligned") WIN(RECALLOC, a, 80, 1);
    else IS("msize_aligned") WIN(MSIZE, a);
    else IS("msize_null") WIN(MSIZE, 0);
    else IS("aligned_realloc_malloc") WIN(AREALLOC, p, 80, 64);
    else IS("aligned_realloc_other") WIN(AREALLOC, a, 80, 32);
    else IS("alignment_0") WIN(AMALLOC, 40, 0);
    else IS("alignment_3") WIN(AMALLOC, 40, 3);
    else IS("alignment_48") WIN(AMALLOC, 40, 48);
    else IS("alignment_huge") WIN(AMALLOC, 40, ~0ull);
    else IS("heapfree_aligned") WIN(HFREE, HP, 0, a);
    else IS("heapfree_twice") { WIN(HFREE, HP, 0, h); WIN(HFREE, HP, 0, h); }
    else IS("heaprealloc_aligned") win4(V_HREALLOC, HP, 0, a, 80);
    else IS("heaprealloc_freed") { WIN(HFREE, HP, 0, h); win4(V_HREALLOC, HP, 0, h, 80); }
    else IS("heap_flags") WIN(HALLOC, HP, 0x40000, 8);
    else IS("heap_exceptions") WIN(HALLOC, HP, 4, 1ull << 40);
    else IS("free_heap_handle") WIN(FREE, HP);
    else IS("read_heap_handle") peek(HP, 1);
    else IS("read_past_aligned") peek(a + 40, 1);
    else IS("read_before_aligned") peek(a - 8, 8);
    else IS("write_before_aligned") poke(a - 1, 0, 1);
    else IS("read_freed_aligned") { WIN(AFREE, a); peek(a, 1); }
    else IS("read_shrunk") { win4(V_HREALLOC, HP, 0, h, 8); peek(h + 8, 1); }
    else IS("strcpy_overflow") { const u64 s = WIN(MALLOC, 20); call(tr_wi_str, S_CPY, s, AT(0), 0); }
    else IS("strcat_overflow") { const u64 s = WIN(HALLOC, HP, 8, 21); call(tr_wi_str, S_CAT, s, AT(0), 0); call(tr_wi_str, S_CAT, s, AT(0), 0); }
    else IS("strncpy_overflow") call(tr_wi_str, S_NCPY, p, AT(0), 41);
    else IS("strcpy_rdata") call(tr_wi_str, S_CPY, text_, AT(0), 0);
    else IS("strcpy_null") call(tr_wi_str, S_CPY, 0, AT(0), 0);
    else IS("strcmp_null") call(tr_wi_str, S_CMP, AT(0), 0, 0);
    else IS("strchr_no_end") call(tr_wi_str, S_CHR, p, 0, 1);
    else IS("strnlen_too_far") call(tr_wi_str, S_NLEN, p, 0, 41);
    else IS("strdup_no_end") WIN(STRDUP, p);
    else IS("strdup_wild") WIN(STRDUP, 0x100000000ull);
    else IS("wcslen_odd_end") { const u64 s = WIN(MALLOC, 5); call(tr_wi_wstr, X_LEN, s, 0, 0); }
    else IS("wcscpy_rdata") call(tr_wi_wstr, X_CPY, where(4), where(4), 0);
    else IS("wmemset_overflow") call(tr_wi_wstr, X_MSET, p, 7, 21);
    else IS("wmemcpy_wraps") call(tr_wi_wstr, X_MCPY, p, p, 1ull << 63);
    else IS("strtol_base_1") call(tr_wi_int, N_TOL, AT(0), 0, 1);
    else IS("strtol_base_37") call(tr_wi_int, N_TOULL, AT(0), 0, 37);
    else IS("strtol_null") call(tr_wi_int, N_TOL, 0, 0, 10);
    else IS("strtol_end_rdata") call(tr_wi_int, N_TOL, AT(0), zero, 10);
    else IS("strtod_end_wild") call(tr_wi_flt, 0, AT(0), 0x1000, 0);
    else IS("strtod_no_end") { for (int i = 0; i < 40; i++) poke(p + (u64)i, '1', 1); call(tr_wi_flt, 0, p, 0, 0); }
    else IS("qpc_rdata") WIN(QPC, zero);
    else IS("qpc_null") WIN(QPC, 0);
    else IS("qpf_block_end") WIN(QPF, p + 36);
    else IS("srw_null") WIN(LOCK, 0);
    else IS("srw_unaligned") WIN(TRYLOCK, srw + 4);
    else IS("srw_rdata") WIN(LOCK, zero);
    else IS("srw_code") WIN(TRYSHARE, tr_addr_start & ~7ull);
    else IS("srw_garbage") { poke(srw, 0x7FFF12345678ull, 8); WIN(TRYLOCK, srw); }
    else IS("srw_unlock_free") WIN(UNLOCK, srw);
    else IS("srw_unlock_twice") { WIN(LOCK, srw); WIN(UNLOCK, srw); WIN(UNLOCK, srw); }
    else IS("srw_unlock_shared") { WIN(SHARE, srw); WIN(UNLOCK, srw); }
    else IS("srw_unshare_free") WIN(UNSHARE, srw);
    else IS("srw_unshare_exclusive") { WIN(LOCK, srw); WIN(UNSHARE, srw); }
    else IS("srw_lock_twice") { WIN(LOCK, srw); WIN(LOCK, srw); }
    else IS("srw_lock_shared") { WIN(SHARE, srw); WIN(LOCK, srw); }
    else IS("srw_share_exclusive") { WIN(LOCK, srw); WIN(SHARE, srw); }
    else IS("srw_freed") { WIN(SRWINIT, p); WIN(FREE, p); WIN(LOCK, p); }
    else IS("cs_never") WIN(ENTER, cs);
    else IS("cs_leave_free") WIN(LEAVE, cs);
    else IS("cs_leave_twice") { WIN(ENTER, cs); WIN(LEAVE, cs); WIN(LEAVE, cs); }
    else IS("cs_delete_held") { WIN(ENTER, cs); WIN(DELETE, cs); }
    else IS("cs_delete_twice") { WIN(DELETE, cs); WIN(DELETE, cs); }
    else IS("cs_enter_deleted") { WIN(DELETE, cs); WIN(ENTER, cs); }
    else IS("cs_init_held") { WIN(ENTER, cs); WIN(CSINIT, cs); }
    else IS("cs_init_rdata") WIN(CSINIT, zero);
    else IS("cs_init_short") WIN(CSINIT, p + 8);
    else IS("cs_init_null") WIN(CSINIT, 0);
    else IS("cs_init_unaligned") WIN(CSINIT, cs + 4);
    else IS("cs_moved") { for (u64 o = 0; o < 40; o += 8) poke(p + o, peek(cs + o, 8), 8); WIN(ENTER, p); }
    else IS("cs_token") { poke(cs + 24, peek(cs + 24, 8) + 1, 8); WIN(ENTER, cs); }
    else IS("cs_depth") { WIN(ENTER, cs); poke(cs + 12, 5, 4); WIN(LEAVE, cs); }
    else IS("cs_reset") { tr_instance_reset(in); WIN(ENTER, cs); }
    else IS("cs_other_instance") { const u64 token = peek(cs + 24, 8); X64MutInstance *o = calloc(1, sizeof *o); char e[99]; if (tr_instance_init_file(o, g_image, e, 99)) return 3; in = o; poke(cs + 24, token, 8); WIN(ENTER, cs); }
    else return 3;
    printf("not stopped\n");
    return 0;
}
int main(int argc, char **argv) {
    char err[256] = "";
    static X64MutInstance first;
    const int rounds = argc > 2 && strcmp(argv[2], "bad") ? atoi(argv[2]) : 100;
    in = &first; rng = 0x243F6A8885A308D3ull; g_image = argv[1];
    if (tr_instance_init_file(in, g_image, err, sizeof err)) { printf("init: %s\n", err); return 2; }
    if (argc > 3) return mistake(argv[3]);
#ifdef SCAN
    /* the scan itself: it finds nothing now and does find an address that is put where the guest can see it */
    scan("before anything");
    const u64 planted[] = {(u64)(uintptr_t)in, (u64)(uintptr_t)&main, (u64)(uintptr_t)err};
    for (int i = 0; i < 3; i++) { poke(where(2) + 8, planted[i], 8); expect(host_scan(in) > 0, "the scan finds a planted address"); poke(where(2) + 8, 0, 8); }
    { const u64 p = WIN(MALLOC, 16); poke(p + 3, planted[0], 8); const long before = host_scan_maybe; expect(host_scan(in) > 0 || host_scan_maybe > before, "also in the heap, unaligned"); WIN(FREE, p); tr_instance_reset(in); }
#endif
    math(rounds * 4); strings(rounds * 4); exact_blocks(); numbers(rounds * 8); scan("text");
    heap_edges(); model(rounds * 30); slots(); locks(); clocks(); programs(rounds); isolation(rounds / 4 + 1);
    tr_instance_free(in); ref_reset();
    printf("  %s: %lu/%lu passed\n", argv[0], (unsigned long)(total - failed), (unsigned long)total);
    return failed != 0;
}
