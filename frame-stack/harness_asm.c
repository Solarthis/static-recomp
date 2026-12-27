/* fixture_asm.S, translated, against a C model of every function. usage: app EXE all [ROUNDS] | app EXE one FUNCTION A B */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H
typedef uint64_t u64;
static u64 callee(u64 a, u64 b) { return a * 3 + b; }
static u64 rol5(u64 v) { return v << 5 | v >> 59; }

#define F(n) static u64 m_##n(u64 *m, u64 a, u64 b, u64 c)
#define U (void)m, (void)a, (void)b, (void)c
F(leave) { return m[0] = (callee(a, b) + b) ^ c; }
F(mov) { U; return callee(a, b) + c; }
F(lea) { U; return a & 1 ? a + b : callee(a, b) - c; }
F(r11) { U; return (callee(a, b) + b) ^ c; }
F(rax) { U; return callee(a, b) + b + c; }
F(and8) { U; return (a + b) ^ c; }
F(and16) { U; return callee(a, b) + a - c; }
F(and32) { U; return (callee(a, b) + b) ^ c; }
F(and64) { return ((callee(a, b) + m[0] + m[3]) ^ c) + b; }
F(clang) { U; return (callee(a, b) + b) ^ c; }
F(meet) { U; return callee(a + (a & 1 ? 5 : 7), b) + b; }
F(nest) { return m_and32(m, m_and64(m, a, b, c), a, c) + a; }
F(twice) { U; return callee(a, b); }
F(index) {
    u64 t[8], s = 0;
    U;
    for (int i = 0; i < 8; i++) t[i] = b;
    t[a & 7] = c;
    ((uint8_t *)t)[32 + (a & 7)] = (uint8_t)(a & 7);
    for (int i = 7; i >= 0; i--) s = rol5(s + t[i]);
    return s;
}
F(stos) { U; return b + b + a; }
F(probe_gnu) { return m[1] = callee(a, b) + 0x3010 + a + c + b; }
F(probe_msvc) { return m_probe_gnu(m, a, b, c); }
F(probe_bnd) { return m_probe_gnu(m, a, b, c); }
F(probe_and) { U; return callee(a, c) + b; }

#define FUNCTIONS(X) X(leave) X(mov) X(lea) X(r11) X(rax) X(and8) X(and16) X(and32) X(and64) X(clang) X(meet) X(nest) X(twice) X(index) X(stos) \
    X(probe_gnu) X(probe_msvc) X(probe_bnd) X(probe_and)
#define ROW(n) {#n, m_##n, fs_ok_##n},
static const struct { const char *name; u64 (*model)(u64 *, u64, u64, u64); void (*guest)(X64MutInstance *, IntegratedCall *); } table[] = {FUNCTIONS(ROW)};
#define TRAPS(X) X(leave) X(mov) X(lea) X(index) X(index_rsp) X(stos) X(deep)
#define TROW(n) {#n, fs_tr_##n},
static const struct { const char *name; void (*guest)(X64MutInstance *, IntegratedCall *); } traps[] = {TRAPS(TROW)};
static X64MutInstance inst;
static u64 rng = 88172645463325252ULL;
static u64 rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

int main(int argc, char **argv) {
    char err[256] = "";
    if (argc < 3 || fs_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    IntegratedCall c;
    if (!strcmp(argv[2], "one") && argc > 5) {
        for (size_t t = 0; t < sizeof traps / sizeof *traps; t++)
            if (!strcmp(argv[3], traps[t].name)) {
                memset(&c, 0, sizeof c);
                c.arg[1] = strtoull(argv[4], NULL, 0); c.arg[2] = strtoull(argv[5], NULL, 0);
                traps[t].guest(&inst, &c);
                return printf("returned %llu\n", (unsigned long long)c.rax), 0;
            }
        return 4;
    }
    const int rounds = argc > 3 ? atoi(argv[3]) : 2000;
    long checks = 0;
    for (size_t t = 0; t < sizeof table / sizeof *table; t++)
        for (int r = 0; r < rounds; r++) {
            u64 a[8], b[8];
            for (int i = 0; i < 8; i++) a[i] = b[i] = rnd();
            memset(&c, 0, sizeof c);
            c.buffer = b; c.buffer_size = sizeof b; c.arg[0] = INTEGRATED_BUFFER;
            for (int i = 1; i < 4; i++) c.arg[i] = rnd() >> (rnd() & 63);
            const u64 want = table[t].model(a, c.arg[1], c.arg[2], c.arg[3]);
            table[t].guest(&inst, &c);
            checks += 2;
            if (c.rax != want || memcmp(a, b, sizeof a)) {
                fprintf(stderr, "MISMATCH ok_%s round %d: %llx, model %llx, memory %s\n", table[t].name, r, (unsigned long long)c.rax,
                        (unsigned long long)want, memcmp(a, b, sizeof a) ? "differs" : "same");
                return 1;
            }
        }
    fs_instance_free(&inst);
    printf("%zu functions, %ld comparisons\n", sizeof table / sizeof *table, checks);
    return 0;
}
