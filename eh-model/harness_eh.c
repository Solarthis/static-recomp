/* fixture_eh.dll against the same code built for ARM64. usage: app DLL diff ROUNDS [NAMES] | ends NAME A B C native|guest|plain
 * -DFUNCTIONS(X)=X(a) X(b)…: u64 f(u64 *m, u64 a, u64 b, u64 c) */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H
typedef unsigned long long u64;
#define DECLARE(n) u64 n(u64 *, u64, u64, u64);
FUNCTIONS(DECLARE)
int native_try(u64 (*f)(u64 *, u64, u64, u64), u64 *m, const u64 *v, u64 *result, char *type, unsigned char *bytes, uint32_t *size);
#define ROW(n) {#n, n, eh_##n, eh_try_##n},
static const struct {
    const char *name; u64 (*native)(u64 *, u64, u64, u64);
    void (*plain)(X64MutInstance *, IntegratedCall *); int (*guest)(X64MutInstance *, IntegratedCall *, X64EhException *);
} table[] = {FUNCTIONS(ROW)};
enum { N = sizeof table / sizeof *table };
static X64MutInstance inst;
static u64 rng = 88172645463325252ULL;
static u64 rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static IntegratedCall call_for(u64 *m, const u64 *v) {
    IntegratedCall c;
    memset(&c, 0, sizeof c);
    c.buffer = m; c.buffer_size = 64 * sizeof *m; c.arg[0] = INTEGRATED_BUFFER;
    for (int i = 1; i < 4; i++) c.arg[i] = v[i];
    return c;
}

int main(int argc, char **argv) {
    char err[256] = "";
    if (argc < 4 || eh_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    if (!strcmp(argv[2], "ends") && argc == 8) {
        u64 m[64] = {0}, v[4] = {0, strtoull(argv[4], 0, 0), strtoull(argv[5], 0, 0), strtoull(argv[6], 0, 0)}, r = 0;
        for (int t = 0; t < N; t++) {
            if (strcmp(table[t].name, argv[3])) continue;
            char type[64] = "";
            unsigned char bytes[64];
            uint32_t size = 0;
            X64EhException e = {0};
            IntegratedCall c = call_for(m, v);
            int caught = 0;
            if (*argv[7] == 'n') caught = native_try(table[t].native, m, v, &r, type, bytes, &size);
            else if (*argv[7] == 'g') { caught = table[t].guest(&inst, &c, &e); r = c.rax; memcpy(type, e.type, sizeof type); }
            else { table[t].plain(&inst, &c); r = c.rax; }
            u64 h = 0;
            for (int i = 0; i < 64; i++) h = h * 31 + m[i];
            printf("%s %s %llu %llu\n", caught ? "caught" : "returned", type, caught ? 0 : r, h);
            return 0;
        }
        return 3;
    }
    const long rounds = strtol(argv[3], NULL, 0);
    for (int t = 0; t < N; t++) {
        if (argc > 4 && !strstr(argv[4], table[t].name)) continue;
        long thrown = 0, types[5] = {0};
        u64 cleanups = 0, most = 0;
        for (long i = 0; i < rounds; i++) {
            u64 m[64], want[64], got[64], v[4], rn = 0, rg;
            for (int k = 0; k < 64; k++) m[k] = rnd();
            m[1] %= 48;                                     /* events[] start anywhere, and nothing else is special */
            for (int k = 1; k < 4; k++) v[k] = i % 3 ? rnd() % 40 : rnd();
            memcpy(want, m, sizeof m);
            memcpy(got, m, sizeof m);
            char type[64] = "";
            unsigned char bytes[64] = {0};
            uint32_t size = 0;
            const int cn = native_try(table[t].native, want, v, &rn, type, bytes, &size);
            X64EhException e;
            IntegratedCall c = call_for(got, v);
            const int cg = table[t].guest(&inst, &c, &e);
            rg = c.rax;
            if (cn != cg || cn != (int)e.caught || (!cn && (rn != rg || e.cleanups)) || memcmp(want, got, sizeof want)
                || (cn && (strcmp(type, e.type) || size != e.size || memcmp(bytes, e.bytes, sizeof bytes)))) {
                int k = 0;
                while (k < 63 && want[k] == got[k]) k++;
                return fprintf(stderr, "%s(%llu, %llu, %llu): native %d %s %llu, guest %d %s %llu, m[%d] %llu/%llu\n",
                               table[t].name, v[1], v[2], v[3], cn, type, rn, cg, e.type, rg, k, want[k], got[k]), 1;
            }
            if (!cn) {                                      /* the ordinary entry must agree when nothing is thrown */
                memcpy(got, m, sizeof m);
                c = call_for(got, v);
                table[t].plain(&inst, &c);
                if (c.rax != rn || memcmp(want, got, sizeof want)) return fprintf(stderr, "%s: ordinary entry differs\n", table[t].name), 1;
            }
            thrown += cn;
            cleanups += e.cleanups;
            if (e.cleanups > most) most = e.cleanups;
            if (cn) types[size == 16 ? 0 : size == 4 ? 1 : size == 1 ? 2 : !strcmp(type, ".N") ? 3 : 4]++;
        }
        printf("%s calls %ld thrown %ld cleanups %llu most %llu types %d\n", table[t].name, rounds, thrown, cleanups, most,
               !!types[0] + !!types[1] + !!types[2] + !!types[3] + !!types[4]);
    }
    eh_instance_free(&inst);
    return 0;
}
