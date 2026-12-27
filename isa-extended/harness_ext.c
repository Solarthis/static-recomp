/* fixture_ext.c, translated from Win64 code, against the same source built for arm64. usage: app FIXTURE [ROUNDS | heap-end] */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H
typedef unsigned long long u64;
#define FUNCTIONS(X) X(mul256) X(add2) X(cas) X(bits) X(subxor) X(shift) X(pext) X(fill) X(swap) X(hint) X(run) HEAP_FUNCTIONS(X)
#ifdef HEAP
#define HEAP_FUNCTIONS(X) X(heap)
u64 fx_heap_end(u64 *, u64, u64, u64);
#else
#define HEAP_FUNCTIONS(X)
#endif
#define DECLARE(n) u64 fx_##n(u64 *, u64, u64, u64);
FUNCTIONS(DECLARE)
#define ROW(n) {#n, fx_##n, ix_fx_##n},
static const struct { const char *name; u64 (*native)(u64 *, u64, u64, u64); void (*guest)(X64MutInstance *, IntegratedCall *); } table[] = {FUNCTIONS(ROW)};
static X64MutInstance inst;
static uint64_t rng = 88172645463325252ULL;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static uint64_t value(void) { const uint64_t r = rnd(); return r >> 62 == 0 ? 0 : r >> 62 == 1 ? ~0ULL : r >> 60 == 8 ? 1ULL << (r & 63) : rnd(); }

int main(int argc, char **argv) {
    char err[256] = "";
    if (argc < 2 || ix_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    long checks = 0;
    IntegratedCall c;
#ifdef HEAP
    if (argc > 2 && !strcmp(argv[2], "heap-end")) {
        static u64 m[2];
        for (int extra = 8; extra >= 0; extra -= 8) {                       /* 32 bytes are enough, 24 are not */
            memset(&c, 0, sizeof c);
            c.buffer = m; c.buffer_size = sizeof m; c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = 1; c.arg[2] = 2; c.arg[3] = (uint64_t)extra;
            ix_fx_heap_end(&inst, &c);
            printf("%d extra bytes\n", extra), fflush(stdout);
        }
        return 0;
    }
#endif
    const int rounds = argc > 2 ? atoi(argv[2]) : 2000;
    for (size_t t = 0; t < sizeof table / sizeof *table; t++)
        for (int r = 0; r < rounds; r++) {
            static _Alignas(16) u64 a[64], b[64];
            for (int i = 0; i < 64; i++) a[i] = b[i] = value();
            memset(&c, 0, sizeof c);
            c.buffer = b; c.buffer_size = sizeof b; c.arg[0] = INTEGRATED_BUFFER;
            for (int i = 1; i < 4; i++) c.arg[i] = value();
            const u64 want = table[t].native(a, c.arg[1], c.arg[2], c.arg[3]);
            table[t].guest(&inst, &c);
            checks += 2;
            if (c.rax != want || memcmp(a, b, sizeof a)) {
                fprintf(stderr, "MISMATCH fx_%s round %d: %llx, native %llx, memory %s\n", table[t].name, r, (u64)c.rax, want, memcmp(a, b, sizeof a) ? "differs" : "same");
                return 1;
            }
        }
    ix_instance_free(&inst);
    printf("%zu functions, %ld checks\n", sizeof table / sizeof *table, checks);
    return 0;
}
