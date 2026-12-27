/* fixture_c.c, translated from Win64 code, against the same source built for arm64. usage: app EXE [ROUNDS] */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H
typedef unsigned long long u64;
#ifdef NO_SWITCH
#define SWITCH(X)
#else
#define SWITCH(X) X(switch)
#endif
#ifdef HEAP
#define HEAPS(X) X(heap)
#else
#define HEAPS(X)
#endif
#define FUNCTIONS(X) X(locals) X(exits) X(recurse) SWITCH(X) X(avx32) X(avx64) X(nested) X(big) X(big_avx) X(isa) HEAPS(X)
#define DECLARE(n) u64 fc_##n(u64 *, u64, u64, u64);
FUNCTIONS(DECLARE)
u64 fc_wide16(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64);
#define ROW(n) {#n, fc_##n, fs_fc_##n},
static const struct { const char *name; u64 (*native)(u64 *, u64, u64, u64); void (*guest)(X64MutInstance *, IntegratedCall *); } table[] = {FUNCTIONS(ROW)};
static X64MutInstance inst;
static uint64_t rng = 88172645463325252ULL;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

int main(int argc, char **argv) {
    char err[256] = "";
    if (argc < 2 || fs_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    const int rounds = argc > 2 ? atoi(argv[2]) : 500;
    long checks = 0;
    for (size_t t = 0; t < sizeof table / sizeof *table; t++)
        for (int r = 0; r < rounds; r++) {
            static u64 a[64], b[64];
            IntegratedCall c;
            for (int i = 0; i < 64; i++) a[i] = b[i] = rnd();
            memset(&c, 0, sizeof c);
            c.buffer = b; c.buffer_size = sizeof b; c.arg[0] = INTEGRATED_BUFFER;
            for (int i = 1; i < 4; i++) c.arg[i] = rnd() >> (rnd() & 63);
            const u64 want = table[t].native(a, c.arg[1], c.arg[2], c.arg[3]);
            table[t].guest(&inst, &c);
            checks += 2;
            if (c.rax != want || memcmp(a, b, sizeof a)) {
                fprintf(stderr, "MISMATCH fc_%s round %d: %llx, native %llx, memory %s\n", table[t].name, r, (u64)c.rax, want, memcmp(a, b, sizeof a) ? "differs" : "same");
                return 1;
            }
        }
#ifdef WIDE
    for (int r = 0; r < rounds; r++) {
        IntegratedWideCall w;
        memset(&w, 0, sizeof w);
        uint64_t *v = w.arg;
        for (int i = 0; i < 16; i++) v[i] = rnd();
        w.arg_count = 16;
        const u64 want = fc_wide16(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], v[14], v[15]);
        fs_wide_fc_wide16(&inst, &w);
        checks++;
        if (w.rax != want) return fprintf(stderr, "MISMATCH fc_wide16: %llx, native %llx\n", (u64)w.rax, want), 1;
    }
#endif
    fs_instance_free(&inst);
    printf("%zu functions, %ld comparisons\n", sizeof table / sizeof *table, checks);
    return 0;
}
