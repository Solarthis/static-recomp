/* Offline test: fixture.c built for arm64 against the program translated from the .exe with a guest heap. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fixture.h"
#include TRANSLATED_H
static uint64_t rng = 0xA4093822299F31D0ull;
static uint64_t rnd(void) { uint64_t z = (rng += 0x9E3779B97F4A7C15ull); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static unsigned long total, failed;
#define expect(ok, what) do { total++; if (!(ok) && failed++ < 10) printf("  FAIL %s (line %d)\n", what, __LINE__); } while (0)
static X64MutInstance in, other;
static uint8_t buf[256];
typedef void Entry(X64MutInstance *, IntegratedCall *);
static IntegratedCall run(X64MutInstance *i, Entry *f, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    IntegratedCall k;
    uint64_t *w = (uint64_t *)&k;
    for (size_t n = 0; n < sizeof k / 8; n++) w[n] = 0xF00DF00DF00DF00Dull * (n + 1);
    k.buffer = buf; k.buffer_size = sizeof buf;
    k.arg[0] = a; k.arg[1] = b; k.arg[2] = c; k.arg[3] = d;
    f(i, &k);
    return k;
}
#define G(name, ...) G_(name, __VA_ARGS__, 0, 0, 0, 0)
#define G_(name, a, b, c, d, ...) (run(&in, tr_hp_##name, (uint64_t)(a), (uint64_t)(b), (uint64_t)(c), (uint64_t)(d)).rax)
static double as_double(const IntegratedCall *k) { double d; memcpy(&d, k->ymm0, 8); return d; }
static int same(double a, double b) { return !memcmp(&a, &b, 8); }
#define END (tr_HEAP_BASE + tr_HEAP_SIZE)
#define WHOLE (tr_HEAP_SIZE - 48)                      /* the largest block an empty heap can give */
#define SMALL (tr_HEAP_SIZE <= 1 << 20)
static void clean(const char *what) {
    expect(tr_instance_heap_blocks(&in) == 0 && tr_instance_heap_bytes(&in) == 0, what);
    expect(tr_instance_heap_check(&in) == 0, "heap bookkeeping");
}
/* the same calls in both programs */
static void compare(int rounds) {
    for (int n = 0; n < rounds; n++) {
        uint32_t a = (uint32_t)rnd(), key = a % 500, op = a >> 9 & 15;
        double v = (double)(int32_t)rnd() * 0x1p-20;
        IntegratedCall k = {0}; k.arg[0] = key; memcpy(k.ymm[1], &v, 8);
        uint32_t r = hp_put(key, v); tr_hp_put(&in, &k); expect((uint32_t)k.rax == r, "put");
        key = rnd() % 500; k = run(&in, tr_hp_get, key, 0, 0, 0); expect(same(hp_get(key), as_double(&k)), "get");
        if (op < 7) { key = rnd() % 500; r = hp_remove(key); expect((uint32_t)G(remove, key) == r, "remove"); }
        for (int j = 0; j < 5; j++) { int32_t x = (int32_t)rnd() >> 8; r = hp_push(x); expect((uint32_t)G(push, x) == r, "push"); }
        if (n % 50 == 49) { int32_t x = (int32_t)rnd() >> 9; r = hp_filter(x); expect((uint32_t)G(filter, x) == r, "filter"); }
        for (int j = 0; j < 4; j++) {
            uint32_t o = rnd() % 6, i = rnd() & 63, s = rnd() % 8 ? rnd() % 300 : rnd() % 9000; uint64_t seed = rnd(), q = hp_slot(o, i, s, seed);
            expect(G(slot, o, i, s, seed) == q, "slot"); expect(G(slot_digest, i) == hp_slot_digest(i), "slot contents");
        }
        if (n % 16 == 0) {
            uint32_t m = rnd() % 14 + 1; k = (IntegratedCall){0}; k.arg[0] = m; memcpy(k.ymm[1], &v, 8);
            double w = hp_matrix(m, v); tr_hp_matrix(&in, &k); expect(same(w, as_double(&k)), "matrix");
            for (size_t i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)rnd();
            expect(G(text, INTEGRATED_BUFFER, m * 5) == hp_text(buf, m * 5), "text");
            expect(G(tree, m * 20, a) == hp_tree(m * 20, a), "tree");
            expect(G(table_digest, 0) == hp_table_digest(), "table"); expect(G(array_digest, 0) == hp_array_digest(), "array");
#ifdef EXTRA
            expect(G(vector, m * 7, a) == hp_vector(m * 7, a), "vector"); expect(G(atomic, m) == hp_atomic(m), "atomic");
#endif
        }
        if (n % 400 == 399) for (uint32_t i = 0; i < 64; i++) expect(G(slot_digest, i) == hp_slot_digest(i), "all slots");
        if (n % (SMALL ? 20 : 1000) == 0) expect(tr_instance_heap_check(&in) == 0, "heap bookkeeping");
    }
    expect(tr_instance_heap_blocks(&in) > 50, "blocks are live");
    for (uint32_t i = 0; i < 64; i++) { hp_slot(3, i, 0, 0); G(slot, 3, i); }
    hp_table_clear(); G(table_clear, 0); hp_array_clear(); G(array_clear, 0);
    clean("everything was freed");
    for (int i = 0; i < 3; i++) { expect(run(&in, tr_start, 0, 0, 0, 0).rax == start(), "start"); clean("start leaves nothing"); }
}
/* the allocator against a model: position, size and contents of every block */
typedef struct { uint64_t at, n; uint8_t fill; } Block;
static Block block[200];
static void fresh(const Block *b, uint64_t from, uint8_t want) {
    if (from < b->n) { expect(G(peek, b->at + from, 1) == want, "new bytes"); expect(G(peek, b->at + b->n - 1, 1) == want, "new bytes at the end"); }
}
static void kept(const Block *b, uint64_t n) {
    if (!n) return;
    expect(G(peek, b->at, 1) == b->fill && G(peek, b->at + n - 1, 1) == b->fill && G(peek, b->at + rnd() % n, 1) == b->fill, "contents");
}
static void model(int rounds) {
    uint64_t live = 0, bytes = 0, full = 0, moved = 0, grown = 0;
    for (int r = 0; r < rounds; r++) {
        Block *b = &block[rnd() % 200], old = *b;
        uint64_t n = rnd() % 4 ? rnd() % 200 : rnd() % 3 ? rnd() % (tr_HEAP_SIZE / 200) : rnd() % (tr_HEAP_SIZE / 8), p;
        switch (rnd() % 4) {
        case 0: case 1:
            if (b->at) { kept(b, b->n); G(free, b->at); live--; bytes -= b->n; *b = (Block){0}; }
            else {
                int zero = rnd() & 1;
                p = zero ? G(calloc, 1, n) : G(malloc, n);
                if (!p) { full++; break; }
                *b = (Block){p, n, (uint8_t)(rnd() | 1)}; live++; bytes += n;
                fresh(b, 0, zero ? 0 : 0xCD);
                G(fill, p, b->fill, n);
            }
            break;
        case 2:
            if (!b->at || !n) break;
            p = G(realloc, b->at, n);
            if (!p) { full++; kept(b, b->n); break; }                  /* the old block is unchanged */
            moved += p != b->at; grown += p == b->at && n > b->n + 16;
            b->at = p; b->n = n; bytes += n - old.n;
            kept(b, n < old.n ? n : old.n); fresh(b, old.n, 0xCD);
            G(fill, p, b->fill, n);
            break;
        default: if (b->at) kept(b, b->n);
        }
        if (b->at) {
            expect(b->at % 16 == 0 && b->at >= tr_HEAP_BASE && b->at + b->n <= END, "alignment and range");
            for (int i = 0; i < 200; i++) if (&block[i] != b && block[i].at) expect(b->at + b->n + 16 <= block[i].at || block[i].at + block[i].n + 16 <= b->at, "blocks are apart");
        }
        expect(tr_instance_heap_blocks(&in) == live && tr_instance_heap_bytes(&in) == bytes, "counters");
        if (r % (SMALL ? 16 : 2000) == 0) expect(tr_instance_heap_check(&in) == 0, "heap bookkeeping");
    }
    expect(moved && grown && full, "moves, growth in place and refusals all happened");
    for (int i = 0; i < 200; i++) if (block[i].at) { kept(&block[i], block[i].n); G(free, block[i].at); block[i] = (Block){0}; }
    clean("model: everything was freed");
}
static void edges(void) {
    uint64_t p, q, r = 0;
    static const uint64_t much[] = {tr_HEAP_SIZE, tr_HEAP_SIZE + 1, 1ull << 32, 1ull << 63, UINT64_MAX - 15, UINT64_MAX};
    p = G(malloc, 40); G(fill, p, 0x5A, 40);
    for (int i = 0; i < 6; i++) {
        expect(!G(malloc, much[i]) && !G(calloc, 1, much[i]) && !G(calloc, much[i], 1) && !G(realloc, 0, much[i]), "too large");
        expect(!G(realloc, p, much[i]) && G(peek, p + 32, 8) == 0x5A5A5A5A5A5A5A5Aull && tr_instance_heap_bytes(&in) == 40, "failed realloc keeps the block");
    }
    expect(!G(calloc, 1ull << 32, 1ull << 32) && !G(calloc, 3, 0x5555555555555556ull) && !G(calloc, UINT64_MAX, UINT64_MAX), "count * size overflows");
    G(free, p); G(free, 0); clean("edges 1");
    /* the exact limit */
    p = G(malloc, WHOLE); expect(p && !G(malloc, 1) && !G(malloc, 0), "one block can take everything"); G(poke, p + WHOLE - 8, 77, 8); expect(G(peek, p + WHOLE - 8, 8) == 77, "last bytes");
    expect(!G(realloc, p, WHOLE + 1) && G(peek, p + WHOLE - 8, 8) == 77, "cannot grow further");
    q = G(realloc, p, 100); expect(q == p && (r = G(malloc, WHOLE / 2)), "shrinking gives memory back"); G(free, r);
    q = G(realloc, p, WHOLE); expect(q == p, "growing in place"); G(free, p); expect(!G(calloc, 1, WHOLE + 1), "no more than the limit"); clean("edges 2");
    /* zero sizes, realloc as malloc and free */
    p = G(malloc, 0); q = G(calloc, 0, 8); expect(p && q && p != q && tr_instance_heap_blocks(&in) == 2 && tr_instance_heap_bytes(&in) == 0, "blocks of no size are distinct");
    p = G(realloc, p, 24); expect(p && !G(realloc, p, 0) && tr_instance_heap_blocks(&in) == 1, "realloc to nothing frees"); G(free, q);
    p = G(realloc, 0, 10); expect(p && G(peek, p + 9, 1) == 0xCD, "realloc of null allocates"); G(free, p); clean("edges 3");
    /* reuse: a freed place is given out again and its old contents are not visible */
    p = G(malloc, 100); q = G(malloc, 100); G(fill, p, 0x77, 100); G(free, p); r = G(malloc, 100); expect(r == p && G(peek, r + 50, 8) == 0xCDCDCDCDCDCDCDCDull, "reuse");
    G(free, r); r = G(calloc, 25, 4); expect(r == p && G(peek, r + 92, 8) == 0, "calloc clears reused memory"); G(free, r); G(free, q); clean("edges 4");
    /* neighbours merge in every order */
    for (int o = 0; o < 6; o++) {
        static const uint8_t order[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
        uint64_t b[3]; for (int i = 0; i < 3; i++) b[i] = G(malloc, 1000 + i * 77);
        for (int i = 0; i < 3; i++) { G(free, b[order[o][i]]); expect(tr_instance_heap_check(&in) == 0, "merge"); }
        p = G(malloc, WHOLE); expect(p != 0, "free neighbours merge"); G(free, p);
    }
    /* exhaustion by many blocks: the exact number, twice */
    static const uint32_t size[] = {16, 40, 1000, 5000};
    for (int i = SMALL ? 0 : 2; i < 4; i++) {
        uint64_t want = (tr_HEAP_SIZE / 16 - 2) / (1 + (size[i] + 15) / 16);
        expect(G(exhaust, size[i], UINT64_MAX) == want && G(exhaust, size[i], UINT64_MAX) == want, "exhaustion"); clean("exhaustion");
    }
    /* accesses that end exactly at the end of a block, all widths */
    for (uint64_t n = 32; n < 80; n++) { p = G(malloc, n); for (uint32_t w = 1; w <= 32; w *= 2) for (uint64_t o = 0; o + w <= n; o++) G(peek, p + o, w); G(poke, p + n - 8, n, 8); expect(G(peek, p + n - 8, 8) == n, "end of block"); G(free, p); }
    clean("edges 5");
}
static void reset_and_isolation(const char *image) {
    char err[256];
    uint64_t p = G(malloc, 64), q;
    G(poke, p, 1234, 8); G(push, 5); G(slot, 0, 3, 50, 9);
    expect(!tr_instance_init_file(&other, image, err, sizeof err), "second instance");
    expect(tr_instance_heap_blocks(&other) == 0, "the second heap is empty");
    q = run(&other, tr_hp_malloc, 64, 0, 0, 0).rax;
    expect(q == p, "instances use the same guest addresses");
    run(&other, tr_hp_poke, q, 999, 8, 0);
    expect(G(peek, p, 8) == 1234 && run(&other, tr_hp_peek, q, 8, 0, 0).rax == 999, "but not the same memory");
    expect(!tr_instance_reset(&in) && tr_instance_heap_blocks(&in) == 0, "reset frees the heap");
    expect(run(&other, tr_hp_peek, q, 8, 0, 0).rax == 999 && tr_instance_heap_blocks(&other) == 1, "the other instance is unaffected");
    expect(G(slot_digest, 3) == 0 && (uint32_t)G(push, 6) == 1, "globals are fresh too"); G(array_clear, 0); clean("after reset");
    q = G(malloc, 64); expect(q == p && G(peek, q, 8) == 0xCDCDCDCDCDCDCDCDull, "nothing is left from before the reset"); G(free, q);
    tr_instance_free(&other); tr_instance_free(&other);
}
/* one instance per thread */
static uint64_t want;
static void *thread(void *image) {
    X64MutInstance *i = calloc(1, sizeof *i);
    char err[256];
    uintptr_t bad = tr_instance_init_file(i, image, err, sizeof err) != 0;
    for (int n = 0; n < 20 && !bad; n++) {
        IntegratedCall k = {0};
        tr_start(i, &k); bad = k.rax != want || tr_instance_heap_blocks(i);
        k = (IntegratedCall){0}; k.arg[0] = 5000; k.arg[1] = 9; tr_hp_exhaust(i, &k); bad |= k.rax != 9;
    }
    tr_instance_free(i); free(i);
    return (void *)bad;
}
int main(int argc, char **argv) {
    char err[256] = "";
    int rounds = argc > 2 ? atoi(argv[2]) : 3000;
    if (tr_instance_init_file(&in, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    if (argc > 3) {                                    /* one mistake: must stop the program */
        uint64_t p = G(malloc, 40), q = G(malloc, 40), z = G(malloc, 0), o = argc > 4 ? strtoull(argv[4], 0, 0) : 0, w = argc > 5 ? strtoull(argv[5], 0, 0) : 0;
        G(fill, p, 7, 40); G(fill, q, 7, 40);
        const char *m = argv[3];
        if (!strcmp(m, "peek")) G(peek, p + o, w);
        else if (!strcmp(m, "poke")) G(poke, p + o, 1, w);
        else if (!strcmp(m, "peek_empty")) G(peek, z, 1);
        else if (!strcmp(m, "peek_at")) G(peek, o, w);
        else if (!strcmp(m, "peek_freed")) { G(free, p); G(peek, p, 1); }
        else if (!strcmp(m, "peek_moved")) { G(realloc, p, 5000); G(poke, p, 1, 8); }
        else if (!strcmp(m, "peek_shrunk")) { G(realloc, p, 17); G(peek, p + 17, 1); }
        else if (!strcmp(m, "peek_reset")) { tr_instance_reset(&in); G(peek, p, 1); }
        else if (!strcmp(m, "free_reset")) { tr_instance_reset(&in); G(free, p); }
        else if (!strcmp(m, "free_twice")) { G(free, p); G(free, p); }
        else if (!strcmp(m, "free_merged")) { G(free, p); G(free, q); G(free, q); }
        else if (!strcmp(m, "free_inside")) G(free, p + o);
        else if (!strcmp(m, "free_at")) G(free, o);
        else if (!strcmp(m, "realloc_at")) G(realloc, o, 8);
        else if (!strcmp(m, "realloc_inside")) G(realloc, p + o, w);
        else if (!strcmp(m, "realloc_freed")) { G(free, p); G(realloc, p, 8); }
        else if (!strcmp(m, "free_global")) G(free, tr_addr_hp_free);
        else if (!strcmp(m, "free_buffer")) G(free, INTEGRATED_BUFFER);
        else if (!strcmp(m, "fake_head")) { G(poke, p, 0xF1F1F1F1F1F1F1F1ull, 8); G(poke, p + 8, 0xF1F1F1F1F1F1F1F1ull, 8); G(free, p + 16); }
        else if (!strcmp(m, "fill")) G(fill, p, 1, w);
        else if (!strcmp(m, "copy")) G(copy, q, p, w);
        else if (!strcmp(m, "copy_out")) G(copy, INTEGRATED_BUFFER, p, w);
        else if (!strcmp(m, "length")) G(length, p);
        else if (!strcmp(m, "other")) { if (tr_instance_init_file(&other, argv[1], err, sizeof err)) return 2; run(&other, tr_hp_peek, p, 8, 0, 0); }
        else if (!strcmp(m, "other_free")) { if (tr_instance_init_file(&other, argv[1], err, sizeof err)) return 2; run(&other, tr_hp_free, p, 0, 0, 0); }
#ifdef EXTRA
        else if (!strcmp(m, "atomic")) G(atomic_at, p + o);
#endif
        else return 3;
        printf("not stopped\n");
        return 0;
    }
    expect(tr_instance_heap_blocks(&in) == 0 && tr_instance_heap_check(&in) == 0, "no heap before the first allocation");
    edges();
    compare(rounds);
    model(rounds * 4);
    edges();
    reset_and_isolation(argv[1]);
    want = run(&in, tr_start, 0, 0, 0, 0).rax;
    pthread_t t[2]; void *bad;
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, thread, argv[1]);
    for (int i = 0; i < 2; i++) { pthread_join(t[i], &bad); expect(!bad, "parallel instances"); }
    tr_instance_free(&in);
    printf("  %s: %lu/%lu passed\n", argv[0], total - failed, total);
    return failed != 0;
}
