/* Offline test: fixture.cpp built for arm64 against the program translated from the .exe, with run-time dispatch. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fixture.h"
#include TRANSLATED_H
static uint64_t rng = 0x452821E638D01377ull;
static uint64_t rnd(void) { uint64_t z = (rng += 0x9E3779B97F4A7C15ull); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static unsigned long total, failed;
#define expect(ok, what) do { total++; if (!(ok) && failed++ < 10) printf("  FAIL %s (line %d)\n", what, __LINE__); } while (0)
static X64MutInstance in, other;
static _Alignas(16) uint8_t buf[1024], ref[1024];
typedef void Entry(X64MutInstance *, IntegratedCall *);
static IntegratedCall fresh(uint64_t a, uint64_t b, uint64_t c) {
    IntegratedCall k;
    uint64_t *w = (uint64_t *)&k;
    for (size_t n = 0; n < sizeof k / 8; n++) w[n] = rnd();
    k.buffer = buf; k.buffer_size = sizeof buf;
    k.arg[0] = a; k.arg[1] = b; k.arg[2] = c;
    return k;
}
/* arguments by position: integers from a, b, c, one double at position p */
static IntegratedCall go(X64MutInstance *i, Entry *f, uint64_t a, uint64_t b, uint64_t c, int p, double d) {
    IntegratedCall k = fresh(a, b, c);
    if (p >= 0) memcpy(k.ymm[p], &d, 8);
    f(i, &k);
    return k;
}
#define U(f, ...) ((uint32_t)go(&in, tr_##f, __VA_ARGS__).rax)
static double dbl(IntegratedCall k) { double d; memcpy(&d, k.ymm0, 8); return d; }
#define D(f, ...) dbl(go(&in, tr_##f, __VA_ARGS__))
static int same(double a, double b) { return !memcmp(&a, &b, 8); }
static double num(void) { return (double)(int32_t)rnd() * 0x1p-26; }
#define BUF INTEGRATED_BUFFER
static void rows(void) { for (int i = 0; i < 40; i++) { Row r = {(uint32_t)rnd() % 50, (uint32_t)rnd() % 5, num()}; memcpy(ref + 16 * i, &r, 16); } memcpy(buf, ref, sizeof buf); }
static void compare(int rounds) {
    static const Handler native[2] = {cb_count, cb_nested};
    static const uint64_t guest[2] = {tr_addr_cb_count, tr_addr_cb_nested};
    uint32_t subs = 0, id[14] = {0};
    for (int n = 0; n < rounds; n++) {
        uint32_t a = (uint32_t)rnd(), i = a >> 8 & 15, k = a >> 12 & 7, j = rnd() % 14, r;
        double x = num(), y;
        if (id[j]) { r = rg_unsubscribe(id[j]); expect(U(rg_unsubscribe, id[j], 0, 0, -1, 0) == r && r == 1, "unsubscribe"); id[j] = 0; subs--; }
        else if (k < 5) { id[j] = rg_subscribe(k & 3, x); expect(U(rg_subscribe, k & 3, 0, 0, 1, x) == id[j], "subscribe"); subs++; }
        else { id[j] = rg_subscribe_with(native[k & 1], x); expect(U(rg_subscribe_with, guest[k & 1], 0, 0, 1, x) == id[j], "subscribe with"); subs++; }
        r = rg_publish(a & 1023, x); expect(U(rg_publish, a & 1023, 0, 0, 1, x) == r, "publish");
        if (id[i % 14]) { y = rg_subscriber(id[i % 14]); expect(same(y, D(rg_subscriber, id[i % 14], 0, 0, -1, 0)), "subscriber"); }
        rows(); r = rg_sort((Row *)ref, a % 41, k % 3); expect(U(rg_sort, BUF, a % 41, k % 3, -1, 0) == r && !memcmp(buf, ref, sizeof buf), "sort");
        rows(); r = rg_sort_with((Row *)ref, a % 41, cmp_weight); expect(U(rg_sort_with, BUF, a % 41, tr_addr_cmp_weight, -1, 0) == r && !memcmp(buf, ref, sizeof buf), "sort with");
        if (a & 1) { r = rg_spawn(k, x); expect(U(rg_spawn, k, 0, 0, 1, x) == r, "spawn"); } else { r = rg_remove(i); expect(U(rg_remove, i, 0, 0, -1, 0) == r, "remove"); }
        y = rg_update(0.03125); expect(same(y, D(rg_update, 0, 0, 0, 0, 0.03125)), "update");
        i = rnd() & 15; y = rg_measure(i, a & 3); expect(same(y, D(rg_measure, i, a & 3, 0, -1, 0)), "measure");
        r = rg_select(a % 5, a >> 4); expect(U(rg_select, a % 5, a >> 4, 0, -1, 0) == r, "select");
        y = rg_apply(i, x); expect(same(y, D(rg_apply, i, 0, 0, 1, x)), "apply");
        y = rg_filter(x); expect(same(y, D(rg_filter, 0, 0, 0, 0, x)), "filter");
        y = x < 0 ? -x : x; double z = rg_library(k, y, i); expect(same(z, D(rg_library, k, i, i, 1, y)), "library");
        for (int m = 0; m < 5; m++) { double v = num(); memcpy(ref + 8 * m, &v, 8); }
        memcpy(buf, ref, sizeof buf); y = rg_seven(a & 1, (double *)ref); expect(same(y, D(rg_seven, a & 1, BUF, 0, -1, 0)), "seven arguments");
        for (int m = 0; m < 64; m++) { float v = (float)((int32_t)rnd() >> 16) * 0.0625f; memcpy(ref + 4 * m, &v, 4); }
        memcpy(buf, ref, sizeof buf); y = rg_kernel(a & 1, (float *)ref, a >> 1 & 63); expect(same(y, D(rg_kernel, a & 1, BUF, a >> 1 & 63, -1, 0)), "kernel");
        y = rg_call(un_half, x); expect(same(y, D(rg_call, tr_addr_un_half, 0, 0, 1, x)), "call"); y = rg_tail(un_half, x); expect(same(y, D(rg_tail, tr_addr_un_half, 0, 0, 1, x)), "tail");
        expect(U(rg_live, 0, 0, 0, -1, 0) == rg_live(), "live objects");
        if (n % 256 == 255) {
            uint64_t s = start(); expect(go(&in, tr_start, 0, 0, 0, -1, 0).rax == s && (uint32_t)rg_live() == 0, "start");
            memset(id, 0, sizeof id); subs = 0;
            expect(tr_instance_heap_blocks(&in) == 0 && tr_instance_heap_check(&in) == 0, "every object was freed");
        }
    }
    (void)subs;
    rg_clear(); U(rg_clear, 0, 0, 0, -1, 0);
    expect(tr_instance_heap_blocks(&in) == 0 && tr_instance_heap_check(&in) == 0, "nothing is left");
}
static uint64_t want;
static void *thread(void *image) {
    X64MutInstance *i = calloc(1, sizeof *i);
    char err[256];
    uintptr_t bad = tr_instance_init_file(i, image, err, sizeof err) != 0;
    for (int n = 0; n < 60 && !bad; n++) { IntegratedCall k = {0}; tr_start(i, &k); bad = k.rax != want; }
    tr_instance_free(i); free(i);
    return (void *)bad;
}
int main(int argc, char **argv) {
    char err[256] = "";
    int rounds = argc > 2 ? atoi(argv[2]) : 2000;
    if (tr_instance_init_file(&in, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    if (argc > 4) {                                    /* one call through a given address */
        uint64_t a = !strcmp(argv[4], "host") ? (uint64_t)(uintptr_t)un_half : !strcmp(argv[4], "host_stack") ? (uint64_t)(uintptr_t)err
            : !strcmp(argv[4], "host_entry") ? (uint64_t)(uintptr_t)tr_un_half : !strcmp(argv[4], "buffer") ? BUF : strtoull(argv[4], 0, 0);
        const char *m = argv[3];
        double d = 0;
        memset(buf, 0, sizeof buf);
        if (!strcmp(m, "call")) d = D(rg_call, a, 0, 0, 1, 9.0);
        else if (!strcmp(m, "tail")) d = D(rg_tail, a, 0, 0, 1, 9.0);
        else if (!strcmp(m, "sort")) d = U(rg_sort_with, BUF, 9, a, -1, 0);
        else if (!strcmp(m, "object")) { U(rg_subscribe_with, a, 0, 0, 1, 1.0); d = U(rg_publish, 1, 0, 0, 1, 1.0); }
        else return 3;
        printf("returned %.17g\n", d);
        return 0;
    }
    compare(rounds);
    /* instances share functions, not callbacks: each has its own table */
    expect(!tr_instance_init_file(&other, argv[1], err, sizeof err), "second instance");
    U(rg_select, 0, 1, 0, -1, 0);
    expect(D(rg_apply, 0, 0, 0, 1, 6.0) == 36 && dbl(go(&other, tr_rg_apply, 0, 0, 0, 1, 6.0)) == 3, "writable tables are separate");
    go(&other, tr_rg_subscribe_with, tr_addr_cb_count, 0, 0, 1, 1.0);
    expect(tr_instance_heap_blocks(&other) == 1 && tr_instance_heap_blocks(&in) == 0, "objects are separate");
    expect(!tr_instance_reset(&in) && D(rg_apply, 0, 0, 0, 1, 6.0) == 3, "reset restores the table");
    tr_instance_free(&other);
    rg_clear(); want = start(); expect(go(&in, tr_start, 0, 0, 0, -1, 0).rax == want, "start after reset");
    pthread_t t[2]; void *bad;
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, thread, argv[1]);
    for (int i = 0; i < 2; i++) { pthread_join(t[i], &bad); expect(!bad, "parallel instances"); }
    tr_instance_free(&in);
    printf("  %s: %lu/%lu passed\n", argv[0], total - failed, total);
    return failed != 0;
}
