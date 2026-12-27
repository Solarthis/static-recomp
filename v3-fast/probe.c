/* Every access goes to registry-v3's translation and to the one with inline checks. They must agree on the value, on stopping, and on
 * the message. After ../fast-runtime/probe.c, with TLS callbacks. usage: probe x.exe ROUNDS POINT...
 * Points are hexadecimal guest addresses; the first is that of the TLS index. */
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include BASE_H
#include FAST_H
#define EACH(X) X(base) X(fast)
#define TLS(p) int p##_x64tls_attach_process(X64MutInstance *); int p##_x64tls_attach_thread(X64MutInstance *); \
    int p##_x64tls_detach_thread(X64MutInstance *); int p##_x64tls_detach_process(X64MutInstance *);
EACH(TLS)
typedef void Entry(X64MutInstance *, IntegratedCall *);
static X64MutInstance base, fast;
static sigjmp_buf back;
static int log_file, screen;
static uint64_t rng = 99;
static uint64_t rnd(void) { uint64_t z = (rng += 0x9E3779B97F4A7C15ull); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static void aborted(int s) { (void)s; siglongjmp(back, 1); }
typedef struct { uint64_t rax; int stopped; char text[200]; } Result;
static Result run(X64MutInstance *m, Entry *f, uint64_t a, uint64_t b, uint64_t c) {
    static Result r;
    memset(&r, 0, sizeof r);
    if (!sigsetjmp(back, 1)) {
        IntegratedCall k;
        memset(&k, 0, sizeof k);
        k.arg[0] = a; k.arg[1] = b; k.arg[2] = c;
        f(m, &k);
        r.rax = k.rax;
    } else {
        r.stopped = 1;
        fflush(stderr);
        lseek(log_file, 0, SEEK_SET);
        if (read(log_file, r.text, sizeof r.text - 1) < 0) r.text[0] = 0;
        if (ftruncate(log_file, 0) || lseek(log_file, 0, SEEK_SET)) exit(7);
    }
    return r;
}
static unsigned long total, stopped, failed;
static Result last, last_fast;
static uint64_t both(const char *what, Entry *bf, Entry *ff, uint64_t a, uint64_t b, uint64_t c) {
    const Result x = run(&base, bf, a, b, c), y = run(&fast, ff, a, b, c);
    const int bad = x.stopped != y.stopped || x.rax != y.rax || strcmp(x.text, y.text) || (x.stopped && !strstr(x.text, "trap"));
    total++; stopped += (unsigned long)x.stopped; failed += (unsigned long)bad;
    if (bad && failed < 10) dprintf(screen, "  FAIL %s(%llx, %llu): %d %llx %s / %d %llx %s\n", what, a, b, x.stopped, x.rax, x.text, y.stopped, y.rax, y.text);
    last = x; last_fast = y;
    return x.rax;
}
#define BOTH(f, a, b, c) both(#f, base_pr_##f, fast_pr_##f, a, b, c)
static void same(const char *what, int ok) { total++; if (!ok && failed++ < 10) dprintf(screen, "  FAIL %s\n", what); }
static void closed(const char *when) {                        /* entries outside attach_process ... detach_process */
    BOTH(load, INTEGRATED_BUFFER, 1, 0);
    same(when, last.stopped && strstr(last.text, "x64tls_attach_process"));
}
static void both_are(const char *what, uint64_t want) { same(what, !last.stopped && !last_fast.stopped && last.rax == want && last_fast.rax == want); }
/* What the guest must see, whatever the two translations agree on: 0 in the index, the file's bytes around it. */
static void index_is_zero(uint64_t at) {
    const size_t b = base_instance_allocated_pages(&base), f = fast_instance_allocated_pages(&fast);
    BOTH(load, at - 8, 1, 0);                                  /* the table of the inline checks exists from here on */
    for (uint32_t n = 1; n <= 4; n *= 2) for (uint32_t o = 0; o + n <= 4; o++) { BOTH(load, at + o, n, 0); both_are("_tls_index is 0", 0); }
    BOTH(load, at - 4, 8, 0); both_are("_tls_index is 0 after the bytes before it", 0xA5A5A5A5u);
    BOTH(load, at, 8, 0); both_are("_tls_index is 0 before the bytes after it", 0x5A5A5A5Aull << 32);
    same("reading _tls_index makes no page", b == base_instance_allocated_pages(&base) && f == fast_instance_allocated_pages(&fast));
}
static void attach(uint64_t index) {
    closed("an entry before the TLS callbacks stops");
    if (sigsetjmp(back, 1)) { dprintf(screen, "  FAIL a TLS callback stopped\n"); exit(1); }
    same("attach", !base_x64tls_attach_process(&base) && !fast_x64tls_attach_process(&fast));
    BOTH(seen, 0, 0, 0); both_are("the TLS callback has seen 0 in _tls_index", 0);
    index_is_zero(index);
    same("the callback has run once", BOTH(events, 0, 0, 0) == 1);
}
int main(int argc, char **argv) {
    static const uint32_t sizes[6] = {1, 2, 4, 8, 16, 32};
    char err[256] = "", name[] = "/tmp/v3-fast-probe.XXXXXX";
    uint64_t block[24] = {0}, size[24] = {0}, point[400];
    int points = 0;
    if (argc < 4 || base_instance_init_file(&base, argv[1], err, sizeof err) || fast_instance_init_file(&fast, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    const long rounds = strtol(argv[2], 0, 10);
    for (int k = 3; k < argc && points < 380; k++) point[points++] = strtoull(argv[k], 0, 16);
    const uint64_t heap = base_HEAP_BASE, end = heap + base_HEAP_SIZE, fixed[] = {0, heap, end, INTEGRATED_BUFFER, 0x7ff000000000ull, 0x7ff000010000ull, 0ull - 32, (uint64_t)(uintptr_t)&base};
    for (int k = 0; k < 8; k++) point[points++] = fixed[k];
    signal(SIGABRT, aborted);
    screen = dup(2); log_file = mkstemp(name); unlink(name);
    dup2(log_file, 2);
    attach(point[0]);
    /* every size at every offset around every point: first untouched, then after a write next to it */
    for (int pass = 0; pass < 2; pass++)
        for (int k = 0; k < points; k++) {
            if (pass) BOTH(store, point[k] + (k % 2 ? 40 : 0ull - 48), 8, rnd());
            for (int o = -34; o < 34; o++) for (int s = 0; s < 6; s++) {
                if (pass && o % 5 == 0) BOTH(store, point[k] + (uint64_t)(int64_t)o, sizes[s], rnd());
                BOTH(load, point[k] + (uint64_t)(int64_t)o, sizes[s], 0);
            }
        }
    base_instance_reset(&base); fast_instance_reset(&fast);
    attach(point[0]);
    BOTH(store, point[0] + 4, 4, 0x5A5A5A5A);                  /* now the page is a copy of the instance */
    index_is_zero(point[0]);
    for (long n = 0; n < rounds; n++) {                        /* a changing heap, freed blocks included */
        const uint32_t k = rnd() % 24, how = rnd() % 16, s = sizes[rnd() % 6];
        if (how < 2) { if (block[k]) BOTH(free, block[k], 0, 0); size[k] = rnd() % 300; block[k] = BOTH(malloc, size[k], 0, 0); }
        else if (how == 2) { BOTH(free, block[k], 0, 0); if (rnd() % 2) block[k] = 0; }
        else if (how == 3 && block[k]) { const uint64_t m = 1 + rnd() % 400, p = BOTH(realloc, block[k], m, 0); if (p) { block[k] = p; size[k] = m; } }
        else {
            uint64_t a = block[k] + (rnd() % 3 ? rnd() % (size[k] + 1) : size[k] - s + rnd() % 5 - 2);
            if (how == 4) a = point[rnd() % (uint64_t)points] + rnd() % 9000 - 4500;
            if (how == 5) a = heap + rnd() % 8192;
            if (rnd() % 2) BOTH(store, a, s, rnd()); else BOTH(load, a, s, 0);
        }
        if (n % 64 == 0)
            same("heap and pages", !base_instance_heap_check(&base) && !fast_instance_heap_check(&fast) && base_instance_heap_blocks(&base) == fast_instance_heap_blocks(&fast)
                 && base_instance_allocated_pages(&base) == fast_instance_allocated_pages(&fast));
        if (n % 4096 == 4095) { base_instance_reset(&base); fast_instance_reset(&fast); attach(point[0]); BOTH(load, block[k], 1, 0); memset(block, 0, sizeof block); }
    }
    same("thread events", !base_x64tls_attach_thread(&base) && !fast_x64tls_attach_thread(&fast) && !base_x64tls_detach_thread(&base) && !fast_x64tls_detach_thread(&fast));
    BOTH(events, 0, 0, 0);
    same("detach", !base_x64tls_detach_process(&base) && !fast_x64tls_detach_process(&fast));
    closed("an entry after detach_process stops");
    base_instance_free(&base); fast_instance_free(&fast);
    BOTH(load, INTEGRATED_BUFFER, 1, 0);                       /* a freed instance */
    printf("  %s: %lu/%lu agree, %lu of them stopped\n", strrchr(argv[0], '/') + 1, total - failed, total, stopped);
    return failed || stopped < 1000 || stopped * 10 > total * 9;
}
