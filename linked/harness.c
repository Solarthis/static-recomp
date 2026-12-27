/* Native arm64 differential test: fixture.c compiled for arm64 vs. its translated Win64 build. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "fixture.c"
#include LIFTED_H
#ifdef BASE_H
#include BASE_H
#endif

static uint64_t rng = 0x243F6A8885A308D3ull;
static uint64_t rnd(void) {
    uint64_t z = (rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static const uint64_t EDGE[] = {0, 1, 2, 3, 7, 15, 16, 63, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF,
    0x80000000, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFF80000000, ~1ull, ~0ull};
#define NE (sizeof EDGE / sizeof *EDGE)
static uint64_t pick(void) {
    uint64_t r = rnd();
    switch (r & 3) {
    case 0: return EDGE[(r >> 8) % NE];
    case 1: return rnd() >> ((r >> 8) & 63);
    default: return rnd();
    }
}

static unsigned long total, failed;
/* Args go in as raw 64-bit values with random upper halves: Win64 leaves those undefined for
 * narrow types. Results are compared at the declared return width only. */
#define DIFF(T, N, lifted, ref) do { \
    unsigned long bad = 0; \
    for (unsigned long n = 0; n < (N) + NE * NE; n++) { \
        uint64_t a = pick(), b = pick(), c = pick(), d = pick(), e = pick(), f = pick(), g = pick(); \
        if (n < NE * NE) { a = EDGE[n % NE]; b = EDGE[n / NE]; } \
        (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; \
        T x = (T)(lifted), y = (T)(ref); total++; \
        if (x != y && bad++ < 3) printf("  FAIL %s a=%llx b=%llx: got %llx want %llx\n", #ref, \
            (unsigned long long)a, (unsigned long long)b, (unsigned long long)x, (unsigned long long)y); \
    } \
    failed += bad; } while (0)
#define L(fn) LIFTED(fn)(a, b, c, d, e, f, g, 0)
#define LIFTED(fn) lifted_##fn
#define ALL(L) \
    DIFF(int64_t,  20000, L(lk_poly), lk_poly((int64_t)(a), (int64_t)(b))); \
    DIFF(int32_t,  20000, L(lk_lookup), lk_lookup((int32_t)a, (int32_t)b)); \
    DIFF(uint32_t,  2000, L(lk_text_crc), lk_text_crc((uint32_t)a, (uint32_t)b)); \
    DIFF(uint64_t, 20000, L(lk_many), lk_many(a, b, c, d, e, f, g)); \
    DIFF(uint32_t,   300, L(lk_fib), lk_fib((uint32_t)a)); \
    DIFF(int32_t,  20000, L(lk_sort_sum), lk_sort_sum((uint32_t)a)); \
    DIFF(int32_t,  20000, L(lk_classify), lk_classify((uint32_t)a, (int32_t)b)); \
    DIFF(uint64_t, 20000, L(lk_divmix), lk_divmix(a, (int32_t)b)); \
    DIFF(int32_t,  50000, L(lk_signs), lk_signs((int32_t)a, (int32_t)b, (int32_t)c, (int32_t)d, (int16_t)e, (int8_t)f)); \
    DIFF(uint32_t, 20000, L(lk_sign32), lk_sign32((uint32_t)a, (uint32_t)b)); \
    DIFF(uint32_t, 20000, L(lk_sign64), lk_sign64(a, b)); \
    DIFF(uint32_t, 20000, L(lk_names), lk_names((uint32_t)a, (uint32_t)b)); \
    DIFF(uint64_t, 20000, L(lk_outparam), lk_outparam(a))
#define SPECIAL(P) do { \
    DIFF(int32_t, 1000, P##lk_raw_index(a & 15, 0, 0, 0, 0, 0, 0, 0), lk_raw_index((int64_t)(a & 15))); \
    DIFF(uint64_t, 20000, P##lk_raw_div(a, b | 1, 0, 0, 0, 0, 0, 0), lk_raw_div(a, b | 1)); \
    DIFF(uint64_t, 1000, P##lk_deep(a % 500, 0, 0, 0, 0, 0, 0, 0), lk_deep(a % 500)); \
    DIFF(uint64_t, 1000, P##lk_bench((b & ~0xFFFFFFFFull) | (a % 3000), 0, 0, 0, 0, 0, 0, 0), lk_bench((uint32_t)(a % 3000))); } while (0)

/* The call must abort with exactly this message. */
static void traps(const char *what, uint64_t (*fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t),
                  uint64_t a, uint64_t b) {
    int p[2]; char msg[256] = {0};
    fflush(stdout);
    if (pipe(p)) _exit(3);
    pid_t pid = fork();
    if (pid == 0) { dup2(p[1], 2); fn(a, b, 0, 0, 0, 0, 0, 0); _exit(0); }
    close(p[1]);
    ssize_t n = read(p[0], msg, sizeof msg - 1); close(p[0]);
    int st; waitpid(pid, &st, 0);
    total++;
    if (n <= 0 || !WIFSIGNALED(st) || !strstr(msg, what)) { failed++; printf("  FAIL expected trap '%s', got '%s'\n", what, msg); }
}

__attribute__((unused)) static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
#define BENCH(label, reps, arg, expr) do { double best = 1e30; uint64_t acc = 0; \
    for (int r = 0; r < 7; r++) { double t = now(); for (uint64_t i = 0; i < (reps); i++) { uint64_t k = (arg) + 0 * i; __asm__ volatile("" : "+r"(k)); acc += (uint64_t)(expr); } \
        t = (now() - t) / (reps); if (t < best) best = t; } \
    __asm__ volatile("" :: "r"(acc)); printf("  %-26s %12.1f ns/call\n", label, best); } while (0)

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "bench")) {
#ifdef BASE_H
#define THREE(name, reps, arg, fn) \
        BENCH(name " native", reps, arg, fn((uint32_t)k)); \
        BENCH(name " optimized", reps, arg, lifted_##fn(k, 0, 0, 0, 0, 0, 0, 0)); \
        BENCH(name " baseline", reps, arg, base_##fn(k, 0, 0, 0, 0, 0, 0, 0))
        THREE("bench(1e6)", 5, 1000000, lk_bench);
        THREE("fib(20)", 200, 20, lk_fib);
        THREE("sort_sum", 20000, 12345, lk_sort_sum);
#endif
        return 0;
    }
    ALL(L);
    SPECIAL(lifted_);
#ifdef BASE_H
#undef LIFTED
#define LIFTED(fn) base_##fn
    ALL(L);
    SPECIAL(base_);
#endif
    traps("load outside", lifted_lk_raw_index, 1u << 20, 0);
    traps("load outside", lifted_lk_raw_index, (uint64_t)-(1 << 20), 0);
    traps("load outside", lifted_lk_raw_index, 1ull << 62, 0);
    traps("store outside", lifted_lk_raw_write, 0, 0);
    traps("by zero", lifted_lk_raw_div, 5, 0);
    traps("guest stack exhausted", lifted_lk_deep, 1000000, 0);
    printf("  %lu/%lu passed\n", total - failed, total);
    return failed != 0;
}
