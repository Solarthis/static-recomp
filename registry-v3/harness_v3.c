/* fixture_v3.dll against the same code built for ARM64. usage: app DLL diff ROUNDS | early | dispatch ADDRESS [tail]
 * -DFUNCTIONS(X)=X(a) X(b)…: u64 f(u64 *m, u64 a, u64 b, u64 c); -DWIDE: also v3_wide with 12 arguments.
 * Where the native code traps, the guest must stop with the same message; this is tried in child processes. */
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include TRANSLATED_H
typedef unsigned long long u64;
#define DECLARE(n) u64 n(u64 *, u64, u64, u64);
FUNCTIONS(DECLARE)
u64 v3_wide(u64 *, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64);
void v3_callback(void *, unsigned, void *);
void ref_state(int);
extern u64 ref_clock;
#define ROW(n) {#n, n, rv3_##n},
static const struct { const char *name; u64 (*native)(u64 *, u64, u64, u64); void (*guest)(X64MutInstance *, IntegratedCall *); } table[] = {FUNCTIONS(ROW)};
enum { ROWS = sizeof table / sizeof *table, FORKS = 24 };
#ifdef WIDE
enum { N = ROWS + 1 };
#else
enum { N = ROWS };
#endif
static X64MutInstance inst;
static jmp_buf stop;
static const char *volatile reason;
_Noreturn void guest_trap(const char *);
_Noreturn void guest_trap(const char *why) { reason = why; longjmp(stop, 1); }
static uint64_t rng = 88172645463325252ULL;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

static u64 native(size_t t, u64 *m, const uint64_t *v) {
    if (t < ROWS) return table[t].native(m, v[1], v[2], v[3]);
    return v3_wide(m, v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11]);
}
static u64 guest(size_t t, u64 *m, size_t size, const uint64_t *v) {
#ifdef WIDE
    if (t == ROWS) {
        IntegratedWideCall w;
        memset(&w, 0, sizeof w);
        w.buffer = m; w.buffer_size = size; w.arg[0] = INTEGRATED_BUFFER; w.arg_count = 12;
        for (int i = 1; i < 12; i++) w.arg[i] = v[i];
        rv3_wide_v3_wide(&inst, &w);
        return w.rax;
    }
#endif
    IntegratedCall c;
    memset(&c, 0, sizeof c);
    c.buffer = m; c.buffer_size = size; c.arg[0] = INTEGRATED_BUFFER;
    for (int i = 1; i < 4; i++) c.arg[i] = v[i];
    table[t].guest(&inst, &c);
    return c.rax;
}
static int stops(size_t t, u64 *m, size_t size, const uint64_t *v, const char *why) {
    int fd[2], status = 0;
    char text[4096], want[64];
    size_t n = 0;
    if (pipe(fd)) return 0;
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        dup2(fd[1], 2);
        close(fd[0]);
        guest(t, m, size, v);
        _exit(0);
    }
    close(fd[1]);
    for (ssize_t k; n < sizeof text - 1 && (k = read(fd[0], text + n, sizeof text - 1 - n)) > 0;) n += (size_t)k;
    text[n] = 0;
    close(fd[0]);
    waitpid(pid, &status, 0);
    snprintf(want, sizeof want, "trap: guest %s trap\n", why);
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT && strstr(text, want)) return 1;
    fprintf(stderr, "function %zu: status %x instead of a %s trap, output: %s\n", t, status, why, text);
    return 0;
}

int main(int argc, char **argv) {
    char err[256] = "";
    const char *mode = argc > 2 ? argv[2] : "";
    if (argc < 3 || rv3_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    u64 m[64] = {0};
    if (!strcmp(mode, "early")) {                       /* before the TLS callbacks */
        const uint64_t v[12] = {0};
        guest(0, m, sizeof m, v);
        return fprintf(stderr, "returned\n"), 1;
    }
    if (x64tls_attach_process(&inst)) return fprintf(stderr, "attach\n"), 3;
#ifdef DISPATCH
    if (!strcmp(mode, "dispatch") && argc > 3) {
        IntegratedCall c;
        memset(&c, 0, sizeof c);
        c.arg[0] = strtoull(argv[3], NULL, 0); c.arg[1] = 1000; c.arg[2] = 7;
#ifdef WIDE                                             /* the target of a jump may read any argument of the caller */
        if (argc > 4) {
            IntegratedWideCall w;
            memset(&w, 0, sizeof w);
            for (int i = 0; i < 3; i++) w.arg[i] = c.arg[i];
            w.arg_count = 12;
            rv3_wide_v3_tail_any(&inst, &w);
            c.rax = w.rax;
        } else
#endif
        rv3_v3_dispatch(&inst, &c);
        printf("returned %llu\n", (u64)c.rax);
        return 0;
    }
#endif
    v3_callback(NULL, 1, NULL);
    const int rounds = argc > 3 ? atoi(argv[3]) : 200;
    static long checks, traps, int3s;
    static volatile size_t t;
    static volatile int r;
    static int forks[N];
    static long returned[N];
    for (r = 0; r < rounds; r++) {                      /* interleaved, as all functions share state */
        for (t = 0; t < N; t++) {
            static u64 a[64], b[64];
            static uint64_t v[12];
            static u64 clock;
            for (int i = 0; i < 64; i++) a[i] = b[i] = rnd();
            for (int i = 1; i < 12; i++) v[i] = rnd() >> (rnd() & 63);
            if (rnd() & 1) v[rnd() % 11 + 1] &= 7;
            ref_state(0);
            clock = ref_clock;
            if (setjmp(stop) == 0) {
                const u64 want = native(t, a, v), got = guest(t, b, sizeof b, v);
                checks += 2;
                returned[t]++;
                if (got != want || memcmp(a, b, sizeof a)) {
                    int i = 0;
                    while (i < 63 && a[i] == b[i]) i++;
                    return fprintf(stderr, "MISMATCH %s round %d: %llx, native %llx; m[%d] %llx, native %llx\n", t < ROWS ? table[t].name : "v3_wide", r, got, want, i, b[i], a[i]), 1;
                }
            } else {
                ref_state(1);
                ref_clock = clock;
                if (forks[t] < FORKS) {
                    forks[t]++;
                    traps++;
                    int3s += !strcmp(reason, "int3");
                    if (!stops(t, b, sizeof b, v, reason)) return 1;
                }
            }
        }
    }
    for (size_t i = 0; i < N; i++) if (!returned[i]) return fprintf(stderr, "function %zu never returned\n", i), 1;
    v3_callback(NULL, 0, NULL);
    if (x64tls_detach_process(&inst)) return fprintf(stderr, "detach\n"), 3;
    rv3_instance_free(&inst);
    printf("%d functions, %ld comparisons, %ld traps (%ld int3, %ld ud2)\n", N, checks, traps, int3s, traps - int3s);
    return 0;
}
