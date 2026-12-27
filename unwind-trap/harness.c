/* Translated functions against native ones of the same name, u64 f(u64 *m, u64 a, u64 b, u64 c). usage: app EXE [ROUNDS]
 * Where the native function calls guest_trap(), the guest must stop with that message; this is tried in child processes. */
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
#define ROW(n) {#n, n, ut_##n},
static const struct { const char *name; u64 (*native)(u64 *, u64, u64, u64); void (*guest)(X64MutInstance *, IntegratedCall *); } table[] = {FUNCTIONS(ROW)};
enum { N = sizeof table / sizeof *table, FORKS = 24 };
static X64MutInstance inst;
static jmp_buf stop;
static const char *volatile reason;
_Noreturn void guest_trap(const char *);
_Noreturn void guest_trap(const char *why) { reason = why; longjmp(stop, 1); }
static uint64_t rng = 88172645463325252ULL;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

static int stops(size_t t, IntegratedCall *c, const char *why) {
    int fd[2];
    char text[4096], want[64];
    size_t n = 0;
    if (pipe(fd)) return 0;
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        dup2(fd[1], 2);
        close(fd[0]);
        table[t].guest(&inst, c);
        _exit(0);
    }
    close(fd[1]);
    for (ssize_t k; n < sizeof text - 1 && (k = read(fd[0], text + n, sizeof text - 1 - n)) > 0;) n += (size_t)k;
    text[n] = 0;
    close(fd[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    snprintf(want, sizeof want, "trap: guest %s trap\n", why);
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT && strstr(text, want)) return 1;
    fprintf(stderr, "%s: status %x, output: %s\n", table[t].name, status, text);
    return 0;
}

int main(int argc, char **argv) {
    char err[256] = "";
    if (argc < 2 || ut_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    const int rounds = argc > 2 ? atoi(argv[2]) : 500;
    static long checks, traps, int3s;
    static volatile size_t t;
    for (t = 0; t < N; t++) {
        static volatile int r, forks;
        static long returned;
        forks = 0;
        returned = 0;
        for (r = 0; r < rounds; r++) {
            static u64 a[64], b[64];
            static IntegratedCall c;
            for (int i = 0; i < 64; i++) a[i] = b[i] = rnd();
            memset(&c, 0, sizeof c);
            c.buffer = b; c.buffer_size = sizeof b; c.arg[0] = INTEGRATED_BUFFER;
            for (int i = 1; i < 4; i++) c.arg[i] = rnd() >> (rnd() & 63);
            if (rnd() & 1) c.arg[rnd() % 3 + 1] &= 7;
            if (setjmp(stop) == 0) {
                const u64 want = table[t].native(a, c.arg[1], c.arg[2], c.arg[3]);
                table[t].guest(&inst, &c);
                checks += 2;
                returned++;
                if (c.rax != want || memcmp(a, b, sizeof a)) {
                    fprintf(stderr, "MISMATCH %s(%llx, %llx, %llx): %llx, native %llx, memory %s\n", table[t].name, (u64)c.arg[1], (u64)c.arg[2],
                            (u64)c.arg[3], (u64)c.rax, want, memcmp(a, b, sizeof a) ? "differs" : "same");
                    return 1;
                }
            } else if (forks < FORKS) {
                forks++;
                traps++;
                int3s += !strcmp(reason, "int3");
                if (!stops(t, &c, reason)) return 1;
            }
        }
        if (!returned) return fprintf(stderr, "%s never returned\n", table[t].name), 1;
#ifdef EXPECT_TRAPS
        if (!forks) return fprintf(stderr, "%s never stopped\n", table[t].name), 1;
#endif
    }
    ut_instance_free(&inst);
    printf("%d functions, %ld comparisons, %ld traps (%ld int3, %ld ud2)\n", N, checks, traps, int3s, traps - int3s);
    return 0;
}
