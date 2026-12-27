/* Offline test program: fixture_vm.c compiled for arm64 against its translated Win64 build, with state kept across calls.
 * Usage: vm_x x.dll [steps] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "fixture_vm.c"
#include TRANSLATED_H

typedef struct { uint64_t reg[4]; uint32_t steps, mode, bad, events[4]; uint8_t *log; } Native;
static uint64_t rng;
static unsigned long total, failed;
static uint64_t rnd(void) {
    uint64_t z = (rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static void expect(int ok, const char *what, uint64_t x) {
    total++;
    if (!ok && failed++ < 10) printf("  FAIL %s, 0x%llx\n", what, (unsigned long long)x);
}
static void save(Native *n) {
    memcpy(n->reg, g_reg, sizeof g_reg); memcpy(n->events, g_events, sizeof g_events); memcpy(n->log, g_log, LOG_SIZE);
    n->steps = g_steps; n->mode = g_mode; n->bad = g_bad;
}
static void load(const Native *n) {
    memcpy(g_reg, n->reg, sizeof g_reg); memcpy(g_events, n->events, sizeof g_events); memcpy(g_log, n->log, LOG_SIZE);
    g_steps = n->steps; g_mode = n->mode; g_bad = n->bad;
}
static IntegratedCall junk(void) {
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();
    c.buffer = 0; c.buffer_size = 0;
    return c;
}
static uint64_t mix32(uint32_t v) { return rnd() << 32 | v; }
static uint64_t peek(X64MutInstance *in, uint64_t at) { IntegratedCall c = junk(); c.arg[0] = at; sb_vm_peek(in, &c); return c.rax; }
static uint64_t state(X64MutInstance *in, uint32_t i) { IntegratedCall c = junk(); c.arg[0] = mix32(i); sb_vm_state(in, &c); return c.rax; }
static void same_state(X64MutInstance *in, const char *what) {
    for (uint32_t i = 0; i < 11; i++) expect(state(in, i) == vm_state(i), what, i);
}

/* One random call. Code sizes, an unaligned caller buffer and bytes around the results are all checked. */
static void step(X64MutInstance *in) {
    static const uint32_t EDGE[] = {0, 1, 7, 8, 9, 17, 18, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFC, 4, 5};
    uint64_t r = rnd(), v = rnd() >> (rnd() & 63);
    IntegratedCall c = junk();
    if (r % 4 < 2) {
        uint8_t a[700], b[700];
        uint32_t n = (uint32_t)(rnd() % 600), at = (uint32_t)(rnd() % 60);
        for (size_t i = 0; i < sizeof a; i++) a[i] = (uint8_t)rnd();
        for (uint32_t i = 0; i < n; i += 2) if (rnd() & 15) a[i] = (uint8_t)(rnd() % (rnd() & 7 ? 16 : 20));
        memcpy(b, a, sizeof a);
        uint64_t want[4];
        memcpy(want, a + 608 + at, 32);
        uint32_t pc = vm_run(a, n, want);
        memcpy(a + 608 + at, want, 32);
        c.buffer = b; c.buffer_size = sizeof b;
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = mix32(n); c.arg[2] = INTEGRATED_BUFFER + 608 + at;
        sb_vm_run(in, &c);
        expect((uint32_t)c.rax == pc, "vm_run", n);
        expect(!memcmp(a, b, sizeof a), "vm_run caller buffer", n);
    } else if (r % 4 == 2) {
        uint32_t x = rnd() & 3 ? (uint32_t)v : 0;
        c.arg[0] = mix32(x); sb_vm_tick(in, &c);
        expect((uint32_t)c.rax == vm_tick(x), "vm_tick", x);
    } else {
        uint32_t k = rnd() & 3 ? (uint32_t)(rnd() % 12) - 5 : EDGE[rnd() % 14];
        c.arg[0] = mix32(k); c.arg[1] = v; sb_vm_event(in, &c);
        expect(c.rax == vm_event((int32_t)k, v), "vm_event", k);
    }
}
static void same_log(X64MutInstance *in, const char *what) {
    for (uint64_t at = 0; at + 8 <= LOG_SIZE; at += 8) {
        uint64_t v; memcpy(&v, g_log + at, 8);
        if (v || at % 4096 == 0) expect(peek(in, at) == v, what, at);
    }
}

enum { PEEK, POKE, CONST, RUN_IN, RUN_OUT, NULL_INST, FREED, IN_RANGE };
static void traps(X64MutInstance *in, int kind, uint64_t a, const char *want) {
    int p[2]; char text[4096]; size_t n = 0; ssize_t got; int st;
    fflush(stdout);
    if (pipe(p)) exit(2);
    pid_t pid = fork();
    if (!pid) {
        uint8_t code[16] = {0}; IntegratedCall c = junk();
        dup2(p[1], 2); close(p[0]); close(p[1]);
        c.arg[0] = a; c.arg[1] = 0;
        c.buffer = code; c.buffer_size = 16;
        switch (kind) {
        case PEEK: case IN_RANGE: sb_vm_peek(in, &c); break;
        case POKE: sb_vm_poke(in, &c); break;
        case CONST: sb_vm_poke_const(in, &c); break;
        case RUN_IN: c.arg[1] = 16; c.arg[2] = INTEGRATED_BUFFER; sb_vm_run(in, &c); break;
        case RUN_OUT: c.arg[0] = INTEGRATED_BUFFER; c.arg[2] = a; sb_vm_run(in, &c); break;
        case NULL_INST: sb_vm_state(NULL, &c); break;
        case FREED: sb_instance_free(in); sb_vm_state(in, &c); break;
        }
        _exit(0);
    }
    close(p[1]);
    while (n < sizeof text - 1 && (got = read(p[0], text + n, sizeof text - 1 - n)) > 0) n += (size_t)got;
    text[n] = 0; close(p[0]); waitpid(pid, &st, 0);
    int ok = want ? !(WIFEXITED(st) && WEXITSTATUS(st) == 0) && strstr(text, want) : WIFEXITED(st) && WEXITSTATUS(st) == 0;
    expect(ok, want ? want : "allowed access", a);
    if (!ok) printf("    got: %.200s\n", text);
}

int main(int argc, char **argv) {
    X64MutInstance in[2]; Native nat[2], fresh; char err[256] = "";
    int steps = argc > 2 ? atoi(argv[2]) : 40000;
    fresh.log = malloc(LOG_SIZE); save(&fresh);
    size_t clean[2];
    for (int i = 0; i < 2; i++) {
        if (sb_instance_init_file(&in[i], argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
        clean[i] = sb_instance_allocated_pages(&in[i]);
        nat[i].log = malloc(LOG_SIZE); save(&nat[i]);
    }
    /* two instances take turns and must not see each other's globals */
    for (int turn = 0; turn < 10; turn++) {
        int i = turn & 1;
        load(&nat[i]); rng = (uint64_t)turn * 77 + 1;
        for (int s = 0; s < steps / 10; s++) { step(&in[i]); if (s % 16 == 0) same_state(&in[i], "state"); }
        same_state(&in[i], "state after a turn");
        save(&nat[i]);
    }
    for (int i = 0; i < 2; i++) { load(&nat[i]); same_log(&in[i], "log"); }
    size_t used = sb_instance_allocated_pages(&in[0]);
    expect(used > clean[0] && used <= 4096, "pages in use", used);
    /* reset one: all globals initial, pages released, the other untouched; then a replay gives the native results */
    expect(sb_instance_reset(&in[0]) == 0, "reset", 0);
    expect(sb_instance_allocated_pages(&in[0]) == clean[0], "pages after reset", sb_instance_allocated_pages(&in[0]));
    load(&fresh); same_state(&in[0], "state after reset"); same_log(&in[0], "log after reset");
    load(&nat[1]); same_state(&in[1], "other instance after reset");
    load(&fresh); rng = 1;
    for (int s = 0; s < steps / 10; s++) step(&in[0]);
    same_state(&in[0], "state after replay"); same_log(&in[0], "log after replay");

    /* bounds */
    const char *ld = "load outside", *sto = "store outside";
    traps(&in[0], IN_RANGE, 0, 0); traps(&in[0], IN_RANGE, LOG_SIZE - 8, 0);
    traps(&in[0], PEEK, LOG_SIZE + (1 << 20), ld); traps(&in[0], PEEK, 1ull << 40, ld);
    traps(&in[0], PEEK, 0ull - (1 << 24), ld);
    traps(&in[0], POKE, LOG_SIZE + (1 << 20), sto); traps(&in[0], POKE, 1ull << 40, sto);
    traps(&in[0], CONST, 0, "read-only"); traps(&in[0], CONST, 7, "read-only");
    traps(&in[0], RUN_IN, 0, ld); traps(&in[0], RUN_IN, INTEGRATED_BUFFER + 2 * INTEGRATED_BUFFER_SIZE, ld);
    traps(&in[0], RUN_OUT, 0, sto); traps(&in[0], RUN_OUT, INTEGRATED_BUFFER + 2 * INTEGRATED_BUFFER_SIZE, sto);
    traps(&in[0], RUN_OUT, INTEGRATED_BUFFER + 8, "x64 ");      /* 32 bytes into the last 8 of a 16-byte buffer */
    traps(&in[0], NULL_INST, 0, "NULL or freed"); traps(&in[0], FREED, 0, "NULL or freed");
    for (int i = 0; i < 2; i++) { sb_instance_free(&in[i]); free(nat[i].log); }
    free(fresh.log);
    printf("  %s: %lu/%lu passed\n", argv[1], total - failed, total);
    return failed != 0;
}
