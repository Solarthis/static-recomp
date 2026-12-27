/* Native arm64 differential test. -DCALLBACKS selects the callback image, else the image without callbacks.
 *   harness IMAGE test [ROUNDS]     random comparison with the reference, lifecycle, isolation, reset, 4 threads
 *   harness IMAGE run STEP...       one instance; STEP is a lifecycle name or function:a:b:c (hex); prints each result */
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include TRANSLATED_H
#include "config.h"          /* written by test_tls_runtime.py: addresses, sizes, FUNCTIONS(X), REFERENCE_FUNCTIONS(X) */

typedef uint64_t u64;
typedef void (*Guest)(X64MutInstance *, IntegratedCall *);
typedef u64 (*Native)(u64, u64);
static const struct { const char *name; Guest fn; } k_fn[] = {
#define X(n) {#n, tr_##n},
    FUNCTIONS(X)
#undef X
};
#define X(n) u64 ref_##n(u64, u64);
REFERENCE_FUNCTIONS(X)
#undef X
static const struct { const char *name; Guest fn; Native ref; } k_ref[] = {
#define X(n) {#n, tr_##n, ref_##n},
    REFERENCE_FUNCTIONS(X)
#undef X
};
#define COUNT(a) (sizeof(a) / sizeof *(a))
void ref_reset(void);
#ifdef CALLBACKS
void ref_notify(uint32_t reason);
#endif

static const char *g_image;
static void on_abort(int s) { (void)s; _exit(134); }                /* a trap, without a crash report */
static _Atomic u64 g_checks, g_fails;
static void chk(const char *what, u64 got, u64 want) {
    atomic_fetch_add(&g_checks, 1);
    if (got != want && atomic_fetch_add(&g_fails, 1) < 20)
        fprintf(stderr, "FAIL %s: got %llx, want %llx\n", what, (unsigned long long)got, (unsigned long long)want);
}
static u64 call(X64MutInstance *inst, Guest fn, u64 a, u64 b, u64 c) {
    IntegratedCall ev;
    memset(&ev, 0, sizeof ev);
    ev.arg[0] = a; ev.arg[1] = b; ev.arg[2] = c;
    fn(inst, &ev);
    return ev.rax;
}
static void open_instance(X64MutInstance *inst) {
    char err[256] = "";
    if (tr_instance_init_file(inst, g_image, err, sizeof err)) { fprintf(stderr, "init: %s\n", err); exit(3); }
}
static u64 rnd(u64 *s) { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; return *s * 0x2545F4914F6CDD1Dull; }
static u64 value(u64 *s) { u64 r = rnd(s); return r & 1 ? rnd(s) : (r >> 8) % 40; }

#ifdef CALLBACKS
static u64 seen_tid(X64MutInstance *inst) { (void)inst; return 0; }
/* Random walk over lifecycle calls, guest calls and resets. The model knows the state and the expected return codes. */
static void walk(X64MutInstance *inst, u64 seed, int rounds) {
    enum { PROCESS = 1, THREAD = 2, FINISHED = 4 };
    unsigned st = 0;
    ref_reset();
    for (int i = 0; i < rounds; i++) {
        const u64 r = rnd(&seed) % 100;
        if (r < 2) {
            chk("reset", (u64)tr_instance_reset(inst), 0); ref_reset(); st = 0;
        } else if (r < 14 || !(st & PROCESS)) {
            int want = -2, got = 0;
            uint32_t reason = (uint32_t)(rnd(&seed) & 3);
            if (reason == 0 && rnd(&seed) % 4) reason = 1;
            switch (reason) {
                case 1: if (!st) { want = 0; st = PROCESS; } got = x64tls_attach_process(inst); break;
                case 2: if (st == PROCESS) { want = 0; st |= THREAD; } got = x64tls_attach_thread(inst); break;
                case 3: if (st == (PROCESS | THREAD)) { want = 0; st = PROCESS; } got = x64tls_detach_thread(inst); break;
                default: if (st & PROCESS) { want = 0; st = FINISHED; } got = x64tls_detach_process(inst); break;
            }
            chk("lifecycle result", (u64)(int64_t)got, (u64)(int64_t)want);
            if (!want) ref_notify(reason);
            if (st == FINISHED) { chk("reset", (u64)tr_instance_reset(inst), 0); ref_reset(); st = 0; }
        } else {
            const size_t f = rnd(&seed) % COUNT(k_ref);
            const u64 a = value(&seed), b = value(&seed);
            chk(k_ref[f].name, call(inst, k_ref[f].fn, a, b, 0), k_ref[f].ref(a, b));
        }
        if (st & PROCESS) chk("digest", call(inst, tr_cx_digest, 0, 0, 0), ref_cx_digest(0, 0));
    }
    chk("reset", (u64)tr_instance_reset(inst), 0); ref_reset();
}
static void single(void) {
    X64MutInstance a, b;
    open_instance(&a); open_instance(&b);
    ref_reset();
    chk("too early", (u64)(int64_t)x64tls_attach_thread(&a), (u64)-2);
    chk("attach", (u64)x64tls_attach_process(&a), 0); ref_notify(1);
    chk("twice", (u64)(int64_t)x64tls_attach_process(&a), (u64)-2);
    chk("digest", call(&a, tr_cx_digest, 0, 0, 0), ref_cx_digest(0, 0));
    chk("order", call(&a, tr_cx_seed, 0, 0, 0), 17 * 31 + 26);
    chk("log 0", call(&a, tr_cx_log, 0, 0, 0), 1ull << 60 | 1ull << 56 | IMAGE_BASE);
    chk("log 1", call(&a, tr_cx_log, 1, 0, 0), 2ull << 60 | 1ull << 56 | IMAGE_BASE);
    chk("work", call(&a, tr_cx_work, 5, 6, 0), ref_cx_work(5, 6));
    const u64 before = call(&a, tr_cx_digest, 0, 0, 0);
    chk("attach b", (u64)x64tls_attach_process(&b), 0);                 /* b is not touched by a and the other way round */
    chk("b is fresh", call(&b, tr_cx_seed, 0, 0, 0), 17 * 31 + 26);
    chk("b is fresh", call(&b, tr_cx_log, 2, 0, 0), 0);
    chk("a is kept", call(&a, tr_cx_digest, 0, 0, 0), before);
    tr_instance_free(&b);
    chk("freed", (u64)(int64_t)x64tls_attach_process(&b), (u64)-1);
    chk("no instance", (u64)(int64_t)x64tls_detach_process(NULL), (u64)-1);
    tr_instance_free(&a);
    ref_reset();
}
#else
static u64 seen_tid(X64MutInstance *inst) { return call(inst, tr_tb_rax_48, 0, 0, 0); }
static void walk(X64MutInstance *inst, u64 seed, int rounds) {
    ref_reset();
    for (int i = 0; i < rounds; i++) {
        const size_t f = rnd(&seed) % COUNT(k_ref);
        const u64 a = value(&seed), b = value(&seed);
        chk(k_ref[f].name, call(inst, k_ref[f].fn, a, b, 0), k_ref[f].ref(a, b));
        if (i % 16 == 0) chk("digest", call(inst, tr_ft_digest, a, b, 0), ref_ft_digest(a, b));
        if (i % 700 == 699) { chk("reset", (u64)tr_instance_reset(inst), 0); ref_reset(); }
    }
    chk("reset", (u64)tr_instance_reset(inst), 0); ref_reset();
}
static uint8_t g_model[TLS_TOTAL];
static u64 model_rmw(u64 off, unsigned n, u64 v, int add) {
    u64 old = 0, now;
    memcpy(&old, g_model + off, n);
    now = add ? old + v : v;
    memcpy(g_model + off, &now, n);
    return old;
}
/* The block byte by byte against the template in the file, then random access of every width against a model. */
static void block(X64MutInstance *inst) {
    static const Guest rd[] = {tr_op_read8, tr_op_read16, tr_op_read32, tr_op_read64}, wr[] = {tr_op_write8, tr_op_write16, tr_op_write32, tr_op_write64},
        xa[] = {tr_op_xadd8, tr_op_xadd16, tr_op_xadd32, tr_op_xadd64}, xc[] = {tr_op_xchg8, tr_op_xchg16, tr_op_xchg32, tr_op_xchg64};
    u64 seed = 99;
    memset(g_model, 0, sizeof g_model);
    FILE *f = fopen(g_image, "rb");
    if (!f || fseek(f, TLS_RAW_OFF, SEEK_SET) || fread(g_model, 1, TLS_RAW, f) != TLS_RAW) exit(3);
    fclose(f);
    for (u64 o = 0; o < TLS_TOTAL; o++) chk("template", call(inst, tr_op_read8, o, 0, 0), g_model[o]);
    for (int i = 0; i < 6000; i++) {
        const unsigned k = (unsigned)(rnd(&seed) & 3), n = 1u << k;
        const u64 any = rnd(&seed) % (TLS_TOTAL - n + 1), off = rnd(&seed) % (TLS_TOTAL / n) * n, v = rnd(&seed), mask = ~0ull >> (64 - 8 * n);
        u64 m = 0;
        switch (rnd(&seed) % 9) {
            case 0: memcpy(&m, g_model + any, n); chk("read", call(inst, rd[k], any, 0, 0), m); break;
            case 1: call(inst, wr[k], any, v, 0); memcpy(g_model + any, &v, n); break;
            case 2: chk("xadd", call(inst, xa[k], off, v, 0), model_rmw(off, n, v & mask, 1)); break;
            case 3: chk("xchg", call(inst, xc[k], off, v, 0), model_rmw(off, n, v & mask, 0)); break;
            case 4: {
                const u64 q = off & ~7ull;
                memcpy(&m, g_model + q, 8);
                const u64 want = v & 1 ? m : v;
                chk("cmpxchg", call(inst, tr_op_cmpxchg64, q, v, want), m);
                if (want == m) memcpy(g_model + q, &v, 8);
                break;
            }
            case 5: {
                const u64 q = off & ~7ull;
                memcpy(&m, g_model + q, 8);
                switch (v & 3) {
                    case 0: call(inst, tr_op_lock_inc, q, 0, 0); m++; break;
                    case 1: call(inst, tr_op_lock_dec, q, 0, 0); m--; break;
                    case 2: call(inst, tr_op_lock_add, q, v, 0); m += v; break;
                    default: call(inst, tr_op_lock_or, q, v, 0); m |= v; break;
                }
                call(inst, tr_op_lock_and, q, ~v, 0); m &= ~v;
                memcpy(g_model + q, &m, 8);
                break;
            }
            case 6: {
                uint8_t out[32];
                IntegratedCall ev;
                memset(&ev, 0, sizeof ev);
                const u64 w = rnd(&seed) % (TLS_TOTAL - 31);
                ev.arg[0] = w; ev.arg[1] = INTEGRATED_BUFFER; ev.buffer = out; ev.buffer_size = sizeof out;
                tr_op_read256(inst, &ev);
                chk("read256", (u64)memcmp(out, g_model + w, 32), 0);
                break;
            }
            case 7: memcpy(&m, g_model + (off & ~7ull), 8); chk("load at", call(inst, tr_op_load_at, BLOCK_BASE + (off & ~7ull), 0, 0), m); break;
            default: chk("xadd at", call(inst, tr_op_xadd_at, BLOCK_BASE + (off & ~7ull), v, 0), model_rmw(off & ~7ull, 8, v, 1)); break;
        }
    }
    for (u64 o = 0; o < TLS_TOTAL; o++) chk("block", call(inst, tr_op_read8, o, 0, 0), g_model[o]);
}
static void teb(X64MutInstance *inst, u64 tid) {
#define WANT(off) ((off) == 0x08 ? STACK_BASE + STACK_SIZE : (off) == 0x10 ? STACK_BASE : (off) == 0x30 ? TEB_BASE : (off) == 0x48 ? tid : ARRAY_BASE)
#define X(n, off) chk(#n, call(inst, tr_##n, 0, 0, 0), WANT(off));
    TEB_LOADS(X)
#undef X
    static const u64 off[] = {0x08, 0x10, 0x30, 0x48, 0x58};
    for (size_t i = 0; i < 5; i++) chk("TEB field", call(inst, tr_op_teb_read, off[i], 0, 0), WANT(off[i]));
    chk("gs:[30] -> [58] -> [0]", call(inst, tr_op_teb_chain, 0, 0, 0), BLOCK_BASE);
    chk("self chain", call(inst, tr_op_teb_self_chain, 0, 0, 0), tid);
    chk("slot 0", call(inst, tr_op_slot_read, 0, 0, 0), BLOCK_BASE);
    chk("by index", call(inst, tr_op_by_index, 0, 0, 0), BLOCK_BASE);
    chk("rsp in stack limits", call(inst, tr_op_on_stack, 0, 0, 0), 1);
    u64 s = 5;
    for (int i = 0; i < 200; i++) {
        const u64 a = value(&s), b = value(&s);
        chk("flags kept", call(inst, tr_op_flags, a, b, 0), a < b);
        chk("carry kept", call(inst, tr_op_carry, a, b, 0), a + b < a);
    }
}
static void single(void) {
    X64MutInstance a, b;
    open_instance(&a); open_instance(&b);
    teb(&a, FIRST_TID); teb(&b, FIRST_TID + 1);
    for (int pass = 0; pass < 2; pass++) {                       /* index: 0xFFFFFFFF in the file, 0 for the guest */
        chk("index", call(&a, tr_op_index, 0, 0, 0), 0);
        chk("beside", call(&a, tr_op_beside_index, 0x55, 0, 0), 0x77);     /* the first write copies the page */
        chk("index", call(&a, tr_op_index, 0, 0, 0), 0);
        chk("beside", call(&a, tr_op_beside_index, 1, 0, 0), 0x55);
        chk("b unchanged", call(&b, tr_op_beside_index, 0x77, 0, 0), 0x77);
        chk("reset", (u64)tr_instance_reset(&a), 0);
    }
    const u64 fresh = call(&b, tr_ft_digest, 0, 0, 0);
    block(&a);
    chk("isolated", call(&b, tr_ft_digest, 0, 0, 0), fresh);
    chk("reset", (u64)tr_instance_reset(&a), 0);
    chk("reset restores all", call(&a, tr_ft_digest, 0, 0, 0), fresh);
    chk("id after reset", seen_tid(&a), FIRST_TID);
    chk("attach", (u64)x64tls_attach_process(&a), 0);            /* no callbacks: the helpers only keep the order */
    chk("attach twice", (u64)(int64_t)x64tls_attach_process(&a), (u64)-2);
    chk("detach", (u64)x64tls_detach_process(&a), 0);
    chk("still callable", call(&a, tr_ft_digest, 0, 0, 0), fresh);
    tr_instance_free(&a); tr_instance_free(&b);
    chk("freed", (u64)(int64_t)x64tls_attach_process(&a), (u64)-1);
}
#endif

typedef struct { int id, rounds; u64 tid; } Worker;
static _Atomic int g_ready;
static void *worker(void *p) {
    Worker *w = p;
    X64MutInstance inst;
    open_instance(&inst);
    atomic_fetch_add(&g_ready, 1);
    while (atomic_load(&g_ready) < 4) { }                        /* all four run at the same time */
    for (int turn = 0; turn < 3; turn++) {
        walk(&inst, 0x9E3779B97F4A7C15ull * (u64)(w->id + 1) + (u64)turn, w->rounds);
        const u64 tid = seen_tid(&inst);
        if (turn) chk("thread id is stable", tid, w->tid);
        w->tid = tid;
    }
    tr_instance_free(&inst);
    return NULL;
}
static void threads(int rounds) {
    pthread_t t[4];
    Worker w[4];
    for (int i = 0; i < 4; i++) { w[i] = (Worker){i, rounds, 0}; if (pthread_create(&t[i], NULL, worker, &w[i])) exit(3); }
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
#ifndef CALLBACKS
    for (int i = 0; i < 4; i++) for (int j = 0; j < i; j++) chk("ids differ", w[i].tid != w[j].tid && w[i].tid >= FIRST_TID, 1);
#endif
}

static int run(int n, char **steps) {
    X64MutInstance inst;
    open_instance(&inst);
    for (int i = 0; i < n; i++) {
        const char *s = steps[i];
        long long out = 0;
        if (!strcmp(s, "attach_process")) out = x64tls_attach_process(&inst);
        else if (!strcmp(s, "attach_thread")) out = x64tls_attach_thread(&inst);
        else if (!strcmp(s, "detach_thread")) out = x64tls_detach_thread(&inst);
        else if (!strcmp(s, "detach_process")) out = x64tls_detach_process(&inst);
        else if (!strcmp(s, "reset")) out = tr_instance_reset(&inst);
        else {
            char name[40] = "";
            unsigned long long v[3] = {0, 0, 0};
            Guest fn = NULL;
            sscanf(s, "%39[^:]:%llx:%llx:%llx", name, &v[0], &v[1], &v[2]);
            for (size_t k = 0; k < COUNT(k_fn); k++) if (!strcmp(name, k_fn[k].name)) fn = k_fn[k].fn;
            if (!fn) { fprintf(stderr, "no function %s\n", name); return 4; }
            out = (long long)call(&inst, fn, v[0], v[1], v[2]);
        }
        printf("%llx\n", (unsigned long long)out);
        fflush(stdout);
    }
    tr_instance_free(&inst);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    g_image = argv[1];
    signal(SIGABRT, on_abort);
    if (!strcmp(argv[2], "run")) return run(argc - 3, argv + 3);
    const int rounds = argc > 3 ? atoi(argv[3]) : 2000;
    single();
    X64MutInstance inst;
    open_instance(&inst);
    walk(&inst, 12345, rounds);
    tr_instance_free(&inst);
    threads(rounds);
    printf("%llu checks, %llu failed\n", (unsigned long long)g_checks, (unsigned long long)g_fails);
    return g_fails != 0;
}
