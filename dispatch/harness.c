/* Offline test: fixture.cpp built for arm64 against its translated Win64 .exe. Usage: exe image.exe [rounds]
 * Callbacks are passed to the translated program as guest addresses (dp_addr_...), to the reference as native pointers. */
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "fixture.h"
#include TRANSLATED_H

static uint64_t rng = 0x243F6A8885A308D3ull;
static uint64_t rnd(void) {
    uint64_t z = (rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static unsigned long total, failed;
static void expect(int ok, const char *what, double got, double want) {
    total++;
    if (!ok && failed++ < 10) printf("  FAIL %s: got %.17g, expected %.17g\n", what, got, want);
}
static void same(const char *what, double got, double want) { expect(!memcmp(&got, &want, 8) || (isnan(got) && isnan(want)), what, got, want); }
static X64MutInstance in;
static uint8_t buf[1024];
static IntegratedCall call(void) {
    IntegratedCall c;
    uint64_t *w = (uint64_t *)&c;
    for (size_t i = 0; i < sizeof c / 8; i++) w[i] = rnd();            /* undefined upper parts are junk */
    c.buffer = buf; c.buffer_size = sizeof buf;
    return c;
}
#define AT(off) (INTEGRATED_BUFFER + (off))
static void arg(IntegratedCall *c, int n, double d) { memcpy(c->ymm[n], &d, 8); }
static double ret(const IntegratedCall *c) { double d; memcpy(&d, c->ymm0, 8); return d; }
static double num(void) { return (double)(int32_t)rnd() * 0x1p-26; }

static const Callback host_cb[] = {cb_add, cb_mul, cb_blend, cb_nested};
__attribute__((unused)) static const uint64_t guest_cb[] = {dp_addr_cb_add, dp_addr_cb_mul, dp_addr_cb_blend, dp_addr_cb_nested};

static void state(void) {
    for (uint32_t i = 0; i < 4; i++) {
        double want = st_state(i);
        IntegratedCall c = call(); c.arg[0] = i; dp_st_state(&in, &c); same("state", ret(&c), want);
    }
}
static void provable(void) {
    uint32_t k = (uint32_t)rnd() % 5, n = (uint32_t)rnd() % 20;
    double a = num(), b = num(), v[20], want;
    want = st_checked(k < 4 ? host_cb[k] : 0, a, b);
    IntegratedCall c;
#ifdef HAVE_st_checked
    c = call(); c.arg[0] = k < 4 ? guest_cb[k] : rnd(); arg(&c, 1, a); arg(&c, 2, b); dp_st_checked(&in, &c); same("st_checked", ret(&c), want);
#endif
    for (int i = 0; i < 20; i++) v[i] = num();
    memcpy(buf, v, sizeof v);
    want = st_fold(k, v, n); c = call(); c.arg[0] = k; c.arg[1] = AT(0); c.arg[2] = n; dp_st_fold(&in, &c); same("st_fold", ret(&c), want);
    want = st_methods(k, a); c = call(); c.arg[0] = k; arg(&c, 1, a); dp_st_methods(&in, &c); same("st_methods", ret(&c), want);
}
#ifndef STRICT
static const Compare host_cmp[] = {cmp_up, cmp_down, cmp_low_byte};
static const uint64_t guest_cmp[] = {dp_addr_cmp_up, dp_addr_cmp_down, dp_addr_cmp_low_byte};

static void dynamic(void) {
    uint32_t k = (uint32_t)rnd() & 3, s = (uint32_t)rnd() % 5, n;
    double a = num(), b = num(), want;
    IntegratedCall c;
    want = dp_apply(host_cb[k], a, b); c = call(); c.arg[0] = guest_cb[k]; arg(&c, 1, a); arg(&c, 2, b); dp_dp_apply(&in, &c); same("dp_apply", ret(&c), want);
    n = dp_register(s, host_cb[k]); c = call(); c.arg[0] = s; c.arg[1] = guest_cb[k]; dp_dp_register(&in, &c); same("dp_register", (uint32_t)c.rax, n);
    s = (uint32_t)rnd() % 5;
    want = dp_fire(s, a); c = call(); c.arg[0] = s; arg(&c, 1, a); dp_dp_fire(&in, &c); same("dp_fire", ret(&c), want);
    want = dp_mixed(s, host_cb[k], b); c = call(); c.arg[0] = s; c.arg[1] = guest_cb[k]; arg(&c, 2, b); dp_dp_mixed(&in, &c); same("dp_mixed", ret(&c), want);
    /* function pointers in objects owned by the caller */
    Listener h[6];
    n = (uint32_t)rnd() % 7;
    for (uint32_t i = 0; i < 6; i++) {
        uint32_t q = (uint32_t)rnd() & 3;
        h[i] = (Listener){host_cb[q], num(), i, q};
        memcpy(buf + i * sizeof *h, &h[i], sizeof *h); memcpy(buf + i * sizeof *h, &guest_cb[q], 8);
    }
    want = dp_notify(h, n, a); c = call(); c.arg[0] = AT(0); c.arg[1] = n; arg(&c, 2, a); dp_dp_notify(&in, &c); same("dp_notify", ret(&c), want);
    for (uint32_t i = 0; i < 6; i++) expect(!memcmp(buf + i * sizeof *h + 8, (uint8_t *)&h[i] + 8, sizeof *h - 8), "listener fields", i, i);
    /* comparator that reads the caller's buffer */
    uint32_t v[24];
    n = (uint32_t)rnd() % 25; k = (uint32_t)rnd() % 3;
    for (int i = 0; i < 24; i++) v[i] = (uint32_t)(rnd() >> (rnd() & 1 ? 32 : 58));
    memcpy(buf, v, sizeof v); dp_sort(v, n, host_cmp[k]);
    c = call(); c.arg[0] = AT(0); c.arg[1] = n; c.arg[2] = guest_cmp[k]; dp_dp_sort(&in, &c); expect(!memcmp(buf, v, sizeof v), "dp_sort", n, n);
    /* virtual methods */
    a = 0.5 + (double)(rnd() & 15); s = (uint32_t)rnd();
    n = dp_spawn(s, a); c = call(); c.arg[0] = s; arg(&c, 1, a); dp_dp_spawn(&in, &c); same("dp_spawn", (uint32_t)c.rax, n);
    want = dp_step(0.03125); c = call(); arg(&c, 0, 0.03125); dp_dp_step(&in, &c); same("dp_step", ret(&c), want);
    for (uint32_t i = 0; i < 4; i++) { s = (uint32_t)rnd() % 9; want = dp_object(s, i); c = call(); c.arg[0] = s; c.arg[1] = i; dp_dp_object(&in, &c); same("dp_object", ret(&c), want); }
}
/* A rejected value must stop the program before any call, with the right reason. Runs in a child process. */
static void rejected(const char *what, uint64_t value, const char *why) {
    for (int way = 0; way < 4; way++) {
        int p[2]; char text[512] = ""; size_t len = 0; ssize_t got; int status = 0;
        fflush(stdout);
        if (pipe(p)) exit(3);
        pid_t pid = fork();
        if (!pid) {
            dup2(p[1], 2); close(p[0]); close(p[1]);
            IntegratedCall c = call();
            if (way == 0) { c.arg[0] = value; dp_dp_apply(&in, &c); }
            if (way == 1) { c.arg[0] = 1; c.arg[1] = value; dp_dp_register(&in, &c); if (!value) _exit(0); c = call(); c.arg[0] = 1; dp_dp_fire(&in, &c); }
            if (way == 2) { memcpy(buf, &value, 8); c.arg[0] = AT(0); c.arg[1] = 1; dp_dp_notify(&in, &c); }
            if (way == 3) { c.arg[0] = AT(0); c.arg[1] = 2; c.arg[2] = value; dp_dp_sort(&in, &c); }
            _exit(0);
        }
        close(p[1]);
        while (len < sizeof text - 1 && (got = read(p[0], text + len, sizeof text - 1 - len)) > 0) len += (size_t)got;
        close(p[0]);
        waitpid(pid, &status, 0);
        int stopped = WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT && strstr(text, why);
        expect(way == 1 && !value ? WIFEXITED(status) && !WEXITSTATUS(status) : stopped, what, way, 0);
    }
}
#endif

int main(int argc, char **argv) {
    char err[256] = "";
    int rounds = argc > 2 ? atoi(argv[2]) : 20000;
    if (dp_instance_init_file(&in, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    IntegratedCall c;
    st_reset(); c = call(); dp_st_reset(&in, &c);
    for (int n = 0; n < rounds; n++) {
        if (n % 40 == 39) { st_reset(); c = call(); dp_st_reset(&in, &c); }
        provable();
#ifndef STRICT
        dynamic();
        if (n % 50 == 0) { uint32_t want = start(); c = call(); dp_start(&in, &c); same("start", (uint32_t)c.rax, want); }
#endif
        state();
    }
#ifndef STRICT
    const char *no = "call target is not in the allowed set";
    rejected("null", 0, "call target is null");
    rejected("function outside the set", dp_addr_cb_other, no);
    rejected("middle of a function", dp_addr_cb_add + 1, no);
    rejected("data address", AT(0), no);
    rejected("host function pointer", (uint64_t)(uintptr_t)host_cb[0], no);
    rejected("truncated address", dp_addr_cb_add & 0xFFFFFFFF, no);
    rejected("all ones", ~0ull, no);
    for (int i = 0; i < 4; i++) rejected("random value", rnd(), no);
#endif
    dp_instance_free(&in);
    printf("  %s: %lu/%lu passed\n", argv[0], total - failed, total);
    return failed != 0;
}
