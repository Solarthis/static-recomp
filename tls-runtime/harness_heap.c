/* harness_heap IMAGE [early]: the image of fixture_heap.c as a wide_entry program. early = wide entry before attach. */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include TRANSLATED_H
static int fails, checks;
static void on_abort(int s) { (void)s; _exit(134); }
static void chk(const char *what, uint64_t got, uint64_t want) {
    checks++;
    if (got != want) { fails++; fprintf(stderr, "FAIL %s: got %llx, want %llx\n", what, (unsigned long long)got, (unsigned long long)want); }
}
static uint64_t get(X64MutInstance *inst, uint64_t i) {
    IntegratedCall c;
    memset(&c, 0, sizeof c);
    c.arg[0] = i;
    tr_hx_get(inst, &c);
    return c.rax;
}
int main(int argc, char **argv) {
    X64MutInstance a, b;
    char err[256] = "";
    IntegratedWideCall w;
    memset(&w, 0, sizeof w);
    for (uint64_t i = 0; i < 10; i++) w.arg[i] = i + 2;
    w.arg_count = 10;
    signal(SIGABRT, on_abort);
    if (argc < 2 || tr_instance_init_file(&a, argv[1], err, sizeof err) || tr_instance_init_file(&b, argv[1], err, sizeof err)) return 3;
    if (argc > 2) { tr_wide_hx_wide(&a, &w); return 0; }
    for (int turn = 0; turn < 3; turn++) {
        chk("no blocks", tr_instance_heap_blocks(&a), 0);
        chk("attach", (uint64_t)x64tls_attach_process(&a), 0);
        chk("one block", tr_instance_heap_blocks(&a), 1);
        chk("b has none", tr_instance_heap_blocks(&b), 0);
        chk("both callbacks", get(&a, 1), 103);
        tr_wide_hx_wide(&a, &w);
        chk("ten arguments", w.rax, 6 + 3 + 4 * 2 + 5 * 3 + 6 * 4 + 7 * 5 + 8 * 6 + 9 * 7 + 10 * 8 + 11 * 9 + 2);
        chk("heap check", (uint64_t)tr_instance_heap_check(&a), 0);
        if (turn == 1) chk("detach", (uint64_t)x64tls_detach_process(&a), 0);       /* frees it; the reset drops it otherwise */
        if (turn == 1) chk("freed", tr_instance_heap_blocks(&a), 0);
        chk("reset", (uint64_t)tr_instance_reset(&a), 0);
    }
    tr_instance_free(&a); tr_instance_free(&b);
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
