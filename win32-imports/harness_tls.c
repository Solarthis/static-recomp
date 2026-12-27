#include <stdio.h>
#include <string.h>
#include TRANSLATED_H
static int bad, checks;
static void chk(const char *what, uint64_t got, uint64_t want) { checks++; if (got != want) { bad++; printf("  FAIL %s: %llx, want %llx\n", what, (unsigned long long)got, (unsigned long long)want); } }
static uint64_t call(X64MutInstance *in, void (*f)(X64MutInstance *, IntegratedCall *), uint64_t a) { IntegratedCall k; memset(&k, 0, sizeof k); k.arg[0] = a; f(in, &k); return k.rax; }
int main(int argc, char **argv) {
    static X64MutInstance a, b;
    char err[256];
    if (argc < 2 || tr_instance_init_file(&a, argv[1], err, sizeof err) || tr_instance_init_file(&b, argv[1], err, sizeof err)) return 2;
    if (argc > 2) { call(&a, tr_tl_add, 1); return 0; }                /* before the callbacks ran: must stop */
    for (int turn = 0; turn < 3; turn++) {
        chk("attach", (uint64_t)x64tls_attach_process(&a), 0);
        chk("one block", tr_instance_heap_blocks(&a), 1);
        chk("callbacks and static TLS", call(&a, tr_tl_add, 7), 107 + 6);
        chk("again", call(&a, tr_tl_add, 1), 108 + 7);
        chk("one thread id everywhere", call(&a, tr_tl_ids, 0), 0x1000);
        if (turn == 1) { chk("detach", (uint64_t)x64tls_detach_process(&a), 0); chk("freed", tr_instance_heap_blocks(&a), 0); }
        chk("reset", (uint64_t)tr_instance_reset(&a), 0);
    }
    chk("attach b", (uint64_t)x64tls_attach_process(&b), 0);
    chk("b starts fresh", call(&b, tr_tl_add, 0), 100 + 6);
    chk("another thread id", call(&b, tr_tl_ids, 0), 0x1001);
    tr_instance_free(&a); tr_instance_free(&b);
    printf("%d checks, %d failed\n", checks, bad);
    return bad != 0;
}
