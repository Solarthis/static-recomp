/* Includes the generated C to look at host-side state: no host address may appear anywhere the guest can read. */
#include GENERATED_C
#include <stddef.h>
#include "config.h"
static int fails, checks;
static void chk(const char *what, int ok) { checks++; if (!ok) { fails++; fprintf(stderr, "FAIL %s\n", what); } }

typedef struct { uint64_t lo, hi; } Range;
static int scan(const X64MutInstance *inst, const uint8_t *stack, const void *data, size_t n) {
    Range r[64];
    size_t k = 0;
    int found = 0;
#define ADD(p, size) (r[k++] = (Range){(uint64_t)(uintptr_t)(p), (uint64_t)(uintptr_t)(p) + (size)})
    ADD(inst, sizeof *inst); ADD(stack, X64_STACK_SIZE); ADD(inst->ro_bytes, inst->ro_size); ADD(k_tls_callbacks, sizeof k_tls_callbacks);
    ADD((uintptr_t)&x64tls_notify & ~(uintptr_t)0xFFFFF, 0x200000);                       /* code of this program */
    if (inst->tls_block) ADD(inst->tls_block, inst->tls_size);
    for (size_t i = 0; i < inst->dirty_count && k < 64; i++) ADD(inst->mut_slices[inst->dirty[i].slice_idx].pages[inst->dirty[i].page_idx], X64_MUT_PAGE_SIZE);
    for (size_t o = 0; o + 8 <= n; o++) {
        uint64_t v;
        memcpy(&v, (const uint8_t *)data + o, 8);
        for (size_t i = 0; i < k; i++) found += v >= r[i].lo && v < r[i].hi;
    }
    return found;
}
static void scan_all(const char *when, const X64MutInstance *inst) {
    const uint8_t *stack = inst->stack ? inst->stack : inst->tls_parked_stack;
    int n = scan(inst, stack, &inst->ctx, offsetof(X64State, mem)) + scan(inst, stack, stack, X64_STACK_SIZE);
    if (inst->tls_block) n += scan(inst, stack, inst->tls_block, inst->tls_size);
    for (size_t i = 0; i < inst->dirty_count; i++) n += scan(inst, stack, inst->mut_slices[inst->dirty[i].slice_idx].pages[inst->dirty[i].page_idx], X64_MUT_PAGE_SIZE);
    chk(when, n == 0);
}
static void go(X64MutInstance *inst, void (*fn)(X64MutInstance *, IntegratedCall *), uint64_t a, uint64_t b) {
    IntegratedCall c;
    memset(&c, 0, sizeof c);
    c.arg[0] = a; c.arg[1] = b;
    fn(inst, &c);
}
#ifdef CALLBACKS
static uint64_t word(const X64MutInstance *inst, size_t o) { uint64_t v; memcpy(&v, inst->tls_block + o, 8); return v; }
#endif
static int same(const X64MutInstance *inst) {
    for (uint64_t i = 0; i < inst->tls_size; i++) if (inst->tls_block[i] != (i < k_tls_raw_size ? inst->ro_bytes[k_tls_raw_off + i] : 0)) return 0;
    return 1;
}
int main(int argc, char **argv) {
    static X64MutInstance inst;
    char err[256] = "";
    if (argc < 2 || tr_instance_init_file(&inst, argv[1], err, sizeof err)) return 3;
    const uint8_t *marker = inst.tls_block;                                               /* the scan finds a planted address */
    chk("scan works", scan(&inst, inst.stack ? inst.stack : inst.tls_parked_stack, &marker, 8) > 0);
    chk("template", same(&inst) && inst.tls_state == 0 && inst.tls_tid == FIRST_TID);
#ifdef CALLBACKS
    chk("parked", inst.stack == NULL && inst.tls_parked_stack != NULL);
    size_t at = SIZE_MAX;                                                                 /* where t_seed is in the block */
    for (int turn = 0; turn < 2; turn++) {
        chk("attach", x64tls_attach_process(&inst) == 0 && inst.tls_state == X64TLS_PROCESS && inst.stack && !inst.tls_parked_stack);
        scan_all("after attach_process", &inst);
        for (size_t i = 0; i + 8 <= inst.tls_size; i += 8) if (word(&inst, i) == 17 * 31 + 26) at = i;
        if (at == SIZE_MAX) return 4;
        chk("thread", x64tls_attach_thread(&inst) == 0 && inst.tls_state == (X64TLS_PROCESS | X64TLS_THREAD));
        for (uint64_t i = 0; i < 40; i++) go(&inst, tr_cx_work, i, i * 7);
        scan_all("after work", &inst);
        chk("thread end", x64tls_detach_thread(&inst) == 0 && inst.tls_state == X64TLS_PROCESS);
        chk("seed is live", word(&inst, at) != 0);
        chk("detach", x64tls_detach_process(&inst) == 0 && inst.tls_state == X64TLS_FINISHED && !inst.stack && inst.tls_parked_stack);
        chk("callbacks cleaned up", word(&inst, at) == 0);
        chk("order", x64tls_detach_process(&inst) == -2 && x64tls_attach_process(&inst) == -2 && x64tls_attach_thread(&inst) == -2 && x64tls_detach_thread(&inst) == -2);
        scan_all("after detach_process", &inst);
        chk("reset", tr_instance_reset(&inst) == 0 && same(&inst) && inst.tls_state == 0 && !inst.stack && inst.dirty_count == 0);
        chk("id kept", inst.tls_tid == FIRST_TID);
    }
#else
#define X(n, off) go(&inst, tr_##n, 0, 0); scan_all(#n, &inst);
    TEB_LOADS(X)
#undef X
    for (uint64_t i = 0; i < 40; i++) {
        go(&inst, tr_ft_xadd64, i, 1); go(&inst, tr_ft_swap, i, i); go(&inst, tr_ft_cas, i, i); go(&inst, tr_ft_cross, i, i); go(&inst, tr_ft_quiet, i, i);
        go(&inst, tr_op_teb_chain, 0, 0); go(&inst, tr_op_beside_index, i, 0);
    }
    scan_all("after work", &inst);
    chk("changed", !same(&inst));
    chk("reset", tr_instance_reset(&inst) == 0 && same(&inst));
#endif
    tr_instance_free(&inst);
    chk("freed", inst.tls_block == NULL && inst.tls_parked_stack == NULL && !inst.alive);
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
