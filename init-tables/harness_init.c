/* Native ARM64 harness verifying translated bounded immutable init-table loop exports. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H

static int g_pass = 0, g_fail = 0;

static uint32_t step(uint32_t x, uint32_t k) { return x * 33u + k; }

static uint32_t run_u32(X64MutInstance *inst, void (*fn)(X64MutInstance *, IntegratedCall *), uint32_t seed) {
    IntegratedCall c;
    memset(&c, 0, sizeof(c));
    c.arg[0] = seed;
    fn(inst, &c);
    return (uint32_t)c.rax;
}

static void check_eq(const char *name, uint32_t got, uint32_t want) {
    if (got == want) { g_pass++; }
    else { g_fail++; printf("  FAIL %s: got=0x%08x want=0x%08x\n", name, got, want); }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PE_PATH\n", argv[0]);
        return 2;
    }
    X64MutInstance inst;
    char err[256] = {0};
    if (instance_init_file(&inst, argv[1], err, sizeof(err)) != 0) {
        fprintf(stderr, "init: %s\n", err);
        return 2;
    }

    const uint32_t seed = 0x1234u;
    const uint32_t w_nulls = step(step(step(seed, 1u), 2u), 4u);    /* init_a, skip, init_b, init_c */
    const uint32_t w_nonnull = step(step(step(seed, 1u), 2u), 7u);  /* init_a, init_b, init_d */
    const uint32_t w_single = step(seed, 4u);                       /* init_c */
    const uint32_t w_asm_fwd = step(step(seed, 3u), 5u);            /* asm_init_1, skip, asm_init_2 */
    const uint32_t w_asm_rev = step(step(seed, 5u), 3u);            /* asm_init_2, skip, asm_init_1 */

    check_eq("it_ptr_loop_nullcheck",      run_u32(&inst, it_ptr_loop_nullcheck, seed),      w_nulls);
    check_eq("it_ptr_loop_nonnull",        run_u32(&inst, it_ptr_loop_nonnull, seed),        w_nonnull);
    check_eq("it_ptr_loop_ne",             run_u32(&inst, it_ptr_loop_ne, seed),             w_nulls);
    check_eq("it_idx_loop_nullcheck",      run_u32(&inst, it_idx_loop_nullcheck, seed),      w_nulls);
    check_eq("it_idx_loop_nonnull",        run_u32(&inst, it_idx_loop_nonnull, seed),        w_nonnull);
    check_eq("it_single_entry",            run_u32(&inst, it_single_entry, seed),            w_single);
    check_eq("it_asm_byte_off_loop",       run_u32(&inst, it_asm_byte_off_loop, seed),       w_asm_fwd);
    check_eq("it_asm_mem_nullcheck_call",  run_u32(&inst, it_asm_mem_nullcheck_call, seed),  w_asm_fwd);
    check_eq("it_asm_reverse_ptr_loop",    run_u32(&inst, it_asm_reverse_ptr_loop, seed),    w_asm_rev);

    instance_free(&inst);
    printf("RESULT: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail != 0;
}
