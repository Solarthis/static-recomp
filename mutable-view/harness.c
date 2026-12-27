/* Native Apple Silicon (arm64) differential, state-persistence, reset,
 * two-instance isolation, bounds, and immutable-separation harness.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_mut.h"

/* Native ARM64 reference (compiled from fixture_mut.c) */
extern uint64_t mv_step(uint64_t input);
extern uint64_t mv_run_batch(uint64_t base, uint64_t count);
extern uint64_t mv_get_seed(void);
extern uint32_t mv_get_counter(void);
extern uint64_t mv_get_bss_total(void);
extern uint32_t mv_get_bss_calls(void);
extern uint64_t mv_get_bss_ring(uint64_t idx);
extern uint64_t mv_get_ro_weight(uint64_t idx);
extern uint64_t mv_tail_record(uint64_t val);

static uint64_t g_checks = 0;
static uint64_t g_fails = 0;

static void check64(const char *tag, uint64_t got, uint64_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL %s: got 0x%016llx, exp 0x%016llx\n",
                tag, (unsigned long long)got, (unsigned long long)exp);
        g_fails++;
    }
}

static void verify_matches_native(const char *tag, X64MutInstance *inst) {
    check64(tag, mvl_mv_get_seed(inst, 0,0,0,0,0,0,0,0), mv_get_seed());
    check64(tag, (uint32_t)mvl_mv_get_counter(inst, 0,0,0,0,0,0,0,0), mv_get_counter());
    check64(tag, mvl_mv_get_bss_total(inst, 0,0,0,0,0,0,0,0), mv_get_bss_total());
    check64(tag, (uint32_t)mvl_mv_get_bss_calls(inst, 0,0,0,0,0,0,0,0), mv_get_bss_calls());
    for (uint64_t i = 0; i < 8; i++) {
        check64(tag, mvl_mv_get_bss_ring(inst, i, 0,0,0,0,0,0,0), mv_get_bss_ring(i));
        check64(tag, mvl_mv_get_ro_weight(inst, i, 0,0,0,0,0,0,0), mv_get_ro_weight(i));
    }
}

int main(int argc, char **argv) {
    const char *dll_path = (argc > 1) ? argv[1] : "build/fixture_mut.dll";
    int mode = (argc > 2) ? atoi(argv[2]) : 0;

    if (mode == 1) {
        /* Call with NULL instance -> MUST trap */
        (void)mvl_mv_get_seed(NULL, 0,0,0,0,0,0,0,0);
        return 0;
    }

    X64MutInstance a, b;
    char err[256] = {0};
    if (mvl_instance_init_file(&a, dll_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "instance_init_file(a) failed: %s\n", err);
        return 2;
    }
    if (mode == 2) {
        /* OOB read past .data end -> MUST trap */
        (void)mvl_mv_raw_read_data_u64(&a, 0x100, 0,0,0,0,0,0,0);
        return 0;
    }
    if (mode == 3) {
        /* OOB read before .data start -> MUST trap */
        (void)mvl_mv_raw_read_data_u64(&a, -8, 0,0,0,0,0,0,0);
        return 0;
    }
    if (mode == 4) {
        /* OOB write past .data end -> MUST trap */
        (void)mvl_mv_raw_write_data_u32(&a, 0x100, 0xDEADBEEFU, 0,0,0,0,0,0);
        return 0;
    }
    if (mode == 5) {
        /* Write to immutable .rdata -> MUST trap */
        (void)mvl_mv_raw_write_ro_u32(&a, 0, 0x12345678U, 0,0,0,0,0,0);
        return 0;
    }
    if (mode == 6) {
        /* Call after instance_free -> MUST trap */
        mvl_instance_free(&a);
        (void)mvl_mv_get_seed(&a, 0,0,0,0,0,0,0,0);
        return 0;
    }
    if (mode == 7) {
        /* Negative init checks */
        X64MutInstance bad;
        FILE *f = fopen(dll_path, "rb");
        if (!f) return 3;
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (!buf) { fclose(f); return 3; }
        if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return 3; }
        fclose(f);
        int rc;
        rc = mvl_instance_init(&bad, NULL, (size_t)sz, err, sizeof(err));
        if (rc != -1) return 10;
        rc = mvl_instance_init(&bad, buf, (size_t)sz - 1, err, sizeof(err));
        if (rc != -2) return 11;
        buf[sz / 2] ^= 0x04;
        rc = mvl_instance_init(&bad, buf, (size_t)sz, err, sizeof(err));
        free(buf);
        if (rc != -3) return 12;
        if (mvl_instance_reset(&bad) != -1) return 13;
        rc = mvl_instance_init_file(&bad, "/nonexistent/mut.dll", err, sizeof(err));
        if (rc != -1) return 14;
        if (mvl_instance_reset(&bad) != -1) return 15;
        mvl_instance_free(&a);
        printf("Negative init/reset checks: 6/6 passed\n");
        return 0;
    }
    if (mode == 8) {
        /* Cross-boundary write starting inside .data and spilling past .data end -> MUST trap */
        (void)mvl_mv_raw_write_data_u32(&a, 30, 0xCAFEBABEU, 0,0,0,0,0,0);
        return 0;
    }

    if (mvl_instance_init_file(&b, dll_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "instance_init_file(b) failed: %s\n", err);
        mvl_instance_free(&a);
        return 2;
    }

    /* 1. Initial state verification (.data initialized, .bss zeroed) */
    verify_matches_native("init_a", &a);
    verify_matches_native("init_b", &b);
    check64("init_bss_zero_a", mvl_mv_get_bss_total(&a, 0,0,0,0,0,0,0,0), 0);
    check64("init_bss_calls_a", (uint32_t)mvl_mv_get_bss_calls(&a, 0,0,0,0,0,0,0,0), 0);
    check64("init_data_counter_a", (uint32_t)mvl_mv_get_counter(&a, 0,0,0,0,0,0,0,0), 42U);

    /* 2. Mutate instance A and native reference; verify instance B stays completely untouched! */
    const uint64_t b_seed0 = mvl_mv_get_seed(&b, 0,0,0,0,0,0,0,0);
    const uint32_t b_ctr0  = (uint32_t)mvl_mv_get_counter(&b, 0,0,0,0,0,0,0,0);
    const uint64_t b_tot0  = mvl_mv_get_bss_total(&b, 0,0,0,0,0,0,0,0);

    for (uint64_t i = 0; i < 12; i++) {
        uint64_t got = mvl_mv_step(&a, 1000ULL + i * 31ULL, 0,0,0,0,0,0,0);
        uint64_t exp = mv_step(1000ULL + i * 31ULL);
        check64("step_a", got, exp);
    }
    verify_matches_native("after_step_a", &a);

    /* Batch + tail call on A */
    check64("batch_a", mvl_mv_run_batch(&a, 0x55AAULL, 25, 0,0,0,0,0,0), mv_run_batch(0x55AAULL, 25));
    check64("tail_a",  mvl_mv_tail_record(&a, 0xDEADBEEF1234ULL, 0,0,0,0,0,0,0), mv_tail_record(0xDEADBEEF1234ULL));
    verify_matches_native("after_batch_tail_a", &a);

    /* Instance B MUST still have exact initial state! */
    check64("b_isolated_seed",    mvl_mv_get_seed(&b, 0,0,0,0,0,0,0,0), b_seed0);
    check64("b_isolated_counter", (uint32_t)mvl_mv_get_counter(&b, 0,0,0,0,0,0,0,0), b_ctr0);
    check64("b_isolated_total",   mvl_mv_get_bss_total(&b, 0,0,0,0,0,0,0,0), b_tot0);
    check64("b_isolated_calls",   (uint32_t)mvl_mv_get_bss_calls(&b, 0,0,0,0,0,0,0,0), 0);

    /* 3. Diverge B with different inputs and verify A is unaffected */
    uint64_t a_seed_saved = mvl_mv_get_seed(&a, 0,0,0,0,0,0,0,0);
    uint64_t a_tot_saved  = mvl_mv_get_bss_total(&a, 0,0,0,0,0,0,0,0);
    uint64_t b_ret = mvl_mv_run_batch(&b, 0x99999ULL, 10, 0,0,0,0,0,0);
    check64("b_diverged_from_a", b_ret != a_tot_saved ? 1 : 0, 1);
    check64("a_unaffected_seed", mvl_mv_get_seed(&a, 0,0,0,0,0,0,0,0), a_seed_saved);
    check64("a_unaffected_tot",  mvl_mv_get_bss_total(&a, 0,0,0,0,0,0,0,0), a_tot_saved);

    /* 4. Mutate .data directly on A, then reset A and verify exact initial state restored! */
    mvl_mv_raw_write_data_u32(&a, 0, 0x77777777U, 0,0,0,0,0,0);
    check64("a_raw_write_visible", (uint32_t)mvl_mv_raw_read_data_u64(&a, 0, 0,0,0,0,0,0,0), 0x77777777U);
    check64("reset_a_rc", (uint64_t)mvl_instance_reset(&a), 0);
    check64("reset_a_restores_seed",    mvl_mv_get_seed(&a, 0,0,0,0,0,0,0,0), b_seed0);
    check64("reset_a_restores_counter", (uint32_t)mvl_mv_get_counter(&a, 0,0,0,0,0,0,0,0), 42U);
    check64("reset_a_restores_bias0",   (uint32_t)mvl_mv_raw_read_data_u64(&a, 0, 0,0,0,0,0,0,0), 10U);
    check64("reset_a_zeroes_bss_total", mvl_mv_get_bss_total(&a, 0,0,0,0,0,0,0,0), 0);
    check64("reset_a_zeroes_bss_calls", (uint32_t)mvl_mv_get_bss_calls(&a, 0,0,0,0,0,0,0,0), 0);
    for (uint64_t i = 0; i < 8; i++) {
        check64("reset_a_zeroes_bss_ring", mvl_mv_get_bss_ring(&a, i, 0,0,0,0,0,0,0), 0);
    }

    /* B must still hold its diverged state after A was reset! */
    check64("b_still_diverged_after_reset_a", mvl_mv_get_bss_total(&b, 0,0,0,0,0,0,0,0), b_ret);

    /* Reset B and verify A and B both produce identical deterministic results on replay */
    check64("reset_b_rc", (uint64_t)mvl_instance_reset(&b), 0);
    for (int t = 0; t < 20; t++) {
        uint64_t inp = (uint64_t)t * 1337ULL + 7ULL;
        check64("replay_a_eq_b",
                mvl_mv_step(&a, inp, 0,0,0,0,0,0,0),
                mvl_mv_step(&b, inp, 0,0,0,0,0,0,0));
    }
    check64("replay_ro_intact", mvl_mv_get_ro_weight(&a, 7, 0,0,0,0,0,0,0), 23ULL);

    mvl_instance_free(&a);
    mvl_instance_free(&b);

    printf("Differential & isolation tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
