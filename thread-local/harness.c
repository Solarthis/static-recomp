/* Native Apple Silicon (arm64) end-to-end differential, reset, bounds,
 * NO-host-pointer, isolation, and multi-thread pthread test harness for thread-local/.
 */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_tls.h"

static uint64_t g_checks = 0;
static uint64_t g_fails = 0;

static void chk64(const char *tag, uint64_t got, uint64_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL %s: got 0x%016llx, exp 0x%016llx\n",
                tag, (unsigned long long)got, (unsigned long long)exp);
        g_fails++;
    }
}

typedef struct {
    const char *dll;
    int id;
    int ok;
    uint64_t final_sum;
} ThreadArg;

static void *worker_fn(void *arg) {
    ThreadArg *ta = (ThreadArg *)arg;
    X64MutInstance inst;
    char err[256] = {0};
    if (tl_instance_init_file(&inst, ta->dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "thread %d init failed: %s\n", ta->id, err);
        ta->ok = 0;
        return NULL;
    }
    IntegratedCall c = {0};
    uint64_t expect_i32 = 0x12345678ULL;
    uint64_t expect_arr2 = 33ULL;
    uint64_t expect_z = 0ULL;
    uint64_t last_sum = 0ULL;
    for (int step = 1; step <= 200; step++) {
        int32_t ds = (ta->id + 1) * 3 + (step & 7);
        uint64_t dz = (uint64_t)((ta->id + 1) * 100 + step);
        c.arg[0] = (uint64_t)(uint32_t)ds;
        c.arg[1] = dz;
        tl_tl_cross_fn_step(&inst, &c);
        expect_i32 = (uint32_t)(expect_i32 + (uint32_t)ds);
        expect_arr2 += (uint64_t)(uint32_t)ds;
        expect_z += dz;
        uint64_t exp_sum = expect_i32 + expect_arr2 + expect_z + (expect_z & 0xFFULL);
        if (c.rax != exp_sum) {
            fprintf(stderr, "thread %d step %d mismatch: got %llu exp %llu\n",
                    ta->id, step, (unsigned long long)c.rax, (unsigned long long)exp_sum);
            tl_instance_free(&inst);
            ta->ok = 0;
            return NULL;
        }
        last_sum = c.rax;
    }
    /* Verify reset restores initial template cleanly inside worker thread */
    if (tl_instance_reset(&inst) != 0) {
        tl_instance_free(&inst);
        ta->ok = 0;
        return NULL;
    }
    tl_tl_get_init_i32(&inst, &c);
    if ((uint32_t)c.rax != 0x12345678U) {
        tl_instance_free(&inst);
        ta->ok = 0;
        return NULL;
    }
    tl_tl_get_zero_u64(&inst, &c);
    if (c.rax != 0ULL) {
        tl_instance_free(&inst);
        ta->ok = 0;
        return NULL;
    }
    tl_instance_free(&inst);
    ta->final_sum = last_sum;
    ta->ok = 1;
    return NULL;
}

int main(int argc, char **argv) {
    const char *dll = (argc > 1) ? argv[1] : "build/fixture_tls.dll";
    int mode = (argc > 2) ? atoi(argv[2]) : 0;
    uint64_t tls_total = (argc > 3) ? strtoull(argv[3], NULL, 0) : 0ULL;

    X64MutInstance a, b;
    char err[256] = {0};
    if (tl_instance_init_file(&a, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(a) failed: %s\n", err);
        return 2;
    }

    IntegratedCall c = {0};
    /* ---- Trap modes ---- */
    if (mode == 1) {
        /* Read strictly past TLS block end -> MUST trap */
        c.arg[0] = tls_total;
        tl_tl_read_tls_offset64(&a, &c);
        return 0;
    }
    if (mode == 2) {
        /* Write straddling TLS block end -> MUST trap */
        c.arg[0] = tls_total - 4ULL;
        c.arg[1] = 0x1122334455667788ULL;
        tl_tl_write_tls_offset64(&a, &c);
        return 0;
    }
    if (mode == 3) {
        /* Write to read-only guest TLS pointer array -> MUST trap */
        c.arg[0] = 0xDEADBEEFCAFEBABEULL;
        tl_tl_write_tls_array_bad(&a, &c);
        return 0;
    }
    if (mode == 4) {
        /* Read nonzero TLS index slot 1 -> MUST trap */
        tl_tl_read_tls_slot1_bad(&a, &c);
        return 0;
    }
    if (mode == 5) {
        /* Read negative offset before TLS block start -> MUST trap */
        c.arg[0] = (uint64_t)-8LL;
        tl_tl_read_tls_offset64(&a, &c);
        return 0;
    }

    /* 1. Verify synthetic guest TLS VAs contain NO host pointers! */
    tl_tl_get_guest_tls_array_va(&a, &c);
    chk64("tls_array_va_synthetic", c.rax, 0x7FF100000000ULL);
    tl_tl_get_guest_tls_block_va(&a, &c);
    chk64("tls_block_va_synthetic", c.rax, 0x7FF100010000ULL);

    /* 2. Initialized scalar, array, and zero-filled values match PE template */
    tl_tl_get_init_i32(&a, &c);
    chk64("init_i32", (uint32_t)c.rax, 0x12345678U);
    tl_tl_get_init_i64(&a, &c);
    chk64("init_i64", c.rax, (uint64_t)-0x0102030405060708LL);
    for (uint32_t i = 0; i < 4; i++) {
        c.arg[0] = i;
        tl_tl_get_arr(&a, &c);
        chk64("init_arr", c.rax, (uint64_t)(i + 1) * 11ULL);
    }
    tl_tl_get_zero_u64(&a, &c);
    chk64("zero_u64", c.rax, 0ULL);
    for (uint32_t i = 0; i < 64; i += 9) {
        c.arg[0] = i;
        tl_tl_get_zero_byte(&a, &c);
        chk64("zero_arr", c.rax, 0ULL);
    }

    /* 3. Verify explicit SizeOfZeroFill tail is zeroed, writable, and reset cleanly */
    if (tls_total >= 8ULL) {
        uint64_t tail_off = tls_total - 8ULL;
        c.arg[0] = tail_off;
        tl_tl_read_tls_offset64(&a, &c);
        chk64("zfill_tail_init_zero", c.rax, 0ULL);
        c.arg[0] = tail_off;
        c.arg[1] = 0xCAFEBABE12345678ULL;
        tl_tl_write_tls_offset64(&a, &c);
        c.arg[0] = tail_off;
        tl_tl_read_tls_offset64(&a, &c);
        chk64("zfill_tail_roundtrip", c.rax, 0xCAFEBABE12345678ULL);
    }

    /* 4. Mutate A across cross-function calls; verify independent B is untouched */
    if (tl_instance_init_file(&b, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(b) failed: %s\n", err);
        tl_instance_free(&a);
        return 2;
    }
    c.arg[0] = 5; c.arg[1] = 1000ULL;
    tl_tl_cross_fn_step(&a, &c);
    uint64_t exp_a1 = (0x12345678U + 5U) + (33ULL + 5ULL) + 1000ULL + (1000ULL & 0xFFULL);
    chk64("cross_fn_a1", c.rax, exp_a1);

    c.arg[0] = 1; c.arg[1] = 0x55U;
    tl_tl_set_zero_byte(&a, &c);
    c.arg[0] = 1; tl_tl_get_zero_byte(&a, &c);
    chk64("set_zero_byte_a", c.rax, 0x55U);

    /* Instance B MUST still see pristine initial PE template! */
    tl_tl_get_init_i32(&b, &c); chk64("b_init_i32", (uint32_t)c.rax, 0x12345678U);
    tl_tl_get_zero_u64(&b, &c); chk64("b_zero_u64", c.rax, 0ULL);
    c.arg[0] = 1; tl_tl_get_zero_byte(&b, &c); chk64("b_zero_byte", c.rax, 0ULL);
    if (tls_total >= 8ULL) {
        c.arg[0] = tls_total - 8ULL;
        tl_tl_read_tls_offset64(&b, &c);
        chk64("b_zfill_isolated", c.rax, 0ULL);
    }

    /* 5. Deterministic reset of A restores initialized values AND zeros SizeOfZeroFill tail */
    chk64("reset_a_ok", (uint64_t)tl_instance_reset(&a), 0ULL);
    tl_tl_get_init_i32(&a, &c); chk64("a_reset_i32", (uint32_t)c.rax, 0x12345678U);
    c.arg[0] = 2; tl_tl_get_arr(&a, &c); chk64("a_reset_arr2", c.rax, 33ULL);
    tl_tl_get_zero_u64(&a, &c); chk64("a_reset_zero", c.rax, 0ULL);
    c.arg[0] = 63; tl_tl_get_zero_byte(&a, &c); chk64("a_reset_zero_byte63", c.rax, 0ULL);
    if (tls_total >= 8ULL) {
        c.arg[0] = tls_total - 8ULL;
        tl_tl_read_tls_offset64(&a, &c);
        chk64("a_reset_zfill_zero", c.rax, 0ULL);
    }

    /* 6. Mixed TLS + atomic (lock xadd) + vector-extra (vpsignb) */
    {
        uint8_t buf[48] = {0};
        uint8_t va[16] = {0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        uint8_t vb[16] = {0xFF, 0, 1, 0xFF, 1, 0, 0x80, 1, 0xFF, 0, 1, 0xFF, 0, 1, 0xFF, 1};
        uint8_t exp[16];
        for (int i = 0; i < 16; i++) {
            int8_t sb = (int8_t)vb[i];
            exp[i] = (sb < 0) ? (uint8_t)(0u - va[i]) : (sb == 0 ? 0u : va[i]);
        }
        memcpy(buf, va, 16); memcpy(buf + 16, vb, 16);
        IntegratedCall mc = {0};
        mc.buffer = buf; mc.buffer_size = sizeof(buf);
        mc.arg[0] = 7ULL; mc.arg[1] = INTEGRATED_BUFFER;
        mc.arg[2] = INTEGRATED_BUFFER + 16; mc.arg[3] = INTEGRATED_BUFFER + 32;
        tl_tl_mixed_tls_atomic_vec(&a, &mc);
        chk64("mixed_tls_zero_after_xadd", mc.rax, 100ULL);
        g_checks++;
        if (memcmp(buf + 32, exp, 16) != 0) {
            fprintf(stderr, "FAIL mixed_vpsignb mismatch\n");
            g_fails++;
        }
        /* Instance B still starts at g_shared_counter = 100, tls_zero_u64 = 0 */
        tl_tl_mixed_tls_atomic_vec(&b, &mc);
        chk64("mixed_b_isolated", mc.rax, 100ULL);
        /* Second call on A: counter=107, tls_zero_u64=207 */
        tl_tl_mixed_tls_atomic_vec(&a, &mc);
        chk64("mixed_a_second", mc.rax, 207ULL);
    }

    tl_instance_free(&a);
    tl_instance_free(&b);

    /* 7. Four independent instances running concurrently on native POSIX threads! */
    pthread_t th[4];
    ThreadArg ta[4];
    for (int i = 0; i < 4; i++) {
        ta[i].dll = dll; ta[i].id = i; ta[i].ok = 0; ta[i].final_sum = 0;
        if (pthread_create(&th[i], NULL, worker_fn, &ta[i]) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            return 2;
        }
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
        chk64("pthread_ok", (uint64_t)ta[i].ok, 1ULL);
    }
    /* Verify distinct thread workloads yielded distinct final sums */
    chk64("pthread_distinct_0_1", ta[0].final_sum != ta[1].final_sum, 1ULL);
    chk64("pthread_distinct_2_3", ta[2].final_sum != ta[3].final_sum, 1ULL);

    printf("thread-local differential, reset, bounds & pthread tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
