/* Native Apple Silicon (arm64) end-to-end differential, cross-page vector,
 * two-instance isolation, reset, budget, bounds, and immutable-separation harness.
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_combined.h"

#define LARGE_BSS_TAIL_BYTES 64787864ULL
#define PAGE_SIZE 4096ULL
#define MAX_BUDGET_BYTES (16ULL * 1024ULL * 1024ULL)

static const float k_ref_w[4] = { 0.25f, 0.5f, 0.75f, 1.25f };
static const float k_ref_b[4] = { 1.0f, -0.5f, 0.25f, -1.5f };

static uint32_t f2u(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }

static uint64_t g_checks = 0;
static uint64_t g_fails = 0;

static void check_u32(const char *tag, uint32_t got, uint32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL %s: got 0x%08x, exp 0x%08x\n", tag, got, exp);
        g_fails++;
    }
}

static void check_f32(const char *tag, float got, float exp) {
    g_checks++;
    uint32_t ug = f2u(got), ue = f2u(exp);
    if (ug != ue) {
        fprintf(stderr, "FAIL %s: got 0x%08x (%.9g), exp 0x%08x (%.9g)\n",
                tag, ug, (double)got, ue, (double)exp);
        g_fails++;
    }
}

static float ref_step(float state[4], const float inp[4]) {
    for (int i = 0; i < 4; i++) {
        state[i] = (state[i] + inp[i] * k_ref_w[i]) + k_ref_b[i];
    }
    float p0 = state[0] * k_ref_w[0], p1 = state[1] * k_ref_w[1];
    float p2 = state[2] * k_ref_w[2], p3 = state[3] * k_ref_w[3];
    return (p0 + p1) + (p2 + p3);
}

static float call_step(X64MutInstance *inst, const float inp[4], uint64_t bss_off) {
    float buf[4];
    memcpy(buf, inp, 16);
    IntegratedCall c = {0};
    c.buffer = buf;
    c.buffer_size = sizeof(buf);
    c.arg[0] = INTEGRATED_BUFFER;
    c.arg[1] = bss_off;
    cb_cb_step(inst, &c);
    return c.ymm0[0];
}

static void call_cross_page(X64MutInstance *inst, uint64_t bss_off, const float in4[4], float out4[4]) {
    float buf[8];
    memcpy(&buf[0], in4, 16);
    memset(&buf[4], 0, 16);
    IntegratedCall c = {0};
    c.buffer = buf;
    c.buffer_size = sizeof(buf);
    c.arg[0] = bss_off;
    c.arg[1] = INTEGRATED_BUFFER;
    c.arg[2] = INTEGRATED_BUFFER + 16;
    cb_cb_cross_page_write(inst, &c);
    memcpy(out4, &buf[4], 16);
}

static void call_read_bss(X64MutInstance *inst, uint64_t bss_off, float out4[4]) {
    IntegratedCall c = {0};
    c.buffer = out4;
    c.buffer_size = 16;
    c.arg[0] = bss_off;
    c.arg[1] = INTEGRATED_BUFFER;
    cb_cb_read_bss_vec(inst, &c);
}

static void call_read_state(X64MutInstance *inst, float out4[4]) {
    IntegratedCall c = {0};
    c.buffer = out4;
    c.buffer_size = 16;
    c.arg[0] = INTEGRATED_BUFFER;
    cb_cb_read_state_buf(inst, &c);
}

static uint32_t call_step_count(X64MutInstance *inst) {
    IntegratedCall c = {0};
    cb_cb_get_step_count(inst, &c);
    return (uint32_t)c.rax;
}

static float call_tail_dot(X64MutInstance *inst) {
    IntegratedCall c = {0};
    cb_cb_tail_state_dot(inst, &c);
    return c.ymm0[0];
}

int main(int argc, char **argv) {
    const char *dll = (argc > 1) ? argv[1] : "build/fixture_combined.dll";
    int mode = (argc > 2) ? atoi(argv[2]) : 0;

    if (mode == 1) {
        /* NULL instance trap */
        IntegratedCall c = {0};
        cb_cb_get_step_count(NULL, &c);
        return 0;
    }

    X64MutInstance a, b;
    char err[256] = {0};
    if (cb_instance_init_file(&a, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(a) failed: %s\n", err);
        return 2;
    }
    if (mode == 2) {
        /* Write to immutable .rdata -> MUST trap */
        IntegratedCall c = {0};
        c.arg[0] = 0;
        c.ymm[1][0] = 99.0f;
        cb_cb_raw_write_ro_f32(&a, &c);
        return 0;
    }
    if (mode == 3) {
        /* OOB read past 64 MiB BSS slice end -> MUST trap */
        IntegratedCall c = {0};
        c.arg[0] = LARGE_BSS_TAIL_BYTES + 0x100ULL;
        cb_cb_raw_read_oob(&a, &c);
        return 0;
    }
    if (mode == 4) {
        /* Exceed 16 MiB lazy-page budget (4097th page) -> MUST trap */
        IntegratedCall c = {0};
        c.arg[0] = 4097ULL;
        c.arg[1] = PAGE_SIZE;
        cb_cb_touch_pages(&a, &c);
        return 0;
    }
    if (mode == 5) {
        /* Post-free call -> MUST trap */
        cb_instance_free(&a);
        IntegratedCall c = {0};
        cb_cb_get_step_count(&a, &c);
        return 0;
    }

    if (cb_instance_init_file(&b, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(b) failed: %s\n", err);
        cb_instance_free(&a);
        return 2;
    }

    /* 1. Initial state: 0 lazy pages allocated despite >64 MiB virtual span */
    check_u32("init_virt_gt_64m", (uint32_t)(cb_instance_virtual_bytes(&a) >= 64000000ULL), 1);
    check_u32("init_alloc_0_a", (uint32_t)cb_instance_allocated_pages(&a), 0);
    check_u32("init_step_count_a", call_step_count(&a), 7U);
    float s0[4], z[4];
    call_read_state(&a, s0);
    check_f32("init_state0", s0[0], 1.0f);
    check_f32("init_state3", s0[3], 4.0f);
    call_read_bss(&a, 32ULL * 1024ULL * 1024ULL, z);
    for (int i = 0; i < 4; i++) check_f32("init_bss_zero", z[i], 0.0f);
    check_u32("reads_still_0_pages", (uint32_t)cb_instance_allocated_pages(&a), 0);

    /* 2. Cross-page 16-byte SIMD vector write (straddling 4 KiB page boundary: 4088..4103) */
    const float cp_in[4] = { 2.0f, -4.0f, 8.0f, -16.0f };
    float cp_out[4], cp_rd[4];
    call_cross_page(&a, 4088ULL, cp_in, cp_out);
    call_read_bss(&a, 4088ULL, cp_rd);
    for (int i = 0; i < 4; i++) {
        float exp = (cp_in[i] * k_ref_w[i]) + s0[i];
        check_f32("cross_page_out", cp_out[i], exp);
        check_f32("cross_page_rd", cp_rd[i], exp);
    }
    check_u32("cross_page_pages_2", (uint32_t)cb_instance_allocated_pages(&a), 2);
    check_u32("cross_page_bytes_8k", (uint32_t)cb_instance_allocated_bytes(&a), 8192U);

    /* 3. Repeated differential calls on A (internal calls + tail call + .rdata + .data + far .bss) */
    float ref_a[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    const uint64_t far_off = 55ULL * 1024ULL * 1024ULL + 4090ULL; /* also cross-page in far BSS! */
    for (int t = 0; t < 20; t++) {
        float inp[4] = { (float)t * 0.5f, (float)(t - 10) * 0.25f, 1.5f, -0.75f };
        float got = call_step(&a, inp, far_off);
        float exp = ref_step(ref_a, inp);
        check_f32("step_a_dot", got, exp);
        check_f32("tail_a_dot", call_tail_dot(&a), exp);
    }
    check_u32("step_count_a_27", call_step_count(&a), 27U);
    float got_st[4], got_far[4];
    call_read_state(&a, got_st);
    call_read_bss(&a, far_off, got_far);
    for (int i = 0; i < 4; i++) {
        check_f32("state_a_end", got_st[i], ref_a[i]);
        check_f32("far_bss_a_end", got_far[i], ref_a[i]);
    }
    /* Prefix page (g_state_vec + g_step_count) + 2 cross-page chunks in near & far BSS */
    check_u32("a_pages_modest", (uint32_t)(cb_instance_allocated_pages(&a) <= 6), 1);

    /* 4. Instance B MUST remain completely isolated (0 pages, initial .data/.bss!) */
    check_u32("b_isolated_pages_0", (uint32_t)cb_instance_allocated_pages(&b), 0);
    check_u32("b_isolated_step_count", call_step_count(&b), 7U);
    float b_st[4], b_cp[4];
    call_read_state(&b, b_st);
    call_read_bss(&b, 4088ULL, b_cp);
    for (int i = 0; i < 4; i++) {
        check_f32("b_isolated_state", b_st[i], s0[i]);
        check_f32("b_isolated_bss", b_cp[i], 0.0f);
    }

    /* 5. Reset A restores exact initial .data and zeroes .bss + frees lazy pages */
    check_u32("reset_a_rc", (uint32_t)cb_instance_reset(&a), 0);
    check_u32("reset_a_0_pages", (uint32_t)cb_instance_allocated_pages(&a), 0);
    check_u32("reset_a_step_count_7", call_step_count(&a), 7U);
    float r_st[4], r_cp[4];
    call_read_state(&a, r_st);
    call_read_bss(&a, 4088ULL, r_cp);
    for (int i = 0; i < 4; i++) {
        check_f32("reset_a_state", r_st[i], s0[i]);
        check_f32("reset_a_bss", r_cp[i], 0.0f);
    }

    /* 6. Replay on both A and B produces identical results */
    for (int t = 0; t < 10; t++) {
        float inp[4] = { (float)t, -1.0f, 2.5f, 0.125f };
        check_f32("replay_a_eq_b", call_step(&a, inp, 4088ULL), call_step(&b, inp, 4088ULL));
    }

    /* 7. Exact 16 MiB lazy-page budget (4,096 pages) succeeds on reset B */
    check_u32("reset_b_rc", (uint32_t)cb_instance_reset(&b), 0);
    IntegratedCall tc = {0};
    tc.arg[0] = 4096ULL;
    tc.arg[1] = PAGE_SIZE;
    cb_cb_touch_pages(&b, &tc);
    check_u32("exact_budget_bytes", (uint32_t)cb_instance_allocated_bytes(&b), (uint32_t)MAX_BUDGET_BYTES);
    check_u32("exact_budget_pages", (uint32_t)cb_instance_allocated_pages(&b), 4096U);

    cb_instance_free(&a);
    cb_instance_free(&b);

    printf("Combined differential & isolation tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
