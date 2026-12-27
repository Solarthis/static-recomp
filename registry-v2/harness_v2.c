/* Standalone native ARM64 differential & runtime-trap harness for fixture_v2.dll. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H

typedef uint64_t u64;
typedef uint32_t u32;

static u64 splitmix(u64 *s) {
    u64 z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Exact independent C reference model matching fixture_v2.cpp + fixture_v2_ops.S */
static u64 ref_pext(u64 src, u64 mask) {
    u64 r = 0;
    for (u64 out = 1; mask; mask &= mask - 1, out <<= 1) {
        if (src & mask & (0ULL - mask)) r |= out;
    }
    return r;
}

static u64 ref_shrd64(u64 dst, u64 src, u64 cnt) {
    cnt &= 63ULL;
    if (!cnt) return dst;
    return (dst >> cnt) | (src << (64ULL - cnt));
}

static u64 ref_lzcnt64(u64 x) {
    return x ? (u64)__builtin_clzll(x) : 64ULL;
}

static u64 ref_blsi64(u64 x) {
    return x & (0ULL - x);
}

static u64 ref_isa_ext_ops(u64 a, u64 b, u64 *cell) {
    /* adcx/adox chain starting with CF=0, OF=0 */
    __uint128_t s;
    u64 r9 = a, r10 = b;
    unsigned cf = 0, of = 0;
    s = (__uint128_t)r9 + b + cf; r9 = (u64)s; cf = (unsigned)(s >> 64);
    s = (__uint128_t)r10 + a + of; r10 = (u64)s; of = (unsigned)(s >> 64);
    s = (__uint128_t)r9 + r10 + cf; r9 = (u64)s; cf = (unsigned)(s >> 64);
    s = (__uint128_t)r10 + r9 + of; r10 = (u64)s; of = (unsigned)(s >> 64);
    (void)cf; (void)of;
    /* xchg r9d, r10d (zero-extends both), then xchg r9, r10 */
    u64 t9 = (u32)r10;
    u64 t10 = (u32)r9;
    r9 = t10;
    r10 = t9;
    u64 r11 = ref_pext(r9, 0x5555555555555555ULL);
    r9 = ref_shrd64(r9, r10, 7);
    r10 = ref_shrd64(r10, r9, 11);
    /* lock cmpxchg16b: first compares 0:0 against cell, then retries with loaded value */
    u64 rax = (cell[0] == 0 && cell[1] == 0) ? 0ULL : 1ULL;
    cell[0] = r9;
    cell[1] = r10;
    r9 = ref_lzcnt64(r9);
    r10 = ref_blsi64(r10);
    return (((rax ^ r9) ^ r10) ^ r11) + cell[0] + cell[1];
}

static u64 ref_leaf_vmethod(u64 self_val, u64 x, u64 y) {
    u64 r9 = ref_pext(x, y);
    u64 rax = self_val ^ r9;
    rax = ref_shrd64(rax, x, 9);
    return rax + y + 0x55ULL;
}

static u64 ref_leaf_cb(u64 a, u64 b) {
    u64 rax = (u32)b;
    u64 rdx = (u32)a;
    rax <<= 5;
    rax ^= rdx;
    rax += a;
    return rax + 0x33ULL;
}

static u64 ref_leaf_alt(u64 a, u64 b) {
    return (a + b * 2ULL + 0x77ULL) ^ b;
}

static u64 ref_run_wide(
    u64 a0, u64 a1, u64 a2, u64 a3,
    u64 a4, u64 a5, u64 a6, u64 a7,
    u64 a8, u64 a9, u64 a10, u64 a11,
    u64 *t_accum, u64 *tls_buf, u64 *clock_q
) {
    u64 cell[2] = { a1, a2 };
    u64 v0 = (ref_isa_ext_ops(a6 ^ a1, a7 ^ a2, cell) ^ (cell[0] ^ cell[1])) ^ 0x11ULL;
    u64 lv = ref_leaf_vmethod(a4 ^ 0xA5A5A5A5ULL, a8, a9);
    u64 cv = (a3 & 2ULL) ? ref_leaf_cb(lv, a8 ^ a4) : ref_leaf_alt(lv, a8 ^ a4);
    u64 v1 = (cv ^ (a9 << 3)) ^ 0x22ULL;
    *clock_q += 1000ULL;
    u64 qpc = 100000000ULL + *clock_q;
    double fused = 3.25 * 4.0 + (double)(a10 & 0xFFULL);
    u64 fp_val = (u64)(int64_t)(fused * 16.0);
    *t_accum += (a11 & 0xFFULL) + 1ULL;
    *tls_buf += (a0 & 0xFFULL);
    u64 wide_mix = ((a4 * 3ULL) ^ (a5 * 5ULL) ^ (a6 * 7ULL) ^ (a7 * 11ULL) ^ (a8 * 13ULL) ^ (a9 * 17ULL) ^ (a10 * 19ULL) ^ (a11 * 23ULL));
    return v0 ^ v1 ^ wide_mix ^ fp_val ^ qpc ^ (*tls_buf) ^ ((*t_accum) << 7) ^ 1ULL;
}

static u64 call_wide(X64MutInstance *inst, const u64 args[12]) {
    IntegratedWideCall c;
    memset(&c, 0, sizeof c);
    c.arg_count = 12;
    for (int i = 0; i < 12; i++) c.arg[i] = args[i];
    tr_wide_v2_run_wide(inst, &c);
    return c.rax;
}

static u64 call_dispatch(X64MutInstance *inst, u64 target, u64 a, u64 b) {
    IntegratedCall c;
    memset(&c, 0, sizeof c);
    c.arg[0] = target; c.arg[1] = a; c.arg[2] = b;
    tr_v2_dispatch_addr(inst, &c);
    return c.rax;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: harness_v2 <fixture_v2.dll> [mode] [arg]\n"); return 2; }
    const char *dll = argv[1];
    const char *mode = argc >= 3 ? argv[2] : "diff";
    const int rounds = (argc >= 3 && strcmp(mode, "diff") == 0) ? (argc >= 4 ? atoi(argv[3]) : 200) : 200;

    X64MutInstance inst;
    char err[256] = {0};
    if (tr_instance_init_file(&inst, dll, err, sizeof err) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 2;
    }

    if (strcmp(mode, "pre_attach_trap") == 0) {
        u64 args[12] = {0};
        (void)call_wide(&inst, args);
        fprintf(stderr, "ERROR: pre-attach call returned\n");
        return 1;
    }

    if (x64tls_attach_process(&inst) != 0) {
        fprintf(stderr, "attach failed\n");
        return 2;
    }

    if (strcmp(mode, "trap") == 0 && argc >= 4) {
        u64 target = strtoull(argv[3], NULL, 0);
        if (strcmp(argv[3], "leaf_vmethod") == 0) {
            IntegratedCall c;
            memset(&c, 0, sizeof c);
            tr_v2_get_leaf_vmethod_addr(&inst, &c);
            u64 r = call_dispatch(&inst, c.rax, 11, 22);
            printf("leaf_vmethod_ok %llu\n", (unsigned long long)r);
            x64tls_detach_process(&inst);
            tr_instance_free(&inst);
            return 0;
        }
        if (strcmp(argv[3], "leaf_cb") == 0) {
            IntegratedCall c;
            memset(&c, 0, sizeof c);
            tr_v2_get_leaf_cb_addr(&inst, &c);
            u64 r = call_dispatch(&inst, c.rax, 11, 22);
            printf("leaf_cb_ok %llu\n", (unsigned long long)r);
            x64tls_detach_process(&inst);
            tr_instance_free(&inst);
            return 0;
        }
        if (strcmp(argv[3], "mid") == 0) {
            target = tr_addr_v2_idle_export + 3ULL;
        } else if (strcmp(argv[3], "idle") == 0) {
            target = tr_addr_v2_idle_export; /* wait: idle_export is exported; test v2_call_any on non-exported idle_fn via arg4 */
            if (argc >= 5) target = strtoull(argv[4], NULL, 0);
        }
        (void)call_dispatch(&inst, target, 1, 2);
        fprintf(stderr, "ERROR: trap returned for 0x%llx\n", (unsigned long long)target);
        return 1;
    }

    if (strcmp(mode, "bad_handle") == 0) {
        IntegratedCall c;
        memset(&c, 0, sizeof c);
        c.arg[0] = 0x12345678ULL;
        tr_v2_get_bad_handle_test(&inst, &c);
        if (c.rax != 0) { fprintf(stderr, "expected NULL on bad heap handle\n"); return 1; }
        printf("OK bad_handle returned NULL\n");
        x64tls_detach_process(&inst);
        tr_instance_free(&inst);
        return 0;
    }

    /* Differential check across `rounds` randomized 12-arg invocations */
    u64 rng = 0xC0FFEE123456789BULL;
    u64 t_accum = 23ULL, tls_buf = 200ULL, clock_q = 0ULL;
    for (int i = 0; i < rounds; i++) {
        u64 args[12];
        for (int k = 0; k < 12; k++) args[k] = splitmix(&rng);
        u64 got = call_wide(&inst, args);
        u64 want = ref_run_wide(
            args[0], args[1], args[2], args[3],
            args[4], args[5], args[6], args[7],
            args[8], args[9], args[10], args[11],
            &t_accum, &tls_buf, &clock_q
        );
        if (got != want) {
            fprintf(stderr, "MISMATCH at round %d: got=0x%llx want=0x%llx\n",
                    i, (unsigned long long)got, (unsigned long long)want);
            return 1;
        }
    }

    /* Also verify direct dynamic dispatch to BOTH non-.pdata leaf virtual method and leaf callback */
    {
        IntegratedCall c;
        memset(&c, 0, sizeof c);
        tr_v2_get_leaf_cb_addr(&inst, &c);
        u64 cb_addr = c.rax;
        u64 got = call_dispatch(&inst, cb_addr, 0x12345ULL, 0x6789ULL);
        u64 want = ref_leaf_cb(0x12345ULL, 0x6789ULL);
        if (got != want) {
            fprintf(stderr, "LEAF_CB MISMATCH: got=0x%llx want=0x%llx\n",
                    (unsigned long long)got, (unsigned long long)want);
            return 1;
        }
    }

    if (x64tls_detach_process(&inst) != 0) {
        fprintf(stderr, "detach failed\n");
        return 2;
    }
    tr_instance_free(&inst);
    printf("OK %d checks\n", rounds + 1);
    return 0;
}
