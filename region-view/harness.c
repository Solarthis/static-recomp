/* Native Apple Silicon (arm64) differential & runtime-trap harness
 * for static-recomp/region-view/.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_bigro.h"

/* Native ARM64 reference declarations (compiled from fixture_bigro.c + big_rodata_arm64.S) */
extern uint32_t rv_lookup_u32(uint64_t idx);
extern uint64_t rv_meta_lookup(uint64_t idx);
extern uint64_t rv_multi_probe(uint64_t seed);
extern uint64_t rv_weighted_chain(uint64_t start_idx, uint64_t steps);
extern uint32_t rv_tail_lookup(uint64_t idx);

#define BIG_RODATA_BYTES (8ULL * 1024ULL * 1024ULL + 512ULL * 1024ULL)
#define BIG_RODATA_WORDS (BIG_RODATA_BYTES / 4ULL)

static uint64_t g_rng = 0xD1B54A32D192ED03ULL;
static uint64_t rng64(void) {
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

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

int main(int argc, char **argv) {
    const char *dll_path = (argc > 1) ? argv[1] : "build/fixture_bigro.dll";
    int mode = (argc > 2) ? atoi(argv[2]) : 0;

    if (mode == 1) {
        /* Mode 1: Call while no view is bound -> MUST trap */
        (void)rvl_rv_lookup_u32(0, 0, 0, 0, 0, 0, 0, 0);
        return 0;
    }

    X64PEView view;
    char err[256] = {0};
    if (rvl_view_init_file(&view, dll_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "view_init_file failed: %s\n", err);
        return 2;
    }
    rvl_bind_view(&view);

    if (mode == 2) {
        /* Mode 2: OOB read past end of immutable .rdata slice (past section vsize) -> MUST trap */
        (void)rvl_rv_raw_read_u64(BIG_RODATA_BYTES + 0x100ULL, 0, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    if (mode == 3) {
        /* Mode 3: Underflow / before start of .rdata slice (negative byte offset into code/meta) -> MUST trap */
        (void)rvl_rv_raw_read_u64((uint64_t)(-0x2000LL), 0, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    if (mode == 4) {
        /* Mode 4: Attempted write into immutable .rdata -> MUST trap */
        (void)rvl_rv_raw_write_u32(0, 0x12345678U, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    if (mode == 5) {
        /* Mode 5: Call after unbind_view -> MUST trap */
        rvl_unbind_view();
        (void)rvl_rv_lookup_u32(0, 0, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    if (mode == 6) {
        /* Mode 6: Forged X64PEView struct (validated=1, mutated byte) -> bind_view MUST trap */
        uint8_t *copy = (uint8_t *)malloc(view.size);
        if (!copy) return 3;
        memcpy(copy, view.bytes, view.size);
        copy[0x700] ^= 0x01; /* flip 1 bit inside the 8.5 MiB .rdata payload */
        X64PEView forged = { copy, view.size, 0, 1 };
        rvl_bind_view(&forged);
        free(copy);
        return 0;
    }
    if (mode == 7) {
        /* Mode 7: Explicit negative backing-view API checks (must NOT trap, must return errors) */
        X64PEView bad;
        int rc;
        rc = rvl_view_init(&bad, NULL, view.size, err, sizeof(err));
        if (rc != -1) { fprintf(stderr, "expected -1 for NULL, got %d\n", rc); return 10; }
        rc = rvl_view_init(&bad, view.bytes, view.size - 1, err, sizeof(err));
        if (rc != -2) { fprintf(stderr, "expected -2 for truncated, got %d\n", rc); return 11; }
        uint8_t *ext = (uint8_t *)malloc(view.size + 1);
        if (!ext) return 3;
        memcpy(ext, view.bytes, view.size);
        ext[view.size] = 0xAA;
        rc = rvl_view_init(&bad, ext, view.size + 1, err, sizeof(err));
        free(ext);
        if (rc != -2) { fprintf(stderr, "expected -2 for extended, got %d\n", rc); return 12; }
        uint8_t *flip = (uint8_t *)malloc(view.size);
        if (!flip) return 3;
        memcpy(flip, view.bytes, view.size);
        flip[0x100000] ^= 0x80;
        rc = rvl_view_init(&bad, flip, view.size, err, sizeof(err));
        free(flip);
        if (rc != -3) { fprintf(stderr, "expected -3 for 1-bit flip, got %d\n", rc); return 13; }
        if (bad.validated != 0 || bad.bytes != NULL) { fprintf(stderr, "failed init must leave view cleared\n"); return 14; }
        rc = rvl_view_init_file(&bad, "/nonexistent/pe_missing.dll", err, sizeof(err));
        if (rc != -1) { fprintf(stderr, "expected -1 for missing file, got %d\n", rc); return 15; }
        printf("Backing view rejection checks: 5/5 passed\n");
        rvl_unbind_view();
        rvl_view_close(&view);
        return 0;
    }

    /* Mode 0: Differential verification against native ARM64 reference */
    static const uint64_t edge_indices[] = {
        0, 1, 2, 3,
        BIG_RODATA_WORDS / 4 - 1, BIG_RODATA_WORDS / 4,
        BIG_RODATA_WORDS / 2 - 1, BIG_RODATA_WORDS / 2,
        (BIG_RODATA_WORDS * 3) / 4,
        BIG_RODATA_WORDS - 2, BIG_RODATA_WORDS - 1,
        BIG_RODATA_WORDS, BIG_RODATA_WORDS + 1, UINT64_MAX,
    };
    for (size_t i = 0; i < sizeof(edge_indices) / sizeof(edge_indices[0]); i++) {
        uint64_t idx = edge_indices[i];
        check64("lookup_edge", (uint32_t)rvl_rv_lookup_u32(idx, 0, 0, 0, 0, 0, 0, 0), rv_lookup_u32(idx));
        check64("tail_edge",   (uint32_t)rvl_rv_tail_lookup(idx, 0, 0, 0, 0, 0, 0, 0), rv_tail_lookup(idx));
    }

    for (uint64_t i = 0; i < 64; i++) {
        check64("meta_lookup", rvl_rv_meta_lookup(i, 0, 0, 0, 0, 0, 0, 0), rv_meta_lookup(i));
    }

    for (int t = 0; t < 20000; t++) {
        uint64_t idx = rng64() % (BIG_RODATA_WORDS + 16);
        check64("lookup_rand", (uint32_t)rvl_rv_lookup_u32(idx, 0, 0, 0, 0, 0, 0, 0), rv_lookup_u32(idx));
    }

    for (int t = 0; t < 1000; t++) {
        uint64_t seed = rng64();
        check64("multi_probe", rvl_rv_multi_probe(seed, 0, 0, 0, 0, 0, 0, 0), rv_multi_probe(seed));
    }

    for (int t = 0; t < 500; t++) {
        uint64_t start = rng64() % BIG_RODATA_WORDS;
        uint64_t steps = (rng64() % 64) + 1;
        check64("weighted_chain",
                rvl_rv_weighted_chain(start, steps, 0, 0, 0, 0, 0, 0),
                rv_weighted_chain(start, steps));
    }

    /* Check raw 8-byte read at very end of table matches two adjacent u32 words */
    uint64_t last_off = BIG_RODATA_BYTES - 8;
    uint64_t got_q = rvl_rv_raw_read_u64(last_off, 0, 0, 0, 0, 0, 0, 0);
    uint64_t exp_q = (uint64_t)rv_lookup_u32(BIG_RODATA_WORDS - 2) |
                     ((uint64_t)rv_lookup_u32(BIG_RODATA_WORDS - 1) << 32);
    check64("raw_read_last_u64", got_q, exp_q);

    rvl_unbind_view();
    rvl_view_close(&view);

    printf("Differential tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
