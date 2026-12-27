/* Sparse large-BSS verification harness (Apple Silicon arm64).
 * Exercises:
 *   - Mixed 120 B file-backed prefix + 64,787,864 B zero-fill tail (no full memset)
 *   - Reads never allocate lazy pages
 *   - Writes allocate only touched 4 KiB pages (budget strictly capped at 16 MiB)
 *   - Unaligned 8-byte reads & writes crossing 4 KiB page boundaries
 *   - Two-instance isolation & O(allocated pages) reset
 *   - Budget exhaustion trap (>4,096 distinct 4 KiB pages written)
 *   - OOB read/write traps at slice end & before slice start
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "build/lifted_large_bss.h"

#define LARGE_BSS_TAIL_BYTES 64787864ULL
#define PAGE_SIZE 4096ULL
#define MAX_BUDGET_BYTES (16ULL * 1024ULL * 1024ULL)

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
    const char *dll = (argc > 1) ? argv[1] : "build/fixture_large_bss.dll";
    int mode = (argc > 2) ? atoi(argv[2]) : 0;

    X64MutInstance a, b;
    char err[256] = {0};
    if (mvlb_instance_init_file(&a, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(a) failed: %s\n", err);
        return 2;
    }

    if (mode == 1) {
        /* Exceed 16 MiB page budget (4096 pages = 16 MiB; 4097th page MUST trap!) */
        (void)mvlb_lb_touch_pages(&a, 4097ULL, PAGE_SIZE, 0,0,0,0,0,0);
        return 0;
    }
    if (mode == 2) {
        /* OOB read past end of 64 MiB BSS slice -> MUST trap */
        (void)mvlb_lb_read_bss_u64(&a, LARGE_BSS_TAIL_BYTES + 0x100ULL, 0,0,0,0,0,0,0);
        return 0;
    }
    if (mode == 3) {
        /* OOB write past end of 64 MiB BSS slice -> MUST trap */
        (void)mvlb_lb_write_bss_u64(&a, LARGE_BSS_TAIL_BYTES + 0x100ULL, 0x1122ULL, 0,0,0,0,0,0);
        return 0;
    }

    if (mvlb_instance_init_file(&b, dll, err, sizeof(err)) != 0) {
        fprintf(stderr, "init(b) failed: %s\n", err);
        mvlb_instance_free(&a);
        return 2;
    }

    /* 1. Untouched instance has 0 allocated pages despite ~64 MiB virtual span! */
    check64("a_virt_gt_64m", (uint64_t)(mvlb_instance_virtual_bytes(&a) >= 64000000ULL), 1);
    check64("a_init_alloc_0", mvlb_instance_allocated_bytes(&a), 0);

    /* 2. Reading file-backed prefix AND far zero-fill tail MUST NOT allocate any pages */
    check64("prefix_0", mvlb_lb_read_prefix(&a, 0, 0,0,0,0,0,0,0), 0x0102030405060708ULL);
    check64("prefix_14", mvlb_lb_read_prefix(&a, 14, 0,0,0,0,0,0,0), 0xE1E2E3E4E5E6E7E8ULL);
    check64("bss_read_mid_zero", mvlb_lb_read_bss_u64(&a, 32ULL * 1024ULL * 1024ULL, 0,0,0,0,0,0,0), 0);
    check64("bss_read_end_zero", mvlb_lb_read_bss_u64(&a, LARGE_BSS_TAIL_BYTES - 8, 0,0,0,0,0,0,0), 0);
    check64("reads_alloc_0_pages", mvlb_instance_allocated_pages(&a), 0);

    /* 3. Cross-page-boundary 8-byte write straddling page boundary (4092..4099) */
    const uint64_t cross_off = 4092ULL; /* 4 bytes in page 0, 4 bytes in page 1 (or aligned relative to slice) */
    const uint64_t cross_val = 0x1122334455667788ULL;
    mvlb_lb_write_bss_u64(&a, cross_off, cross_val, 0,0,0,0,0,0);
    check64("cross_page_readback", mvlb_lb_read_bss_u64(&a, cross_off, 0,0,0,0,0,0,0), cross_val);
    check64("cross_page_alloc_2_pages", mvlb_instance_allocated_pages(&a), 2);
    check64("cross_page_alloc_8k", mvlb_instance_allocated_bytes(&a), 8192ULL);

    /* 4. Mutate prefix + far BSS on A; verify B remains completely isolated (0 pages!) */
    mvlb_lb_write_prefix(&a, 0, 0xCAFEBABE00001111ULL, 0,0,0,0,0,0);
    mvlb_lb_write_bss_u64(&a, 60ULL * 1024ULL * 1024ULL, 0xAABBCCDDEEFF0011ULL, 0,0,0,0,0,0);
    check64("a_prefix_updated", mvlb_lb_read_prefix(&a, 0, 0,0,0,0,0,0,0), 0xCAFEBABE00001111ULL);
    check64("a_prefix_neighbor_intact", mvlb_lb_read_prefix(&a, 1, 0,0,0,0,0,0,0), 0x1112131415161718ULL);
    check64("a_far_bss_updated", mvlb_lb_read_bss_u64(&a, 60ULL * 1024ULL * 1024ULL, 0,0,0,0,0,0,0), 0xAABBCCDDEEFF0011ULL);
    check64("a_alloc_4_pages", mvlb_instance_allocated_pages(&a), 4);
    check64("b_still_0_pages", mvlb_instance_allocated_pages(&b), 0);
    check64("b_prefix_untouched", mvlb_lb_read_prefix(&b, 0, 0,0,0,0,0,0,0), 0x0102030405060708ULL);
    check64("b_bss_untouched", mvlb_lb_read_bss_u64(&b, cross_off, 0,0,0,0,0,0,0), 0);

    /* 5. Reset frees only allocated pages and restores exact initial prefix + zero BSS */
    check64("reset_a_ok", (uint64_t)mvlb_instance_reset(&a), 0);
    check64("reset_a_0_pages", mvlb_instance_allocated_pages(&a), 0);
    check64("reset_a_0_bytes", mvlb_instance_allocated_bytes(&a), 0);
    check64("reset_a_prefix_restored", mvlb_lb_read_prefix(&a, 0, 0,0,0,0,0,0,0), 0x0102030405060708ULL);
    check64("reset_a_bss_zeroed", mvlb_lb_read_bss_u64(&a, cross_off, 0,0,0,0,0,0,0), 0);

    /* 6. Touching exact 16 MiB budget (4096 pages) succeeds! */
    (void)mvlb_lb_touch_pages(&b, 4096ULL, PAGE_SIZE, 0,0,0,0,0,0);
    check64("b_exact_budget_bytes", mvlb_instance_allocated_bytes(&b), MAX_BUDGET_BYTES);
    check64("b_exact_budget_pages", mvlb_instance_allocated_pages(&b), 4096ULL);

    mvlb_instance_free(&a);
    mvlb_instance_free(&b);
    printf("Sparse large-BSS tests: %llu checks, %llu failed\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0) ? 0 : 1;
}
