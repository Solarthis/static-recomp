/* Original Win64 C fixture for static-recomp/init-tables/.
 * Tests bounded immutable .rdata init-function tables traversed by compiler-built loops,
 * transitive dependencies, and fail-closed negative cases.
 */
#include <stdint.h>

#define EXPORT __declspec(dllexport)

typedef void (*InitFn)(uint32_t *acc);

static uint32_t helper_step(uint32_t x, uint32_t k) {
    return (x * 33u) + k;
}

static void init_a(uint32_t *acc) { *acc = helper_step(*acc, 1u); }
static void init_b(uint32_t *acc) { *acc = helper_step(*acc, 2u); }
static void init_c(uint32_t *acc) { *acc = helper_step(*acc, 4u); }
static void init_d(uint32_t *acc) { *acc = helper_step(*acc, 7u); }

/* Immutable tables in .rdata */
static InitFn const tbl_with_nulls[4] = {init_a, (InitFn)0, init_b, init_c};
static InitFn const tbl_nonnull[3]    = {init_a, init_b, init_d};
static InitFn const tbl_single[1]     = {init_c};

/* Writable table genuinely placed in .data (exported so GCC -O2 cannot promote it to .rdata) */
EXPORT InitFn writable_tbl[3] = {init_a, init_b, init_c};

/* Bad immutable tables (MUST BE REFUSED) */
EXPORT InitFn const tbl_unknown_target[2] = {init_a, (InitFn)(uintptr_t)0x12345678ULL};

/* ---------------- positive functions ---------------- */

EXPORT uint32_t it_ptr_loop_nullcheck(uint32_t seed) {
    uint32_t acc = seed;
    for (InitFn const *p = tbl_with_nulls; p < tbl_with_nulls + 4; ++p) {
        InitFn f = *p;
        if (f) f(&acc);
    }
    return acc;
}

EXPORT uint32_t it_ptr_loop_nonnull(uint32_t seed) {
    uint32_t acc = seed;
    for (InitFn const *p = tbl_nonnull; p < tbl_nonnull + 3; ++p) {
        (*p)(&acc);
    }
    return acc;
}

EXPORT uint32_t it_ptr_loop_ne(uint32_t seed) {
    uint32_t acc = seed;
    InitFn const *end = tbl_with_nulls + 4;
    for (InitFn const *p = tbl_with_nulls; p != end; ++p) {
        InitFn f = *p;
        if (f != (InitFn)0) f(&acc);
    }
    return acc;
}

EXPORT uint32_t it_idx_loop_nullcheck(uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 0; i < 4u; ++i) {
        InitFn f = tbl_with_nulls[i];
        if (f) f(&acc);
    }
    return acc;
}

EXPORT uint32_t it_idx_loop_nonnull(uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 0; i < 3u; ++i) {
        tbl_nonnull[i](&acc);
    }
    return acc;
}

EXPORT uint32_t it_single_entry(uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 0; i < 1u; ++i) {
        tbl_single[i](&acc);
    }
    return acc;
}

/* ---------------- negative functions (MUST BE REFUSED) ---------------- */

EXPORT uint32_t bad_writable_table(uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 0; i < 3u; ++i) {
        if (writable_tbl[i]) writable_tbl[i](&acc);
    }
    return acc;
}

EXPORT uint32_t bad_null_unchecked(uint32_t seed) {
    uint32_t acc = seed;
    for (InitFn const *p = tbl_with_nulls; p < tbl_with_nulls + 4; ++p) {
        (*p)(&acc); /* NO null check despite NULL slot at index 1! */
    }
    return acc;
}

EXPORT uint32_t bad_unbounded_loop(InitFn const *begin, InitFn const *end, uint32_t seed) {
    uint32_t acc = seed;
    for (InitFn const *p = begin; p < end; ++p) {
        if (*p) (*p)(&acc);
    }
    return acc;
}

EXPORT uint32_t bad_unknown_target(uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 0; i < 2u; ++i) {
        if (tbl_unknown_target[i]) tbl_unknown_target[i](&acc);
    }
    return acc;
}

