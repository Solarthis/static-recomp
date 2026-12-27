/* Original Win64 DLL fixture exercising writable .data, zero-initialized .bss,
 * immutable .rdata, real internal calls, tail calls, and recursion.
 * Zero pointers inside .data (no base relocations inside mutable globals).
 */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

/* Immutable .rdata table */
static const uint64_t k_ro_weights[8] = {
    3ULL, 5ULL, 7ULL, 11ULL, 13ULL, 17ULL, 19ULL, 23ULL,
};

/* Initialized writable .data globals (non-zero initial state in PE file) */
static uint64_t g_data_seed = 0x0123456789ABCDEFULL;
static uint32_t g_data_counter = 42U;
static int32_t  g_data_bias[4] = { 10, -20, 30, -40 };

/* Zero-initialized writable .bss globals */
static uint64_t g_bss_total;
static uint32_t g_bss_calls;
static uint64_t g_bss_ring[8];

static __attribute__((noinline)) uint64_t mix_step(uint64_t x, uint64_t w) {
    uint64_t z = x ^ (w * 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 29)) * 0xBF58476D1CE4E5B9ULL;
    return z ^ (z >> 31);
}

static __attribute__((noinline)) uint64_t update_bss(uint64_t val) {
    uint32_t slot = g_bss_calls & 7U;
    g_bss_calls += 1U;
    g_bss_ring[slot] = val;
    g_bss_total += val;
    return g_bss_total;
}

EXPORT uint64_t mv_step(uint64_t input) {
    uint64_t idx = g_data_counter & 7ULL;
    uint64_t w = k_ro_weights[idx];
    int64_t b = (int64_t)g_data_bias[g_data_counter & 3U];
    g_data_counter += 1U;
    uint64_t mixed = mix_step(g_data_seed ^ input, w) + (uint64_t)b;
    g_data_seed = mixed;
    return update_bss(mixed);
}

EXPORT uint64_t mv_run_batch(uint64_t base, uint64_t count) {
    if (count > 32) count = 32;
    uint64_t last = 0;
    for (uint64_t i = 0; i < count; i++) {
        last = mv_step(base + i * 17ULL);
    }
    return last;
}

EXPORT uint64_t mv_get_seed(void) { return g_data_seed; }
EXPORT uint32_t mv_get_counter(void) { return g_data_counter; }
EXPORT uint64_t mv_get_bss_total(void) { return g_bss_total; }
EXPORT uint32_t mv_get_bss_calls(void) { return g_bss_calls; }
EXPORT uint64_t mv_get_bss_ring(uint64_t idx) { return g_bss_ring[idx & 7ULL]; }
EXPORT uint64_t mv_get_ro_weight(uint64_t idx) { return k_ro_weights[idx & 7ULL]; }

/* Tail call into update_bss */
EXPORT uint64_t mv_tail_record(uint64_t val) {
    return update_bss(val ^ k_ro_weights[val & 7ULL]);
}

/* Intentionally unchecked byte read/write for OOB & immutable separation trap tests */
EXPORT uint64_t mv_raw_read_data_u64(int64_t off) {
    const uint8_t *p = (const uint8_t *)g_data_bias;
    return *(const uint64_t *)(p + off);
}

EXPORT void mv_raw_write_data_u32(int64_t off, uint32_t val) {
    uint8_t *p = (uint8_t *)g_data_bias;
    *(volatile uint32_t *)(p + off) = val;
}

EXPORT void mv_raw_write_ro_u32(uint64_t idx, uint32_t val) {
    volatile uint32_t *p = (volatile uint32_t *)k_ro_weights;
    p[idx] = val;
}
