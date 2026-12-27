/* Original Win64 DLL fixture with >8 MiB immutable .rdata section,
 * real Win64 internal calls, tail calls, signed/unsigned checks, and lookups.
 */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

#define BIG_RODATA_BYTES (8ULL * 1024ULL * 1024ULL + 512ULL * 1024ULL) /* 8.5 MiB */
#define BIG_RODATA_WORDS (BIG_RODATA_BYTES / 4ULL)

extern const uint32_t k_big_rodata[BIG_RODATA_WORDS];

static const uint64_t k_meta[8] = {
    0x1111222233334444ULL, 0x5555666677778888ULL,
    0x9999AAAABBBBCCCCULL, 0xDDDDEEEEFFFF0001ULL,
    0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL,
    0xA5A55A5AA5A55A5AULL, 0x3141592653589793ULL,
};

static __attribute__((noinline)) uint64_t mix64(uint64_t x, uint64_t y) {
    uint64_t z = x ^ (y * 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    return z ^ (z >> 27);
}

EXPORT uint32_t rv_lookup_u32(uint64_t idx) {
    if (idx >= BIG_RODATA_WORDS) {
        return 0xDEAD0001U;
    }
    return k_big_rodata[idx];
}

EXPORT uint64_t rv_meta_lookup(uint64_t idx) {
    return k_meta[idx & 7ULL];
}

EXPORT uint64_t rv_multi_probe(uint64_t seed) {
    uint64_t w0 = rv_lookup_u32(0);
    uint64_t w1 = rv_lookup_u32(BIG_RODATA_WORDS / 4);
    uint64_t w2 = rv_lookup_u32(BIG_RODATA_WORDS / 2);
    uint64_t w3 = rv_lookup_u32((BIG_RODATA_WORDS * 3) / 4);
    uint64_t w4 = rv_lookup_u32(BIG_RODATA_WORDS - 1);
    uint64_t m  = rv_meta_lookup(seed);
    uint64_t acc = mix64(w0 ^ w1, w2 ^ w3);
    return mix64(acc ^ w4, m ^ seed);
}

EXPORT uint64_t rv_weighted_chain(uint64_t start_idx, uint64_t steps) {
    uint64_t acc = start_idx ^ 0xCAFEBABEULL;
    uint64_t idx = start_idx % BIG_RODATA_WORDS;
    if (steps > 64) steps = 64;
    for (uint64_t i = 0; i < steps; i++) {
        uint64_t val = rv_lookup_u32(idx);
        acc = mix64(acc + val, i + k_meta[i & 7ULL]);
        idx = (idx + val + 97ULL) % BIG_RODATA_WORDS;
    }
    return acc;
}

EXPORT uint32_t rv_tail_lookup(uint64_t idx) {
    return rv_lookup_u32(idx);
}

/* Intentionally unchecked byte read for negative OOB trap testing. */
EXPORT uint64_t rv_raw_read_u64(uint64_t byte_off) {
    const uint8_t *p = (const uint8_t *)k_big_rodata;
    const uint64_t *q = (const uint64_t *)(p + byte_off);
    return *q;
}

/* Intentionally attempts to write into .rdata for read-only protection trap testing. */
EXPORT void rv_raw_write_u32(uint64_t byte_off, uint32_t val) {
    uint8_t *p = (uint8_t *)k_big_rodata;
    *(volatile uint32_t *)(p + byte_off) = val;
}
