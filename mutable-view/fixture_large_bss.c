/* Original Win64 DLL fixture with a mixed file-backed prefix (120 bytes)
 * and a large zero-initialized tail totaling ~64 MiB (64,787,984 bytes).
 * Tests lazy 4 KiB pages, cross-page-boundary reads/writes, state isolation,
 * reset without full-size memset, OOB checks, and 16 MiB page-budget traps.
 */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

#define LARGE_BSS_TAIL_BYTES 64787864ULL /* 64,787,984 - 120 */

/* 120-byte initialized file-backed prefix (15 x uint64_t) */
static uint64_t g_prefix_u64[15] = {
    0x0102030405060708ULL, 0x1112131415161718ULL, 0x2122232425262728ULL,
    0x3132333435363738ULL, 0x4142434445464748ULL, 0x5152535455565758ULL,
    0x6162636465666768ULL, 0x7172737475767778ULL, 0x8182838485868788ULL,
    0x9192939495969798ULL, 0xA1A2A3A4A5A6A7A8ULL, 0xB1B2B3B4B5B6B7B8ULL,
    0xC1C2C3C4C5C6C7C8ULL, 0xD1D2D3D4D5D6D7D8ULL, 0xE1E2E3E4E5E6E7E8ULL,
};

/* Large zero-initialized BSS array (0 bytes on disk in PE file!) */
static uint8_t g_large_bss[LARGE_BSS_TAIL_BYTES];

EXPORT uint64_t lb_read_prefix(uint64_t idx) {
    if (idx >= 15) return 0xDEAD0001ULL;
    return g_prefix_u64[idx];
}

EXPORT void lb_write_prefix(uint64_t idx, uint64_t val) {
    if (idx < 15) g_prefix_u64[idx] = val;
}

EXPORT uint64_t lb_read_bss_u64(uint64_t byte_off) {
    return *(const uint64_t *)(g_large_bss + byte_off);
}

EXPORT void lb_write_bss_u64(uint64_t byte_off, uint64_t val) {
    *(uint64_t *)(g_large_bss + byte_off) = val;
}

EXPORT uint64_t lb_touch_pages(uint64_t count, uint64_t stride) {
    uint64_t acc = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint64_t off = i * stride;
        uint64_t v = 0x5A5A000000000000ULL ^ (i * 0x10101ULL);
        *(uint64_t *)(g_large_bss + off) = v;
        acc ^= v;
    }
    return acc;
}
