/* Original Win64 DLL fixture exercising compiler-generated static TLS variables:
 *   - initialized scalar (__declspec(thread) int32_t / int64_t / float)
 *   - initialized array (__declspec(thread) uint64_t[4])
 *   - zero-initialized scalar & array (__declspec(thread) uint64_t / uint8_t[64])
 *   - cross-function calls reading & mutating TLS state (caller -> callee -> leaf)
 *   - negative helper exports for bounds/RO-array/nonzero-slot trap testing
 *   - mixed vector-extra (vpsignb) + atomic (lock xadd) alongside TLS access
 */
#include <stdint.h>

#define EXPORT __declspec(dllexport)

__declspec(thread) int32_t tls_init_i32 = 0x12345678;
__declspec(thread) int64_t tls_init_i64 = -0x0102030405060708LL;
__declspec(thread) uint64_t tls_init_arr[4] = {11ULL, 22ULL, 33ULL, 44ULL};
__declspec(thread) uint64_t tls_zero_u64;
__declspec(thread) uint8_t tls_zero_arr[64];

__attribute__((aligned(32), used)) uint64_t g_shared_counter = 100ULL;

/* Helper leaf (not exported? Exported so modules/ separate compilation covers all) */
EXPORT uint64_t tl_leaf_add_zero(uint64_t delta) {
    tls_zero_u64 += delta;
    return tls_zero_u64;
}

EXPORT int32_t tl_get_init_i32(void) {
    return tls_init_i32;
}

EXPORT void tl_set_init_i32(int32_t v) {
    tls_init_i32 = v;
}

EXPORT int64_t tl_get_init_i64(void) {
    return tls_init_i64;
}

EXPORT uint64_t tl_get_arr(uint32_t idx) {
    return tls_init_arr[idx & 3U];
}

EXPORT void tl_set_arr(uint32_t idx, uint64_t v) {
    tls_init_arr[idx & 3U] = v;
}

EXPORT uint64_t tl_get_zero_u64(void) {
    return tls_zero_u64;
}

EXPORT uint8_t tl_get_zero_byte(uint32_t idx) {
    return tls_zero_arr[idx & 63U];
}

EXPORT void tl_set_zero_byte(uint32_t idx, uint8_t v) {
    tls_zero_arr[idx & 63U] = v;
}

/* Cross-function caller -> callee (tl_leaf_add_zero) mutating TLS state */
EXPORT uint64_t tl_cross_fn_step(int32_t s, uint64_t delta) {
    tls_init_i32 += s;
    tls_init_arr[2] += (uint64_t)(uint32_t)s;
    uint64_t z = tl_leaf_add_zero(delta);
    tls_zero_arr[63] = (uint8_t)(z & 0xFFU);
    return (uint64_t)(uint32_t)tls_init_i32 + tls_init_arr[2] + z + tls_zero_arr[63];
}

/* Return the synthetic guest TLS array pointer (from gs:[0x58]) so harness verifies NO host pointer! */
EXPORT uint64_t tl_get_guest_tls_array_va(void) {
    uint64_t p;
    __asm__ volatile("movq %%gs:0x58, %0" : "=r"(p));
    return p;
}

/* Return the synthetic guest TLS block pointer (slot 0) so harness verifies NO host pointer! */
EXPORT uint64_t tl_get_guest_tls_block_va(void) {
    uint64_t p;
    __asm__ volatile(
        "movq %%gs:0x58, %0\n\t"
        "movq (%0), %0"
        : "=r"(p)
    );
    return p;
}

/* Probe arbitrary offset from guest TLS block (used by harness to verify SizeOfZeroFill & OOB trap!) */
EXPORT uint64_t tl_read_tls_offset64(uint64_t off) {
    uint64_t p;
    __asm__ volatile(
        "movq %%gs:0x58, %0\n\t"
        "movq (%0), %0"
        : "=r"(p)
    );
    return *(const volatile uint64_t *)(uintptr_t)(p + off);
}

EXPORT void tl_write_tls_offset64(uint64_t off, uint64_t val) {
    uint64_t p;
    __asm__ volatile(
        "movq %%gs:0x58, %0\n\t"
        "movq (%0), %0"
        : "=r"(p)
    );
    *(volatile uint64_t *)(uintptr_t)(p + off) = val;
}

/* Attempt to write to read-only guest TLS pointer array (MUST trap!) */
EXPORT void tl_write_tls_array_bad(uint64_t val) {
    uint64_t p;
    __asm__ volatile("movq %%gs:0x58, %0" : "=r"(p));
    *(volatile uint64_t *)(uintptr_t)p = val;
}

/* Attempt to read nonzero TLS index slot (MUST trap!) */
EXPORT uint64_t tl_read_tls_slot1_bad(void) {
    uint64_t p;
    __asm__ volatile(
        "movq %%gs:0x58, %0\n\t"
        "movq 8(%0), %0"
        : "=r"(p)
    );
    return p;
}

/* Combined TLS + atomic (lock xadd) + vector-extra (vpsignb) */
EXPORT uint64_t tl_mixed_tls_atomic_vec(uint64_t delta, const uint8_t *a, const uint8_t *b, uint8_t *out16) {
    uint64_t old = delta;
    __asm__ volatile(
        "lock xaddq %0, g_shared_counter(%%rip)\n\t"
        "vmovdqu (%1), %%xmm0\n\t"
        "vmovdqu (%2), %%xmm1\n\t"
        "vpsignb %%xmm1, %%xmm0, %%xmm2\n\t"
        "vmovdqu %%xmm2, (%3)\n\t"
        "vzeroupper"
        : "+r"(old)
        : "r"(a), "r"(b), "r"(out16)
        : "xmm0", "xmm1", "xmm2", "memory", "cc"
    );
    tls_zero_u64 += old;
    return tls_zero_u64;
}
