/* Negative fixtures (own code only) that MUST be rejected by resolve_and_translate.py. */
#include <stdint.h>

int32_t writable_table[4] = {1, 2, 3, 4};

int32_t writable_ref(int32_t idx) {
    if ((uint32_t)idx >= 4u) return 0;
    return writable_table[idx];
}

extern const int32_t k_weights[8];
const int32_t *const k_ptr = &k_weights[0];

int32_t unsupported_op(int32_t x) {
    uint32_t a = 0, b = 0, c = 0, d = 0;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(x));
    return (int32_t)(a ^ b ^ c ^ d);
}
