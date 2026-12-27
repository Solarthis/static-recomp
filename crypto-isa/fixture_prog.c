/* Minimal Win64 program fixture for separate compilation via wide-entry and win32-imports. */
#include <stdint.h>
#include <wmmintrin.h>

#define EXPORT __declspec(dllexport)

EXPORT uint64_t prog_aes_clmul_hash(const uint8_t *in, uint32_t len, const uint8_t *key) {
    __m128i k = _mm_loadu_si128((const __m128i *)key);
    __m128i s = k;
    uint32_t blocks = len / 16u;
    for (uint32_t i = 0; i < blocks; i++) {
        __m128i b = _mm_loadu_si128((const __m128i *)(in + i * 16u));
        s = _mm_aesenc_si128(_mm_xor_si128(s, b), k);
    }
    s = _mm_aesenclast_si128(s, k);
    __m128i p = _mm_clmulepi64_si128(s, k, 0x10);
    uint64_t out[2];
    _mm_storeu_si128((__m128i *)out, p);
    return out[0] ^ out[1];
}
