/* Original Win64 C fixture compiled with x86_64-w64-mingw32-gcc -O2 -maes -mpclmul -mavx2. */
#include <stdint.h>
#include <wmmintrin.h>

#define EXPORT __declspec(dllexport)

static __m128i aes128_expand(__m128i key, __m128i gen) {
    gen = _mm_shuffle_epi32(gen, 0xFF);
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    return _mm_xor_si128(key, gen);
}

EXPORT void cc_aes128_enc_dec(const uint8_t *pt, const uint8_t *key, uint8_t *ct_out, uint8_t *rt_out) {
    __m128i rk[11];
    rk[0] = _mm_loadu_si128((const __m128i *)key);
    rk[1]  = aes128_expand(rk[0], _mm_aeskeygenassist_si128(rk[0], 0x01));
    rk[2]  = aes128_expand(rk[1], _mm_aeskeygenassist_si128(rk[1], 0x02));
    rk[3]  = aes128_expand(rk[2], _mm_aeskeygenassist_si128(rk[2], 0x04));
    rk[4]  = aes128_expand(rk[3], _mm_aeskeygenassist_si128(rk[3], 0x08));
    rk[5]  = aes128_expand(rk[4], _mm_aeskeygenassist_si128(rk[4], 0x10));
    rk[6]  = aes128_expand(rk[5], _mm_aeskeygenassist_si128(rk[5], 0x20));
    rk[7]  = aes128_expand(rk[6], _mm_aeskeygenassist_si128(rk[6], 0x40));
    rk[8]  = aes128_expand(rk[7], _mm_aeskeygenassist_si128(rk[7], 0x80));
    rk[9]  = aes128_expand(rk[8], _mm_aeskeygenassist_si128(rk[8], 0x1B));
    rk[10] = aes128_expand(rk[9], _mm_aeskeygenassist_si128(rk[9], 0x36));

    __m128i s = _mm_xor_si128(_mm_loadu_si128((const __m128i *)pt), rk[0]);
    for (int i = 1; i < 10; i++) s = _mm_aesenc_si128(s, rk[i]);
    s = _mm_aesenclast_si128(s, rk[10]);
    _mm_storeu_si128((__m128i *)ct_out, s);

    s = _mm_xor_si128(s, rk[10]);
    for (int i = 9; i >= 1; i--) s = _mm_aesdec_si128(s, _mm_aesimc_si128(rk[i]));
    s = _mm_aesdeclast_si128(s, rk[0]);
    _mm_storeu_si128((__m128i *)rt_out, s);
}

/* Carry-less GF(2^128) multiply + CRC/GHASH-style fold using _mm_clmulepi64_si128. */
EXPORT void cc_clmul_karatsuba(const uint8_t *a_in, const uint8_t *b_in, uint8_t *out32) {
    __m128i a = _mm_loadu_si128((const __m128i *)a_in);
    __m128i b = _mm_loadu_si128((const __m128i *)b_in);
    __m128i lo = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i hi = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i m1 = _mm_clmulepi64_si128(a, b, 0x10);
    __m128i m2 = _mm_clmulepi64_si128(a, b, 0x01);
    __m128i mid = _mm_xor_si128(m1, m2);
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    _mm_storeu_si128((__m128i *)out32, lo);
    _mm_storeu_si128((__m128i *)(out32 + 16), hi);
}
