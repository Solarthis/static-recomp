/* Original test program: single memory accesses of every size at any address, on an image with awkward data sections. */
#include <immintrin.h>
#include <stdint.h>
#define API __declspec(dllexport) __attribute__((noinline))
void *malloc(size_t); void free(void *); void *realloc(void *, size_t);
API uint64_t pr_load(const volatile void *p, uint32_t size);
API void pr_store(volatile void *p, uint32_t size, uint64_t v);
typedef uint64_t (*Load)(const volatile void *, uint32_t);
const uint32_t k_table[1500] = {1, 2, 3, [700] = 77, [1023] = 1023, [1024] = 1024, [1499] = 0xABCDEF};
const Load k_calls[3] = {pr_load, 0, pr_load};                 /* relocated pointers between constants */
const uint8_t k_bytes[37] = "read-only bytes of an odd length....";
uint8_t g_bytes[5000] = {9, 8, 7, [4090] = 1, 2, 3, 4, 5, 6, 7, 8, 9, [4999] = 200};
Load g_calls[4] = {pr_load, 0, 0, pr_load};                    /* relocated pointers between variables */
uint32_t g_after[30] = {5, 6, 7, [29] = 1};
uint8_t g_zero[9001];
API uint64_t pr_load(const volatile void *p, uint32_t size) {
    uint64_t w[4] = {0, 0, 0, 0};
    switch (size) {
    case 1: return *(const volatile uint8_t *)p;
    case 2: return *(const volatile uint16_t *)p;
    case 4: return *(const volatile uint32_t *)p;
    case 8: return *(const volatile uint64_t *)p;
    case 16: _mm_storeu_si128((__m128i *)w, _mm_loadu_si128((const __m128i *)p)); break;
    default: _mm256_storeu_si256((__m256i *)w, _mm256_loadu_si256((const __m256i *)p)); break;
    }
    return ((w[0] * 31 + w[1]) * 31 + w[2]) * 31 + w[3];
}
API void pr_store(volatile void *p, uint32_t size, uint64_t v) {
    switch (size) {
    case 1: *(volatile uint8_t *)p = (uint8_t)v; break;
    case 2: *(volatile uint16_t *)p = (uint16_t)v; break;
    case 4: *(volatile uint32_t *)p = (uint32_t)v; break;
    case 8: *(volatile uint64_t *)p = v; break;
    case 16: _mm_storeu_si128((__m128i *)p, _mm_set_epi64x((int64_t)(v * 7), (int64_t)v)); break;
    default: _mm256_storeu_si256((__m256i *)p, _mm256_set_epi64x((int64_t)(v * 3), (int64_t)(v * 5), (int64_t)(v * 7), (int64_t)v)); break;
    }
}
API void *pr_malloc(uint64_t n) { return malloc(n); }
API void pr_free(void *p) { free(p); }
API void *pr_realloc(void *p, uint64_t n) { return realloc(p, n); }
API uint64_t start(void) { return g_calls[0](k_calls, 8) + k_bytes[3] + g_after[1] + g_zero[5] + g_bytes[1] + k_table[2]; }
