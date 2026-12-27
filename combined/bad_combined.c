/* Negative Win64 DLL fixture that combine.py MUST reject. */
#include <immintrin.h>
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#define IMPORT __declspec(dllimport)
#else
#define EXPORT
#define IMPORT
#endif

uint64_t g_target = 0x55ULL;
uint64_t *g_reloc_ptr = &g_target;

EXPORT uint64_t bad_reloc_ptr(void) {
    return (uint64_t)(uintptr_t)g_reloc_ptr;
}

IMPORT uint64_t external_fn(uint64_t x);
EXPORT uint64_t bad_import(uint64_t x) {
    return external_fn(x) + 1ULL;
}

EXPORT uint64_t bad_indirect(uint64_t (*fn)(uint64_t), uint64_t x) {
    return fn(x);
}

const float k_ro_f = 3.0f;
EXPORT void bad_const_write(void) {
    __asm__ volatile("movl $0x3f800000, k_ro_f(%%rip)" ::: "memory");
}

EXPORT __m128 bad_rsqrt(__m128 x) {
    return _mm_rsqrt_ps(x);
}

EXPORT __m128d bad_double(__m128d a, __m128d b) {
    return _mm_add_pd(a, b);
}
