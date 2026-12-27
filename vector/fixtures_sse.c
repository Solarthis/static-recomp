/* Original Win64 COFF legacy SSE (non-VEX) fixtures.
 * Compiled with:
 *   clang -target x86_64-pc-windows-msvc -march=x86-64 -msse4.1 -O2 \
 *     -fno-asynchronous-unwind-tables -fno-stack-protector -ffreestanding -c
 *
 * Used to verify legacy SSE upper-lane preservation (bits 128..255 untouched).
 */
#include <smmintrin.h>

__m128 __vectorcall sse_add_mul(__m128 a, __m128 b, __m128 c) {
    return _mm_add_ps(_mm_mul_ps(a, b), c);
}

__m128 __vectorcall sse_blendv(__m128 a, __m128 b, __m128 mask) {
    return _mm_blendv_ps(a, b, mask);
}

__m128 __vectorcall sse_hadd_shuf(__m128 a, __m128 b) {
    __m128 h = _mm_hadd_ps(a, b);
    return _mm_shuffle_ps(h, a, 0x4E);
}

__m128 __vectorcall sse_min_max(__m128 a, __m128 b) {
    __m128 mn = _mm_min_ps(a, b);
    __m128 mx = _mm_max_ps(a, b);
    return _mm_blend_ps(mn, mx, 0x0C);
}
