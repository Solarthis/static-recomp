/* Negative Win64 COFF fixtures that lift_vector.py MUST reject (fail closed). */
#include <immintrin.h>

volatile float g_writable_scale = 2.0f;

__m128 __vectorcall bad_writable_data(__m128 a) {
    return _mm_mul_ps(a, _mm_set1_ps(g_writable_scale));
}

__m128 __vectorcall bad_rsqrt(__m128 a) {
    return _mm_rsqrt_ps(a);
}

__m128d __vectorcall bad_double_pd(__m128d a, __m128d b) {
    return _mm_add_pd(a, b);
}

extern __m128 __vectorcall external_helper(__m128 a);

__m128 __vectorcall bad_external_call(__m128 a) {
    return external_helper(a);
}
