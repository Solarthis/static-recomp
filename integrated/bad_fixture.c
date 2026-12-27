/* Every bad_* export must be refused for the reason listed in test_integrated.py; good_* must be accepted. */
#include <emmintrin.h>
#include <stdint.h>
#define EX __declspec(dllexport)
#define NI __attribute__((noinline)) static
__declspec(dllimport) uint32_t GetTickCount(void);

float g_gain = 2.0f;
static const float k_ok[4] = {1, 2, 3, 4};
typedef float (*op_t)(float);
NI float twice(float x) { return x * 2.0f; }
NI float thrice(float x) { return x * 3.0f; }
static const op_t k_ops[2] = {twice, thrice};

EX float bad_mutable_float(float x) { return x * *(volatile float *)&g_gain; }
EX float bad_store_float(float x) { *(volatile float *)&g_gain = x; return x; }
EX float bad_double(float x) { return (float)((double)x * 1.1); }
EX float good_int_to_float(int32_t x) { return (float)x; }
EX int32_t good_float_to_int(float x) { return (int32_t)x; }
EX float bad_indirect(float x, uint32_t i) { return k_ops[i & 1](x) + 1.0f; }
EX float bad_import(float x) { return GetTickCount() > 5 ? x : 0.0f; }
EX float bad_estimate(float x) { return _mm_cvtss_f32(_mm_rsqrt_ss(_mm_set_ss(x))); }
EX void good_int_simd(__m128i *p) { _mm_storeu_si128(p, _mm_add_epi32(_mm_loadu_si128(p), _mm_set1_epi32(3))); }
EX void bad_rounding(uint32_t v) { _mm_setcsr(v); }
EX void bad_stream(float *p, float x) { _mm_stream_ps(p, _mm_set1_ps(x)); }
NI float hidden(float x) { return x + *(volatile float *)&g_gain; }
EX float bad_only_in_callee(float x) { return hidden(x) * 2.0f; }
EX float bad_nine_args(float a, float b, float c, float d, float e, float f, float g, float h, float i) {
    return a + b + c + d + e + f + g + h + i;
}
EX float good_table(uint32_t i, float x) { return k_ok[i & 3] * x; }
