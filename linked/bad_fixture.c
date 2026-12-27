/* Every export here must be refused, each for the reason in test_linked.py. */
#include <stdint.h>
#define EX __declspec(dllexport)
#define NI __attribute__((noinline))
__declspec(dllimport) uint32_t GetTickCount(void);

volatile uint32_t g_counter = 3;
static uint32_t g_table[4] = {1, 2, 3, 4};
static const uint32_t k_ok[4] = {9, 8, 7, 6};
typedef uint32_t (*fn_t)(uint32_t);
NI static uint32_t f0(uint32_t x) { return x + 1; }
NI static uint32_t f1(uint32_t x) { return x * 3; }
static const fn_t k_fns[2] = {f0, f1};

EX uint32_t bad_read_global(void) { return g_counter; }
EX uint32_t bad_write_global(uint32_t v) { g_counter = v; return v; }
EX uint32_t bad_table_address(uint32_t i) { g_table[(i + 1) & 3]++; return g_table[i & 3]; }
EX uint32_t bad_import(void) { return GetTickCount() + 1; }
EX uint32_t bad_indirect(uint32_t i) { return k_fns[i & 1](i) + 1; }
EX uint64_t bad_function_address(void) { return (uint64_t)(uintptr_t)f0; }
EX uint32_t bad_tsc(void) { return (uint32_t)__builtin_ia32_rdtsc(); }
EX uint32_t bad_atomic(void) { static uint32_t n; return __sync_add_and_fetch(&n, 1); }
EX uint32_t bad_alloca(uint32_t n) {
    volatile uint8_t *p = __builtin_alloca((n & 63) + 1);
    p[0] = 1; p[n & 63] = 2;
    return p[0];
}
NI static uint32_t reads_global(uint32_t x) { return g_counter ^ x; }
EX uint32_t bad_only_in_callee(uint32_t x) { return reads_global(x) + 1; }
EX uint32_t bad_nine_args(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                          uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return (uint32_t)(a + b + c + d + e + f + g + h + i); }
EX uint32_t good_neighbour(uint32_t i) { return k_ok[i & 3]; }
