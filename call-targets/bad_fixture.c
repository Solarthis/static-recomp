/* Original programs with function-pointer calls that must stay refused: nothing in the file proves the target. */
#include <stdint.h>
#define API __declspec(dllexport)
#define INTERNAL __attribute__((noinline)) static
typedef uint64_t (*fn)(uint64_t);
typedef struct { uint64_t v; fn run; } Object;
__declspec(dllimport) uint64_t ext_fn(uint64_t);
INTERNAL uint64_t one(uint64_t x) { return x + 1; }
INTERNAL uint64_t two(uint64_t x) { return x * 2; }
INTERNAL uint64_t each(fn f, uint64_t x) { return f(x) + f(x + 1); }
static fn g_hook = one, g_table[2] = {one, two};
static const fn k_table[3] = {one, two, one};
static const fn k_null[3] = {one, 0, two};
API uint64_t bad_parameter(fn f, uint64_t x) { return f(x) + 1; }                       /* callback from outside */
API uint64_t bad_callback(uint64_t x) { return each(one, x) ^ each(two, x); }           /* internal callback argument */
API void     bad_set_hook(fn f) { g_hook = f; }
API uint64_t bad_hook(uint64_t x) { return g_hook(x) + 1; }                             /* writable pointer */
API uint64_t bad_writable_table(uint32_t i, uint64_t x) { g_table[x & 1] = two; return i < 2 ? g_table[i](x) + 1 : 0; }
API uint64_t bad_object(const Object *o) { return o->run(o->v) + 1; }                   /* pointer in caller memory */
API uint64_t bad_unchecked(uint64_t i, uint64_t x) { return k_table[i](x) + 1; }
API uint64_t bad_bound(uint32_t i, uint64_t x) { return i <= 64 ? k_table[i](x) + 1 : 0; }
API uint64_t bad_null(uint32_t i, uint64_t x) { return i < 3 ? k_null[i](x) + 1 : 0; }
API uint64_t bad_integer(uint64_t p, uint64_t x) { return ((fn)(uintptr_t)(p * 16))(x) + 1; }
API uint64_t bad_import(uint64_t x) { return ext_fn(x) + 1; }
API uint64_t bad_returned(uint64_t x) { fn f = (fn)(uintptr_t)two(x); return f(x) + 1; }
API uint64_t good_direct(uint64_t x) { return one(x) ^ two(x); }
