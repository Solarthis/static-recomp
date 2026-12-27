#include "fixture_cpp.h"
Guard::Guard(u64 *p, u64 k) : m(p), key(k * 5 + 1) { m[16] += key; m[17]++; }
Guard::~Guard() { m[16] = (m[16] << 1 | m[16] >> 63) ^ key; m[18]++; }
u64 work(u64 *m, u64 x) { m[x & 15] += x; return (x ^ m[(x >> 4) & 15]) * 0x100000001B3ULL; }
#ifndef __aarch64__
/* The language runtime. Its functions are named by the exception tables or lie on paths that only an exception takes. */
EX void start(void) {}
namespace std { [[noreturn]] void terminate() { __builtin_trap(); } }
extern "C" {
#ifdef _MSC_VER
void *type_info_vftable[2] __asm__("??_7type_info@@6B@") = {};   // named by the type descriptors of `throw`
int __CxxFrameHandler3(...) { __builtin_trap(); }
[[noreturn]] void __std_terminate() { __builtin_trap(); }
int _purecall() { __builtin_trap(); }
int _fltused = 0;
#else
int __gxx_personality_seh0(...) { __builtin_trap(); }
void _Unwind_Resume(void *) { __builtin_trap(); }
void __cxa_pure_virtual() { __builtin_trap(); }
#ifndef THROW
void *__cxa_begin_catch(void *) { __builtin_trap(); }
void __cxa_end_catch() { __builtin_trap(); }
#endif
extern const void *const type_info_int[2] __asm__("_ZTIi");
const void *const type_info_int[2] = {nullptr, nullptr};
#endif
}
#endif
