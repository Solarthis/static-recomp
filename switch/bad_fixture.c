/* bad_*: indirect jumps that must stay refused. good_* must be accepted, and `modulo` depends on the compiler. */
#include <stdint.h>
#define EX __declspec(dllexport)
#define NI __attribute__((noinline)) static
#define CASES(x, a) switch (x) { case 0: return a * 3; case 1: return a + 9; case 2: return a ^ 0x55; case 3: return a >> 3; \
                                 case 4: return a << 5; case 5: return a - 77; case 6: return ~a; case 7: return a * a;
NI uint32_t f0(uint32_t a) { return a * 3; }
NI uint32_t f1(uint32_t a) { return a ^ 5; }
NI uint32_t f2(uint32_t a) { return a - 9; }
static uint32_t (*const k_ops[4])(uint32_t) = {f0, f1, f2, f0};

EX uint32_t good_switch(uint32_t x, uint32_t a) { CASES(x, a) } return a; }
/* the source promises a range that the machine code does not check */
EX uint32_t bad_promised(uint32_t x, uint32_t a) { CASES(x, a) default: __builtin_unreachable(); } }
EX uint32_t bad_function_table(uint32_t i, uint32_t a) { return k_ops[i & 3](a) + 1; }
EX uint32_t bad_function_table_tail(uint32_t i, uint32_t a) { return k_ops[i & 3](a); }
EX uint32_t bad_pointer(uint32_t (*f)(uint32_t), uint32_t a) { return f(a); }
EX uint32_t bad_pointer_loop(uint32_t (**f)(uint32_t), uint32_t n, uint32_t a) {
    for (uint32_t i = 0; i < n; i++) a = f[i](a);
    return a;
}
/* bounded by arithmetic the analysis does not follow: GCC still emits a check (accepted), Clang drops it (refused) */
EX uint32_t modulo(const uint8_t *p, uint32_t n) {
    uint32_t s = 0, h = 1;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = p[i];
        switch (s) {
        case 0: h += c; s = c % 7; break;       case 1: h ^= c; s = c % 5; break;  case 2: h *= c; s = c % 3; break;
        case 3: h -= c; s = c % 7; break;       case 4: h = ~h; s = c % 6; break;  case 5: h <<= 1; s = c % 7; break;
        case 6: h >>= c & 7; s = c % 2; break;
        }
    }
    return h + s;
}
