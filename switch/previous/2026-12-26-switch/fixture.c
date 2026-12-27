/* Original fixture: switch statements that GCC and Clang compile to jump tables. Bodies differ on purpose, so that the
 * compiler cannot replace a switch by a lookup table of values. */
#include <stdint.h>
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((noinline))
#endif
#define INTERNAL __attribute__((noinline)) static

API uint32_t sw_dense(uint32_t x, uint32_t a, uint32_t b) {      /* a hole at 8, default */
    switch (x) {
    case 0: return a + b;  case 1: return a - b;  case 2: return a * b;  case 3: return a ^ b;  case 4: return a & b;
    case 5: return a | b;  case 6: return a << (b & 31);  case 7: return a >> (b & 31);  case 9: return ~a;
    default: return a * 7 + 77;
    }
}
API int32_t sw_negative(int32_t x, int32_t a, int32_t b) {       /* negative labels, fallthrough, no default */
    uint32_t r = (uint32_t)a;
    switch (x) {
    case -5: r += (uint32_t)b;       /* fallthrough */
    case -4: r ^= 9; break;          case -3: r *= 3; break;      case -2: r -= (uint32_t)b; break;
    case -1: r = 0 - r; break;       case 0: r = (uint32_t)b * r; break;  case 1: r = r >> 3; break;
    case 2: r = r / 3; break;        case 3: r = ~r; break;
    }
    return (int32_t)(r + 1);
}
API uint64_t sw_masked(uint8_t x, uint64_t a) {                  /* bounded by a mask; every value has a case */
    switch (x & 7) {
    case 0: return a * 3;  case 1: return a + 9;  case 2: return a ^ 0x55;  case 3: return a >> 3;
    case 4: return a << 5; case 5: return a - 77; case 6: return ~a;        case 7: return a * a;
    }
    return 0;
}
API uint64_t sw_wide(int64_t x, uint64_t a) {                    /* 64-bit selector far from zero */
    switch (x) {
    case 5000000000: return a * 3;  case 5000000001: return a + 9;  case 5000000002: return a ^ 0x55;
    case 5000000003: return a >> 3; case 5000000004: return a << 5; case 5000000005: return a - 77;
    case 5000000006: return ~a;     case 5000000007: return a * a;
    }
    return a;
}
API uint32_t sw_top(uint32_t x, uint32_t a) {                    /* labels that end at UINT32_MAX */
    switch (x) {
    case 0xFFFFFFF8u: return a * 3;  case 0xFFFFFFF9u: return a + 9;  case 0xFFFFFFFAu: return a ^ 0x55;
    case 0xFFFFFFFBu: return a >> 3; case 0xFFFFFFFCu: return a << 5; case 0xFFFFFFFDu: return a - 77;
    case 0xFFFFFFFEu: return ~a;     case 0xFFFFFFFFu: return a * a;
    default: return a + 1;
    }
}
API int32_t sw_lowest(int32_t x, uint32_t a) {                   /* labels that start at INT32_MIN */
    switch (x) {
    case INT32_MIN: a *= 3; break;          case INT32_MIN + 1: a += 9; break;   case INT32_MIN + 2: a ^= 0x55; break;
    case INT32_MIN + 3: a >>= 3; break;     case INT32_MIN + 4: a <<= 5; break;  case INT32_MIN + 5: a -= 77; break;
    case INT32_MIN + 6: a = ~a; break;      default: a *= a;
    }
    return (int32_t)a;
}
API uint32_t sw_short(int16_t x, uint32_t a) {                   /* 16-bit signed selector */
    switch (x) {
    case -2: return a * 3; case -1: return a + 9; case 0: return a ^ 0x55; case 1: return a >> 3; case 2: return a << 5;
    case 3: return a - 77; case 4: return ~a;     case 6: return a * a;    default: return a ^ (uint32_t)(int32_t)x;
    }
}

INTERNAL uint32_t helper(uint32_t a, uint32_t b) { return (a ^ b) * 0x9E3779B1u + (a >> 7); }
INTERNAL uint32_t mix(uint32_t a) { return helper(a, a << 3) ^ 0x1234; }

/* A small bytecode interpreter: switch in a loop, calls between dispatches, stack array, memory operands. */
API uint32_t sw_interpret(const uint8_t *code, uint32_t n, uint32_t acc) {
    uint32_t reg[4] = {1, 2, 3, 4}, pc = 0, steps = 0;
    while (pc < n && steps++ < 200) {
        uint8_t op = code[pc++], arg = pc < n ? code[pc] : 0;
        switch (op) {
        case 0: acc += arg; pc++; break;
        case 1: reg[arg & 3] = acc; pc++; break;
        case 2: acc ^= reg[arg & 3]; pc++; break;
        case 3: acc = helper(acc, arg); break;
        case 4: acc *= 3; break;
        case 5: if (acc & 1) pc += arg & 7; break;
        case 6: acc = mix(acc) + reg[0]; break;
        case 7: pc = arg % (n ? n : 1); break;
        case 8: acc = acc / (arg + 1u); pc++; break;
        case 9: reg[acc & 3] += helper(reg[1], acc); break;
        case 12: return acc ^ reg[2];
        default: acc -= op;
        }
    }
    return acc + reg[0] + reg[1] + reg[2] + reg[3];
}
/* State machine: the selector is assigned in the cases themselves. */
API uint32_t sw_machine(const uint8_t *text, uint32_t n) {
    uint32_t state = 0, words = 0, digits = 0, hash = 5;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = text[i];
        switch (state) {
        case 0: state = c < 85 ? 1 : c < 170 ? 2 : 3; break;
        case 1: words++; state = c & 1 ? 4 : 0; break;
        case 2: digits += c; state = c & 2 ? 5 : 1; break;
        case 3: hash = hash * 33 + c; state = c & 4 ? 6 : 2; break;
        case 4: hash ^= words; state = 5; break;
        case 5: words += digits & 3; state = c & 8 ? 0 : 6; break;
        case 6: digits ^= hash; state = c & 3; break;
        }
    }
    return hash + words * 3 + digits * 5 + state;
}
API uint32_t sw_nested(uint32_t x, uint32_t y, uint32_t a) {     /* two levels, and a second table on the same index */
    switch (x) {
    case 0: a += y; break;
    case 1:
        switch (y) {
        case 10: a ^= 1; break;   case 11: a *= 5; break;  case 12: a >>= 2; break;  case 13: a = helper(a, y); break;
        case 14: a = ~a; break;   case 15: a -= x; break;  default: a = 0;
        }
        break;
    case 2: a *= 9; break;  case 3: a = mix(a); break;  case 4: a |= y; break;  case 5: a &= y; break;
    default: a ^= 0xFF;
    }
    a = helper(a, x);
    switch (x) {
    case 0: return a * 3;  case 1: return a + 9;  case 2: return a ^ 0x55;  case 3: return a >> 3;
    case 4: return a << 5; case 5: return a - 77; case 6: return ~a;        default: return a;
    }
}
API float sw_float(uint32_t op, float a, float b) {              /* float work in the cases */
    switch (op) {
    case 0: return a + b;  case 1: return a - b;  case 2: return a * b;  case 3: return a / b;
    case 4: return a < b ? a : b;  case 5: return __builtin_sqrtf(a);    case 6: return (float)(int32_t)op - a;
    case 8: return b * b + a;      default: return a;
    }
}
API uint32_t sw_tail(uint32_t x, uint32_t a) {                   /* cases that end in a call */
    switch (x) {
    case 1: return helper(a, 1);  case 2: return mix(a);  case 3: return helper(x, a);  case 4: return mix(a + 1);
    case 5: return a / 5;         case 6: return helper(a, a);  case 7: return mix(~a); default: return a;
    }
}
#define C1(n) case (n): a = (a ^ ((n) * 0x01000193u)) + (a >> ((n) % 13 + 1)); if (a & ((n) + 1)) a = helper(a, n); break;
#define C10(n) C1(n) C1(n + 1) C1(n + 2) C1(n + 3) C1(n + 4) C1(n + 5) C1(n + 6) C1(n + 7) C1(n + 8) C1(n + 9)
API uint32_t sw_large(uint32_t x, uint32_t a) {                  /* 200 cases */
    switch (x) {
    C10(0) C10(10) C10(20) C10(30) C10(40) C10(50) C10(60) C10(70) C10(80) C10(90)
    C10(100) C10(110) C10(120) C10(130) C10(140) C10(150) C10(160) C10(170) C10(180) C10(190)
    default: a = 1;
    }
    return a;
}
