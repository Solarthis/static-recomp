/* Original fixture for call_targets.py, plain C: calls through constant function pointers and read-only function tables.
 * All callees are internal. State is kept in writable globals, results also go to caller buffers. */
#include <stdint.h>
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((noinline))
#endif
#define INTERNAL __attribute__((noinline)) static
#define HIDE(p) __asm__("" : "+r"(p))      /* keeps the compiler from turning the call into a direct one */

typedef uint64_t (*op2)(uint64_t, uint64_t);
typedef float (*fop)(float, float);
typedef uint64_t (*op6)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef void (*sink)(uint32_t *, uint32_t);

static uint64_t g_acc = 3, g_calls[8];
static uint32_t g_depth;

INTERNAL uint64_t op_add(uint64_t a, uint64_t b) { g_calls[0]++; return a + b; }
INTERNAL uint64_t op_sub(uint64_t a, uint64_t b) { g_calls[1]++; return a - b; }
INTERNAL uint64_t op_mul(uint64_t a, uint64_t b) { g_calls[2]++; return a * b; }
INTERNAL uint64_t op_div(uint64_t a, uint64_t b) { g_calls[3]++; return b ? a / b : ~a; }
INTERNAL uint64_t op_rot(uint64_t a, uint64_t b) { return a >> (b & 63) | a << (-b & 63); }
INTERNAL uint64_t op_mix(uint64_t a, uint64_t b) { return op_rot(a ^ 0x9E3779B97F4A7C15u, op_mul(a, b) & 31) + op_sub(b, a); }
INTERNAL uint64_t op_acc(uint64_t a, uint64_t b) { g_acc = g_acc * 31 + (a ^ b); return g_acc; }
/* uses many registers, all of which Win64 lets it change or makes it restore */
INTERNAL uint64_t op_busy(uint64_t a, uint64_t b) {
    uint64_t v[6] = {a, b, a ^ b, a + b, a * 3, b * 5};
    for (int r = 0; r < 4; r++) for (int i = 0; i < 6; i++) v[i] = v[i] * (v[(i + 1) % 6] | 1) + v[(i + 2) % 6];
    return op_add(v[0] ^ v[3], v[1]) ^ op_sub(v[2] ^ v[4], v[5]);
}
INTERNAL float f_add(float a, float b) { return a + b; }
INTERNAL float f_mul(float a, float b) { return a * b; }
INTERNAL float f_pick(float a, float b) { return a < b ? b - a : a; }
INTERNAL float f_div(float a, float b) { return b != 0.0f ? a / b : 1.5f; }
INTERNAL uint64_t six_a(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return a + 2 * b + 3 * c + 5 * d + 7 * e + 11 * f; }
INTERNAL uint64_t six_b(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return (a ^ f) * (b | 1) + (c ^ e) - d; }
INTERNAL void put_inc(uint32_t *p, uint32_t x) { p[0] += x; p[1]++; }
INTERNAL void put_xor(uint32_t *p, uint32_t x) { p[2] ^= x; p[3] = p[0]; }
INTERNAL void put_all(uint32_t *p, uint32_t x) { for (int i = 0; i < 4; i++) p[i] = p[i] * 3 + x; }

static const op2 k_ops[8] = {op_add, op_sub, op_mul, op_div, op_rot, op_mix, op_acc, op_busy};
static const op2 k_holes[6] = {op_add, 0, op_mix, 0, 0, op_busy};
static const fop k_float[4] = {f_add, f_mul, f_pick, f_div};
static const op6 k_six[2] = {six_a, six_b};
static const sink k_sink[3] = {put_inc, put_xor, put_all};
typedef struct { uint32_t id; op2 first, second; } Methods;          /* a hand-made virtual table */
static const Methods k_int = {7, op_add, op_mul}, k_bits = {9, op_rot, op_mix};
static const struct { uint32_t weight; op2 run; } k_records[5] = {{3, op_sub}, {5, op_busy}, {7, op_acc}, {11, op_rot}, {13, op_add}};

/* one constant target */
API uint64_t ct_constant(uint64_t a, uint64_t b) { op2 f = op_mix; HIDE(f); return f(a, b) + 1; }
/* one of two constants */
API uint64_t ct_choice(uint32_t c, uint64_t a, uint64_t b) { op2 f = c > 9 ? op_busy : op_div; HIDE(f); return f(a, b) ^ c; }
/* constant kept in a register across several calls */
API uint64_t ct_repeat(uint32_t n, uint64_t a) {
    op2 f = op_acc; HIDE(f);
    for (uint32_t i = 0; i < (n & 15); i++) a = f(a, i) + 1;
    return a;
}
API uint64_t ct_table(uint32_t i, uint64_t a, uint64_t b) { return i < 8 ? k_ops[i](a, b) + i : ~a; }
API uint64_t ct_masked(uint64_t i, uint64_t a, uint64_t b) { return k_ops[i & 7](a, b) - 1; }
API uint64_t ct_offset(int32_t i, uint64_t a, uint64_t b) { return i >= -3 && i <= 4 ? k_ops[i + 3](b, a) * 2 : a - b; }
/* missing entries are tested before the call */
API uint64_t ct_holes(uint32_t i, uint64_t a, uint64_t b) {
    if (i >= 6) return 1;
    op2 f = k_holes[i];
    return f ? f(a, b) + 3 : 2;
}
API float ct_float(uint32_t i, float a, float b) { return i < 4 ? k_float[i](a, b) * 0.5f : a; }
API uint64_t ct_six(uint32_t i, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) { return i < 2 ? k_six[i](a, b, c, d, e, i + a) + e : c; }
API void ct_buffer(uint32_t i, uint32_t *p, uint32_t x) { if (i < 3) { k_sink[i](p, x); p[1] ^= i; } }
API uint64_t ct_methods(uint32_t kind, uint64_t a, uint64_t b) {
    const Methods *m = kind & 1 ? &k_int : &k_bits;
    return m->second(m->first(a, b), b) + m->id;
}
API uint64_t ct_record(uint32_t i, uint64_t a) { return i < 5 ? k_records[i].run(a, k_records[i].weight) + 1 : 0; }
/* the whole table in order; the result of each call feeds the next */
API uint64_t ct_loop(uint64_t a, uint64_t b) { for (int i = 0; i < 8; i++) a = k_ops[i](a, b) ^ b; return a; }
/* branch on a value computed before the call and on one returned by it */
API uint64_t ct_branch(uint32_t i, uint64_t a, uint64_t b) {
    if (i > 7) return 5;
    uint64_t r = k_ops[i](a, b);
    if (r > a) r -= i;
    if ((int64_t)r < 0) return op_add(r, 9);
    return a > b ? r : r + 1;
}
/* calls itself through a table; a switch and a function table in one function */
API uint64_t ct_tree(uint32_t code, uint64_t v);
static uint64_t t_leaf(uint64_t c, uint64_t v) { return op_acc(c, v); }
static uint64_t t_down(uint64_t c, uint64_t v) { return ct_tree((uint32_t)c >> 2, v + 1) + 1; }
static uint64_t t_both(uint64_t c, uint64_t v) { return ct_tree((uint32_t)c >> 3, v ^ c) ^ ct_tree((uint32_t)c >> 5, v); }
static const op2 k_tree[4] = {t_leaf, t_down, t_both, op_sub};
API uint64_t ct_tree(uint32_t code, uint64_t v) {
    if (!code) return v;
    g_depth++;
    switch (code & 7) {
    case 0: v += 1; break;       case 1: v ^= 0x55; break;   case 2: v *= 7; break;   case 3: v = ~v; break;
    case 4: v -= code; break;    case 5: v = v << 9 | v >> 55; break;                 case 6: v += g_depth; break;
    default: return op_sub(v, code) + 1;
    }
    return k_tree[code >> 3 & 3](code, v) + 1;
}
API uint64_t ct_state(uint32_t i) { return i < 8 ? g_calls[i] : i == 8 ? g_acc : g_depth; }
