// Users of the leaves. Built as Win64 programs without runtime library or imports, and for arm64 as the reference.
#include "fixture.h"
#ifdef _MSC_VER
extern "C" int _fltused;
int _fltused;                                                   // the linker wants it once floating point is used
#endif
static uint64_t g_log;
static volatile Op g_kept;
NOINLINE static void note(uint64_t v) { g_log = g_log * 31 + v; asm volatile("" : : : "memory"); }
NOINLINE uint64_t heavy(uint64_t a, uint64_t b) { note(a); note(b); return a * 7 + b; }

// (a) callbacks: stored in a local struct, one of several, changed by a leaf in between
API uint64_t le_struct(uint64_t kind, uint64_t x) {
    Job j = {x, kind & 1 ? leaf_add : leaf_mix, kind & 2 ? leaf_max : leaf_sum};
    leaf_tick(&j);
    uint64_t v = j.first(x, j.seed);
    leaf_tick(&j);
    return j.second(v, j.seed);
}
API uint64_t le_const(uint64_t a, uint64_t b) { Op f = leaf_mix; HIDE(f); return f(a, b) + 1; }
static const Op k_ops[4] = {leaf_add, leaf_mix, leaf_max, leaf_sum};                       // read-only table
API uint64_t le_table(uint64_t i, uint64_t x) { return k_ops[i & 3](x, i) + 1; }
API uint64_t le_local(uint64_t i, uint64_t x) {                                            // table on the stack
    Op volatile ops[4] = {leaf_sum, leaf_add, leaf_thunk, leaf_mix};
    uint64_t v = ops[i & 3](x, i);
    return ops[(i + 1) & 3](v, x);
}
API double le_float(double a, double b) { double (*f)(double, double) = leaf_scale; HIDE(f); return f(a, b) + a; }
// opaque tokens: returned, stored for the caller, passed on, kept in a global. Nothing here calls them.
API Op le_token(uint64_t k) { return k & 1 ? leaf_add : leaf_sum; }
API void le_store(Job *out, uint64_t x) { out->seed = x; out->first = leaf_mix; out->second = leaf_thunk; }
NOINLINE static uint64_t name_of(Op f) {
    g_kept = f;
    return f == leaf_add ? 1 : f == leaf_mix ? 2 : f == leaf_max ? 3 : f == leaf_sum ? 4 : f == leaf_thunk ? 5 : 0;
}
API uint64_t le_pass(uint64_t k) { return name_of(k & 1 ? leaf_max : leaf_thunk) * 10 + name_of(leaf_choose(k >> 1)); }
// the callee gets the callback in a register: only a closed program can prove its call
NOINLINE static uint64_t apply(Op f, uint64_t a, uint64_t b) { return f(a, b) ^ b; }
API uint64_t le_apply(uint64_t a, uint64_t b) { return apply(leaf_add, a, b) + apply(leaf_mix, b, a); }

// (b) methods without .pdata, called on a local object
struct Room { alignas(16) unsigned char raw[64]; };
API uint64_t le_method(uint64_t kind, uint64_t x) {
    Room room;
    Counter *c = kind & 1 ? new (room.raw) Counter(x) : new (room.raw) Twice(x, kind);
    HIDE(c);
    uint64_t v = c->get();
    c->bump(kind);
    return v * 31 + c->get();
}
API uint64_t le_get(uint64_t x) {
    Room room;
    Counter *c = new (room.raw) Counter(x);
    HIDE(c);
    return c->get();
}
// (c) a leaf that only jumps to a function with .pdata, through a method table and through a callback
API uint64_t le_thunk(uint64_t a, uint64_t b) { Op f = leaf_thunk; HIDE(f); return f(a, b) + 1; }
API uint64_t le_both(uint64_t x, uint64_t n) {
    Room room;
    Counter *c = new (room.raw) Twice(x, 2);
    HIDE(c);
    return c->both(n) + 1;
}
// must stay refused: not known which function
API uint64_t no_caller(Op f, uint64_t x) { return f(x, x) + 1; }
API uint64_t no_object(Counter *c) { return c->get() + 1; }
API uint64_t no_kept(uint64_t x) { g_kept = leaf_add; Op f = g_kept; return f(x, x) + 1; }
API uint64_t le_log(void) { return g_log; }
API void le_reset(void) { g_log = 0; g_kept = 0; }
