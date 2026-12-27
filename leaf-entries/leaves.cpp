// Leaf functions only. Clang leaves them out of .pdata by itself; GCC never does, so there this file is built without tables.
#include "fixture.h"
uint64_t leaf_add(uint64_t a, uint64_t b) { return a + b + 1; }
uint64_t leaf_mix(uint64_t a, uint64_t b) { return (a ^ b << 7) * 0x9E3779B97F4A7C15u; }
uint64_t leaf_max(uint64_t a, uint64_t b) { return a > b ? a : b; }
uint64_t leaf_sum(uint64_t a, uint64_t b) {                   // a loop
    uint64_t v = b;
    for (uint64_t i = a & 63; i; i--) { v = v * 5 + i; asm volatile("" : "+r"(v)); }
    return v;
}
uint64_t leaf_thunk(uint64_t a, uint64_t b) { return heavy(a + 3, b); }
Op leaf_choose(uint64_t k) { return k & 1 ? leaf_mix : leaf_max; }
void leaf_tick(Job *j) { j->seed += 5; }
double leaf_scale(double a, double b) { return a * b + 0.5; }
uint64_t Counter::get() const { return x + 1; }
void Counter::bump(uint64_t n) { x += n; }
uint64_t Counter::both(uint64_t n) const { return x * n; }
uint64_t Twice::get() const { return x * 2 + y; }
void Twice::bump(uint64_t n) { x ^= n; y += 3; }
uint64_t Twice::both(uint64_t n) const { return heavy(x, n); }
