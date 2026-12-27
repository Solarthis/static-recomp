// Original fixture for object_calls.py: objects and function pointers that live on the guest stack.
// Built as a Win64 .exe without runtime library or imports, and for arm64 as the reference.
#include "fixture.h"
#define NOINLINE __attribute__((noinline))
#define INTERNAL NOINLINE static
typedef uint64_t (*Op)(uint64_t, uint64_t);
static uint64_t g_log;
static void *volatile g_seen;
extern "C" void __cxa_pure_virtual() { for (;;) {} }

// ---- objects with one of several immutable method tables
struct Shape {
    uint64_t a, b;
    Shape(uint64_t x, uint64_t y) : a(x), b(y) {}
    NOINLINE virtual uint64_t area() const { return a * b; }
    NOINLINE virtual uint64_t grow(uint64_t n) { a += n; return a; }
    NOINLINE virtual uint64_t mix(uint64_t n) { return grow(n) ^ area(); }      // virtual calls on `this`
};
struct Tri : Shape {
    Tri(uint64_t x, uint64_t y) : Shape(x, y) {}
    NOINLINE uint64_t area() const override { return a * b / 2; }
    NOINLINE uint64_t grow(uint64_t n) override { b ^= n; a += 3; return a - b; }
};
struct Ring : Shape {
    uint64_t hole;
    Ring(uint64_t x, uint64_t y) : Shape(x, y), hole(x & 7) {}
    NOINLINE uint64_t area() const override { return a * b - hole; }
    NOINLINE uint64_t grow(uint64_t n) override { hole += n & 15; g_log += hole; return hole * a; }
};
struct Room { alignas(16) unsigned char raw[64]; };

// one object, class chosen at run time, several calls; the methods write fields of the object
API uint64_t oc_pick(uint64_t kind, uint64_t x, uint64_t y) {
    Room room;
    Shape *s;
    if (kind % 3 == 0) s = new (room.raw) Shape(x, y);
    else if (kind % 3 == 1) s = new (room.raw) Tri(x, y);
    else s = new (room.raw) Ring(x, y);
    uint64_t r = s->area();
    r = r * 31 + s->grow(y);
    return r * 31 + s->area();
}
// one of two live objects behind one pointer
API uint64_t oc_either(uint64_t kind, uint64_t x) {
    Tri t(x, 5);
    Ring r(x + 1, 9);
    Shape *s = kind & 1 ? static_cast<Shape *>(&t) : &r;
    uint64_t v = s->grow(x);
    return v + s->area() * 3 + t.a + r.b;
}
// the object is made by a function of its own
INTERNAL void make(void *at, uint64_t kind, uint64_t x) {
    if (kind & 1) new (at) Tri(x, x + 2); else new (at) Ring(x, x + 7);
}
API uint64_t oc_factory(uint64_t kind, uint64_t x) {
    Room room;
    make(room.raw, kind, x);
    Shape *s = reinterpret_cast<Shape *>(room.raw);
    return s->area() + s->grow(kind) * 7;
}
// calls in a loop, the object keeps changing
API uint64_t oc_loop(uint64_t kind, uint64_t n) {
    Room room;
    Shape *s = kind & 1 ? static_cast<Shape *>(new (room.raw) Tri(n, kind)) : new (room.raw) Ring(n, kind);
    uint64_t v = 0;
    for (uint64_t i = 0; i < (n & 31); i++) v = v * 33 + s->grow(i) + s->area();
    return v;
}
// the class is replaced between two calls: the later table is the one that counts
API uint64_t oc_renew(uint64_t x) {
    Room room;
    Shape *s = new (room.raw) Tri(x, 11);
    asm("" : "+r"(s) : : "memory");
    uint64_t v = s->area();
    s = new (room.raw) Ring(x, 13);
    asm("" : "+r"(s) : : "memory");
    return v * 5 + s->area();
}

// a copy made with vector instructions
API uint64_t oc_copy(uint64_t kind, uint64_t x) {
    Room from, to;
    Shape *s = kind & 1 ? static_cast<Shape *>(new (from.raw) Tri(x, kind)) : new (from.raw) Ring(x, kind);
    asm("" : "+r"(s) : : "memory");
    to = from;
    s = reinterpret_cast<Shape *>(to.raw);
    asm("" : "+r"(s) : : "memory");
    return s->grow(x) * 3 + s->area();
}

// ---- function pointers in local memory
INTERNAL uint64_t op_add(uint64_t a, uint64_t b) { return a + b; }
INTERNAL uint64_t op_mul(uint64_t a, uint64_t b) { return a * b; }
INTERNAL uint64_t op_xor(uint64_t a, uint64_t b) { g_log ^= b; return a ^ (b << 3); }
struct Job { uint64_t seed; Op first, second; };
INTERNAL uint64_t tick(Job *j) { j->seed += 5; return j->seed; }
API uint64_t oc_job(uint64_t kind, uint64_t x) {
    Job j;
    j.seed = x;
    j.first = kind & 1 ? op_add : op_mul;
    j.second = kind & 2 ? op_xor : op_add;
    uint64_t v = tick(&j);
    v = j.first(v, j.seed);
    v += tick(&j);
    return j.second(v, j.seed);
}
API uint64_t oc_table(uint64_t i, uint64_t x) {
    Op volatile ops[4] = {op_add, op_mul, op_xor, op_add};
    uint64_t v = ops[i & 3](x, i);
    return ops[(i + 1) & 3](v, x);
}

// ---- must stay refused
API uint64_t no_caller(Shape *s) { return s->area() + 1; }                       // object from the caller
API uint64_t no_join(uint64_t kind, uint64_t x) {                                // one path leaves the object unmade
    Room room;
    Shape *s = reinterpret_cast<Shape *>(room.raw);
    if (kind & 1) new (room.raw) Tri(x, 3);
    asm("" : "+r"(s) : : "memory");
    return s->area();
}
API uint64_t no_alias(uint64_t *p, uint64_t x) {                                 // a write that might hit the object
    Room room;
    Shape *s = new (room.raw) Tri(x, 3);
    asm("" : "+r"(s) : : "memory");
    *p = x;
    return s->area();
}
API uint64_t no_index(uint64_t i, uint64_t x) {                                  // a write at an unknown place in the frame
    Room room;
    Shape *s = new (room.raw) Ring(x, 3);
    asm("" : "+r"(s) : : "memory");
    reinterpret_cast<volatile uint64_t *>(room.raw)[i] = x;
    return s->area();
}
API uint64_t no_partial(uint64_t x) {                                            // one byte of the table pointer changes
    Room room;
    Shape *s = new (room.raw) Tri(x, 3);
    asm("" : "+r"(s) : : "memory");
    reinterpret_cast<volatile uint8_t *>(room.raw)[1] = (uint8_t)x;
    return s->area();
}
API uint64_t no_vector(uint64_t x) {                                             // a 16-byte write over the table pointer
    Room room;
    Shape *s = new (room.raw) Tri(x, 3);
    asm("" : "+r"(s) : : "memory");
#ifdef _WIN32
    asm volatile("movups 8(%0), %%xmm0\n\tmovups %%xmm0, (%0)" : : "r"(s) : "xmm0", "memory");
#endif
    return s->area();
}
INTERNAL uint64_t smash(uint64_t *p, uint64_t v) { p[0] = v; return v + 1; }
API uint64_t no_callee(uint64_t x) {                                             // the callee replaces the table pointer
    Room room;
    Shape *s = new (room.raw) Tri(x, 3);
    uint64_t v = smash(reinterpret_cast<uint64_t *>(room.raw), x);
    asm("" : "+r"(s) : : "memory");
    return s->area() + v;
}
API uint64_t no_escape(Op f, uint64_t x) {                                       // address published, then unknown code runs
    Room room;
    Shape *s = new (room.raw) Tri(x, 3);
    g_seen = s;
    f(x, x);
    return s->area();
}
API uint64_t no_late(uint64_t x) {                                               // the call comes before the object is made
    Room room;
    Shape *s = reinterpret_cast<Shape *>(room.raw);
    asm("" : "+r"(s) : : "memory");
    uint64_t v = s->area();
    new (room.raw) Tri(x, 3);
    asm("" : "+r"(s) : : "memory");
    return v + s->area();
}
API uint64_t no_nested(uint64_t x) {                                             // a method calls through its own `this`
    Room room;
    Shape *s = new (room.raw) Ring(x, 3);
    asm("" : "+r"(s) : : "memory");
    return s->mix(x);
}
API uint64_t no_published(uint64_t x) {                                          // address published, nothing else happens
    Room room;
    Shape *s = new (room.raw) Tri(x, 3);
    g_seen = s;
    asm("" : "+r"(s) : : "memory");
    return s->area();
}
static Op g_table[2] = {op_add, op_mul};                                         // writable
struct Fake { const void *table; uint64_t v; };
API uint64_t no_writable(uint64_t i, uint64_t x) {
    Fake f = {g_table, x};
    asm("" : : "r"(&f) : "memory");
    return (*static_cast<Op *const *>(static_cast<const void *>(&f)))[i & 1](x, i);
}
API void set_table(uint64_t i) { g_table[i & 1] = op_xor; }
static const uint64_t k_numbers[2] = {0x1234, 0x140001000};                      // constants that are no function pointers
API uint64_t no_target(uint64_t x) {
    Fake f = {k_numbers, x};
    asm("" : : "r"(&f) : "memory");
    return (*reinterpret_cast<Op *const *>(&f))[1](x, x);
}
API uint64_t no_middle(uint64_t x) {                                             // inside a function, not its start
    Op volatile f = reinterpret_cast<Op>(reinterpret_cast<uint64_t>(&op_mul) + 1);
    return f(x, x);
}
API uint64_t no_null(uint64_t k, uint64_t x) {
    Op volatile f = k & 1 ? op_mul : nullptr;
    return f(x, x);
}
API uint64_t oc_log(void) { return g_log; }
API void oc_reset(void) { g_log = 0; g_seen = 0; }
