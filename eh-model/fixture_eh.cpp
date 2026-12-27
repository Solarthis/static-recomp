/* Original functions with C++ cleanups. Built for Win64 (translated) and for ARM64 (reference).
 * u64 f(u64 *m, u64 a, u64 b, u64 c). m[0]: hash of all events, m[1]: their number, m[16..63]: the last 48 of them, m[2..15]: free. */
typedef unsigned long long u64;
typedef unsigned u32;
#ifdef _WIN32
#define F(n) extern "C" __declspec(dllexport) __declspec(noinline) u64 n(u64 *m, u64 a, u64 b, u64 c)
#else
#define F(n) extern "C" __attribute__((noinline)) u64 n(u64 *m, u64 a, u64 b, u64 c)
#endif
#define NOINLINE __attribute__((noinline))

static NOINLINE void event(u64 *m, u64 id) noexcept {
    m[0] = (m[0] ^ id) * 0x100000001B3ULL + 0x9E37;
    m[16 + m[1]++ % 48] = id;
}

/* ---- things that throw ---- */
struct Pair { u64 x, y; };
NOINLINE void step(u64 *m, u64 at, u64 stop, u64 v) {           /* throws an int at one of the steps */
    event(m, 1000 + at);
    if (at == stop) throw int(v * 7 + at);
}
NOINLINE u64 other(u64 *m, u64 kind, u64 v) {                   /* throws other types, or returns */
    event(m, 2000 + kind);
    switch (kind) {
    case 0: throw v * 3;
    case 1: throw Pair{v, ~v};
    case 2: throw double(u32(v)) * 0.25;
    case 3: throw (unsigned char)(v);
    default: return v ^ kind;
    }
}

/* ---- things with a destructor ---- */
struct G {                                                      /* destructor is usually inlined into the cleanup */
    u64 *m, id;
    G(u64 *p, u64 i) noexcept : m(p), id(i) { event(m, id); }
    ~G() { event(m, id + 500); m[2] += id; }
};
struct N {                                                      /* destructor is always called */
    u64 *m, id;
    N(u64 *p, u64 i) noexcept : m(p), id(i) { event(m, id); }
    NOINLINE ~N() { m[3] = m[3] * 3 + id; event(m, id + 500); }
};
struct Part {                                                   /* constructor can throw */
    u64 *m, id;
    NOINLINE Part(u64 *p, u64 i, u64 stop, u64 v) : m(p), id(i) { step(m, i % 100, stop, v); event(m, id); }
    ~Part() { event(m, id + 500); }
};

/* ---- entries ---- */
F(eh_scopes) {                                                  /* scopes one after another and inside each other; a % 8: where it throws */
    const u64 stop = a % 8;
    G g(m, 101);
    step(m, 0, stop, b);
    u64 r = c;
    {
        N n(m, 102);
        step(m, 1, stop, b);
        {
            G h(m, 103), i(m, 104);
            step(m, 2, stop, c);
            h.id += b % 7;                                      /* the cleanup must see the new value */
            step(m, 3, stop, c);
            r += h.id * i.id;
        }
        step(m, 4, stop, b + c);
        n.id += r % 5;
        step(m, 5, stop, b);
    }
    N last(m, 105 + r % 3);
    step(m, 6, stop, r);
    return r * 5 + m[2];
}
F(eh_loop) {                                                    /* one object per round, left by continue, break, return or a throw */
    G g(m, 111);
    u64 r = 0;
    for (u64 i = 0; i < b % 6 + 1; i++) {
        N n(m, 120 + i);
        if ((c >> i & 3) == 1) continue;
        step(m, i, a % 9, c);
        G h(m, 130 + i);
        if ((c >> i & 7) == 6) return r + 1;
        step(m, i + 1, a % 11, b);
        r += h.id ^ c;
        if (r % 13 == 5) break;
    }
    return r;
}
NOINLINE u64 plain(u64 *m, u64 a, u64 b, u64 c) {               /* no cleanup and no exception data, but saved registers */
    u64 x = a * 3 + b, y = b * 5 + c, z = c * 7 + a, r = 0;
    for (u64 i = 0; i < 3; i++) {
        r += eh_scopes(m, i == b % 5 ? a : a | 7, x, y) ^ z;
        x += r; y ^= z; z = z * 9 + x;
    }
    return r + x + y + z;
}
F(eh_nest) {                                                    /* cleanups of several frames, also through one without any */
    G g(m, 141);
    u64 r = plain(m, a, b, c);
    N n(m, 142);
    r += eh_loop(m, b, c, a);
    G h(m, 143);
    return r + plain(m, c, a, b);
}
F(eh_types) {                                                   /* other thrown types */
    N n(m, 151);
    u64 r = other(m, a % 6, b);
    G g(m, 152);
    r += other(m, b % 6, c);
    return r * 11;
}
F(eh_array) {                                                   /* a constructor throws: only finished elements are destroyed */
    G g(m, 161);
    Part one(m, 201, a % 12, b);
    Part p[4] = {{m, 202, a % 12, b}, {m, 203, a % 12, c}, {m, 204, a % 12, b}, {m, 205, a % 12, c}};
    step(m, 6, a % 12, b);
    return p[b % 4].id + one.id + c;
}
struct Base { Part p; N n; Base(u64 *m, u64 s, u64 v) : p(m, 301, s, v), n(m, 302) { step(m, 2, s, v); } ~Base() { event(n.m, 303); } };
struct Derived : Base {
    Part q; G g;
    Derived(u64 *m, u64 s, u64 v) : Base(m, s, v), q(m, 304, s, v), g(m, 305) { step(m, 5, s, v); event(m, 306); }
    ~Derived() { event(g.m, 307); }
};
F(eh_members) {                                                 /* bases and members in the reverse order of construction */
    Derived d(m, a % 9, b);
    step(m, 7, a % 9, c);
    Derived e(m, b % 9, c);
    return d.g.id + e.q.id;
}
struct Pass { u64 *m, id; Pass(u64 *p, u64 i) : m(p), id(i) { event(m, i); } Pass(const Pass &o) : m(o.m), id(o.id + 1) { event(m, id); } ~Pass() { event(m, id + 500); } };
NOINLINE u64 take(const Pass &x, u64 stop, u64 v) { step(x.m, x.id % 10, stop, v); return x.id + v; }
F(eh_temps) {                                                   /* temporaries, some of them only on one path */
    const Pass k(m, 401);
    u64 r = a & 1 ? take(Pass(k), b % 5, c) : 3;               /* by reference: who destroys an object passed by value depends on the ABI */
    r += b & 2 ? take(Pass(m, 411), a % 7, c) + 1 : take(k, 99, b);
    r += (c & 1 ? take(Pass(m, 421), c % 9, a) : 1) * 3;
    return c & 2 ? r : r + take(Pass(Pass(m, 431)), b % 8, a);
}
F(eh_tail) { if (c & 1) { G g(m, 171); step(m, 1, a % 3, b); } return eh_scopes(m, b, c, a); }
F(eh_none) { return a * b + c + m[4]++; }                        /* nothing of this at all */

struct Shape { u64 *m; Shape(u64 *p) : m(p) {} virtual u64 area(u64 v) = 0; virtual ~Shape() {} };
struct Square : Shape { using Shape::Shape; u64 area(u64 v) override { G g(m, 181); step(m, v % 4, 2, v); return v * v; } };
struct Circle : Shape { using Shape::Shape; u64 area(u64 v) override { step(m, v % 5, 3, v); return v * 3; } };
#ifdef _WIN32
extern "C" void __cdecl _purecall() { __builtin_trap(); }
void operator delete(void *, decltype(sizeof 0)) noexcept {}
#endif
F(eh_virtual) {                                                 /* needs dynamic_calls */
    Square s(m); Circle d(m);
    Shape *volatile pick[2] = {&s, &d};
    N n(m, 182);
    u64 r = 0;
    for (u64 i = 0; i < 3; i++) r += pick[(a >> i) & 1]->area(b + c * i);
    return r;
}

/* ---- the program ends: std::terminate ---- */
NOINLINE u64 promise(u64 *m, u64 a, u64 b) noexcept { G g(m, 191); step(m, 1, a % 2, b); return m[2]; }
F(eh_noexcept) { return promise(m, a, b) + c; }
struct Late { u64 *m, stop; NOINLINE ~Late() { step(m, 3, stop, 5); } };                /* the destructor throws, but it is noexcept */
F(eh_dtor_throws) { Late l{m, a % 4}; event(m, b); return c; }
struct Loud { u64 *m, stop; NOINLINE ~Loud() noexcept(false) { step(m, 3, stop, 5); } };  /* may throw, but not during a cleanup */
F(eh_dtor_may) { Loud l{m, a % 4}; step(m, 1, b % 3, c); return c; }

/* ---- refused ---- */
struct Heavy { u64 x; Heavy(u64 v) : x(v) {} Heavy(const Heavy &o) : x(o.x + 1) {} ~Heavy() { x = 0; } };
F(eh_bad_object) { G g(m, 1); if (a & 1) throw Heavy(b); return c; }
F(eh_bad_rethrow) { G g(m, 1); if (a & 1) throw; return b + c; }
F(eh_bad_try) { u64 r = c; try { G g(m, 1); r += eh_scopes(m, a, b, c); } catch (int e) { r = u64(e); } return r; }
F(eh_bad_calls_try) { G g(m, 1); return eh_bad_try(m, a, b, c); }
F(eh_bad_alloca) { G g(m, 1); volatile unsigned char *p = (volatile unsigned char *)__builtin_alloca(a % 64 + 16); p[a % 16] = 1; step(m, 1, b, c); return p[a % 16] + c; }
#ifdef _WIN32
F(eh_bad_seh) { u64 r = a; __try { r += eh_none(m, a, b, c); } __finally { m[5]++; } return r; }
#endif
