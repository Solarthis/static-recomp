#include "fixture_v3.h"
#define F(n) API u64 n(u64 *m, u64 a, u64 b, u64 c); API NI u64 n(u64 *m, u64 a, u64 b, u64 c)

/* ---- process and thread state ---- */
THREAD u64 t_sum = 23;
static u32 g_slot, g_attached;

extern "C" void v3_callback(void *, u32 reason, void *) {       /* the TLS callback of the image */
    if (reason == 1) {
        g_attached++;
        g_slot = TlsAlloc();
        u64 *p = static_cast<u64 *>(HeapAlloc(GetProcessHeap(), 8, 64));
        p[0] = 200;
        TlsSetValue(g_slot, p);
    } else if (reason == 0) {
        HeapFree(GetProcessHeap(), 0, TlsGetValue(g_slot));
        TlsFree(g_slot);
    }
}
static NI u64 tick(u64 x) {                                     /* static TLS, TlsGetValue, the TEB and the clock */
    u64 *p = static_cast<u64 *>(TlsGetValue(g_slot)), q = 0;
    if (v3_leaf_tid() != GetCurrentThreadId() || g_attached != 1) return 0xDEAD;
    QueryPerformanceCounter(&q);
    t_sum += x & 0xFF;
    p[0] += x & 15;
    return t_sum * 31 + p[0] + q;
}

/* ---- objects with destructors ---- */
struct Guard {
    u64 *m, key;
    NI Guard(u64 *p, u64 k) : m(p), key(k * 5 + 1) { m[16] += key; m[17]++; }
    NI ~Guard() { m[16] = (m[16] << 1 | m[16] >> 63) ^ key; m[18]++; }
};
struct LeafTable { u64 (*method)(u64, u64, u64); };
static const LeafTable k_leaf = {v3_leaf_method};               /* a relocated pointer to a function without .pdata */
static Leaf g_cb;

void *operator new(__SIZE_TYPE__ n) { return HeapAlloc(GetProcessHeap(), 8, n); }
void operator delete(void *p) noexcept { if (p) HeapFree(GetProcessHeap(), 0, p); }
void operator delete(void *p, __SIZE_TYPE__) noexcept { if (p) HeapFree(GetProcessHeap(), 0, p); }

struct Node {
    u64 base;
    explicit Node(u64 b) : base(b) {}
    virtual ~Node() {}
    virtual u64 eval(u64 *m, u64 x, u64 y) { return base ^ x ^ y ^ m[1]; }
};
struct IsaNode final : Node {
    alignas(16) u64 cell[2];
    explicit IsaNode(u64 b) : Node(b) { cell[0] = b; cell[1] = ~b; }
    ~IsaNode() override { base = 0; }
    u64 eval(u64 *m, u64 x, u64 y) override {
        Guard g(m, y);
        const u64 r = v3_isa(x ^ base, y, cell);
        return r + cell[0] + g.key;
    }
};
struct LeafNode final : Node {
    const LeafTable *table;
    Leaf cb;
    LeafNode(u64 b, Leaf f) : Node(b), table(&k_leaf), cb(f) {}
    u64 eval(u64 *, u64 x, u64 y) override { return cb(table->method(base, x, y), x) ^ y << 3; }
};
struct CheckedNode final : Node {                               /* asserts inside a virtual method, below live objects */
    using Node::Node;
    u64 eval(u64 *m, u64 x, u64 y) override {
        Guard g(m, x);
        if ((x ^ y) % 31 == 4) UD2();
        if ((x + y) % 37 == 5) BREAK();
        return g.key * 3 + v3_leaf_check(x, y);
    }
};
static NI Node *make(u64 kind, u64 b) {
    switch (kind & 3) {
    case 0: return new Node(b);
    case 1: return new IsaNode(b);
    case 2: g_cb = b & 1 ? v3_leaf_cb : v3_leaf_cb2; return new LeafNode(b, g_cb);
    default: return new CheckedNode(b);
    }
}
struct Owner { Node *p; explicit Owner(Node *q) : p(q) {} ~Owner() { delete p; } };

/* ---- entries of the strict program: no option at all ---- */
F(v3_frames) {                                                  /* a realigned frame of more than a page */
    alignas(64) volatile float v[16];
    volatile u64 big[700];
    for (u32 i = 0; i < 16; i++) v[i] = float(m[i] & 0xFFFF) * 0.5f;
    for (u32 i = 0; i < 700; i += 50) big[i] = a * i + b;
    float s = 0;
    for (u32 i = 0; i < 16; i++) s += v[(i + a) & 15] * float(c & 7);
    m[20] += big[(a % 14) * 50];
    return u64(s) + (reinterpret_cast<u64>(&v[0]) & 63);
}
F(v3_tls) { return tick(a) ^ tick(b) * 3 ^ c ^ m[0]; }
F(v3_strict) {
    u64 *p = static_cast<u64 *>(HeapAlloc(GetProcessHeap(), 8, 192));
    for (u32 i = 0; i < 24; i++) p[i] = m[i] + a * i;
    alignas(16) u64 cell[2] = {b, c};
    u64 r = v3_split(p, a, b, c) + v3_split(m, b, c, a & 7) * 5;
    r ^= v3_leaf_cb(r, a) + v3_isa(a, b, cell) + cell[1];
    r += v3_frames(p, r & 15, b, c) + tick(r);
    r ^= u64(fma(double(b & 0xFFFF), 3.5, 7.0));
    for (u32 i = 0; i < 16; i++) m[i + 24] ^= p[i];
    HeapFree(GetProcessHeap(), 0, p);
    return r;
}
/* ---- trap_insns alone ---- */
F(v3_assert) {
    if (a % 41 == 7) BREAK();
    alignas(32) volatile u64 t[4] = {a, b, c, m[2]};
    if (t[b & 3] % 43 == 9) UD2();
    return v3_leaf_check(t[c & 3], b) * 3 + v3_split(m, a, b, c);
}
/* ---- allow_eh_no_unwind alone ---- */
F(v3_guarded) {
    Guard g(m, a);
    u64 r = tick(b);
    for (u64 i = 0; i < (c & 5); i++) {
        Guard inner(m, r + i);
        if ((inner.key & 7) == 3) continue;
        r += v3_split(m, inner.key, i, r) + v3_frames(m, r, i, c);
        if ((r & 31) == 9) return r;
    }
    return r ^ g.key;
}
F(v3_catch) {
    u64 r = c;
    try {
        Guard g(m, a);
        r += tick(b) + v3_guarded(m, b, a, c);
        r ^= g.key;
    } catch (...) {                                             /* never entered: nothing here throws */
        r = 0xDEAD;
        m[60] = 1;
    }
    return r + v3_leaf_cb(r, a);
}
/* ---- everything: dynamic calls, handlers, traps ---- */
F(v3_object) {
    Guard g(m, c);
    Owner x(make(a, b)), y(make(a >> 2, c));
    u64 r = x.p->eval(m, b, c);
    try {
        r ^= y.p->eval(m, r & 0xFFF, a) * 7;
        if (r % 97 == 3) BREAK();
    } catch (...) {
        r = 0xBAD;
    }
    return r + tick(r) + g.key;
}
static NI u64 mix(u64 *m, const u64 *v) {
    Guard g(m, v[0]);
    return v3_object(m, v[1], v[2], v[3]) + v3_split_all(m, v[4], v[5], v[6]) * 3 + v3_strict(m, v[7], v[8], v[9]) * 5 + v3_catch(m, v[10], v[11], v[0]);
}
API u64 v3_wide(u64 *m, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6, u64 a7, u64 a8, u64 a9, u64 a10, u64 a11);
API NI u64 v3_wide(u64 *m, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6, u64 a7, u64 a8, u64 a9, u64 a10, u64 a11) {
    const u64 v[12] = {a1 ^ a11, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11};
    return mix(m, v);
}

#ifdef __aarch64__
extern "C" void ref_state(int restore) {                        /* for a call that ended in a trap */
    static u64 sum, cell;
    u64 *p = static_cast<u64 *>(TlsGetValue(g_slot));
    if (restore) t_sum = sum, p[0] = cell; else sum = t_sum, cell = p[0];
}
#else
/* ---- never translated ---- */
IMP u64 mystery_v3(u64);
API u64 v3_bad_import(u64 x) { return mystery_v3(x); }
F(v3_bad_throw) { Guard g(m, a); if (b == 77) throw 5; return c + g.key; }
API u64 v3_dispatch(u64 f, u64 a, u64 b) { return v3_call_any(f, a, b); }
/* the language runtime, named by the exception tables only */
namespace std { [[noreturn]] void terminate() { __builtin_trap(); } }
extern "C" {
void *type_info_vftable[2] __asm__("??_7type_info@@6B@") = {};
int __CxxFrameHandler3(...) { __builtin_trap(); }
[[noreturn]] void __std_terminate() { __builtin_trap(); }
int _purecall() { __builtin_trap(); }
int _fltused = 0;
}
#endif
