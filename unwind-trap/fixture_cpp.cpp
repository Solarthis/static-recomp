/* RAII with real compiler-made exception tables. Nothing here throws; the THROW build has functions that do. */
#include "fixture_cpp.h"
#define F(n) EX u64 n(u64 *m, u64 a, u64 b, u64 c); EX u64 n(u64 *m, u64 a, u64 b, u64 c)

F(cx_guard) { Guard g(m, a); return work(m, b) + g.key + c; }
F(cx_nested) {
    Guard outer(m, a);
    u64 r = work(m, b);
    for (u64 i = 0; i < (c & 7); i++) {
        Guard inner(m, r + i);
        if ((inner.key & 15) == 3) continue;
        r += work(m, inner.key);
        if ((r & 31) == 9) return r;
        if ((r & 31) == 10) break;
    }
    return r ^ outer.key;
}
F(cx_catch) {
    u64 r = c;
    try {
        Guard g(m, a);
        r += work(m, b);
        r ^= g.key;
    } catch (...) {
        r = 0xDEAD;
        m[60] = 1;
    }
    return r + work(m, r);
}
F(cx_aligned) {
    Buffer<float, 16> v(m);
    Guard g(m, a);
    float s = 0;
    for (u32 i = 0; i < 16; i++) s += v.v[(i + a) & 15] * float(b & 3);
    return u64(s) + work(m, c) + ((u64)(__UINTPTR_TYPE__)v.v & 63);
}
F(cx_virtual) {
    struct Shape { virtual u64 area(u64 *m, u64 x) const = 0; };
    struct Square final : Shape { u64 area(u64 *m, u64 x) const override { return work(m, x) * x; } };
    struct Round final : Shape { u64 area(u64 *m, u64 x) const override { Guard g(m, x); return g.key * 3; } };
    Guard g(m, b);
    Square s;
    Round r;
    return s.area(m, a) + r.area(m, c) + g.key;
}
F(cx_trap) { Guard g(m, a); if ((b ^ c) % 9 == 4) TRAP(); return work(m, b) - g.key; }

#ifdef HEAP
template <class T> struct Owner {
    T *p;
    bool win;
    Owner(u64 n, bool w) : p(static_cast<T *>(w ? HeapAlloc(GetProcessHeap(), 8, n * sizeof(T)) : malloc(n * sizeof(T)))), win(w) {}
    ~Owner() { if (win) HeapFree(GetProcessHeap(), 0, p); else free(p); }
    T &operator[](u64 i) { return p[i]; }
};
F(cx_heap) {
    const u64 n = (a & 31) + 1;
    Owner<u64> x(n, false), y(n, true);
    Guard g(m, b);
    alignas(32) volatile u64 t[8];
    u64 r = c;
    for (u64 i = 0; i < n; i++) { x[i] = work(m, i + b); y[i] += x[i] ^ c; t[i & 7] = y[i]; }
    for (u64 i = 0; i < n; i++) r = r * 33 + x[i] + y[n - 1 - i] + t[i & 7 & (n - 1)];
    return r + g.key;
}
#endif

#ifdef THROW
IMPORT void RaiseException(u32, u32, u32, const u64 *);
IMPORT __attribute__((noreturn)) void _CxxThrowException(void *, void *);
IMPORT void RtlUnwindEx(void *, void *, void *, void *, void *, void *);
F(cx_throw) { Guard g(m, a); if (b == 77) throw 5; return work(m, c) + g.key; }
F(cx_raise) { Guard g(m, a); if (b == 77) RaiseException(0xE0000001, 0, 0, nullptr); return work(m, c) + g.key; }
F(cx_cxxthrow) { Guard g(m, a); if (b == 77) _CxxThrowException(nullptr, nullptr); return work(m, c) + g.key; }
F(cx_unwind) { Guard g(m, a); if (b == 77) RtlUnwindEx(nullptr, nullptr, nullptr, nullptr, nullptr, nullptr); return work(m, c) + g.key; }
#endif
