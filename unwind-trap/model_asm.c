/* What the functions of fixture_asm.S compute. A guest that stops at int3 or ud2 is guest_trap() here. */
#include <stdint.h>
typedef unsigned long long u64;
_Noreturn void guest_trap(const char *);
static u64 callee(u64 a, u64 b) { return a * 3 + b; }
#define F(n) u64 n(u64 *m, u64 a, u64 b, u64 c); u64 n(u64 *m, u64 a, u64 b, u64 c)
#define U (void)m, (void)a, (void)b, (void)c

F(tr_int3) { if (c == 5) guest_trap("int3"); return m[0] = (a + b) ^ c; }
F(tr_ud2) { U; if (a & 1) return c; if (b > c) guest_trap("ud2"); return a + b; }
F(tr_leaf) { U; if (a < b) guest_trap("int3"); return a - b; }
F(tr_rbp) { U; if (c <= 9) guest_trap("int3"); return (callee(a, b) + b) ^ c; }
F(tr_and64) { U; if (!(c & 6)) guest_trap("ud2"); return a + b; }
F(tr_shared) { U; if (c >= 3 && c <= 5) guest_trap("int3"); return a + c; }
F(tr_noreturn) { U; if (!(a & 3)) guest_trap("ud2"); return a * 5; }
F(tr_switch) {
    U;
    if (a >= 7) guest_trap("int3");
    if (a == 2) guest_trap("ud2");
    return a == 1 || a == 4 || a == 6 ? b ^ c : b + c;
}
F(eh_e) { U; return callee(a, b) + c; }
F(eh_u) { U; return callee(a, b) + c; }
F(eh_eu) { U; return callee(a, b) + c; }
F(eh_and) { U; return callee(a, b) ^ c; }
F(ch_ret) { return a & 1 ? (m[1] = (a + b) * c) + 7 : (m[0] = (a + b) ^ c); }
F(ch_back) { return m[2] = (a & 1 ? callee(a, b) ^ 0x55 : a & 2 ? b ^ 0x55 : b) + c; }
F(ch_low) { u64 r = a + 7; if (b & 1) m[3] = r *= c; return r ^ b; }
F(ch_lownop) { U; return a + (b & 1); }
F(ch_lowloop) { U; for (; a; a >>= 1) b += c; return b; }
F(ch_fall) { U; return (a * 3 + (b == c ? 0 : b)) ^ c; }
F(ch_two) { U; if (!(b & 1)) return a + 3; a += c; if (!(b & 2)) return a + 3; a <<= 2; return b & 4 ? a + 3 : a; }
F(ch_loop) { u64 r = 0; for (int i = (int)(a & 15);; ) { r += b; if (--i < 0) return r; r ^= c; m[0] += r; } }
F(ch_and) { U; return c & 1 ? b + c : a; }
F(ch_switch) { U; switch (a & 3) { case 0: return b + c; case 1: return c - (b + 5); case 2: return b; default: return c - b; } }
F(ch_deep) { U; return (a + 120) ^ b; }
F(ce_eh) { U; return callee(a, b) - (c & 1 ? c : 0); }
F(ct_trap) { U; if (c <= 5) guest_trap(c == 5 ? "int3" : "ud2"); return a + b; }
