/* Clang with -fwinx64-eh-unwindv2 splits the unwind information of functions with many epilogues: the later part of the function
 * becomes a CHAININFO fragment, which starts in the middle of the code. */
#include "fixture.h"
#ifndef __aarch64__
EX void start(void);
EX void start(void) {}
#endif
#define LEAF(k) NI static u64 leaf##k(u64 *m, u64 a) { m[k] += a * (2 * k + 3); return a ^ m[(k + 3) % 8]; }
LEAF(0) LEAF(1) LEAF(2) LEAF(3) LEAF(4) LEAF(5) LEAF(6) LEAF(7)
#define STEP(i, p, q) if ((x & 1023) == i) return leaf##p(m, x + i + b); x = leaf##q(m, x * (2 * i + 3)) + c;
#define EIGHT(i) STEP(i, 0, 1) STEP(i + 1, 1, 4) STEP(i + 2, 2, 7) STEP(i + 3, 3, 2) STEP(i + 4, 4, 5) STEP(i + 5, 5, 0) STEP(i + 6, 6, 3) STEP(i + 7, 7, 6)
#define MANY(i) EIGHT(i) EIGHT(i + 8) EIGHT(i + 16) EIGHT(i + 24) EIGHT(i + 32) EIGHT(i + 40) EIGHT(i + 48) EIGHT(i + 56)
EX u64 cc_split(u64 *m, u64 a, u64 b, u64 c);
EX u64 cc_split(u64 *m, u64 a, u64 b, u64 c) {
    u64 x = leaf0(m, a);
    MANY(0) MANY(64) MANY(128)
    return x;
}
EX u64 cc_split_trap(u64 *m, u64 a, u64 b, u64 c);
EX u64 cc_split_trap(u64 *m, u64 a, u64 b, u64 c) {
    u64 x = leaf3(m, a);
    MANY(0) MANY(64) MANY(128)
    if (x % 5 == 2) TRAP();
    return x;
}
