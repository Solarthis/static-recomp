/* Negative Win64 DLL fixture for atomics.py (every export MUST be rejected). */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

__attribute__((aligned(8))) const uint64_t k_ro_at = 0x123456789ABCDEF0ULL;
__attribute__((aligned(8))) uint8_t g_misaligned_buf[16] = {0};

/* 1. cmpxchg without lock prefix */
EXPORT uint64_t bad_cmpxchg_nolock(uint64_t *p, uint64_t exp, uint64_t des) {
    __asm__ volatile("cmpxchg %2, (%1)" : "+a"(exp) : "r"(p), "r"(des) : "memory", "cc");
    return exp;
}

/* 2. register-only xchg */
EXPORT uint64_t bad_xchg_reg_reg(uint64_t a, uint64_t b) {
    __asm__ volatile("xchg %0, %1" : "+r"(a), "+r"(b));
    return a;
}

/* 3. unsupported lock opcodes (lock add/xadd moved to positive in v1.1) */
EXPORT void bad_lock_sub(uint32_t *p, uint32_t v) {
    __asm__ volatile("lock subl %1, (%0)" :: "r"(p), "r"(v) : "memory", "cc");
}

EXPORT void bad_lock_xor(uint32_t *p, uint32_t v) {
    __asm__ volatile("lock xorl %1, (%0)" :: "r"(p), "r"(v) : "memory", "cc");
}

EXPORT void bad_lock_cmpxchg8b(uint64_t *p) {
    __asm__ volatile("lock cmpxchg8b (%0)" :: "r"(p) : "rax", "rdx", "memory", "cc");
}

EXPORT void bad_lock_cmpxchg16b(void *p) {
    __asm__ volatile("lock cmpxchg16b (%0)" :: "r"(p) : "rax", "rdx", "memory", "cc");
}

/* 4. Atomic writes targeting immutable .rdata */
EXPORT void bad_lock_inc_ro(void) {
    __asm__ volatile("lock incq k_ro_at(%%rip)" ::: "memory", "cc");
}

EXPORT void bad_xchg_ro(uint64_t v) {
    __asm__ volatile("xchgq %0, k_ro_at(%%rip)" : "+r"(v) :: "memory");
}

EXPORT void bad_lock_cmpxchg_ro(uint64_t e, uint64_t d) {
    __asm__ volatile("lock cmpxchgq %1, k_ro_at(%%rip)" : "+a"(e) : "r"(d) : "memory", "cc");
}

/* 5. Unaligned RIP-relative atomic target */
EXPORT void bad_misaligned_rip_atomic(void) {
    __asm__ volatile("lock incl g_misaligned_buf+1(%%rip)" ::: "memory", "cc");
}
