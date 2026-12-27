/* Original Win64 DLL fixture covering lock cmpxchg, lock inc/dec, and
 * implicit/explicit xchg memory forms at 8/16/32/64-bit widths, exact flags
 * (incl. CF preservation), signed overflow, high-byte/16b/32b width rules,
 * CAS retry loops, RIP-relative .data/.bss, and caller-buffer targets.
 */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

/* Naturally aligned mutable .data/.bss globals */
__attribute__((aligned(8))) uint64_t g_at64 = 0x1122334455667788ULL;
__attribute__((aligned(4))) uint32_t g_at32 = 0xCAFEBABEU;
__attribute__((aligned(2))) uint16_t g_at16 = 0x1234U;
uint8_t g_at8 = 0x7FU;
__attribute__((aligned(8))) uint64_t g_bss_cnt;

/* RIP-relative CAS loop on .bss counter (tests real Win64 CAS retry pattern) */
EXPORT uint64_t at_bss_cas_add(uint64_t delta) {
    uint64_t cur = g_bss_cnt;
    for (;;) {
        uint64_t next = cur + delta;
        uint64_t prev = cur;
        __asm__ volatile(
            "lock cmpxchg %1, g_bss_cnt(%%rip)"
            : "+a"(prev)
            : "r"(next)
            : "memory", "cc"
        );
        if (prev == cur) return next;
        cur = prev;
    }
}

/* ---- 1. lock cmpxchg (8, 16, 32, 64) on caller buffer; exact flags ---- */
EXPORT uint32_t at_cas8_cfzf(uint8_t *p, uint64_t init_rax, uint8_t desired, uint64_t *out_rax) {
    uint64_t r = init_rax;
    uint8_t cf, zf, sf, of, pf;
    __asm__ volatile(
        "lock cmpxchg %b7, (%6)\n\t"
        "setc %1; setz %2; sets %3; seto %4; setp %5"
        : "+a"(r), "=q"(cf), "=q"(zf), "=q"(sf), "=q"(of), "=q"(pf)
        : "r"(p), "q"(desired)
        : "memory", "cc"
    );
    *out_rax = r;
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_cas16_flags(uint16_t *p, uint64_t init_rax, uint16_t desired, uint64_t *out_rax) {
    uint64_t r = init_rax;
    uint8_t cf, zf, sf, of, pf;
    __asm__ volatile(
        "lock cmpxchg %w7, (%6)\n\t"
        "setc %1; setz %2; sets %3; seto %4; setp %5"
        : "+a"(r), "=q"(cf), "=q"(zf), "=q"(sf), "=q"(of), "=q"(pf)
        : "r"(p), "r"(desired)
        : "memory", "cc"
    );
    *out_rax = r;
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_cas32_flags(uint32_t *p, uint64_t init_rax, uint32_t desired, uint64_t *out_rax) {
    uint64_t r = init_rax;
    uint8_t cf, zf, sf, of, pf;
    __asm__ volatile(
        "lock cmpxchg %k7, (%6)\n\t"
        "setc %1; setz %2; sets %3; seto %4; setp %5"
        : "+a"(r), "=q"(cf), "=q"(zf), "=q"(sf), "=q"(of), "=q"(pf)
        : "r"(p), "r"(desired)
        : "memory", "cc"
    );
    *out_rax = r;
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_cas64_flags(uint64_t *p, uint64_t init_rax, uint64_t desired, uint64_t *out_rax) {
    uint64_t r = init_rax;
    uint8_t cf, zf, sf, of, pf;
    __asm__ volatile(
        "lock cmpxchg %7, (%6)\n\t"
        "setc %1; setz %2; sets %3; seto %4; setp %5"
        : "+a"(r), "=q"(cf), "=q"(zf), "=q"(sf), "=q"(of), "=q"(pf)
        : "r"(p), "r"(desired)
        : "memory", "cc"
    );
    *out_rax = r;
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

#define DEF_ID(NAME, MNEM, T) \
EXPORT uint32_t NAME(T *p, uint32_t init_cf) { \
    uint8_t cf, zf, sf, of, pf; \
    uint32_t cmp_a = init_cf ? 0U : 1U; \
    __asm__ volatile( \
        "cmp $1, %5\n\t" \
        MNEM " (%6)\n\t" \
        "setc %0; setz %1; sets %2; seto %3; setp %4" \
        : "=q"(cf), "=q"(zf), "=q"(sf), "=q"(of), "=q"(pf) \
        : "r"(cmp_a), "r"(p) \
        : "memory", "cc" \
    ); \
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) | \
           ((uint32_t)sf << 3) | ((uint32_t)of << 4); \
}

DEF_ID(at_inc8_flags,  "lock incb", uint8_t)
DEF_ID(at_dec8_flags,  "lock decb", uint8_t)
DEF_ID(at_inc16_flags, "lock incw", uint16_t)
DEF_ID(at_dec16_flags, "lock decw", uint16_t)
DEF_ID(at_inc32_flags, "lock incl", uint32_t)
DEF_ID(at_dec32_flags, "lock decl", uint32_t)
DEF_ID(at_inc64_flags, "lock incq", uint64_t)
DEF_ID(at_dec64_flags, "lock decq", uint64_t)

/* RIP-relative lock inc / dec on .data globals */
EXPORT uint32_t at_inc_data32(void) {
    __asm__ volatile("lock incl g_at32(%%rip)" ::: "memory", "cc");
    return g_at32;
}

EXPORT uint64_t at_dec_data64(void) {
    __asm__ volatile("lock decq g_at64(%%rip)" ::: "memory", "cc");
    return g_at64;
}

/* ---- 3. Implicit xchg (no lock prefix) + explicit lock xchg ---- */
EXPORT uint64_t at_xchg8_keep_hi(uint8_t *p, uint64_t init_rax) {
    uint64_t r = init_rax;
    __asm__ volatile("xchgb %b0, (%1)" : "+a"(r) : "r"(p) : "memory");
    return r;
}

EXPORT uint64_t at_xchg8_ah(uint8_t *p, uint64_t init_rax) {
    uint64_t r = init_rax;
    __asm__ volatile("xchgb %%ah, (%1)" : "+a"(r) : "r"(p) : "memory");
    return r;
}

EXPORT uint64_t at_xchg16_keep_hi(uint16_t *p, uint64_t init_rax) {
    uint64_t r = init_rax;
    __asm__ volatile("xchgw %w0, (%1)" : "+a"(r) : "r"(p) : "memory");
    return r;
}

EXPORT uint64_t at_xchg32_zext(uint32_t *p, uint64_t init_rax) {
    uint64_t r = init_rax;
    __asm__ volatile("xchgl %k0, (%1)" : "+a"(r) : "r"(p) : "memory");
    return r;
}

EXPORT uint64_t at_xchg64_explicit_lock(uint64_t *p, uint64_t val) {
    __asm__ volatile("lock xchgq %0, (%1)" : "+r"(val) : "r"(p) : "memory");
    return val;
}

/* Verify implicit xchg preserves ALL flags including fused cmp -> xchg -> setl! */
EXPORT uint32_t at_xchg_preserves_flags(int32_t a, int32_t b, uint64_t *p, uint64_t val) {
    uint8_t lt;
    __asm__ volatile(
        "cmp %k3, %k2\n\t"
        "xchgq %1, (%4)\n\t"
        "setl %0"
        : "=q"(lt), "+r"(val)
        : "r"((uint64_t)(uint32_t)a), "r"((uint64_t)(uint32_t)b), "r"(p)
        : "memory", "cc"
    );
    return lt;
}

/* RIP-relative xchg on .data global */
EXPORT uint64_t at_xchg_data64(uint64_t val) {
    __asm__ volatile("xchgq %0, g_at64(%%rip)" : "+r"(val) :: "memory");
    return val;
}

/* ---- 4. lock xadd (8/16/32/64, incl. ah high-byte, 32b zext, base/src aliasing) ---- */
EXPORT uint32_t at_xadd8_flags(uint8_t *p, uint64_t init_rax, uint64_t *out_rax) {
    uint64_t r = init_rax;
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock xaddb %b0, (%6)\n\t"
        "setc %1; setp %2; setz %3; sets %4; seto %5"
        : "+a"(r), "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p)
        : "memory", "cc"
    );
    *out_rax = r;
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint64_t at_xadd8_ah(uint8_t *p, uint64_t init_rax) {
    uint64_t r = init_rax;
    __asm__ volatile("lock xaddb %%ah, (%1)" : "+a"(r) : "r"(p) : "memory", "cc");
    return r;
}

EXPORT uint64_t at_xadd16_keep_hi(uint16_t *p, uint64_t init_rax) {
    uint64_t r = init_rax;
    __asm__ volatile("lock xaddw %w0, (%1)" : "+a"(r) : "r"(p) : "memory", "cc");
    return r;
}

EXPORT uint32_t at_xadd32_flags(uint32_t *p, uint64_t init_rax, uint64_t *out_rax) {
    uint64_t r = init_rax;
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock xaddl %k0, (%6)\n\t"
        "setc %1; setp %2; setz %3; sets %4; seto %5"
        : "+a"(r), "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p)
        : "memory", "cc"
    );
    *out_rax = r;
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_xadd64_flags(uint64_t *p, uint64_t init_rax, uint64_t *out_rax) {
    uint64_t r = init_rax;
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock xaddq %0, (%6)\n\t"
        "setc %1; setp %2; setz %3; sets %4; seto %5"
        : "+a"(r), "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p)
        : "memory", "cc"
    );
    *out_rax = r;
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

/* Base pointer & src/dst register aliasing: lock xadd [rcx], ecx */
EXPORT uint64_t at_xadd32_alias_rcx(uint32_t *p) {
    register uint64_t r __asm__("rcx") = (uint64_t)(uintptr_t)p;
    __asm__ volatile("lock xaddl %%ecx, (%%rcx)" : "+r"(r) :: "memory", "cc");
    return r;
}

/* ---- 5. lock add / or / and (reg & sign-extended imm8/imm32) ---- */
EXPORT uint32_t at_ladd32_flags(uint32_t *p, uint32_t val) {
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock addl %6, (%5)\n\t"
        "setc %0; setp %1; setz %2; sets %3; seto %4"
        : "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p), "r"(val)
        : "memory", "cc"
    );
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_ladd64_imm8_neg(uint64_t *p) {
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock addq $-1, (%5)\n\t"
        "setc %0; setp %1; setz %2; sets %3; seto %4"
        : "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p)
        : "memory", "cc"
    );
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_ladd64_imm32_min(uint64_t *p) {
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock addq $-2147483648, (%5)\n\t"
        "setc %0; setp %1; setz %2; sets %3; seto %4"
        : "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p)
        : "memory", "cc"
    );
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_lor64_flags(uint64_t *p, uint64_t val) {
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock orq %6, (%5)\n\t"
        "setc %0; setp %1; setz %2; sets %3; seto %4"
        : "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p), "r"(val)
        : "memory", "cc"
    );
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT uint32_t at_land32_flags(uint32_t *p, uint32_t val) {
    uint8_t cf, pf, zf, sf, of;
    __asm__ volatile(
        "lock andl %6, (%5)\n\t"
        "setc %0; setp %1; setz %2; sets %3; seto %4"
        : "=q"(cf), "=q"(pf), "=q"(zf), "=q"(sf), "=q"(of)
        : "r"(p), "r"(val)
        : "memory", "cc"
    );
    return (uint32_t)cf | ((uint32_t)pf << 1) | ((uint32_t)zf << 2) |
           ((uint32_t)sf << 3) | ((uint32_t)of << 4);
}

EXPORT void at_lor64_imm8_neg2(uint64_t *p) {
    __asm__ volatile("lock orq $-2, (%0)" :: "r"(p) : "memory", "cc");
}

EXPORT void at_land64_imm8_neg2(uint64_t *p) {
    __asm__ volatile("lock andq $-2, (%0)" :: "r"(p) : "memory", "cc");
}

/* ---- 6. Memory fences (mfence, sfence, lfence) preserving ALL flags ---- */
EXPORT uint32_t at_fences_preserve_flags(int32_t a, int32_t b) {
    uint8_t lt;
    __asm__ volatile(
        "cmp %k2, %k1\n\t"
        "mfence\n\t"
        "sfence\n\t"
        "lfence\n\t"
        "setl %0"
        : "=q"(lt)
        : "r"((uint64_t)(uint32_t)a), "r"((uint64_t)(uint32_t)b)
        : "memory", "cc"
    );
    return lt;
}
