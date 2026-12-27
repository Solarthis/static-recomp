/* Negative Win64 DLL fixture for bitops.py (every export MUST be rejected). */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

const uint64_t k_ro_word = 0x123456789ABCDEF0ULL;

/* 1. bt mem, reg (unbounded signed bit-array offset in memory) */
EXPORT uint32_t bad_bt_mem_reg(const uint64_t *p, uint64_t idx) {
    uint8_t cf;
    __asm__("bt %2, (%1); setc %0" : "=q"(cf) : "r"(p), "r"(idx) : "cc");
    return cf;
}

/* 2. 16-bit bswap (architecturally undefined on x86) */
EXPORT uint16_t bad_bswap16(uint16_t x) {
    __asm__(".byte 0x66, 0x0f, 0xc8" : "+a"(x));
    return x;
}

/* 3. movbe write into immutable .rdata */
EXPORT void bad_movbe_ro_write(uint64_t x) {
    __asm__ volatile("movbe %0, k_ro_word(%%rip)" :: "r"(x) : "memory");
}

/* 4. Reading undefined PF after andn */
EXPORT uint32_t bad_andn_undef_pf(uint64_t a, uint64_t b) {
    uint64_t r;
    uint8_t pf;
    __asm__("andn %3, %2, %0; setp %1" : "=r"(r), "=q"(pf) : "r"(a), "r"(b) : "cc");
    return pf;
}

/* 5. Reading undefined SF after bextr */
EXPORT uint32_t bad_bextr_undef_sf(uint64_t s, uint64_t c) {
    uint64_t r;
    uint8_t sf;
    __asm__("bextr %3, %2, %0; sets %1" : "=r"(r), "=q"(sf) : "r"(s), "r"(c) : "cc");
    return sf;
}

/* 6. Reading undefined PF after blsr */
EXPORT uint32_t bad_blsr_undef_pf(uint64_t x) {
    uint64_t r;
    uint8_t pf;
    __asm__("blsr %2, %0; setp %1" : "=r"(r), "=q"(pf) : "r"(x) : "cc");
    return pf;
}

/* 7. Reading undefined SF after tzcnt */
EXPORT uint32_t bad_tzcnt_undef_sf(uint64_t x) {
    uint64_t r;
    uint8_t sf;
    __asm__("tzcnt %2, %0; sets %1" : "=r"(r), "=q"(sf) : "r"(x) : "cc");
    return sf;
}

/* 8. Reading undefined OF after bt */
EXPORT uint32_t bad_bt_undef_of(uint64_t x, uint64_t idx) {
    uint8_t of;
    __asm__("bt %2, %1; seto %0" : "=q"(of) : "r"(x), "r"(idx) : "cc");
    return of;
}

/* 9. Atomic lock bts / lock btr (MUST reject!) */
EXPORT void bad_lock_bts(uint64_t *p) {
    __asm__ volatile("lock btsq $3, (%0)" :: "r"(p) : "memory", "cc");
}

EXPORT void bad_lock_btr(uint64_t *p) {
    __asm__ volatile("lock btrq $3, (%0)" :: "r"(p) : "memory", "cc");
}

/* 10. bts/btr mem, reg (unbounded signed bit-array offset in memory) */
EXPORT void bad_bts_mem_reg(uint64_t *p, uint64_t idx) {
    __asm__ volatile("bts %1, (%0)" :: "r"(p), "r"(idx) : "memory", "cc");
}

EXPORT void bad_btr_mem_reg(uint64_t *p, uint64_t idx) {
    __asm__ volatile("btr %1, (%0)" :: "r"(p), "r"(idx) : "memory", "cc");
}

/* 11. bts/btr writing into immutable .rdata */
EXPORT void bad_bts_ro_write(void) {
    __asm__ volatile("btsq $1, k_ro_word(%%rip)" ::: "memory", "cc");
}

EXPORT void bad_btr_ro_write(void) {
    __asm__ volatile("btrq $1, k_ro_word(%%rip)" ::: "memory", "cc");
}

/* 12. Undefined flags after bzhi / bts / btr */
EXPORT uint32_t bad_bzhi_undef_pf(uint64_t x, uint64_t idx) {
    uint64_t r;
    uint8_t pf;
    __asm__("bzhi %3, %2, %0; setp %1" : "=r"(r), "=q"(pf) : "r"(x), "r"(idx) : "cc");
    return pf;
}

EXPORT uint32_t bad_bts_undef_of(uint64_t x, uint64_t idx) {
    uint8_t of;
    __asm__("bts %2, %0; seto %1" : "+r"(x), "=q"(of) : "r"(idx) : "cc");
    return of;
}

EXPORT uint32_t bad_btr_undef_sf(uint64_t x, uint64_t idx) {
    uint8_t sf;
    __asm__("btr %2, %0; sets %1" : "+r"(x), "=q"(sf) : "r"(idx) : "cc");
    return sf;
}
