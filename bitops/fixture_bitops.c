/* Original Win64 DLL fixture forcing all 11 prioritized bitops into real
 * x86-64 machine code (compiled with -O2 -march=haswell -mmovbe), covering
 * 16/32/64-bit forms, flag behavior, truncation, memory ops, and .rdata/.data.
 */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

const uint64_t k_ro_bits = 0x8001000000000021ULL;
uint64_t g_be_store = 0ULL;
uint64_t g_bit_mem = 0ULL;

/* 1. rorx (32 & 64-bit) + flag preservation across cmp */
EXPORT uint32_t bo_rorx32(uint32_t x) {
    uint32_t r;
    __asm__("rorx $7, %1, %0" : "=r"(r) : "r"(x));
    return r;
}

EXPORT uint64_t bo_rorx64(uint64_t x) {
    uint64_t r;
    __asm__("rorx $37, %1, %0" : "=r"(r) : "r"(x));
    return r;
}

/* 2. bextr (32 & 64-bit) */
EXPORT uint32_t bo_bextr32(uint32_t src, uint32_t ctrl) {
    uint32_t r;
    __asm__("bextr %2, %1, %0" : "=r"(r) : "r"(src), "r"(ctrl));
    return r;
}

EXPORT uint64_t bo_bextr64(uint64_t src, uint64_t ctrl) {
    uint64_t r;
    __asm__("bextr %2, %1, %0" : "=r"(r) : "r"(src), "r"(ctrl));
    return r;
}

/* Return (res << 1) | zf to test bextr ZF flag! */
EXPORT uint64_t bo_bextr64_zf(uint64_t src, uint64_t ctrl) {
    uint64_t r;
    uint8_t zf;
    __asm__("bextr %3, %2, %0; setz %1" : "=r"(r), "=q"(zf) : "r"(src), "r"(ctrl) : "cc");
    return zf;
}

/* 3. andn (32 & 64-bit) + ZF/SF/CF flags */
EXPORT uint32_t bo_andn32(uint32_t a, uint32_t b) {
    uint32_t r;
    __asm__("andn %2, %1, %0" : "=r"(r) : "r"(a), "r"(b) : "cc");
    return r;
}

EXPORT uint64_t bo_andn64_flags(uint64_t a, uint64_t b) {
    uint8_t zf, sf, cf;
    uint64_t r;
    __asm__("andn %5, %4, %0; setz %1; sets %2; setc %3"
            : "=r"(r), "=q"(zf), "=q"(sf), "=q"(cf) : "r"(a), "r"(b) : "cc");
    return (uint64_t)zf | ((uint64_t)sf << 1) | ((uint64_t)cf << 2);
}

/* 4. blsr (32 & 64-bit) + ZF/CF/SF flags */
EXPORT uint32_t bo_blsr32(uint32_t x) {
    uint32_t r;
    __asm__("blsr %1, %0" : "=r"(r) : "r"(x) : "cc");
    return r;
}

EXPORT uint64_t bo_blsr64_flags(uint64_t x) {
    uint8_t zf, sf, cf;
    uint64_t r;
    __asm__("blsr %4, %0; setz %1; sets %2; setc %3"
            : "=r"(r), "=q"(zf), "=q"(sf), "=q"(cf) : "r"(x) : "cc");
    return (uint64_t)zf | ((uint64_t)sf << 1) | ((uint64_t)cf << 2);
}

/* 5. shlx / shrx (32 & 64-bit) */
EXPORT uint32_t bo_shlx32(uint32_t x, uint32_t c) {
    uint32_t r;
    __asm__("shlx %2, %1, %0" : "=r"(r) : "r"(x), "r"(c));
    return r;
}

EXPORT uint64_t bo_shlx64(uint64_t x, uint64_t c) {
    uint64_t r;
    __asm__("shlx %2, %1, %0" : "=r"(r) : "r"(x), "r"(c));
    return r;
}

EXPORT uint32_t bo_shrx32(uint32_t x, uint32_t c) {
    uint32_t r;
    __asm__("shrx %2, %1, %0" : "=r"(r) : "r"(x), "r"(c));
    return r;
}

EXPORT uint64_t bo_shrx64(uint64_t x, uint64_t c) {
    uint64_t r;
    __asm__("shrx %2, %1, %0" : "=r"(r) : "r"(x), "r"(c));
    return r;
}

/* 6. tzcnt (16, 32, 64-bit) + upper-48 preservation on 16-bit + CF/ZF flags */
EXPORT uint32_t bo_tzcnt32(uint32_t x) {
    uint32_t r;
    __asm__("tzcnt %1, %0" : "=r"(r) : "r"(x) : "cc");
    return r;
}

EXPORT uint64_t bo_tzcnt64_flags(uint64_t x) {
    uint64_t r;
    uint8_t cf, zf;
    __asm__("tzcnt %3, %0; setc %1; setz %2" : "=r"(r), "=q"(cf), "=q"(zf) : "r"(x) : "cc");
    return (r & 0xFFULL) | ((uint64_t)cf << 8) | ((uint64_t)zf << 9);
}

EXPORT uint64_t bo_tzcnt16_keep_hi(uint16_t x) {
    uint64_t r = 0x1122334455660000ULL;
    __asm__("tzcnt %1, %w0" : "+r"(r) : "r"(x) : "cc");
    return r;
}

/* 7. popcnt (16, 32, 64-bit) + all 6 flags defined */
EXPORT uint32_t bo_popcnt32(uint32_t x) {
    uint32_t r;
    __asm__("popcnt %1, %0" : "=r"(r) : "r"(x) : "cc");
    return r;
}

EXPORT uint64_t bo_popcnt64_flags(uint64_t x) {
    uint64_t r;
    uint8_t zf, cf, of, sf, pf;
    __asm__("popcnt %6, %0; setz %1; setc %2; seto %3; sets %4; setp %5"
            : "=r"(r), "=q"(zf), "=q"(cf), "=q"(of), "=q"(sf), "=q"(pf) : "r"(x) : "cc");
    return (r & 0xFFULL) | ((uint64_t)zf << 8) | ((uint64_t)cf << 9) |
           ((uint64_t)of << 10) | ((uint64_t)sf << 11) | ((uint64_t)pf << 12);
}

EXPORT uint64_t bo_popcnt16_keep_hi(uint16_t x) {
    uint64_t r = 0xAABBCCDDEEFF0000ULL;
    __asm__("popcnt %1, %w0" : "+r"(r) : "r"(x) : "cc");
    return r;
}

/* 8. bswap (32 & 64-bit) */
EXPORT uint32_t bo_bswap32(uint32_t x) {
    __asm__("bswap %0" : "+r"(x));
    return x;
}

EXPORT uint64_t bo_bswap64(uint64_t x) {
    __asm__("bswap %0" : "+r"(x));
    return x;
}

/* 9. movbe (16, 32, 64-bit load & store, incl. .rdata and .data) */
EXPORT uint16_t bo_movbe_load16(const uint16_t *p) {
    uint16_t r;
    __asm__("movbe (%1), %0" : "=r"(r) : "r"(p));
    return r;
}

EXPORT uint32_t bo_movbe_load32(const uint32_t *p) {
    uint32_t r;
    __asm__("movbe (%1), %0" : "=r"(r) : "r"(p));
    return r;
}

EXPORT uint64_t bo_movbe_load64_ro(void) {
    uint64_t r;
    __asm__("movbe k_ro_bits(%%rip), %0" : "=r"(r));
    return r;
}

EXPORT uint64_t bo_movbe_store_roundtrip(uint64_t x) {
    __asm__("movbe %0, g_be_store(%%rip)" :: "r"(x) : "memory");
    return g_be_store;
}

/* 10. bt (reg/reg, reg/imm8, .rdata mem/imm8) */
EXPORT uint32_t bo_bt_reg64(uint64_t x, uint64_t idx) {
    uint8_t cf;
    __asm__("bt %2, %1; setc %0" : "=q"(cf) : "r"(x), "r"(idx) : "cc");
    return cf;
}

EXPORT uint32_t bo_bt_imm32(uint32_t x) {
    uint8_t cf;
    __asm__("bt $31, %1; setc %0" : "=q"(cf) : "r"(x) : "cc");
    return cf;
}

EXPORT uint32_t bo_bt_ro_imm(void) {
    uint8_t cf0, cf5, cf63, cf1;
    __asm__("btq $0,  k_ro_bits(%%rip); setc %0" : "=q"(cf0) :: "cc");
    __asm__("btq $5,  k_ro_bits(%%rip); setc %0" : "=q"(cf5) :: "cc");
    __asm__("btq $63, k_ro_bits(%%rip); setc %0" : "=q"(cf63) :: "cc");
    __asm__("btq $1,  k_ro_bits(%%rip); setc %0" : "=q"(cf1) :: "cc");
    return cf0 | (cf5 << 1) | (cf63 << 2) | (cf1 << 3);
}

/* 11. Flag preservation across rorx, shlx, shrx, bswap (after cmp!) */
EXPORT uint32_t bo_flags_preserved(int32_t a, int32_t b, uint64_t x) {
    uint64_t tmp;
    uint32_t out;
    __asm__(
        "cmp %k3, %k2\n\t"
        "rorx $13, %4, %1\n\t"
        "shlx %q2, %1, %1\n\t"
        "shrx %q3, %1, %1\n\t"
        "bswap %1\n\t"
        "setl %%al\n\t"
        "movzbl %%al, %0"
        : "=&r"(out), "=&r"(tmp)
        : "r"((uint64_t)(uint32_t)a), "r"((uint64_t)(uint32_t)b), "r"(x)
        : "rax", "cc"
    );
    return out;
}

/* 12. mulx (32, 64, same output regs where high half wins, flag preservation) */
EXPORT uint64_t bo_mulx32_full(uint32_t a, uint32_t b) {
    uint32_t hi, lo;
    __asm__("mulx %3, %1, %0" : "=&r"(hi), "=&r"(lo) : "d"(a), "r"(b));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

EXPORT uint64_t bo_mulx64_hi(uint64_t a, uint64_t b) {
    uint64_t hi, lo;
    __asm__("mulx %3, %1, %0" : "=&r"(hi), "=&r"(lo) : "d"(a), "r"(b));
    return hi;
}

EXPORT uint64_t bo_mulx64_lo(uint64_t a, uint64_t b) {
    uint64_t hi, lo;
    __asm__("mulx %3, %1, %0" : "=&r"(hi), "=&r"(lo) : "d"(a), "r"(b));
    return lo;
}

EXPORT uint64_t bo_mulx64_same_dst(uint64_t a, uint64_t b) {
    uint64_t r;
    __asm__("mulx %2, %0, %0" : "=&r"(r) : "d"(a), "r"(b));
    return r;
}

EXPORT uint32_t bo_mulx32_same_dst(uint32_t a, uint32_t b) {
    uint32_t r;
    __asm__("mulx %2, %0, %0" : "=&r"(r) : "d"(a), "r"(b));
    return r;
}

EXPORT uint32_t bo_mulx_preserves_flags(int32_t a, int32_t b, uint64_t x, uint64_t y) {
    uint64_t hi, lo;
    uint32_t out;
    __asm__(
        "cmp %k3, %k2\n\t"
        "mulx %5, %1, %0\n\t"
        "setg %%al\n\t"
        "movzbl %%al, %k0"
        : "=&r"(hi), "=&r"(lo)
        : "r"((uint64_t)(uint32_t)a), "r"((uint64_t)(uint32_t)b), "d"(x), "r"(y)
        : "rax", "cc"
    );
    out = (uint32_t)hi;
    return out;
}

/* 13. bzhi (32, 64, ZF/SF/CF flags incl. idx=0 and idx>=W) */
EXPORT uint32_t bo_bzhi32(uint32_t x, uint32_t idx) {
    uint32_t r;
    __asm__("bzhi %2, %1, %0" : "=r"(r) : "r"(x), "r"(idx) : "cc");
    return r;
}

EXPORT uint64_t bo_bzhi64_flags(uint64_t x, uint64_t idx) {
    uint64_t r;
    uint8_t zf, sf, cf;
    __asm__("bzhi %5, %4, %0; setz %1; sets %2; setc %3"
            : "=r"(r), "=q"(zf), "=q"(sf), "=q"(cf) : "r"(x), "r"(idx) : "cc");
    return (uint64_t)zf | ((uint64_t)sf << 1) | ((uint64_t)cf << 2);
}

EXPORT uint64_t bo_bzhi64(uint64_t x, uint64_t idx) {
    uint64_t r;
    __asm__("bzhi %2, %1, %0" : "=r"(r) : "r"(x), "r"(idx) : "cc");
    return r;
}

/* 14. bts / btr (16/32/64 reg/reg, reg/imm8, .data mem/imm8, CF + ZF preserved) */
EXPORT uint64_t bo_bts_reg64(uint64_t x, uint64_t idx) {
    __asm__("bts %1, %0" : "+r"(x) : "r"(idx) : "cc");
    return x;
}

EXPORT uint32_t bo_bts_reg64_flags(uint64_t x, uint64_t idx) {
    uint8_t cf, zf;
    __asm__("xor %%eax, %%eax; bts %3, %0; setc %1; setz %2"
            : "+r"(x), "=q"(cf), "=q"(zf) : "r"(idx) : "rax", "cc");
    return (uint32_t)cf | ((uint32_t)zf << 1);
}

EXPORT uint64_t bo_btr_reg64(uint64_t x, uint64_t idx) {
    __asm__("btr %1, %0" : "+r"(x) : "r"(idx) : "cc");
    return x;
}

EXPORT uint32_t bo_btr_reg64_flags(uint64_t x, uint64_t idx) {
    uint8_t cf, zf;
    __asm__("mov $1, %%eax; test %%eax, %%eax; btr %3, %0; setc %1; setz %2"
            : "+r"(x), "=q"(cf), "=q"(zf) : "r"(idx) : "rax", "cc");
    return (uint32_t)cf | ((uint32_t)zf << 1);
}

EXPORT uint32_t bo_bts_imm32(uint32_t x) {
    __asm__("bts $19, %0" : "+r"(x) :: "cc");
    return x;
}

EXPORT uint32_t bo_btr_imm32(uint32_t x) {
    __asm__("btr $19, %0" : "+r"(x) :: "cc");
    return x;
}

EXPORT uint64_t bo_bts_btr_16_keep_hi(uint16_t bit) {
    uint64_t r = 0x1122334455660001ULL;
    __asm__("bts %w1, %w0; btr $0, %w0" : "+r"(r) : "r"(bit) : "cc");
    return r;
}

EXPORT uint64_t bo_bts_btr_mem(uint64_t init_val) {
    g_bit_mem = init_val;
    uint8_t cf_s, cf_r;
    __asm__("btsq $7,  g_bit_mem(%%rip); setc %0" : "=q"(cf_s) :: "memory", "cc");
    __asm__("btrq $63, g_bit_mem(%%rip); setc %0" : "=q"(cf_r) :: "memory", "cc");
    return g_bit_mem ^ ((uint64_t)cf_s << 1) ^ ((uint64_t)cf_r << 2);
}
