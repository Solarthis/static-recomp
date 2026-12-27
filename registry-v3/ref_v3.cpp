/* Native side: models of fixture_v3_ops.S and of the Win32 functions, written from the documented behaviour. */
#include <arm_acle.h>
#include <arm_neon.h>
#include <stdlib.h>
#include <string.h>
#include "fixture_v3.h"

static void *slots[8];
u64 GetProcessHeap(void) { return 1; }
void *HeapAlloc(u64, u32, u64 n) { void *p = nullptr; if (posix_memalign(&p, 16, n)) abort(); memset(p, 0, n); return p; }
int HeapFree(u64, u32, void *p) { free(p); return 1; }
u32 TlsAlloc(void) { return 3; }
int TlsFree(u32) { return 1; }
void *TlsGetValue(u32 n) { return slots[n]; }
int TlsSetValue(u32 n, void *p) { slots[n] = p; return 1; }
u32 GetCurrentThreadId(void) { return 77; }
u64 ref_clock;
int QueryPerformanceCounter(u64 *q) { ref_clock += 1000; *q = 100000000 + ref_clock; return 1; }

static u64 pext(u64 x, u64 mask) {
    u64 r = 0;
    for (u32 i = 0, k = 0; i < 64; i++) if (mask >> i & 1) r |= (x >> i & 1) << k++;
    return r;
}
u64 v3_leaf_method(u64 self, u64 x, u64 y) { return (self ^ pext(x, y)) + y; }
u64 v3_leaf_cb(u64 a, u64 b) { return (a + b * 4 + 0x21) ^ b; }
u64 v3_leaf_cb2(u64 a, u64 b) { return (a >> 9 | b << 55) + b; }
u64 v3_leaf_check(u64 a, u64 b) { if (a % 64 == 13) UD2(); return a + b; }
u64 v3_leaf_tid(void) { return 77; }
u64 v3_isa(u64 a, u64 b, u64 *cell) {
    const u64 s = a + b, t = b + s;                     /* adcx, adox without a carry in; then exchanged */
    const u64 packed = pext(t, s);
    cell[0] = t;                                        /* the exchange always succeeds */
    cell[1] = packed;
    return (1 + (t ? u64(__builtin_clzll(t)) : 64)) ^ s;
}
u64 v3_split(u64 *m, u64 a, u64 b, u64 c) {
    u64 r = a + b * 2;
    if (c & 1) {
        const u64 x = v3_leaf_cb(r, a) ^ r;
        if (!(x & 2)) return m[2] = x;
        r = x;
    } else r ^= c;
    m[1] += r;
    return r;
}
u64 v3_split_all(u64 *m, u64 a, u64 b, u64 c) {
    const u64 second = m[1], k = c & 0xFF;
    u64 r = a + b;
    if (k > 220) {
        if (k == 240) UD2();
        if (k > 240) BREAK();
        r *= c;
    } else if (k > 200) m[3] ^= r;
    return r + second;
}
/* with the AES and polynomial instructions of ARM64, which work differently from the tables of crypto-isa */
u64 v3_aes(u64 *m, u64 a, u64 b, u64 c) {
    const uint8x16_t zero = vdupq_n_u8(0), k = vreinterpretq_u8_u64(vld1q_u64(reinterpret_cast<const uint64_t *>(m + 2)));
    uint8x16_t s = vreinterpretq_u8_u64(vld1q_u64(reinterpret_cast<const uint64_t *>(m)));
    s = veorq_u8(vaesmcq_u8(vaeseq_u8(s, zero)), k);
    s = veorq_u8(vaeseq_u8(s, zero), vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(b), vcreate_u64(0))));
    const poly128_t p = vmull_p64(poly64_t(vgetq_lane_u64(vreinterpretq_u64_u8(k), 0)), poly64_t(vgetq_lane_u64(vreinterpretq_u64_u8(s), 1)));
    s = veorq_u8(s, vreinterpretq_u8_p128(p));
    vst1q_u64(reinterpret_cast<uint64_t *>(m + 4), vreinterpretq_u64_u8(s));
    const u64 low = vgetq_lane_u64(vreinterpretq_u64_u8(s), 0), r = low + a;
    return r < a ? r : r ^ c;
}
u64 v3_aes_flush(u64 *m, u64 a, u64 b, u64 c) { return v3_aes(m, a, b, c); }
u64 v3_crc(u64 *, u64 a, u64 b, u64 c) {
    u64 r = __crc32cd(__crc32cd(u32(a), b), c);
    return c == 7 ? r + 1 : r;
}
