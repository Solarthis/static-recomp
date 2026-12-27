#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H

static uint64_t rng = 0x9E3779B97F4A7C15ULL;
static uint64_t xs(void) { uint64_t x = rng; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return rng = x; }

static uint64_t ref_lzcnt(uint64_t v, int bits) {
    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t s = v & m;
    uint64_t c = (s == 0ULL) ? (uint64_t)bits : (uint64_t)(__builtin_clzll(s) - (64 - bits));
    uint64_t cf = (s == 0ULL);
    uint64_t zf = (c == 0ULL);
    return (c << 8) | (cf << 1) | zf;
}

static uint32_t ref_blsi(uint64_t v, int bits, uint64_t *out) {
    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t s = v & m;
    uint64_t r = ((0ULL - s) & s) & m;
    *out = r;
    uint32_t cf = (s != 0ULL), zf = (r == 0ULL), sf = (uint32_t)((r >> (bits - 1)) & 1ULL), of = 0u;
    return cf | (zf << 1) | (sf << 2) | (of << 3);
}

static uint32_t ref_shld(uint64_t d, uint64_t s, uint64_t raw_cnt, int bits, uint64_t *out) {
    uint64_t m = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t cnt = raw_cnt & ((bits == 64) ? 63ULL : 31ULL);
    d &= m; s &= m;
    if (cnt == 0ULL) { *out = d; return 2u; } /* xor eax,eax set zf=1 */
    uint64_t r = ((d << cnt) | (s >> ((uint64_t)bits - cnt))) & m;
    *out = r;
    uint32_t cf = (uint32_t)((d >> ((uint64_t)bits - cnt)) & 1ULL);
    uint32_t zf = (r == 0ULL);
    uint32_t sf = (uint32_t)((r >> (bits - 1)) & 1ULL);
    uint32_t of = (cnt == 1ULL) ? (uint32_t)(((r ^ d) >> (bits - 1)) & 1ULL) : 0u;
    return cf | (zf << 1) | (sf << 2) | (of << 3);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *exe = argv[1];
    const char *mode = (argc >= 3) ? argv[2] : "all";
    X64MutInstance inst;
    char err[256] = {0};
    if (ie_instance_init_file(&inst, exe, err, sizeof err) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 3;
    }

    if (strcmp(mode, "trap_unaligned_vmovntps256") == 0) {
        uint8_t buf[128] = {0};
        IntegratedCall c; memset(&c, 0, sizeof c);
        c.buffer = buf; c.buffer_size = sizeof buf;
        c.arg[0] = INTEGRATED_BUFFER + 16ULL; /* NOT 32-byte aligned! */
        c.arg[1] = INTEGRATED_BUFFER + 64ULL;
        ie_t_vmovntps256(&inst, &c);
        return 0;
    }
    if (strcmp(mode, "trap_unaligned_vmovntps128") == 0) {
        uint8_t buf[128] = {0};
        IntegratedCall c; memset(&c, 0, sizeof c);
        c.buffer = buf; c.buffer_size = sizeof buf;
        c.arg[0] = INTEGRATED_BUFFER + 8ULL; /* NOT 16-byte aligned! */
        c.arg[1] = INTEGRATED_BUFFER + 64ULL;
        ie_t_vmovntps128(&inst, &c);
        return 0;
    }

    int checks = 0;
    const uint64_t edge_vals[] = {0ULL, 1ULL, 0x8000ULL, 0x80000000ULL, 0xFFFFFFFFULL,
                                  0x8000000000000000ULL, ~0ULL, 0x0001234000000000ULL};
    const int n_edges = (int)(sizeof edge_vals / sizeof edge_vals[0]);

    for (int r = 0; r < 200; r++) {
        uint64_t v = (r < n_edges) ? edge_vals[r] : xs();
        uint64_t s = xs();
        IntegratedCall c;

        /* lzcnt 64/32/16 */
        memset(&c, 0, sizeof c); c.arg[0] = v; ie_t_lzcnt64(&inst, &c);
        if (c.rax != ref_lzcnt(v, 64)) return 10;
        checks++;
        memset(&c, 0, sizeof c); c.arg[0] = v; ie_t_lzcnt32(&inst, &c);
        if (c.rax != ref_lzcnt(v, 32)) return 11;
        checks++;
        memset(&c, 0, sizeof c); c.arg[0] = v; ie_t_lzcnt16(&inst, &c);
        if (c.rax != ref_lzcnt(v, 16)) return 12;
        checks++;

        /* blsi 64/32 */
        uint64_t buf[8] = {0}, ref_out = 0;
        memset(&c, 0, sizeof c); c.buffer = buf; c.buffer_size = 8; c.arg[0] = v; c.arg[1] = INTEGRATED_BUFFER;
        ie_t_blsi64(&inst, &c);
        uint32_t rf = ref_blsi(v, 64, &ref_out);
        if (c.rax != rf || buf[0] != ref_out) return 13;
        checks++;

        uint32_t buf32[2] = {0};
        memset(&c, 0, sizeof c); c.buffer = buf32; c.buffer_size = 4; c.arg[0] = v; c.arg[1] = INTEGRATED_BUFFER;
        ie_t_blsi32(&inst, &c);
        rf = ref_blsi(v, 32, &ref_out);
        if (c.rax != rf || buf32[0] != (uint32_t)ref_out) return 14;
        checks++;

        /* shld 64 cl (incl cnt==0, 64, 65) + shld 64 imm1 + shld 32 cl */
        uint64_t cnt = (r == 0) ? 0ULL : (r == 1) ? 64ULL : (r == 2) ? 1ULL : (r == 3) ? 63ULL : (xs() & 127ULL);
        memset(&c, 0, sizeof c); c.buffer = buf; c.buffer_size = 8;
        c.arg[0] = v; c.arg[1] = s; c.arg[2] = cnt; c.arg[3] = INTEGRATED_BUFFER;
        ie_t_shld64_cl(&inst, &c);
        uint32_t sf = ref_shld(v, s, cnt, 64, &ref_out);
        if ((c.rax & 7ULL) != (sf & 7u) || buf[0] != ref_out) return 15;
        checks++;

        memset(&c, 0, sizeof c); c.buffer = buf; c.buffer_size = 8;
        c.arg[0] = v; c.arg[1] = s; c.arg[2] = INTEGRATED_BUFFER;
        ie_t_shld64_imm1(&inst, &c);
        sf = ref_shld(v, s, 1, 64, &ref_out);
        if (c.rax != sf || buf[0] != ref_out) return 16;
        checks++;

        memset(&c, 0, sizeof c); c.buffer = buf32; c.buffer_size = 4;
        c.arg[0] = v; c.arg[1] = s; c.arg[2] = cnt; c.arg[3] = INTEGRATED_BUFFER;
        ie_t_shld32_cl(&inst, &c);
        sf = ref_shld(v, s, cnt, 32, &ref_out);
        if ((c.rax & 7ULL) != (sf & 7u) || buf32[0] != (uint32_t)ref_out) return 17;
        checks++;

        /* btc 64 reg */
        uint64_t bidx = xs() & 127ULL;
        memset(&c, 0, sizeof c); c.buffer = buf; c.buffer_size = 8;
        c.arg[0] = v; c.arg[1] = bidx; c.arg[2] = INTEGRATED_BUFFER;
        ie_t_btc64_reg(&inst, &c);
        uint64_t k = bidx & 63ULL;
        if (c.rax != ((v >> k) & 1ULL) || buf[0] != (v ^ (1ULL << k))) return 18;
        checks++;

        /* btc 64 mem reg with positive & negative signed bit indices */
        uint64_t mbuf[4] = {v, s, v ^ s, ~v};
        int64_t sbit = (int64_t)((r % 128) - 64); /* spans word index 1..2 with negative offset into word 0! */
        uint64_t exp_word_idx = (uint64_t)(1 + ((sbit < 0) ? -1 - (int64_t)((~(uint64_t)sbit) >> 6) : (int64_t)((uint64_t)sbit >> 6)));
        uint64_t exp_bit = ((uint64_t)sbit) & 63ULL;
        uint64_t old_w = mbuf[exp_word_idx];
        memset(&c, 0, sizeof c); c.buffer = mbuf; c.buffer_size = sizeof mbuf;
        c.arg[0] = INTEGRATED_BUFFER + 8ULL; c.arg[1] = (uint64_t)sbit;
        ie_t_btc64_mem_reg(&inst, &c);
        if (c.rax != ((old_w >> exp_bit) & 1ULL) || mbuf[exp_word_idx] != (old_w ^ (1ULL << exp_bit))) return 19;
        checks++;

        /* lock btr 64 imm (bit 5) */
        mbuf[0] = v;
        memset(&c, 0, sizeof c); c.buffer = mbuf; c.buffer_size = 8; c.arg[0] = INTEGRATED_BUFFER;
        ie_t_lock_btr64_imm(&inst, &c);
        if (c.rax != ((v >> 5) & 1ULL) || mbuf[0] != (v & ~(1ULL << 5))) return 20;
        checks++;

        /* lock btr 32 reg (signed offset across 4x uint32_t words) */
        uint32_t mb32[4] = {(uint32_t)v, (uint32_t)s, (uint32_t)(v >> 32), (uint32_t)(s >> 32)};
        int32_t sb32 = (int32_t)((r % 64) - 32);
        uint64_t wi32 = (uint64_t)(1 + ((sb32 < 0) ? -1 - (int64_t)((~(uint64_t)(int64_t)sb32) >> 5) : (int64_t)((uint64_t)(int64_t)sb32 >> 5)));
        uint32_t bi32 = ((uint32_t)sb32) & 31u;
        uint32_t ow32 = mb32[wi32];
        memset(&c, 0, sizeof c); c.buffer = mb32; c.buffer_size = sizeof mb32;
        c.arg[0] = INTEGRATED_BUFFER + 4ULL; c.arg[1] = (uint64_t)(uint32_t)sb32;
        ie_t_lock_btr32_reg(&inst, &c);
        if (c.rax != ((ow32 >> bi32) & 1u) || mb32[wi32] != (ow32 & ~(1u << bi32))) return 21;
        checks++;

        /* lock btr 16 imm (bit 13) */
        uint16_t mb16 = (uint16_t)v;
        memset(&c, 0, sizeof c); c.buffer = &mb16; c.buffer_size = 2; c.arg[0] = INTEGRATED_BUFFER;
        ie_t_lock_btr16_imm(&inst, &c);
        if (c.rax != ((v >> 13) & 1u) || mb16 != (uint16_t)(v & ~(1u << 13))) return 22;
        checks++;

        /* vmovntps 256 & 128 aligned */
        uint8_t vbuf[96];
        for (int i = 0; i < 96; i++) vbuf[i] = (uint8_t)(xs() & 0xFF);
        memset(&c, 0, sizeof c); c.buffer = vbuf; c.buffer_size = sizeof vbuf;
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 32ULL;
        ie_t_vmovntps256(&inst, &c);
        if (c.rax != 42 || memcmp(vbuf, vbuf + 32, 32) != 0) return 23;
        checks++;

        memset(&c, 0, sizeof c); c.buffer = vbuf; c.buffer_size = sizeof vbuf;
        c.arg[0] = INTEGRATED_BUFFER; c.arg[1] = INTEGRATED_BUFFER + 48ULL;
        ie_t_vmovntps128(&inst, &c);
        if (c.rax != 17 || memcmp(vbuf, vbuf + 48, 16) != 0) return 24;
        checks++;

        /* pause preserves cmp flags */
        uint64_t bval = (r & 1) ? v : s;
        memset(&c, 0, sizeof c); c.arg[0] = v; c.arg[1] = bval;
        ie_t_pause_spin(&inst, &c);
        if (c.rax != (uint64_t)(v == bval)) return 25;
        checks++;
    }

    ie_instance_free(&inst);
    printf("PASS %d checks\n", checks);
    return 0;
}
