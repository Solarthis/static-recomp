/* Differential test of every instruction form in cases.py against the model below.
 * usage: app FIXTURE all [ROUNDS]  |  app FIXTURE one FUNCTION buf|ro|g|big|abs OFFSET [RDX [R8]]
 * With WHITEBOX the translated C is part of this file and translated with optimize=False, so all six flags, AF too, can be
 * read from the guest state. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MEM_BYTES 256
#define MEM_MID 128
typedef struct { uint64_t fa, fb, in[7], out[7]; uint8_t flags[8]; uint64_t pad; _Alignas(16) uint8_t mem[MEM_BYTES]; } Ctx;
_Static_assert(offsetof(Ctx, out) == 0x48 && offsetof(Ctx, flags) == 0x80 && offsetof(Ctx, mem) == 0x90, "layout used by cases.py");
enum { RAX, RBX, RCX, RDX, RSI, RDI, R8 };
enum { OP_NONE, OP_ADCX, OP_ADOX, OP_XCHG, OP_CX16, OP_CX8, OP_BTS, OP_BTC, OP_BTSI, OP_BTCI, OP_SUB, OP_XOR, OP_PEXT, OP_PDEP, OP_SARX, OP_SHRD, OP_STOS };
enum { K_REG, K_MEM, K_IMM };
typedef struct { int kind, reg, high; uint64_t imm; } Loc;

#ifdef WHITEBOX
#include TRANSLATED_C
#else
#include TRANSLATED_H
#endif
typedef void (*Guest)(X64MutInstance *, IntegratedCall *);
#define CALL(f) ix_##f
static X64MutInstance inst;
typedef struct { const char *name; Guest fn; int op, bits; Loc loc[3]; unsigned readable; } Case;
#include "cases.h"

static uint64_t rng = 0x9E3779B97F4A7C15ULL;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static uint64_t value(void) {
    static const uint64_t edge[] = {0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000,
                                    0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA};
    const uint64_t r = rnd();
    switch (r >> 61) {
        case 0: case 1: case 2: return edge[(r >> 8) % (sizeof edge / sizeof *edge)];
        case 3: return edge[(r >> 8) % (sizeof edge / sizeof *edge)] | (rnd() << 32);       /* an edge below junk */
        case 4: return rnd() & rnd() & rnd();
        default: return rnd();
    }
}

/* ---------------------------------------------------------------- the model: bit by bit, nothing shared with the translator */
enum { CF, PF, AF, ZF, SF, OF };
typedef struct { int v[6], undefined[6]; } Flags;
static int bit(uint64_t v, int n) { return (int)((v >> n) & 1); }
static uint64_t low(uint64_t v, int bits) { return bits == 64 ? v : v & ((1ULL << bits) - 1); }

static uint64_t get(const Ctx *x, Loc l, int bits) {
    uint64_t v = l.imm;
    if (l.kind == K_REG) v = x->out[l.reg] >> (l.high ? 8 : 0);
    if (l.kind == K_MEM) { v = 0; memcpy(&v, x->mem + MEM_MID, (size_t)bits / 8); }
    return low(v, bits);
}
static void put(Ctx *x, Loc l, int bits, uint64_t v) {
    uint8_t b[8];
    memcpy(b, &v, 8);
    if (l.kind == K_MEM) { memcpy(x->mem + MEM_MID, b, (size_t)bits / 8); return; }
    if (bits == 32) x->out[l.reg] = 0;
    memcpy((uint8_t *)&x->out[l.reg] + (l.high ? 1 : 0), b, (size_t)bits / 8);
}
static void szp(Flags *f, uint64_t r, int bits) {
    int ones = 0;
    for (int i = 0; i < 8; i++) ones += bit(r, i);
    f->v[PF] = ones % 2 == 0; f->v[SF] = bit(r, bits - 1); f->v[ZF] = r == 0;
}
static uint64_t subtract(Flags *f, uint64_t a, uint64_t b, int bits) {     /* a full subtractor for each bit */
    uint64_t r = 0;
    int borrow = 0, into_top = 0;
    for (int i = 0; i < bits; i++) {
        const int d = bit(a, i) - bit(b, i) - borrow;
        if (i == bits - 1) into_top = borrow;
        borrow = d < 0;
        if (i == 3) f->v[AF] = borrow;
        if (d & 1) r |= 1ULL << i;
    }
    f->v[CF] = borrow; f->v[OF] = borrow != into_top;
    szp(f, r, bits);
    return r;
}
static uint64_t add_carry(uint64_t a, uint64_t b, int *carry, int bits) {
    uint64_t r = 0;
    for (int i = 0; i < bits; i++) {
        const int s = bit(a, i) + bit(b, i) + *carry;
        if (s & 1) r |= 1ULL << i;
        *carry = s >> 1;
    }
    return r;
}
static void model(const Case *c, Ctx *x, Flags *f) {
    const int n = c->bits;
    const Loc *l = c->loc;
    memcpy(x->out, x->in, sizeof x->out);
    memset(f, 0, sizeof *f);
    subtract(f, x->fa, x->fb, 64);
    switch (c->op) {
        case OP_NONE: break;
        case OP_ADCX: case OP_ADOX: {
            const uint64_t a = get(x, l[0], n), b = get(x, l[1], n);
            put(x, l[0], n, add_carry(a, b, &f->v[c->op == OP_ADCX ? CF : OF], n));
            break;
        }
        case OP_XCHG: {
            const uint64_t a = get(x, l[0], n), b = get(x, l[1], n);
            put(x, l[0], n, b); put(x, l[1], n, a);
            break;
        }
        case OP_CX16: case OP_CX8: {
            const size_t w = (size_t)n / 8;
            uint8_t *m = x->mem + MEM_MID;
            f->v[ZF] = !memcmp(m, &x->out[RAX], w) && !memcmp(m + w, &x->out[RDX], w);
            if (f->v[ZF]) { memcpy(m, &x->out[RBX], w); memcpy(m + w, &x->out[RCX], w); }
            else { x->out[RAX] = x->out[RDX] = 0; memcpy(&x->out[RAX], m, w); memcpy(&x->out[RDX], m + w, w); }
            break;
        }
        case OP_BTS: case OP_BTC: case OP_BTSI: case OP_BTCI: {
            /* a register offset is signed and counts from the operand's first byte; an immediate stays inside the operand */
            int64_t k = (int64_t)(get(x, l[1], l[1].kind == K_IMM ? 8 : n) << (64 - n)) >> (64 - n);
            if (l[1].kind == K_IMM) k = (int64_t)(l[1].imm % (uint64_t)n);
            const int64_t at = MEM_MID * 8 + k;
            uint8_t *m = &x->mem[at / 8];
            f->v[CF] = bit(*m, (int)(at % 8));
            *m = (uint8_t)(c->op == OP_BTS || c->op == OP_BTSI ? *m | 1u << at % 8 : *m ^ 1u << at % 8);
            f->undefined[OF] = f->undefined[SF] = f->undefined[AF] = f->undefined[PF] = 1;
            break;
        }
        case OP_SUB: put(x, l[0], n, subtract(f, get(x, l[0], n), get(x, l[1], n), n)); break;
        case OP_XOR: {
            const uint64_t a = get(x, l[0], n), b = get(x, l[1], n), r = (a | b) - (a & b);
            put(x, l[0], n, r); szp(f, r, n);
            f->v[CF] = f->v[OF] = 0; f->undefined[AF] = 1;
            break;
        }
        case OP_PEXT: case OP_PDEP: {
            const uint64_t s = get(x, l[1], n), mask = get(x, l[2], n);
            uint64_t r = 0;
            for (int i = 0, k = 0; i < n; i++)
                if (bit(mask, i)) { if (bit(s, c->op == OP_PEXT ? i : k)) r |= 1ULL << (c->op == OP_PEXT ? k : i); k++; }
            put(x, l[0], n, r);
            break;
        }
        case OP_SARX: {
            const uint64_t s = get(x, l[1], n), k = get(x, l[2], n) % (uint64_t)n;
            uint64_t r = 0;
            for (int i = 0; i < n; i++) if (bit(s, i + (int)k < n ? i + (int)k : n - 1)) r |= 1ULL << i;
            put(x, l[0], n, r);
            break;
        }
        case OP_SHRD: {
            const int k = (int)(get(x, l[2], 8) % (n == 64 ? 64 : 32));
            const uint64_t d = get(x, l[0], n), s = get(x, l[1], n);
            uint64_t r = 0;
            if (k == 0) break;                                                  /* not even the upper half changes */
            for (int i = 0; i < n; i++) if (i + k < n ? bit(d, i + k) : bit(s, i + k - n)) r |= 1ULL << i;
            put(x, l[0], n, r); szp(f, r, n);
            f->v[CF] = bit(d, k - 1);
            f->v[OF] = bit(r, n - 1) != bit(d, n - 1); f->undefined[OF] = k != 1; f->undefined[AF] = 1;
            break;
        }
        case OP_STOS:
            for (uint64_t i = 0; i < x->in[RCX] * (uint64_t)n / 8; i++) x->mem[x->in[RDI] - (x->in[RSI] - MEM_MID) + i] = (uint8_t)(x->in[RAX] >> 8 * (i % ((uint64_t)n / 8)));
            x->out[RDI] += x->in[RCX] * (uint64_t)n / 8; x->out[RCX] = 0;
            break;
        default: abort();
    }
}

static void prepare(const Case *c, Ctx *x, uint64_t mem_address, int round) {
    memset(x, 0, sizeof *x);
    for (int i = 0; i < 7; i++) x->in[i] = value();
    for (size_t i = 0; i < MEM_BYTES; i += 8) { const uint64_t v = value(); memcpy(x->mem + i, &v, 8); }
    x->in[RSI] = mem_address + MEM_MID;
    x->fa = value();
    x->fb = round % 4 == 0 ? x->fa : round % 4 == 1 ? x->fa + (rnd() % 33) - 16 : value();
    memset(x->flags, 0xEE, sizeof x->flags);
    if (c->op == OP_CX16 || c->op == OP_CX8) {                                  /* equal, one bit off, or unrelated */
        const size_t w = (size_t)c->bits / 8;
        if (round % 3) { memcpy(&x->in[RAX], x->mem + MEM_MID, w); memcpy(&x->in[RDX], x->mem + MEM_MID + w, w); }
        if (round % 3 == 2) x->in[rnd() & 1 ? RAX : RDX] ^= 1ULL << (rnd() % (uint64_t)c->bits);
    }
    if ((c->op == OP_BTS || c->op == OP_BTC) && c->loc[1].kind == K_REG) {
        const uint64_t k = (uint64_t)((int64_t)(rnd() % (MEM_BYTES * 8)) - MEM_MID * 8), top = c->bits == 64 ? 0 : ~0ULL << c->bits;
        x->in[c->loc[1].reg] = (k & ~top) | (rnd() & top);
    }
    if (c->op == OP_SHRD && c->loc[2].kind == K_REG) {
        static const uint8_t counts[] = {0, 1, 15, 16, 31, 32, 33, 48, 63, 64, 65, 128, 129, 192};
        uint64_t k = round % 2 ? counts[(size_t)round / 2 % sizeof counts] : rnd() & 0xFF;
        if (c->bits == 16 && (k & 31) > 16) k &= ~15ULL;                        /* otherwise undefined: tested as a trap */
        x->in[RCX] = (x->in[RCX] & ~0xFFULL) | k;
    }
    if (c->op == OP_STOS) {
        x->in[RCX] = round % 8 == 0 ? 0 : rnd() % (uint64_t)(MEM_BYTES * 8 / c->bits + 1);
        x->in[RDI] = mem_address + rnd() % (MEM_BYTES - x->in[RCX] * (uint64_t)c->bits / 8 + 1);
    }
}

static void run(const Case *c, Ctx *x) {
    IntegratedCall call;
    memset(&call, 0, sizeof call);
    call.buffer = x; call.buffer_size = sizeof *x; call.arg[0] = INTEGRATED_BUFFER;
    c->fn(&inst, &call);
}

static long checks;
static int all(int rounds) {
    unsigned seen[6] = {0};
    for (size_t n = 0; n < sizeof k_cases / sizeof *k_cases; n++) {
        const Case *c = &k_cases[n];
        for (int r = 0; r < rounds; r++) {
            static Ctx x, want;
            Flags f;
            prepare(c, &x, INTEGRATED_BUFFER + offsetof(Ctx, mem), r);
            want = x;
            model(c, &want, &f);
            const int cc[7] = {f.v[CF], f.v[ZF], f.v[SF], f.v[PF], f.v[OF], f.v[SF] != f.v[OF], f.v[CF] | f.v[ZF]};
            for (int i = 0; i < 7; i++) if (c->readable >> i & 1) want.flags[i] = (uint8_t)cc[i];
            const Ctx before = x;
            run(c, &x);
            int bad = memcmp(&x, &want, sizeof x) != 0;
#ifdef WHITEBOX
            const uint8_t got[6] = {inst.ctx.cf, inst.ctx.pf, inst.ctx.af, inst.ctx.zf, inst.ctx.sf, inst.ctx.of};
            for (int i = 0; i < 6; i++) if (!f.undefined[i]) { bad |= got[i] != f.v[i]; seen[i] |= 1u << f.v[i]; checks++; }
#endif
            checks++;
            if (bad) {
                fprintf(stderr, "MISMATCH %s round %d\n", c->name, r);
                for (int i = 0; i < 7; i++) fprintf(stderr, "  r%d in %016llx out %016llx want %016llx\n", i, (unsigned long long)before.in[i], (unsigned long long)x.out[i], (unsigned long long)want.out[i]);
                for (int i = 0; i < 7; i++) fprintf(stderr, "  flag %c %02x want %02x\n", "CZSPOLB"[i], x.flags[i], want.flags[i]);
                fprintf(stderr, "  mem %s\n", memcmp(x.mem, want.mem, sizeof x.mem) ? "differs" : "same");
                return 1;
            }
        }
    }
#ifdef WHITEBOX
    for (int i = 0; i < 6; i++) if (seen[i] != 3) return fprintf(stderr, "flag %d never took both values\n", i), 1;
#else
    (void)seen;
#endif
    return 0;
}

static uint64_t call3(const char *name, uint64_t rcx, uint64_t rdx, uint64_t r8, void *buffer, uint32_t size) {
    IntegratedCall c;
    memset(&c, 0, sizeof c);
    c.arg[0] = rcx; c.arg[1] = rdx; c.arg[2] = r8; c.buffer = buffer; c.buffer_size = size;
    for (size_t i = 0; i < sizeof k_small / sizeof *k_small; i++)
        if (!strcmp(k_small[i].name, name)) { k_small[i].fn(&inst, &c); return c.rax; }
    fprintf(stderr, "no function %s\n", name);
    exit(4);
}
#define EXPECT(x) do { checks++; if (!(x)) { fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static int memory(void) {                     /* .data and .bss, wild prefetches, big fills */
    const uint64_t big = call3("big_address", 0, 0, 0, NULL, 0), ro = call3("ro_address", 0, 0, 0, NULL, 0), g = call3("g_address", 0, 0, 0, NULL, 0);
    const uint64_t wild[] = {0, 1, 8, ~0ULL, 1ULL << 63, 0xDEADBEEF, 0x7FF000000000ULL - 1, ro, ro + 3, big + (1 << 30), g};
    for (size_t i = 0; i < sizeof wild / sizeof *wild; i++) EXPECT(call3("tr_pre", wild[i], 0, 0, NULL, 0) == 77);
    static uint8_t shadow[16384];
    static const struct { const char *name; uint64_t w; } fill[] = {{"tr_stos8", 1}, {"tr_stos16", 2}, {"tr_stos32", 4}, {"tr_stos64", 8}};
    EXPECT(ix_instance_reset(&inst) == 0);
    for (int r = 0; r < 60; r++) {
        const uint64_t w = fill[r % 4].w, at = rnd() % 16384, n = r < 4 ? 16384 / w : rnd() % ((16384 - at) / w + 1), v = rnd(), start = r < 4 ? 0 : at;
        EXPECT(call3(fill[r % 4].name, big + start, n, v, NULL, 0) == big + start + n * w);     /* rdi advanced, rcx 0 */
        for (uint64_t i = 0; i < n * w; i++) shadow[start + i] = (uint8_t)(v >> 8 * (i % w));
        for (uint64_t i = 0; i < 16384; i += 8) { uint64_t want; memcpy(&want, shadow + i, 8); if (call3("peek", big + i, 0, 0, NULL, 0) != want) return fprintf(stderr, "fill differs at %llu\n", (unsigned long long)i), 1; }
        checks++;
    }
    EXPECT(call3("tr_stos16", 0, 0, 7, NULL, 0) == 0);                                          /* no iteration, no access */
    EXPECT(call3("tr_stos64", ~0ULL, 0, 7, NULL, 0) == ~0ULL);
    /* 16 bytes across the first two .bss pages are aligned, so they never cross; the last 16 bytes are usable */
    uint64_t before = call3("peek", big + 16368, 0, 0, NULL, 0);
    EXPECT(call3("tr_cx16", big + 16368, 1, 0, NULL, 0) == before && call3("peek", big + 16368, 0, 0, NULL, 0) == before);
    uint64_t buf[2] = {41, 0};
    /* the function never names rax, but returns the old value in it */
    EXPECT(call3("cx_ret", INTEGRATED_BUFFER, 5, 0, buf, 16) == 41 && buf[0] == 41);
    /* a count of 0 neither reads nor writes */
    (void)call3("tr_shrdm", 16, 64, 5, NULL, 0), checks++;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    char err[256] = "";
    if (ix_instance_init_file(&inst, argv[1], err, sizeof err)) { fprintf(stderr, "init: %s\n", err); return 3; }
    if (!strcmp(argv[2], "one")) {
        static _Alignas(16) uint8_t buf[256];
        const char *kind = argv[4];
        const uint64_t off = strtoull(argv[5], NULL, 0), rdx = argc > 6 ? strtoull(argv[6], NULL, 0) : 0, r8 = argc > 7 ? strtoull(argv[7], NULL, 0) : 0;
        uint64_t base = 0;
        if (!strcmp(kind, "buf")) base = INTEGRATED_BUFFER;
        else if (strcmp(kind, "abs")) { char n[32]; snprintf(n, sizeof n, "%s_address", kind); base = call3(n, 0, 0, 0, NULL, 0); }
        printf("returned 0x%llx\n", (unsigned long long)call3(argv[3], base + off, rdx, r8, buf, sizeof buf));
        ix_instance_free(&inst);
        return 0;
    }
    if (all(argc > 3 ? atoi(argv[3]) : 200)) return 1;
    if (memory()) return 1;
    ix_instance_free(&inst);
    printf("%zu forms, %ld checks\n", sizeof k_cases / sizeof *k_cases, checks);
    return 0;
}
