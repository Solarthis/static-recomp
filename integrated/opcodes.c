/* One generated function per opcode form, run on the same inputs in two programs: the original machine code
 * (x86_64 program, under Rosetta) streams its results to the arm64 program, which runs the translated code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* registers xmm/ymm0-5 | 192: memory operand | 224: r8 | 232: rax | 240: flags | 256: memory result */
/* Two places where Rosetta departs from Intel's manual; there the manual is the reference:
 * vpsllvq/vpsrlvq ignore the upper 32 bits of a count, and ptest sets PF (the SSE form also SF) instead of clearing it. */
static int is_var64(const char *s) { return !strncmp(s, "vpsllvq", 7) || !strncmp(s, "vpsrlvq", 7); }
typedef struct { _Alignas(64) uint8_t b[320]; } Block;
#ifdef __x86_64__
typedef __attribute__((ms_abi)) void Fn(void *);
#define FORM(n, name, nan) extern Fn op_##n;
#define FORM_ENTRY(n, name, nan) {op_##n, name, n, nan},
#else
#include ARM_H
typedef void Fn(IntegratedCall *);
#define FORM(n, name, nan)
#define FORM_ENTRY(n, name, nan) {translated_op_##n, name, n, nan},
#endif
#ifndef ARM_INC
#define ARM_INC "build/opcodes_all.inc"
#endif
#define X FORM
#include ARM_INC
#undef X
#define X FORM_ENTRY
static const struct { Fn *fn; const char *name; int number, nan; } forms[] = {
#include ARM_INC
};
#define FORMS (sizeof forms / sizeof *forms)

static uint64_t rng;
static uint64_t rnd(void) {
    uint64_t z = (rng += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static uint32_t word(int kind) {
    /* zeros, denormals, halves (rounding), int32/int64 limits and neighbours, infinities, quiet and signalling NaNs */
    static const uint32_t edge[] = {0, 1, 0x007FFFFF, 0x00800000, 0x3EFFFFFF, 0x3F000000, 0x3FC00000, 0x40200000, 0x4B000001,
        0x4EFFFFFF, 0x4F000000, 0x4F000001, 0x5EFFFFFF, 0x5F000000, 0x7F7FFFFF, 0x7F800000, 0x7FC00000, 0x7FC12345, 0x7F812345,
        0x7FFFFFFF, 0x7FFF7FFF, 0x7F7F7F7F, 0x00FF00FF};
    uint64_t r = rnd();
    uint32_t u = (uint32_t)(r >> 32);
    float f;
    switch (kind) {
    case 0: return u;
    case 1: return edge[u % (sizeof edge / sizeof *edge)] ^ (uint32_t)(r & 1) << 31;
    case 2: f = (float)(int32_t)u * (r & 1 ? 1e-8f : 2e-6f); memcpy(&u, &f, 4); return u;
    default: return u % 70;                                   /* shift counts and shuffle indices */
    }
}
static void inputs(Block *k, int form, const char *name, int n) {
    rng = (uint64_t)form * 1000003u + (uint64_t)n * 7919u;
    for (int r = 0; r < 10; r++) {
        int kind = (int)(rnd() % 4);
        for (int i = 0; i < 8; i++) {
            uint32_t w = word(kind);
            if (kind == 3 && i & 1 && rnd() & 1) w = 0;       /* a plain 64-bit count */
            memcpy(k->b + r * 32 + i * 4, &w, 4);
        }
        if (rnd() % 8 == 0 && r) memcpy(k->b + r * 32, k->b, 32);   /* equal operands */
    }
    memset(k->b + 240, 0, 16);
    if (is_var64(name))                                       /* keep huge counts, but not ones Rosetta gets wrong */
        for (int i = 0; i < 28; i++) {
            uint32_t w[2];
            memcpy(w, k->b + i * 8, 8);
            if (w[1] && w[0] < 64) { w[0] |= 64; memcpy(k->b + i * 8, w, 8); }
        }
}

int main(int argc, char **argv) {
    int cases = argc > 1 ? atoi(argv[1]) : 1000;
    static Block in, out;
#ifdef __x86_64__
    for (size_t f = 0; f < FORMS; f++)
        for (int n = 0; n < cases; n++) {
            inputs(&out, forms[f].number, forms[f].name, n);
            forms[f].fn(&out);
            if (fwrite(&out, sizeof out, 1, stdout) != 1) return 1;
        }
    return fflush(stdout) != 0;
#else
    static Block want;
    static IntegratedCall c;
    unsigned long bad = 0, bad_forms = 0, nans = 0;
    char cmd[64];
    int ref_form = 0;
    snprintf(cmd, sizeof cmd, "./build/opcodes_x86 %d", cases);
    FILE *ref = popen(cmd, "r");
    if (!ref) return 2;
    for (size_t f = 0; f < FORMS; f++) {
        unsigned long wrong = 0;
        for (; ref_form < forms[f].number; ref_form++)        /* skip forms this build leaves out */
            for (int n = 0; n < cases; n++) if (fread(&want, sizeof want, 1, ref) != 1) return 2;
        ref_form++;
        for (int n = 0; n < cases; n++) {
            if (fread(&want, sizeof want, 1, ref) != 1) { puts("  reference program stopped early"); return 2; }
            inputs(&in, forms[f].number, forms[f].name, n);
            if (strstr(forms[f].name, "ptest")) want.b[242] = want.b[244] = 0;
            out = in;
            memset(&c, 0x5C, sizeof c);
            c.buffer = &out; c.buffer_size = sizeof out; c.arg[0] = INTEGRATED_BUFFER;
            forms[f].fn(&c);
            int at = -1;
            for (int i = 0; i < 320 && at < 0; i += 4) {
                uint32_t a, b;
                memcpy(&a, out.b + i, 4); memcpy(&b, want.b + i, 4);
                if (a == b) continue;
                if (forms[f].nan && (a & 0x7FFFFFFF) > 0x7F800000 && (b & 0x7FFFFFFF) > 0x7F800000) { nans++; continue; }
                at = i;
            }
            if (at >= 0 && wrong++ == 0) {
                uint32_t a, b;
                memcpy(&a, out.b + at, 4); memcpy(&b, want.b + at, 4);
                printf("  FAIL %s, case %d, byte %d: got %08x, x86 gives %08x\n", forms[f].name, n, at, a, b);
            }
        }
        if (is_var64(forms[f].name) && strstr(forms[f].name, "mm2, ")) {   /* the documented result for such a count */
            const uint64_t count = 0x100000003ull; uint64_t got;
            for (int i = 0; i < 28; i++) memcpy(in.b + i * 8, &count, 8);
            out = in; c.arg[0] = INTEGRATED_BUFFER;
            forms[f].fn(&c);
            memcpy(&got, out.b + 32, 8);
            if (got) { wrong++; printf("  FAIL %s: count above 2^32\n", forms[f].name); }
        }
        bad += wrong; bad_forms += wrong != 0;
    }
    while (fread(&want, sizeof want, 1, ref) == 1) {}
    if (pclose(ref) != 0) { puts("  reference program failed"); return 2; }
    printf("  opcodes: %zu forms x %d inputs, %lu/%lu passed, %lu forms wrong (%lu NaN values matched as NaN only)\n",
           FORMS, cases, FORMS * (unsigned long)cases - bad, FORMS * (unsigned long)cases, bad_forms, nans);
    return bad != 0;
#endif
}
