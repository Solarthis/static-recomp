#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H

static uint64_t rng = 0xD1B54A32D192ED03ULL;
static uint64_t xs(void) { uint64_t x = rng; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return rng = x; }

static uint64_t ref_lzcnt64(uint64_t v) { return v == 0ULL ? 64ULL : (uint64_t)__builtin_clzll(v); }
static uint64_t ref_blsi64(uint64_t v) { return (0ULL - v) & v; }
static uint64_t ref_shld64(uint64_t d, uint64_t s, uint64_t c) {
    c &= 63ULL;
    return c == 0ULL ? d : ((d << c) | (s >> (64ULL - c)));
}

static uint64_t ref_combo_vtable(uint64_t kind, uint64_t x, uint64_t y) {
    uint64_t slot50 = y;
    slot50 ^= (1ULL << 2);
    slot50 &= ~(1ULL << 5);
    uint64_t r10 = ref_lzcnt64(x);
    uint64_t r11 = ref_blsi64(y);
    r10 = ref_shld64(r10, y, 5);
    r10 ^= r11;

    uint64_t field = x;
    uint64_t op0;
    if (kind & 1ULL) {
        op0 = (field + ref_blsi64(x)) ^ ref_lzcnt64(field);
    } else {
        op0 = ref_shld64(field, x, 4) ^ ref_lzcnt64(x);
    }
    uint64_t acc = op0 ^ r10 ^ slot50 ^ y;

    uint64_t op1;
    if (kind & 1ULL) {
        field = ref_shld64(y, field, 3);
        op1 = field;
    } else {
        field += ref_blsi64(y);
        op1 = field;
    }
    return op1 + acc;
}

static uint64_t ref_combo_pause(uint64_t kind, uint64_t x, uint64_t y) {
    if (kind & 1ULL) {
        return (x + ref_blsi64(y)) ^ ref_lzcnt64(x);
    }
    return ref_shld64(x, y, 4) ^ ref_lzcnt64(y);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    X64MutInstance inst;
    char err[256] = {0};
    if (cs_instance_init_file(&inst, argv[1], err, sizeof err) != 0) {
        fprintf(stderr, "init failed: %s\n", err);
        return 3;
    }

    int checks = 0;
    for (int i = 0; i < 1000; i++) {
        uint64_t kind = (i < 4) ? (uint64_t)i : xs();
        uint64_t x = (i == 0) ? 0ULL : (i == 1) ? 1ULL : (i == 2) ? 0x8000000000000000ULL : xs();
        uint64_t y = (i == 0) ? 0ULL : (i == 1) ? ~0ULL : xs();

        IntegratedCall c;
        memset(&c, 0, sizeof c);
        c.arg[0] = kind; c.arg[1] = x; c.arg[2] = y;
        cs_cs_combo_vtable(&inst, &c);
        uint64_t want = ref_combo_vtable(kind, x, y);
        if (c.rax != want) {
            fprintf(stderr, "cs_combo_vtable mismatch iter=%d got=%" PRIu64 " want=%" PRIu64 "\n", i, c.rax, want);
            return 10;
        }
        checks++;

        memset(&c, 0, sizeof c);
        c.arg[0] = kind; c.arg[1] = x; c.arg[2] = y;
        cs_cs_combo_pause(&inst, &c);
        want = ref_combo_pause(kind, x, y);
        if (c.rax != want) {
            fprintf(stderr, "cs_combo_pause mismatch iter=%d got=%" PRIu64 " want=%" PRIu64 "\n", i, c.rax, want);
            return 11;
        }
        checks++;
    }

    cs_instance_free(&inst);
    printf("OK %d checks\n", checks);
    return 0;
}
