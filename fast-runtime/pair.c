/* Paired timing without Metal: the arm64 build, the translation with calls for memory access (base_) and with inline checks (fast_)
 * run the same frames in one process. The order changes with every frame and all output is compared. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../frame-runtime/fixture.h"
#include BASE_H
#include FAST_H
enum { MAX = 4096, SETS = 3 };
typedef struct { Header h; Vertex v[MAX_VERTICES]; uint16_t i[MAX_INDICES]; uint8_t field[FIELD * FIELD * 4]; } Frame;
static Frame out[SETS];
static X64MutInstance base, fast;
static _Alignas(16) uint8_t box[INTEGRATED_BUFFER_SIZE];
static uint64_t now(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static Input input(uint32_t n) {                              /* as in ../frame-runtime/host.m */
    uint64_t z = (n / 6 + 1) * 0x9E3779B97F4A7C15ull; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z ^= z >> 27;
    Input in = {(float)(int32_t)(z % 5) * 0.5f - 1.0f, (float)(int32_t)(z / 5 % 5) * 0.5f - 1.0f, (n % 8 == 3) | (z >> 20 & 2) | (n % 50 == 20 ? 4 : 0), n / 16};
    return in;
}
#define SIDE(p, m) \
    static uint64_t p##_call(void (*f)(X64MutInstance *, IntegratedCall *), uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, float x, uint32_t size) { \
        IntegratedCall k = {0}; k.arg[0] = a; k.arg[1] = b; k.arg[2] = c; k.arg[3] = d; k.arg[4] = e; k.ymm[2][0] = x; k.buffer = box; k.buffer_size = size; f(&m, &k); return k.rax; } \
    static void p##_step(uint64_t e, const Input *in) { memcpy(box, in, sizeof *in); p##_call(p##_fr_update, e, INTEGRATED_BUFFER, 0, 0, 0, 1.0f / 60, sizeof *in); p##_call(p##_fr_draw, e, 0, 0, 0, 0, 0, 0); } \
    static void p##_read(uint64_t e, uint32_t what, void *to, uint32_t size) { \
        for (uint32_t at = 0, n; at < size; at += n) { n = size - at < sizeof box ? size - at : (uint32_t)sizeof box; \
            if (p##_call(p##_fr_read, e, what, at, INTEGRATED_BUFFER, n, 0, n) != FR_OK) exit(5); memcpy((uint8_t *)to + at, box, n); } }
SIDE(base, base)
SIDE(fast, fast)
static void native_read(uint64_t e, uint32_t what, void *to, uint32_t size) { if (fr_read(e, what, 0, to, size) != FR_OK) exit(5); }
static void native_step(uint64_t e, const Input *in) { fr_update(e, in, 1.0f / 60); fr_draw(e); }
typedef void Step(uint64_t, const Input *);
typedef void Read(uint64_t, uint32_t, void *, uint32_t);
static int by_value(const void *a, const void *b) { const double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static double at(double *v, int n, double q) { qsort(v, (size_t)n, sizeof *v, by_value); return v[(int)(q * (n - 1))]; }
int main(int argc, char **argv) {
    char err[256] = "", *end = "";
    static double t[SETS][MAX], step_only[SETS][MAX], ratio[MAX];
    Step *step[SETS] = {native_step, base_step, fast_step}; Read *rd[SETS] = {native_read, base_read, fast_read};
    errno = 0;
    const long frames = argc == 3 ? strtol(argv[2], &end, 10) : 0;
    if (argc != 3 || errno || *end || frames < 100 || frames > MAX) { fprintf(stderr, "usage: pair x.exe 100..%d\n", MAX); return 64; }
    if (base_instance_init_file(&base, argv[1], err, sizeof err) || fast_instance_init_file(&fast, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
    const uint64_t e[SETS] = {fr_create(20261227, 28), base_call(base_fr_create, 20261227, 28, 0, 0, 0, 0, 0), fast_call(fast_fr_create, 20261227, 28, 0, 0, 0, 0, 0)};
    for (int f = 0; f < frames; f++) {
        const Input in = input((uint32_t)f + 1);
        for (int k = 0; k < SETS; k++) {
            const int s = (k + f) % SETS;
            const uint64_t t0 = now();
            step[s](e[s], &in);
            const uint64_t t1 = now();
            rd[s](e[s], READ_HEADER, &out[s].h, sizeof(Header));
            if (out[s].h.vertices > MAX_VERTICES) return 6;
            rd[s](e[s], READ_VERTICES, out[s].v, out[s].h.vertices * (uint32_t)sizeof(Vertex)); rd[s](e[s], READ_INDICES, out[s].i, out[s].h.vertices * 3);
            rd[s](e[s], READ_FIELD, out[s].field, sizeof out[s].field);
            t[s][f] = (double)(now() - t0) * 1e-3; step_only[s][f] = (double)(t1 - t0) * 1e-3;
        }
        ratio[f] = t[1][f] / t[2][f];
        const uint64_t h = fr_state(e[0]);
        if (h != base_call(base_fr_state, e[1], 0, 0, 0, 0, 0, 0) || h != fast_call(fast_fr_state, e[2], 0, 0, 0, 0, 0, 0)) { printf("state differs in frame %d\n", f + 1); return 1; }
        for (int s = 1; s < SETS; s++)
            if (memcmp(&out[s].h, &out[0].h, sizeof(Header)) || memcmp(out[s].v, out[0].v, out[0].h.vertices * sizeof(Vertex)) || memcmp(out[s].i, out[0].i, out[0].h.vertices * 3)
                || memcmp(out[s].field, out[0].field, sizeof out[0].field)) { printf("draw data differs in frame %d\n", f + 1); return 1; }
    }
    printf("{");
    for (int s = 0; s < SETS; s++) {
        const char *n[SETS] = {"native", "base", "fast"};
        printf("\"%s\": {\"step\": %.3f, ", n[s], at(step_only[s], (int)frames, 0.5));
        printf("\"p50\": %.3f, ", at(t[s], (int)frames, 0.5)); printf("\"p95\": %.3f, ", at(t[s], (int)frames, 0.95)); printf("\"p99\": %.3f}, ", at(t[s], (int)frames, 0.99));
    }
    printf("\"paired\": %.3f}\n", at(ratio, (int)frames, 0.5));
    return 0;
}
