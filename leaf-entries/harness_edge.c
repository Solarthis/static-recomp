/* Generated lines (EDGE_CHECKS): V(name, formula) calls a function, S(name, address) checks the address it stored. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H
static X64MutInstance inst;
static uint64_t calls, bad, out[8];
static uint64_t guest(void (*entry)(X64MutInstance *, IntegratedCall *), uint64_t c, uint64_t d) {
    IntegratedCall k; memset(&k, 0, sizeof k);
    k.arg[0] = c; k.arg[1] = d; k.buffer = out; k.buffer_size = sizeof out;
    entry(&inst, &k);
    return k.rax;
}
static void same(const char *n, uint64_t got, uint64_t want) {
    calls++;
    if (got != want) { bad++; printf("%s: got %" PRIx64 " want %" PRIx64 "\n", n, got, want); }
}
static uint64_t loop(uint64_t c) { uint64_t v = 0; for (int32_t i = c & 15; i >= 0; i--) v = v * 3 + 1; return v; }
#define V(name, want) for (uint64_t c = 0; c < 40; c++) for (uint64_t d = 1; d < 1ull << 60; d = d * 17 + c) same(#name, guest(g_##name, c, d), want);
#define S(name, address) out[0] = 0; guest(g_##name, INTEGRATED_BUFFER, 0); same(#name, out[0], address);
int main(int argc, char **argv) {
    char err[256] = {0};
    if (argc < 2 || g_instance_init_file(&inst, argv[1], err, sizeof err) != 0) { printf("cannot open the image: %s\n", err); return 2; }
    loop(0);
#include "edge_checks.inc"
    g_instance_free(&inst);
    printf("%s %" PRIu64 " calls, %" PRIu64 " differ\n", bad ? "BAD" : "OK", calls, bad);
    return bad != 0;
}
