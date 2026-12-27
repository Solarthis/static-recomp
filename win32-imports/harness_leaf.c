#include <stdio.h>
#include <string.h>
#include TRANSLATED_H
static uint64_t mix(uint64_t a, uint64_t b) { return (a ^ b << 7) * 0x9E3779B97F4A7C15ull; }
int main(int argc, char **argv) {
    static X64MutInstance in;
    char err[256];
    int bad = 0;
    if (argc < 2 || tr_instance_init_file(&in, argv[1], err, sizeof err)) return 2;
    for (uint64_t i = 0; i < 4000; i++) {
        const uint64_t x = i * 0x123456789ABCDull ^ i << 60, kind = i & 3;
        IntegratedCall k;
        memset(&k, 0, sizeof k); k.arg[0] = i; k.arg[1] = x;
        tr_lf_run(&in, &k);
        const uint64_t b = kind == 1 ? mix(x, i) : kind == 2 ? (x > i ? x : i) : x + i + 1;
        bad += k.rax != b + mix(b, 1) + 32;
    }
    bad += tr_instance_heap_blocks(&in) != 0 || tr_instance_heap_check(&in) != 0;
    tr_instance_free(&in);
    printf("leaf callbacks: 4000 calls, %d wrong\n", bad);
    return bad != 0;
}
