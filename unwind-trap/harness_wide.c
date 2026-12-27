/* wd_sum16 of fixture_asm.S: 16 arguments through a wide entry. usage: app EXE [stop] */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H
static X64MutInstance inst;

int main(int argc, char **argv) {
    char err[256] = "";
    if (argc < 2 || ut_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    uint64_t rng = 88172645463325252ULL;
    for (int r = 0; r < 3000; r++) {
        IntegratedWideCall w;
        memset(&w, 0, sizeof w);
        for (int i = 0; i < 16; i++) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; w.arg[i] = rng; }
        w.arg_count = 16;
        if (argc > 2 && r == 100) w.arg[7] = 7;
        const uint64_t *a = w.arg;
        uint64_t want = ((a[0] + a[1] * 2 + a[2]) ^ a[3]) + a[4] + a[5] + a[6] + a[7];
        for (int i = 8; i < 16; i++) want = want * 3 + a[i];
        ut_wide_wd_sum16(&inst, &w);
        if (w.rax != want) return fprintf(stderr, "MISMATCH round %d\n", r), 1;
    }
    ut_instance_free(&inst);
    printf("wd_sum16: 3000 comparisons\n");
    return 0;
}
