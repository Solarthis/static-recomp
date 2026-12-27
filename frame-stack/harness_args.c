/* Arguments read through frame registers, with the wide entry. usage: app EXE */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H
int main(int argc, char **argv) {
    static X64MutInstance inst;
    char err[256] = "";
    if (argc < 2 || fs_instance_init_file(&inst, argv[1], err, sizeof err)) return fprintf(stderr, "init: %s\n", err), 3;
    static const struct { const char *name; void (*f)(X64MutInstance *, IntegratedWideCall *); int arg; } t[] = {
        {"ar_8", fs_wide_ar_8, 8}, {"ar_9", fs_wide_ar_9, 9}, {"ar_32", fs_wide_ar_32, 32}, {"ar_copy9", fs_wide_ar_copy9, 9},
        {"ar_and9", fs_wide_ar_and9, 9}, {"ar_leaf9", fs_wide_ar_leaf9, 9}};
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        IntegratedWideCall w;
        memset(&w, 0, sizeof w);
        for (int k = 0; k < 32; k++) w.arg[k] = 0x1000u + (unsigned)k;
        t[i].f(&inst, &w);
        if (w.rax != 0xFFFu + (unsigned)t[i].arg) return fprintf(stderr, "%s returned %llx\n", t[i].name, (unsigned long long)w.rax), 1;
    }
    printf("%zu functions read the right argument\n", sizeof t / sizeof *t);
    return 0;
}
