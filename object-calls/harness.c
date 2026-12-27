/* Runs the translated program and the separately compiled arm64 reference on the same inputs. No guest pointer leaves the guest. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H

uint64_t oc_pick(uint64_t, uint64_t, uint64_t), oc_either(uint64_t, uint64_t), oc_factory(uint64_t, uint64_t), oc_loop(uint64_t, uint64_t),
    oc_copy(uint64_t, uint64_t), oc_job(uint64_t, uint64_t), oc_table(uint64_t, uint64_t), oc_renew(uint64_t), oc_log(void);
void oc_reset(void);

static uint64_t seed = 0x9E3779B97F4A7C15u;
static uint64_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }
static uint64_t calls, bad;
static X64MutInstance inst;
static uint64_t guest(void (*entry)(X64MutInstance *, IntegratedCall *), uint64_t a, uint64_t b, uint64_t c) {
    IntegratedCall k; memset(&k, 0, sizeof k);
    k.arg[0] = a; k.arg[1] = b; k.arg[2] = c;
    entry(&inst, &k);
    return k.rax;
}
static void same(const char *n, uint64_t got, uint64_t want) {
    calls++;
    if (got != want && bad++ < 10) printf("%s: got %016" PRIx64 " want %016" PRIx64 "\n", n, got, want);
}
int main(int argc, char **argv) {
    uint64_t rounds = argc > 2 ? 200 : 20000;
    char err[256] = {0};
    if (argc < 2 || oc_instance_init_file(&inst, argv[1], err, sizeof err) != 0) { printf("cannot open the image: %s\n", err); return 2; }
    guest(oc_oc_reset, 0, 0, 0); oc_reset();
    for (uint64_t i = 0; i < rounds; i++) {
        uint64_t a = i & 1 ? rnd() : i >> 1 & 7, x = i % 5 ? rnd() : i, y = rnd() >> (i & 63);
        (void)y;
#ifdef HAVE_oc_pick
        same("oc_pick", guest(oc_oc_pick, a, x, y), oc_pick(a, x, y));
#endif
#define T(n) same(#n, guest(oc_##n, a, x, 0), n(a, x));
#ifdef HAVE_oc_either
        T(oc_either)
#endif
#ifdef HAVE_oc_factory
        T(oc_factory)
#endif
#ifdef HAVE_oc_loop
        T(oc_loop)
#endif
#ifdef HAVE_oc_copy
        T(oc_copy)
#endif
#ifdef HAVE_oc_job
        T(oc_job)
#endif
#ifdef HAVE_oc_table
        T(oc_table)
#endif
#ifdef HAVE_oc_renew
        same("oc_renew", guest(oc_oc_renew, x, 0, 0), oc_renew(x));
#endif
        same("oc_log", guest(oc_oc_log, 0, 0, 0), oc_log());
    }
    oc_instance_free(&inst);
    printf("%s %" PRIu64 " calls, %" PRIu64 " differ\n", bad ? "BAD" : "OK", calls, bad);
    return bad != 0;
}
