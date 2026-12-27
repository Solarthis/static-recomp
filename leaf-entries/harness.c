/* Runs the translated program and the separately compiled arm64 reference on the same inputs. Code addresses are compared by
 * meaning: the guest's leaf_add is the PE address of leaf_add, the reference's is the arm64 function. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H

typedef uint64_t (*Op)(uint64_t, uint64_t);
typedef struct { uint64_t seed; Op first, second; } Job;
uint64_t le_struct(uint64_t, uint64_t), le_const(uint64_t, uint64_t), le_table(uint64_t, uint64_t), le_local(uint64_t, uint64_t), le_pass(uint64_t),
    le_apply(uint64_t, uint64_t), le_method(uint64_t, uint64_t), le_get(uint64_t), le_thunk(uint64_t, uint64_t), le_both(uint64_t, uint64_t), le_log(void);
double le_float(double, double);
Op le_token(uint64_t);
void le_store(Job *, uint64_t), le_reset(void);

static uint64_t seed = 0x9E3779B97F4A7C15u;
static uint64_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }
static uint64_t calls, bad;
static X64MutInstance inst;
typedef void Entry(X64MutInstance *, IntegratedCall *);
static uint64_t guest(Entry *entry, uint64_t a, uint64_t b) {
    IntegratedCall k; memset(&k, 0, sizeof k);
    k.arg[0] = a; k.arg[1] = b;
    entry(&inst, &k);
    return k.rax;
}
static void same(const char *n, uint64_t got, uint64_t want) {
    calls++;
    if (got != want && bad++ < 10) printf("%s: got %016" PRIx64 " want %016" PRIx64 "\n", n, got, want);
}
#define T(n) same(#n, guest(g_##n, a, x), n(a, x));
#define T1(n) same(#n, guest(g_##n, x, 0), n(x));
int main(int argc, char **argv) {
    uint64_t rounds = argc > 2 ? 200 : 20000;
    char err[256] = {0};
    if (argc < 2 || g_instance_init_file(&inst, argv[1], err, sizeof err) != 0) { printf("cannot open the image: %s\n", err); return 2; }
    guest(g_le_reset, 0, 0); le_reset();
    Op native_mix, native_thunk, native_add, native_sum;
    { Job j; le_store(&j, 0); native_mix = j.first; native_thunk = j.second; native_add = le_token(1); native_sum = le_token(0); }
    for (uint64_t i = 0; i < rounds; i++) {
        uint64_t a = i & 1 ? rnd() : i >> 1 & 7, x = i % 5 ? rnd() : i;
        T(le_struct) T(le_const) T(le_table) T(le_local) T(le_method) T(le_thunk) T(le_both) T1(le_get) T1(le_pass)
#ifdef HAVE_le_apply
        T(le_apply)
#endif
        same("le_token", guest(g_le_token, a, 0), le_token(a) == native_add ? LEAF_ADD : le_token(a) == native_sum ? LEAF_SUM : 0);
        uint64_t out[3] = {0, 0, 0};
        IntegratedCall k; memset(&k, 0, sizeof k);
        k.arg[0] = INTEGRATED_BUFFER; k.arg[1] = x; k.buffer = out; k.buffer_size = sizeof out;
        g_le_store(&inst, &k);
        Job j; le_store(&j, x);
        same("le_store seed", out[0], j.seed);
        same("le_store first", out[1], j.first == native_mix ? LEAF_MIX : 0);
        same("le_store second", out[2], j.second == native_thunk ? LEAF_THUNK : 0);
        double p = (double)(int64_t)(a >> 20) / 1024, q = (double)(x >> 40) * 0.125, r = le_float(p, q);
        uint64_t want; memcpy(&want, &r, 8);
        memset(&k, 0, sizeof k); memcpy(k.ymm[0], &p, 8); memcpy(k.ymm[1], &q, 8);
        g_le_float(&inst, &k);
        uint64_t got; memcpy(&got, k.ymm0, 8);
        same("le_float", got, want);
        same("le_log", guest(g_le_log, 0, 0), le_log());
    }
    g_instance_free(&inst);
    printf("%s %" PRIu64 " calls, %" PRIu64 " differ\n", bad ? "BAD" : "OK", calls, bad);
    return bad != 0;
}
