/* Atomicity, for ThreadSanitizer. usage: app FIXTURE shared | unlocked | instances
 * shared:    threads with their own guest registers work on the same guest memory through the translated helpers
 * unlocked:  the same with cmpxchg16b without lock: ThreadSanitizer must object
 * instances: threads with their own instances run translated functions on the same guest addresses */
#include <pthread.h>
#include TRANSLATED_C
enum { THREADS = 6, LOOPS = 4000 };
static _Alignas(16) uint8_t memory[X64_STACK_SIZE];
static const char *file;
static long plain;                                   /* protected by a lock built from lock bts and lock btc */
static int failures;
#define AT(o) (X64_STACK_BASE + (o))
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #x); __atomic_fetch_add(&failures, 1, __ATOMIC_RELAXED); } } while (0)

static void *shared(void *arg) {
    const uint64_t id = (uint64_t)(uintptr_t)arg;
    X64State s;
    memset(&s, 0, sizeof s);
    s.mem = memory;
    uint64_t lo = 0, hi = 0, lo8 = 0, hi8 = 0;
    for (int i = 0; i < LOOPS; i++) {
        while (!x64ix_lock_cmpxchg16b(&s, AT(0), &lo, &hi, lo + 1, hi - 3)) CHECK(hi == 0 - 3 * lo);    /* never half of an update */
        while (!x64ix_lock_cmpxchg8b(&s, AT(16), &lo8, &hi8, (uint32_t)(lo8 + 1), (uint32_t)(hi8 - 3))) CHECK((uint32_t)hi8 == (uint32_t)(0 - 3 * lo8));
        x64ix_lock_sub64(&s, AT(32), id + 1); x64ix_lock_sub32(&s, AT(40), 1); x64ix_lock_sub16(&s, AT(44), 1); x64ix_lock_sub8(&s, AT(46), 1);
        x64ix_lock_xor64(&s, AT(48), 1ULL << id); x64ix_lock_xor32(&s, AT(56), 1u << id); x64ix_lock_xor16(&s, AT(60), 1u << id); x64ix_lock_xor8(&s, AT(62), 1u << id);
        x64ix_lock_btc64_reg(&s, AT(80), -(int64_t)id - 1);                                             /* the word before */
        CHECK(s.cf == (i & 1));                                                                         /* nobody else has this bit */
        x64ix_lock_bts16_reg(&s, AT(96), (int64_t)(16 * (i % 8)) + (int64_t)id);
        CHECK(s.cf == (i >= 8));
        do x64ix_lock_bts32(&s, AT(64), 7); while (s.cf);
        plain++;
        x64ix_lock_btc32(&s, AT(64), 7);
        CHECK(s.cf == 1);
    }
    return NULL;
}
static void *unlocked(void *arg) {
    X64State s;
    memset(&s, 0, sizeof s);
    s.mem = memory;
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < LOOPS; i++) while (!x64ix_cmpxchg16b(&s, AT(0), &lo, &hi, lo + 1, hi)) {}
    return arg;
}
static uint64_t guest(X64MutInstance *in, void (*f)(X64MutInstance *, IntegratedCall *), uint64_t rcx, uint64_t rdx) {
    IntegratedCall c;
    memset(&c, 0, sizeof c);
    c.arg[0] = rcx; c.arg[1] = rdx;
    f(in, &c);
    return c.rax;
}
static void *instances(void *arg) {
    const uint64_t id = (uint64_t)(uintptr_t)arg;
    X64MutInstance in;
    char err[256];
    if (ix_instance_init_file(&in, file, err, sizeof err)) { CHECK(!"init"); return NULL; }
    const uint64_t g = guest(&in, ix_g_address, 0, 0), big = guest(&in, ix_big_address, 0, 0);
    const uint64_t g0 = guest(&in, ix_peek, g, 0);
    for (uint64_t i = 0; i < LOOPS / 4; i++) {
        guest(&in, ix_tr_sub64, g, 0); guest(&in, ix_tr_sub32, big + 8, id); guest(&in, ix_tr_xor64, big + 16, 0);
        guest(&in, ix_tr_btc64, big + 24, 0); guest(&in, ix_tr_bts64r, big + 32, i % 512);
        /* rax = 0 and rdx: succeeds only while memory is rdx:0, and then stores the junk of rbx and the address */
        CHECK(guest(&in, ix_tr_cx16, big + 4096, 1) == 0);
    }
    CHECK(guest(&in, ix_peek, g, 0) == g0 - LOOPS / 4);
    CHECK(guest(&in, ix_peek, big + 8, 0) == (uint32_t)(0 - id * (LOOPS / 4)));
    CHECK(guest(&in, ix_peek, big + 16, 0) == 0 && guest(&in, ix_peek, big + 24, 0) == 0 && guest(&in, ix_peek, big + 32 + 8 * (id % 8), 0) == ~0ULL);
    ix_instance_free(&in);
    return NULL;
}
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    file = argv[1];
    void *(*body)(void *) = !strcmp(argv[2], "shared") ? shared : !strcmp(argv[2], "unlocked") ? unlocked : instances;
    pthread_t t[THREADS];
    for (uintptr_t i = 0; i < THREADS; i++) if (pthread_create(&t[i], NULL, body, (void *)i)) return 3;
    for (int i = 0; i < THREADS; i++) pthread_join(t[i], NULL);
    if (body == shared) {
        const uint64_t n = THREADS * (uint64_t)LOOPS;
        uint64_t w[16];
        memcpy(w, memory, sizeof w);
        CHECK(w[0] == n && w[1] == 0 - 3 * n);
        CHECK((uint32_t)w[2] == n && w[2] >> 32 == (uint32_t)(0 - 3 * n));
        CHECK(w[4] == 0 - (uint64_t)LOOPS * (THREADS * (THREADS + 1) / 2));
        CHECK((uint32_t)w[5] == (uint32_t)(0 - n) && (uint16_t)(w[5] >> 32) == (uint16_t)(0 - n) && (uint8_t)(w[5] >> 48) == (uint8_t)(0 - n));
        CHECK(w[6] == 0 && w[7] == 0 && w[8] == 0 && w[9] == 0 && plain == (long)n);
        for (int i = 0; i < 8; i++) CHECK(((uint16_t *)(void *)&w[12])[i] == (1u << THREADS) - 1);
    }
    if (failures) return 1;
    printf("%s: %d threads, %d loops\n", argv[2], THREADS, LOOPS);
    return 0;
}
