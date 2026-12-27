/* Two TLS callbacks that initialize and clean up TLS and global state. Every export is u64 f(u64 a, u64 b). */
#include "fixture.h"

TLS u64 t_seed;
TLS u64 t_buf[8] = {1, 2, 3, 4, 5, 6, 7, 8};
TLS u64 *t_ptr;                       /* a TLS address stored in TLS memory */
TLS uint32_t t_threads = 3;
GLOBAL u64 g_log[32];
GLOBAL u64 g_events;
GLOBAL u64 g_users;
GLOBAL uint32_t g_table[16];

static KEEP void note(u64 who, u64 image, u64 reason, u64 reserved) {
    g_log[g_events++ & 31] = who << 60 | reason << 56 | (image + reserved);
}

void cb_first(void *image, uint32_t reason, void *reserved) {
    note(1, (u64)image, reason, (u64)reserved);
    if (reason == 1) {
        t_seed = 17;
        for (uint32_t i = 0; i < 16; i++) g_table[i] = i * i + 1;
        __atomic_fetch_add(&g_users, 1, __ATOMIC_SEQ_CST);
    } else if (reason == 2) {
        t_seed += 1000;
        t_buf[0] = 0xAA;
    } else if (reason == 3) {
        t_buf[0] = 0;
        t_seed ^= 0xF0F0;
    } else {
        t_seed = 0;
        for (int i = 0; i < 16; i++) g_table[i] = 0;
    }
}

/* Everything here depends on cb_first having run before. */
void cb_second(void *image, uint32_t reason, void *reserved) {
    note(2, (u64)image, reason, (u64)reserved);
    if (reason == 1) {
        t_seed = t_seed * 31 + g_table[5];
        t_ptr = &t_buf[3];
        __atomic_fetch_add(&t_threads, 1, __ATOMIC_SEQ_CST);
    } else if (reason == 2) {
        t_seed = t_seed * 7 + t_buf[0];
        t_ptr = &t_buf[4];
    } else if (reason == 3) {
        t_seed = t_seed * 5 + t_buf[0];
        t_ptr = &t_buf[1];
    } else {
        t_ptr = 0;
        g_users += t_seed + 100;
    }
}

API(cx_seed)(u64 a, u64 b) { return t_seed + a + b; }
API(cx_work)(u64 a, u64 b) {
    *t_ptr += a * g_table[b & 15];
    t_buf[b & 7] ^= *t_ptr;
    t_seed = t_seed * 33 + t_buf[(b + 1) & 7];
    return __atomic_fetch_add(&g_users, a, __ATOMIC_SEQ_CST) + t_seed + __atomic_fetch_add(&t_threads, (uint32_t)b, __ATOMIC_SEQ_CST);
}
API(cx_log)(u64 i, u64 b) { return g_log[i & 31] + b; }
API(cx_digest)(u64 a, u64 b) {
    u64 h = a ^ b;
    for (int i = 0; i < 8; i++) h = h * 31 + t_buf[i];
    for (int i = 0; i < 16; i++) h = h * 31 + g_table[i];
    for (int i = 0; i < 32; i++) h = h * 31 + g_log[i];
    return ((h * 31 + t_seed) * 31 + t_threads) * 31 + g_users * 7 + g_events;
}

#ifdef REFERENCE
#include <string.h>
void ref_notify(uint32_t reason) {
    cb_first((void *)IMAGE_BASE, reason, 0);
    cb_second((void *)IMAGE_BASE, reason, 0);
}
void ref_reset(void) {
    for (u64 i = 0; i < 8; i++) t_buf[i] = i + 1;
    t_seed = 0; t_ptr = 0; t_threads = 3; g_events = g_users = 0;
    memset(g_log, 0, sizeof g_log); memset(g_table, 0, sizeof g_table);
}
#endif
