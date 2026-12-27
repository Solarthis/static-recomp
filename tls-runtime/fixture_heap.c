/* A TLS callback that allocates and frees, a TLS pointer to the heap and an export with ten arguments: every layer at once. */
#include "fixture.h"
__declspec(dllimport) void *malloc(u64 n);
__declspec(dllimport) void free(void *p);

TLS u64 *t_block;
TLS u64 t_calls;

void cb_first(void *image, uint32_t reason, void *reserved) {
    (void)image; (void)reserved;
    if (reason == 1) {
        t_block = malloc(16 * sizeof *t_block);
        for (int i = 0; i < 16; i++) t_block[i] = (u64)i * 3;
    } else if (reason == 0) {
        free(t_block);
        t_block = 0;
    }
}
static KEEP void add(u64 i, u64 v) { __atomic_fetch_add(&t_block[i], v, __ATOMIC_SEQ_CST); }
void cb_second(void *image, uint32_t reason, void *reserved) {     /* two calls: a leaf would have no .pdata to prove its start */
    (void)image; (void)reserved;
    if (reason == 1) { add(1, 60); add(1, 40); }
}
API(hx_get)(u64 i, u64 v) { t_calls++; return t_block[i & 15] + v; }
API(hx_wide)(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j) {
    t_block[a & 15] += b + c * 2 + d * 3 + e * 4 + f * 5 + g * 6 + h * 7 + i * 8 + j * 9;
    return t_block[a & 15] + __atomic_add_fetch(&t_calls, 1, __ATOMIC_SEQ_CST);
}
