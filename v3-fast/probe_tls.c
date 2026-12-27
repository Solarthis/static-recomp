/* Original test program: the accesses of ../fast-runtime/probe_fixture.c in an image with a TLS directory, one TLS callback, and a
 * TLS index that is not zero in the file, so that the bytes in the file are not what the guest may see. The index has a page of its own,
 * without pointers, and is not at its start: the inline checks then cover this page also where relocated pointers divide the data. */
#include <stddef.h>
#include "../fast-runtime/probe_fixture.c"
typedef struct { const void *start, *end; uint32_t *index; void (*const *callbacks)(void *, uint32_t, void *); uint32_t zero_fill, flags; } TlsDirectory;
static const uint8_t k_template[43] = "initial bytes of the thread-local block...";
#define X8(v) v, v, v, v, v, v, v, v
#define X64(v) X8(X8(v))
#define X512(v) X8(X64(v))
static struct { uint32_t before[600], index, after[423]; } __attribute__((aligned(4096))) g_page = {{X512(0xA5A5A5A5), X64(0xA5A5A5A5), X8(0xA5A5A5A5), X8(0xA5A5A5A5), X8(0xA5A5A5A5)}, 0x11223344, {0x5A5A5A5A}};
static uint32_t g_events, g_seen;
static __attribute__((noinline)) void on_tls(void *image, uint32_t reason, void *reserved) {     /* reads the index as compiled code does */
    (void)image; (void)reserved;
    uint8_t *const *slots;
    __asm__("movq %%gs:0x58, %0" : "=r"(slots));
    (void)*(volatile uint32_t *)&g_page.before[0];             /* the first access of an instance makes the table of the inline checks */
    const uint32_t index = *(volatile uint32_t *)&g_page.index;
    g_seen |= index;                                           /* a wrong value is reported by the probe instead of stopping here */
    uint32_t *block = (uint32_t *)(void *)slots[0];
    block[1] += reason;
    g_events = g_events * 5 + reason;
}
void (*const k_callbacks[2])(void *, uint32_t, void *) = {on_tls, 0};
const TlsDirectory _tls_used = {k_template, k_template + sizeof k_template, &g_page.index, k_callbacks, 90, 0};
API uint64_t pr_events(void) { return g_events; }
API uint64_t pr_seen(void) { return g_seen; }
