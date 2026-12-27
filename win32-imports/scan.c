/* Compiled in place of runtime.c, which it includes, so that it can look at the host side of an instance. Counts the 8-byte
 * values, at every byte offset, in all guest registers and all guest memory that are addresses in any mapped region of this process.
 * An address below 8 GiB (the program, its stack) at an offset that is no multiple of 8 can be a coincidence of small numbers and heap
 * filler. It is printed as "maybe", not counted; the test runs the program twice, and since the system places the program elsewhere
 * each time, the same offset holding another address in the other run is a real one.
 * Exceptions, all because small integers side by side can look like an address: in the range of the system's shared library cache
 * (it starts near 0x180000000 and does not move between runs) only offsets that are a multiple of 8 count, and not the 128 KiB around
 * 0x200000000, which is the number 2 next to a small number; the heap's own records at the start of each block are left out.
 * Guest addresses of the scanned fixture lie where the host maps nothing: image 0x210000000000, heap 0x100000000000, stack 0x7ff000000000. */
#include "runtime.c"
#include <mach/mach.h>
#include <mach/mach_vm.h>
long host_scan(const X64MutInstance *inst);
long host_scan_maybe;
static long serial;
typedef struct { uint64_t lo, hi; } Region;
extern const void *_dyld_get_shared_cache_range(size_t *length);
static uint64_t cache_lo, cache_hi;
static size_t regions(Region *r, size_t cap) {
    size_t n = 0;
    mach_vm_address_t at = 0;
    for (;;) {
        mach_vm_size_t size = 0;
        natural_t depth = 64;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (mach_vm_region_recurse(mach_task_self(), &at, &size, &depth, (vm_region_recurse_info_t)&info, &count) != KERN_SUCCESS || at >= 1ULL << 47) return n;
        const int usable = info.protection != VM_PROT_NONE;                  /* not the reserved low 4 GiB: small numbers are no addresses */
        if (usable && n && r[n - 1].hi == at) r[n - 1].hi = at + size;
        else if (usable) { if (n == cap) x64_trap_msg("scan: too many regions"); r[n++] = (Region){ at, at + size }; }
        at += size;
    }
}
static int hit(const Region *r, size_t n, uint64_t v) {
    if (v < 1ULL << 32 || v >= 1ULL << 47) return 0;
    size_t lo = 0;
    while (lo < n) { const size_t mid = lo + (n - lo) / 2; if (r[mid].hi <= v) lo = mid + 1; else n = mid; }
    return r[lo].lo <= v && v < r[lo].hi;
}
static long look(const Region *r, size_t n, const char *what, const void *p, size_t size) {
    long found = 0;
    for (size_t o = 0; o + 8 <= size; o++) {
        uint64_t v;
        memcpy(&v, (const uint8_t *)p + o, 8);
        if (o % 8 && v < 1ULL << 33 && (v < cache_lo || v >= cache_hi) && hit(r, n, v)) { host_scan_maybe++; fprintf(stderr, "maybe %ld %s + 0x%zx 0x%llx\n", serial, what, o, v); }
        else if ((v < cache_lo || v >= cache_hi || (o % 8 == 0 && v + 0x10000 - 0x200000000 >= 0x20000)) && hit(r, n, v) && found++ < 3) fprintf(stderr, "scan: %s + 0x%zx holds 0x%llx\n", what, o, v);
    }
    return found;
}
long host_scan(const X64MutInstance *inst) {
    static _Thread_local Region r[8193];
    const size_t n = regions(r, 8192);
    size_t length = 0;
    serial++;
    cache_lo = (uint64_t)(uintptr_t)_dyld_get_shared_cache_range(&length); cache_hi = cache_lo + length;
    r[n] = (Region){ ~0ULL, ~0ULL };                                         /* what a search past the end finds */
    if (n < 5) return -1;
    long found = look(r, n, "register", &inst->ctx, offsetof(X64State, cf)) + look(r, n, "vector register", inst->ctx.ymm, sizeof inst->ctx.ymm)
               + look(r, n, "stack", inst->stack, X64_STACK_SIZE);
    for (size_t i = 0; i < inst->dirty_count; i++)
        found += look(r, n, "data", inst->mut_slices[inst->dirty[i].slice_idx].pages[inst->dirty[i].page_idx], X64_MUT_PAGE_SIZE);
    for (uint32_t g = 1; inst->heap && inst->heap->shadow[g] != HEAP_END; g += heap_head(inst->heap, g)->units) {   /* every block, live or free */
        const uint32_t skip = inst->heap->shadow[g] == HEAP_FREE ? 2 : 1, units = heap_head(inst->heap, g)->units;  /* the head, and the links of a free block */
        if (units > skip) found += look(r, n, "heap", inst->heap->mem + 16 * (size_t)(g + skip), 16 * (size_t)(units - skip));
    }
    if (inst->win) found += look(r, n, "TLS slots", inst->win->tls, sizeof inst->win->tls);
    return found;
}
