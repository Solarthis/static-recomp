#!/usr/bin/env python3
"""A bounded guest heap for ../imports: malloc, calloc, realloc and free as native functions on private guest addresses.

    prog = Program("x.exe", heap_size=64 << 20)   # otherwise the API of imports.Program; backend= works as there
    plan = prog.plan(["start"])
    objs = prog.compile_each(plan.units.values(), "out/units")
    prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"], prefix="tr_")

Every instance has its own heap at the same guest addresses, X64_HEAP_BASE up to heap_size. The guest only sees these addresses.
Each access must lie completely inside one live block, to the byte; anything else stops the program. The host can ask for
instance_heap_blocks/bytes (live blocks and their requested bytes) and instance_heap_check (0 if the bookkeeping is consistent).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_IMPORTS_VERSIONS = {"1.0"}
HEAP_BASE = 0x100000000000
DEFAULT_HEAP = 64 << 20
MIN_HEAP, MAX_HEAP, HEAP_STEP = 64 << 10, 1 << 30, 64 << 10


def _private_imports():
    spec = importlib.util.spec_from_file_location("_heap_imports", HERE.parent / "imports" / "imports.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if mod.API_VERSION not in _IMPORTS_VERSIONS:
        raise RuntimeError(f"imports API {mod.API_VERSION} has not been reviewed for heap/")
    return mod


im = _private_imports()              # our own copy: extending its table does not affect other users of imports.py
md = im.md
LinkError, ImportUnit, IMPORT_ISSUE = im.LinkError, im.ImportUnit, im.IMPORT_ISSUE
HEAP_DLLS = ("api-ms-win-crt-heap-l1-1-0.dll", "ucrtbase.dll", "msvcrt.dll")
HEAP_FUNCTIONS = {
    "malloc": "const uint64_t p = X64M(heap_malloc)(ctx->inst, ctx->rcx); X64MI(ret_i)(ctx, p);",
    "calloc": "const uint64_t p = X64M(heap_calloc)(ctx->inst, ctx->rcx, ctx->rdx); X64MI(ret_i)(ctx, p);",
    "realloc": "const uint64_t p = X64M(heap_realloc)(ctx->inst, ctx->rcx, ctx->rdx); X64MI(ret_i)(ctx, p);",
    "free": "X64M(heap_free)(ctx->inst, ctx->rcx); X64MI(clobber)(ctx);",
}
im.SUPPORTED.update({(d, n): c for d in HEAP_DLLS for n, c in HEAP_FUNCTIONS.items()})
SUPPORTED = im.SUPPORTED

_DECLARATIONS = """
/* ---- guest heap, defined in the runtime object ---- */
#define X64_HEAP_BASE 0x%xULL
#define X64_HEAP_SIZE 0x%xULL
uint64_t X64M(heap_malloc)(X64MutInstance *inst, uint64_t size);
uint64_t X64M(heap_calloc)(X64MutInstance *inst, uint64_t count, uint64_t size);
uint64_t X64M(heap_realloc)(X64MutInstance *inst, uint64_t addr, uint64_t size);
void X64M(heap_free)(X64MutInstance *inst, uint64_t addr);
void *X64M(heap_atomic)(X64MutInstance *inst, uint64_t addr, uint64_t n);
"""

_RUNTIME = r"""
/* ---- guest heap ----
 * One private host mapping per instance, made at the first allocation. It is divided into granules of 16 bytes. A chunk is a
 * head granule and at least one more. The shadow has one byte per granule: how many of its bytes, from the first, the guest may
 * use (0 to 16), or one of the marks below. Heads are never usable, so live blocks never touch and the guest cannot change them. */
#include <sys/mman.h>
#define HEAP_GRANULES (X64_HEAP_SIZE / 16)
enum { HEAP_LIVE = 0xF1, HEAP_FREE = 0xFE, HEAP_END = 0xFF, HEAP_BINS = 32 };
typedef struct { uint64_t size; uint32_t units, prev; } HeapHead;            /* requested bytes; granules of this and the chunk before */
typedef struct { uint32_t next, prev; } HeapLink;                            /* in the second granule of a free chunk; 0 = none */
struct X64Heap { uint8_t *mem, *shadow; uint64_t bytes, blocks; uint32_t bins[HEAP_BINS]; };

static HeapHead *heap_head(const struct X64Heap *h, uint32_t g) { return (HeapHead *)(void *)(h->mem + 16 * (uint64_t)g); }
static HeapLink *heap_link(const struct X64Heap *h, uint32_t g) { return (HeapLink *)(void *)(h->mem + 16 * ((uint64_t)g + 1)); }
static int heap_bin(uint32_t units) { return 31 - __builtin_clz(units); }

static void heap_remove(struct X64Heap *h, uint32_t g) {
    const HeapLink l = *heap_link(h, g);
    if (l.prev) heap_link(h, l.prev)->next = l.next; else h->bins[heap_bin(heap_head(h, g)->units)] = l.next;
    if (l.next) heap_link(h, l.next)->prev = l.prev;
}
/* Make [g, g + units) one free chunk. Its neighbours are not free; heap_head(g)->prev is already right. */
static void heap_insert(struct X64Heap *h, uint32_t g, uint32_t units) {
    uint32_t *bin = &h->bins[heap_bin(units)];
    heap_head(h, g)->size = 0; heap_head(h, g)->units = units;
    heap_head(h, g + units)->prev = units;
    h->shadow[g] = HEAP_FREE;
    *heap_link(h, g) = (HeapLink){ *bin, 0 };
    if (*bin) heap_link(h, *bin)->prev = g;
    *bin = g;
}
static void heap_release_chunk(struct X64Heap *h, uint32_t g) {
    uint32_t units = heap_head(h, g)->units, next = g + units, before = heap_head(h, g)->prev;
    memset(h->shadow + g, 0, units);
    if (h->shadow[next] == HEAP_FREE) { heap_remove(h, next); h->shadow[next] = 0; units += heap_head(h, next)->units; }
    if (before && h->shadow[g - before] == HEAP_FREE) { g -= before; heap_remove(h, g); units += before; }
    heap_insert(h, g, units);
}
/* Keep the first `units` granules of a live chunk that has `have`. */
static void heap_trim(struct X64Heap *h, uint32_t g, uint32_t have, uint32_t units) {
    if (have - units >= 2) {
        heap_head(h, g)->units = units;
        heap_head(h, g + units)->prev = units;
        heap_head(h, g + units)->units = have - units;
        heap_release_chunk(h, g + units);
    } else {
        heap_head(h, g)->units = have;
        heap_head(h, g + have)->prev = have;
    }
}
static void heap_open(struct X64Heap *h, uint32_t g, uint64_t size) {        /* what the guest may use */
    const uint32_t units = heap_head(h, g)->units;
    heap_head(h, g)->size = size;
    h->shadow[g] = HEAP_LIVE;
    memset(h->shadow + g + 1, 0, units - 1);
    memset(h->shadow + g + 1, 16, (size_t)(size / 16));
    if (size % 16) h->shadow[g + 1 + size / 16] = (uint8_t)(size % 16);
}
static uint32_t heap_units(uint64_t size) { return size > X64_HEAP_SIZE ? 0 : 1 + (size ? (uint32_t)((size + 15) / 16) : 1); }

static struct X64Heap *heap_get(X64MutInstance *inst) {
    if (inst == NULL || !inst->alive) x64_trap_msg("instance is NULL or freed");
    struct X64Heap *h = inst->heap;
    if (h) return h;
    h = calloc(1, sizeof *h);
    uint8_t *m = h ? mmap(NULL, X64_HEAP_SIZE + HEAP_GRANULES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0) : MAP_FAILED;
    if (m == MAP_FAILED) { free(h); return NULL; }
    h->mem = m; h->shadow = m + X64_HEAP_SIZE;
    h->shadow[0] = h->shadow[HEAP_GRANULES - 1] = HEAP_END;                  /* the first and last granule are never given out */
    heap_insert(h, 1, HEAP_GRANULES - 2);
    return inst->heap = h;
}
static void heap_drop(X64MutInstance *inst) {
    if (!inst->heap) return;
    munmap(inst->heap->mem, X64_HEAP_SIZE + HEAP_GRANULES);
    free(inst->heap);
    inst->heap = NULL;
}
/* The granule of the head if addr is what an allocation returned and is still live. Decided by the shadow alone. */
static uint32_t heap_block(X64MutInstance *inst, uint64_t addr, const char *what) {
    const uint64_t o = addr - X64_HEAP_BASE;
    const struct X64Heap *h = inst && inst->alive ? inst->heap : NULL;
    if (h == NULL || o >= X64_HEAP_SIZE || o % 16 || o < 32 || h->shadow[o / 16 - 1] != HEAP_LIVE) x64_trap_msg(what);
    return (uint32_t)(o / 16 - 1);
}
#define HEAP_ADDR(g) (X64_HEAP_BASE + 16 * ((uint64_t)(g) + 1))
#define HEAP_JUNK 0xCD              /* fresh memory has a fixed pattern, never what an earlier block left behind */

uint64_t X64M(heap_malloc)(X64MutInstance *inst, uint64_t size) {
    const uint32_t units = heap_units(size);
    struct X64Heap *h = heap_get(inst);
    if (!h || !units) return 0;
    for (int b = heap_bin(units); b < HEAP_BINS; b++)
        for (uint32_t g = h->bins[b]; g; g = heap_link(h, g)->next) {
            const uint32_t have = heap_head(h, g)->units;
            if (have < units) continue;
            heap_remove(h, g);
            h->shadow[g] = HEAP_LIVE;
            heap_trim(h, g, have, units);
            heap_open(h, g, size);
            memset(h->mem + 16 * ((uint64_t)g + 1), HEAP_JUNK, 16 * (size_t)(heap_head(h, g)->units - 1));
            h->blocks++; h->bytes += size;
            return HEAP_ADDR(g);
        }
    return 0;
}
uint64_t X64M(heap_calloc)(X64MutInstance *inst, uint64_t count, uint64_t size) {
    uint64_t n;
    if (__builtin_mul_overflow(count, size, &n)) return 0;
    const uint64_t p = X64M(heap_malloc)(inst, n);
    if (p) memset(inst->heap->mem + (p - X64_HEAP_BASE), 0, (size_t)n);
    return p;
}
void X64M(heap_free)(X64MutInstance *inst, uint64_t addr) {
    if (!addr) return;
    const uint32_t g = heap_block(inst, addr, "free of an address that is not a live heap block");
    inst->heap->blocks--; inst->heap->bytes -= heap_head(inst->heap, g)->size;
    heap_release_chunk(inst->heap, g);
}
uint64_t X64M(heap_realloc)(X64MutInstance *inst, uint64_t addr, uint64_t size) {
    if (!addr) return X64M(heap_malloc)(inst, size);
    const uint32_t g = heap_block(inst, addr, "realloc of an address that is not a live heap block"), units = heap_units(size);
    if (!size) { X64M(heap_free)(inst, addr); return 0; }                    /* as the Microsoft runtime does */
    if (!units) return 0;
    struct X64Heap *h = inst->heap;
    const uint64_t old = heap_head(h, g)->size;
    uint32_t have = heap_head(h, g)->units;
    const uint32_t next = g + have;
    if (have < units && h->shadow[next] == HEAP_FREE && have + heap_head(h, next)->units >= units) {
        heap_remove(h, next);
        h->shadow[next] = 0;
        have += heap_head(h, next)->units;
    }
    if (have < units) {                                                      /* move; on failure the old block stays as it is */
        const uint64_t p = X64M(heap_malloc)(inst, size);
        if (!p) return 0;
        memcpy(h->mem + (p - X64_HEAP_BASE), h->mem + (addr - X64_HEAP_BASE), (size_t)old);
        X64M(heap_free)(inst, addr);
        return p;
    }
    heap_trim(h, g, have, units);
    heap_open(h, g, size);
    if (size > old) memset(h->mem + (addr - X64_HEAP_BASE) + old, HEAP_JUNK, (size_t)(size - old));
    h->bytes += size - old;
    return addr;
}
/* Host address of n <= 16 bytes that lie inside one live block. Used only inside this file and by atomic instructions. */
static uint8_t *heap_at(const X64MutInstance *inst, uint64_t o, uint64_t n, const char *what) {
    const struct X64Heap *h = inst->alive ? inst->heap : NULL;
    const uint64_t last = o + n - 1, a = o / 16, b = last / 16;
    if (h == NULL || last >= X64_HEAP_SIZE || h->shadow[b] > 16 || last % 16 >= h->shadow[b] || (a != b && h->shadow[a] != 16))
        x64_trap_msg(what);
    return h->mem + o;
}
void *X64M(heap_atomic)(X64MutInstance *inst, uint64_t addr, uint64_t n) {
    return heap_at(inst, addr - X64_HEAP_BASE, n, "atomic access outside a live heap block");
}
size_t X64M(instance_heap_blocks)(const X64MutInstance *inst) { return inst && inst->alive && inst->heap ? inst->heap->blocks : 0; }
size_t X64M(instance_heap_bytes)(const X64MutInstance *inst) { return inst && inst->alive && inst->heap ? inst->heap->bytes : 0; }
/* Walks everything: 0, or the number of the first broken rule. */
int X64M(instance_heap_check)(const X64MutInstance *inst) {
    const struct X64Heap *h = inst && inst->alive ? inst->heap : NULL;
    if (!h) return 0;
    uint64_t blocks = 0, bytes = 0, idle = 0, listed = 0;
    uint32_t g = 1, before = 0;
    int was_free = 0;
    if (h->shadow[0] != HEAP_END) return 1;
    while (g < HEAP_GRANULES - 1) {
        const HeapHead *c = heap_head(h, g);
        if (c->units < 2 || c->units > HEAP_GRANULES - 1 - g || c->prev != before) return 2;
        const int live = h->shadow[g] == HEAP_LIVE;
        if (!live && (h->shadow[g] != HEAP_FREE || was_free || c->size)) return 3;
        if (c->size > 16 * (uint64_t)(c->units - 1)) return 4;
        for (uint64_t i = 0; i < c->units - 1u; i++) {
            const uint64_t left = c->size > 16 * i ? c->size - 16 * i : 0;
            if (h->shadow[g + 1 + i] != (left > 16 ? 16 : left)) return 5;
        }
        if (live) { blocks++; bytes += c->size; } else idle++;
        was_free = !live; before = c->units; g += c->units;
    }
    if (g != HEAP_GRANULES - 1 || h->shadow[g] != HEAP_END || heap_head(h, g)->prev != before) return 6;
    for (int b = 0; b < HEAP_BINS; b++)
        for (uint32_t p = 0, i = h->bins[b]; i; p = i, i = heap_link(h, i)->next)
            if (++listed > idle || h->shadow[i] != HEAP_FREE || heap_bin(heap_head(h, i)->units) != b || heap_link(h, i)->prev != p) return 7;
    return listed != idle ? 8 : blocks != h->blocks || bytes != h->bytes ? 9 : 0;
}
"""


class Program(im.Program):
    """imports.Program with a heap of heap_size bytes per instance (bookkeeping included)."""

    def __init__(self, source, *, heap_size: int = DEFAULT_HEAP, **options) -> None:
        if type(heap_size) is not int or not MIN_HEAP <= heap_size <= MAX_HEAP or heap_size % HEAP_STEP:
            raise ValueError(f"heap_size must be a multiple of {HEAP_STEP} from {MIN_HEAP} to {MAX_HEAP}")
        self.heap_size = heap_size
        super().__init__(source, **options)

    def _header(self) -> str:
        text = super()._header()
        img, end = self.image, HEAP_BASE + self.heap_size
        stack = self.linked.STACK_BASE, self.linked.STACK_BASE + self.linked.STACK_SIZE
        if any(a < end and HEAP_BASE < b for a, b in ((img.image_base, img.image_base + img.image_size), stack)):
            raise self.LiftError([self.Issue("address_conflict", 0, "image or stack overlaps the guest heap addresses")])
        text = md._swap(text, "\n} X64MutInstance;", "\n    struct X64Heap *heap;         /* host side only, NULL until the first allocation */\n} X64MutInstance;")
        text = md._swap(text, "\n#ifndef X64M_RUNTIME\n", _DECLARATIONS % (HEAP_BASE, self.heap_size) + "\n#ifndef X64M_RUNTIME\n")
        if "x64a_writable_ptr(" in text:                    # atomic instructions work on host memory directly
            at = text.index("X64_INLINE void *x64a_writable_ptr(")
            loop = text.index("    for (size_t i = 0; i < k_mut_slice_count; i++) {", at)
            text = text[:loop] + "    if (addr - X64_HEAP_BASE < X64_HEAP_SIZE) return X64M(heap_atomic)(inst, addr, n);\n" + text[loop:]
        old, self.tag = self.tag, hashlib.sha256((text + _RUNTIME).encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        text = super().runtime_source()
        text = md._swap(text, "\nint X64M(instance_reset)(X64MutInstance *inst) {\n", "\nstatic void heap_drop(X64MutInstance *inst);\n"
                        "int X64M(instance_reset)(X64MutInstance *inst) {\n")
        text = md._swap(text, "    inst->dirty_count = 0;\n    inst->mut_bytes_allocated = 0;\n",
                        "    inst->dirty_count = 0;\n    inst->mut_bytes_allocated = 0;\n    heap_drop(inst);\n")
        text = md._swap(text, "    free(inst->dirty);\n", "    heap_drop(inst);\n    free(inst->dirty);\n")
        load = "uint64_t X64M(load)(const X64MutInstance *inst, uint64_t addr, uint64_t n) {\n"
        store = "void X64M(store)(X64MutInstance *inst, uint64_t addr, uint64_t v, uint64_t n) {\n"
        text = md._swap(text, load, _RUNTIME + load +
                        '    if (addr - X64_HEAP_BASE < X64_HEAP_SIZE) { uint64_t v = 0; memcpy(&v, heap_at(inst, addr - X64_HEAP_BASE, n, '
                        '"load outside a live heap block"), (size_t)n); return v; }\n')
        return md._swap(text, store, store +
                        '    if (addr - X64_HEAP_BASE < X64_HEAP_SIZE) { memcpy(heap_at(inst, addr - X64_HEAP_BASE, n, '
                        '"store outside a live heap block"), &v, (size_t)n); return; }\n')

    def _entry_files(self, names, prefix):
        c, h = super()._entry_files(names, prefix)
        for t, n in (("size_t", "instance_heap_blocks"), ("size_t", "instance_heap_bytes"), ("int", "instance_heap_check")):
            c += f"{t} X64M({n})(const X64MutInstance *inst);\n{t} {prefix}{n}(const X64MutInstance *inst) {{ return X64M({n})(inst); }}\n"
            h += f"{t} {prefix}{n}(const X64MutInstance *inst);\n"
        return c, h + f"#define {prefix}HEAP_BASE 0x{HEAP_BASE:x}ULL\n#define {prefix}HEAP_SIZE 0x{self.heap_size:x}ULL\n"

    def link(self, objects, output, **options):
        m = super().link(objects, output, **options)
        m["heap"] = {"api_version": API_VERSION, "base": f"0x{HEAP_BASE:x}", "size": self.heap_size}
        out = pathlib.Path(output).resolve()
        out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def imports(source, backend=None):
    return im.imports(source, backend)


def main() -> int:
    """The command line of imports.py (--imports, --plan, --objects, --build), plus --heap-size BYTES."""
    size = DEFAULT_HEAP
    if "--heap-size" in sys.argv:
        i = sys.argv.index("--heap-size")
        if not re.fullmatch(r"\d+", (sys.argv[i + 1:] or [""])[0]):
            print("--heap-size needs a number of bytes", file=sys.stderr)
            return 2
        size = int(sys.argv[i + 1])
        del sys.argv[i:i + 2]
    im.Program = lambda source, **options: Program(source, heap_size=size, **options)
    return im.main()


if __name__ == "__main__":
    sys.exit(main())
