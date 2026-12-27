#!/usr/bin/env python3
"""registry.Program with the memory checks compiled into the translated code instead of a call per access.

    prog = Program("x.exe", dynamic_calls=True)            # the API and options of registry.Program
    prog = Program("x.exe", dynamic_calls=True, fast=False)  # exactly registry.Program

No check is left out. An access that is not plainly inside the stack, one live heap block or one page of one data section goes to the
same runtime function as before, which decides and reports. See README.md.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_REGISTRY_VERSIONS = {"1.0"}


def _private_registry():
    spec = importlib.util.spec_from_file_location("_fast_registry", HERE.parent / "registry" / "registry.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if mod.API_VERSION not in _REGISTRY_VERSIONS:
        raise RuntimeError(f"registry API {mod.API_VERSION} has not been reviewed for fast-runtime/")
    return mod


rg = _private_registry()
md = rg.md
LinkError = rg.LinkError

_FIELDS = """
    uint8_t *heap_mem;             /* copies of heap->mem and heap->shadow, NULL while there is no heap */
    const uint8_t *heap_shadow;
    struct X64Page *view;          /* one entry per 4096 bytes of the image, NULL until the first slow access */
} X64MutInstance;"""

_DECLARATIONS = """
/* ---- direct access to image data ----
 * For each 4096 bytes of the image: the bytes from lo up to read (or write) lie in one data slice and are at host + offset.
 * Everything else, for example parts of a second slice on the same page, is left to X64M(load) and X64M(store). */
typedef struct X64Page { uintptr_t host; uint32_t lo, read, write, slice, part, size; } X64Page;
#define X64_IMAGE_BASE 0x%xULL
#define X64_IMAGE_PAGES 0x%xULL
/* These keep most general registers, so the code around an access has less to save for the rare case. Not preserve_all: Apple clang 21
 * then stores the return address of a large frame below the stack pointer, which crashes. */
__attribute__((cold, preserve_most)) uint64_t X64M(load_slow)(X64MutInstance *inst, uint64_t addr, uint64_t n);
__attribute__((cold, preserve_most)) void X64M(store_slow)(X64MutInstance *inst, uint64_t addr, uint64_t v, uint64_t n);
"""

_UNIT = """
/* Host address of n <= 16 bytes if the access is allowed for a simple reason, or NULL. The same limits as in the runtime. */
X64_INLINE uint8_t *x64f_at(const X64State *st, uint64_t addr, uint64_t n, int writing) {
    const uint64_t s = addr - X64_STACK_BASE, h = addr - X64_HEAP_BASE, i = addr - X64_IMAGE_BASE;
    const X64MutInstance *inst = st->inst;
    if (h <= X64_HEAP_SIZE - n) {
        const uint8_t *shadow = inst->heap_shadow;
        if (shadow == NULL) return NULL;
        const uint64_t last = h + n - 1, usable = shadow[last / 16];
        /* the last byte is usable in its granule; if the access began in the granule before, that one is full */
        if (usable <= 16 && last % 16 < usable && (h / 16 == last / 16 || shadow[h / 16] == 16)) return inst->heap_mem + h;
        return NULL;
    }
    if (s <= X64_STACK_SIZE - n) return st->mem + s;
    if (i / 4096 < X64_IMAGE_PAGES && inst->view != NULL) {
        const X64Page *p = &inst->view[i / 4096];
        const uint64_t o = i % 4096;
        if (o >= p->lo && o + n <= (writing ? p->write : p->read)) return (uint8_t *)(p->host + o);
    }
    return NULL;
}
X64_INLINE uint64_t x64_load_n(const X64State *st, uint64_t addr, uint64_t n) {
    uint64_t v = 0;
    const uint8_t *p = x64f_at(st, addr, n, 0);
    if (__builtin_expect(p == NULL, 0)) return X64M(load_slow)(st->inst, addr, n);
    memcpy(&v, p, (size_t)n);
    return v;
}
X64_INLINE void x64_store_n(X64State *st, uint64_t addr, uint64_t v, uint64_t n) {
    uint8_t *p = x64f_at(st, addr, n, 1);
    if (__builtin_expect(p == NULL, 0)) { X64M(store_slow)(st->inst, addr, v, n); return; }
    memcpy(p, &v, (size_t)n);
}
"""

_RUNTIME = """
/* ---- direct access to image data: filled from the same slices the functions below use ---- */
/* Bytes [part * 4096, + 4096) of a slice, wherever they are now. Of several candidates for one image page the largest is kept. */
static void x64f_part(X64MutInstance *inst, const X64Slice *s, uint32_t slice, uint64_t part, const uint8_t *host, int writable) {
    const uint64_t begin = part * 4096, end = begin + 4096 < s->vsize ? begin + 4096 : s->vsize;
    const uint64_t filled = writable ? end : end < s->raw_size ? end : s->raw_size;     /* beyond raw_size the file has no bytes */
    for (uint64_t at = begin; at < end;) {
        const uint64_t i = s->va_start + at - X64_IMAGE_BASE, lo = i % 4096, n = end - at < 4096 - lo ? end - at : 4096 - lo;
        X64Page *p = i / 4096 < X64_IMAGE_PAGES ? &inst->view[i / 4096] : NULL;
        const uint64_t have = filled > at ? (filled - at < n ? filled - at : n) : 0;
        if (p && ((p->slice == slice && p->part == part) || (!writable && n > p->size))) {
            p->slice = slice; p->part = (uint32_t)part; p->size = (uint32_t)n; p->lo = (uint32_t)lo;
            p->host = (uintptr_t)host + (uintptr_t)(at - begin) - (uintptr_t)lo;
            p->read = have ? (uint32_t)(lo + have) : 0; p->write = writable ? p->read : 0;
        }
        at += n;
    }
}
static void x64f_view(X64MutInstance *inst) {
    if (inst->view || !inst->alive || !inst->ro_bytes || X64_IMAGE_PAGES > 65536) return;
    if (!(inst->view = calloc((size_t)X64_IMAGE_PAGES, sizeof(X64Page)))) return;       /* slower, but still right */
    for (int m = 0; m < 2; m++)
        for (size_t k = 0; k < (m ? k_mut_slice_count : k_ro_slice_count); k++) {
            const X64Slice *s = m ? &k_mut_slices[k] : &k_ro_slices[k];
            if (s->raw_off > inst->ro_size || s->raw_size > inst->ro_size - s->raw_off) continue;
            for (uint64_t part = 0; part * 4096 < s->vsize; part++) {
                const uint8_t *own = m ? inst->mut_slices[k].pages[part] : NULL;
                x64f_part(inst, s, (uint32_t)(2 * k + 2 + (size_t)m), part, part * 4096 < s->raw_size ? inst->ro_bytes + s->raw_off + part * 4096 : inst->ro_bytes, 0);
                if (own) x64f_part(inst, s, (uint32_t)(2 * k + 3), part, own, 1);
            }
        }
}
"""

_SLOW = """
__attribute__((cold, preserve_most)) uint64_t X64M(load_slow)(X64MutInstance *inst, uint64_t addr, uint64_t n) {
    const uint64_t v = X64M(load)(inst, addr, n);
    if (inst->view == NULL) x64f_view(inst);
    return v;
}
__attribute__((cold, preserve_most)) void X64M(store_slow)(X64MutInstance *inst, uint64_t addr, uint64_t v, uint64_t n) {
    X64M(store)(inst, addr, v, n);
    if (inst->view == NULL) x64f_view(inst);
}
"""


class Program(rg.Program):
    """registry.Program with inline checks. Objects made with and without fast=True do not link with each other."""

    def __init__(self, source, *, fast: bool = True, **options) -> None:
        self.fast = fast
        super().__init__(source, **options)

    def _header(self) -> str:
        text = super()._header()
        if not self.fast:
            return text
        text = md._swap(text, "\n} X64MutInstance;", _FIELDS)
        text = md._swap(text, "\n#ifndef X64M_RUNTIME\n", _DECLARATIONS % (self.image.image_base, (self.image.image_size + 4095) // 4096) + "\n#ifndef X64M_RUNTIME\n")
        old = md._UNIT_MEMORY[md._UNIT_MEMORY.index("/* The guest stack inline"):]
        text = md._swap(text, old, _UNIT)
        # 16 bytes at once; if they are not in one place the halves are tried as before, in the same order
        text = md._swap(text, "X64V_INLINE float32x4_t x64v_load_f32x4(const X64State *st, uint64_t a) {\n",
                        "X64V_INLINE float32x4_t x64v_load_f32x4(const X64State *st, uint64_t a) {\n"
                        "    const uint8_t *p = x64f_at(st, a, 16, 0);\n    if (__builtin_expect(p != NULL, 1)) return vreinterpretq_f32_u8(vld1q_u8(p));\n")
        text = md._swap(text, "X64V_INLINE void x64v_store_f32x4(X64State *st, uint64_t a, float32x4_t v) {\n",
                        "X64V_INLINE void x64v_store_f32x4(X64State *st, uint64_t a, float32x4_t v) {\n"
                        "    uint8_t *p = x64f_at(st, a, 16, 1);\n    if (__builtin_expect(p != NULL, 1)) { vst1q_u8(p, vreinterpretq_u8_f32(v)); return; }\n")
        old, self.tag = self.tag, hashlib.sha256(f"fast {API_VERSION}\n{text}{_RUNTIME}{_SLOW}".encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        text = super().runtime_source()
        if not self.fast:
            return text
        text = md._swap(text, "X64_INLINE uint8_t *x64_mut_ensure_page(", _RUNTIME + "\nX64_INLINE uint8_t *x64_mut_ensure_page(")
        text = md._swap(text, "    inst->mut_bytes_allocated += X64_MUT_PAGE_SIZE;\n    return pg;\n",
                        "    inst->mut_bytes_allocated += X64_MUT_PAGE_SIZE;\n"
                        "    if (inst->view) x64f_part(inst, s, (uint32_t)(2 * slice_idx + 3), page_idx, pg, 1);      /* the file's bytes are out of date now */\n    return pg;\n")
        text = md._swap(text, "    return inst->heap = h;\n", "    inst->heap_mem = h->mem; inst->heap_shadow = h->shadow;\n    return inst->heap = h;\n")
        text = md._swap(text, "static void heap_drop(X64MutInstance *inst) {\n",
                        "static void heap_drop(X64MutInstance *inst) {        /* at reset and free */\n"
                        "    free(inst->view);\n    inst->view = NULL; inst->heap_mem = NULL; inst->heap_shadow = NULL;\n")
        # the same bytes must still be 0xC3 after a host call, compared in blocks
        text = md._swap(text, "    for (uint32_t i = X64_ENTRY_OFF + 0x48; i < X64_STACK_SIZE; i++)\n"
                        "        if (mem[i] != 0xC3 && (i < X64_BUFFER_OFF || i >= X64_BUFFER_OFF + call->buffer_size))\n"
                        "            x64_trap_msg(\"write outside the caller's buffer\");\n",
                        "    _Static_assert(X64_ENTRY_OFF + 0x48 < X64_BUFFER_OFF && X64_BUFFER_OFF + INTEGRATED_BUFFER_SIZE <= X64_STACK_SIZE, \"layout\");\n"
                        "    if (!x64f_filled(mem + X64_ENTRY_OFF + 0x48, X64_BUFFER_OFF - X64_ENTRY_OFF - 0x48)\n"
                        "        || !x64f_filled(mem + X64_BUFFER_OFF + call->buffer_size, X64_STACK_SIZE - X64_BUFFER_OFF - call->buffer_size))\n"
                        "        x64_trap_msg(\"write outside the caller's buffer\");\n")
        text = md._swap(text, "static void x64_leave(", "static int x64f_filled(const uint8_t *p, size_t n) { return n == 0 || (p[0] == 0xC3 && memcmp(p, p + 1, n - 1) == 0); }\nstatic void x64_leave(")
        return text + _SLOW

    def link(self, objects, output, **options):
        m = super().link(objects, output, **options)
        if self.fast:
            m["fast"] = {"api_version": API_VERSION}
            out = pathlib.Path(output).resolve()
            out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def main() -> int:
    """The command line of registry.py, with the inline checks."""
    rg.Program = Program
    return rg.main()


if __name__ == "__main__":
    sys.exit(main())
