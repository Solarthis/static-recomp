"""registry_v3.Program with the memory checks compiled into the translated code instead of a call per access.

    prog = Program("x.exe", dynamic_calls=True, fast=True)   # otherwise used like registry_v3.Program
    prog = Program("x.exe", dynamic_calls=True)              # exactly registry_v3.Program

No check is left out. An access that is not plainly inside the stack, one live heap block or one page of one data section goes to the
same runtime function as before, which decides and reports. That includes every access to the TLS block, the TLS array and the TEB,
and every read of a loader-written _tls_index. Ported from ../fast-runtime/fast.py. See README.md.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
API_VERSION = "1.0"
_V3_VERSIONS = {"1.0"}

# Sources that decide which guest accesses are allowed. A new guard there would not reach the inline path by itself.
REVIEWED = {
    "registry-v3/registry_v3.py": "c567833d038d08a1737b83e3353df18cc848c3dbbb1bd6a1b8ca967938ae1d3e",
    "registry-v2/registry_v2.py": "3ed7ff7c08fb749fb6e6dfc77dc70079dda3ba443aeab468c77ca08e1face522",
    "unwind-trap/unwind_trap.py": "c2ca76c11291b12908dffd581c0f3be49d1ac8640c62f7c789bee9619d4bbdf7",
    "frame-stack/frame_stack.py": "48f414c37c0a55bab9e69fb7fbd59583a4cc0bfd5910b05e967460021b4e14f9",
    "isa-extended/isa_extended.py": "9a6f14e51409d57549c9b3dc44d51f571b9fa9b1b2bef7d0e1845212e7ca2c1f",
    "isa-coverage/isa_extra.py": "c4457decbbccdeb4d1c4dce3d6489851262214fe58804a4e54e0e4975e9ba62b",
    "tls-runtime/tls_runtime.py": "2acc4c3b881da52ae58f1c452171df9e52ac5fba77648322acf1728afb41f439",
    "win32-imports/win32_imports.py": "6be4374508fc8b19700d0020634d579b542fc837c595f1cc6615631f0b14d231",
    "wide-entry/wide_entry.py": "bcfc30952d5829e6ed9b446d4b19afd5f42d6f7433155dbb710d73cd5f73a280",
    "heap/heap.py": "ca7302cfb42f9d63a3ca9ad8642edfd4e3f5f286659018c35e6daeb58048da98",
    "imports/imports.py": "6a30c2fc2ffc31a083bfff0b5ee74e94ae673aaed9a83027517a490bbc1d4a3c",
    "modules/modules.py": "b8101e7c712a6d28df7368de78d0207a0e896a18304a68b5393acbd27135260d",
    "atomics/atomics.py": "96813a9aa632ba207e596683df6307bee01678bb6ea58f3901cdc15b8ce35116",
    "vector-extra/vector_extra.py": "c43345aeba89543da78838e043dd35beed6691059ae85ba1f0b18538a646228c",
    "combined/combine.py": "5750a35e938076b383c5f6f58601ce94efcab685121e098130e47919f7c52b5c",
    "integrated/translate.py": "697275857a011b28a1fbeae2ffb060c2d593b41013d0eb9a6155b45c47a764b3",
    "mutable-view/mutable_view.py": "9f3276872513bd3f493c7b6c9e00cfbbaf344c7e1be21081e1fc2c3ddeccbdb4",
}


def _private_v3():
    spec = importlib.util.spec_from_file_location("_v3_fast_registry_v3", ROOT / "registry-v3" / "registry_v3.py")
    mod = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if mod.API_VERSION not in _V3_VERSIONS:
        raise RuntimeError(f"registry-v3 API {mod.API_VERSION} has not been reviewed for v3-fast/")
    return mod


v3 = _private_v3()                                          # our own copy, without ISA layers
md, PEImage, LinkError, LiftError = v3.md, v3.PEImage, v3.LinkError, v3.LiftError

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
    return NULL;                                            /* TLS window and TEB, page borders, everything invalid */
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
        const uint64_t va = s->va_start + at, i = va - X64_IMAGE_BASE, lo = i % 4096, n = end - at < 4096 - lo ? end - at : 4096 - lo;
        X64Page *p = i / 4096 < X64_IMAGE_PAGES ? &inst->view[i / 4096] : NULL;
        uint64_t have = filled > at ? (filled - at < n ? filled - at : n) : 0;
        /* the loader wrote 0 to _tls_index but the file has another value: from there on the runtime reads. Own pages already have the 0. */
        if (!writable && k_tls_index_masked && k_tls_index_va < va + have && va < k_tls_index_va + 4) have = k_tls_index_va > va ? k_tls_index_va - va : 0;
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

_LOAD16 = "X64V_INLINE float32x4_t x64v_load_f32x4(const X64State *st, uint64_t a) {\n"
_STORE16 = "X64V_INLINE void x64v_store_f32x4(X64State *st, uint64_t a, float32x4_t v) {\n"
_PAGE = "X64_INLINE uint8_t *x64_mut_ensure_page("
_PAGE_DONE = "    inst->mut_bytes_allocated += X64_MUT_PAGE_SIZE;\n"
_HEAP_DROP = "static void heap_drop(X64MutInstance *inst) {\n"
_LEAVE = "static void x64_leave("
_LEAVE_LOOP = """    for (uint32_t i = X64_ENTRY_OFF + 0x48; i < X64_STACK_SIZE; i++)
        if (mem[i] != 0xC3 && (i < X64_BUFFER_OFF || i >= X64_BUFFER_OFF + call->buffer_size))
            x64_trap_msg("write outside the caller's buffer");
"""
_HEADER_PATCHES = (                     # 16 bytes at once; if they are not in one place the halves are tried as before, in the same order
    (_LOAD16, _LOAD16 + "    const uint8_t *p = x64f_at(st, a, 16, 0);\n"
     "    if (__builtin_expect(p != NULL, 1)) return vreinterpretq_f32_u8(vld1q_u8(p));\n"),
    (_STORE16, _STORE16 + "    uint8_t *p = x64f_at(st, a, 16, 1);\n"
     "    if (__builtin_expect(p != NULL, 1)) { vst1q_u8(p, vreinterpretq_u8_f32(v)); return; }\n"),
)
_RUNTIME_PATCHES = (
    (_PAGE_DONE + "    return pg;\n", _PAGE_DONE +          # the file's bytes are out of date from here on
     "    if (inst->view) x64f_part(inst, s, (uint32_t)(2 * slice_idx + 3), page_idx, pg, 1);\n    return pg;\n"),
    ("    return inst->heap = h;\n", "    inst->heap_mem = h->mem; inst->heap_shadow = h->shadow;\n    return inst->heap = h;\n"),
    (_HEAP_DROP, _HEAP_DROP +                               # at reset and free
     "    free(inst->view);\n    inst->view = NULL; inst->heap_mem = NULL; inst->heap_shadow = NULL;\n"),
    (_LEAVE_LOOP, """    /* the same bytes must still be 0xC3, compared in blocks */
    _Static_assert(X64_ENTRY_OFF + 0x48 < X64_BUFFER_OFF && X64_BUFFER_OFF + INTEGRATED_BUFFER_SIZE <= X64_STACK_SIZE, "layout");
    if (!x64f_filled(mem + X64_ENTRY_OFF + 0x48, X64_BUFFER_OFF - X64_ENTRY_OFF - 0x48)
        || !x64f_filled(mem + X64_BUFFER_OFF + call->buffer_size, X64_STACK_SIZE - X64_BUFFER_OFF - call->buffer_size))
        x64_trap_msg("write outside the caller's buffer");
"""),
    (_LEAVE, "static int x64f_filled(const uint8_t *p, size_t n) { return n == 0 || (p[0] == 0xC3 && memcmp(p, p + 1, n - 1) == 0); }\n" + _LEAVE),
)


def changed_sources():
    """Reviewed files that are different now."""
    return [f for f, sha in REVIEWED.items() if hashlib.sha256((ROOT / f).read_bytes()).hexdigest() != sha]


def _refuse(options) -> None:
    """fast=True only with what was reviewed for it: strict or dynamic calls, optimized code, TLS on, and none of the waivers."""
    fixed = {**v3.Options()._asdict(), "optimize": True, "enable_tls": True, "allow_callbacks_deferred": False}
    wrong = sorted(k for k, default in fixed.items() if bool(options.get(k, default)) != default)
    if "backend" in options:
        wrong.append("backend")
    if v3.ISA_LAYERS or tuple(v3.options()) != tuple(v3.Options()):
        wrong.append("a changed registry-v3 instance")
    if wrong:
        raise ValueError(f"fast=True cannot be combined with {', '.join(wrong)}; use fast=False")
    changed = changed_sources()
    if changed:
        raise RuntimeError(f"changed since they were reviewed for v3-fast/: {', '.join(changed)}")


class Program(v3.Program):
    """registry_v3.Program, with inline checks if fast=True. Objects made with and without them do not link with each other."""

    def __init__(self, source, *, fast: bool = False, **options) -> None:
        if type(fast) is not bool:
            raise TypeError("fast must be True or False")
        if fast:
            _refuse(options)
        self.fast = fast
        super().__init__(source, **options)

    def _header(self) -> str:
        text = super()._header()
        if not self.fast:
            return text
        text = md._swap(text, "\n} X64MutInstance;", _FIELDS)
        declarations = _DECLARATIONS % (self.image.image_base, (self.image.image_size + 4095) // 4096)
        text = md._swap(text, "\n#ifndef X64M_RUNTIME\n", declarations + "\n#ifndef X64M_RUNTIME\n")
        text = md._swap(text, md._UNIT_MEMORY[md._UNIT_MEMORY.index("/* The guest stack inline"):], _UNIT)
        for old, new in _HEADER_PATCHES:
            text = md._swap(text, old, new)
        old, self.tag = self.tag, hashlib.sha256(f"v3_fast {API_VERSION}\n{text}{_RUNTIME}{_RUNTIME_PATCHES}{_SLOW}".encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        text = super().runtime_source()                     # refuses skipped TLS callbacks
        if not self.fast:
            return text
        for guard in ("return x64tls_load(inst, addr, n);", "{ x64tls_store(inst, addr, v, n); return; }", "static const int k_tls_index_masked = "):
            md._swap(text, guard, guard)                    # the slow path must have them, each once
        text = md._swap(text, _PAGE, _RUNTIME + "\n" + _PAGE)
        for old, new in _RUNTIME_PATCHES:
            text = md._swap(text, old, new)
        return text + _SLOW

    def link(self, objects, output, **options):
        m = super().link(objects, output, **options)
        if self.fast:
            m["v3_fast"] = {"api_version": API_VERSION}
            out = pathlib.Path(output).resolve()
            out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m
