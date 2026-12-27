#!/usr/bin/env python3
"""Isolated per-instance mutable (.data/.bss) + read-only (.rdata) adapter
built on top of unmodified static-recomp/linked/.

Imports `static-recomp/linked/` read-only without modifying any sibling directory.
Design:
  - Accepts validated RIP-relative references to:
      * Immutable read-only sections (.rdata, initialized, read-only, non-exec,
        non-discardable, minus loader-patched slots) — served directly from a
        caller-provided SHA-256-verified read-only PE backing view (zero embedded
        payload bytes!).
      * Mutable data sections (.data initialized RW, .bss uninitialized RW,
        non-exec, non-discardable, minus loader-patched slots and rejecting
        base-relocated pointer slots) — allocated per `X64MutInstance` with
        exact initial bytes from the validated PE view and zero-filled tails/.bss.
  - Rejects:
      * Loader-managed data (IAT, DIR_IMPORT, DIR_DELAY, DIR_LOADCFG slots)
      * Base-relocated slots inside mutable sections (loader_reloc)
      * Imports / external calls / indirect calls or jumps
      * RWX or discardable sections
      * Direct writes into immutable (.rdata) sections (data_write)
      * Unsupported instructions (SSE/AVX, x87, atomics, etc.)
  - Zero global or TLS mutable state: every `X64MutInstance` carries its own
    64 KiB guest stack, its own mutable slice buffers, and its own validated
    PE view pointer threaded directly through calls, tail calls, and recursion.

CLI:
    python3 mutable_view.py --input <x.dll> --output <out.c> [--exports a,b] [--prefix mv_] [--baseline]
    python3 mutable_view.py --input <x.dll> --check START-END
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
LINKED_DIR = HERE.parent / "linked"
if str(LINKED_DIR) not in sys.path:
    sys.path.insert(0, str(LINKED_DIR))

import lift_linked as linked  # noqa: E402
from pe_image import (  # noqa: E402
    PEError,
    PEImage,
    SCN_DISCARDABLE,
    SCN_EXECUTE,
    SCN_INITIALIZED,
    SCN_READ,
    SCN_WRITE,
    Section,
)

SCN_UNINITIALIZED = 0x00000080
MAX_MUTABLE_BYTES = 16 << 20           # 16 MiB per-instance allocated data-page budget (DO NOT RAISE)
MAX_MUTABLE_VIRTUAL_BYTES = 512 << 20  # 512 MiB bounded sparse virtual address span
SPARSE_PAGE_SIZE = 4096                # 4 KiB lazy pages
MUTABLE_API_VERSION = "1.1"

cs = linked.cs
pilot = linked.pilot


def is_mutable_data_section(sect: Section) -> bool:
    """True for writable, readable, non-exec, non-discardable .data/.bss sections."""
    rw_ok = (sect.flags & (SCN_READ | SCN_WRITE)) == (SCN_READ | SCN_WRITE)
    kind_ok = bool(sect.flags & (SCN_INITIALIZED | SCN_UNINITIALIZED))
    bad_flags = bool(sect.flags & (SCN_EXECUTE | SCN_DISCARDABLE))
    return rw_ok and kind_ok and not bad_flags


def mutable_regions(img: PEImage, sect: Section) -> List[Tuple[int, int]]:
    """[start, end) RVA slices of a mutable section minus loader-patched slots."""
    out: List[Tuple[int, int]] = []
    pos = sect.rva
    for a, b in img.protected:
        if b <= pos or a >= sect.end:
            continue
        if a > pos:
            out.append((pos, a))
        pos = max(pos, b)
    if pos < sect.end:
        out.append((pos, sect.end))
    return out


def _carve_reloc_holes(img: PEImage, slices: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Exclude 8-byte base-relocation pointer slots so un-relocated loader pointers are inaccessible."""
    # Group overlapping reloc slots [r, r+8) in sorted order.
    holes: List[Tuple[int, int]] = []
    for r in img.base_relocs:
        if holes and r <= holes[-1][1]:
            holes[-1] = (holes[-1][0], max(holes[-1][1], r + 8))
        else:
            holes.append((r, r + 8))
    out: List[Tuple[int, int]] = []
    for s_a, s_b in slices:
        pos = s_a
        for h_a, h_b in holes:
            if h_b <= pos or h_a >= s_b:
                continue
            if h_a > pos:
                out.append((pos, h_a))
            pos = max(pos, h_b)
        if pos < s_b:
            out.append((pos, s_b))
    return out


@dataclasses.dataclass(frozen=True)
class SliceDesc:
    section_name: str
    rva: int
    vsize: int
    raw_off: int
    raw_size: int
    writable: bool


def _build_slice_descs(
    img: PEImage,
    regions: Sequence[Tuple[int, int]],
    *,
    writable: bool,
) -> List[SliceDesc]:
    out: List[SliceDesc] = []
    for a, b in regions:
        sect = img.section_at(a)
        if sect is None or b > sect.end:
            raise linked.LinkedLiftError([
                linked.Issue("bad_region", a, f"region 0x{a:x}-0x{b:x} is not inside one section")
            ])
        if writable and not is_mutable_data_section(sect):
            raise linked.LinkedLiftError([
                linked.Issue("bad_region", a, f"region 0x{a:x} in '{sect.name}' is not a mutable data section")
            ])
        if not writable and not sect.is_immutable:
            raise linked.LinkedLiftError([
                linked.Issue("bad_region", a, f"region 0x{a:x} in '{sect.name}' is not an immutable section")
            ])
        vsize = b - a
        rel_off = a - sect.rva
        if rel_off < sect.raw_size:
            raw_off = sect.raw_off + rel_off
            raw_size = min(vsize, sect.raw_size - rel_off)
            if raw_off + raw_size > len(img.data):
                raise linked.LinkedLiftError([
                    linked.Issue("bad_region", a, f"slice raw range 0x{raw_off:x}+0x{raw_size:x} exceeds file size")
                ])
        else:
            raw_off = 0
            raw_size = 0
        out.append(SliceDesc(sect.name, a, vsize, raw_off, raw_size, writable))
    return out


class MutableAnalyzer(linked.Analyzer):
    """Subclass of linked.Analyzer permitting validated .data/.bss reads & writes."""

    def _data_problem(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
        sect = self.image.section_at(rva) if rva >= 0 else None
        if sect is None:
            return "unknown_data", f"0x{rva & ((1 << 64) - 1):x} is not inside a section"
        if sect.is_code:
            return "code_address", f"0x{rva:x} is in executable section {sect.name}"
        if sect.is_immutable:
            if not any(a <= rva and rva + size <= b for a, b in self.image.immutable_regions(sect)):
                return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
            return None
        if is_mutable_data_section(sect):
            if any(a <= rva and rva + size <= b for a, b in self.image.protected) or any(
                not (rva + size <= a or rva >= b) for a, b in self.image.protected
            ):
                return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
            if self.image.has_base_reloc(rva, rva + size):
                return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
            if not any(a <= rva and rva + size <= b for a, b in mutable_regions(self.image, sect)):
                return "loader_data", f"0x{rva:x} crosses section end or loader-patched slot in {sect.name}"
            return None
        return "unsupported_section", f"0x{rva:x} is in unsupported section {sect.name} (flags=0x{sect.flags:08x})"

    def _check_operands(self, fn: linked.Function, rva: int, insn) -> None:
        img, m = self.image, insn.mnemonic

        def bad(code: str, detail: str) -> None:
            fn.issues.append(linked.Issue(code, rva, f"{m} {insn.op_str}: {detail}"))

        if linked._is_nop(insn):
            return
        if m not in pilot.SUPPORTED_MNEMONICS or insn.prefix[0] in (0xF0, 0xF2, 0xF3):
            bad("unsupported", "instruction is outside the integer subset")
            return
        if img.has_base_reloc(rva, rva + insn.size):
            bad("absolute_address", "instruction holds a load-address-dependent value")
        for i, op in enumerate(insn.operands):
            if op.type != cs.X86_OP_MEM:
                continue
            mem = op.mem
            if insn.prefix[3] == 0x67 and not (m == "lea" and insn.operands[0].size <= 4):
                bad("unsupported", "32-bit address size")
            if mem.segment:
                bad("unsupported", "segment override")
            if not mem.base and not mem.index and m != "lea":
                bad("absolute_address", "absolute memory operand")
            if m == "pop":
                bad("unsupported", "pop to memory")
            if not mem.base or insn.reg_name(mem.base) != "rip":
                continue
            if m in ("call", "jmp"):
                continue  # reported as indirect_branch
            target = rva + insn.size + mem.disp
            size = 1 if m == "lea" else op.size
            writes = i == 0 and m not in linked._READ_ONLY_OP0 and not (m == "imul" and len(insn.operands) == 1)
            why = self._data_problem(target, size)
            if why:
                bad(*why)
                continue
            sect = img.section_at(target)
            if writes and m != "lea" and sect is not None and sect.is_immutable:
                bad("data_write", f"write to read-only data at 0x{target:x}")
            else:
                fn.data.add(target)


def _runtime_head(
    *,
    prefix: str,
    pe_size: int,
    pe_sha256: bytes,
    image_base: int,
    image_size: int,
    ro_slices: Sequence[SliceDesc],
    mut_slices: Sequence[SliceDesc],
) -> str:
    sha_bytes = ", ".join(f"0x{b:02x}" for b in pe_sha256)
    ro_rows = "\n".join(
        f"    {{ 0x{image_base + s.rva:x}ULL, 0x{s.vsize:x}ULL, 0x{s.raw_off:x}ULL, 0x{s.raw_size:x}ULL }},"
        for s in ro_slices
    ) or "    { 0ULL, 0ULL, 0ULL, 0ULL },"
    mut_rows = "\n".join(
        f"    {{ 0x{image_base + s.rva:x}ULL, 0x{s.vsize:x}ULL, 0x{s.raw_off:x}ULL, 0x{s.raw_size:x}ULL }},"
        for s in mut_slices
    ) or "    { 0ULL, 0ULL, 0ULL, 0ULL },"

    return f"""/* Auto-generated by static-recomp/mutable-view/mutable_view.py — DO NOT EDIT */
/* Isolated per-instance .data/.bss + validated read-only .rdata PE view. */
#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define X64_STACK_BASE 0x{linked.STACK_BASE:x}ULL
#define X64_STACK_SIZE 0x{linked.STACK_SIZE:x}ULL
#define X64_MUT_PAGE_SIZE {SPARSE_PAGE_SIZE}U
#define X64_MAX_MUTABLE_BYTES {MAX_MUTABLE_BYTES}U
#define X64_INLINE __attribute__((unused, always_inline)) static inline

typedef struct X64Slice {{
    uint64_t va_start;
    uint64_t vsize;
    uint64_t raw_off;
    uint64_t raw_size;
}} X64Slice;

typedef struct X64MutSliceState {{
    uint8_t **pages;
    size_t npages;
}} X64MutSliceState;

typedef struct X64DirtyEntry {{
    uint32_t slice_idx;
    uint32_t page_idx;
}} X64DirtyEntry;

struct X64MutInstance;

typedef struct X64State {{
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint8_t  cf, pf, af, zf, sf, of;
    uint64_t fa, fb;
    uint8_t *mem;
    struct X64MutInstance *inst;
}} X64State;

#ifndef X64_MUT_INSTANCE_DEFINED
#define X64_MUT_INSTANCE_DEFINED
typedef struct X64MutInstance {{
    X64State ctx;
    uint8_t *stack;
    X64MutSliceState *mut_slices;
    size_t mut_count;
    X64DirtyEntry *dirty;
    size_t dirty_count;
    size_t dirty_cap;
    size_t mut_bytes_allocated;
    const uint8_t *ro_bytes;
    size_t ro_size;
    int ro_mapped;
    int alive;
}} X64MutInstance;
_Static_assert(sizeof(X64MutInstance) <= 320, "opaque X64MutInstance header size exceeded");
#endif

static const size_t k_expected_pe_size = {pe_size}U;
static const uint64_t k_expected_image_base = 0x{image_base:x}ULL;
static const uint64_t k_expected_image_size = 0x{image_size:x}ULL;
static const uint8_t k_expected_pe_sha256[32] = {{ {sha_bytes} }};
static const size_t k_ro_slice_count = {len(ro_slices)}U;
static const X64Slice k_ro_slices[{max(len(ro_slices), 1)}] = {{
{ro_rows}
}};
static const size_t k_mut_slice_count = {len(mut_slices)}U;
static const X64Slice k_mut_slices[{max(len(mut_slices), 1)}] = {{
{mut_rows}
}};

__attribute__((noreturn, cold, noinline, unused)) static void x64_trap_msg(const char *reason) {{
    fprintf(stderr, "x64 mutable-view runtime trap: %s\\n", reason);
    abort();
}}
#define x64_trap(st, reason) x64_trap_msg(reason)

static void _mv_err(char *errbuf, size_t errcap, const char *msg) {{
    if (errbuf && errcap > 0) snprintf(errbuf, errcap, "%s", msg);
}}

static int _mv_verify_pe(const uint8_t *bytes, size_t size, char *errbuf, size_t errcap) {{
    if (bytes == NULL || size == 0) {{
        _mv_err(errbuf, errcap, "PE backing bytes are NULL or empty");
        return -1;
    }}
    if (size != k_expected_pe_size) {{
        _mv_err(errbuf, errcap, "PE backing size mismatch");
        return -2;
    }}
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes, (CC_LONG)size, digest);
    if (memcmp(digest, k_expected_pe_sha256, 32) != 0) {{
        _mv_err(errbuf, errcap, "PE backing SHA-256 mismatch (wrong or modified input)");
        return -3;
    }}
    for (size_t i = 0; i < k_ro_slice_count; i++) {{
        const X64Slice *s = &k_ro_slices[i];
        if (s->raw_size > s->vsize || s->raw_off > (uint64_t)size ||
            s->raw_size > (uint64_t)size - s->raw_off) {{
            _mv_err(errbuf, errcap, "immutable slice raw bounds exceed PE backing size");
            return -4;
        }}
    }}
    for (size_t i = 0; i < k_mut_slice_count; i++) {{
        const X64Slice *s = &k_mut_slices[i];
        if (s->raw_size > s->vsize || s->raw_off > (uint64_t)size ||
            s->raw_size > (uint64_t)size - s->raw_off) {{
            _mv_err(errbuf, errcap, "mutable slice raw bounds exceed PE backing size");
            return -4;
        }}
    }}
    (void)k_expected_image_base;
    (void)k_expected_image_size;
    return 0;
}}

int {prefix}instance_reset(X64MutInstance *inst) {{
    if (inst == NULL || !inst->alive || inst->ro_bytes == NULL) return -1;
    memset(&inst->ctx, 0, sizeof(inst->ctx));
    memset(inst->stack, 0, X64_STACK_SIZE);
    /* O(allocated pages): free only dirty lazy pages; zero full-size memset. */
    for (size_t d = 0; d < inst->dirty_count; d++) {{
        X64DirtyEntry e = inst->dirty[d];
        free(inst->mut_slices[e.slice_idx].pages[e.page_idx]);
        inst->mut_slices[e.slice_idx].pages[e.page_idx] = NULL;
    }}
    inst->dirty_count = 0;
    inst->mut_bytes_allocated = 0;
    return 0;
}}

size_t {prefix}instance_allocated_bytes(const X64MutInstance *inst) {{
    return (inst && inst->alive) ? inst->mut_bytes_allocated : 0;
}}

size_t {prefix}instance_allocated_pages(const X64MutInstance *inst) {{
    return (inst && inst->alive) ? inst->dirty_count : 0;
}}

size_t {prefix}instance_virtual_bytes(const X64MutInstance *inst) {{
    if (!inst || !inst->alive) return 0;
    size_t total = 0;
    for (size_t i = 0; i < k_mut_slice_count; i++) total += (size_t)k_mut_slices[i].vsize;
    return total;
}}

static int _mv_alloc_instance(X64MutInstance *inst, const uint8_t *bytes, size_t size, int mapped,
                              char *errbuf, size_t errcap) {{
    uint8_t *stack = (uint8_t *)aligned_alloc(16, X64_STACK_SIZE);
    if (!stack) {{
        _mv_err(errbuf, errcap, "guest stack allocation failed");
        return -5;
    }}
    X64MutSliceState *slices = NULL;
    if (k_mut_slice_count > 0) {{
        slices = (X64MutSliceState *)calloc(k_mut_slice_count, sizeof(X64MutSliceState));
        if (!slices) {{
            free(stack);
            _mv_err(errbuf, errcap, "mutable slice table allocation failed");
            return -5;
        }}
        for (size_t i = 0; i < k_mut_slice_count; i++) {{
            uint64_t vsz = k_mut_slices[i].vsize;
            size_t np = (size_t)((vsz + X64_MUT_PAGE_SIZE - 1ULL) / X64_MUT_PAGE_SIZE);
            slices[i].npages = np;
            if (np > 0) {{
                slices[i].pages = (uint8_t **)calloc(np, sizeof(uint8_t *));
                if (!slices[i].pages) {{
                    for (size_t j = 0; j < i; j++) free(slices[j].pages);
                    free(slices);
                    free(stack);
                    _mv_err(errbuf, errcap, "sparse page directory allocation failed");
                    return -5;
                }}
            }}
        }}
    }}
    inst->stack = stack;
    inst->mut_slices = slices;
    inst->mut_count = k_mut_slice_count;
    inst->dirty = NULL;
    inst->dirty_count = 0;
    inst->dirty_cap = 0;
    inst->mut_bytes_allocated = 0;
    inst->ro_bytes = bytes;
    inst->ro_size = size;
    inst->ro_mapped = mapped;
    inst->alive = 1;
    memset(&inst->ctx, 0, sizeof(inst->ctx));
    memset(inst->stack, 0, X64_STACK_SIZE);
    return 0;
}}

int {prefix}instance_init(X64MutInstance *inst, const uint8_t *pe_bytes, size_t pe_size,
                          char *errbuf, size_t errcap) {{
    if (inst == NULL) {{
        _mv_err(errbuf, errcap, "instance pointer is NULL");
        return -1;
    }}
    memset(inst, 0, sizeof(*inst));
    int rc = _mv_verify_pe(pe_bytes, pe_size, errbuf, errcap);
    if (rc != 0) return rc;
    return _mv_alloc_instance(inst, pe_bytes, pe_size, 0, errbuf, errcap);
}}

int {prefix}instance_init_file(X64MutInstance *inst, const char *path,
                               char *errbuf, size_t errcap) {{
    if (inst == NULL || path == NULL) {{
        _mv_err(errbuf, errcap, "instance or path is NULL");
        return -1;
    }}
    memset(inst, 0, sizeof(*inst));
    int fd = open(path, O_RDONLY);
    if (fd < 0) {{
        _mv_err(errbuf, errcap, "failed to open PE file");
        return -1;
    }}
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {{
        close(fd);
        _mv_err(errbuf, errcap, "failed to stat PE file or empty");
        return -1;
    }}
    size_t fsize = (size_t)st.st_size;
    if (fsize != k_expected_pe_size) {{
        close(fd);
        _mv_err(errbuf, errcap, "PE file size mismatch");
        return -2;
    }}
    void *p = mmap(NULL, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {{
        _mv_err(errbuf, errcap, "mmap(PROT_READ) failed");
        return -1;
    }}
    int rc = _mv_verify_pe((const uint8_t *)p, fsize, errbuf, errcap);
    if (rc != 0) {{
        munmap(p, fsize);
        return rc;
    }}
    rc = _mv_alloc_instance(inst, (const uint8_t *)p, fsize, 1, errbuf, errcap);
    if (rc != 0) {{
        munmap(p, fsize);
        memset(inst, 0, sizeof(*inst));
        return rc;
    }}
    return 0;
}}

void {prefix}instance_free(X64MutInstance *inst) {{
    if (inst == NULL) return;
    if (inst->mut_slices) {{
        for (size_t d = 0; d < inst->dirty_count; d++) {{
            X64DirtyEntry e = inst->dirty[d];
            free(inst->mut_slices[e.slice_idx].pages[e.page_idx]);
        }}
        for (size_t i = 0; i < inst->mut_count; i++) {{
            free(inst->mut_slices[i].pages);
        }}
        free(inst->mut_slices);
    }}
    free(inst->dirty);
    free(inst->stack);
    if (inst->ro_mapped && inst->ro_bytes && inst->ro_size > 0) {{
        munmap((void *)inst->ro_bytes, inst->ro_size);
    }}
    memset(inst, 0, sizeof(*inst));
}}
"""


_RUNTIME_MEM = r"""
X64_INLINE uint8_t *x64_mut_ensure_page(X64MutInstance *inst, size_t slice_idx, size_t page_idx) {
    X64MutSliceState *ms = &inst->mut_slices[slice_idx];
    uint8_t *pg = ms->pages[page_idx];
    if (pg != NULL) return pg;
    if (inst->mut_bytes_allocated > X64_MAX_MUTABLE_BYTES ||
        X64_MUT_PAGE_SIZE > X64_MAX_MUTABLE_BYTES - inst->mut_bytes_allocated) {
        x64_trap_msg("mutable data-page budget exceeded (16 MiB limit)");
    }
    pg = (uint8_t *)calloc(1, X64_MUT_PAGE_SIZE);
    if (pg == NULL) x64_trap_msg("mutable lazy page allocation failed");
    const X64Slice *s = &k_mut_slices[slice_idx];
    uint64_t page_start = (uint64_t)page_idx * X64_MUT_PAGE_SIZE;
    if (page_start < s->raw_size) {
        uint64_t copy_len = s->raw_size - page_start;
        if (copy_len > X64_MUT_PAGE_SIZE) copy_len = X64_MUT_PAGE_SIZE;
        if (s->raw_off + page_start + copy_len > (uint64_t)inst->ro_size) {
            free(pg);
            x64_trap_msg("mutable prefix read out of bounds");
        }
        memcpy(pg, inst->ro_bytes + s->raw_off + page_start, (size_t)copy_len);
    }
    if (inst->dirty_count == inst->dirty_cap) {
        size_t new_cap = inst->dirty_cap ? inst->dirty_cap * 2 : 64;
        X64DirtyEntry *nd = (X64DirtyEntry *)realloc(inst->dirty, new_cap * sizeof(X64DirtyEntry));
        if (nd == NULL) {
            free(pg);
            x64_trap_msg("dirty page list allocation failed");
        }
        inst->dirty = nd;
        inst->dirty_cap = new_cap;
    }
    ms->pages[page_idx] = pg;
    inst->dirty[inst->dirty_count++] = (X64DirtyEntry){ (uint32_t)slice_idx, (uint32_t)page_idx };
    inst->mut_bytes_allocated += X64_MUT_PAGE_SIZE;
    return pg;
}

X64_INLINE uint64_t x64_load_n(const X64State *st, uint64_t addr, uint64_t n) {
    uint64_t v = 0, o = addr - X64_STACK_BASE;
    if (o <= X64_STACK_SIZE - n) { memcpy(&v, st->mem + o, (size_t)n); return v; }
    const X64MutInstance *inst = st->inst;
    if (inst == NULL || !inst->alive) x64_trap(st, "instance is NULL or freed");
    /* 1. Per-instance sparse mutable .data / .bss slices (reads NEVER allocate pages) */
    for (size_t i = 0; i < k_mut_slice_count; i++) {
        const X64Slice *s = &k_mut_slices[i];
        o = addr - s->va_start;
        if (n <= s->vsize && o <= s->vsize - n) {
            uint8_t *dst = (uint8_t *)&v;
            uint64_t rem = n, cur = o;
            while (rem > 0) {
                size_t p_idx = (size_t)(cur / X64_MUT_PAGE_SIZE);
                size_t p_off = (size_t)(cur % X64_MUT_PAGE_SIZE);
                size_t chunk = X64_MUT_PAGE_SIZE - p_off;
                if (chunk > rem) chunk = (size_t)rem;
                const uint8_t *pg = inst->mut_slices[i].pages[p_idx];
                if (pg != NULL) {
                    memcpy(dst, pg + p_off, chunk);
                } else if (cur < s->raw_size) {
                    uint64_t avail = s->raw_size - cur;
                    size_t take = (chunk < avail) ? chunk : (size_t)avail;
                    if (s->raw_off + cur + take > (uint64_t)inst->ro_size)
                        x64_trap(st, "mutable prefix read out of bounds");
                    memcpy(dst, inst->ro_bytes + s->raw_off + cur, take);
                    /* remaining bytes past raw_size remain 0 */
                }
                dst += chunk;
                cur += chunk;
                rem -= chunk;
            }
            return v;
        }
    }
    /* 2. Validated read-only .rdata slices */
    if (inst->ro_bytes == NULL) x64_trap(st, "read-only PE backing view missing");
    for (size_t i = 0; i < k_ro_slice_count; i++) {
        const X64Slice *s = &k_ro_slices[i];
        o = addr - s->va_start;
        if (n <= s->vsize && o <= s->vsize - n) {
            uint8_t *dst = (uint8_t *)&v;
            if (o < s->raw_size) {
                uint64_t avail = s->raw_size - o;
                uint64_t take = (n < avail) ? n : avail;
                if (s->raw_off + o + take > (uint64_t)inst->ro_size)
                    x64_trap(st, "read-only backing read out of bounds");
                memcpy(dst, inst->ro_bytes + s->raw_off + o, (size_t)take);
            }
            return v;
        }
    }
    x64_trap(st, "load outside guest stack, mutable data, and immutable data");
}

X64_INLINE void x64_store_n(X64State *st, uint64_t addr, uint64_t v, uint64_t n) {
    uint64_t o = addr - X64_STACK_BASE;
    if (o <= X64_STACK_SIZE - n) { memcpy(st->mem + o, &v, (size_t)n); return; }
    X64MutInstance *inst = st->inst;
    if (inst == NULL || !inst->alive) x64_trap(st, "instance is NULL or freed");
    /* 1. Per-instance sparse mutable .data / .bss slices (lazy page allocation on write) */
    for (size_t i = 0; i < k_mut_slice_count; i++) {
        const X64Slice *s = &k_mut_slices[i];
        o = addr - s->va_start;
        if (n <= s->vsize && o <= s->vsize - n) {
            const uint8_t *src = (const uint8_t *)&v;
            uint64_t rem = n, cur = o;
            while (rem > 0) {
                size_t p_idx = (size_t)(cur / X64_MUT_PAGE_SIZE);
                size_t p_off = (size_t)(cur % X64_MUT_PAGE_SIZE);
                size_t chunk = X64_MUT_PAGE_SIZE - p_off;
                if (chunk > rem) chunk = (size_t)rem;
                uint8_t *pg = x64_mut_ensure_page(inst, i, p_idx);
                memcpy(pg + p_off, src, chunk);
                src += chunk;
                cur += chunk;
                rem -= chunk;
            }
            return;
        }
    }
    /* 2. Explicitly detect and reject writes targeting immutable .rdata slices */
    for (size_t i = 0; i < k_ro_slice_count; i++) {
        const X64Slice *s = &k_ro_slices[i];
        o = addr - s->va_start;
        if (o < s->vsize) {
            x64_trap(st, "attempted store to immutable read-only section");
        }
    }
    x64_trap(st, "store outside guest stack and mutable data");
}

X64_INLINE uint64_t x64_sload_n(const X64State *st, uint64_t addr, uint64_t n) {
    uint64_t v = 0;
    memcpy(&v, st->mem + (addr - X64_STACK_BASE), (size_t)n);
    return v;
}
X64_INLINE void x64_sstore_n(X64State *st, uint64_t addr, uint64_t v, uint64_t n) {
    memcpy(st->mem + (addr - X64_STACK_BASE), &v, (size_t)n);
}
#define X64_ACCESS(B) \
    X64_INLINE uint64_t x64_load##B(const X64State *st, uint64_t a) { return x64_load_n(st, a, B / 8); } \
    X64_INLINE uint64_t x64_sload##B(const X64State *st, uint64_t a) { return x64_sload_n(st, a, B / 8); } \
    X64_INLINE void x64_store##B(X64State *st, uint64_t a, uint64_t v) { x64_store_n(st, a, v, B / 8); } \
    X64_INLINE void x64_sstore##B(X64State *st, uint64_t a, uint64_t v) { x64_sstore_n(st, a, v, B / 8); }
X64_ACCESS(8) X64_ACCESS(16) X64_ACCESS(32) X64_ACCESS(64)
X64_INLINE void x64_push64(X64State *st, uint64_t v) { st->rsp -= 8; x64_store64(st, st->rsp, v); }
X64_INLINE uint64_t x64_pop64(X64State *st) { uint64_t v = x64_load64(st, st->rsp); st->rsp += 8; return v; }
X64_INLINE void x64_spush64(X64State *st, uint64_t v) { st->rsp -= 8; x64_sstore64(st, st->rsp, v); }
X64_INLINE uint64_t x64_spop64(X64State *st) { uint64_t v = x64_sload64(st, st->rsp); st->rsp += 8; return v; }
"""

_WRAPPER_MUT = r"""
uint64_t %(name)s(X64MutInstance *inst, %(params)s) {
    if (inst == NULL || !inst->alive || inst->stack == NULL) {
        x64_trap_msg("wrapper called with NULL or freed instance");
    }
    X64State *ctx = &inst->ctx;
    uint8_t *mem = inst->stack;
%(clear)s    const uint64_t rsp = X64_STACK_BASE + X64_STACK_SIZE - 0x108ULL;
    uint8_t *frame = mem + (X64_STACK_SIZE - 0x108ULL);
    const uint64_t frame_init[] = {X64_HOST_RA, 0, 0, 0, 0, a4, a5, a6, a7};
    memcpy(frame, frame_init, sizeof(frame_init));
#ifdef X64_CHECK_ABI
    x64_abi_prepare(ctx, frame);
#endif
    ctx->rcx = a0; ctx->rdx = a1; ctx->r8 = a2; ctx->r9 = a3;
    ctx->rsp = rsp; ctx->mem = mem; ctx->inst = inst;
    %(body)s(ctx, mem, rsp, X64_HOST_RA);
#ifdef X64_CHECK_ABI
    x64_abi_verify(ctx, frame);
#endif
    return ctx->rax;
}
"""


def lift_mutable_view(
    source: Union[PEImage, str, pathlib.Path, bytes],
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
    prefix: str = "mv_",
    header_name: str = "lifted_mut.h",
    optimize: bool = True,
) -> linked.LinkedResult:
    """Translate linked Win64 PE functions with isolated per-instance .data/.bss
    and validated read-only .rdata backing view."""
    img = source if isinstance(source, PEImage) else PEImage(source)
    an = MutableAnalyzer(img)
    roots: Dict[str, int] = {}
    issues: List[linked.Issue] = []
    for name in exports if exports is not None else (() if ranges else sorted(img.exports)):
        if name not in img.exports:
            issues.append(linked.Issue("no_export", 0, f"{name!r} is not a code export"))
            continue
        cname = prefix + re.sub(r"[^A-Za-z0-9_]", "_", name)
        roots[cname if cname not in roots else f"{cname}_{img.exports[name]:x}"] = img.exports[name]
    for a, b in ranges:
        rep = an.check_range(a, b)
        issues += rep.issues
        roots[f"{prefix}sub_{a:x}"] = a
    if not roots and not issues:
        issues.append(linked.Issue("no_roots", 0, "nothing to translate"))
    fns = an.closure(roots.values()) if not issues else []
    issues += [i for f in fns for i in f.issues]
    by_rva = {f.rva: f for f in fns}
    if not issues:
        for rva in sorted(set(roots.values())):
            seen: Set[int] = set()
            todo = [rva]
            while todo:
                f = by_rva[todo.pop()]
                if f.rva not in seen:
                    seen.add(f.rva)
                    todo += f.tails.values()
                    if f.reach > linked.ARG_LIMIT:
                        issues.append(linked.Issue("too_many_args", rva, f"reads more than {linked.WRAPPER_ARGS} arguments"))

    ro_slices: List[SliceDesc] = []
    mut_slices: List[SliceDesc] = []
    if not issues:
        refs = {d for f in fns for d in f.data}
        ro_regions: List[Tuple[int, int]] = []
        mut_regions: List[Tuple[int, int]] = []
        for sect in {img.section_at(d) for d in refs}:
            if sect is None:
                continue
            if sect.is_immutable:
                ro_regions += [(a, b) for a, b in img.immutable_regions(sect) if any(a <= d < b for d in refs)]
            elif is_mutable_data_section(sect):
                base_slices = _carve_reloc_holes(img, mutable_regions(img, sect))
                mut_regions += [(a, b) for a, b in base_slices if any(a <= d < b for d in refs)]
        ro_regions.sort()
        mut_regions.sort()
        if img.image_base + img.image_size > linked.STACK_BASE and img.image_base < linked.STACK_BASE + linked.STACK_SIZE:
            issues.append(linked.Issue("address_conflict", 0, "image overlaps the guest stack addresses"))
        if not issues:
            ro_slices = _build_slice_descs(img, ro_regions, writable=False)
            mut_slices = _build_slice_descs(img, mut_regions, writable=True)
            mut_raw_total = sum(s.raw_size for s in mut_slices)
            mut_virt_total = sum(s.vsize for s in mut_slices)
            if mut_raw_total > MAX_MUTABLE_BYTES:
                issues.append(linked.Issue(
                    "mutable_limit", mut_regions[0][0],
                    f"file-backed mutable prefix {mut_raw_total}B exceeds {MAX_MUTABLE_BYTES}B budget",
                ))
            if mut_virt_total > MAX_MUTABLE_VIRTUAL_BYTES:
                issues.append(linked.Issue(
                    "mutable_virtual_limit", mut_regions[0][0],
                    f"mutable virtual span {mut_virt_total}B exceeds {MAX_MUTABLE_VIRTUAL_BYTES}B cap",
                ))
    if issues:
        raise linked.LinkedLiftError(issues)

    pe_sha256 = hashlib.sha256(img.data).digest()
    pe_size = len(img.data)
    if pe_size >= (1 << 32):
        raise linked.LinkedLiftError([linked.Issue("pe_too_large", 0, "PE size >= 4 GiB unsupported by CC_SHA256")])

    deep = {f.rva: set(f.touched) for f in fns}
    changed = True
    while changed:
        changed = False
        for f in fns:
            merged = deep[f.rva].union(*(deep[t] for t in f.targets))
            if merged != deep[f.rva]:
                deep[f.rva], changed = merged, True

    emitted_fns: List[str] = []
    for f in fns:
        code = linked._emit_function(f, by_rva, deep, img.image_base, optimize)
        # Propagate per-instance pointer into local register struct in optimized mode.
        code = code.replace(
            "st->mem = mem; st->rsp = rsp;",
            "st->mem = mem; st->rsp = rsp; st->inst = ctx->inst;",
        )
        emitted_fns.append(code)

    parts = [
        _runtime_head(
            prefix=prefix,
            pe_size=pe_size,
            pe_sha256=pe_sha256,
            image_base=img.image_base,
            image_size=img.image_size,
            ro_slices=ro_slices,
            mut_slices=mut_slices,
        ),
        _RUNTIME_MEM,
        linked._pilot_alu(),
        linked._RUNTIME_TAIL.replace(
            "static _Thread_local X64State x64_tls_state;\n"
            "static _Thread_local _Alignas(16) uint8_t x64_tls_stack[X64_STACK_SIZE];\n",
            "/* No TLS mutable state: all state lives in caller-owned X64MutInstance. */\n",
        ),
        linked._ABI_CHECK,
    ]
    parts += [
        f"static void fn_{f.rva:x}(X64State *restrict ctx, uint8_t *restrict mem, uint64_t rsp, uint64_t ra);"
        for f in fns
    ]
    parts += emitted_fns
    params = ", ".join(f"uint64_t a{i}" for i in range(linked.WRAPPER_ARGS))
    clear = "" if optimize else "    memset(mem, 0, X64_STACK_SIZE); memset(ctx, 0, sizeof(*ctx));\n"
    parts += [_WRAPPER_MUT % {"name": n, "params": params, "body": f"fn_{r:x}", "clear": clear} for n, r in roots.items()]

    guard = re.sub(r"\W", "_", header_name).upper()
    header = "\n".join([
        "/* Auto-generated by static-recomp/mutable-view/mutable_view.py — DO NOT EDIT */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#ifndef X64_MUT_INSTANCE_DEFINED",
        "#define X64_MUT_INSTANCE_DEFINED",
        "typedef struct X64State X64State;",
        "typedef struct X64MutInstance {",
        "    uint8_t _opaque[320];",
        "} X64MutInstance;",
        "#endif",
        f"int {prefix}instance_init(X64MutInstance *inst, const uint8_t *pe_bytes, size_t pe_size, char *errbuf, size_t errcap);",
        f"int {prefix}instance_init_file(X64MutInstance *inst, const char *path, char *errbuf, size_t errcap);",
        f"int {prefix}instance_reset(X64MutInstance *inst);",
        f"void {prefix}instance_free(X64MutInstance *inst);",
        f"size_t {prefix}instance_allocated_bytes(const X64MutInstance *inst);",
        f"size_t {prefix}instance_allocated_pages(const X64MutInstance *inst);",
        f"size_t {prefix}instance_virtual_bytes(const X64MutInstance *inst);",
        *(f"uint64_t {n}(X64MutInstance *inst, {params});" for n in roots),
        "#endif",
        "",
    ])

    opcodes: Dict[str, int] = {}
    for f in fns:
        for i in f.insns.values():
            opcodes[i.mnemonic] = opcodes.get(i.mnemonic, 0) + 1

    manifest: Dict[str, object] = {
        "mutable_api_version": MUTABLE_API_VERSION,
        "linked_api_version": linked.API_VERSION,
        "mode": "per_instance_mutable_plus_readonly_view",
        "embedded_data_bytes": 0,
        "source": img.source,
        "pe_file_size": pe_size,
        "pe_sha256": pe_sha256.hex(),
        "image_base": f"0x{img.image_base:x}",
        "image_size": f"0x{img.image_size:x}",
        "optimized": optimize,
        "entry_points": {n: f"0x{r:x}" for n, r in roots.items()},
        "total_instructions": sum(opcodes.values()),
        "opcode_counts": dict(sorted(opcodes.items())),
        "immutable_slices": [dataclasses.asdict(s) | {"rva": f"0x{s.rva:x}", "raw_off": f"0x{s.raw_off:x}"} for s in ro_slices],
        "mutable_slices": [dataclasses.asdict(s) | {"rva": f"0x{s.rva:x}", "raw_off": f"0x{s.raw_off:x}"} for s in mut_slices],
        "immutable_virtual_bytes_total": sum(s.vsize for s in ro_slices),
        "mutable_virtual_bytes_total": sum(s.vsize for s in mut_slices),
        "mutable_raw_bytes_total": sum(s.raw_size for s in mut_slices),
        "mutable_page_budget_bytes": MAX_MUTABLE_BYTES,
        "mutable_virtual_cap_bytes": MAX_MUTABLE_VIRTUAL_BYTES,
        "sparse_page_size_bytes": SPARSE_PAGE_SIZE,
        "functions": [
            {
                "rva": f"0x{f.rva:x}",
                "end": f"0x{f.end:x}",
                "instructions": len(f.insns),
                "calls": [f"0x{t:x}" for t in sorted(set(f.calls.values()))],
                "tail_calls": [f"0x{t:x}" for t in sorted(set(f.tails.values()))],
                "data_refs": [f"0x{d:x}" for d in sorted(f.data)],
                "max_stack": f.depth,
            }
            for f in fns
        ],
    }
    return linked.LinkedResult("\n".join(parts), header, manifest)


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Linked Win64 PE -> C11 translator with isolated per-instance .data/.bss.")
    p.add_argument("--input", required=True)
    p.add_argument("--output", help="Output C file path (writes .h and .json next to it).")
    p.add_argument("--exports", help="Comma-separated export names (default: all).")
    p.add_argument("--prefix", default="mv_")
    p.add_argument("--baseline", action="store_true")
    p.add_argument("--check", metavar="START-END", action="append")
    a = p.parse_args(argv)
    if bool(a.output) == bool(a.check):
        p.error("use exactly one of --output and --check")
    try:
        if a.check:
            an = MutableAnalyzer(PEImage(a.input))
            ranges = [tuple(int(v, 16) for v in r.split("-", 1)) for r in a.check]
            reps = [an.check_range(s, e) for s, e in ranges]
            print(json.dumps([r.to_dict() for r in reps], indent=2))
            return 0 if all(r.compatible for r in reps) else 1
        out = pathlib.Path(a.output)
        res = lift_mutable_view(
            a.input,
            exports=a.exports.split(",") if a.exports else None,
            prefix=a.prefix,
            header_name=out.with_suffix(".h").name,
            optimize=not a.baseline,
        )
    except (PEError, linked.LinkedLiftError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(res.c_source, encoding="utf-8")
    out.with_suffix(".h").write_text(res.h_source, encoding="utf-8")
    out.with_suffix(".json").write_text(json.dumps(res.manifest, indent=2) + "\n", encoding="utf-8")
    print(
        f"{out.name}: {len(res.manifest['functions'])} functions, "
        f"{res.manifest['total_instructions']} insns, "
        f"embedded=0B, ro={res.manifest['immutable_virtual_bytes_total']}B, "
        f"mut={res.manifest['mutable_virtual_bytes_total']}B"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
