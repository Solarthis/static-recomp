#!/usr/bin/env python3
"""Static Win64 compiler thread-local storage (TLS) support layered read-only
on top of static-recomp/vector-extra/vector_extra.py (and compatible with
static-recomp/modules/modules.py separate compilation).

Lives solely inside static-recomp/thread-local/; zero sibling files modified.

Supports the standard MSVC/LLVM Win64 static TLS access pattern:
  mov r64, qword ptr gs:[0x58]     ; TEB.ThreadLocalStoragePointer (synthetic guest VA)
  mov r64, qword ptr [r64 + idx*8] ; reads slot 0 -> synthetic guest TLS block VA
  ... reads/writes initialized scalar/array values and zero-filled .tls data ...

Memory & safety model:
  - NO host pointers are ever placed in guest registers or memory.
    * X64_TLS_ARRAY_BASE (0x7ff100000000ULL, 8 bytes, read-only): slot[0] = X64_TLS_BLOCK_BASE
    * X64_TLS_BLOCK_BASE (0x7ff100010000ULL, total_size bytes, read/write): inst->tls_block
  - Each X64MutInstance owns its own isolated tls_block heap buffer, initialized
    from the SHA-256-verified PE file's .tls raw template + SizeOfZeroFill tail.
  - instance_reset() deterministically restores tls_block to the initial PE
    template + zeros and resets dirty pages (incl. _tls_index slot).
  - Independent X64MutInstance objects share zero mutable state and run safely
    in parallel on separate native OS threads (verified with pthreads).
  - Bounds-checked in x64_load_n / x64_store_n (OOB reads/writes, nonzero
    tls_index slot lookups, and writes to X64_TLS_ARRAY_BASE all trap).

Strict fail-closed rejections:
  - PE files without DIR_TLS still reject gs:[0x58] (default refusal preserved).
  - Any nonempty AddressOfCallBacks list (first qword != 0) is refused.
  - Malformed/truncated DIR_TLS, out-of-image/non-file-backed raw template,
    raw_size > 1 MiB, total_size > 16 MiB, invalid alignment > 4096,
    non-writable/reloc-overlapping/unaligned AddressOfIndex, or VA conflicts.
  - Arbitrary segment access: fs:, non-0x58 gs: displacements, gs: with base or
    index register, writes to gs:[0x58], non-64-bit destination or rsp,
    lock/rep/0x67 prefixes, DIR_BASERELOC, or non-0x65 encoding.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_VECTOR_EXTRA_VERSIONS = {"1.0"}

TLS_ARRAY_BASE = 0x7FF100000000
TLS_BLOCK_BASE = 0x7FF100010000
MAX_TLS_RAW_BYTES = 1 * 1024 * 1024
MAX_TLS_TOTAL_BYTES = 16 * 1024 * 1024
DIR_TLS_INDEX = 9
DIR_BASERELOC_INDEX = 5


class TLSValidationError(ValueError):
    """Raised when a PE's IMAGE_TLS_DIRECTORY64 is malformed or unsupported."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclasses.dataclass(frozen=True)
class TLSInfo:
    tls_dir_rva: int
    start_va: int
    end_va: int
    raw_off: int
    raw_size: int
    zero_fill: int
    total_size: int
    index_va: int
    index_raw_nonzero: bool
    callbacks_va: int
    align: int
    characteristics: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "tls_dir_rva": f"0x{self.tls_dir_rva:x}",
            "start_va": f"0x{self.start_va:x}",
            "end_va": f"0x{self.end_va:x}",
            "raw_off": f"0x{self.raw_off:x}",
            "raw_size": self.raw_size,
            "zero_fill": self.zero_fill,
            "total_size": self.total_size,
            "index_va": f"0x{self.index_va:x}",
            "index_raw_nonzero": self.index_raw_nonzero,
            "callbacks_va": f"0x{self.callbacks_va:x}",
            "align": self.align,
            "characteristics": f"0x{self.characteristics:x}",
        }


def _file_slice_for_rva(img, rva: int, size: int) -> Optional[int]:
    """Return file offset if [rva, rva+size) is strictly file-backed in one section."""
    if rva < 0 or size < 0:
        return None
    for s in img.sections:
        if s.rva <= rva and rva + size <= s.rva + s.raw_size:
            off = s.raw_off + (rva - s.rva)
            if off >= 0 and off + size <= len(img.data):
                return off
    return None


def _ranges_overlap(a_start: int, a_size: int, b_start: int, b_size: int) -> bool:
    if a_size <= 0 or b_size <= 0:
        return False
    return a_start < b_start + b_size and b_start < a_start + a_size


def parse_tls_directory(img, stack_base: int = 0x7FF000000000, stack_size: int = 0x10000) -> Optional[TLSInfo]:
    """Strictly parse and validate PE32+ IMAGE_TLS_DIRECTORY64 (DIR_TLS = 9).

    Returns None when DIR_TLS is absent (0, 0).
    Raises TLSValidationError on any malformed or unsupported TLS metadata.
    """
    data = img.data
    if len(data) < 0x40:
        raise TLSValidationError("tls_invalid", "PE file too small")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise TLSValidationError("tls_invalid", "invalid PE signature")
    opt_off = pe_off + 24
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    if opt_off + opt_size > len(data) or opt_size < 112:
        raise TLSValidationError("tls_invalid", "truncated optional header")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise TLSValidationError("tls_unsupported", f"only PE32+ (0x20B) TLS supported, got 0x{magic:x}")
    num_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]
    if num_dirs <= DIR_TLS_INDEX:
        return None
    dd_off = opt_off + 112 + DIR_TLS_INDEX * 8
    if dd_off + 8 > opt_off + opt_size:
        raise TLSValidationError("tls_invalid", "DIR_TLS outside optional header")
    tls_rva, tls_sz = struct.unpack_from("<II", data, dd_off)
    if tls_rva == 0 and tls_sz == 0:
        return None
    if tls_rva == 0 or tls_sz < 40:
        raise TLSValidationError("tls_invalid", f"malformed DIR_TLS (rva=0x{tls_rva:x}, size={tls_sz})")
    dir_off = _file_slice_for_rva(img, tls_rva, 40)
    if dir_off is None:
        raise TLSValidationError("tls_invalid", f"IMAGE_TLS_DIRECTORY64 at RVA 0x{tls_rva:x} is not file-backed")

    start_va, end_va, index_va, callbacks_va, zero_fill, chars = struct.unpack_from("<QQQQII", data, dir_off)
    base = img.image_base
    img_end = base + img.image_size

    if start_va == 0 and end_va == 0:
        raw_size = 0
        raw_off = 0
    else:
        if not (base <= start_va <= end_va <= img_end):
            raise TLSValidationError("tls_invalid", f"TLS template VA range [0x{start_va:x}, 0x{end_va:x}) outside image")
        raw_size = end_va - start_va
        if raw_size > MAX_TLS_RAW_BYTES:
            raise TLSValidationError("tls_limit", f"TLS raw template size {raw_size} exceeds {MAX_TLS_RAW_BYTES} bytes")
        if raw_size > 0:
            raw_off = _file_slice_for_rva(img, start_va - base, raw_size)
            if raw_off is None:
                raise TLSValidationError("tls_invalid", f"TLS raw template at VA 0x{start_va:x} ({raw_size}B) is not file-backed")
        else:
            raw_off = 0

    total_size = raw_size + zero_fill
    if total_size > MAX_TLS_TOTAL_BYTES:
        raise TLSValidationError("tls_limit", f"TLS total size {total_size} exceeds {MAX_TLS_TOTAL_BYTES} bytes")

    # Alignment (bits 23:20 of Characteristics)
    align_exp = (chars >> 20) & 0xF
    align = (1 << (align_exp - 1)) if align_exp > 0 else 1
    if align > 4096:
        raise TLSValidationError("tls_unsupported", f"TLS alignment {align} exceeds 4096")

    # Refuse ANY nonempty callback list (fail closed!).
    if callbacks_va != 0:
        if not (base <= callbacks_va < img_end) or (callbacks_va % 8) != 0:
            raise TLSValidationError("tls_invalid", f"invalid AddressOfCallBacks 0x{callbacks_va:x}")
        cb_off = _file_slice_for_rva(img, callbacks_va - base, 8)
        if cb_off is None:
            raise TLSValidationError("tls_invalid", f"AddressOfCallBacks 0x{callbacks_va:x} is not file-backed")
        first_cb = struct.unpack_from("<Q", data, cb_off)[0]
        if first_cb != 0:
            raise TLSValidationError(
                "tls_callbacks",
                f"nonempty TLS callback list refused (first callback 0x{first_cb:x})",
            )

    # Validate AddressOfIndex (must be writable, 4-byte aligned, no base reloc)
    if index_va == 0 or not (base <= index_va <= img_end - 4) or (index_va % 4) != 0:
        raise TLSValidationError("tls_invalid", f"invalid AddressOfIndex 0x{index_va:x}")
    idx_rva = index_va - base
    idx_sect = img.section_at(idx_rva)
    if idx_sect is None or idx_sect.is_immutable or idx_sect.is_code:
        raise TLSValidationError("tls_invalid", f"AddressOfIndex 0x{index_va:x} is not in a writable data section")
    if img.has_base_reloc(idx_rva, idx_rva + 4):
        raise TLSValidationError("tls_invalid", f"AddressOfIndex 0x{index_va:x} overlaps a base relocation")
    idx_off = _file_slice_for_rva(img, idx_rva, 4)
    index_raw_nonzero = (struct.unpack_from("<I", data, idx_off)[0] != 0) if idx_off is not None else False

    # Ensure synthetic guest TLS VA ranges do not collide with image or stack
    for label, vstart, vsize in (
        ("TLS_ARRAY", TLS_ARRAY_BASE, 8),
        ("TLS_BLOCK", TLS_BLOCK_BASE, max(total_size, 1)),
    ):
        if _ranges_overlap(vstart, vsize, base, img.image_size):
            raise TLSValidationError("tls_address_conflict", f"{label} overlaps image address range")
        if _ranges_overlap(vstart, vsize, stack_base, stack_size):
            raise TLSValidationError("tls_address_conflict", f"{label} overlaps guest stack range")

    return TLSInfo(
        tls_dir_rva=tls_rva,
        start_va=start_va,
        end_va=end_va,
        raw_off=raw_off,
        raw_size=raw_size,
        zero_fill=zero_fill,
        total_size=total_size,
        index_va=index_va,
        index_raw_nonzero=index_raw_nonzero,
        callbacks_va=callbacks_va,
        align=align,
        characteristics=chars,
    )


def _private_vector_extra():
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_thread_local_vector_extra", HERE.parent / "vector-extra" / "vector_extra.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _VECTOR_EXTRA_VERSIONS:
        raise RuntimeError(f"vector-extra API {mod.API_VERSION} not reviewed for thread-local/")
    return mod


ve = _private_vector_extra()
at = ve.at
dp = ve.dp
pr = ve.pr
ct = ve.ct
bo = ve.bo
cb = ve.cb
linked = ve.linked
pilot = ve.pilot
cs = ve.cs
integ = ve.integ
jump_tables = ve.jump_tables
mv = cb.mv

PEImage, PEError = ve.PEImage, ve.PEError
Issue, RangeReport, LiftError, Result = ve.Issue, ve.RangeReport, ve.LiftError, ve.Result
NEW_MNEMONICS = ve.NEW_MNEMONICS
ATOMIC_MNEMONICS = ve.ATOMIC_MNEMONICS
FENCE_MNEMONICS = ve.FENCE_MNEMONICS
BITOP_MNEMONICS = ve.BITOP_MNEMONICS
PRECISION_MNEMONICS = ve.PRECISION_MNEMONICS
ESTIMATE_MNEMONICS = ve.ESTIMATE_MNEMONICS
CFLAGS = list(ve.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = ve.SWITCH_ISSUE, ve.CALL_ISSUE, ve.RULE_ISSUE
JumpTable, PointerCall, find_switches = ve.JumpTable, ve.PointerCall, ve.find_switches
Unproven = ve.Unproven
set_estimates = ve.set_estimates
entry_point = ve.entry_point
Source = ve.Source
Rules = ve.Rules

# Cache parsed TLSInfo (or TLSValidationError) by PE SHA-256 without mutating PEImage.
_TLS_CACHE: Dict[bytes, Union[Optional[TLSInfo], TLSValidationError]] = {}


def get_tls_info(img) -> Optional[TLSInfo]:
    sha = hashlib.sha256(img.data).digest()
    if sha not in _TLS_CACHE:
        try:
            _TLS_CACHE[sha] = parse_tls_directory(
                img, stack_base=linked.STACK_BASE, stack_size=linked.STACK_SIZE
            )
        except TLSValidationError as exc:
            _TLS_CACHE[sha] = exc
    val = _TLS_CACHE[sha]
    if isinstance(val, TLSValidationError):
        raise val
    return val


def _is_canonical_gs_tls_load(insn) -> bool:
    """Strictly match: mov r64 (not rsp), qword ptr gs:[0x58] (pure 0x65 prefix)."""
    if insn.mnemonic != "mov" or len(insn.operands) != 2:
        return False
    op0, op1 = insn.operands
    if op0.type != cs.X86_OP_REG or op0.size != 8:
        return False
    reg_name = insn.reg_name(op0.reg)
    if reg_name not in {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    }:
        return False
    if op1.type != cs.X86_OP_MEM or op1.size != 8:
        return False
    mem = op1.mem
    if mem.segment != cs.X86_REG_GS:
        return False
    if mem.base != 0 or mem.index != 0 or mem.disp != 0x58:
        return False
    if insn.prefix[0] in (0xF0, 0xF2, 0xF3) or insn.prefix[3] == 0x67:
        return False
    if not insn.bytes or insn.bytes[0] != 0x65:
        return False
    return True


_TLS_CONST_DEFS = f"""
#ifndef X64_TLS_BASES_DEFINED
#define X64_TLS_BASES_DEFINED
#define X64_TLS_ARRAY_BASE 0x{TLS_ARRAY_BASE:x}ULL
#define X64_TLS_BLOCK_BASE 0x{TLS_BLOCK_BASE:x}ULL
#endif
"""


def _tls_meta_c(info: Optional[TLSInfo]) -> str:
    if info is None or info.total_size == 0:
        return (
            "static const uint64_t k_tls_raw_off = 0ULL;\n"
            "static const uint64_t k_tls_raw_size = 0ULL;\n"
            "static const uint64_t k_tls_total_size = 0ULL;\n"
            "static const uint64_t k_tls_index_va = 0ULL;\n"
            "static const int k_tls_index_raw_nonzero = 0;\n"
        )
    return (
        f"static const uint64_t k_tls_raw_off = 0x{info.raw_off:x}ULL;\n"
        f"static const uint64_t k_tls_raw_size = 0x{info.raw_size:x}ULL;\n"
        f"static const uint64_t k_tls_total_size = 0x{info.total_size:x}ULL;\n"
        f"static const uint64_t k_tls_index_va = 0x{info.index_va:x}ULL;\n"
        f"static const int k_tls_index_raw_nonzero = {1 if info.index_raw_nonzero else 0};\n"
    )


def _once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f"upstream layout changed near {old!r}; thread-local/ must be reviewed")
    return text.replace(old, new)


_TLS_LOAD_HOOK = """    /* 0. Synthetic guest TLS array (read-only) and per-instance TLS block (rw) */
    if (k_tls_total_size > 0ULL) {
        uint64_t _to = addr - X64_TLS_ARRAY_BASE;
        if (n <= 8ULL && _to <= 8ULL - n) {
            uint64_t _slot0 = X64_TLS_BLOCK_BASE;
            memcpy(&v, ((const uint8_t *)&_slot0) + _to, (size_t)n);
            return v;
        }
        _to = addr - X64_TLS_BLOCK_BASE;
        if (n <= k_tls_total_size && _to <= k_tls_total_size - n) {
            if (inst->tls_block == NULL) x64_trap(st, "TLS block is NULL");
            memcpy(&v, inst->tls_block + _to, (size_t)n);
            return v;
        }
        if (addr - X64_TLS_ARRAY_BASE < 8ULL || _to < k_tls_total_size) {
            x64_trap(st, "TLS read out of bounds");
        }
    }
"""

_TLS_STORE_HOOK = """    /* 0. Synthetic guest TLS block (rw); TLS array is strictly read-only */
    if (k_tls_total_size > 0ULL) {
        uint64_t _to = addr - X64_TLS_ARRAY_BASE;
        if (_to < 8ULL) {
            x64_trap(st, "attempted write to read-only guest TLS pointer array");
        }
        _to = addr - X64_TLS_BLOCK_BASE;
        if (n <= k_tls_total_size && _to <= k_tls_total_size - n) {
            if (inst->tls_block == NULL) x64_trap(st, "TLS block is NULL");
            memcpy(inst->tls_block + _to, &v, (size_t)n);
            return;
        }
        if (_to < k_tls_total_size) {
            x64_trap(st, "TLS write out of bounds");
        }
    }
"""

_TLS_RAW_INDEX_ZERO_HOOK = """                    if (k_tls_index_raw_nonzero && pg == NULL) {
                        uint64_t _va = s->va_start + cur;
                        for (size_t _k = 0; _k < chunk; _k++) {
                            if (_va + _k >= k_tls_index_va && _va + _k < k_tls_index_va + 4ULL) {
                                dst[_k] = 0;
                            }
                        }
                    }
"""

_TLS_ENSURE_INDEX_ZERO_HOOK = """        if (k_tls_index_raw_nonzero) {
            uint64_t _pva = s->va_start + page_start;
            for (uint64_t _k = 0; _k < 4ULL; _k++) {
                uint64_t _b = k_tls_index_va + _k;
                if (_b >= _pva && _b < _pva + X64_MUT_PAGE_SIZE) {
                    pg[_b - _pva] = 0;
                }
            }
        }
"""


def _install():
    orig_parent = ve.Analyzer
    orig_lift_one = pilot._lift_single_instruction
    orig_flag_step = linked._flag_step
    orig_gpr_writes = dp._Prover.gpr_writes
    orig_combined_head = cb._combined_runtime_head

    def lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used):
        if _is_canonical_gs_tls_load(insn):
            reg = insn.reg_name(insn.operands[0].reg)
            return [f"st->{reg} = X64_TLS_ARRAY_BASE;"]
        return orig_lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used)

    pilot._lift_single_instruction = lift_one

    def flag_step(insn, undef, kind):
        if _is_canonical_gs_tls_load(insn):
            return undef, kind  # mov preserves all flags and any pending fused compare
        return orig_flag_step(insn, undef, kind)

    linked._flag_step = flag_step

    def gpr_writes(self, insn):
        if _is_canonical_gs_tls_load(insn):
            return {insn.reg_name(insn.operands[0].reg)}
        return orig_gpr_writes(self, insn)

    dp._Prover.gpr_writes = gpr_writes

    def patched_combined_head(*, prefix: str, pe_size: int, pe_sha256: bytes, image_base: int,
                              image_size: int, ro_slices, mut_slices):
        head = orig_combined_head(
            prefix=prefix, pe_size=pe_size, pe_sha256=pe_sha256,
            image_base=image_base, image_size=image_size,
            ro_slices=ro_slices, mut_slices=mut_slices,
        )
        if pe_sha256 in _TLS_CACHE:
            cached = _TLS_CACHE[pe_sha256]
            if isinstance(cached, TLSValidationError):
                raise cached
            info = cached if isinstance(cached, TLSInfo) else None
        else:
            info = None

        # Expose synthetic TLS base constants before k_expected_pe_size (visible in modules guest header too).
        head = _once(
            head,
            "static const size_t k_expected_pe_size =",
            _TLS_CONST_DEFS + "\nstatic const size_t k_expected_pe_size =",
        )
        # Add per-instance tls_block pointer (8 bytes; well under 1024-byte opaque header).
        head = _once(
            head,
            "    int ro_mapped;\n    int alive;\n} X64MutInstance;",
            "    int ro_mapped;\n    int alive;\n    uint8_t *tls_block;\n} X64MutInstance;",
        )
        # Emit TLS metadata constants strictly after k_expected_pe_size (private to runtime TU).
        head = _once(
            head,
            f"static const size_t k_expected_pe_size = {pe_size}U;\n",
            f"static const size_t k_expected_pe_size = {pe_size}U;\n" + _tls_meta_c(info),
        )
        # Allocate and initialize inst->tls_block from SHA-256-verified PE template on init.
        head = _once(
            head,
            "    inst->alive = 1;\n",
            "    if (k_tls_total_size > 0ULL) {\n"
            "        if (k_tls_raw_size > 0ULL && (k_tls_raw_off > inst->ro_size || k_tls_raw_size > inst->ro_size - k_tls_raw_off)) {\n"
            "            _mv_err(errbuf, errcap, \"TLS raw template outside verified PE bytes\");\n"
            "            return -1;\n"
            "        }\n"
            "        inst->tls_block = (uint8_t *)calloc(1, (size_t)k_tls_total_size);\n"
            "        if (inst->tls_block == NULL) {\n"
            "            _mv_err(errbuf, errcap, \"TLS block allocation failed\");\n"
            "            return -1;\n"
            "        }\n"
            "        if (k_tls_raw_size > 0ULL) {\n"
            "            memcpy(inst->tls_block, inst->ro_bytes + k_tls_raw_off, (size_t)k_tls_raw_size);\n"
            "        }\n"
            "    }\n"
            "    inst->alive = 1;\n",
        )
        # Reset inst->tls_block deterministically on instance_reset().
        head = _once(
            head,
            "    inst->dirty_count = 0;\n    inst->mut_bytes_allocated = 0;\n    return 0;\n",
            "    inst->dirty_count = 0;\n    inst->mut_bytes_allocated = 0;\n"
            "    if (k_tls_total_size > 0ULL && inst->tls_block != NULL) {\n"
            "        if (k_tls_raw_size > 0ULL) {\n"
            "            memcpy(inst->tls_block, inst->ro_bytes + k_tls_raw_off, (size_t)k_tls_raw_size);\n"
            "        }\n"
            "        if (k_tls_total_size > k_tls_raw_size) {\n"
            "            memset(inst->tls_block + k_tls_raw_size, 0, (size_t)(k_tls_total_size - k_tls_raw_size));\n"
            "        }\n"
            "    }\n"
            "    return 0;\n",
        )
        # Free inst->tls_block on instance_free().
        head = _once(
            head,
            "    free(inst->stack);\n",
            "    free(inst->tls_block);\n    free(inst->stack);\n",
        )
        return head

    cb._combined_runtime_head = patched_combined_head

    # Patch private mv._RUNTIME_MEM for checked TLS load/store and nonzero raw _tls_index masking.
    mem = mv._RUNTIME_MEM
    mem = _once(
        mem,
        "    if (inst == NULL || !inst->alive) x64_trap(st, \"instance is NULL or freed\");\n"
        "    /* 1. Per-instance sparse mutable .data / .bss slices (reads NEVER allocate pages) */",
        "    if (inst == NULL || !inst->alive) x64_trap(st, \"instance is NULL or freed\");\n"
        + _TLS_LOAD_HOOK
        + "    /* 1. Per-instance sparse mutable .data / .bss slices (reads NEVER allocate pages) */",
    )
    mem = _once(
        mem,
        "    if (inst == NULL || !inst->alive) x64_trap(st, \"instance is NULL or freed\");\n"
        "    /* 1. Per-instance sparse mutable .data / .bss slices (lazy page allocation on write) */",
        "    if (inst == NULL || !inst->alive) x64_trap(st, \"instance is NULL or freed\");\n"
        + _TLS_STORE_HOOK
        + "    /* 1. Per-instance sparse mutable .data / .bss slices (lazy page allocation on write) */",
    )
    mem = _once(
        mem,
        "        memcpy(pg, inst->ro_bytes + s->raw_off + page_start, (size_t)copy_len);\n    }\n",
        "        memcpy(pg, inst->ro_bytes + s->raw_off + page_start, (size_t)copy_len);\n"
        + _TLS_ENSURE_INDEX_ZERO_HOOK
        + "    }\n",
    )
    mem = _once(
        mem,
        "                dst += chunk;\n                cur += chunk;\n                rem -= chunk;\n",
        _TLS_RAW_INDEX_ZERO_HOOK
        + "                dst += chunk;\n                cur += chunk;\n                rem -= chunk;\n",
    )
    mv._RUNTIME_MEM = mem

    # Ensure standalone check / modules always see TLS_ARRAY_BASE macros even without runtime head.
    linked._RUNTIME_TAIL = _TLS_CONST_DEFS + "\n" + linked._RUNTIME_TAIL

    class ThreadLocalAnalyzer(orig_parent):
        """Extends vector_extra.Analyzer with strict canonical Win64 static TLS support."""

        def __init__(self, image, *args, **kwargs):
            super().__init__(image, *args, **kwargs)
            self._tls_error: Optional[TLSValidationError] = None
            try:
                get_tls_info(self.image)
            except TLSValidationError as exc:
                self._tls_error = exc

        def function(self, rva: int):
            fn = super().function(rva)
            if self._tls_error is not None and not any(i.code == self._tls_error.code for i in fn.issues):
                fn.issues.append(Issue(self._tls_error.code, 0, self._tls_error.detail))
            return fn

        def _check_operands(self, fn, rva: int, insn) -> None:
            if not _is_canonical_gs_tls_load(insn):
                super()._check_operands(fn, rva, insn)
                return

            def bad(code: str, detail: str) -> None:
                fn.issues.append(Issue(code, rva, f"{insn.mnemonic} {insn.op_str}: {detail}"))

            if self.image.has_base_reloc(rva, rva + insn.size):
                bad("absolute_address", "instruction holds a load-address-dependent value")
                return
            if self._tls_error is not None:
                bad(self._tls_error.code, self._tls_error.detail)
                return
            info = get_tls_info(self.image)
            if info is None:
                bad("tls_unsupported", "image has no DIR_TLS directory; gs:[0x58] refused")
                return
            # Valid canonical compiler TLS load; leave fn.data untouched (synthetic guest VA).

    class ThreadLocalProbeAnalyzer(ThreadLocalAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = pr.Analyzer = dp.Analyzer = at.Analyzer = ve.Analyzer = ThreadLocalAnalyzer
    dp.ProbeAnalyzer = at.ProbeAnalyzer = ve.ProbeAnalyzer = ThreadLocalProbeAnalyzer
    return ThreadLocalAnalyzer, ThreadLocalProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


def _load_image(source: Source):
    return source if isinstance(source, PEImage) else PEImage(source)


def _augment_manifest(res: Result, source: Source) -> Result:
    img = _load_image(source)
    try:
        info = get_tls_info(img)
        tls_dict = info.to_dict() if info is not None else None
    except TLSValidationError:
        tls_dict = None
    return Result(
        res.c_source,
        res.h_source,
        {
            **res.manifest,
            "translator": "thread_local",
            "api_version": API_VERSION,
            "vector_extra_api_version": ve.API_VERSION,
            "atomics_api_version": at.API_VERSION,
            "tls_directory": tls_dict,
            "tls_array_base": f"0x{TLS_ARRAY_BASE:x}",
            "tls_block_base": f"0x{TLS_BLOCK_BASE:x}",
            "tls_memory_model": "per_instance_guest_va_template_no_host_pointers",
        },
    )


def _prime_tls_cache(source: Source) -> None:
    """Populate TLS cache (and fail closed early on invalid TLS metadata if gs:[0x58] exists)."""
    img = _load_image(source)
    try:
        get_tls_info(img)
    except TLSValidationError:
        # Cached error will be raised cleanly when gs:[0x58] is checked or runtime head emitted.
        pass


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    _prime_tls_cache(source)
    return ve.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    _prime_tls_cache(source)
    return ve.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    _prime_tls_cache(source)
    return ve.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    _prime_tls_cache(source)
    return ve.opportunities(source, ranges, strict=strict)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None,
              ranges: Sequence[Tuple[int, int]] = (), prefix: str = "tl_",
              header_name: str = "thread_local.h", optimize: bool = True) -> Result:
    _prime_tls_cache(source)
    res = ve.translate(source, exports=exports, ranges=ranges, prefix=prefix,
                       header_name=header_name, optimize=optimize)
    return _augment_manifest(res, source)


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "tl_",
                          header_name: str = "thread_local.h", optimize: bool = True) -> Result:
    _prime_tls_cache(source)
    res = ve.translate_conditional(source, rules, exports=exports, ranges=ranges,
                                   prefix=prefix, header_name=header_name, optimize=optimize)
    return _augment_manifest(res, source)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    _prime_tls_cache(source)
    return ve.check_conditional(source, rules, exports=exports, ranges=ranges)


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(
        ["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
         *map(str, c_files), str(c_path), "-lm", "-o", str(out)],
        check=True,
    )
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "tl_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize),
                  c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None,
                      prefix: str = "tl_", flags: Sequence[str] = (), optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate_conditional(source, rules, exports=exports, prefix=prefix,
                                        header_name=out.name + ".h", optimize=optimize),
                  c_files, out, flags)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image")
    ap.add_argument("--export", action="append", dest="exports")
    ap.add_argument("--cflag", action="append", default=[])
    ap.add_argument("--baseline", action="store_true")
    ap.add_argument("--no-estimates", action="store_true")
    ap.add_argument("--conditional", metavar="RULES.json")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--calls", action="store_true")
    mode.add_argument("--output", metavar="FILE.c")
    mode.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"))
    o = ap.parse_args(argv)
    set_estimates(not o.no_estimates)
    try:
        if o.calls:
            found = find_calls(o.image, exports=o.exports)
            print(json.dumps(found, indent=1))
            return int(not all(c["proven"] for c in found))
        rules = None
        if o.conditional:
            num = lambda v: int(v, 16) if isinstance(v, str) and re.fullmatch(r"0x[0-9a-fA-F]+", v) else v  # noqa: E731
            rules = {num(k): [num(t) for t in v] for k, v in json.loads(pathlib.Path(o.conditional).read_text()).items()}
        if o.check:
            issues = check(o.image, exports=o.exports) if rules is None else check_conditional(o.image, rules, exports=o.exports)
            print("\n".join(map(str, issues)) or ("compatible" if rules is None else "compatible with these rules"))
            return int(bool(issues))
        path = pathlib.Path(o.output or o.build[0])
        opts = dict(exports=o.exports, header_name=(path.stem if o.output else path.name) + ".h", optimize=not o.baseline)
        res = translate(o.image, **opts) if rules is None else translate_conditional(o.image, rules, **opts)
        if o.output:
            res.write(path)
        else:
            _build(res, o.build[1:], path, o.cflag)
    except (LiftError, PEError, TLSValidationError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
