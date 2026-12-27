#!/usr/bin/env python3
"""x86-64 SSE/AVX/FMA float32 -> C11 / Apple Silicon NEON static lifter.

Designed to address the SSE/AVX/FMA blocker identified by static-recomp/pilot
without modifying any sibling directory.

Capabilities:
  - Real Capstone 5.0.7 x86-64 decoding (exact byte coverage, zero gaps,
    no hardcoded addresses).
  - Pure-Python Win64 COFF (.obj) parser supporting:
      * .text / .text$* code sections and function symbols
      * .rdata / .rdata$* read-only constant sections (strictly read-only
        flags; writable .data/.bss references fail closed)
      * IMAGE_REL_AMD64_REL32 relocations for:
          - direct internal call / tail-call jmp
          - RIP-relative read-only constant loads (SSE/AVX/FMA operands)
  - Emits self-contained C11 using <arm_neon.h> (float32x4_t / uint32x4_t)
    with explicit X64VecState:
      * 16 x 256-bit YMM registers ({float32x4_t lo, hi}; XMM aliases lo)
      * Exact upper-lane semantics:
          - Legacy SSE preserves ymm[dst].hi (bits 128..255)
          - VEX 128-bit AVX/FMA zeroes ymm[dst].hi
          - VEX 256-bit AVX/FMA computes both lo and hi 128-bit lanes
          - vzeroupper zeroes ymm[0..15].hi
      * 16 x 64-bit GPRs + RFLAGS (cf, pf, af, zf, sf, of)
      * Bounds-checked 64 KiB stack + embedded .rdata pool + optional
        caller-registered host memory regions (for Win64 PE integration)
  - Strict fail-closed rejection of unsupported opcodes (including double-
    precision *pd, approximate rcp*/rsqrt*, x87, EVEX/zmm, lock/rep prefixes,
    segment overrides, indirect branches, unresolved external targets,
    writable RIP-relative data, non-REL32 relocations, truncated bytes).

CLI:
    python3 lift_vector.py --input <win64.obj> --output <out.c> [--header <out.h>] [--manifest <out.json>] [--functions a,b] [--prefix v64l_] [--json]
    python3 lift_vector.py --raw-hex "<bytes>" --name <fn> --output <out.c> [--header <out.h>] [--manifest <out.json>] [--json]
    python3 lift_vector.py --probe --input <win64.obj> [--functions a,b] [--json]
    python3 lift_vector.py --probe --raw-hex "<bytes>" --name <fn> [--json]
    python3 lift_vector.py --list-supported [--json]
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import struct
import sys
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
PILOT_DIR = HERE.parent / "pilot"
sys.path.insert(0, str(PILOT_DIR))

import capstone  # noqa: E402
from capstone import x86 as cs_x86  # noqa: E402
import lift_x86_64 as pilot  # noqa: E402

VECTOR_API_VERSION = "1.0"

# COFF constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_REL_AMD64_REL32 = 0x0004
IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# Synthetic base offset for embedded .rdata pool (placed strictly above 64 KiB stack window)
_STACK_WINDOW_SIZE = 0x10000
_RODATA_ALIGN = 0x1000

# Register maps
_XMM_NAMES = [f"xmm{i}" for i in range(16)]
_YMM_NAMES = [f"ymm{i}" for i in range(16)]
_VEC_REG_INFO: Dict[str, Tuple[int, int]] = {}
for _i in range(16):
    _VEC_REG_INFO[f"xmm{_i}"] = (_i, 128)
    _VEC_REG_INFO[f"ymm{_i}"] = (_i, 256)

# Supported vector mnemonics grouped by family
_MOVE_PACKED_MNEMS = frozenset({
    "movaps", "movups", "movdqa", "movdqu",
    "vmovaps", "vmovups", "vmovdqa", "vmovdqu",
})
_MOVE_SCALAR_MNEMS = frozenset({"movss", "vmovss"})
_MOVE_SHUF_SIMPLE_MNEMS = frozenset({
    "movhlps", "vmovhlps",
    "movlhps", "vmovlhps",
    "movsldup", "vmovsldup",
    "movshdup", "vmovshdup",
    "unpcklps", "vunpcklps",
    "unpckhps", "vunpckhps",
})
_BIN_PS_MNEMS = frozenset({
    "addps", "subps", "mulps", "divps", "minps", "maxps",
    "vaddps", "vsubps", "vmulps", "vdivps", "vminps", "vmaxps",
    "haddps", "vhaddps", "hsubps", "vhsubps",
})
_BIN_SS_MNEMS = frozenset({
    "addss", "subss", "mulss", "divss", "minss", "maxss",
    "vaddss", "vsubss", "vmulss", "vdivss", "vminss", "vmaxss",
})
_UNARY_SQRT_MNEMS = frozenset({"sqrtps", "vsqrtps", "sqrtss", "vsqrtss"})
_BITWISE_PS_MNEMS = frozenset({
    "xorps", "andps", "andnps", "orps",
    "vxorps", "vandps", "vandnps", "vorps",
})
_FMA_ORDER_SIGN = {
    "vfmadd132ps": ("132", "fmadd", False),
    "vfmadd213ps": ("213", "fmadd", False),
    "vfmadd231ps": ("231", "fmadd", False),
    "vfmsub132ps": ("132", "fmsub", False),
    "vfmsub213ps": ("213", "fmsub", False),
    "vfmsub231ps": ("231", "fmsub", False),
    "vfnmadd132ps": ("132", "fnmadd", False),
    "vfnmadd213ps": ("213", "fnmadd", False),
    "vfnmadd231ps": ("231", "fnmadd", False),
    "vfnmsub132ps": ("132", "fnmsub", False),
    "vfnmsub213ps": ("213", "fnmsub", False),
    "vfnmsub231ps": ("231", "fnmsub", False),
    "vfmadd132ss": ("132", "fmadd", True),
    "vfmadd213ss": ("213", "fmadd", True),
    "vfmadd231ss": ("231", "fmadd", True),
    "vfmsub132ss": ("132", "fmsub", True),
    "vfmsub213ss": ("213", "fmsub", True),
    "vfmsub231ss": ("231", "fmsub", True),
    "vfnmadd132ss": ("132", "fnmadd", True),
    "vfnmadd213ss": ("213", "fnmadd", True),
    "vfnmadd231ss": ("231", "fnmadd", True),
    "vfnmsub132ss": ("132", "fnmsub", True),
    "vfnmsub213ss": ("213", "fnmsub", True),
    "vfnmsub231ss": ("231", "fnmsub", True),
    "vfmaddsub132ps": ("132", "fmaddsub", False),
    "vfmaddsub213ps": ("213", "fmaddsub", False),
    "vfmaddsub231ps": ("231", "fmaddsub", False),
    "vfmsubadd132ps": ("132", "fmsubadd", False),
    "vfmsubadd213ps": ("213", "fmsubadd", False),
    "vfmsubadd231ps": ("231", "fmsubadd", False),
}
_FMA_MNEMS = frozenset(_FMA_ORDER_SIGN.keys())

_SHUF_BLEND_DP_MNEMS = frozenset({
    "shufps", "vshufps",
    "blendps", "vblendps",
    "blendvps", "vblendvps",
    "dpps", "vdpps",
    "vpermilps",
    "vinsertf128", "vextractf128", "vperm2f128",
    "vbroadcastss", "vbroadcastf128",
    "vzeroupper",
})

_UCOMI_MNEMS = frozenset({"ucomiss", "vucomiss", "comiss", "vcomiss"})
_MISC_VEC_MNEMS = frozenset({"movd", "vmovd", "movmskps", "vmovmskps"})

# Capstone emits alias mnemonics for cmpps/cmpss/vcmpps/vcmpss with avx_cc = imm8 + 1.
_CMP_SUFFIXES = [
    "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord",
    "eq_uq", "nge", "ngt", "false", "neq_oq", "ge", "gt", "true",
    "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq", "nle_uq", "ord_s",
    "eq_us", "nge_uq", "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq", "true_us",
]
_CMP_MNEM_TO_PRED: Dict[str, Tuple[int, bool, bool]] = {}  # mnem -> (pred, is_vex, is_scalar)
for _pred, _suf in enumerate(_CMP_SUFFIXES):
    _CMP_MNEM_TO_PRED[f"vcmp{_suf}ps"] = (_pred, True, False)
    _CMP_MNEM_TO_PRED[f"vcmp{_suf}ss"] = (_pred, True, True)
    if _pred < 8:
        _CMP_MNEM_TO_PRED[f"cmp{_suf}ps"] = (_pred, False, False)
        _CMP_MNEM_TO_PRED[f"cmp{_suf}ss"] = (_pred, False, True)
_CMP_MNEM_TO_PRED["vcmpps"] = (-1, True, False)
_CMP_MNEM_TO_PRED["vcmpss"] = (-1, True, True)
_CMP_MNEM_TO_PRED["cmpps"] = (-1, False, False)
_CMP_MNEM_TO_PRED["cmpss"] = (-1, False, True)
_CMP_MNEMS = frozenset(_CMP_MNEM_TO_PRED.keys())

SUPPORTED_VECTOR_MNEMONICS: frozenset[str] = (
    _MOVE_PACKED_MNEMS
    | _MOVE_SCALAR_MNEMS
    | _MOVE_SHUF_SIMPLE_MNEMS
    | _BIN_PS_MNEMS
    | _BIN_SS_MNEMS
    | _UNARY_SQRT_MNEMS
    | _BITWISE_PS_MNEMS
    | _FMA_MNEMS
    | _SHUF_BLEND_DP_MNEMS
    | _UCOMI_MNEMS
    | _MISC_VEC_MNEMS
    | _CMP_MNEMS
)

SUPPORTED_MNEMONICS: frozenset[str] = pilot.SUPPORTED_MNEMONICS | SUPPORTED_VECTOR_MNEMONICS


class CoffParseError(pilot.LiftError):
    """Raised when an input file cannot be parsed as an x86-64 COFF object."""


@dataclasses.dataclass(frozen=True)
class CoffRelocation:
    address: int         # synthetic VA of relocation field
    symbol_name: str
    symbol_section: int  # 1-based section index, 0 if undefined/external
    symbol_value: int    # offset inside symbol_section
    reloc_type: int
    section_name: str
    section_is_rodata: bool
    section_is_code: bool


@dataclasses.dataclass(frozen=True)
class CoffRodataSection:
    section_index: int  # 1-based
    name: str
    base_va: int
    data: bytes


@dataclasses.dataclass(frozen=True)
class CoffFunction:
    name: str
    section_index: int  # 1-based
    address: int        # synthetic VA
    size: int
    code: bytes
    relocations: Tuple[CoffRelocation, ...]


@dataclasses.dataclass(frozen=True)
class CoffObject:
    functions: Tuple[CoffFunction, ...]
    rodata_sections: Tuple[CoffRodataSection, ...]
    rodata_base_va: int
    rodata_blob: bytes
    rodata_offsets: Mapping[int, int]  # section_index -> offset in rodata_blob


def _read_coff_name(raw8: bytes, strtab: bytes) -> str:
    if raw8[:4] == b"\x00\x00\x00\x00":
        str_off = struct.unpack_from("<I", raw8, 4)[0]
        if str_off >= len(strtab):
            raise CoffParseError(f"COFF string table offset out of bounds: {str_off}")
        end = strtab.find(b"\x00", str_off)
        if end == -1:
            raise CoffParseError(f"unterminated COFF string at offset {str_off}")
        return strtab[str_off:end].decode("utf-8", errors="replace")
    return raw8.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def parse_coff_object(
    source: Union[str, pathlib.Path, bytes, bytearray],
) -> CoffObject:
    """Parse an x86-64 COFF .obj file, extracting .text functions and .rdata pools."""
    data = pathlib.Path(source).read_bytes() if isinstance(source, (str, pathlib.Path)) else bytes(source)
    if len(data) < 20:
        raise CoffParseError("file too small to be a COFF object")

    machine, nsects, _ts, symtab_off, nsyms, opt_hdr_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, 0
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise CoffParseError(
            f"unsupported COFF machine 0x{machine:04x} (expected x86-64 0x{IMAGE_FILE_MACHINE_AMD64:04x})"
        )
    if opt_hdr_size != 0:
        raise CoffParseError(f"unexpected COFF optional header size {opt_hdr_size} (expected 0 for .obj)")

    sect_hdr_off = 20
    if sect_hdr_off + nsects * 40 > len(data):
        raise CoffParseError("COFF section table extends past end of file")

    strtab_off = symtab_off + nsyms * 18
    if symtab_off == 0 or strtab_off + 4 > len(data):
        raise CoffParseError("COFF symbol/string table missing or truncated")
    strtab_size = struct.unpack_from("<I", data, strtab_off)[0]
    if strtab_off + strtab_size > len(data):
        raise CoffParseError("COFF string table extends past end of file")
    strtab = data[strtab_off : strtab_off + strtab_size]

    # Parse symbols preserving aux record indices.
    sym_info: Dict[int, Tuple[str, int, int, int, int]] = {}  # idx -> (name, value, sect_num, type, sclass)
    idx = 0
    while idx < nsyms:
        off = symtab_off + idx * 18
        if off + 18 > len(data):
            raise CoffParseError("COFF symbol table truncated")
        raw8 = data[off : off + 8]
        value, sect_num, sym_type, sclass, naux = struct.unpack_from("<IhHBB", data, off + 8)
        name = _read_coff_name(raw8, strtab)
        sym_info[idx] = (name, value, sect_num, sym_type, sclass)
        idx += 1 + naux

    # First pass over section headers.
    sect_headers: List[Tuple[int, str, int, int, int, int, int]] = []
    sect_flags: Dict[int, Tuple[str, bool, bool]] = {}  # 1-based idx -> (name, is_code, is_rodata)
    for s_idx in range(nsects):
        so = sect_hdr_off + s_idx * 40
        sect_name = _read_coff_name(data[so : so + 8], strtab)
        _vsize, _vaddr, raw_size, raw_ptr, rel_ptr, _ln_ptr, nreloc, _nln, chars = struct.unpack_from(
            "<IIIIIIHHI", data, so + 8
        )
        is_code = (sect_name == ".text" or sect_name.startswith(".text$")) and bool(
            chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)
        )
        is_rodata = (
            (sect_name == ".rdata" or sect_name.startswith(".rdata$"))
            and bool(chars & IMAGE_SCN_CNT_INITIALIZED_DATA)
            and bool(chars & IMAGE_SCN_MEM_READ)
            and not bool(chars & IMAGE_SCN_MEM_WRITE)
            and not bool(chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA)
            and not bool(chars & IMAGE_SCN_MEM_EXECUTE)
        )
        sect_num_1 = s_idx + 1
        sect_headers.append((sect_num_1, sect_name, raw_size, raw_ptr, rel_ptr, nreloc, chars))
        sect_flags[sect_num_1] = (sect_name, is_code, is_rodata)

    # Assign synthetic virtual addresses for code sections.
    code_sections: List[Tuple[int, str, int, bytes, int, int]] = []
    synth_code_va = 0
    for sect_num_1, sect_name, raw_size, raw_ptr, rel_ptr, nreloc, _chars in sect_headers:
        _, is_code, _ = sect_flags[sect_num_1]
        if not is_code or raw_size == 0:
            continue
        if raw_ptr + raw_size > len(data):
            raise CoffParseError(f"section '{sect_name}' extends past end of file")
        if rel_ptr + nreloc * 10 > len(data):
            raise CoffParseError(f"relocations for '{sect_name}' extend past end of file")
        code_sections.append((sect_num_1, sect_name, synth_code_va, data[raw_ptr : raw_ptr + raw_size], rel_ptr, nreloc))
        synth_code_va += (raw_size + 15) & ~15

    # Assign synthetic virtual addresses for read-only data sections strictly above stack window.
    rodata_base_va = _STACK_WINDOW_SIZE + ((synth_code_va + _RODATA_ALIGN - 1) & ~(_RODATA_ALIGN - 1))
    rodata_blob = bytearray()
    rodata_offsets: Dict[int, int] = {}
    rodata_sections: List[CoffRodataSection] = []
    for sect_num_1, sect_name, raw_size, raw_ptr, _rel_ptr, _nreloc, _chars in sect_headers:
        _, _, is_rodata = sect_flags[sect_num_1]
        if not is_rodata or raw_size == 0:
            continue
        if raw_ptr + raw_size > len(data):
            raise CoffParseError(f"section '{sect_name}' extends past end of file")
        # Align each rodata slice to 32 bytes for AVX 256-bit cleanliness.
        pad = (-len(rodata_blob)) & 31
        if pad:
            rodata_blob.extend(b"\x00" * pad)
        off = len(rodata_blob)
        sec_data = data[raw_ptr : raw_ptr + raw_size]
        rodata_blob.extend(sec_data)
        rodata_offsets[sect_num_1] = off
        rodata_sections.append(
            CoffRodataSection(
                section_index=sect_num_1,
                name=sect_name,
                base_va=rodata_base_va + off,
                data=sec_data,
            )
        )

    # Extract functions and relocations.
    functions: List[CoffFunction] = []
    for sect_num_1, _sect_name, base_va, sect_bytes, rel_ptr, nreloc in code_sections:
        raw_size = len(sect_bytes)
        sect_relocs: List[CoffRelocation] = []
        for r_i in range(nreloc):
            r_va, r_sym_idx, r_type = struct.unpack_from("<IIH", data, rel_ptr + r_i * 10)
            if r_sym_idx not in sym_info:
                raise CoffParseError(f"relocation references invalid symbol index {r_sym_idx}")
            s_name, s_val, s_sect, _s_type, _s_class = sym_info[r_sym_idx]
            if s_sect > 0 and s_sect in sect_flags:
                t_sname, t_code, t_ro = sect_flags[s_sect]
            else:
                t_sname, t_code, t_ro = ("<extern>", False, False)
            sect_relocs.append(
                CoffRelocation(
                    address=base_va + r_va,
                    symbol_name=s_name,
                    symbol_section=s_sect,
                    symbol_value=s_val,
                    reloc_type=r_type,
                    section_name=t_sname,
                    section_is_rodata=t_ro,
                    section_is_code=t_code,
                )
            )

        sect_syms: List[Tuple[int, str]] = []
        seen_offs: Set[int] = set()
        for _sym_i, (s_name, val, sec_n, sym_type, sclass) in sym_info.items():
            if sec_n != sect_num_1:
                continue
            if not s_name or s_name.startswith((".", "$", "@")):
                continue
            is_fn = ((sym_type >> 4) == 0x2) or sclass == IMAGE_SYM_CLASS_EXTERNAL
            if not is_fn or sclass not in (IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC):
                continue
            if val < 0 or val >= raw_size or val in seen_offs:
                continue
            seen_offs.add(val)
            sect_syms.append((val, s_name))

        sect_syms.sort(key=lambda t: t[0])
        for i, (off_start, f_name) in enumerate(sect_syms):
            off_end = sect_syms[i + 1][0] if i + 1 < len(sect_syms) else raw_size
            f_start = base_va + off_start
            f_end = base_va + off_end
            fn_relocs = tuple(r for r in sect_relocs if f_start <= r.address < f_end)
            functions.append(
                CoffFunction(
                    name=f_name,
                    section_index=sect_num_1,
                    address=f_start,
                    size=off_end - off_start,
                    code=sect_bytes[off_start:off_end],
                    relocations=fn_relocs,
                )
            )

    if not functions:
        raise CoffParseError("no defined code function symbols found in COFF .text section(s)")
    return CoffObject(
        functions=tuple(functions),
        rodata_sections=tuple(rodata_sections),
        rodata_base_va=rodata_base_va,
        rodata_blob=bytes(rodata_blob),
        rodata_offsets=rodata_offsets,
    )


def _decode_exact(code: bytes, fn_name: str, base_address: int) -> List[capstone.CsInsn]:
    """Decode x86-64 bytes strictly with Capstone, failing on any gap or invalid byte."""
    if not code:
        raise pilot.UnsupportedInstructionError(fn_name, base_address, b"", "<empty>", "", "empty code buffer")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    insns: List[capstone.CsInsn] = []
    pos = 0
    end = len(code)
    while pos < end:
        decoded = list(md.disasm(code[pos:], base_address + pos, count=1))
        if not decoded:
            rem = code[pos : min(pos + 15, end)]
            raise pilot.UnsupportedInstructionError(
                fn_name, base_address + pos, rem, "<invalid>", "",
                "Capstone could not decode instruction bytes",
            )
        insn = decoded[0]
        if insn.address != base_address + pos or insn.size <= 0:
            rem = code[pos : min(pos + 15, end)]
            raise pilot.UnsupportedInstructionError(
                fn_name, base_address + pos, rem, "<invalid>", "",
                "non-contiguous decode offset from Capstone",
            )
        insns.append(insn)
        pos += insn.size
    return insns


def _vec_reg_info(insn: capstone.CsInsn, reg_id: int, fn_name: str) -> Tuple[int, int]:
    rname = insn.reg_name(reg_id)
    if rname not in _VEC_REG_INFO:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"unsupported vector register '{rname}' (only xmm0..15 / ymm0..15 float32 supported)",
        )
    return _VEC_REG_INFO[rname]


def _resolve_rodata_reloc(
    insn: capstone.CsInsn,
    mem_op: cs_x86.X86Op,
    rel: Optional[CoffRelocation],
    coff_obj: Optional[CoffObject],
    access_bytes: int,
    fn_name: str,
) -> Optional[str]:
    """If mem_op is RIP-relative, validate it targets read-only COFF data in-bounds."""
    if mem_op.mem.base == 0 or insn.reg_name(mem_op.mem.base) != "rip":
        return None
    if mem_op.mem.segment != 0:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"segment override '{insn.reg_name(mem_op.mem.segment)}' not supported",
        )
    if mem_op.mem.index != 0:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            "RIP-relative addressing with index register not supported",
        )
    if rel is None or coff_obj is None:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            "RIP-relative memory operand without validated COFF .rdata relocation",
        )
    if rel.reloc_type != IMAGE_REL_AMD64_REL32:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"unsupported relocation type 0x{rel.reloc_type:04x} for RIP-relative operand",
        )
    if not rel.section_is_rodata or rel.symbol_section not in coff_obj.rodata_offsets:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"RIP-relative target '{rel.symbol_name}' in section '{rel.section_name}' is not read-only .rdata",
        )
    # Extract signed 32-bit addend stored in the instruction's relocation slot.
    rel_off = rel.address - insn.address
    if rel_off < 0 or rel_off + 4 > insn.size:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            "relocation slot out of bounds inside instruction bytes",
        )
    addend = struct.unpack_from("<i", insn.bytes, rel_off)[0]
    sec_off = coff_obj.rodata_offsets[rel.symbol_section]
    ro_sec = next(s for s in coff_obj.rodata_sections if s.section_index == rel.symbol_section)
    target_in_sec = rel.symbol_value + addend
    if target_in_sec < 0 or target_in_sec + access_bytes > len(ro_sec.data):
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"RIP-relative load of {access_bytes}B at '{rel.symbol_name}'+{addend} out of bounds for .rdata ({len(ro_sec.data)}B)",
        )
    target_va = coff_obj.rodata_base_va + sec_off + target_in_sec
    return f"0x{target_va:x}ULL"


def _mem_addr_vec(
    insn: capstone.CsInsn,
    mem_op: cs_x86.X86Op,
    rel: Optional[CoffRelocation],
    coff_obj: Optional[CoffObject],
    access_bytes: int,
    fn_name: str,
) -> str:
    ro_va = _resolve_rodata_reloc(insn, mem_op, rel, coff_obj, access_bytes, fn_name)
    if ro_va is not None:
        return ro_va
    return pilot._mem_addr_expr(insn, mem_op, fn_name)


def _read_f32x4(
    insn: capstone.CsInsn,
    op: cs_x86.X86Op,
    rel: Optional[CoffRelocation],
    coff_obj: Optional[CoffObject],
    fn_name: str,
    lane: str = "lo",
) -> str:
    if op.type == cs_x86.X86_OP_REG:
        idx, _bits = _vec_reg_info(insn, op.reg, fn_name)
        return f"st->ymm[{idx}].{lane}"
    if op.type == cs_x86.X86_OP_MEM:
        bytes_needed = 32 if op.size == 32 else 16
        addr = _mem_addr_vec(insn, op, rel, coff_obj, bytes_needed, fn_name)
        if lane == "hi":
            return f"x64v_load_f32x4(st, ({addr}) + 16ULL)"
        return f"x64v_load_f32x4(st, {addr})"
    raise pilot.UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
        f"unsupported source operand type {op.type}",
    )


def _read_scalar_f32(
    insn: capstone.CsInsn,
    op: cs_x86.X86Op,
    rel: Optional[CoffRelocation],
    coff_obj: Optional[CoffObject],
    fn_name: str,
) -> str:
    if op.type == cs_x86.X86_OP_REG:
        idx, _bits = _vec_reg_info(insn, op.reg, fn_name)
        return f"vgetq_lane_f32(st->ymm[{idx}].lo, 0)"
    if op.type == cs_x86.X86_OP_MEM:
        addr = _mem_addr_vec(insn, op, rel, coff_obj, 4, fn_name)
        return f"x64v_load_f32(st, {addr})"
    raise pilot.UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
        f"unsupported scalar float operand type {op.type}",
    )


def _write_ymm_lo(dst_idx: int, expr: str, zero_upper: bool) -> List[str]:
    stmts = [f"st->ymm[{dst_idx}].lo = ({expr});"]
    if zero_upper:
        stmts.append(f"st->ymm[{dst_idx}].hi = vdupq_n_f32(0.0f);")
    return stmts


def _write_ymm_256(dst_idx: int, lo_expr: str, hi_expr: str) -> List[str]:
    return [
        f"{{ float32x4_t _lo = ({lo_expr}); float32x4_t _hi = ({hi_expr});",
        f"  st->ymm[{dst_idx}].lo = _lo; st->ymm[{dst_idx}].hi = _hi; }}",
    ]


def _neon_bin_ps(base: str, a: str, b: str) -> str:
    if base == "addps":
        return f"vaddq_f32({a}, {b})"
    if base == "subps":
        return f"vsubq_f32({a}, {b})"
    if base == "mulps":
        return f"vmulq_f32({a}, {b})"
    if base == "divps":
        return f"vdivq_f32({a}, {b})"
    if base == "minps":
        # Exact x86 MINPS: (a < b) ? a : b (returns b on NaN or +/-0 equality!)
        return f"vbslq_f32(vcltq_f32({a}, {b}), {a}, {b})"
    if base == "maxps":
        # Exact x86 MAXPS: (a > b) ? a : b (returns b on NaN or +/-0 equality!)
        return f"vbslq_f32(vcgtq_f32({a}, {b}), {a}, {b})"
    if base == "haddps":
        return f"vpaddq_f32({a}, {b})"
    if base == "hsubps":
        return f"vsubq_f32(vuzp1q_f32({a}, {b}), vuzp2q_f32({a}, {b}))"
    raise ValueError(f"unexpected packed op {base}")


def _scalar_bin_ss(base: str, a: str, b: str) -> str:
    if base == "addss":
        return f"(({a}) + ({b}))"
    if base == "subss":
        return f"(({a}) - ({b}))"
    if base == "mulss":
        return f"(({a}) * ({b}))"
    if base == "divss":
        return f"(({a}) / ({b}))"
    if base == "minss":
        return f"((({a}) < ({b})) ? ({a}) : ({b}))"
    if base == "maxss":
        return f"((({a}) > ({b})) ? ({a}) : ({b}))"
    raise ValueError(f"unexpected scalar op {base}")


def _neon_bit_ps(base: str, a: str, b: str) -> str:
    au = f"vreinterpretq_u32_f32({a})"
    bu = f"vreinterpretq_u32_f32({b})"
    if base == "xorps":
        return f"vreinterpretq_f32_u32(veorq_u32({au}, {bu}))"
    if base == "andps":
        return f"vreinterpretq_f32_u32(vandq_u32({au}, {bu}))"
    if base == "andnps":
        # x86 ANDNPS: (~dst) & src = src & ~dst = vbicq_u32(src, dst)
        return f"vreinterpretq_f32_u32(vbicq_u32({bu}, {au}))"
    if base == "orps":
        return f"vreinterpretq_f32_u32(vorrq_u32({au}, {bu}))"
    raise ValueError(f"unexpected bitwise op {base}")


def _neon_fma(kind: str, a: str, b: str, c: str) -> str:
    # ARM NEON vfmaq_f32(addend, x, y) = x*y + addend
    # ARM NEON vfmsq_f32(addend, x, y) = addend - x*y = -(x*y) + addend
    if kind == "fmadd":
        return f"vfmaq_f32({c}, {a}, {b})"
    if kind == "fmsub":
        return f"vfmaq_f32(vnegq_f32({c}), {a}, {b})"
    if kind == "fnmadd":
        return f"vfmsq_f32({c}, {a}, {b})"
    if kind == "fnmsub":
        return f"vfmsq_f32(vnegq_f32({c}), {a}, {b})"
    if kind == "fmaddsub":
        return f"x64v_fmaddsub({a}, {b}, {c})"
    if kind == "fmsubadd":
        return f"x64v_fmsubadd({a}, {b}, {c})"
    raise ValueError(f"unexpected FMA kind {kind}")


def _scalar_fma(kind: str, a: str, b: str, c: str) -> str:
    if kind == "fmadd":
        return f"fmaf({a}, {b}, {c})"
    if kind == "fmsub":
        return f"fmaf({a}, {b}, -({c}))"
    if kind == "fnmadd":
        return f"fmaf(-({a}), {b}, {c})"
    if kind == "fnmsub":
        return f"fmaf(-({a}), {b}, -({c}))"
    raise ValueError(f"unexpected FMA kind {kind}")


def _check_evex_rejected(insn: capstone.CsInsn, fn_name: str) -> None:
    # Reject EVEX (512-bit / masking) and any zmm/k-register operand.
    for op in insn.operands:
        if op.type == cs_x86.X86_OP_REG:
            rname = insn.reg_name(op.reg)
            if rname.startswith(("zmm", "k", "mm", "st")):
                raise pilot.UnsupportedInstructionError(
                    fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                    f"unsupported register class '{rname}'",
                )
    if insn.bytes and insn.bytes[0] == 0x62:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            "EVEX (AVX-512) encoding not supported",
        )


def _lift_vector_instruction(
    insn: capstone.CsInsn,
    *,
    fn_name: str,
    rel: Optional[CoffRelocation],
    coff_obj: Optional[CoffObject],
) -> List[str]:
    _check_evex_rejected(insn, fn_name)
    mnem = insn.mnemonic
    ops = insn.operands
    if insn.prefix[0] in (0xF0, 0xF2, 0xF3):
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, mnem, insn.op_str,
            f"prefix 0x{insn.prefix[0]:02x} not supported on vector instruction",
        )

    # VZEROUPPER
    if mnem == "vzeroupper":
        if ops:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "unexpected operands")
        return ["x64v_zeroupper(st);"]

    # MOVAPS / MOVUPS / MOVDQA / MOVDQU (SSE + AVX 128/256)
    if mnem in _MOVE_PACKED_MNEMS:
        is_vex = mnem.startswith("v")
        if len(ops) != 2:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        dst, src = ops
        if dst.type == cs_x86.X86_OP_REG:
            d_idx, d_bits = _vec_reg_info(insn, dst.reg, fn_name)
            if d_bits == 256:
                if not is_vex:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "256-bit requires VEX")
                if src.type == cs_x86.X86_OP_REG:
                    s_idx, s_bits = _vec_reg_info(insn, src.reg, fn_name)
                    if s_bits != 256:
                        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "mismatched vector widths")
                    return [f"st->ymm[{d_idx}] = st->ymm[{s_idx}];"]
                if src.type == cs_x86.X86_OP_MEM:
                    addr = _mem_addr_vec(insn, src, rel, coff_obj, 32, fn_name)
                    return [f"st->ymm[{d_idx}] = x64v_load_f32x8(st, {addr});"]
            else:
                if src.type == cs_x86.X86_OP_REG:
                    s_idx, s_bits = _vec_reg_info(insn, src.reg, fn_name)
                    if s_bits != 128:
                        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "mismatched vector widths")
                    return _write_ymm_lo(d_idx, f"st->ymm[{s_idx}].lo", zero_upper=is_vex)
                if src.type == cs_x86.X86_OP_MEM:
                    addr = _mem_addr_vec(insn, src, rel, coff_obj, 16, fn_name)
                    return _write_ymm_lo(d_idx, f"x64v_load_f32x4(st, {addr})", zero_upper=is_vex)
        elif dst.type == cs_x86.X86_OP_MEM and src.type == cs_x86.X86_OP_REG:
            s_idx, s_bits = _vec_reg_info(insn, src.reg, fn_name)
            if s_bits == 256:
                addr = _mem_addr_vec(insn, dst, rel, coff_obj, 32, fn_name)
                return [f"x64v_store_f32x8(st, {addr}, st->ymm[{s_idx}]);"]
            addr = _mem_addr_vec(insn, dst, rel, coff_obj, 16, fn_name)
            return [f"x64v_store_f32x4(st, {addr}, st->ymm[{s_idx}].lo);"]
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "unsupported operand form")

    # MOVSS / VMOVSS
    if mnem in _MOVE_SCALAR_MNEMS:
        is_vex = mnem.startswith("v")
        if is_vex and len(ops) == 3:
            dst, s1, s2 = ops
            d_idx, d_bits = _vec_reg_info(insn, dst.reg, fn_name)
            s1_idx, s1_bits = _vec_reg_info(insn, s1.reg, fn_name)
            s2_idx, s2_bits = _vec_reg_info(insn, s2.reg, fn_name)
            if d_bits != 128 or s1_bits != 128 or s2_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "vmovss requires xmm registers")
            return _write_ymm_lo(
                d_idx,
                f"vsetq_lane_f32(vgetq_lane_f32(st->ymm[{s2_idx}].lo, 0), st->ymm[{s1_idx}].lo, 0)",
                zero_upper=True,
            )
        if len(ops) == 2:
            dst, src = ops
            if dst.type == cs_x86.X86_OP_REG and src.type == cs_x86.X86_OP_REG:
                if is_vex:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "unexpected 2-op reg/reg vmovss")
                d_idx, d_bits = _vec_reg_info(insn, dst.reg, fn_name)
                s_idx, s_bits = _vec_reg_info(insn, src.reg, fn_name)
                if d_bits != 128 or s_bits != 128:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movss requires xmm")
                return _write_ymm_lo(
                    d_idx,
                    f"vsetq_lane_f32(vgetq_lane_f32(st->ymm[{s_idx}].lo, 0), st->ymm[{d_idx}].lo, 0)",
                    zero_upper=False,
                )
            if dst.type == cs_x86.X86_OP_REG and src.type == cs_x86.X86_OP_MEM:
                d_idx, d_bits = _vec_reg_info(insn, dst.reg, fn_name)
                if d_bits != 128:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movss load requires xmm")
                addr = _mem_addr_vec(insn, src, rel, coff_obj, 4, fn_name)
                return _write_ymm_lo(
                    d_idx,
                    f"vsetq_lane_f32(x64v_load_f32(st, {addr}), vdupq_n_f32(0.0f), 0)",
                    zero_upper=is_vex,
                )
            if dst.type == cs_x86.X86_OP_MEM and src.type == cs_x86.X86_OP_REG:
                s_idx, s_bits = _vec_reg_info(insn, src.reg, fn_name)
                if s_bits != 128:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movss store requires xmm")
                addr = _mem_addr_vec(insn, dst, rel, coff_obj, 4, fn_name)
                return [f"x64v_store_f32(st, {addr}, vgetq_lane_f32(st->ymm[{s_idx}].lo, 0));"]
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "unsupported movss form")

    # VBROADCASTSS / VBROADCASTF128
    if mnem == "vbroadcastss":
        if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected reg, reg/mem32")
        d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
        s = _read_scalar_f32(insn, ops[1], rel, coff_obj, fn_name)
        if d_bits == 256:
            return [
                f"{{ float32x4_t _b = vdupq_n_f32({s});",
                f"  st->ymm[{d_idx}].lo = _b; st->ymm[{d_idx}].hi = _b; }}",
            ]
        return _write_ymm_lo(d_idx, f"vdupq_n_f32({s})", zero_upper=True)

    if mnem == "vbroadcastf128":
        if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG or ops[1].type != cs_x86.X86_OP_MEM:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected ymm, mem128")
        d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
        if d_bits != 256:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "vbroadcastf128 requires ymm")
        addr = _mem_addr_vec(insn, ops[1], rel, coff_obj, 16, fn_name)
        return [
            f"{{ float32x4_t _b = x64v_load_f32x4(st, {addr});",
            f"  st->ymm[{d_idx}].lo = _b; st->ymm[{d_idx}].hi = _b; }}",
        ]

    # Packed binary arithmetic & bitwise ops
    if mnem in _BIN_PS_MNEMS or mnem in _BITWISE_PS_MNEMS:
        is_vex = mnem.startswith("v")
        base = mnem[1:] if is_vex else mnem
        fn_expr = _neon_bin_ps if mnem in _BIN_PS_MNEMS else _neon_bit_ps
        if is_vex:
            if len(ops) != 3 or ops[0].type != cs_x86.X86_OP_REG or ops[1].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands (reg, reg, reg/mem)")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, s1_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
            if d_bits != s1_bits:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "mismatched vector widths")
            if d_bits == 256:
                lo_e = fn_expr(base, f"st->ymm[{s1_idx}].lo", _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo"))
                hi_e = fn_expr(base, f"st->ymm[{s1_idx}].hi", _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "hi"))
                return _write_ymm_256(d_idx, lo_e, hi_e)
            return _write_ymm_lo(
                d_idx,
                fn_expr(base, f"st->ymm[{s1_idx}].lo", _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo")),
                zero_upper=True,
            )
        else:
            if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands (xmm, xmm/mem)")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            if d_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "SSE requires xmm")
            return _write_ymm_lo(
                d_idx,
                fn_expr(base, f"st->ymm[{d_idx}].lo", _read_f32x4(insn, ops[1], rel, coff_obj, fn_name, "lo")),
                zero_upper=False,
            )

    # Scalar binary float32 ops (*ss)
    if mnem in _BIN_SS_MNEMS:
        is_vex = mnem.startswith("v")
        base = mnem[1:] if is_vex else mnem
        if is_vex:
            if len(ops) != 3 or ops[0].type != cs_x86.X86_OP_REG or ops[1].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, s1_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
            if d_bits != 128 or s1_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "scalar ss requires xmm")
            a = f"vgetq_lane_f32(st->ymm[{s1_idx}].lo, 0)"
            b = _read_scalar_f32(insn, ops[2], rel, coff_obj, fn_name)
            return _write_ymm_lo(
                d_idx,
                f"vsetq_lane_f32({_scalar_bin_ss(base, a, b)}, st->ymm[{s1_idx}].lo, 0)",
                zero_upper=True,
            )
        else:
            if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            if d_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "scalar ss requires xmm")
            a = f"vgetq_lane_f32(st->ymm[{d_idx}].lo, 0)"
            b = _read_scalar_f32(insn, ops[1], rel, coff_obj, fn_name)
            return _write_ymm_lo(
                d_idx,
                f"vsetq_lane_f32({_scalar_bin_ss(base, a, b)}, st->ymm[{d_idx}].lo, 0)",
                zero_upper=False,
            )

    # SQRTPS / SQRTSS
    if mnem in _UNARY_SQRT_MNEMS:
        is_vex = mnem.startswith("v")
        is_scalar = mnem.endswith("ss")
        if is_scalar:
            if is_vex:
                if len(ops) != 3 or ops[0].type != cs_x86.X86_OP_REG or ops[1].type != cs_x86.X86_OP_REG:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
                d_idx, _ = _vec_reg_info(insn, ops[0].reg, fn_name)
                s1_idx, _ = _vec_reg_info(insn, ops[1].reg, fn_name)
                s2 = _read_scalar_f32(insn, ops[2], rel, coff_obj, fn_name)
                return _write_ymm_lo(d_idx, f"vsetq_lane_f32(sqrtf({s2}), st->ymm[{s1_idx}].lo, 0)", zero_upper=True)
            if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
            d_idx, _ = _vec_reg_info(insn, ops[0].reg, fn_name)
            s = _read_scalar_f32(insn, ops[1], rel, coff_obj, fn_name)
            return _write_ymm_lo(d_idx, f"vsetq_lane_f32(sqrtf({s}), st->ymm[{d_idx}].lo, 0)", zero_upper=False)
        else:
            if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            if d_bits == 256:
                lo_e = f"vsqrtq_f32({_read_f32x4(insn, ops[1], rel, coff_obj, fn_name, 'lo')})"
                hi_e = f"vsqrtq_f32({_read_f32x4(insn, ops[1], rel, coff_obj, fn_name, 'hi')})"
                return _write_ymm_256(d_idx, lo_e, hi_e)
            return _write_ymm_lo(
                d_idx,
                f"vsqrtq_f32({_read_f32x4(insn, ops[1], rel, coff_obj, fn_name, 'lo')})",
                zero_upper=is_vex,
            )

    # FMA3 float32 (132 / 213 / 231, packed 128/256 & scalar ss)
    if mnem in _FMA_MNEMS:
        order, kind, is_scalar = _FMA_ORDER_SIGN[mnem]
        if len(ops) != 3 or ops[0].type != cs_x86.X86_OP_REG or ops[1].type != cs_x86.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
        d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
        s1_idx, s1_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
        if d_bits != s1_bits:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "mismatched vector widths")
        if is_scalar:
            if d_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "scalar FMA requires xmm")
            d0 = f"vgetq_lane_f32(st->ymm[{d_idx}].lo, 0)"
            s1_0 = f"vgetq_lane_f32(st->ymm[{s1_idx}].lo, 0)"
            s2_0 = _read_scalar_f32(insn, ops[2], rel, coff_obj, fn_name)
            if order == "132":
                a, b, c = d0, s2_0, s1_0
            elif order == "213":
                a, b, c = s1_0, d0, s2_0
            else:
                a, b, c = s1_0, s2_0, d0
            return _write_ymm_lo(
                d_idx,
                f"vsetq_lane_f32({_scalar_fma(kind, a, b, c)}, st->ymm[{d_idx}].lo, 0)",
                zero_upper=True,
            )
        else:
            if d_bits == 256:
                lo_s2 = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo")
                hi_s2 = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "hi")
                if order == "132":
                    lo_e = _neon_fma(kind, f"st->ymm[{d_idx}].lo", lo_s2, f"st->ymm[{s1_idx}].lo")
                    hi_e = _neon_fma(kind, f"st->ymm[{d_idx}].hi", hi_s2, f"st->ymm[{s1_idx}].hi")
                elif order == "213":
                    lo_e = _neon_fma(kind, f"st->ymm[{s1_idx}].lo", f"st->ymm[{d_idx}].lo", lo_s2)
                    hi_e = _neon_fma(kind, f"st->ymm[{s1_idx}].hi", f"st->ymm[{d_idx}].hi", hi_s2)
                else:
                    lo_e = _neon_fma(kind, f"st->ymm[{s1_idx}].lo", lo_s2, f"st->ymm[{d_idx}].lo")
                    hi_e = _neon_fma(kind, f"st->ymm[{s1_idx}].hi", hi_s2, f"st->ymm[{d_idx}].hi")
                return _write_ymm_256(d_idx, lo_e, hi_e)
            s2_lo = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo")
            if order == "132":
                lo_e = _neon_fma(kind, f"st->ymm[{d_idx}].lo", s2_lo, f"st->ymm[{s1_idx}].lo")
            elif order == "213":
                lo_e = _neon_fma(kind, f"st->ymm[{s1_idx}].lo", f"st->ymm[{d_idx}].lo", s2_lo)
            else:
                lo_e = _neon_fma(kind, f"st->ymm[{s1_idx}].lo", s2_lo, f"st->ymm[{d_idx}].lo")
            return _write_ymm_lo(d_idx, lo_e, zero_upper=True)

    # Simple lane-rearrangement moves (movhlps, movlhps, movsldup, movshdup, unpcklps, unpckhps)
    if mnem in _MOVE_SHUF_SIMPLE_MNEMS:
        is_vex = mnem.startswith("v")
        base = mnem[1:] if is_vex else mnem
        if base in ("movsldup", "movshdup"):
            if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            fn_dup = "vtrn1q_f32" if base == "movsldup" else "vtrn2q_f32"
            if d_bits == 256:
                s_lo = _read_f32x4(insn, ops[1], rel, coff_obj, fn_name, "lo")
                s_hi = _read_f32x4(insn, ops[1], rel, coff_obj, fn_name, "hi")
                return _write_ymm_256(d_idx, f"{fn_dup}({s_lo}, {s_lo})", f"{fn_dup}({s_hi}, {s_hi})")
            s_lo = _read_f32x4(insn, ops[1], rel, coff_obj, fn_name, "lo")
            return _write_ymm_lo(d_idx, f"{fn_dup}({s_lo}, {s_lo})", zero_upper=is_vex)

        if is_vex:
            if len(ops) != 3 or ops[0].type != cs_x86.X86_OP_REG or ops[1].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, s1_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
            a_lo = f"st->ymm[{s1_idx}].lo"
            a_hi = f"st->ymm[{s1_idx}].hi"
            b_op = ops[2]
        else:
            if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            a_lo = f"st->ymm[{d_idx}].lo"
            a_hi = f"st->ymm[{d_idx}].hi"
            b_op = ops[1]

        if base == "movhlps":
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            return _write_ymm_lo(d_idx, f"vcombine_f32(vget_high_f32({b_lo}), vget_high_f32({a_lo}))", zero_upper=is_vex)
        if base == "movlhps":
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            return _write_ymm_lo(d_idx, f"vcombine_f32(vget_low_f32({a_lo}), vget_low_f32({b_lo}))", zero_upper=is_vex)
        fn_unp = "vzip1q_f32" if base == "unpcklps" else "vzip2q_f32"
        if d_bits == 256:
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            b_hi = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "hi")
            return _write_ymm_256(d_idx, f"{fn_unp}({a_lo}, {b_lo})", f"{fn_unp}({a_hi}, {b_hi})")
        b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
        return _write_ymm_lo(d_idx, f"{fn_unp}({a_lo}, {b_lo})", zero_upper=is_vex)

    # SHUFPS / VSHUFPS
    if mnem in ("shufps", "vshufps"):
        is_vex = mnem.startswith("v")
        if is_vex:
            if len(ops) != 4 or ops[3].type != cs_x86.X86_OP_IMM:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 4 operands ending in imm8")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, _ = _vec_reg_info(insn, ops[1].reg, fn_name)
            imm = ops[3].imm & 0xFF
            a_lo, a_hi = f"st->ymm[{s1_idx}].lo", f"st->ymm[{s1_idx}].hi"
            b_op = ops[2]
        else:
            if len(ops) != 3 or ops[2].type != cs_x86.X86_OP_IMM:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands ending in imm8")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            imm = ops[2].imm & 0xFF
            a_lo, a_hi = f"st->ymm[{d_idx}].lo", f"st->ymm[{d_idx}].hi"
            b_op = ops[1]
        if d_bits == 256:
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            b_hi = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "hi")
            return _write_ymm_256(d_idx, f"x64v_shufps({a_lo}, {b_lo}, {imm})", f"x64v_shufps({a_hi}, {b_hi}, {imm})")
        b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
        return _write_ymm_lo(d_idx, f"x64v_shufps({a_lo}, {b_lo}, {imm})", zero_upper=is_vex)

    # VPERMILPS (imm8 or var)
    if mnem == "vpermilps":
        if len(ops) != 3 or ops[0].type != cs_x86.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
        d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
        if ops[2].type == cs_x86.X86_OP_IMM:
            imm = ops[2].imm & 0xFF
            if d_bits == 256:
                a_lo = _read_f32x4(insn, ops[1], rel, coff_obj, fn_name, "lo")
                a_hi = _read_f32x4(insn, ops[1], rel, coff_obj, fn_name, "hi")
                return _write_ymm_256(d_idx, f"x64v_permilps_imm({a_lo}, {imm})", f"x64v_permilps_imm({a_hi}, {imm})")
            a_lo = _read_f32x4(insn, ops[1], rel, coff_obj, fn_name, "lo")
            return _write_ymm_lo(d_idx, f"x64v_permilps_imm({a_lo}, {imm})", zero_upper=True)
        # Variable form: dst, src1, src2
        s1_idx, _ = _vec_reg_info(insn, ops[1].reg, fn_name)
        if d_bits == 256:
            c_lo = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo")
            c_hi = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "hi")
            return _write_ymm_256(
                d_idx,
                f"x64v_permilps_var(st->ymm[{s1_idx}].lo, {c_lo})",
                f"x64v_permilps_var(st->ymm[{s1_idx}].hi, {c_hi})",
            )
        c_lo = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo")
        return _write_ymm_lo(d_idx, f"x64v_permilps_var(st->ymm[{s1_idx}].lo, {c_lo})", zero_upper=True)

    # VINSERTF128 / VEXTRACTF128 / VPERM2F128
    if mnem == "vinsertf128":
        if len(ops) != 4 or ops[3].type != cs_x86.X86_OP_IMM:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 4 operands")
        d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
        s1_idx, s1_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
        if d_bits != 256 or s1_bits != 256:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "vinsertf128 requires ymm")
        sel = ops[3].imm & 1
        s2 = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo")
        if sel == 0:
            return _write_ymm_256(d_idx, s2, f"st->ymm[{s1_idx}].hi")
        return _write_ymm_256(d_idx, f"st->ymm[{s1_idx}].lo", s2)

    if mnem == "vextractf128":
        if len(ops) != 3 or ops[2].type != cs_x86.X86_OP_IMM:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
        s_idx, s_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
        if s_bits != 256:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "vextractf128 requires ymm source")
        sel = "hi" if (ops[2].imm & 1) else "lo"
        if ops[0].type == cs_x86.X86_OP_REG:
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            if d_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "vextractf128 requires xmm dst")
            return _write_ymm_lo(d_idx, f"st->ymm[{s_idx}].{sel}", zero_upper=True)
        if ops[0].type == cs_x86.X86_OP_MEM:
            addr = _mem_addr_vec(insn, ops[0], rel, coff_obj, 16, fn_name)
            return [f"x64v_store_f32x4(st, {addr}, st->ymm[{s_idx}].{sel});"]
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "unsupported dst")

    if mnem == "vperm2f128":
        if len(ops) != 4 or ops[3].type != cs_x86.X86_OP_IMM:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 4 operands")
        d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
        s1_idx, s1_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
        if d_bits != 256 or s1_bits != 256:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "vperm2f128 requires ymm")
        imm = ops[3].imm & 0xFF
        s2_lo = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "lo")
        s2_hi = _read_f32x4(insn, ops[2], rel, coff_obj, fn_name, "hi")
        return [
            f"st->ymm[{d_idx}] = x64v_perm2f128(st->ymm[{s1_idx}], (X64Ymm){{ {s2_lo}, {s2_hi} }}, {imm});"
        ]

    # BLENDPS / VBLENDPS
    if mnem in ("blendps", "vblendps"):
        is_vex = mnem.startswith("v")
        if is_vex:
            if len(ops) != 4 or ops[3].type != cs_x86.X86_OP_IMM:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 4 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, _ = _vec_reg_info(insn, ops[1].reg, fn_name)
            imm = ops[3].imm & 0xFF
            a_lo, a_hi = f"st->ymm[{s1_idx}].lo", f"st->ymm[{s1_idx}].hi"
            b_op = ops[2]
        else:
            if len(ops) != 3 or ops[2].type != cs_x86.X86_OP_IMM:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            imm = ops[2].imm & 0xFF
            a_lo, a_hi = f"st->ymm[{d_idx}].lo", f"st->ymm[{d_idx}].hi"
            b_op = ops[1]
        if d_bits == 256:
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            b_hi = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "hi")
            return _write_ymm_256(
                d_idx,
                f"x64v_blendps({a_lo}, {b_lo}, {imm & 0xF})",
                f"x64v_blendps({a_hi}, {b_hi}, {(imm >> 4) & 0xF})",
            )
        b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
        return _write_ymm_lo(d_idx, f"x64v_blendps({a_lo}, {b_lo}, {imm & 0xF})", zero_upper=is_vex)

    # BLENDVPS / VBLENDVPS (handles Capstone 2-op SSE implicit xmm0 mask!)
    if mnem in ("blendvps", "vblendvps"):
        is_vex = mnem.startswith("v")
        if is_vex:
            if len(ops) != 4 or ops[3].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 4 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, _ = _vec_reg_info(insn, ops[1].reg, fn_name)
            m_idx, _ = _vec_reg_info(insn, ops[3].reg, fn_name)
            a_lo, a_hi = f"st->ymm[{s1_idx}].lo", f"st->ymm[{s1_idx}].hi"
            m_lo, m_hi = f"st->ymm[{m_idx}].lo", f"st->ymm[{m_idx}].hi"
            b_op = ops[2]
        else:
            if len(ops) not in (2, 3) or ops[0].type != cs_x86.X86_OP_REG:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 or 3 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            m_idx = 0 if len(ops) == 2 else _vec_reg_info(insn, ops[2].reg, fn_name)[0]
            a_lo, a_hi = f"st->ymm[{d_idx}].lo", f"st->ymm[{d_idx}].hi"
            m_lo, m_hi = f"st->ymm[{m_idx}].lo", f"st->ymm[{m_idx}].hi"
            b_op = ops[1]
        if d_bits == 256:
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            b_hi = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "hi")
            return _write_ymm_256(
                d_idx,
                f"x64v_blendvps({a_lo}, {b_lo}, {m_lo})",
                f"x64v_blendvps({a_hi}, {b_hi}, {m_hi})",
            )
        b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
        return _write_ymm_lo(d_idx, f"x64v_blendvps({a_lo}, {b_lo}, {m_lo})", zero_upper=is_vex)

    # DPPS / VDPPS
    if mnem in ("dpps", "vdpps"):
        is_vex = mnem.startswith("v")
        if is_vex:
            if len(ops) != 4 or ops[3].type != cs_x86.X86_OP_IMM:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 4 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, _ = _vec_reg_info(insn, ops[1].reg, fn_name)
            imm = ops[3].imm & 0xFF
            a_lo, a_hi = f"st->ymm[{s1_idx}].lo", f"st->ymm[{s1_idx}].hi"
            b_op = ops[2]
        else:
            if len(ops) != 3 or ops[2].type != cs_x86.X86_OP_IMM:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 3 operands")
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            imm = ops[2].imm & 0xFF
            a_lo, a_hi = f"st->ymm[{d_idx}].lo", f"st->ymm[{d_idx}].hi"
            b_op = ops[1]
        if d_bits == 256:
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            b_hi = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "hi")
            return _write_ymm_256(d_idx, f"x64v_dpps({a_lo}, {b_lo}, {imm})", f"x64v_dpps({a_hi}, {b_hi}, {imm})")
        b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
        return _write_ymm_lo(d_idx, f"x64v_dpps({a_lo}, {b_lo}, {imm})", zero_upper=is_vex)

    # CMPPS / CMPSS / VCMPPS / VCMPSS (all 32 AVX / 8 SSE predicates)
    if mnem in _CMP_MNEM_TO_PRED:
        pred_fixed, is_vex, is_scalar = _CMP_MNEM_TO_PRED[mnem]
        if pred_fixed >= 0:
            pred = pred_fixed
            op_count_no_imm = 3 if is_vex else 2
            if len(ops) != op_count_no_imm:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, f"expected {op_count_no_imm} operands")
        else:
            op_count_imm = 4 if is_vex else 3
            if len(ops) != op_count_imm or ops[-1].type != cs_x86.X86_OP_IMM:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected imm8 predicate")
            pred = ops[-1].imm & (0x1F if is_vex else 0x07)

        if is_vex:
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            s1_idx, _ = _vec_reg_info(insn, ops[1].reg, fn_name)
            a_lo, a_hi = f"st->ymm[{s1_idx}].lo", f"st->ymm[{s1_idx}].hi"
            b_op = ops[2]
        else:
            d_idx, d_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
            a_lo, a_hi = f"st->ymm[{d_idx}].lo", f"st->ymm[{d_idx}].hi"
            b_op = ops[1]

        if is_scalar:
            if d_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "scalar cmp requires xmm")
            b0 = _read_scalar_f32(insn, b_op, rel, coff_obj, fn_name)
            return _write_ymm_lo(d_idx, f"x64v_cmpss({a_lo}, {b0}, {pred})", zero_upper=is_vex)
        if d_bits == 256:
            b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
            b_hi = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "hi")
            return _write_ymm_256(d_idx, f"x64v_cmpps({a_lo}, {b_lo}, {pred})", f"x64v_cmpps({a_hi}, {b_hi}, {pred})")
        b_lo = _read_f32x4(insn, b_op, rel, coff_obj, fn_name, "lo")
        return _write_ymm_lo(d_idx, f"x64v_cmpps({a_lo}, {b_lo}, {pred})", zero_upper=is_vex)

    # UCOMISS / VUCOMISS / COMISS / VCOMISS
    if mnem in _UCOMI_MNEMS:
        if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        a_idx, a_bits = _vec_reg_info(insn, ops[0].reg, fn_name)
        if a_bits != 128:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "ucomiss requires xmm")
        a = f"vgetq_lane_f32(st->ymm[{a_idx}].lo, 0)"
        b = _read_scalar_f32(insn, ops[1], rel, coff_obj, fn_name)
        return [f"x64v_ucomiss(st, {a}, {b});"]

    # MOVD / VMOVD (32-bit lane 0 <-> GPR32 / mem32)
    if mnem in ("movd", "vmovd"):
        is_vex = mnem.startswith("v")
        if len(ops) != 2:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        dst, src = ops
        if dst.type == cs_x86.X86_OP_REG and insn.reg_name(dst.reg) in _VEC_REG_INFO:
            d_idx, d_bits = _vec_reg_info(insn, dst.reg, fn_name)
            if d_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movd requires xmm")
            if src.type == cs_x86.X86_OP_REG:
                base, bits, high = pilot._reg_info(insn, src.reg, fn_name)
                if bits != 32 or high:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movd expects 32-bit GPR")
                val = f"(uint32_t)st->{base}"
            elif src.type == cs_x86.X86_OP_MEM:
                addr = _mem_addr_vec(insn, src, rel, coff_obj, 4, fn_name)
                val = f"x64_load32(st, {addr})"
            else:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "unsupported movd src")
            return _write_ymm_lo(
                d_idx,
                f"vreinterpretq_f32_u32(vsetq_lane_u32({val}, vdupq_n_u32(0u), 0))",
                zero_upper=is_vex,
            )
        if src.type == cs_x86.X86_OP_REG and insn.reg_name(src.reg) in _VEC_REG_INFO:
            s_idx, s_bits = _vec_reg_info(insn, src.reg, fn_name)
            if s_bits != 128:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movd requires xmm")
            uval = f"vgetq_lane_u32(vreinterpretq_u32_f32(st->ymm[{s_idx}].lo), 0)"
            if dst.type == cs_x86.X86_OP_REG:
                base, bits, high = pilot._reg_info(insn, dst.reg, fn_name)
                if bits != 32 or high:
                    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movd expects 32-bit GPR")
                return [pilot._write_reg(base, 32, False, uval)]
            if dst.type == cs_x86.X86_OP_MEM:
                addr = _mem_addr_vec(insn, dst, rel, coff_obj, 4, fn_name)
                return [f"x64_store32(st, {addr}, {uval});"]
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "unsupported movd form")

    # MOVMSKPS / VMOVMSKPS
    if mnem in ("movmskps", "vmovmskps"):
        if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG or ops[1].type != cs_x86.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected reg, xmm/ymm")
        base, bits, high = pilot._reg_info(insn, ops[0].reg, fn_name)
        if bits not in (32, 64) or high:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "movmskps dst must be 32/64-bit GPR")
        s_idx, s_bits = _vec_reg_info(insn, ops[1].reg, fn_name)
        if s_bits == 256:
            expr = f"x64v_movmskps256(st->ymm[{s_idx}])"
        else:
            expr = f"x64v_movmskps128(st->ymm[{s_idx}].lo)"
        return [pilot._write_reg(base, bits, False, expr)]

    raise pilot.UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, mnem, insn.op_str,
        f"vector mnemonic '{mnem}' not implemented",
    )


def _shared_pilot_scalar_helpers() -> str:
    """Extract shared scalar flag/ALU/cond definitions from pilot._runtime_preamble().

    Keeps our region-aware x64_load*/x64_store*/x64_push64/x64_pop64 definitions
    and reuses pilot's exact x64_mask..x64_set_szp and x64_add..x64_cond_g helpers
    (including all 16 condition predicates) with zero drift.
    """
    pre = pilot._runtime_preamble()
    mask_start = pre.index("X64_INLINE uint64_t x64_mask(")
    load_start = pre.index("X64_INLINE uint64_t x64_load_n(")
    add_start = pre.index("X64_INLINE uint64_t x64_add(")
    shared = pre[mask_start:load_start].rstrip() + "\n\n" + pre[add_start:].rstrip()
    return shared.replace("X64_INLINE", "X64V_INLINE").replace("X64State", "X64VecState")


_KNOWN_RUNTIME_HELPERS: Optional[frozenset[str]] = None


def _known_runtime_helpers() -> frozenset[str]:
    """Return the exact set of x64_*/x64v_* helper functions defined in our runtime."""
    global _KNOWN_RUNTIME_HELPERS
    if _KNOWN_RUNTIME_HELPERS is None:
        sample = _runtime_preamble(_STACK_WINDOW_SIZE, b"")
        _KNOWN_RUNTIME_HELPERS = frozenset(
            re.findall(
                r"(?:X64V_INLINE|X64V_NORETURN|static\s+void)\s+(?:[\w\s\*]+?\s+)?(x64v?_[a-z0-9_]+)\s*\(",
                sample,
            )
        )
    return _KNOWN_RUNTIME_HELPERS


def _validate_emitted_helpers(stmts: Sequence[str], insn: capstone.CsInsn, fn_name: str) -> None:
    known = _known_runtime_helpers()
    for s in stmts:
        for sym in re.findall(r"\b(x64v?_[a-z0-9_]+)\s*\(", s):
            if sym not in known:
                raise pilot.UnsupportedInstructionError(
                    fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                    f"runtime helper '{sym}' is missing from vector runtime preamble",
                )


def _runtime_preamble(rodata_base_va: int, rodata_blob: bytes) -> str:
    if rodata_blob:
        chunks: List[str] = []
        for i in range(0, len(rodata_blob), 16):
            row = ", ".join(f"0x{b:02x}" for b in rodata_blob[i : i + 16])
            chunks.append(f"    {row},")
        ro_decl = (
            f"#define X64V_RODATA_BASE 0x{rodata_base_va:x}ULL\n"
            f"#define X64V_RODATA_SIZE {len(rodata_blob)}U\n"
            f"static const uint8_t x64v_rodata[X64V_RODATA_SIZE] = {{\n"
            + "\n".join(chunks)
            + "\n};\n"
        )
    else:
        ro_decl = (
            f"#define X64V_RODATA_BASE 0x{rodata_base_va:x}ULL\n"
            "#define X64V_RODATA_SIZE 0U\n"
        )

    return f"""/* Auto-generated by static-recomp/vector/lift_vector.py — DO NOT EDIT */
#include <arm_neon.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define X64_MEM_SIZE 65536U
#define X64_RET_SENTINEL 0xDEADBEEFCAFEBABEULL
#define X64V_MAX_REGIONS 8U

#if defined(__GNUC__) || defined(__clang__)
#define X64V_INLINE static inline __attribute__((always_inline, unused))
#define X64V_NORETURN __attribute__((noreturn))
#else
#define X64V_INLINE static inline
#define X64V_NORETURN
#endif

typedef struct {{
    float32x4_t lo;
    float32x4_t hi;
}} X64Ymm;

typedef struct {{
    uint64_t base_va;
    uint64_t size;
    uint8_t *host_ptr;
    int writable;
}} X64VecMemRegion;

typedef struct {{
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint8_t cf, pf, af, zf, sf, of;
    X64Ymm ymm[16];
    uint8_t mem[X64_MEM_SIZE];
    X64VecMemRegion regions[X64V_MAX_REGIONS];
    uint32_t region_count;
}} X64VecState;

{ro_decl}

X64V_NORETURN static void x64_trap(const X64VecState *st, const char *reason) {{
    (void)st;
    fprintf(stderr, "static-recomp/vector runtime trap: %s\\n", reason);
    abort();
}}

X64V_INLINE void x64v_state_init(X64VecState *st) {{
    memset(st, 0, sizeof(*st));
    st->rsp = (uint64_t)(X64_MEM_SIZE - 16U);
}}

X64V_INLINE void x64v_map_region(X64VecState *st, uint64_t base_va, void *host_ptr, uint64_t size, int writable) {{
    if (st->region_count >= X64V_MAX_REGIONS) x64_trap(st, "too many memory regions");
    if (host_ptr == NULL && size != 0) x64_trap(st, "NULL host pointer for mapped region");
    X64VecMemRegion *r = &st->regions[st->region_count++];
    r->base_va = base_va;
    r->size = size;
    r->host_ptr = (uint8_t *)host_ptr;
    r->writable = writable ? 1 : 0;
}}

X64V_INLINE const uint8_t *x64v_resolve_read(const X64VecState *st, uint64_t addr, uint64_t size) {{
    if (addr <= X64_MEM_SIZE && size <= X64_MEM_SIZE - addr) {{
        return &st->mem[addr];
    }}
#if X64V_RODATA_SIZE > 0
    if (addr >= X64V_RODATA_BASE && addr - X64V_RODATA_BASE <= X64V_RODATA_SIZE &&
        size <= X64V_RODATA_SIZE - (addr - X64V_RODATA_BASE)) {{
        return &x64v_rodata[addr - X64V_RODATA_BASE];
    }}
#endif
    for (uint32_t i = 0; i < st->region_count; i++) {{
        const X64VecMemRegion *r = &st->regions[i];
        if (addr >= r->base_va && addr - r->base_va <= r->size &&
            size <= r->size - (addr - r->base_va)) {{
            return r->host_ptr + (addr - r->base_va);
        }}
    }}
    x64_trap(st, "unmapped or out-of-bounds read");
}}

X64V_INLINE uint8_t *x64v_resolve_write(X64VecState *st, uint64_t addr, uint64_t size) {{
    if (addr <= X64_MEM_SIZE && size <= X64_MEM_SIZE - addr) {{
        return &st->mem[addr];
    }}
#if X64V_RODATA_SIZE > 0
    if (addr >= X64V_RODATA_BASE && addr - X64V_RODATA_BASE < X64V_RODATA_SIZE) {{
        x64_trap(st, "attempted write to read-only .rdata");
    }}
#endif
    for (uint32_t i = 0; i < st->region_count; i++) {{
        const X64VecMemRegion *r = &st->regions[i];
        if (addr >= r->base_va && addr - r->base_va <= r->size &&
            size <= r->size - (addr - r->base_va)) {{
            if (!r->writable) x64_trap(st, "attempted write to read-only mapped region");
            return r->host_ptr + (addr - r->base_va);
        }}
    }}
    x64_trap(st, "unmapped or out-of-bounds write");
}}

/* Vector memory helpers */
X64V_INLINE float x64v_load_f32(const X64VecState *st, uint64_t addr) {{
    float v;
    memcpy(&v, x64v_resolve_read(st, addr, 4), 4);
    return v;
}}
X64V_INLINE void x64v_store_f32(X64VecState *st, uint64_t addr, float v) {{
    memcpy(x64v_resolve_write(st, addr, 4), &v, 4);
}}
X64V_INLINE float32x4_t x64v_load_f32x4(const X64VecState *st, uint64_t addr) {{
    float tmp[4];
    memcpy(tmp, x64v_resolve_read(st, addr, 16), 16);
    return vld1q_f32(tmp);
}}
X64V_INLINE void x64v_store_f32x4(X64VecState *st, uint64_t addr, float32x4_t v) {{
    float tmp[4];
    vst1q_f32(tmp, v);
    memcpy(x64v_resolve_write(st, addr, 16), tmp, 16);
}}
X64V_INLINE X64Ymm x64v_load_f32x8(const X64VecState *st, uint64_t addr) {{
    float tmp[8];
    memcpy(tmp, x64v_resolve_read(st, addr, 32), 32);
    X64Ymm r;
    r.lo = vld1q_f32(&tmp[0]);
    r.hi = vld1q_f32(&tmp[4]);
    return r;
}}
X64V_INLINE void x64v_store_f32x8(X64VecState *st, uint64_t addr, X64Ymm v) {{
    float tmp[8];
    vst1q_f32(&tmp[0], v.lo);
    vst1q_f32(&tmp[4], v.hi);
    memcpy(x64v_resolve_write(st, addr, 32), tmp, 32);
}}

X64V_INLINE void x64v_zeroupper(X64VecState *st) {{
    float32x4_t z = vdupq_n_f32(0.0f);
    for (int i = 0; i < 16; i++) st->ymm[i].hi = z;
}}

/* Scalar integer memory helpers compatible with pilot _lift_single_instruction */
X64V_INLINE uint64_t x64_load8(const X64VecState *st, uint64_t a) {{
    return (uint64_t)*x64v_resolve_read(st, a, 1);
}}
X64V_INLINE uint64_t x64_load16(const X64VecState *st, uint64_t a) {{
    uint16_t v; memcpy(&v, x64v_resolve_read(st, a, 2), 2); return v;
}}
X64V_INLINE uint64_t x64_load32(const X64VecState *st, uint64_t a) {{
    uint32_t v; memcpy(&v, x64v_resolve_read(st, a, 4), 4); return v;
}}
X64V_INLINE uint64_t x64_load64(const X64VecState *st, uint64_t a) {{
    uint64_t v; memcpy(&v, x64v_resolve_read(st, a, 8), 8); return v;
}}
X64V_INLINE void x64_store8(X64VecState *st, uint64_t a, uint64_t v) {{
    uint8_t b = (uint8_t)v; memcpy(x64v_resolve_write(st, a, 1), &b, 1);
}}
X64V_INLINE void x64_store16(X64VecState *st, uint64_t a, uint64_t v) {{
    uint16_t w = (uint16_t)v; memcpy(x64v_resolve_write(st, a, 2), &w, 2);
}}
X64V_INLINE void x64_store32(X64VecState *st, uint64_t a, uint64_t v) {{
    uint32_t d = (uint32_t)v; memcpy(x64v_resolve_write(st, a, 4), &d, 4);
}}
X64V_INLINE void x64_store64(X64VecState *st, uint64_t a, uint64_t v) {{
    memcpy(x64v_resolve_write(st, a, 8), &v, 8);
}}
X64V_INLINE void x64_push64(X64VecState *st, uint64_t v) {{
    st->rsp -= 8ULL;
    x64_store64(st, st->rsp, v);
}}
X64V_INLINE uint64_t x64_pop64(X64VecState *st) {{
    uint64_t v = x64_load64(st, st->rsp);
    st->rsp += 8ULL;
    return v;
}}

/* Shared scalar integer flag/ALU/cond helpers imported from static-recomp/pilot */
{_shared_pilot_scalar_helpers()}

/* NEON float32 vector operation helpers */
X64V_INLINE float32x4_t x64v_shufps(float32x4_t a, float32x4_t b, uint32_t imm) {{
    float fa[4], fb[4], fo[4];
    vst1q_f32(fa, a);
    vst1q_f32(fb, b);
    fo[0] = fa[imm & 3U];
    fo[1] = fa[(imm >> 2) & 3U];
    fo[2] = fb[(imm >> 4) & 3U];
    fo[3] = fb[(imm >> 6) & 3U];
    return vld1q_f32(fo);
}}

X64V_INLINE float32x4_t x64v_permilps_imm(float32x4_t a, uint32_t imm) {{
    return x64v_shufps(a, a, imm);
}}

X64V_INLINE float32x4_t x64v_permilps_var(float32x4_t a, float32x4_t ctrl) {{
    float fa[4], fo[4];
    uint32_t fc[4];
    vst1q_f32(fa, a);
    vst1q_u32(fc, vreinterpretq_u32_f32(ctrl));
    for (int i = 0; i < 4; i++) fo[i] = fa[fc[i] & 3U];
    return vld1q_f32(fo);
}}

X64V_INLINE X64Ymm x64v_perm2f128(X64Ymm a, X64Ymm b, uint32_t imm) {{
    float32x4_t src[4] = {{ a.lo, a.hi, b.lo, b.hi }};
    X64Ymm r;
    r.lo = (imm & 0x08U) ? vdupq_n_f32(0.0f) : src[imm & 3U];
    r.hi = (imm & 0x80U) ? vdupq_n_f32(0.0f) : src[(imm >> 4) & 3U];
    return r;
}}

X64V_INLINE float32x4_t x64v_blendps(float32x4_t a, float32x4_t b, uint32_t mask) {{
    uint32_t m[4] = {{
        (mask & 1U) ? 0xFFFFFFFFU : 0U,
        (mask & 2U) ? 0xFFFFFFFFU : 0U,
        (mask & 4U) ? 0xFFFFFFFFU : 0U,
        (mask & 8U) ? 0xFFFFFFFFU : 0U,
    }};
    return vbslq_f32(vld1q_u32(m), b, a);
}}

X64V_INLINE float32x4_t x64v_blendvps(float32x4_t a, float32x4_t b, float32x4_t mask) {{
    uint32x4_t m = vreinterpretq_u32_s32(vshrq_n_s32(vreinterpretq_s32_f32(mask), 31));
    return vbslq_f32(m, b, a);
}}

X64V_INLINE float32x4_t x64v_dpps(float32x4_t a, float32x4_t b, uint32_t imm) {{
    float fa[4], fb[4], t[4], fo[4];
    vst1q_f32(fa, a);
    vst1q_f32(fb, b);
    for (int i = 0; i < 4; i++) {{
        t[i] = (imm & (1U << (4 + i))) ? (fa[i] * fb[i]) : 0.0f;
    }}
    float sum = (t[0] + t[1]) + (t[2] + t[3]);
    for (int i = 0; i < 4; i++) {{
        fo[i] = (imm & (1U << i)) ? sum : 0.0f;
    }}
    return vld1q_f32(fo);
}}

X64V_INLINE float32x4_t x64v_cmpps(float32x4_t a, float32x4_t b, uint32_t pred) {{
    uint32x4_t ord = vandq_u32(vceqq_f32(a, a), vceqq_f32(b, b));
    uint32x4_t unord = vmvnq_u32(ord);
    uint32x4_t r;
    switch (pred & 15U) {{
        case 0:  r = vceqq_f32(a, b); break;                         /* EQ_OQ / EQ_OS */
        case 1:  r = vcltq_f32(a, b); break;                         /* LT_OS / LT_OQ */
        case 2:  r = vcleq_f32(a, b); break;                         /* LE_OS / LE_OQ */
        case 3:  r = unord; break;                                   /* UNORD_Q / UNORD_S */
        case 4:  r = vmvnq_u32(vceqq_f32(a, b)); break;              /* NEQ_UQ / NEQ_US */
        case 5:  r = vmvnq_u32(vcltq_f32(a, b)); break;              /* NLT_US / NLT_UQ */
        case 6:  r = vmvnq_u32(vcleq_f32(a, b)); break;              /* NLE_US / NLE_UQ */
        case 7:  r = ord; break;                                     /* ORD_Q / ORD_S */
        case 8:  r = vorrq_u32(unord, vceqq_f32(a, b)); break;       /* EQ_UQ / EQ_US */
        case 9:  r = vmvnq_u32(vcgeq_f32(a, b)); break;              /* NGE_US / NGE_UQ */
        case 10: r = vmvnq_u32(vcgtq_f32(a, b)); break;              /* NGT_US / NGT_UQ */
        case 11: r = vdupq_n_u32(0U); break;                         /* FALSE_OQ / FALSE_OS */
        case 12: r = vandq_u32(ord, vmvnq_u32(vceqq_f32(a, b))); break; /* NEQ_OQ / NEQ_OS */
        case 13: r = vcgeq_f32(a, b); break;                         /* GE_OS / GE_OQ */
        case 14: r = vcgtq_f32(a, b); break;                         /* GT_OS / GT_OQ */
        default: r = vdupq_n_u32(0xFFFFFFFFU); break;                /* TRUE_UQ / TRUE_US */
    }}
    return vreinterpretq_f32_u32(r);
}}

X64V_INLINE float32x4_t x64v_cmpss(float32x4_t a, float b0, uint32_t pred) {{
    float32x4_t bv = vdupq_n_f32(b0);
    float32x4_t cmp = x64v_cmpps(a, bv, pred);
    return vsetq_lane_f32(vgetq_lane_f32(cmp, 0), a, 0);
}}

X64V_INLINE void x64v_ucomiss(X64VecState *st, float a, float b) {{
    st->of = 0; st->af = 0; st->sf = 0;
    if (isnan(a) || isnan(b)) {{
        st->zf = 1; st->pf = 1; st->cf = 1;
    }} else if (a > b) {{
        st->zf = 0; st->pf = 0; st->cf = 0;
    }} else if (a < b) {{
        st->zf = 0; st->pf = 0; st->cf = 1;
    }} else {{
        st->zf = 1; st->pf = 0; st->cf = 0;
    }}
}}

X64V_INLINE uint32_t x64v_movmskps128(float32x4_t a) {{
    uint32_t u[4];
    vst1q_u32(u, vreinterpretq_u32_f32(a));
    return ((u[0] >> 31) & 1U)
         | (((u[1] >> 31) & 1U) << 1)
         | (((u[2] >> 31) & 1U) << 2)
         | (((u[3] >> 31) & 1U) << 3);
}}

X64V_INLINE uint32_t x64v_movmskps256(X64Ymm a) {{
    return x64v_movmskps128(a.lo) | (x64v_movmskps128(a.hi) << 4);
}}

X64V_INLINE float32x4_t x64v_fmaddsub(float32x4_t a, float32x4_t b, float32x4_t c) {{
    /* Even lanes: a*b - c, odd lanes: a*b + c */
    static const uint32_t even_mask[4] = {{ 0xFFFFFFFFU, 0U, 0xFFFFFFFFU, 0U }};
    float32x4_t adj_c = vbslq_f32(vld1q_u32(even_mask), vnegq_f32(c), c);
    return vfmaq_f32(adj_c, a, b);
}}

X64V_INLINE float32x4_t x64v_fmsubadd(float32x4_t a, float32x4_t b, float32x4_t c) {{
    /* Even lanes: a*b + c, odd lanes: a*b - c */
    static const uint32_t odd_mask[4] = {{ 0U, 0xFFFFFFFFU, 0U, 0xFFFFFFFFU }};
    float32x4_t adj_c = vbslq_f32(vld1q_u32(odd_mask), vnegq_f32(c), c);
    return vfmaq_f32(adj_c, a, b);
}}
"""


def _lift_function(
    name: str,
    code: bytes,
    address: int,
    relocations: Sequence[CoffRelocation],
    coff_obj: Optional[CoffObject],
    *,
    prefix: str,
    known_map: Mapping[str, str],
) -> pilot.FunctionLiftResult:
    insns = _decode_exact(code, name, address)
    fn_start = address
    fn_end = address + len(code)
    insn_addrs = {i.address for i in insns}

    reloc_by_insn: Dict[int, CoffRelocation] = {}
    for rel in relocations:
        if rel.reloc_type != IMAGE_REL_AMD64_REL32:
            raise pilot.UnsupportedInstructionError(
                name, rel.address, b"", "<reloc>", rel.symbol_name,
                f"unsupported COFF relocation type 0x{rel.reloc_type:04x} (only IMAGE_REL_AMD64_REL32 allowed)",
            )
        matched = False
        for insn in insns:
            if insn.address <= rel.address < insn.address + insn.size:
                if insn.address in reloc_by_insn:
                    raise pilot.UnsupportedInstructionError(
                        name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                        "multiple relocations on a single instruction not supported",
                    )
                reloc_by_insn[insn.address] = rel
                matched = True
                break
        if not matched:
            raise pilot.UnsupportedInstructionError(
                name, rel.address, b"", "<reloc>", rel.symbol_name,
                "relocation address does not fall within any decoded instruction",
            )

    labels: Set[int] = set()
    for insn in insns:
        if insn.address in reloc_by_insn:
            continue
        if insn.mnemonic == "jmp" or insn.mnemonic in pilot._JCC_MNEMONICS:
            if len(insn.operands) == 1 and insn.operands[0].type == cs_x86.X86_OP_IMM:
                labels.add(insn.operands[0].imm)

    c_name = f"{prefix}{pilot.sanitize_symbol_name(name)}"
    opcode_counts: Dict[str, int] = {}
    relocs_used: List[str] = []
    body_lines: List[str] = [f"void {c_name}_body(X64VecState *st) {{"]

    for insn in insns:
        opcode_counts[insn.mnemonic] = opcode_counts.get(insn.mnemonic, 0) + 1
        if insn.address in labels:
            body_lines.append(f"L_{insn.address:x}: ;")

        rel = reloc_by_insn.get(insn.address)
        if insn.mnemonic in SUPPORTED_VECTOR_MNEMONICS:
            if rel is not None and rel.section_is_rodata:
                if rel.symbol_name not in relocs_used:
                    relocs_used.append(rel.symbol_name)
            stmts = _lift_vector_instruction(insn, fn_name=name, rel=rel, coff_obj=coff_obj)
        elif rel is not None and rel.section_is_code and insn.mnemonic == "call" and len(insn.operands) == 1 and insn.operands[0].type == cs_x86.X86_OP_IMM:
            if rel.symbol_name not in known_map:
                raise pilot.UnsupportedInstructionError(
                    name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                    f"unresolved external callee '{rel.symbol_name}' (stubs disabled)",
                )
            if rel.symbol_name not in relocs_used:
                relocs_used.append(rel.symbol_name)
            stmts = [
                "x64_push64(st, X64_RET_SENTINEL);",
                f"{known_map[rel.symbol_name]}(st);",
            ]
        elif rel is not None and rel.section_is_code and insn.mnemonic == "jmp" and len(insn.operands) == 1 and insn.operands[0].type == cs_x86.X86_OP_IMM:
            if rel.symbol_name not in known_map:
                raise pilot.UnsupportedInstructionError(
                    name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                    f"unresolved external tail-call target '{rel.symbol_name}' (stubs disabled)",
                )
            if rel.symbol_name not in relocs_used:
                relocs_used.append(rel.symbol_name)
            stmts = [
                f"{known_map[rel.symbol_name]}(st);",
                "return;",
            ]
        elif rel is not None and rel.section_is_rodata:
            raise pilot.UnsupportedInstructionError(
                name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                f"scalar RIP-relative load from '{rel.symbol_name}' not supported in vector lifter",
            )
        elif rel is not None:
            raise pilot.UnsupportedInstructionError(
                name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                f"unresolved relocation to '{rel.symbol_name}' in section '{rel.section_name}'",
            )
        else:
            stmts = pilot._lift_single_instruction(
                insn,
                fn_name=name,
                fn_start=fn_start,
                fn_end=fn_end,
                insn_addrs=insn_addrs,
                reloc_by_insn={},
                known_functions=known_map,
                relocs_used=relocs_used,
            )
            _validate_emitted_helpers(stmts, insn, name)

        hex_b = bytes(insn.bytes).hex()
        comment = f"/* 0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip() + f" [{hex_b}] */"
        body_lines.append(f"    {comment}")
        for s in stmts:
            body_lines.append(f"    {s}")

    body_lines.append('    x64_trap(st, "fell off end of function without ret");')
    body_lines.append("}")

    return pilot.FunctionLiftResult(
        name=name,
        c_name=c_name,
        address=address,
        size=len(code),
        instruction_count=len(insns),
        opcode_counts=dict(sorted(opcode_counts.items())),
        c_code="\n".join(body_lines),
        relocations_used=tuple(relocs_used),
    )


def _emit_header(
    lifted: Sequence[pilot.FunctionLiftResult],
    header_name: str,
    prefix: str,
    rodata_base_va: int,
    rodata_size: int,
) -> str:
    guard = re.sub(r"[^A-Za-z0-9]", "_", header_name).upper()
    pfx_macro = re.sub(r"[^A-Za-z0-9]", "_", prefix).upper().rstrip("_")
    decls = [f"void {fn.c_name}_body(X64VecState *st);" for fn in lifted]
    call_helpers = [
        f"X64V_HDR_INLINE void {fn.c_name}_call(X64VecState *st) {{\n"
        f"    x64_push64_hdr(st, X64_RET_SENTINEL);\n"
        f"    {fn.c_name}_body(st);\n"
        f"}}"
        for fn in lifted
    ]
    return "\n".join([
        "/* Auto-generated by static-recomp/vector/lift_vector.py — DO NOT EDIT */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "#include <arm_neon.h>",
        "#include <stdint.h>",
        "#include <string.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#define X64V_HDR_INLINE static inline",
        "#ifndef X64_VEC_STATE_DEFINED",
        "#define X64_VEC_STATE_DEFINED",
        "#define X64_MEM_SIZE 65536U",
        "#define X64_RET_SENTINEL 0xDEADBEEFCAFEBABEULL",
        "#define X64V_MAX_REGIONS 8U",
        "typedef struct { float32x4_t lo; float32x4_t hi; } X64Ymm;",
        "typedef struct { uint64_t base_va; uint64_t size; uint8_t *host_ptr; int writable; } X64VecMemRegion;",
        "typedef struct {",
        "    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;",
        "    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;",
        "    uint8_t cf, pf, af, zf, sf, of;",
        "    X64Ymm ymm[16];",
        "    uint8_t mem[X64_MEM_SIZE];",
        "    X64VecMemRegion regions[X64V_MAX_REGIONS];",
        "    uint32_t region_count;",
        "} X64VecState;",
        "X64V_HDR_INLINE void x64v_init(X64VecState *st) {",
        "    memset(st, 0, sizeof(*st));",
        "    st->rsp = (uint64_t)(X64_MEM_SIZE - 16U) - 32ULL; /* 32B Win64 shadow space */",
        "}",
        "X64V_HDR_INLINE void x64v_add_region(X64VecState *st, uint64_t base_va, void *ptr, uint64_t size, int writable) {",
        "    if (st->region_count >= X64V_MAX_REGIONS) { fprintf(stderr, \"too many regions\\n\"); abort(); }",
        "    st->regions[st->region_count++] = (X64VecMemRegion){ base_va, size, (uint8_t *)ptr, writable ? 1 : 0 };",
        "}",
        "X64V_HDR_INLINE void x64_push64_hdr(X64VecState *st, uint64_t v) {",
        "    st->rsp -= 8ULL;",
        "    if (st->rsp + 8ULL > X64_MEM_SIZE) { fprintf(stderr, \"stack overflow\\n\"); abort(); }",
        "    memcpy(&st->mem[st->rsp], &v, 8);",
        "}",
        "#endif",
        f"#define {pfx_macro}_RODATA_VA_BASE 0x{rodata_base_va:x}ULL",
        f"#define {pfx_macro}_RODATA_BYTE_SIZE {rodata_size}U",
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
        *decls,
        *call_helpers,
        "#ifdef __cplusplus",
        "}",
        "#endif",
        f"#endif /* {guard} */",
        "",
    ])


def _assemble_tu(
    lifted: Sequence[pilot.FunctionLiftResult],
    *,
    source: str,
    prefix: str,
    header_name: str,
    rodata_base_va: int,
    rodata_blob: bytes,
    include_header_types: bool = True,
) -> pilot.LiftResult:
    preamble = _runtime_preamble(rodata_base_va, rodata_blob)
    if include_header_types:
        # Guard struct definitions so callers can include the generated header before compiling.
        preamble = preamble.replace(
            "typedef struct {\n    float32x4_t lo;",
            "#ifndef X64_VEC_STATE_DEFINED\n#define X64_VEC_STATE_DEFINED\ntypedef struct {\n    float32x4_t lo;",
        ).replace(
            "    uint32_t region_count;\n} X64VecState;",
            "    uint32_t region_count;\n} X64VecState;\n#endif",
        )
    c_parts: List[str] = [preamble]
    for fn in lifted:
        c_parts.append(f"void {fn.c_name}_body(X64VecState *st);")
    c_parts.append("")
    for fn in lifted:
        c_parts.append(fn.c_code)
        c_parts.append("")

    h_source = _emit_header(lifted, header_name, prefix, rodata_base_va, len(rodata_blob))

    agg_opcodes: Dict[str, int] = {}
    for fn in lifted:
        for k, v in fn.opcode_counts.items():
            agg_opcodes[k] = agg_opcodes.get(k, 0) + v

    manifest: Dict[str, object] = {
        "vector_api_version": VECTOR_API_VERSION,
        "pilot_api_version": pilot.API_VERSION,
        "target_backend": "arm64_neon_c11",
        "abi": "win64_x64vecstate_ymm16_gpr16_shadow32",
        "source": source,
        "prefix": prefix,
        "rodata_base_va": f"0x{rodata_base_va:x}",
        "rodata_size_bytes": len(rodata_blob),
        "function_count": len(lifted),
        "total_bytes": sum(f.size for f in lifted),
        "total_instructions": sum(f.instruction_count for f in lifted),
        "opcode_counts": dict(sorted(agg_opcodes.items())),
        "functions": [
            {
                "name": f.name,
                "c_name": f.c_name,
                "address": f"0x{f.address:x}",
                "size": f.size,
                "instruction_count": f.instruction_count,
                "opcode_counts": f.opcode_counts,
                "relocations_used": list(f.relocations_used),
            }
            for f in lifted
        ],
    }

    return pilot.LiftResult(
        source=source,
        prefix=prefix,
        functions=tuple(lifted),
        c_source="\n".join(c_parts),
        h_source=h_source,
        manifest=manifest,
    )


def lift_bytes(
    code: bytes,
    name: str,
    *,
    base_address: int = 0,
    prefix: str = "v64l_",
) -> pilot.FunctionLiftResult:
    """Lift raw x86-64 SSE/AVX/FMA bytes into a single C11/NEON body function."""
    return _lift_function(
        name, code, base_address, (), None,
        prefix=prefix, known_map={name: f"{prefix}{pilot.sanitize_symbol_name(name)}_body"},
    )


def probe_bytes(
    code: bytes,
    name: str,
    *,
    base_address: int = 0,
    relocations: Sequence[CoffRelocation] = (),
    coff_obj: Optional[CoffObject] = None,
    known_map: Optional[Mapping[str, str]] = None,
) -> pilot.ProbeReport:
    """Scan x86-64 bytes without aborting on first error; report supported/unsupported instructions."""
    errors: List[Dict[str, object]] = []
    opcode_counts: Dict[str, int] = {}
    try:
        insns = _decode_exact(code, name, base_address)
    except pilot.UnsupportedInstructionError as exc:
        return pilot.ProbeReport(
            function=name, address=base_address, size=len(code),
            supported=False, instruction_count=0, opcode_counts={}, errors=(exc.to_dict(),),
        )
    fn_start, fn_end = base_address, base_address + len(code)
    insn_addrs = {i.address for i in insns}
    reloc_by_insn: Dict[int, CoffRelocation] = {}
    for rel in relocations:
        for insn in insns:
            if insn.address <= rel.address < insn.address + insn.size:
                reloc_by_insn[insn.address] = rel
                break
    kmap = known_map or {name: f"probe_{pilot.sanitize_symbol_name(name)}_body"}
    for insn in insns:
        opcode_counts[insn.mnemonic] = opcode_counts.get(insn.mnemonic, 0) + 1
        rel = reloc_by_insn.get(insn.address)
        try:
            if insn.mnemonic in SUPPORTED_VECTOR_MNEMONICS:
                _lift_vector_instruction(insn, fn_name=name, rel=rel, coff_obj=coff_obj)
            elif rel is not None:
                if rel.section_is_code and insn.mnemonic in ("call", "jmp") and rel.symbol_name in kmap:
                    pass
                else:
                    raise pilot.UnsupportedInstructionError(
                        name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                        f"unsupported relocation to '{rel.symbol_name}' in section '{rel.section_name}'",
                    )
            else:
                stmts = pilot._lift_single_instruction(
                    insn, fn_name=name, fn_start=fn_start, fn_end=fn_end,
                    insn_addrs=insn_addrs, reloc_by_insn={}, known_functions=kmap, relocs_used=[],
                )
                _validate_emitted_helpers(stmts, insn, name)
        except pilot.UnsupportedInstructionError as exc:
            errors.append(exc.to_dict())
    return pilot.ProbeReport(
        function=name, address=base_address, size=len(code),
        supported=(len(errors) == 0), instruction_count=len(insns),
        opcode_counts=dict(sorted(opcode_counts.items())), errors=tuple(errors),
    )


def probe_coff(
    source: Union[str, pathlib.Path, bytes, bytearray],
    *,
    functions: Optional[Sequence[str]] = None,
) -> List[pilot.ProbeReport]:
    obj = parse_coff_object(source)
    by_name = {f.name: f for f in obj.functions}
    selected = [by_name[n] for n in functions] if functions else list(obj.functions)
    known_map = {f.name: f"probe_{pilot.sanitize_symbol_name(f.name)}_body" for f in obj.functions}
    return [
        probe_bytes(f.code, f.name, base_address=f.address, relocations=f.relocations, coff_obj=obj, known_map=known_map)
        for f in selected
    ]


def lift_coff_vector(
    source: Union[str, pathlib.Path, bytes, bytearray],
    *,
    functions: Optional[Sequence[str]] = None,
    prefix: str = "v64l_",
    header_name: str = "lifted_vector.h",
) -> pilot.LiftResult:
    obj = parse_coff_object(source)
    by_name = {f.name: f for f in obj.functions}
    if functions is not None:
        missing = [n for n in functions if n not in by_name]
        if missing:
            raise CoffParseError(f"requested function(s) not found: {', '.join(missing)}")
        selected = [by_name[n] for n in functions]
    else:
        selected = list(obj.functions)

    closure: List[CoffFunction] = []
    seen: Set[str] = set()
    queue = list(selected)
    while queue:
        fn = queue.pop(0)
        if fn.name in seen:
            continue
        seen.add(fn.name)
        closure.append(fn)
        for rel in fn.relocations:
            if rel.reloc_type == IMAGE_REL_AMD64_REL32 and rel.section_is_code and rel.symbol_name in by_name:
                if rel.symbol_name not in seen:
                    queue.append(by_name[rel.symbol_name])

    known_map = {fn.name: f"{prefix}{pilot.sanitize_symbol_name(fn.name)}_body" for fn in closure}
    lifted = [
        _lift_function(
            fn.name, fn.code, fn.address, fn.relocations, obj,
            prefix=prefix, known_map=known_map,
        )
        for fn in closure
    ]
    src_label = str(source) if isinstance(source, (str, pathlib.Path)) else "<bytes>"
    return _assemble_tu(
        lifted, source=src_label, prefix=prefix, header_name=header_name,
        rodata_base_va=obj.rodata_base_va, rodata_blob=obj.rodata_blob,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="x86-64 SSE/AVX/FMA float32 -> C11/NEON static lifter.")
    src = p.add_mutually_exclusive_group(required=False)
    src.add_argument("--input", help="Path to x86-64 Win64 COFF .obj file.")
    src.add_argument("--raw-hex", help="Raw x86-64 instruction bytes as hex.")
    p.add_argument("--name", default="raw_vec_fn", help="Function name for --raw-hex.")
    p.add_argument("--output", help="Output C file path.")
    p.add_argument("--header", help="Optional output header path.")
    p.add_argument("--manifest", help="Optional output JSON manifest path.")
    p.add_argument("--functions", help="Comma-separated root function names.")
    p.add_argument("--prefix", default="v64l_", help="C symbol prefix (default: v64l_).")
    p.add_argument("--probe", action="store_true", help="Report per-function support without emitting C.")
    p.add_argument("--list-supported", action="store_true", help="List supported vector mnemonics and exit.")
    p.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = p.parse_args(argv)

    if args.list_supported:
        mnems = sorted(SUPPORTED_VECTOR_MNEMONICS)
        if args.json:
            print(json.dumps({
                "vector_api_version": VECTOR_API_VERSION,
                "supported_vector_mnemonics_count": len(mnems),
                "supported_vector_mnemonics": mnems,
            }, indent=2))
        else:
            print(f"Supported SSE/AVX/FMA float32 mnemonics ({len(mnems)}):")
            print("  " + ", ".join(mnems))
        return 0

    if not args.input and not args.raw_hex:
        print("error: specify --input <coff.obj>, --raw-hex <hex>, or --list-supported", file=sys.stderr)
        return 2

    fn_filter = [s.strip() for s in args.functions.split(",") if s.strip()] if args.functions else None
    try:
        if args.probe:
            if args.input:
                reports = probe_coff(args.input, functions=fn_filter)
            else:
                reports = [probe_bytes(bytes.fromhex(args.raw_hex), args.name)]
            if args.json:
                print(json.dumps([r.to_dict() for r in reports], indent=2))
            else:
                for r in reports:
                    status = "OK" if r.supported else "UNSUPPORTED"
                    print(f"[{status}] {r.function} (0x{r.address:x}, {r.size}B, {r.instruction_count} insns)")
                    for e in r.errors:
                        print(f"    - {e['message']}")
            return 0 if all(r.supported for r in reports) else 1

        if not args.output:
            print("error: --output <file.c> is required when lifting", file=sys.stderr)
            return 2

        header_name = pathlib.Path(args.header).name if args.header else "lifted_vector.h"
        if args.input:
            res = lift_coff_vector(
                args.input, functions=fn_filter, prefix=args.prefix, header_name=header_name
            )
        else:
            raw = bytes.fromhex(args.raw_hex)
            fn_res = lift_bytes(raw, args.name, prefix=args.prefix)
            res = _assemble_tu(
                [fn_res], source=f"<raw-hex:{args.name}>", prefix=args.prefix,
                header_name=header_name, rodata_base_va=_STACK_WINDOW_SIZE, rodata_blob=b"",
            )

        out_c = pathlib.Path(args.output)
        out_c.parent.mkdir(parents=True, exist_ok=True)
        out_c.write_text(res.c_source, encoding="utf-8")
        if args.header:
            out_h = pathlib.Path(args.header)
            out_h.parent.mkdir(parents=True, exist_ok=True)
            out_h.write_text(res.h_source, encoding="utf-8")
        if args.manifest:
            out_m = pathlib.Path(args.manifest)
            out_m.parent.mkdir(parents=True, exist_ok=True)
            out_m.write_text(json.dumps(res.manifest, indent=2) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(res.manifest, indent=2))
        else:
            print(
                f"Lifted {res.manifest['function_count']} function(s), "
                f"{res.manifest['total_instructions']} insn(s), "
                f"{res.manifest['total_bytes']} byte(s), "
                f"rodata={res.manifest['rodata_size_bytes']}B -> {out_c}"
            )
        return 0
    except ValueError as exc:
        print(json.dumps({"error": "ValueError", "message": str(exc)}, indent=2) if args.json else f"error: {exc}", file=sys.stderr)
        return 2
    except pilot.LiftError as exc:
        print(json.dumps(exc.to_dict(), indent=2) if args.json else f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
