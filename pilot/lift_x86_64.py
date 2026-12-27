#!/usr/bin/env python3
"""Bounded offline x86-64 machine-code to C static lifter (arm64 Mach-O target).

Decodes real x86-64 machine code (from an x86-64 Mach-O 64-bit MH_OBJECT file
or raw bytes) using Capstone and lifts supported integer instructions into
self-contained C11 with explicit CPU register, flag, and bounded stack-memory
state. Unsupported instructions, operand forms, indirect branches, and
unresolved relocations are rejected cleanly.

Importable API:
    - parse_macho64_x86_64(source) -> (functions, all_relocations)
    - lift_bytes(code, name, ...) -> FunctionLiftResult
    - lift_macho(source, ...) -> LiftResult
    - probe_bytes(code, name, ...) -> ProbeReport
    - probe_macho(source, ...) -> list[ProbeReport]
    - UnsupportedInstructionError, MachOParseError, LiftError
    - SUPPORTED_MNEMONICS, API_VERSION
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

try:
    import capstone
    from capstone import x86 as cs_x86
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "capstone is required (python3 -c 'import capstone'). "
        f"Import failed: {exc}"
    )


API_VERSION = "1.0"

# Mach-O 64-bit constants
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
MH_OBJECT = 0x1
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
N_STAB = 0xE0
N_TYPE = 0x0E
N_SECT = 0x0E
X86_64_RELOC_BRANCH = 2

# Register mapping: capstone register name -> (base_gpr_name, bit_width, is_high_byte)
_GPR_INFO: Dict[str, Tuple[str, int, bool]] = {}

_REG_GROUPS = [
    ("rax", "eax", "ax", "al", "ah"),
    ("rbx", "ebx", "bx", "bl", "bh"),
    ("rcx", "ecx", "cx", "cl", "ch"),
    ("rdx", "edx", "dx", "dl", "dh"),
    ("rsi", "esi", "si", "sil", None),
    ("rdi", "edi", "di", "dil", None),
    ("rbp", "ebp", "bp", "bpl", None),
    ("rsp", "esp", "sp", "spl", None),
    ("r8", "r8d", "r8w", "r8b", None),
    ("r9", "r9d", "r9w", "r9b", None),
    ("r10", "r10d", "r10w", "r10b", None),
    ("r11", "r11d", "r11w", "r11b", None),
    ("r12", "r12d", "r12w", "r12b", None),
    ("r13", "r13d", "r13w", "r13b", None),
    ("r14", "r14d", "r14w", "r14b", None),
    ("r15", "r15d", "r15w", "r15b", None),
]
for _r64, _r32, _r16, _r8l, _r8h in _REG_GROUPS:
    _GPR_INFO[_r64] = (_r64, 64, False)
    _GPR_INFO[_r32] = (_r64, 32, False)
    _GPR_INFO[_r16] = (_r64, 16, False)
    _GPR_INFO[_r8l] = (_r64, 8, False)
    if _r8h is not None:
        _GPR_INFO[_r8h] = (_r64, 8, True)

_GPR_NAMES = [g[0] for g in _REG_GROUPS]

_COND_CODES: Dict[str, str] = {
    "o": "o", "no": "no",
    "b": "b", "c": "b", "nae": "b",
    "ae": "ae", "nb": "ae", "nc": "ae",
    "e": "e", "z": "e",
    "ne": "ne", "nz": "ne",
    "be": "be", "na": "be",
    "a": "a", "nbe": "a",
    "s": "s", "ns": "ns",
    "p": "p", "pe": "p",
    "np": "np", "po": "np",
    "l": "l", "nge": "l",
    "ge": "ge", "nl": "ge",
    "le": "le", "ng": "le",
    "g": "g", "nle": "g",
}

_JCC_MNEMONICS = {f"j{cc}" for cc in _COND_CODES}
_CMOV_MNEMONICS = {f"cmov{cc}" for cc in _COND_CODES}
_SETCC_MNEMONICS = {f"set{cc}" for cc in _COND_CODES}

SUPPORTED_MNEMONICS: frozenset[str] = frozenset(
    {
        "nop",
        "mov", "movabs", "movzx", "movsx", "movsxd",
        "lea",
        "push", "pop", "ret", "call",
        "add", "adc", "sub", "sbb", "inc", "dec", "neg", "cmp",
        "and", "or", "xor", "not", "test",
        "shl", "sal", "shr", "sar", "rol", "ror",
        "imul", "mul", "div", "idiv",
        "cbw", "cwde", "cdqe", "cwd", "cdq", "cqo",
        "jmp",
    }
    | _JCC_MNEMONICS
    | _CMOV_MNEMONICS
    | _SETCC_MNEMONICS
)


class LiftError(Exception):
    """Base error for static lifting failures."""

    def to_dict(self) -> Dict[str, object]:
        return {"error": type(self).__name__, "message": str(self)}


class MachOParseError(LiftError):
    """Raised when an input object file cannot be parsed as x86-64 MH_OBJECT."""


class UnsupportedInstructionError(LiftError):
    """Raised when an instruction, operand form, branch, or relocation is unsupported."""

    def __init__(
        self,
        function: str,
        address: int,
        raw_bytes: bytes,
        mnemonic: str,
        op_str: str,
        reason: str,
    ) -> None:
        self.function = function
        self.address = address
        self.raw_bytes = bytes(raw_bytes)
        self.mnemonic = mnemonic
        self.op_str = op_str
        self.reason = reason
        hex_str = self.raw_bytes.hex(" ")
        msg = (
            f"Unsupported instruction in {function} at 0x{address:x}: "
            f"[{hex_str}] {mnemonic} {op_str}".rstrip()
            + f" ({reason})"
        )
        super().__init__(msg)

    def to_dict(self) -> Dict[str, object]:
        return {
            "error": type(self).__name__,
            "function": self.function,
            "address": f"0x{self.address:x}",
            "address_int": self.address,
            "bytes": self.raw_bytes.hex(" "),
            "mnemonic": self.mnemonic,
            "op_str": self.op_str,
            "reason": self.reason,
            "message": str(self),
        }


@dataclasses.dataclass(frozen=True)
class MachOSymbol:
    name: str
    address: int
    section_index: int
    is_external: bool


@dataclasses.dataclass(frozen=True)
class MachORelocation:
    address: int
    symbol_name: str
    reloc_type: int
    pcrel: bool
    length: int
    extern: bool


@dataclasses.dataclass(frozen=True)
class MachOFunction:
    name: str
    address: int
    size: int
    code: bytes
    relocations: Tuple[MachORelocation, ...] = ()


@dataclasses.dataclass(frozen=True)
class FunctionLiftResult:
    name: str
    c_name: str
    address: int
    size: int
    instruction_count: int
    opcode_counts: Dict[str, int]
    c_code: str
    relocations_used: Tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class LiftResult:
    source: str
    prefix: str
    functions: Tuple[FunctionLiftResult, ...]
    c_source: str
    h_source: str
    manifest: Dict[str, object]


@dataclasses.dataclass(frozen=True)
class ProbeReport:
    function: str
    address: int
    size: int
    supported: bool
    instruction_count: int
    opcode_counts: Dict[str, int]
    errors: Tuple[Dict[str, object], ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "function": self.function,
            "address": f"0x{self.address:x}",
            "size": self.size,
            "supported": self.supported,
            "instruction_count": self.instruction_count,
            "opcode_counts": self.opcode_counts,
            "errors": list(self.errors),
        }


def sanitize_symbol_name(name: str) -> str:
    """Convert a Mach-O symbol name (e.g. '_add_sub_mix') to a safe C identifier."""
    stripped = name[1:] if name.startswith("_") else name
    safe = re.sub(r"[^A-Za-z0-9_]", "_", stripped)
    if not safe or safe[0].isdigit():
        safe = f"fn_{safe}"
    return safe


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        raise MachOParseError(f"string table offset out of bounds: {offset}")
    end = buf.find(b"\x00", offset)
    if end == -1:
        raise MachOParseError(f"unterminated string at offset {offset}")
    return buf[offset:end].decode("utf-8", errors="replace")


def parse_macho64_x86_64(
    source: Union[str, pathlib.Path, bytes, bytearray],
) -> Tuple[List[MachOFunction], List[MachORelocation]]:
    """Parse an x86-64 Mach-O 64-bit MH_OBJECT and extract __TEXT,__text functions."""
    if isinstance(source, (str, pathlib.Path)):
        data = pathlib.Path(source).read_bytes()
    else:
        data = bytes(source)

    if len(data) < 32:
        raise MachOParseError("file too small to be a 64-bit Mach-O object")

    magic, cputype, _cpusub, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    if magic != MH_MAGIC_64:
        raise MachOParseError(f"unsupported Mach-O magic: 0x{magic:08x} (expected 0x{MH_MAGIC_64:08x})")
    if cputype != CPU_TYPE_X86_64:
        raise MachOParseError(f"unsupported CPU type: 0x{cputype:08x} (expected x86_64 0x{CPU_TYPE_X86_64:08x})")
    if filetype != MH_OBJECT:
        raise MachOParseError(f"unsupported Mach-O filetype: {filetype} (expected MH_OBJECT={MH_OBJECT})")
    if 32 + sizeofcmds > len(data):
        raise MachOParseError("load commands extend past end of file")

    pos = 32
    sect_index = 0
    text_sect: Optional[Tuple[int, int, int, int, int, int]] = None
    symtab_info: Optional[Tuple[int, int, int, int]] = None

    for _ in range(ncmds):
        if pos + 8 > len(data):
            raise MachOParseError("truncated load command header")
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            raise MachOParseError(f"invalid load command size {cmdsize} at offset {pos}")

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise MachOParseError("truncated LC_SEGMENT_64")
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            spos = pos + 72
            for _ in range(nsects):
                if spos + 80 > pos + cmdsize:
                    raise MachOParseError("truncated section_64 header")
                sect_index += 1
                sectname_b, segname_b, addr, size, offset, _align, reloff, nreloc = struct.unpack_from(
                    "<16s16sQQIIII", data, spos
                )
                sectname = sectname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                segname = segname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                if segname == "__TEXT" and sectname == "__text":
                    text_sect = (sect_index, addr, size, offset, reloff, nreloc)
                spos += 80
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise MachOParseError("truncated LC_SYMTAB")
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, pos + 8)
            symtab_info = (symoff, nsyms, stroff, strsize)

        pos += cmdsize

    if text_sect is None:
        raise MachOParseError("missing __TEXT,__text section")
    if symtab_info is None:
        raise MachOParseError("missing LC_SYMTAB load command")

    text_idx, text_addr, text_size, text_off, reloff, nreloc = text_sect
    if text_off + text_size > len(data):
        raise MachOParseError("__TEXT,__text extends past end of file")
    text_bytes = data[text_off : text_off + text_size]

    symoff, nsyms, stroff, strsize = symtab_info
    if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
        raise MachOParseError("symbol/string table extends past end of file")
    strtab = data[stroff : stroff + strsize]

    all_symbols: List[MachOSymbol] = []
    for i in range(nsyms):
        n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from(
            "<IBBHQ", data, symoff + i * 16
        )
        name = _read_cstr(strtab, n_strx) if n_strx > 0 else ""
        is_ext = bool(n_type & 0x01)
        all_symbols.append(MachOSymbol(name=name, address=n_value, section_index=n_sect, is_external=is_ext))

    # Parse __text relocations
    relocations: List[MachORelocation] = []
    if nreloc > 0:
        if reloff + nreloc * 8 > len(data):
            raise MachOParseError("__text relocations extend past end of file")
        for i in range(nreloc):
            r_addr, r_info = struct.unpack_from("<iI", data, reloff + i * 8)
            r_symnum = r_info & 0x00FFFFFF
            r_pcrel = bool((r_info >> 24) & 1)
            r_length = (r_info >> 25) & 3
            r_extern = bool((r_info >> 27) & 1)
            r_type = (r_info >> 28) & 0xF
            if r_extern:
                if r_symnum >= len(all_symbols):
                    raise MachOParseError(f"relocation symbol index {r_symnum} out of bounds")
                sym_name = all_symbols[r_symnum].name
            else:
                sym_name = f"<sect:{r_symnum}>"
            relocations.append(
                MachORelocation(
                    address=text_addr + r_addr,
                    symbol_name=sym_name,
                    reloc_type=r_type,
                    pcrel=r_pcrel,
                    length=r_length,
                    extern=r_extern,
                )
            )

    # Identify function symbols defined in __TEXT,__text
    func_syms: List[MachOSymbol] = []
    seen_addrs: Set[int] = set()
    for i in range(nsyms):
        _n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from(
            "<IBBHQ", data, symoff + i * 16
        )
        if n_type & N_STAB:
            continue
        if (n_type & N_TYPE) != N_SECT or n_sect != text_idx:
            continue
        sym = all_symbols[i]
        if not sym.name or sym.name.startswith(("ltmp", "L")):
            continue
        if n_value < text_addr or n_value >= text_addr + text_size:
            continue
        if n_value in seen_addrs:
            continue
        seen_addrs.add(n_value)
        func_syms.append(sym)

    func_syms.sort(key=lambda s: s.address)
    if not func_syms:
        raise MachOParseError("no function symbols found in __TEXT,__text")

    functions: List[MachOFunction] = []
    for idx, sym in enumerate(func_syms):
        start = sym.address
        end = func_syms[idx + 1].address if idx + 1 < len(func_syms) else (text_addr + text_size)
        rel_start = start - text_addr
        rel_end = end - text_addr
        fn_code = text_bytes[rel_start:rel_end]
        fn_relocs = tuple(r for r in relocations if start <= r.address < end)
        functions.append(
            MachOFunction(
                name=sym.name,
                address=start,
                size=len(fn_code),
                code=fn_code,
                relocations=fn_relocs,
            )
        )

    return functions, relocations


def _make_disassembler() -> capstone.Cs:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    return md


def _mask_expr(bits: int) -> str:
    if bits == 64:
        return "0xFFFFFFFFFFFFFFFFULL"
    if bits == 32:
        return "0xFFFFFFFFULL"
    if bits == 16:
        return "0xFFFFULL"
    if bits == 8:
        return "0xFFULL"
    raise ValueError(f"unexpected bit width: {bits}")


def _reg_info(insn: capstone.CsInsn, reg_id: int, fn_name: str) -> Tuple[str, int, bool]:
    rname = insn.reg_name(reg_id)
    if rname not in _GPR_INFO:
        raise UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"unsupported register '{rname}'",
        )
    return _GPR_INFO[rname]


def _read_reg(base: str, bits: int, high: bool) -> str:
    if bits == 64:
        return f"st->{base}"
    if bits == 32:
        return f"(uint64_t)(uint32_t)st->{base}"
    if bits == 16:
        return f"(uint64_t)(uint16_t)st->{base}"
    if bits == 8:
        return f"((st->{base} >> 8) & 0xFFULL)" if high else f"(st->{base} & 0xFFULL)"
    raise ValueError(f"unexpected width {bits}")


def _write_reg(base: str, bits: int, high: bool, expr: str) -> str:
    if bits == 64:
        return f"st->{base} = (uint64_t)({expr});"
    if bits == 32:
        # x86-64 invariant: 32-bit GPR writes zero-extend to 64 bits.
        return f"st->{base} = (uint64_t)(uint32_t)({expr});"
    if bits == 16:
        return f"st->{base} = (st->{base} & ~0xFFFFULL) | ((uint64_t)({expr}) & 0xFFFFULL);"
    if bits == 8:
        if high:
            return f"st->{base} = (st->{base} & ~0xFF00ULL) | (((uint64_t)({expr}) & 0xFFULL) << 8);"
        return f"st->{base} = (st->{base} & ~0xFFULL) | ((uint64_t)({expr}) & 0xFFULL);"
    raise ValueError(f"unexpected width {bits}")


def _mem_addr_expr(insn: capstone.CsInsn, op: cs_x86.X86Op, fn_name: str) -> str:
    mem = op.mem
    if mem.segment != 0:
        raise UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"segment override '{insn.reg_name(mem.segment)}' not supported",
        )
    parts: List[str] = []
    if mem.base != 0:
        bname = insn.reg_name(mem.base)
        if bname == "rip":
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                "RIP-relative memory addressing not supported",
            )
        bbase, bbits, bhigh = _reg_info(insn, mem.base, fn_name)
        if bhigh or bbits not in (32, 64):
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                f"unsupported base register '{bname}'",
            )
        parts.append(_read_reg(bbase, bbits, False))
    if mem.index != 0:
        ibase, ibits, ihigh = _reg_info(insn, mem.index, fn_name)
        if ihigh or ibits not in (32, 64):
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                f"unsupported index register '{insn.reg_name(mem.index)}'",
            )
        idx_expr = _read_reg(ibase, ibits, False)
        if mem.scale != 1:
            parts.append(f"({idx_expr} * {mem.scale}ULL)")
        else:
            parts.append(idx_expr)
    if mem.disp != 0 or not parts:
        disp_u = mem.disp & 0xFFFFFFFFFFFFFFFF
        parts.append(f"0x{disp_u:x}ULL")
    return "(" + " + ".join(parts) + ")"


def _op_bits(insn: capstone.CsInsn, op: cs_x86.X86Op, fn_name: str) -> int:
    if op.size in (1, 2, 4, 8):
        return op.size * 8
    raise UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
        f"unsupported operand byte size {op.size}",
    )


def _read_op(insn: capstone.CsInsn, op: cs_x86.X86Op, fn_name: str, bits: Optional[int] = None) -> str:
    if op.type == cs_x86.X86_OP_REG:
        base, rbits, high = _reg_info(insn, op.reg, fn_name)
        return _read_reg(base, rbits, high)
    if op.type == cs_x86.X86_OP_IMM:
        w = bits if bits is not None else _op_bits(insn, op, fn_name)
        mask = (1 << w) - 1
        return f"0x{op.imm & mask:x}ULL"
    if op.type == cs_x86.X86_OP_MEM:
        w = bits if bits is not None else _op_bits(insn, op, fn_name)
        addr = _mem_addr_expr(insn, op, fn_name)
        return f"x64_load{w}(st, {addr})"
    raise UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
        f"unsupported operand type {op.type}",
    )


def _write_op(insn: capstone.CsInsn, op: cs_x86.X86Op, expr: str, fn_name: str) -> str:
    if op.type == cs_x86.X86_OP_REG:
        base, rbits, high = _reg_info(insn, op.reg, fn_name)
        return _write_reg(base, rbits, high, expr)
    if op.type == cs_x86.X86_OP_MEM:
        w = _op_bits(insn, op, fn_name)
        addr = _mem_addr_expr(insn, op, fn_name)
        return f"x64_store{w}(st, {addr}, ({expr}));"
    raise UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
        f"cannot write to operand type {op.type}",
    )


def _lift_single_instruction(
    insn: capstone.CsInsn,
    fn_name: str,
    fn_start: int,
    fn_end: int,
    insn_addrs: Set[int],
    reloc_by_insn: Mapping[int, MachORelocation],
    known_functions: Mapping[str, str],
    relocs_used: List[str],
) -> List[str]:
    mnem = insn.mnemonic
    ops = insn.operands
    reloc = reloc_by_insn.get(insn.address)

    if insn.prefix[0] in (0xF0, 0xF2, 0xF3):  # LOCK / REPNE / REP
        if mnem != "nop":
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                f"prefix 0x{insn.prefix[0]:02x} not supported",
            )

    if mnem not in SUPPORTED_MNEMONICS:
        raise UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, mnem, insn.op_str,
            f"mnemonic '{mnem}' is not in the supported integer subset",
        )

    if reloc is not None and mnem != "call":
        raise UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, mnem, insn.op_str,
            f"relocation to '{reloc.symbol_name}' (type {reloc.reloc_type}) only supported on direct call",
        )

    # NOP (including multi-byte alignment padding with pseudo-memory operands)
    if mnem == "nop":
        return []

    # RET
    if mnem == "ret":
        if len(ops) == 0:
            return [
                "if (x64_pop64(st) == X64_RET_SENTINEL) return;",
                "x64_trap(st, \"unexpected return target\");",
            ]
        raise UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, mnem, insn.op_str,
            "ret with immediate operand not supported",
        )

    # PUSH / POP
    if mnem == "push":
        if len(ops) != 1 or ops[0].size != 8:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                "only 64-bit push is supported",
            )
        val = _read_op(insn, ops[0], fn_name, bits=64)
        return [f"x64_push64(st, {val});"]

    if mnem == "pop":
        if len(ops) != 1 or ops[0].size != 8:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                "only 64-bit pop is supported",
            )
        if ops[0].type == cs_x86.X86_OP_REG:
            return [_write_op(insn, ops[0], "x64_pop64(st)", fn_name)]
        return [
            "{ uint64_t _pv = x64_pop64(st);",
            "  " + _write_op(insn, ops[0], "_pv", fn_name),
            "}",
        ]

    # MOV / MOVABS
    if mnem in ("mov", "movabs"):
        if len(ops) != 2:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        dst_bits = _op_bits(insn, ops[0], fn_name)
        src_expr = _read_op(insn, ops[1], fn_name, bits=dst_bits)
        return [_write_op(insn, ops[0], src_expr, fn_name)]

    # MOVZX / MOVSX / MOVSXD
    if mnem == "movzx":
        if len(ops) != 2:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        src_bits = _op_bits(insn, ops[1], fn_name)
        src_expr = _read_op(insn, ops[1], fn_name, bits=src_bits)
        return [_write_op(insn, ops[0], f"(({src_expr}) & {_mask_expr(src_bits)})", fn_name)]

    if mnem in ("movsx", "movsxd"):
        if len(ops) != 2:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        src_bits = _op_bits(insn, ops[1], fn_name)
        src_expr = _read_op(insn, ops[1], fn_name, bits=src_bits)
        return [_write_op(insn, ops[0], f"x64_sext({src_expr}, {src_bits})", fn_name)]

    # Sign extension helpers: cbw/cwde/cdqe/cwd/cdq/cqo
    if mnem == "cbw":
        return [_write_reg("rax", 16, False, "x64_sext(st->rax & 0xFFULL, 8)")]
    if mnem == "cwde":
        return [_write_reg("rax", 32, False, "x64_sext(st->rax & 0xFFFFULL, 16)")]
    if mnem == "cdqe":
        return ["st->rax = x64_sext(st->rax & 0xFFFFFFFFULL, 32);"]
    if mnem == "cwd":
        return [_write_reg("rdx", 16, False, "(st->rax & 0x8000ULL) ? 0xFFFFULL : 0ULL")]
    if mnem == "cdq":
        return ["st->rdx = (st->rax & 0x80000000ULL) ? 0xFFFFFFFFULL : 0ULL;"]
    if mnem == "cqo":
        return ["st->rdx = (st->rax & 0x8000000000000000ULL) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;"]

    # LEA
    if mnem == "lea":
        if len(ops) != 2 or ops[1].type != cs_x86.X86_OP_MEM or ops[0].type != cs_x86.X86_OP_REG:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected reg, [mem]")
        dst_bits = _op_bits(insn, ops[0], fn_name)
        if dst_bits not in (16, 32, 64):
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, f"unsupported lea width {dst_bits}")
        addr = _mem_addr_expr(insn, ops[1], fn_name)
        return [_write_op(insn, ops[0], addr, fn_name)]

    # ADD / ADC / SUB / SBB / CMP
    if mnem in ("add", "adc", "sub", "sbb", "cmp"):
        if len(ops) != 2:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        bits = _op_bits(insn, ops[0], fn_name)
        a_expr = _read_op(insn, ops[0], fn_name, bits=bits)
        b_expr = _read_op(insn, ops[1], fn_name, bits=bits)
        if mnem == "cmp":
            return [f"(void)x64_sub(st, {a_expr}, {b_expr}, {bits});"]
        if mnem == "add":
            return [f"{{ uint64_t _r = x64_add(st, {a_expr}, {b_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        if mnem == "adc":
            return [f"{{ uint64_t _r = x64_adc(st, {a_expr}, {b_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        if mnem == "sub":
            return [f"{{ uint64_t _r = x64_sub(st, {a_expr}, {b_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        if mnem == "sbb":
            return [f"{{ uint64_t _r = x64_sbb(st, {a_expr}, {b_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]

    # INC / DEC / NEG / NOT
    if mnem in ("inc", "dec", "neg", "not"):
        if len(ops) != 1:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 1 operand")
        bits = _op_bits(insn, ops[0], fn_name)
        a_expr = _read_op(insn, ops[0], fn_name, bits=bits)
        if mnem == "not":
            return [f"{{ uint64_t _r = (~({a_expr})) & {_mask_expr(bits)}; {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        if mnem == "inc":
            return [f"{{ uint64_t _r = x64_inc(st, {a_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        if mnem == "dec":
            return [f"{{ uint64_t _r = x64_dec(st, {a_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        if mnem == "neg":
            return [f"{{ uint64_t _r = x64_neg(st, {a_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]

    # AND / OR / XOR / TEST
    if mnem in ("and", "or", "xor", "test"):
        if len(ops) != 2:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 2 operands")
        bits = _op_bits(insn, ops[0], fn_name)
        a_expr = _read_op(insn, ops[0], fn_name, bits=bits)
        b_expr = _read_op(insn, ops[1], fn_name, bits=bits)
        op_sym = {"and": "&", "test": "&", "or": "|", "xor": "^"}[mnem]
        if mnem == "test":
            return [f"(void)x64_logic(st, ({a_expr}) & ({b_expr}), {bits});"]
        return [f"{{ uint64_t _r = x64_logic(st, ({a_expr}) {op_sym} ({b_expr}), {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]

    # SHL / SAL / SHR / SAR / ROL / ROR
    if mnem in ("shl", "sal", "shr", "sar", "rol", "ror"):
        if len(ops) == 1:
            bits = _op_bits(insn, ops[0], fn_name)
            cnt_expr = "1ULL"
        elif len(ops) == 2:
            bits = _op_bits(insn, ops[0], fn_name)
            cnt_expr = _read_op(insn, ops[1], fn_name, bits=8)
        else:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 1 or 2 operands")
        a_expr = _read_op(insn, ops[0], fn_name, bits=bits)
        helper = "shl" if mnem in ("shl", "sal") else mnem
        return [f"{{ uint64_t _r = x64_{helper}(st, {a_expr}, {cnt_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]

    # IMUL (1-, 2-, 3-operand)
    if mnem == "imul":
        if len(ops) == 1:
            bits = _op_bits(insn, ops[0], fn_name)
            src = _read_op(insn, ops[0], fn_name, bits=bits)
            return [f"x64_imul1(st, {src}, {bits});"]
        if len(ops) == 2:
            bits = _op_bits(insn, ops[0], fn_name)
            a_expr = _read_op(insn, ops[0], fn_name, bits=bits)
            b_expr = _read_op(insn, ops[1], fn_name, bits=bits)
            return [f"{{ uint64_t _r = x64_imul(st, {a_expr}, {b_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        if len(ops) == 3:
            bits = _op_bits(insn, ops[0], fn_name)
            a_expr = _read_op(insn, ops[1], fn_name, bits=bits)
            b_expr = _read_op(insn, ops[2], fn_name, bits=bits)
            return [f"{{ uint64_t _r = x64_imul(st, {a_expr}, {b_expr}, {bits}); {_write_op(insn, ops[0], '_r', fn_name)} }}"]
        raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "invalid imul operand count")

    # MUL / DIV / IDIV
    if mnem in ("mul", "div", "idiv"):
        if len(ops) != 1:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 1 operand")
        bits = _op_bits(insn, ops[0], fn_name)
        src = _read_op(insn, ops[0], fn_name, bits=bits)
        return [f"x64_{mnem}(st, {src}, {bits});"]

    # CMOVcc
    if mnem in _CMOV_MNEMONICS:
        if len(ops) != 2 or ops[0].type != cs_x86.X86_OP_REG:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected reg, r/m")
        cc = _COND_CODES[mnem[4:]]
        bits = _op_bits(insn, ops[0], fn_name)
        if bits not in (16, 32, 64):
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, f"unsupported cmov width {bits}")
        src = _read_op(insn, ops[1], fn_name, bits=bits)
        # Note: on x86-64, 32-bit CMOVcc zero-extends dst even when condition is false!
        if bits == 32:
            base, _, _ = _reg_info(insn, ops[0].reg, fn_name)
            return [
                f"if (x64_cond_{cc}(st)) {{ {_write_op(insn, ops[0], src, fn_name)} }} "
                f"else {{ st->{base} = (uint64_t)(uint32_t)st->{base}; }}"
            ]
        return [f"if (x64_cond_{cc}(st)) {{ {_write_op(insn, ops[0], src, fn_name)} }}"]

    # SETcc
    if mnem in _SETCC_MNEMONICS:
        if len(ops) != 1 or ops[0].size != 1:
            raise UnsupportedInstructionError(fn_name, insn.address, insn.bytes, mnem, insn.op_str, "expected 8-bit r/m")
        cc = _COND_CODES[mnem[3:]]
        return [_write_op(insn, ops[0], f"(x64_cond_{cc}(st) ? 1ULL : 0ULL)", fn_name)]

    # JMP / Jcc (direct intra-function only)
    if mnem == "jmp" or mnem in _JCC_MNEMONICS:
        if len(ops) != 1 or ops[0].type != cs_x86.X86_OP_IMM:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                "indirect or non-immediate branches are not supported",
            )
        target = ops[0].imm
        if not (fn_start <= target < fn_end) or target not in insn_addrs:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                f"branch target 0x{target:x} is outside function or not an instruction boundary",
            )
        lbl = f"L_{target:x}"
        if mnem == "jmp":
            return [f"goto {lbl};"]
        cc = _COND_CODES[mnem[1:]]
        return [f"if (x64_cond_{cc}(st)) goto {lbl};"]

    # CALL (direct relocated intra-object call only)
    if mnem == "call":
        if len(ops) != 1 or ops[0].type != cs_x86.X86_OP_IMM:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                "indirect calls are not supported",
            )
        if reloc is None:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                f"direct call target 0x{ops[0].imm:x} has no symbol relocation",
            )
        if not reloc.extern or reloc.reloc_type != X86_64_RELOC_BRANCH or not reloc.pcrel or reloc.length != 2:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                f"unsupported call relocation type {reloc.reloc_type} for '{reloc.symbol_name}'",
            )
        if reloc.symbol_name not in known_functions:
            raise UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, mnem, insn.op_str,
                f"unresolved external callee '{reloc.symbol_name}'",
            )
        callee_c = known_functions[reloc.symbol_name]
        if reloc.symbol_name not in relocs_used:
            relocs_used.append(reloc.symbol_name)
        return [
            "x64_push64(st, X64_RET_SENTINEL);",
            f"{callee_c}(st);",
        ]

    raise UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, mnem, insn.op_str,
        "unhandled instruction form",
    )


def _decode_exact(
    code: bytes,
    name: str,
    base_address: int,
) -> List[capstone.CsInsn]:
    if not code:
        raise UnsupportedInstructionError(name, base_address, b"", "<empty>", "", "empty code buffer")
    md = _make_disassembler()
    insns = list(md.disasm(code, base_address))
    if not insns:
        raise UnsupportedInstructionError(
            name, base_address, code[: min(len(code), 15)], "<invalid>", "",
            "capstone failed to decode any instruction",
        )
    expected = base_address
    for insn in insns:
        if insn.address != expected:
            gap = code[expected - base_address : insn.address - base_address]
            raise UnsupportedInstructionError(
                name, expected, gap, "<invalid>", "",
                "undecoded byte gap inside instruction stream",
            )
        expected += insn.size
    end = base_address + len(code)
    if expected != end:
        tail = code[expected - base_address :]
        raise UnsupportedInstructionError(
            name, expected, tail, "<invalid>", "",
            f"undecoded trailing {len(tail)} byte(s)",
        )
    return insns


def lift_bytes(
    code: bytes,
    name: str,
    *,
    base_address: int = 0,
    prefix: str = "lifted_",
    relocations: Sequence[MachORelocation] = (),
    known_functions: Optional[Mapping[str, str]] = None,
) -> FunctionLiftResult:
    """Decode and lift a single x86-64 function byte buffer into a C function body."""
    insns = _decode_exact(code, name, base_address)
    fn_start = base_address
    fn_end = base_address + len(code)
    insn_addrs = {insn.address for insn in insns}

    # Map each relocation to the instruction that contains it.
    reloc_by_insn: Dict[int, MachORelocation] = {}
    for rel in relocations:
        matched = False
        for insn in insns:
            if insn.address <= rel.address < insn.address + insn.size:
                if insn.address in reloc_by_insn:
                    raise UnsupportedInstructionError(
                        name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                        "multiple relocations on a single instruction not supported",
                    )
                reloc_by_insn[insn.address] = rel
                matched = True
                break
        if not matched:
            raise UnsupportedInstructionError(
                name, rel.address, b"", "<reloc>", rel.symbol_name,
                "relocation address does not fall within any decoded instruction",
            )

    # Identify intra-function branch targets so we only emit needed C labels.
    labels: Set[int] = set()
    for insn in insns:
        if insn.mnemonic == "jmp" or insn.mnemonic in _JCC_MNEMONICS:
            if len(insn.operands) == 1 and insn.operands[0].type == cs_x86.X86_OP_IMM:
                labels.add(insn.operands[0].imm)

    known_map = dict(known_functions) if known_functions is not None else {}
    c_name = f"{prefix}{sanitize_symbol_name(name)}"
    known_map.setdefault(name, c_name)

    opcode_counts: Dict[str, int] = {}
    relocs_used: List[str] = []
    body_lines: List[str] = [f"static void {c_name}_body(X64State *st) {{"]

    for insn in insns:
        opcode_counts[insn.mnemonic] = opcode_counts.get(insn.mnemonic, 0) + 1
        if insn.address in labels:
            body_lines.append(f"L_{insn.address:x}: ;")
        stmts = _lift_single_instruction(
            insn,
            fn_name=name,
            fn_start=fn_start,
            fn_end=fn_end,
            insn_addrs=insn_addrs,
            reloc_by_insn=reloc_by_insn,
            known_functions=known_map,
            relocs_used=relocs_used,
        )
        hex_b = bytes(insn.bytes).hex()
        comment = f"/* 0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip() + f" [{hex_b}] */"
        body_lines.append(f"    {comment}")
        for s in stmts:
            body_lines.append(f"    {s}")

    body_lines.append("    x64_trap(st, \"fell off end of function without ret\");")
    body_lines.append("}")

    return FunctionLiftResult(
        name=name,
        c_name=c_name,
        address=base_address,
        size=len(code),
        instruction_count=len(insns),
        opcode_counts=dict(sorted(opcode_counts.items())),
        c_code="\n".join(body_lines),
        relocations_used=tuple(relocs_used),
    )


def probe_bytes(
    code: bytes,
    name: str,
    *,
    base_address: int = 0,
    relocations: Sequence[MachORelocation] = (),
    known_functions: Optional[Mapping[str, str]] = None,
) -> ProbeReport:
    """Inspect a function byte buffer for support status without aborting on first error."""
    try:
        insns = _decode_exact(code, name, base_address)
    except UnsupportedInstructionError as err:
        return ProbeReport(
            function=name,
            address=base_address,
            size=len(code),
            supported=False,
            instruction_count=0,
            opcode_counts={},
            errors=(err.to_dict(),),
        )

    fn_start = base_address
    fn_end = base_address + len(code)
    insn_addrs = {insn.address for insn in insns}
    reloc_by_insn: Dict[int, MachORelocation] = {}
    errors: List[Dict[str, object]] = []
    for rel in relocations:
        for insn in insns:
            if insn.address <= rel.address < insn.address + insn.size:
                reloc_by_insn[insn.address] = rel
                break

    known_map = dict(known_functions) if known_functions is not None else {}
    known_map.setdefault(name, f"probe_{sanitize_symbol_name(name)}")

    opcode_counts: Dict[str, int] = {}
    for insn in insns:
        opcode_counts[insn.mnemonic] = opcode_counts.get(insn.mnemonic, 0) + 1
        try:
            _lift_single_instruction(
                insn,
                fn_name=name,
                fn_start=fn_start,
                fn_end=fn_end,
                insn_addrs=insn_addrs,
                reloc_by_insn=reloc_by_insn,
                known_functions=known_map,
                relocs_used=[],
            )
        except UnsupportedInstructionError as err:
            errors.append(err.to_dict())

    return ProbeReport(
        function=name,
        address=base_address,
        size=len(code),
        supported=(len(errors) == 0),
        instruction_count=len(insns),
        opcode_counts=dict(sorted(opcode_counts.items())),
        errors=tuple(errors),
    )


def _runtime_preamble() -> str:
    return r"""/* Auto-generated by static-recomp/pilot/lift_x86_64.py — DO NOT EDIT */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define X64_MEM_SIZE     65536U
#define X64_RET_SENTINEL 0xDEADBEEFCAFE0000ULL
#if defined(__GNUC__) || defined(__clang__)
#define X64_INLINE __attribute__((unused)) static inline
#else
#define X64_INLINE static inline
#endif

typedef struct X64State {
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint8_t  cf, pf, af, zf, sf, of;
    uint8_t  mem[X64_MEM_SIZE];
} X64State;

X64_INLINE void x64_trap(const X64State *st, const char *reason) {
    (void)st;
    fprintf(stderr, "x64 lifted runtime trap: %s\n", reason);
    abort();
}

X64_INLINE void x64_init_state(X64State *st) {
    memset(st, 0, sizeof(*st));
    st->rsp = (uint64_t)(X64_MEM_SIZE - 16U);
    uint64_t sentinel = X64_RET_SENTINEL;
    memcpy(&st->mem[st->rsp], &sentinel, sizeof(sentinel));
}

X64_INLINE uint64_t x64_mask(int bits) {
    return (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
}

X64_INLINE uint64_t x64_sign_bit(int bits) {
    return 1ULL << (bits - 1);
}

X64_INLINE uint64_t x64_sext(uint64_t val, int bits) {
    if (bits == 64) return val;
    uint64_t m = x64_mask(bits);
    uint64_t sb = x64_sign_bit(bits);
    val &= m;
    return (val & sb) ? (val | ~m) : val;
}

X64_INLINE uint8_t x64_parity8(uint64_t v) {
    uint8_t x = (uint8_t)v;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return (uint8_t)((~x) & 1U);
}

X64_INLINE void x64_set_szp(X64State *st, uint64_t res, int bits) {
    uint64_t m = x64_mask(bits);
    res &= m;
    st->zf = (uint8_t)(res == 0);
    st->sf = (uint8_t)((res >> (bits - 1)) & 1ULL);
    st->pf = x64_parity8(res);
}

X64_INLINE uint64_t x64_load_n(const X64State *st, uint64_t addr, size_t n) {
    if (addr > X64_MEM_SIZE || n > X64_MEM_SIZE - addr) {
        x64_trap(st, "memory load out of bounds");
    }
    uint64_t v = 0;
    memcpy(&v, &st->mem[addr], n);
    return v;
}

X64_INLINE void x64_store_n(X64State *st, uint64_t addr, uint64_t val, size_t n) {
    if (addr > X64_MEM_SIZE || n > X64_MEM_SIZE - addr) {
        x64_trap(st, "memory store out of bounds");
    }
    memcpy(&st->mem[addr], &val, n);
}

X64_INLINE uint64_t x64_load8(const X64State *st, uint64_t a)  { return x64_load_n(st, a, 1); }
X64_INLINE uint64_t x64_load16(const X64State *st, uint64_t a) { return x64_load_n(st, a, 2); }
X64_INLINE uint64_t x64_load32(const X64State *st, uint64_t a) { return x64_load_n(st, a, 4); }
X64_INLINE uint64_t x64_load64(const X64State *st, uint64_t a) { return x64_load_n(st, a, 8); }
X64_INLINE void x64_store8(X64State *st, uint64_t a, uint64_t v)  { x64_store_n(st, a, v, 1); }
X64_INLINE void x64_store16(X64State *st, uint64_t a, uint64_t v) { x64_store_n(st, a, v, 2); }
X64_INLINE void x64_store32(X64State *st, uint64_t a, uint64_t v) { x64_store_n(st, a, v, 4); }
X64_INLINE void x64_store64(X64State *st, uint64_t a, uint64_t v) { x64_store_n(st, a, v, 8); }

X64_INLINE void x64_push64(X64State *st, uint64_t v) {
    st->rsp -= 8ULL;
    x64_store64(st, st->rsp, v);
}

X64_INLINE uint64_t x64_pop64(X64State *st) {
    uint64_t v = x64_load64(st, st->rsp);
    st->rsp += 8ULL;
    return v;
}

X64_INLINE uint64_t x64_add(X64State *st, uint64_t a, uint64_t b, int bits) {
    uint64_t m = x64_mask(bits);
    a &= m; b &= m;
    uint64_t r = (a + b) & m;
    st->cf = (uint8_t)(r < a);
    st->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> (bits - 1)) & 1ULL);
    st->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1ULL);
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_adc(X64State *st, uint64_t a, uint64_t b, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t cin = st->cf & 1U;
    a &= m; b &= m;
    uint64_t r = (a + b + cin) & m;
    st->cf = (uint8_t)(cin ? (r <= a) : (r < a));
    st->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> (bits - 1)) & 1ULL);
    st->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1ULL);
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_sub(X64State *st, uint64_t a, uint64_t b, int bits) {
    uint64_t m = x64_mask(bits);
    a &= m; b &= m;
    uint64_t r = (a - b) & m;
    st->cf = (uint8_t)(a < b);
    st->of = (uint8_t)((((a ^ b) & (a ^ r)) >> (bits - 1)) & 1ULL);
    st->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1ULL);
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_sbb(X64State *st, uint64_t a, uint64_t b, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t bin = st->cf & 1U;
    a &= m; b &= m;
    uint64_t r = (a - b - bin) & m;
    st->cf = (uint8_t)(bin ? (a <= b) : (a < b));
    st->of = (uint8_t)((((a ^ b) & (a ^ r)) >> (bits - 1)) & 1ULL);
    st->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1ULL);
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_inc(X64State *st, uint64_t a, int bits) {
    uint64_t saved_cf = st->cf;
    uint64_t r = x64_add(st, a, 1ULL, bits);
    st->cf = (uint8_t)saved_cf;
    return r;
}

X64_INLINE uint64_t x64_dec(X64State *st, uint64_t a, int bits) {
    uint64_t saved_cf = st->cf;
    uint64_t r = x64_sub(st, a, 1ULL, bits);
    st->cf = (uint8_t)saved_cf;
    return r;
}

X64_INLINE uint64_t x64_neg(X64State *st, uint64_t a, int bits) {
    uint64_t r = x64_sub(st, 0ULL, a, bits);
    st->cf = (uint8_t)((a & x64_mask(bits)) != 0);
    return r;
}

X64_INLINE uint64_t x64_logic(X64State *st, uint64_t r, int bits) {
    r &= x64_mask(bits);
    st->cf = 0;
    st->of = 0;
    st->af = 0;
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_shl(X64State *st, uint64_t a, uint64_t cnt, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t cmask = (bits == 64) ? 63ULL : 31ULL;
    cnt &= cmask;
    a &= m;
    if (cnt == 0) return a;
    if (cnt > (uint64_t)bits) {
        st->cf = 0; st->of = 0;
        x64_set_szp(st, 0, bits);
        return 0;
    }
    uint64_t r = (a << cnt) & m;
    st->cf = (uint8_t)((a >> ((uint64_t)bits - cnt)) & 1ULL);
    if (cnt == 1) st->of = (uint8_t)(((r >> (bits - 1)) & 1ULL) ^ st->cf);
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_shr(X64State *st, uint64_t a, uint64_t cnt, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t cmask = (bits == 64) ? 63ULL : 31ULL;
    cnt &= cmask;
    a &= m;
    if (cnt == 0) return a;
    if (cnt > (uint64_t)bits) {
        st->cf = 0; st->of = 0;
        x64_set_szp(st, 0, bits);
        return 0;
    }
    uint64_t r = a >> cnt;
    st->cf = (uint8_t)((a >> (cnt - 1ULL)) & 1ULL);
    if (cnt == 1) st->of = (uint8_t)((a >> (bits - 1)) & 1ULL);
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_sar(X64State *st, uint64_t a, uint64_t cnt, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t cmask = (bits == 64) ? 63ULL : 31ULL;
    cnt &= cmask;
    a &= m;
    if (cnt == 0) return a;
    int64_t sa = (int64_t)x64_sext(a, bits);
    uint64_t sb = (uint64_t)((sa < 0) ? 1 : 0);
    uint64_t r;
    if (cnt >= (uint64_t)bits) {
        r = sb ? m : 0ULL;
        st->cf = (uint8_t)sb;
    } else {
        r = ((uint64_t)(sa >> cnt)) & m;
        st->cf = (uint8_t)((a >> (cnt - 1ULL)) & 1ULL);
    }
    if (cnt == 1) st->of = 0;
    x64_set_szp(st, r, bits);
    return r;
}

X64_INLINE uint64_t x64_rol(X64State *st, uint64_t a, uint64_t cnt, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t cmask = (bits == 64) ? 63ULL : 31ULL;
    cnt &= cmask;
    a &= m;
    if (cnt == 0) return a;
    uint64_t eff = cnt % (uint64_t)bits;
    uint64_t r = (eff == 0) ? a : (((a << eff) | (a >> ((uint64_t)bits - eff))) & m);
    st->cf = (uint8_t)(r & 1ULL);
    if (cnt == 1) st->of = (uint8_t)(((r >> (bits - 1)) & 1ULL) ^ st->cf);
    return r;
}

X64_INLINE uint64_t x64_ror(X64State *st, uint64_t a, uint64_t cnt, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t cmask = (bits == 64) ? 63ULL : 31ULL;
    cnt &= cmask;
    a &= m;
    if (cnt == 0) return a;
    uint64_t eff = cnt % (uint64_t)bits;
    uint64_t r = (eff == 0) ? a : (((a >> eff) | (a << ((uint64_t)bits - eff))) & m);
    st->cf = (uint8_t)((r >> (bits - 1)) & 1ULL);
    if (cnt == 1) st->of = (uint8_t)(((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1ULL);
    return r;
}

X64_INLINE uint64_t x64_imul(X64State *st, uint64_t a, uint64_t b, int bits) {
    __int128 sa = (__int128)(int64_t)x64_sext(a, bits);
    __int128 sb = (__int128)(int64_t)x64_sext(b, bits);
    __int128 prod = sa * sb;
    uint64_t r = (uint64_t)prod & x64_mask(bits);
    uint8_t ov = (uint8_t)((__int128)(int64_t)x64_sext(r, bits) != prod);
    st->cf = ov;
    st->of = ov;
    return r;
}

X64_INLINE void x64_mul(X64State *st, uint64_t src, int bits) {
    if (bits == 64) {
        __uint128_t prod = (__uint128_t)st->rax * (__uint128_t)src;
        st->rax = (uint64_t)prod;
        st->rdx = (uint64_t)(prod >> 64);
        st->cf = st->of = (uint8_t)(st->rdx != 0);
    } else if (bits == 32) {
        uint64_t prod = (uint64_t)(uint32_t)st->rax * (uint64_t)(uint32_t)src;
        st->rax = (uint64_t)(uint32_t)prod;
        st->rdx = (uint64_t)(uint32_t)(prod >> 32);
        st->cf = st->of = (uint8_t)(st->rdx != 0);
    } else if (bits == 16) {
        uint32_t prod = (uint32_t)(uint16_t)st->rax * (uint32_t)(uint16_t)src;
        st->rax = (st->rax & ~0xFFFFULL) | (prod & 0xFFFFULL);
        st->rdx = (st->rdx & ~0xFFFFULL) | ((prod >> 16) & 0xFFFFULL);
        st->cf = st->of = (uint8_t)(((prod >> 16) & 0xFFFFU) != 0);
    } else {
        uint16_t prod = (uint16_t)(uint8_t)st->rax * (uint16_t)(uint8_t)src;
        st->rax = (st->rax & ~0xFFFFULL) | (uint64_t)prod;
        st->cf = st->of = (uint8_t)((prod >> 8) != 0);
    }
}

X64_INLINE void x64_imul1(X64State *st, uint64_t src, int bits) {
    if (bits == 64) {
        __int128 prod = (__int128)(int64_t)st->rax * (__int128)(int64_t)src;
        st->rax = (uint64_t)prod;
        st->rdx = (uint64_t)((__uint128_t)prod >> 64);
        st->cf = st->of = (uint8_t)((__int128)(int64_t)st->rax != prod);
    } else if (bits == 32) {
        int64_t prod = (int64_t)(int32_t)(uint32_t)st->rax * (int64_t)(int32_t)(uint32_t)src;
        st->rax = (uint64_t)(uint32_t)prod;
        st->rdx = (uint64_t)(uint32_t)((uint64_t)prod >> 32);
        st->cf = st->of = (uint8_t)((int64_t)(int32_t)(uint32_t)st->rax != prod);
    } else if (bits == 16) {
        int32_t prod = (int32_t)(int16_t)(uint16_t)st->rax * (int32_t)(int16_t)(uint16_t)src;
        st->rax = (st->rax & ~0xFFFFULL) | ((uint64_t)prod & 0xFFFFULL);
        st->rdx = (st->rdx & ~0xFFFFULL) | (((uint64_t)prod >> 16) & 0xFFFFULL);
        st->cf = st->of = (uint8_t)((int32_t)(int16_t)(uint16_t)st->rax != prod);
    } else {
        int16_t prod = (int16_t)(int8_t)(uint8_t)st->rax * (int16_t)(int8_t)(uint8_t)src;
        st->rax = (st->rax & ~0xFFFFULL) | ((uint64_t)(uint16_t)prod);
        st->cf = st->of = (uint8_t)((int16_t)(int8_t)(uint8_t)st->rax != prod);
    }
}

X64_INLINE void x64_div(X64State *st, uint64_t src, int bits) {
    if (bits == 64) {
        if (src == 0) x64_trap(st, "div64 by zero");
        __uint128_t num = ((__uint128_t)st->rdx << 64) | (__uint128_t)st->rax;
        __uint128_t q = num / src;
        if ((q >> 64) != 0) x64_trap(st, "div64 overflow");
        st->rax = (uint64_t)q;
        st->rdx = (uint64_t)(num % src);
    } else if (bits == 32) {
        uint32_t d = (uint32_t)src;
        if (d == 0) x64_trap(st, "div32 by zero");
        uint64_t num = ((uint64_t)(uint32_t)st->rdx << 32) | (uint32_t)st->rax;
        uint64_t q = num / d;
        if (q > 0xFFFFFFFFULL) x64_trap(st, "div32 overflow");
        st->rax = q;
        st->rdx = num % d;
    } else if (bits == 16) {
        uint16_t d = (uint16_t)src;
        if (d == 0) x64_trap(st, "div16 by zero");
        uint32_t num = ((uint32_t)(uint16_t)st->rdx << 16) | (uint16_t)st->rax;
        uint32_t q = num / d;
        if (q > 0xFFFFU) x64_trap(st, "div16 overflow");
        st->rax = (st->rax & ~0xFFFFULL) | (uint64_t)q;
        st->rdx = (st->rdx & ~0xFFFFULL) | (uint64_t)(num % d);
    } else {
        uint8_t d = (uint8_t)src;
        if (d == 0) x64_trap(st, "div8 by zero");
        uint16_t num = (uint16_t)st->rax;
        uint16_t q = num / d;
        if (q > 0xFFU) x64_trap(st, "div8 overflow");
        uint16_t r = num % d;
        st->rax = (st->rax & ~0xFFFFULL) | ((uint64_t)r << 8) | (uint64_t)q;
    }
}

X64_INLINE void x64_idiv(X64State *st, uint64_t src, int bits) {
    if (bits == 64) {
        int64_t d = (int64_t)src;
        if (d == 0) x64_trap(st, "idiv64 by zero");
        __int128 num = (__int128)(((__uint128_t)st->rdx << 64) | (__uint128_t)st->rax);
        if (num == (__int128)((__uint128_t)1 << 127) && d == -1) x64_trap(st, "idiv64 overflow");
        __int128 q = num / d;
        if (q > INT64_MAX || q < INT64_MIN) x64_trap(st, "idiv64 quotient overflow");
        st->rax = (uint64_t)(int64_t)q;
        st->rdx = (uint64_t)(int64_t)(num % d);
    } else if (bits == 32) {
        int32_t d = (int32_t)(uint32_t)src;
        if (d == 0) x64_trap(st, "idiv32 by zero");
        int64_t num = (int64_t)(((uint64_t)(uint32_t)st->rdx << 32) | (uint32_t)st->rax);
        if (num == INT64_MIN && d == -1) x64_trap(st, "idiv32 overflow");
        int64_t q = num / d;
        if (q > INT32_MAX || q < INT32_MIN) x64_trap(st, "idiv32 quotient overflow");
        st->rax = (uint64_t)(uint32_t)(int32_t)q;
        st->rdx = (uint64_t)(uint32_t)(int32_t)(num % d);
    } else if (bits == 16) {
        int16_t d = (int16_t)(uint16_t)src;
        if (d == 0) x64_trap(st, "idiv16 by zero");
        int32_t num = (int32_t)(((uint32_t)(uint16_t)st->rdx << 16) | (uint16_t)st->rax);
        if (num == INT32_MIN && d == -1) x64_trap(st, "idiv16 overflow");
        int32_t q = num / d;
        if (q > INT16_MAX || q < INT16_MIN) x64_trap(st, "idiv16 quotient overflow");
        st->rax = (st->rax & ~0xFFFFULL) | ((uint64_t)(uint16_t)(int16_t)q);
        st->rdx = (st->rdx & ~0xFFFFULL) | ((uint64_t)(uint16_t)(int16_t)(num % d));
    } else {
        int8_t d = (int8_t)(uint8_t)src;
        if (d == 0) x64_trap(st, "idiv8 by zero");
        int16_t num = (int16_t)(uint16_t)st->rax;
        if (num == INT16_MIN && d == -1) x64_trap(st, "idiv8 overflow");
        int16_t q = num / d;
        if (q > INT8_MAX || q < INT8_MIN) x64_trap(st, "idiv8 quotient overflow");
        int16_t r = num % d;
        st->rax = (st->rax & ~0xFFFFULL) | ((uint64_t)(uint8_t)(int8_t)r << 8) | ((uint64_t)(uint8_t)(int8_t)q);
    }
}

X64_INLINE int x64_cond_o(const X64State *st)  { return st->of != 0; }
X64_INLINE int x64_cond_no(const X64State *st) { return st->of == 0; }
X64_INLINE int x64_cond_b(const X64State *st)  { return st->cf != 0; }
X64_INLINE int x64_cond_ae(const X64State *st) { return st->cf == 0; }
X64_INLINE int x64_cond_e(const X64State *st)  { return st->zf != 0; }
X64_INLINE int x64_cond_ne(const X64State *st) { return st->zf == 0; }
X64_INLINE int x64_cond_be(const X64State *st) { return (st->cf | st->zf) != 0; }
X64_INLINE int x64_cond_a(const X64State *st)  { return (st->cf == 0) && (st->zf == 0); }
X64_INLINE int x64_cond_s(const X64State *st)  { return st->sf != 0; }
X64_INLINE int x64_cond_ns(const X64State *st) { return st->sf == 0; }
X64_INLINE int x64_cond_p(const X64State *st)  { return st->pf != 0; }
X64_INLINE int x64_cond_np(const X64State *st) { return st->pf == 0; }
X64_INLINE int x64_cond_l(const X64State *st)  { return st->sf != st->of; }
X64_INLINE int x64_cond_ge(const X64State *st) { return st->sf == st->of; }
X64_INLINE int x64_cond_le(const X64State *st) { return (st->zf != 0) || (st->sf != st->of); }
X64_INLINE int x64_cond_g(const X64State *st)  { return (st->zf == 0) && (st->sf == st->of); }
"""


def _emit_wrapper(fn: FunctionLiftResult) -> Tuple[str, str]:
    sig = f"uint64_t {fn.c_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)"
    wrapper = "\n".join([
        f"{sig} {{",
        "    X64State st;",
        "    x64_init_state(&st);",
        "    st.rdi = a0;",
        "    st.rsi = a1;",
        "    st.rdx = a2;",
        "    st.rcx = a3;",
        "    st.r8  = a4;",
        "    st.r9  = a5;",
        f"    {fn.c_name}_body(&st);",
        "    return st.rax;",
        "}",
    ])
    return sig + ";", wrapper


def assemble_translation_unit(
    lifted_fns: Sequence[FunctionLiftResult],
    source: str,
    prefix: str,
    header_name: str = "lifted_x86_64.h",
) -> LiftResult:
    c_parts: List[str] = [_runtime_preamble()]
    # Forward declarations for intra-object calls
    for fn in lifted_fns:
        c_parts.append(f"static void {fn.c_name}_body(X64State *st);")
    c_parts.append("")
    # Bodies
    for fn in lifted_fns:
        c_parts.append(fn.c_code)
        c_parts.append("")
    # Public ABI wrappers (SysV AMD64 integer args in rdi, rsi, rdx, rcx, r8, r9 -> rax)
    decls: List[str] = []
    for fn in lifted_fns:
        decl, wrap = _emit_wrapper(fn)
        decls.append(decl)
        c_parts.append(wrap)
        c_parts.append("")

    guard = re.sub(r"[^A-Za-z0-9]", "_", header_name).upper()
    h_parts = [
        f"/* Auto-generated by static-recomp/pilot/lift_x86_64.py — DO NOT EDIT */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "#include <stdint.h>",
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
        *decls,
        "#ifdef __cplusplus",
        "}",
        "#endif",
        f"#endif /* {guard} */",
        "",
    ]

    total_insns = sum(f.instruction_count for f in lifted_fns)
    total_bytes = sum(f.size for f in lifted_fns)
    agg_opcodes: Dict[str, int] = {}
    for fn in lifted_fns:
        for k, v in fn.opcode_counts.items():
            agg_opcodes[k] = agg_opcodes.get(k, 0) + v

    manifest: Dict[str, object] = {
        "api_version": API_VERSION,
        "source": source,
        "prefix": prefix,
        "function_count": len(lifted_fns),
        "total_bytes": total_bytes,
        "total_instructions": total_insns,
        "opcode_counts": dict(sorted(agg_opcodes.items())),
        "functions": [
            {
                "name": fn.name,
                "c_name": fn.c_name,
                "address": f"0x{fn.address:x}",
                "size": fn.size,
                "instruction_count": fn.instruction_count,
                "opcode_counts": fn.opcode_counts,
                "relocations_used": list(fn.relocations_used),
            }
            for fn in lifted_fns
        ],
    }

    return LiftResult(
        source=source,
        prefix=prefix,
        functions=tuple(lifted_fns),
        c_source="\n".join(c_parts),
        h_source="\n".join(h_parts),
        manifest=manifest,
    )


def lift_macho(
    source: Union[str, pathlib.Path, bytes, bytearray],
    *,
    functions: Optional[Sequence[str]] = None,
    prefix: str = "lifted_",
    source_label: Optional[str] = None,
    header_name: str = "lifted_x86_64.h",
) -> LiftResult:
    """Lift functions from an x86-64 Mach-O 64-bit MH_OBJECT into a C translation unit."""
    parsed_fns, _all_relocs = parse_macho64_x86_64(source)
    label = source_label or (str(source) if isinstance(source, (str, pathlib.Path)) else "<bytes>")

    if functions is not None:
        wanted = set(functions)
        # Allow matching with or without leading underscore
        selected = [
            f for f in parsed_fns
            if f.name in wanted or f.name.lstrip("_") in wanted
        ]
        found_names = {f.name for f in selected} | {f.name.lstrip("_") for f in selected}
        missing = sorted(w for w in wanted if w not in found_names)
        if missing:
            raise MachOParseError(f"requested function(s) not found in __TEXT,__text: {', '.join(missing)}")
    else:
        selected = parsed_fns

    # Include callees referenced by selected functions via intra-object relocations.
    by_name = {f.name: f for f in parsed_fns}
    closure: List[MachOFunction] = []
    seen: Set[str] = set()
    queue = list(selected)
    while queue:
        fn = queue.pop(0)
        if fn.name in seen:
            continue
        seen.add(fn.name)
        closure.append(fn)
        for rel in fn.relocations:
            if rel.extern and rel.reloc_type == X86_64_RELOC_BRANCH and rel.symbol_name in by_name:
                if rel.symbol_name not in seen:
                    queue.append(by_name[rel.symbol_name])

    known_map = {fn.name: f"{prefix}{sanitize_symbol_name(fn.name)}_body" for fn in closure}
    lifted = [
        lift_bytes(
            fn.code,
            fn.name,
            base_address=fn.address,
            prefix=prefix,
            relocations=fn.relocations,
            known_functions=known_map,
        )
        for fn in closure
    ]
    return assemble_translation_unit(lifted, source=label, prefix=prefix, header_name=header_name)


def probe_macho(
    source: Union[str, pathlib.Path, bytes, bytearray],
    *,
    functions: Optional[Sequence[str]] = None,
) -> List[ProbeReport]:
    """Probe functions in an x86-64 Mach-O MH_OBJECT for instruction support coverage."""
    parsed_fns, _all_relocs = parse_macho64_x86_64(source)
    if functions is not None:
        wanted = set(functions)
        selected = [f for f in parsed_fns if f.name in wanted or f.name.lstrip("_") in wanted]
    else:
        selected = parsed_fns

    known_map = {fn.name: f"probe_{sanitize_symbol_name(fn.name)}_body" for fn in parsed_fns}
    return [
        probe_bytes(
            fn.code,
            fn.name,
            base_address=fn.address,
            relocations=fn.relocations,
            known_functions=known_map,
        )
        for fn in selected
    ]


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Bounded offline x86-64 -> C static lifter (arm64 Mach-O target)."
    )
    src = p.add_mutually_exclusive_group(required=False)
    src.add_argument("--input", help="Path to x86-64 Mach-O 64-bit MH_OBJECT (.o) file.")
    src.add_argument("--raw-hex", help="Raw x86-64 instruction bytes as hex (spaces allowed).")

    p.add_argument("--name", default="raw_func", help="Function name for --raw-hex (default: raw_func).")
    p.add_argument("--output", help="Output C file path (required unless --probe or --list-supported).")
    p.add_argument("--header", help="Optional output C header path.")
    p.add_argument("--manifest", help="Optional JSON manifest output path.")
    p.add_argument("--functions", help="Comma-separated subset of function names to lift/probe.")
    p.add_argument("--prefix", default="lifted_", help="C symbol prefix (default: lifted_).")
    p.add_argument("--probe", action="store_true", help="Report support status per function without emitting C.")
    p.add_argument("--list-supported", action="store_true", help="Print supported mnemonics and exit.")
    p.add_argument("--json", action="store_true", help="Emit JSON output for --probe, --list-supported, or errors.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    if args.list_supported:
        mnems = sorted(SUPPORTED_MNEMONICS)
        if args.json:
            print(json.dumps({"api_version": API_VERSION, "supported_mnemonics": mnems}, indent=2))
        else:
            print(f"Supported x86-64 mnemonics ({len(mnems)}):")
            print("  " + ", ".join(mnems))
        return 0

    if not args.input and not args.raw_hex:
        print("error: specify --input <macho.o>, --raw-hex <hex>, or --list-supported", file=sys.stderr)
        return 2

    fn_filter = [s.strip() for s in args.functions.split(",") if s.strip()] if args.functions else None

    try:
        if args.probe:
            if args.input:
                reports = probe_macho(args.input, functions=fn_filter)
            else:
                raw = bytes.fromhex(args.raw_hex)
                reports = [probe_bytes(raw, args.name)]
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

        header_name = pathlib.Path(args.header).name if args.header else "lifted_x86_64.h"

        if args.input:
            result = lift_macho(
                args.input,
                functions=fn_filter,
                prefix=args.prefix,
                header_name=header_name,
            )
        else:
            raw = bytes.fromhex(args.raw_hex)
            fn_res = lift_bytes(raw, args.name, prefix=args.prefix)
            result = assemble_translation_unit(
                [fn_res],
                source=f"<raw-hex:{args.name}>",
                prefix=args.prefix,
                header_name=header_name,
            )

        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(result.c_source, encoding="utf-8")

        if args.header:
            h_path = pathlib.Path(args.header)
            h_path.parent.mkdir(parents=True, exist_ok=True)
            h_path.write_text(result.h_source, encoding="utf-8")

        if args.manifest:
            m_path = pathlib.Path(args.manifest)
            m_path.parent.mkdir(parents=True, exist_ok=True)
            m_path.write_text(json.dumps(result.manifest, indent=2) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(result.manifest, indent=2))
        else:
            print(
                f"Lifted {result.manifest['function_count']} function(s), "
                f"{result.manifest['total_instructions']} instruction(s), "
                f"{result.manifest['total_bytes']} byte(s) -> {out_path}"
            )
        return 0

    except ValueError as exc:
        if args.json:
            print(json.dumps({"error": "ValueError", "message": str(exc)}, indent=2), file=sys.stderr)
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    except LiftError as exc:
        if args.json:
            print(json.dumps(exc.to_dict(), indent=2), file=sys.stderr)
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
