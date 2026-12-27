#!/usr/bin/env python3
"""Reusable offline COFF x86-64 RIP-relative read-only data resolver & ARM64 translator.

Parses a Windows x64 COFF object file (no hand-specified addresses), discovers
a function by symbol name, resolves RIP-relative references strictly via COFF
IMAGE_REL_AMD64_REL32 relocations, validates read-only section flags and bounds,
and emits native Apple Silicon ARM64 assembly plus a JSON manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM, CS_OP_REG, Cs
from capstone.x86 import X86_REG_RIP

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_REL_AMD64_REL32 = 0x0004
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3


class ResolutionError(RuntimeError):
    """Raised when a relocation, section, bound, or instruction is rejected."""


@dataclass
class CoffSection:
    index: int  # 1-based COFF section index
    name: str
    vsize: int
    vaddr: int
    raw_size: int
    raw_ptr: int
    reloc_ptr: int
    num_relocs: int
    characteristics: int
    data: bytes
    relocs: list[tuple[int, int, int]]  # (r_vaddr, sym_idx, rel_type)


@dataclass
class CoffSymbol:
    index: int
    name: str
    value: int
    section_num: int  # 1-based, 0=undef, <0=special
    sym_type: int
    storage_class: int


class CoffObject:
    """Minimal pure-stdlib Windows x64 COFF reader."""

    def __init__(self, data: bytes, label: str = "<memory>") -> None:
        self.data = data
        self.label = label
        self.sha256 = hashlib.sha256(data).hexdigest()

        if len(data) < 20:
            raise ResolutionError("Truncated COFF header")
        machine, num_sections, _, symtab_ptr, num_syms, opt_hdr_size, _ = struct.unpack_from(
            "<HHIIIHH", data, 0
        )
        if machine != IMAGE_FILE_MACHINE_AMD64:
            raise ResolutionError(f"Expected AMD64 COFF (0x8664), got 0x{machine:x}")
        if opt_hdr_size != 0:
            raise ResolutionError(f"Expected COFF object (opt_hdr_size=0), got {opt_hdr_size}")

        strtab_off = symtab_ptr + num_syms * 18
        if strtab_off + 4 <= len(data):
            strtab_size = struct.unpack_from("<I", data, strtab_off)[0]
            self.strtab = data[strtab_off : strtab_off + strtab_size]
        else:
            self.strtab = b""

        self.sections: list[CoffSection] = []
        sec_off = 20
        for i in range(num_sections):
            off = sec_off + i * 40
            raw_name = data[off : off + 8]
            name = self._decode_name(raw_name)
            vsize, vaddr, raw_size, raw_ptr, reloc_ptr, _, num_relocs, _, chars = (
                struct.unpack_from("<IIIIIIHHI", data, off + 8)
            )
            sec_data = data[raw_ptr : raw_ptr + raw_size] if raw_ptr and raw_size else b""
            relocs: list[tuple[int, int, int]] = []
            for r in range(num_relocs):
                r_vaddr, sym_idx, r_type = struct.unpack_from("<IIH", data, reloc_ptr + r * 10)
                relocs.append((r_vaddr, sym_idx, r_type))
            self.sections.append(
                CoffSection(
                    index=i + 1,
                    name=name,
                    vsize=vsize,
                    vaddr=vaddr,
                    raw_size=raw_size,
                    raw_ptr=raw_ptr,
                    reloc_ptr=reloc_ptr,
                    num_relocs=num_relocs,
                    characteristics=chars,
                    data=sec_data,
                    relocs=relocs,
                )
            )

        self.symbols: list[CoffSymbol] = []
        self.sym_by_index: dict[int, CoffSymbol] = {}
        idx = 0
        while idx < num_syms:
            off = symtab_ptr + idx * 18
            raw_name, value, sec_num, sym_type, sclass, num_aux = struct.unpack_from(
                "<8sIhHBB", data, off
            )
            name = self._decode_name(raw_name)
            sym = CoffSymbol(idx, name, value, sec_num, sym_type, sclass)
            self.symbols.append(sym)
            self.sym_by_index[idx] = sym
            idx += 1 + num_aux

    def _decode_name(self, raw: bytes) -> str:
        if raw[:4] == b"\x00\x00\x00\x00":
            off = struct.unpack_from("<I", raw, 4)[0]
            end = self.strtab.find(b"\x00", off)
            if end < 0:
                end = len(self.strtab)
            return self.strtab[off:end].decode("ascii", "replace")
        if raw.startswith(b"/"):
            off = int(raw[1:].split(b"\x00", 1)[0])
            end = self.strtab.find(b"\x00", off)
            if end < 0:
                end = len(self.strtab)
            return self.strtab[off:end].decode("ascii", "replace")
        return raw.split(b"\x00", 1)[0].decode("ascii", "replace")

    def section(self, num: int) -> CoffSection:
        if num < 1 or num > len(self.sections):
            raise ResolutionError(f"Invalid section index {num}")
        return self.sections[num - 1]

    def find_function(self, func_name: str) -> tuple[CoffSection, int, int]:
        matches = [
            s for s in self.symbols
            if s.name == func_name and s.section_num >= 1
        ]
        if not matches:
            raise ResolutionError(f"Function symbol '{func_name}' not found")
        sym = matches[0]
        sec = self.section(sym.section_num)
        start = sym.value
        # Bound function end by the next defined symbol in the same section, else raw_size.
        later = sorted(
            s.value
            for s in self.symbols
            if s.section_num == sym.section_num
            and s.value > start
            and s.storage_class in (IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC)
            and s.sym_type != 0
        )
        end = later[0] if later else sec.raw_size
        if end <= start or end > sec.raw_size:
            raise ResolutionError(f"Invalid function bounds [{start}, {end}) in {sec.name}")
        return sec, start, end


# Win64 ABI GP register map -> ARM64 caller-saved registers.
# Scratch: w8/x8, w11/x11.
REG_MAP = {
    "rax": ("x9", "w9"),
    "eax": ("x9", "w9"),
    "al": ("x9", "w9"),
    "rcx": ("x0", "w0"),
    "ecx": ("x0", "w0"),
    "rdx": ("x1", "w1"),
    "edx": ("x1", "w1"),
    "r8": ("x2", "w2"),
    "r8d": ("x2", "w2"),
    "r9": ("x3", "w3"),
    "r9d": ("x3", "w3"),
    "r10": ("x10", "w10"),
    "r10d": ("x10", "w10"),
}

COND_MAP = {
    "e": "eq",
    "ne": "ne",
    "a": "hi",
    "ae": "hs",
    "b": "lo",
    "be": "ls",
    "g": "gt",
    "ge": "ge",
    "l": "lt",
    "le": "le",
    "s": "mi",
    "ns": "pl",
}


def reg_arm(name: str) -> str:
    if name not in REG_MAP:
        raise ResolutionError(f"Unsupported register: {name}")
    return REG_MAP[name][0] if (name.startswith("r") and not name.endswith("d")) else REG_MAP[name][1]


def reg_is_64(name: str) -> bool:
    return name.startswith("r") and not name.endswith("d")


def emit_imm(out: list[str], dst: str, val: int, is64: bool) -> None:
    mask = (1 << 64) - 1 if is64 else (1 << 32) - 1
    uval = val & mask
    out.append(f"    movz {dst}, #{uval & 0xFFFF}")
    bits = 64 if is64 else 32
    for shift in range(16, bits, 16):
        chunk = (uval >> shift) & 0xFFFF
        if chunk:
            out.append(f"    movk {dst}, #{chunk}, lsl #{shift}")


def resolve_rodata_ref(
    obj: CoffObject,
    code_sec: CoffSection,
    ins,
    mem_op,
) -> tuple[str, dict]:
    """Validate & resolve a RIP-relative memory operand strictly via COFF REL32 reloc."""
    disp_va = ins.address + ins.disp_offset
    matches = [r for r in code_sec.relocs if r[0] == disp_va]
    if not matches:
        raise ResolutionError(
            f"Missing COFF relocation for RIP-relative access at {code_sec.name}+0x{ins.address:x}"
        )
    if len(matches) != 1:
        raise ResolutionError(
            f"Ambiguous COFF relocations ({len(matches)}) at {code_sec.name}+0x{disp_va:x}"
        )
    _, sym_idx, r_type = matches[0]
    if r_type != IMAGE_REL_AMD64_REL32:
        raise ResolutionError(
            f"Unsupported COFF relocation type 0x{r_type:x} at {code_sec.name}+0x{disp_va:x} "
            f"(only IMAGE_REL_AMD64_REL32=0x4 supported)"
        )
    if sym_idx not in obj.sym_by_index:
        raise ResolutionError(f"Relocation references invalid symbol index {sym_idx}")
    sym = obj.sym_by_index[sym_idx]
    if sym.section_num < 1:
        raise ResolutionError(f"Relocation target symbol '{sym.name}' is undefined/external")
    tgt_sec = obj.section(sym.section_num)

    chars = tgt_sec.characteristics
    if chars & IMAGE_SCN_MEM_WRITE:
        raise ResolutionError(
            f"Refusing writable target section '{tgt_sec.name}' for symbol '{sym.name}'"
        )
    if chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
        raise ResolutionError(
            f"Refusing uninitialized target section '{tgt_sec.name}' for symbol '{sym.name}'"
        )
    if not (chars & IMAGE_SCN_MEM_READ):
        raise ResolutionError(
            f"Refusing non-readable target section '{tgt_sec.name}' for symbol '{sym.name}'"
        )

    # x86-64 COFF REL32 stores an implicit addend in the 4-byte displacement field.
    addend = struct.unpack_from("<i", code_sec.data, disp_va)[0]
    target_off = sym.value + addend
    access_size = 1 if ins.mnemonic == "lea" else mem_op.size
    if target_off < 0 or target_off + access_size > tgt_sec.raw_size:
        raise ResolutionError(
            f"Out-of-bounds read-only ref: '{sym.name}'+({addend}) => "
            f"{tgt_sec.name}[0x{target_off:x}..0x{target_off + access_size:x}) "
            f"outside raw_size=0x{tgt_sec.raw_size:x}"
        )

    ro_label = f"L_ro_{tgt_sec.index}_{sym.index}"
    info = {
        "insn_offset": hex(ins.address),
        "insn": f"{ins.mnemonic} {ins.op_str}",
        "reloc_offset": hex(disp_va),
        "reloc_type": f"IMAGE_REL_AMD64_REL32 (0x{r_type:x})",
        "symbol": sym.name,
        "target_section": tgt_sec.name,
        "section_characteristics": hex(chars),
        "symbol_offset": hex(sym.value),
        "addend": addend,
        "resolved_offset": hex(target_off),
        "section_raw_size": tgt_sec.raw_size,
        "arm64_label": ro_label,
        "target_section_index": tgt_sec.index,
        "target_offset_int": target_off,
    }
    return ro_label, info


def translate_function(obj: CoffObject, func_name: str) -> tuple[str, dict]:
    code_sec, start, end = obj.find_function(func_name)
    code_bytes = code_sec.data[start:end]

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(code_bytes, start))
    if not insns:
        raise ResolutionError(f"No instructions decoded for '{func_name}'")

    # Validate there are no unsupported relocations anywhere inside the function body.
    for r_vaddr, sym_idx, r_type in code_sec.relocs:
        if start <= r_vaddr < end and r_type != IMAGE_REL_AMD64_REL32:
            sym = obj.sym_by_index.get(sym_idx)
            raise ResolutionError(
                f"Unsupported relocation type 0x{r_type:x} for '{sym.name if sym else sym_idx}' "
                f"at {code_sec.name}+0x{r_vaddr:x}"
            )

    # First pass: collect branch targets and RIP-relative read-only refs.
    labels = {start}
    ro_refs: list[dict] = []
    ro_blobs: dict[str, tuple[CoffSection, int]] = {}
    for ins in insns:
        if ins.mnemonic.startswith("j") and ins.operands[0].type == CS_OP_IMM:
            tgt = ins.operands[0].imm
            if tgt < start or tgt >= end:
                raise ResolutionError(f"Branch target 0x{tgt:x} outside '{func_name}' [{start:#x}, {end:#x})")
            labels.add(tgt)

    out: list[str] = [
        f"// Auto-generated by resolve_and_translate.py from {obj.label}",
        f"// COFF SHA-256: {obj.sha256}",
        f"// Function: {func_name} ({code_sec.name}[0x{start:x}..0x{end:x}), Win64 ABI -> AAPCS64)",
        "",
        ".text",
        ".p2align 2",
        f".globl _{func_name}_translated",
        f"_{func_name}_translated:",
    ]

    for ins in insns:
        if ins.address in labels:
            out.append(f"L_{ins.address:x}:")
        raw_hex = " ".join(f"{b:02x}" for b in ins.bytes)
        out.append(f"    // 0x{ins.address:x}: {raw_hex:<22s} {ins.mnemonic} {ins.op_str}")
        mnem = ins.mnemonic
        ops = ins.operands

        if mnem in ("nop", "endbr64"):
            continue

        if mnem == "lea":
            dst = ins.reg_name(ops[0].reg)
            mem = ops[1].mem
            if mem.base != X86_REG_RIP:
                raise ResolutionError(f"Unsupported non-RIP LEA at 0x{ins.address:x}: {ins.op_str}")
            ro_label, info = resolve_rodata_ref(obj, code_sec, ins, ops[1])
            ro_refs.append(info)
            ro_blobs[ro_label] = (obj.section(info["target_section_index"]), info["target_offset_int"])
            out.append(f"    adrp {reg_arm(dst)}, {ro_label}@PAGE")
            out.append(f"    add  {reg_arm(dst)}, {reg_arm(dst)}, {ro_label}@PAGEOFF")
            continue

        if mnem == "mov":
            dst_op, src_op = ops
            if dst_op.type == CS_OP_REG and src_op.type == CS_OP_REG:
                out.append(f"    mov  {reg_arm(ins.reg_name(dst_op.reg))}, {reg_arm(ins.reg_name(src_op.reg))}")
                continue
            if dst_op.type == CS_OP_REG and src_op.type == CS_OP_IMM:
                dst = ins.reg_name(dst_op.reg)
                emit_imm(out, reg_arm(dst), src_op.imm, reg_is_64(dst))
                continue
            if dst_op.type == CS_OP_REG and src_op.type == CS_OP_MEM:
                dst = ins.reg_name(dst_op.reg)
                mem = src_op.mem
                if src_op.size != 4:
                    raise ResolutionError(f"Unsupported mov load size {src_op.size} at 0x{ins.address:x}")
                if mem.base == X86_REG_RIP:
                    ro_label, info = resolve_rodata_ref(obj, code_sec, ins, src_op)
                    ro_refs.append(info)
                    ro_blobs[ro_label] = (obj.section(info["target_section_index"]), info["target_offset_int"])
                    out.append(f"    adrp x8, {ro_label}@PAGE")
                    out.append(f"    ldr  {reg_arm(dst)}, [x8, {ro_label}@PAGEOFF]")
                    continue
                if mem.index == 0:
                    out.append(f"    ldr  {reg_arm(dst)}, [{reg_arm(ins.reg_name(mem.base))}, #{mem.disp}]")
                    continue
                if mem.disp == 0 and mem.scale in (1, 2, 4, 8):
                    sh = {1: 0, 2: 1, 4: 2, 8: 3}[mem.scale]
                    out.append(
                        f"    ldr  {reg_arm(dst)}, [{reg_arm(ins.reg_name(mem.base))}, "
                        f"{reg_arm(ins.reg_name(mem.index))}, lsl #{sh}]"
                    )
                    continue
            raise ResolutionError(f"Unsupported MOV at 0x{ins.address:x}: {ins.op_str}")

        if mnem == "movsxd":
            dst = ins.reg_name(ops[0].reg)
            if ops[1].type == CS_OP_REG and ops[1].size == 4:
                out.append(f"    sxtw {reg_arm(dst)}, {reg_arm(ins.reg_name(ops[1].reg))}")
                continue
            raise ResolutionError(f"Unsupported MOVSXD at 0x{ins.address:x}: {ins.op_str}")

        if mnem == "cdqe":
            out.append("    sxtw x9, w9")
            continue

        if mnem == "xor":
            r1 = ins.reg_name(ops[0].reg)
            r2 = ins.reg_name(ops[1].reg)
            if r1 == r2:
                out.append(f"    mov  {reg_arm(r1)}, #0")
                out.append("    cmp  wzr, wzr")
                continue
            raise ResolutionError(f"Unsupported XOR at 0x{ins.address:x}: {ins.op_str}")

        if mnem == "add":
            dst_op, src_op = ops
            dst = ins.reg_name(dst_op.reg)
            if src_op.type == CS_OP_REG:
                out.append(f"    adds {reg_arm(dst)}, {reg_arm(dst)}, {reg_arm(ins.reg_name(src_op.reg))}")
                continue
            if src_op.type == CS_OP_IMM:
                is64 = reg_is_64(dst)
                tmp = "x8" if is64 else "w8"
                emit_imm(out, tmp, src_op.imm, is64)
                out.append(f"    adds {reg_arm(dst)}, {reg_arm(dst)}, {tmp}")
                continue
            if src_op.type == CS_OP_MEM and src_op.size == 4:
                mem = src_op.mem
                if mem.index != 0 and mem.disp == 0 and mem.scale in (1, 2, 4, 8):
                    sh = {1: 0, 2: 1, 4: 2, 8: 3}[mem.scale]
                    out.append(
                        f"    ldr  w8, [{reg_arm(ins.reg_name(mem.base))}, "
                        f"{reg_arm(ins.reg_name(mem.index))}, lsl #{sh}]"
                    )
                    out.append(f"    adds {reg_arm(dst)}, {reg_arm(dst)}, w8")
                    continue
                if mem.base == X86_REG_RIP:
                    ro_label, info = resolve_rodata_ref(obj, code_sec, ins, src_op)
                    ro_refs.append(info)
                    ro_blobs[ro_label] = (obj.section(info["target_section_index"]), info["target_offset_int"])
                    out.append(f"    adrp x8, {ro_label}@PAGE")
                    out.append(f"    ldr  w8, [x8, {ro_label}@PAGEOFF]")
                    out.append(f"    adds {reg_arm(dst)}, {reg_arm(dst)}, w8")
                    continue
            raise ResolutionError(f"Unsupported ADD at 0x{ins.address:x}: {ins.op_str}")

        if mnem == "cmp":
            lhs, rhs = ops
            if lhs.type == CS_OP_REG and rhs.type == CS_OP_IMM:
                r = ins.reg_name(lhs.reg)
                is64 = reg_is_64(r)
                if 0 <= rhs.imm <= 0xFFF:
                    out.append(f"    cmp  {reg_arm(r)}, #{rhs.imm}")
                else:
                    tmp = "x8" if is64 else "w8"
                    emit_imm(out, tmp, rhs.imm, is64)
                    out.append(f"    cmp  {reg_arm(r)}, {tmp}")
                continue
            raise ResolutionError(f"Unsupported CMP at 0x{ins.address:x}: {ins.op_str}")

        if mnem == "jmp" and ops[0].type == CS_OP_IMM:
            out.append(f"    b    L_{ops[0].imm:x}")
            continue

        if mnem.startswith("j") and ops[0].type == CS_OP_IMM:
            cc = mnem[1:]
            if cc not in COND_MAP:
                raise ResolutionError(f"Unsupported Jcc '{mnem}' at 0x{ins.address:x}")
            out.append(f"    b.{COND_MAP[cc]} L_{ops[0].imm:x}")
            continue

        if mnem == "ret":
            # Win64 returns in %eax (w9) -> AAPCS64 returns in w0.
            out.append("    mov  w0, w9")
            out.append("    ret")
            continue

        raise ResolutionError(f"Unsupported instruction at 0x{ins.address:x}: {mnem} {ins.op_str}")

    if ro_blobs:
        out.append("")
        out.append(".section __TEXT,__const")
        out.append(".p2align 4")
        # Emit each referenced read-only slice verbatim from the COFF section bytes.
        for ro_label, (sec, base_off) in sorted(ro_blobs.items()):
            payload = sec.data[base_off:]
            out.append(f"// Copied verbatim from {sec.name}[0x{base_off:x}..0x{sec.raw_size:x}) ({len(payload)} bytes)")
            out.append(f"{ro_label}:")
            for i in range(0, len(payload), 16):
                chunk = ", ".join(f"0x{b:02x}" for b in payload[i : i + 16])
                out.append(f"    .byte {chunk}")

    manifest = {
        "input_object": obj.label,
        "input_sha256": obj.sha256,
        "function": func_name,
        "code_section": code_sec.name,
        "function_bounds": [hex(start), hex(end)],
        "instruction_count": len(insns),
        "rodata_refs": [
            {k: v for k, v in r.items() if k not in ("target_section_index", "target_offset_int")}
            for r in ro_refs
        ],
    }
    return "\n".join(out) + "\n", manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True, type=Path, help="Windows x64 COFF .obj path")
    ap.add_argument("--func", required=True, help="Function symbol name to translate")
    ap.add_argument("--output-asm", required=True, type=Path, help="Output ARM64 .s path")
    ap.add_argument("--output-manifest", type=Path, help="Optional JSON manifest path")
    args = ap.parse_args()

    obj = CoffObject(args.input.read_bytes(), str(args.input.name))
    asm, manifest = translate_function(obj, args.func)
    args.output_asm.write_text(asm)
    if args.output_manifest:
        args.output_manifest.write_text(json.dumps(manifest, indent=2) + "\n")
    print(
        f"OK: {args.func} ({manifest['code_section']}[{manifest['function_bounds'][0]}.."
        f"{manifest['function_bounds'][1]})), {manifest['instruction_count']} insns, "
        f"{len(manifest['rodata_refs'])} auto-resolved rodata ref(s)"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ResolutionError as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        sys.exit(2)
