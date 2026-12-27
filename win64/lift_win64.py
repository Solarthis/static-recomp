#!/usr/bin/env python3
"""Win64 COFF x86-64 static lifter built on top of static-recomp/pilot.

Imports static-recomp/pilot/lift_x86_64.py (without modifying it) and adds:
- Pure-Python x86-64 COFF (.obj) parser for .text sections, symbols, and
  IMAGE_REL_AMD64_REL32 relocations.
- Win64 integer ABI wrappers (rcx, rdx, r8, r9, 32-byte shadow space,
  stack args 5+ at [rsp+0x28] and [rsp+0x30], 16-byte-aligned call entry, rax return).
- Strict internal-only call/tail-jmp resolution (rejects unresolved external
  targets, unsupported relocations, indirect branches, and unsupported ops;
  no stubs are generated).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import struct
import sys
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
PILOT_DIR = HERE.parent / "pilot"
sys.path.insert(0, str(PILOT_DIR))

import lift_x86_64 as pilot  # noqa: E402
from capstone import x86 as cs_x86  # noqa: E402

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_REL_AMD64_REL32 = 0x0004
IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000

WIN64_API_VERSION = "1.0"


class CoffParseError(pilot.LiftError):
    """Raised when an input file cannot be parsed as an x86-64 COFF object."""


@dataclasses.dataclass(frozen=True)
class CoffFunction:
    name: str
    section_index: int  # 1-based COFF section number
    address: int        # synthetic TU-unique virtual base address
    size: int
    code: bytes
    relocations: Tuple[pilot.MachORelocation, ...]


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


def parse_coff_x86_64(
    source: Union[str, pathlib.Path, bytes, bytearray],
) -> List[CoffFunction]:
    """Parse an x86-64 COFF object file and extract defined .text functions."""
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

    # Read COFF symbols (respecting aux record count so indices stay exact).
    sym_names: Dict[int, str] = {}
    sym_meta: Dict[int, Tuple[int, int, int, int]] = {}  # idx -> (value, sect_num, sym_type, sclass)
    idx = 0
    while idx < nsyms:
        off = symtab_off + idx * 18
        raw8 = data[off : off + 8]
        value, sect_num, sym_type, sclass, naux = struct.unpack_from("<IhHBB", data, off + 8)
        name = _read_coff_name(raw8, strtab)
        sym_names[idx] = name
        sym_meta[idx] = (value, sect_num, sym_type, sclass)
        idx += 1 + naux

    # Read code sections and assign non-overlapping synthetic base addresses.
    functions: List[CoffFunction] = []
    synth_base = 0
    for s_idx in range(nsects):
        so = sect_hdr_off + s_idx * 40
        sect_name = _read_coff_name(data[so : so + 8], strtab)
        _vsize, _vaddr, raw_size, raw_ptr, rel_ptr, _ln_ptr, nreloc, _nln, chars = struct.unpack_from(
            "<IIIIIIHHI", data, so + 8
        )
        is_code = (sect_name == ".text" or sect_name.startswith(".text$")) and bool(
            chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)
        )
        if not is_code or raw_size == 0:
            continue
        if raw_ptr + raw_size > len(data):
            raise CoffParseError(f"section '{sect_name}' extends past end of file")
        if rel_ptr + nreloc * 10 > len(data):
            raise CoffParseError(f"relocations for '{sect_name}' extend past end of file")

        sect_bytes = data[raw_ptr : raw_ptr + raw_size]
        sect_num_1 = s_idx + 1

        # Parse section relocations
        sect_relocs: List[pilot.MachORelocation] = []
        for r_i in range(nreloc):
            r_va, r_sym_idx, r_type = struct.unpack_from("<IIH", data, rel_ptr + r_i * 10)
            if r_sym_idx not in sym_names:
                raise CoffParseError(f"relocation references invalid symbol index {r_sym_idx}")
            sect_relocs.append(
                pilot.MachORelocation(
                    address=synth_base + r_va,
                    symbol_name=sym_names[r_sym_idx],
                    reloc_type=r_type,
                    pcrel=(r_type == IMAGE_REL_AMD64_REL32),
                    length=2,
                    extern=True,
                )
            )

        # Find function symbols defined in this section (ISFCN: (sym_type >> 4) == 2, or external/static code labels).
        sect_syms: List[Tuple[int, str]] = []
        seen_offs: Set[int] = set()
        for sym_i, (val, sec_n, sym_type, sclass) in sym_meta.items():
            if sec_n != sect_num_1:
                continue
            name = sym_names[sym_i]
            if not name or name.startswith((".", "$", "@")):
                continue
            is_fn = ((sym_type >> 4) == 0x2) or sclass == IMAGE_SYM_CLASS_EXTERNAL
            if not is_fn or sclass not in (IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC):
                continue
            if val < 0 or val >= raw_size or val in seen_offs:
                continue
            seen_offs.add(val)
            sect_syms.append((val, name))

        sect_syms.sort(key=lambda t: t[0])
        for i, (off_start, name) in enumerate(sect_syms):
            off_end = sect_syms[i + 1][0] if i + 1 < len(sect_syms) else raw_size
            f_start = synth_base + off_start
            f_end = synth_base + off_end
            fn_relocs = tuple(r for r in sect_relocs if f_start <= r.address < f_end)
            functions.append(
                CoffFunction(
                    name=name,
                    section_index=sect_num_1,
                    address=f_start,
                    size=off_end - off_start,
                    code=sect_bytes[off_start:off_end],
                    relocations=fn_relocs,
                )
            )

        synth_base += (raw_size + 15) & ~15

    if not functions:
        raise CoffParseError("no defined code function symbols found in COFF .text section(s)")
    return functions


def _lift_win64_function(
    fn: CoffFunction,
    *,
    prefix: str,
    known_map: Mapping[str, str],
) -> pilot.FunctionLiftResult:
    """Lift one Win64 function by reusing pilot._decode_exact and pilot._lift_single_instruction.

    Adds strictly validated support for IMAGE_REL_AMD64_REL32 relocations on:
    - direct `call` to a known internal target
    - direct tail-call `jmp` to a known internal target
    Unresolved targets and other relocation types are rejected cleanly.
    """
    insns = pilot._decode_exact(fn.code, fn.name, fn.address)
    fn_start = fn.address
    fn_end = fn.address + len(fn.code)
    insn_addrs = {insn.address for insn in insns}

    reloc_by_insn: Dict[int, pilot.MachORelocation] = {}
    for rel in fn.relocations:
        if rel.reloc_type != IMAGE_REL_AMD64_REL32:
            raise pilot.UnsupportedInstructionError(
                fn.name, rel.address, b"", "<reloc>", rel.symbol_name,
                f"unsupported COFF relocation type 0x{rel.reloc_type:04x} (only IMAGE_REL_AMD64_REL32 allowed)",
            )
        matched = False
        for insn in insns:
            if insn.address <= rel.address < insn.address + insn.size:
                if insn.address in reloc_by_insn:
                    raise pilot.UnsupportedInstructionError(
                        fn.name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                        "multiple relocations on a single instruction not supported",
                    )
                reloc_by_insn[insn.address] = rel
                matched = True
                break
        if not matched:
            raise pilot.UnsupportedInstructionError(
                fn.name, rel.address, b"", "<reloc>", rel.symbol_name,
                "relocation address does not fall within any decoded instruction",
            )

    # Labels only for non-relocated intra-function jumps.
    labels: Set[int] = set()
    for insn in insns:
        if insn.address in reloc_by_insn:
            continue
        if insn.mnemonic == "jmp" or insn.mnemonic in pilot._JCC_MNEMONICS:
            if len(insn.operands) == 1 and insn.operands[0].type == cs_x86.X86_OP_IMM:
                labels.add(insn.operands[0].imm)

    c_name = f"{prefix}{pilot.sanitize_symbol_name(fn.name)}"
    opcode_counts: Dict[str, int] = {}
    relocs_used: List[str] = []
    body_lines: List[str] = [f"static void {c_name}_body(X64State *st) {{"]

    for insn in insns:
        opcode_counts[insn.mnemonic] = opcode_counts.get(insn.mnemonic, 0) + 1
        if insn.address in labels:
            body_lines.append(f"L_{insn.address:x}: ;")

        rel = reloc_by_insn.get(insn.address)
        if rel is not None:
            if insn.mnemonic == "call" and len(insn.operands) == 1 and insn.operands[0].type == cs_x86.X86_OP_IMM:
                if rel.symbol_name not in known_map:
                    raise pilot.UnsupportedInstructionError(
                        fn.name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                        f"unresolved external callee '{rel.symbol_name}' (stubs disabled)",
                    )
                if rel.symbol_name not in relocs_used:
                    relocs_used.append(rel.symbol_name)
                stmts = [
                    "x64_push64(st, X64_RET_SENTINEL);",
                    f"{known_map[rel.symbol_name]}(st);",
                ]
            elif insn.mnemonic == "jmp" and len(insn.operands) == 1 and insn.operands[0].type == cs_x86.X86_OP_IMM:
                if rel.symbol_name not in known_map:
                    raise pilot.UnsupportedInstructionError(
                        fn.name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                        f"unresolved external tail-call target '{rel.symbol_name}' (stubs disabled)",
                    )
                if rel.symbol_name not in relocs_used:
                    relocs_used.append(rel.symbol_name)
                # Tail-call shares the caller's already-restored stack frame and sentinel return address.
                stmts = [
                    f"{known_map[rel.symbol_name]}(st);",
                    "return;",
                ]
            else:
                raise pilot.UnsupportedInstructionError(
                    fn.name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                    f"relocation to '{rel.symbol_name}' only supported on direct call or tail jmp",
                )
        else:
            stmts = pilot._lift_single_instruction(
                insn,
                fn_name=fn.name,
                fn_start=fn_start,
                fn_end=fn_end,
                insn_addrs=insn_addrs,
                reloc_by_insn={},
                known_functions=known_map,
                relocs_used=relocs_used,
            )

        hex_b = bytes(insn.bytes).hex()
        comment = f"/* 0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip() + f" [{hex_b}] */"
        body_lines.append(f"    {comment}")
        for s in stmts:
            body_lines.append(f"    {s}")

    body_lines.append('    x64_trap(st, "fell off end of function without ret");')
    body_lines.append("}")

    return pilot.FunctionLiftResult(
        name=fn.name,
        c_name=c_name,
        address=fn.address,
        size=len(fn.code),
        instruction_count=len(insns),
        opcode_counts=dict(sorted(opcode_counts.items())),
        c_code="\n".join(body_lines),
        relocations_used=tuple(relocs_used),
    )


def _emit_win64_wrapper(fn: pilot.FunctionLiftResult) -> Tuple[str, str]:
    """Emit Win64 integer ABI wrapper (rcx, rdx, r8, r9, 32B shadow space, args 5-6 on stack)."""
    sig = f"uint64_t {fn.c_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)"
    body = "\n".join([
        f"{sig} {{",
        "    X64State st;",
        "    memset(&st, 0, sizeof(st));",
        "    st.rcx = a0;",
        "    st.rdx = a1;",
        "    st.r8  = a2;",
        "    st.r9  = a3;",
        "    /* Win64 entry stack: rsp % 16 == 8; [rsp]=sentinel, [rsp+0x08..0x27]=32B shadow, [rsp+0x28]=a4, [rsp+0x30]=a5 */",
        "    st.rsp = (uint64_t)(X64_MEM_SIZE - 16U);",
        "    x64_push64(&st, a5);               /* [entry_rsp + 0x30] */",
        "    x64_push64(&st, a4);               /* [entry_rsp + 0x28] */",
        "    st.rsp -= 32ULL;                   /* 32-byte shadow space [entry_rsp + 0x08..0x27] */",
        "    x64_push64(&st, X64_RET_SENTINEL); /* [entry_rsp + 0x00] */",
        f"    {fn.c_name}_body(&st);",
        "    return st.rax;",
        "}",
    ])
    return sig + ";", body


def lift_coff_win64(
    source: Union[str, pathlib.Path, bytes, bytearray],
    *,
    functions: Optional[Sequence[str]] = None,
    prefix: str = "w64l_",
    header_name: str = "lifted_win64.h",
) -> pilot.LiftResult:
    parsed = parse_coff_x86_64(source)
    by_name = {fn.name: fn for fn in parsed}
    if functions is not None:
        missing = [n for n in functions if n not in by_name]
        if missing:
            raise CoffParseError(f"requested function(s) not found: {', '.join(missing)}")
        selected = [by_name[n] for n in functions]
    else:
        selected = parsed

    # Compute transitive closure over known internal REL32 targets only.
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
            if rel.reloc_type == IMAGE_REL_AMD64_REL32 and rel.symbol_name in by_name:
                if rel.symbol_name not in seen:
                    queue.append(by_name[rel.symbol_name])

    known_map = {fn.name: f"{prefix}{pilot.sanitize_symbol_name(fn.name)}_body" for fn in closure}
    lifted = [_lift_win64_function(fn, prefix=prefix, known_map=known_map) for fn in closure]

    c_parts: List[str] = [pilot._runtime_preamble()]
    for fn in lifted:
        c_parts.append(f"static void {fn.c_name}_body(X64State *st);")
    c_parts.append("")
    for fn in lifted:
        c_parts.append(fn.c_code)
        c_parts.append("")

    decls: List[str] = []
    for fn in lifted:
        decl, wrap = _emit_win64_wrapper(fn)
        decls.append(decl)
        c_parts.append(wrap)
        c_parts.append("")

    guard = header_name.upper().replace(".", "_").replace("-", "_")
    h_parts = [
        "/* Auto-generated by static-recomp/win64/lift_win64.py — DO NOT EDIT */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "#include <stdint.h>",
        *decls,
        f"#endif /* {guard} */",
        "",
    ]

    agg_opcodes: Dict[str, int] = {}
    for fn in lifted:
        for k, v in fn.opcode_counts.items():
            agg_opcodes[k] = agg_opcodes.get(k, 0) + v

    manifest: Dict[str, object] = {
        "win64_api_version": WIN64_API_VERSION,
        "pilot_api_version": pilot.API_VERSION,
        "abi": "win64_integer_6arg_shadow32",
        "source": str(source) if isinstance(source, (str, pathlib.Path)) else "<bytes>",
        "prefix": prefix,
        "function_count": len(lifted),
        "total_bytes": sum(f.size for f in lifted),
        "total_instructions": sum(f.instruction_count for f in lifted),
        "opcode_counts": dict(sorted(agg_opcodes.items())),
        "functions": [
            {
                "name": f.name,
                "c_name": f.c_name,
                "size": f.size,
                "instruction_count": f.instruction_count,
                "internal_calls_resolved": list(f.relocations_used),
            }
            for f in lifted
        ],
    }

    return pilot.LiftResult(
        source=str(manifest["source"]),
        prefix=prefix,
        functions=tuple(lifted),
        c_source="\n".join(c_parts),
        h_source="\n".join(h_parts),
        manifest=manifest,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Win64 COFF x86-64 -> C static lifter (reuses pilot).")
    p.add_argument("--input", required=True, help="Path to x86-64 COFF .obj file.")
    p.add_argument("--output", required=True, help="Output C file path.")
    p.add_argument("--header", help="Optional output header path.")
    p.add_argument("--manifest", help="Optional output JSON manifest path.")
    p.add_argument("--functions", help="Comma-separated root function names.")
    p.add_argument("--prefix", default="w64l_", help="C symbol prefix (default: w64l_).")
    args = p.parse_args(argv)

    fn_filter = [s.strip() for s in args.functions.split(",") if s.strip()] if args.functions else None
    header_name = pathlib.Path(args.header).name if args.header else "lifted_win64.h"
    try:
        res = lift_coff_win64(
            args.input,
            functions=fn_filter,
            prefix=args.prefix,
            header_name=header_name,
        )
    except pilot.LiftError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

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

    print(
        f"Lifted {res.manifest['function_count']} Win64 function(s), "
        f"{res.manifest['total_instructions']} insn(s), "
        f"{res.manifest['total_bytes']} byte(s) -> {out_c}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
