#!/usr/bin/env python3
"""Bit-manipulation instruction support (BMI1/BMI2/ABM/MOVBE/BSWAP/BT)
layered read-only on top of static-recomp/combined/.

Lives solely in static-recomp/bitops/; zero sibling files are modified.
Prioritized mnemonics (11):
    rorx, bextr, andn, bt, tzcnt, blsr, shlx, shrx, bswap, movbe, popcnt

Design:
  - Loads ../combined/combine.py as a private module instance so all callers
    outside this module see the unmodified combined translator.
  - Preserves exact Intel SDM semantics, 32-bit zero-extension, 16-bit upper-
    48-bit preservation, and exact RFLAGS / undefined-flag tracking in
    linked._flag_step() so reads of architecturally undefined flags are
    rejected at analysis time.
  - Rejects unsupported forms explicitly:
      * 16-bit bswap (architecturally undefined on x86)
      * bt mem, reg (unbounded signed bit-array offset in memory)
      * movbe without one memory and one register operand
      * wrong operand counts/widths, segment overrides, 32-bit addr size,
        writes to immutable .rdata, loader/reloc holes
  - Preserves all combined/ safety caps (16 MiB page budget, 512 MiB sparse
    virtual cap, 4,096 B caller buffer, 64 KiB guest stack, 0 embedded data).

API (compatible with static-recomp/combined/):
    issues = check("x.dll", exports=["f"])
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])
    exe    = build("x.dll", ["harness.c"], "out/app")
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import subprocess
import sys
from typing import Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.1"

BITOP_MNEMONICS: frozenset[str] = frozenset({
    "rorx", "bextr", "andn", "bt", "tzcnt", "blsr",
    "shlx", "shrx", "bswap", "movbe", "popcnt",
    "mulx", "bzhi", "bts", "btr",
})


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cb = _load("_bitops_combined", HERE.parent / "combined" / "combine.py")
linked = cb.linked
pilot = cb.pilot
cs = cb.cs

PEImage, PEError = cb.PEImage, cb.PEError
Issue, RangeReport, LiftError = cb.Issue, cb.RangeReport, cb.LiftError
Result = cb.Result
Source = Union[PEImage, str, pathlib.Path, bytes]

_BITOP_RUNTIME = r"""
/* Exact Intel SDM bit-manipulation helpers (strictly defined shifts, zero UB). */
X64_INLINE uint64_t x64b_rorx(uint64_t src, uint64_t imm, int bits) {
    uint64_t m = x64_mask(bits);
    src &= m;
    uint64_t c = imm & (uint64_t)(bits - 1);
    return (c == 0) ? src : (((src >> c) | (src << ((uint64_t)bits - c))) & m);
}
X64_INLINE uint64_t x64b_shlx(uint64_t src, uint64_t cnt, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t c = cnt & (uint64_t)(bits - 1);
    return ((src & m) << c) & m;
}
X64_INLINE uint64_t x64b_shrx(uint64_t src, uint64_t cnt, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t c = cnt & (uint64_t)(bits - 1);
    return (src & m) >> c;
}
X64_INLINE uint64_t x64b_bextr(X64State *st, uint64_t src, uint64_t ctrl, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t start = ctrl & 0xFFULL;
    uint64_t len = (ctrl >> 8) & 0xFFULL;
    uint64_t r = 0;
    if (len != 0 && start < (uint64_t)bits) {
        uint64_t shifted = (src & m) >> start;
        uint64_t avail = (uint64_t)bits - start;
        if (len >= avail) {
            r = shifted;
        } else {
            r = shifted & ((1ULL << len) - 1ULL);
        }
    }
    st->zf = (uint8_t)(r == 0);
    st->cf = 0;
    st->of = 0;
    return r;
}
X64_INLINE uint64_t x64b_andn(X64State *st, uint64_t s1, uint64_t s2, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t r = ((~s1) & s2) & m;
    st->zf = (uint8_t)(r == 0);
    st->sf = (uint8_t)((r >> (bits - 1)) & 1ULL);
    st->cf = 0;
    st->of = 0;
    return r;
}
X64_INLINE uint64_t x64b_blsr(X64State *st, uint64_t src, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t s = src & m;
    uint64_t r = (s & (s - 1ULL)) & m;
    st->zf = (uint8_t)(r == 0);
    st->sf = (uint8_t)((r >> (bits - 1)) & 1ULL);
    st->cf = (uint8_t)(s == 0);
    st->of = 0;
    return r;
}
X64_INLINE uint64_t x64b_tzcnt(X64State *st, uint64_t src, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t s = src & m;
    uint64_t r;
    if (s == 0) {
        r = (uint64_t)bits;
    } else if (bits == 64) {
        r = (uint64_t)__builtin_ctzll(s);
    } else {
        r = (uint64_t)__builtin_ctz((uint32_t)s);
    }
    st->cf = (uint8_t)(s == 0);
    st->zf = (uint8_t)(r == 0);
    return r;
}
X64_INLINE uint64_t x64b_popcnt(X64State *st, uint64_t src, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t s = src & m;
    uint64_t r = (bits == 64)
        ? (uint64_t)__builtin_popcountll(s)
        : (uint64_t)__builtin_popcount((uint32_t)s);
    st->zf = (uint8_t)(s == 0);
    st->cf = 0; st->of = 0; st->sf = 0; st->pf = 0; st->af = 0;
    return r;
}
X64_INLINE uint64_t x64b_bswap(uint64_t src, int bits) {
    if (bits == 64) return (uint64_t)__builtin_bswap64(src);
    if (bits == 32) return (uint64_t)__builtin_bswap32((uint32_t)src);
    return (uint64_t)__builtin_bswap16((uint16_t)src);
}
X64_INLINE void x64b_bt(X64State *st, uint64_t base, uint64_t idx, int bits) {
    uint64_t bit = idx & (uint64_t)(bits - 1);
    st->cf = (uint8_t)((base >> bit) & 1ULL);
}
X64_INLINE uint64_t x64b_bzhi(X64State *st, uint64_t src, uint64_t ctrl, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t s = src & m;
    uint64_t idx = ctrl & 0xFFULL;
    uint64_t r;
    if (idx >= (uint64_t)bits) {
        r = s;
        st->cf = 1;
    } else if (idx == 0) {
        r = 0;
        st->cf = 0;
    } else {
        r = s & ((1ULL << idx) - 1ULL);
        st->cf = 0;
    }
    st->zf = (uint8_t)(r == 0);
    st->sf = (uint8_t)((r >> (bits - 1)) & 1ULL);
    st->of = 0;
    return r;
}
X64_INLINE uint64_t x64b_bts(X64State *st, uint64_t base, uint64_t idx, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t bit = idx & (uint64_t)(bits - 1);
    uint64_t mask = 1ULL << bit;
    st->cf = (uint8_t)((base & mask) != 0);
    return (base | mask) & m;
}
X64_INLINE uint64_t x64b_btr(X64State *st, uint64_t base, uint64_t idx, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t bit = idx & (uint64_t)(bits - 1);
    uint64_t mask = 1ULL << bit;
    st->cf = (uint8_t)((base & mask) != 0);
    return (base & ~mask) & m;
}
X64_INLINE void x64b_mulx_calc(uint64_t rdx_val, uint64_t src2, int bits, uint64_t *out_lo, uint64_t *out_hi) {
    if (bits == 64) {
        __uint128_t prod = (__uint128_t)rdx_val * (__uint128_t)src2;
        *out_lo = (uint64_t)prod;
        *out_hi = (uint64_t)(prod >> 64);
    } else {
        uint64_t prod = (uint64_t)(uint32_t)rdx_val * (uint64_t)(uint32_t)src2;
        *out_lo = (uint64_t)(uint32_t)prod;
        *out_hi = (uint64_t)(uint32_t)(prod >> 32);
    }
}
"""


def _op_width_bits(insn, op, fn_name: str, allowed: Tuple[int, ...]) -> int:
    bits = op.size * 8
    if bits not in allowed:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"unsupported operand width {bits}-bit (allowed: {allowed})",
        )
    return bits


def _lift_bitop_instruction(insn, fn_name: str) -> List[str]:
    m = insn.mnemonic
    ops = insn.operands

    if m == "rorx":
        if len(ops) != 3 or ops[0].type != cs.X86_OP_REG or ops[2].type != cs.X86_OP_IMM:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, r/m, imm8")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        src = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        imm = ops[2].imm & 0xFF
        return [pilot._write_op(insn, ops[0], f"x64b_rorx({src}, {imm}ULL, {bits})", fn_name)]

    if m in ("shlx", "shrx"):
        if len(ops) != 3 or ops[0].type != cs.X86_OP_REG or ops[2].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, r/m, reg")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        s1 = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        s2 = pilot._read_op(insn, ops[2], fn_name, bits=bits)
        return [pilot._write_op(insn, ops[0], f"x64b_{m}({s1}, {s2}, {bits})", fn_name)]

    if m == "bextr":
        if len(ops) != 3 or ops[0].type != cs.X86_OP_REG or ops[2].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, r/m, reg")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        s1 = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        s2 = pilot._read_op(insn, ops[2], fn_name, bits=bits)
        return [pilot._write_op(insn, ops[0], f"x64b_bextr(st, {s1}, {s2}, {bits})", fn_name)]

    if m == "andn":
        if len(ops) != 3 or ops[0].type != cs.X86_OP_REG or ops[1].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, reg, r/m")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        s1 = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        s2 = pilot._read_op(insn, ops[2], fn_name, bits=bits)
        return [pilot._write_op(insn, ops[0], f"x64b_andn(st, {s1}, {s2}, {bits})", fn_name)]

    if m == "blsr":
        if len(ops) != 2 or ops[0].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, r/m")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        src = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        return [pilot._write_op(insn, ops[0], f"x64b_blsr(st, {src}, {bits})", fn_name)]

    if m in ("tzcnt", "popcnt"):
        if len(ops) != 2 or ops[0].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, r/m")
        bits = _op_width_bits(insn, ops[0], fn_name, (16, 32, 64))
        src = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        return [pilot._write_op(insn, ops[0], f"x64b_{m}(st, {src}, {bits})", fn_name)]

    if m == "bswap":
        if len(ops) != 1 or ops[0].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected single GPR")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        src = pilot._read_op(insn, ops[0], fn_name, bits=bits)
        return [pilot._write_op(insn, ops[0], f"x64b_bswap({src}, {bits})", fn_name)]

    if m == "movbe":
        if len(ops) != 2:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected 2 operands")
        dst, src = ops
        if (dst.type == cs.X86_OP_REG and src.type == cs.X86_OP_MEM) or (
            dst.type == cs.X86_OP_MEM and src.type == cs.X86_OP_REG
        ):
            bits = _op_width_bits(insn, dst, fn_name, (16, 32, 64))
            val = pilot._read_op(insn, src, fn_name, bits=bits)
            return [pilot._write_op(insn, dst, f"x64b_bswap({val}, {bits})", fn_name)]
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, m, insn.op_str,
            "movbe requires one register and one memory operand",
        )

    if m == "bt":
        if len(ops) != 2:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected 2 operands")
        base_op, idx_op = ops
        if base_op.type == cs.X86_OP_MEM and idx_op.type == cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, m, insn.op_str,
                "bt mem, reg (signed bit-array offset across memory) is not supported",
            )
        if idx_op.type not in (cs.X86_OP_IMM, cs.X86_OP_REG):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "unsupported bt index operand")
        bits = _op_width_bits(insn, base_op, fn_name, (16, 32, 64))
        base_val = pilot._read_op(insn, base_op, fn_name, bits=bits)
        idx_val = (
            f"{idx_op.imm & 0xFF}ULL"
            if idx_op.type == cs.X86_OP_IMM
            else pilot._read_op(insn, idx_op, fn_name, bits=bits)
        )
        return [f"x64b_bt(st, {base_val}, {idx_val}, {bits});"]

    if m == "mulx":
        if len(ops) != 3 or ops[0].type != cs.X86_OP_REG or ops[1].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg_hi, reg_lo, r/m")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        if ops[1].size * 8 != bits or ops[2].size * 8 != bits:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched mulx operand widths")
        src2 = pilot._read_op(insn, ops[2], fn_name, bits=bits)
        rdx_src = "st->rdx" if bits == 64 else "(uint64_t)(uint32_t)st->rdx"
        # Intel SDM: write low half FIRST, then high half SECOND so dst_hi wins if dst_hi == dst_lo!
        return [
            "{ uint64_t _mx_lo, _mx_hi;",
            f"  x64b_mulx_calc({rdx_src}, {src2}, {bits}, &_mx_lo, &_mx_hi);",
            f"  {pilot._write_op(insn, ops[1], '_mx_lo', fn_name)}",
            f"  {pilot._write_op(insn, ops[0], '_mx_hi', fn_name)} }}",
        ]

    if m == "bzhi":
        if len(ops) != 3 or ops[0].type != cs.X86_OP_REG or ops[2].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, r/m, reg")
        bits = _op_width_bits(insn, ops[0], fn_name, (32, 64))
        if ops[1].size * 8 != bits or ops[2].size * 8 != bits:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched bzhi operand widths")
        s1 = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        s2 = pilot._read_op(insn, ops[2], fn_name, bits=bits)
        return [pilot._write_op(insn, ops[0], f"x64b_bzhi(st, {s1}, {s2}, {bits})", fn_name)]

    if m in ("bts", "btr"):
        if insn.prefix[0] == 0xF0:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, f"atomic lock {m} is not supported")
        if len(ops) != 2:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected 2 operands")
        dst_op, idx_op = ops
        if dst_op.type == cs.X86_OP_MEM and idx_op.type == cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, m, insn.op_str,
                f"{m} mem, reg (signed bit-array offset across memory) is not supported",
            )
        if idx_op.type not in (cs.X86_OP_IMM, cs.X86_OP_REG):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, f"unsupported {m} index operand")
        bits = _op_width_bits(insn, dst_op, fn_name, (16, 32, 64))
        idx_val = (
            f"{idx_op.imm & 0xFF}ULL"
            if idx_op.type == cs.X86_OP_IMM
            else pilot._read_op(insn, idx_op, fn_name, bits=bits)
        )
        if dst_op.type == cs.X86_OP_MEM:
            addr = pilot._mem_addr_expr(insn, dst_op, fn_name)
            return [
                f"{{ uint64_t _b_addr = {addr};",
                f"  uint64_t _b_old = x64_load{bits}(st, _b_addr);",
                f"  uint64_t _b_new = x64b_{m}(st, _b_old, {idx_val}, {bits});",
                f"  x64_store{bits}(st, _b_addr, _b_new); }}",
            ]
        if dst_op.type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, f"unsupported {m} dst operand")
        base_val = pilot._read_op(insn, dst_op, fn_name, bits=bits)
        return [pilot._write_op(insn, dst_op, f"x64b_{m}(st, {base_val}, {idx_val}, {bits})", fn_name)]

    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bitop not implemented")


def _install() -> None:
    # Patch ONLY our private module instances inside static-recomp/bitops/.
    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | BITOP_MNEMONICS
    linked._READ_ONLY_OP0 = set(linked._READ_ONLY_OP0) | {"bt"}

    orig_lift_one = pilot._lift_single_instruction

    def lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used):
        if insn.mnemonic in BITOP_MNEMONICS:
            return _lift_bitop_instruction(insn, fn_name)
        return orig_lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used)

    pilot._lift_single_instruction = lift_one

    orig_flag_step = linked._flag_step
    SF, PF, AF, ZF, OF = linked.SF, linked.PF, linked.AF, linked.ZF, linked.OF

    def flag_step(insn, undef, kind):
        m = insn.mnemonic
        if m in ("rorx", "shlx", "shrx", "bswap", "movbe", "mulx"):
            return undef, kind  # preserve ALL flags and any pending fused compare
        if m == "popcnt":
            return 0, None  # defines ZF and clears CF, OF, SF, PF, AF
        if m == "bextr":
            return SF | PF | AF, None  # defines ZF, CF=0, OF=0
        if m in ("andn", "blsr", "bzhi"):
            return PF | AF, None  # defines ZF, SF, CF, OF=0
        if m == "tzcnt":
            return OF | SF | PF | AF, None  # defines CF, ZF
        if m in ("bt", "bts", "btr"):
            return (undef & ZF) | OF | SF | PF | AF, None  # defines CF, preserves ZF
        return orig_flag_step(insn, undef, kind)

    linked._flag_step = flag_step

    # Inject bitop C runtime helpers into linked._RUNTIME_TAIL cleanly.
    linked._RUNTIME_TAIL = linked._RUNTIME_TAIL + "\n" + _BITOP_RUNTIME


_install()


def _augment_manifest(res: Result) -> Result:
    ops = res.manifest["opcode_counts"]
    bitop_count = sum(n for m, n in ops.items() if m in BITOP_MNEMONICS)
    return Result(
        res.c_source,
        res.h_source,
        {
            **res.manifest,
            "translator": "bitops",
            "api_version": API_VERSION,
            "bitop_instructions": bitop_count,
            "bitop_mnemonics_supported": sorted(BITOP_MNEMONICS),
        },
    )


def translate(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
    prefix: str = "bo_",
    header_name: str = "bitops.h",
    optimize: bool = True,
) -> Result:
    # Note: combine.py checks called x64[vi]?_* helpers (doesn't fail on x64b_*),
    # and we additionally validate every x64b_* helper is defined in c_source.
    res = cb.translate(
        source, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize
    )
    import re
    called = set(re.findall(r"\b(x64b_\w+)\(", res.c_source))
    defined = set(re.findall(r"X64_INLINE\s+[\w\s\*]+?\s+(x64b_\w+)\s*\(", res.c_source))
    if called - defined:
        raise RuntimeError(f"undefined bitop helpers: {sorted(called - defined)}")
    return _augment_manifest(res)


def check(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
) -> List[Issue]:
    return cb.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return cb.check_ranges(source, ranges)


CFLAGS = list(cb.CFLAGS)


def build(
    source: Source,
    c_files: Sequence[Union[str, pathlib.Path]],
    output: Union[str, pathlib.Path],
    *,
    exports: Optional[Sequence[str]] = None,
    prefix: str = "bo_",
    flags: Sequence[str] = (),
) -> Result:
    out = pathlib.Path(output)
    res = translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h")
    c_path = res.write(out.with_name(out.name + ".c"))
    define = f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"'
    subprocess.run(["clang", *CFLAGS, define, *flags, *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Combined Win64 PE -> C11/NEON translator with BMI/bitops support.")
    p.add_argument("input")
    p.add_argument("--exports", help="comma-separated names (default: all code exports)")
    p.add_argument("--check", action="store_true")
    p.add_argument("--output")
    p.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"))
    p.add_argument("--prefix", default="bo_")
    p.add_argument("--baseline", action="store_true")
    a = p.parse_args(argv)
    if sum(map(bool, (a.check, a.output, a.build))) != 1 or (a.build and len(a.build) < 2):
        p.error("use exactly one of --check, --output FILE.c, --build EXE FILE.c...")
    names = a.exports.split(",") if a.exports else None
    try:
        if a.check:
            issues = check(a.input, exports=names)
            print(json.dumps([i.to_dict() for i in issues], indent=2))
            return 1 if issues else 0
        if a.build:
            res = build(a.input, a.build[1:], a.build[0], exports=names, prefix=a.prefix)
        else:
            res = translate(
                a.input, exports=names, prefix=a.prefix,
                header_name=pathlib.Path(a.output).with_suffix(".h").name, optimize=not a.baseline,
            )
            res.write(a.output)
    except (PEError, LiftError, OSError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    m = res.manifest
    print(
        f"{m['source']}: {len(m['functions'])} fns, {m['total_instructions']} insns "
        f"({m['bitop_instructions']} bitops, {m['simd_instructions']} SIMD)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
