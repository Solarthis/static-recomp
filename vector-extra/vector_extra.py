#!/usr/bin/env python3
"""Extra SIMD vector instruction support (vpsignb, vtestps, vpmaskmovd,
vpmaskmovq, vmaskmovps, vpsadbw) layered read-only on top of
static-recomp/atomics/atomics.py v1.1.

Lives solely inside static-recomp/vector-extra/; zero sibling files modified.

Supported VEX 128-bit (XMM, zero-extending upper 128 bits of YMM) and
256-bit (YMM) forms:
  - vpsignb    r, r, r/m       (signed byte negate/zero/keep, wraps -128 -> -128)
  - vtestps    r, r/m          (sign-bit AND / ANDN test: sets ZF/CF, clears OF/SF/AF/PF)
  - vpmaskmovd r, r, m / m, r, r  (32-bit lanes, mask bit 31; active lanes only)
  - vmaskmovps r, r, m / m, r, r  (32-bit lanes, mask bit 31; active lanes only)
  - vpmaskmovq r, r, m / m, r, r  (64-bit lanes, mask bit 63; active lanes only)
  - vpsadbw    r, r, r/m       (sum of |u8 - u8| per 64-bit block, zero-extended to u64)

Masked load/store semantics:
  - Masked-off lanes NEVER call x64_load*/x64_store* (no read, no write, no
    sparse page allocation, no fault/trap even for OOB, unmapped, or .rdata).
  - Active lanes ALWAYS go through checked x64_load32/64 or x64_store32/64
    (full bounds check, sparse .data/.bss page allocation, immutable .rdata
    write trap).
  - Masked loads zero masked-off lanes and capture addr+mask before writing
    dst (safe for dst == mask aliasing and no partial clobber on trap).
  - Unaligned computed addresses work cleanly without UB via memcpy inside
    x64_load_n/x64_store_n (matching x86-64 AVX/AVX2).

Explicitly rejected (fail closed):
  - EVEX/XOP encodings (zmm / opmask / broadcast)
  - Non-XMM/YMM register operands or mismatched 128/256 operand widths
  - Register-only masked moves, mem-mem forms, invalid operand counts
  - lock/rep/repne prefixes, 32-bit address size (0x67 / 32-bit base/index),
    segment overrides, absolute memory operands, DIR_BASERELOC
  - RIP-relative operands failing _data_problem() or immutable .rdata stores
  - Out-of-bounds or read-only active lanes (runtime trap)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_ATOMICS_VERSIONS = {"1.1"}

NEW_MNEMONICS: frozenset[str] = frozenset({
    "vpsignb",
    "vtestps",
    "vpmaskmovd",
    "vpmaskmovq",
    "vmaskmovps",
    "vpsadbw",
})

_MASKMOV_MNEMONICS: frozenset[str] = frozenset({
    "vpmaskmovd",
    "vpmaskmovq",
    "vmaskmovps",
})


def _private_atomics():
    """Load a private atomics v1.1 instance (with its full dependency stack)."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_vector_extra_atomics", HERE.parent / "atomics" / "atomics.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _ATOMICS_VERSIONS:
        raise RuntimeError(
            f"atomics API {mod.API_VERSION} has not been reviewed for vector-extra/"
        )
    return mod


at = _private_atomics()
dp = at.dp
pr = at.pr
ct = at.ct
bo = at.bo
cb = at.cb
linked = at.linked
pilot = at.pilot
cs = at.cs
integ = at.integ
jump_tables = at.jump_tables

PEImage, PEError = at.PEImage, at.PEError
Issue, RangeReport, LiftError, Result = at.Issue, at.RangeReport, at.LiftError, at.Result
ATOMIC_MNEMONICS = at.ATOMIC_MNEMONICS
FENCE_MNEMONICS = at.FENCE_MNEMONICS
BITOP_MNEMONICS = at.BITOP_MNEMONICS
PRECISION_MNEMONICS = at.PRECISION_MNEMONICS
ESTIMATE_MNEMONICS = at.ESTIMATE_MNEMONICS
CFLAGS = list(at.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = at.SWITCH_ISSUE, at.CALL_ISSUE, at.RULE_ISSUE
JumpTable, PointerCall, find_switches = at.JumpTable, at.PointerCall, at.find_switches
Unproven = at.Unproven
set_estimates = at.set_estimates
entry_point = at.entry_point
Source = at.Source
Rules = at.Rules

_VECTOR_EXTRA_RUNTIME = r"""
/* Extra SIMD vector helpers (vpsignb, vtestps, vpmaskmovd/q, vmaskmovps, vpsadbw).
 * Prefix x64ve_ avoids colliding with integrated's x64[vi]?_ symbol check.
 */
X64V_INLINE float32x4_t x64ve_vpsignb128(float32x4_t va, float32x4_t vb) {
    int8x16_t b = vreinterpretq_s8_f32(vb);
    uint8x16_t a = vreinterpretq_u8_f32(va);
    uint8x16_t neg_mask = vcltzq_s8(b);
    uint8x16_t nz_mask = vtstq_u8(vreinterpretq_u8_s8(b), vdupq_n_u8(0xFFu));
    uint8x16_t neg_a = vsubq_u8(vdupq_n_u8(0u), a);
    uint8x16_t chosen = vbslq_u8(neg_mask, neg_a, a);
    return vreinterpretq_f32_u8(vandq_u8(chosen, nz_mask));
}

X64V_INLINE X64Ymm x64ve_vpsignb256(X64Ymm va, X64Ymm vb) {
    X64Ymm r = {x64ve_vpsignb128(va.lo, vb.lo), x64ve_vpsignb128(va.hi, vb.hi)};
    return r;
}

X64V_INLINE float32x4_t x64ve_vpsadbw128(float32x4_t va, float32x4_t vb) {
    uint8x16_t diff = vabdq_u8(vreinterpretq_u8_f32(va), vreinterpretq_u8_f32(vb));
    uint16x8_t s16 = vpaddlq_u8(diff);
    uint32x4_t s32 = vpaddlq_u16(s16);
    uint64x2_t s64 = vpaddlq_u32(s32);
    return vreinterpretq_f32_u64(s64);
}

X64V_INLINE X64Ymm x64ve_vpsadbw256(X64Ymm va, X64Ymm vb) {
    X64Ymm r = {x64ve_vpsadbw128(va.lo, vb.lo), x64ve_vpsadbw128(va.hi, vb.hi)};
    return r;
}

/* Intel SDM VTESTPS dest (ops[0]), src (ops[1]):
 *   ZF = 1 iff sign_bits(src & dest) == 0 for all lanes
 *   CF = 1 iff sign_bits(src & ~dest) == 0 for all lanes
 *   OF = SF = AF = PF = 0
 * Note ARM NEON vbicq_u32(s, d) computes (s & ~d).
 */
X64V_INLINE void x64ve_vtestps128(X64State *st, float32x4_t dst, float32x4_t src) {
    uint32x4_t d = vreinterpretq_u32_f32(dst);
    uint32x4_t s = vreinterpretq_u32_f32(src);
    uint32x4_t msb = vdupq_n_u32(0x80000000u);
    uint32x4_t both_v = vandq_u32(vandq_u32(s, d), msb);
    uint32x4_t rest_v = vandq_u32(vbicq_u32(s, d), msb);
    x64i_ptest(st, (uint64_t)vmaxvq_u32(both_v), (uint64_t)vmaxvq_u32(rest_v));
}

X64V_INLINE void x64ve_vtestps256(X64State *st, X64Ymm dst, X64Ymm src) {
    uint32x4_t msb = vdupq_n_u32(0x80000000u);
    uint32x4_t d0 = vreinterpretq_u32_f32(dst.lo), d1 = vreinterpretq_u32_f32(dst.hi);
    uint32x4_t s0 = vreinterpretq_u32_f32(src.lo), s1 = vreinterpretq_u32_f32(src.hi);
    uint32x4_t b0 = vandq_u32(vandq_u32(s0, d0), msb);
    uint32x4_t b1 = vandq_u32(vandq_u32(s1, d1), msb);
    uint32x4_t r0 = vandq_u32(vbicq_u32(s0, d0), msb);
    uint32x4_t r1 = vandq_u32(vbicq_u32(s1, d1), msb);
    x64i_ptest(st,
               (uint64_t)vmaxvq_u32(vorrq_u32(b0, b1)),
               (uint64_t)vmaxvq_u32(vorrq_u32(r0, r1)));
}

/* Masked vector loads/stores: strictly touch active mask lanes ONLY. */
X64V_INLINE float32x4_t x64ve_maskload32_128(X64State *st, uint64_t addr, float32x4_t mask) {
    uint32_t m[4], out[4] = {0, 0, 0, 0};
    vst1q_u32(m, vreinterpretq_u32_f32(mask));
    for (uint64_t i = 0; i < 4ULL; i++) {
        if ((m[i] & 0x80000000u) != 0u) {
            out[i] = x64_load32(st, addr + i * 4ULL);
        }
    }
    return vreinterpretq_f32_u32(vld1q_u32(out));
}

X64V_INLINE X64Ymm x64ve_maskload32_256(X64State *st, uint64_t addr, X64Ymm mask) {
    float32x4_t lo = x64ve_maskload32_128(st, addr, mask.lo);
    float32x4_t hi = x64ve_maskload32_128(st, addr + 16ULL, mask.hi);
    X64Ymm r = {lo, hi};
    return r;
}

X64V_INLINE void x64ve_maskstore32_128(X64State *st, uint64_t addr, float32x4_t mask, float32x4_t src) {
    uint32_t m[4], s[4];
    vst1q_u32(m, vreinterpretq_u32_f32(mask));
    vst1q_u32(s, vreinterpretq_u32_f32(src));
    for (uint64_t i = 0; i < 4ULL; i++) {
        if ((m[i] & 0x80000000u) != 0u) {
            x64_store32(st, addr + i * 4ULL, s[i]);
        }
    }
}

X64V_INLINE void x64ve_maskstore32_256(X64State *st, uint64_t addr, X64Ymm mask, X64Ymm src) {
    x64ve_maskstore32_128(st, addr, mask.lo, src.lo);
    x64ve_maskstore32_128(st, addr + 16ULL, mask.hi, src.hi);
}

X64V_INLINE float32x4_t x64ve_maskload64_128(X64State *st, uint64_t addr, float32x4_t mask) {
    uint64_t m[2], out[2] = {0ULL, 0ULL};
    vst1q_u64(m, vreinterpretq_u64_f32(mask));
    for (uint64_t i = 0; i < 2ULL; i++) {
        if ((m[i] & 0x8000000000000000ULL) != 0ULL) {
            out[i] = x64_load64(st, addr + i * 8ULL);
        }
    }
    return vreinterpretq_f32_u64(vld1q_u64(out));
}

X64V_INLINE X64Ymm x64ve_maskload64_256(X64State *st, uint64_t addr, X64Ymm mask) {
    float32x4_t lo = x64ve_maskload64_128(st, addr, mask.lo);
    float32x4_t hi = x64ve_maskload64_128(st, addr + 16ULL, mask.hi);
    X64Ymm r = {lo, hi};
    return r;
}

X64V_INLINE void x64ve_maskstore64_128(X64State *st, uint64_t addr, float32x4_t mask, float32x4_t src) {
    uint64_t m[2], s[2];
    vst1q_u64(m, vreinterpretq_u64_f32(mask));
    vst1q_u64(s, vreinterpretq_u64_f32(src));
    for (uint64_t i = 0; i < 2ULL; i++) {
        if ((m[i] & 0x8000000000000000ULL) != 0ULL) {
            x64_store64(st, addr + i * 8ULL, s[i]);
        }
    }
}

X64V_INLINE void x64ve_maskstore64_256(X64State *st, uint64_t addr, X64Ymm mask, X64Ymm src) {
    x64ve_maskstore64_128(st, addr, mask.lo, src.lo);
    x64ve_maskstore64_128(st, addr + 16ULL, mask.hi, src.hi);
}
"""


def _vec_reg(insn, op, fn_name: str) -> Tuple[int, int]:
    """Return (index 0..15, width_bytes 16|32) for xmm/ymm register operand."""
    if op.type != cs.X86_OP_REG:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            "expected xmm/ymm register operand",
        )
    name = insn.reg_name(op.reg)
    if name.startswith("xmm"):
        width = 16
    elif name.startswith("ymm"):
        width = 32
    else:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"unsupported register operand {name!r} (only xmm0..15 / ymm0..15)",
        )
    idx = int(name[3:])
    if not (0 <= idx <= 15) or op.size != width:
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"invalid vector register {name!r} size={op.size}",
        )
    return idx, width


def _is_32bit_gpr(name: str) -> bool:
    return name in {
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
        "eip",
    }


def _check_mem_syntax(insn, mem_op) -> Optional[Tuple[str, str]]:
    """Return (issue_code, detail) if the memory operand uses unsupported addressing."""
    mem = mem_op.mem
    if insn.prefix[3] == 0x67:
        return ("unsupported", "32-bit address size")
    if mem.base and _is_32bit_gpr(insn.reg_name(mem.base)):
        return ("unsupported", "32-bit base register")
    if mem.index and _is_32bit_gpr(insn.reg_name(mem.index)):
        return ("unsupported", "32-bit index register")
    if mem.segment:
        return ("unsupported", "segment override")
    if not mem.base and not mem.index:
        return ("absolute_address", "absolute memory operand")
    return None


def _read_vec_expr(insn, op, fn_name: str, width: int) -> str:
    if op.type == cs.X86_OP_REG:
        idx, w = _vec_reg(insn, op, fn_name)
        if w != width:
            raise pilot.UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                "mismatched vector register widths",
            )
        return f"st->ymm[{idx}].lo" if width == 16 else f"st->ymm[{idx}]"
    if op.type == cs.X86_OP_MEM:
        if op.size != width:
            raise pilot.UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                f"mismatched memory width {op.size}B vs {width}B",
            )
        err = _check_mem_syntax(insn, op)
        if err:
            raise pilot.UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str, err[1],
            )
        addr = pilot._mem_addr_expr(insn, op, fn_name)
        return f"x64v_load_f32x4(st, {addr})" if width == 16 else f"x64v_load_f32x8(st, {addr})"
    raise pilot.UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
        "unsupported operand type",
    )


def _reject_bad_encoding(insn, fn_name: str) -> None:
    # All 6 supported instructions are strictly VEX-encoded (0xC4/0xC5).
    # Reject EVEX (0x62), XOP (0x8F), and any legacy prefix (0x66/0xF0/0xF2/0xF3/0x67/seg)
    # because Capstone 5.0.7 can leave insn.prefix zeroed on invalid prefixed VEX forms.
    if not insn.bytes or insn.bytes[0] not in (0xC4, 0xC5):
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"expected pure VEX encoding (0xC4/0xC5), got 0x{insn.bytes[0]:02x}" if insn.bytes else "empty instruction bytes",
        )
    if insn.prefix[0] in (0xF0, 0xF2, 0xF3):
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"prefix 0x{insn.prefix[0]:02x} not supported on {insn.mnemonic}",
        )


def _lift_vector_extra_instruction(insn, fn_name: str) -> List[str]:
    m = insn.mnemonic
    ops = insn.operands
    _reject_bad_encoding(insn, fn_name)

    if m in ("vpsignb", "vpsadbw"):
        if len(ops) != 3 or ops[0].type != cs.X86_OP_REG or ops[1].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, reg, reg/mem")
        if ops[2].type not in (cs.X86_OP_REG, cs.X86_OP_MEM):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg/mem source")
        dst, width = _vec_reg(insn, ops[0], fn_name)
        s1_expr = _read_vec_expr(insn, ops[1], fn_name, width)
        s2_expr = _read_vec_expr(insn, ops[2], fn_name, width)
        if width == 16:
            return [
                f"{{ float32x4_t _ve_r = x64ve_{m}128({s1_expr}, {s2_expr});",
                f"  st->ymm[{dst}].lo = _ve_r;",
                f"  st->ymm[{dst}].hi = vdupq_n_f32(0.0f); }}",
            ]
        return [
            f"{{ X64Ymm _ve_r = x64ve_{m}256({s1_expr}, {s2_expr});",
            f"  st->ymm[{dst}] = _ve_r; }}",
        ]

    if m == "vtestps":
        if len(ops) != 2 or ops[0].type != cs.X86_OP_REG or ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_MEM):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected reg, reg/mem")
        _, width = _vec_reg(insn, ops[0], fn_name)
        d_expr = _read_vec_expr(insn, ops[0], fn_name, width)
        s_expr = _read_vec_expr(insn, ops[1], fn_name, width)
        bits = 128 if width == 16 else 256
        return [f"x64ve_vtestps{bits}(st, {d_expr}, {s_expr});"]

    if m in _MASKMOV_MNEMONICS:
        if len(ops) != 3:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected 3 operands")
        elem = 64 if m == "vpmaskmovq" else 32
        op0, op1, op2 = ops
        if op0.type == cs.X86_OP_REG and op1.type == cs.X86_OP_REG and op2.type == cs.X86_OP_MEM:
            # Masked load: dst, mask, mem
            dst, width = _vec_reg(insn, op0, fn_name)
            mask_idx, mw = _vec_reg(insn, op1, fn_name)
            if mw != width or op2.size != width:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched operand widths")
            err = _check_mem_syntax(insn, op2)
            if err:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, err[1])
            addr = pilot._mem_addr_expr(insn, op2, fn_name)
            if width == 16:
                return [
                    f"{{ uint64_t _ve_a = {addr};",
                    f"  float32x4_t _ve_m = st->ymm[{mask_idx}].lo;",
                    f"  float32x4_t _ve_r = x64ve_maskload{elem}_128(st, _ve_a, _ve_m);",
                    f"  st->ymm[{dst}].lo = _ve_r;",
                    f"  st->ymm[{dst}].hi = vdupq_n_f32(0.0f); }}",
                ]
            return [
                f"{{ uint64_t _ve_a = {addr};",
                f"  X64Ymm _ve_m = st->ymm[{mask_idx}];",
                f"  X64Ymm _ve_r = x64ve_maskload{elem}_256(st, _ve_a, _ve_m);",
                f"  st->ymm[{dst}] = _ve_r; }}",
            ]
        if op0.type == cs.X86_OP_MEM and op1.type == cs.X86_OP_REG and op2.type == cs.X86_OP_REG:
            # Masked store: mem, mask, src
            mask_idx, width = _vec_reg(insn, op1, fn_name)
            src_idx, sw = _vec_reg(insn, op2, fn_name)
            if sw != width or op0.size != width:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched operand widths")
            err = _check_mem_syntax(insn, op0)
            if err:
                raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, err[1])
            addr = pilot._mem_addr_expr(insn, op0, fn_name)
            if width == 16:
                return [
                    f"{{ uint64_t _ve_a = {addr};",
                    f"  float32x4_t _ve_m = st->ymm[{mask_idx}].lo;",
                    f"  float32x4_t _ve_s = st->ymm[{src_idx}].lo;",
                    f"  x64ve_maskstore{elem}_128(st, _ve_a, _ve_m, _ve_s); }}",
                ]
            return [
                f"{{ uint64_t _ve_a = {addr};",
                f"  X64Ymm _ve_m = st->ymm[{mask_idx}];",
                f"  X64Ymm _ve_s = st->ymm[{src_idx}];",
                f"  x64ve_maskstore{elem}_256(st, _ve_a, _ve_m, _ve_s); }}",
            ]
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, m, insn.op_str,
            "expected (reg, reg, mem) load or (mem, reg, reg) store",
        )

    raise pilot.UnsupportedInstructionError(
        fn_name, insn.address, insn.bytes, m, insn.op_str,
        "vector-extra mnemonic not implemented",
    )


def _install():
    orig_parent = at.Analyzer
    orig_lift_one = pilot._lift_single_instruction
    orig_flag_step = linked._flag_step
    orig_gpr_writes = dp._Prover.gpr_writes

    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | NEW_MNEMONICS

    def lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used):
        if insn.mnemonic in NEW_MNEMONICS:
            return _lift_vector_extra_instruction(insn, fn_name)
        return orig_lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used)

    pilot._lift_single_instruction = lift_one

    def flag_step(insn, undef, kind):
        m = insn.mnemonic
        if m == "vtestps":
            return 0, None  # defines ZF, CF; clears OF, SF, AF, PF
        if m in NEW_MNEMONICS:
            return undef, kind  # preserves ALL flags and any pending fused compare
        return orig_flag_step(insn, undef, kind)

    linked._flag_step = flag_step

    def gpr_writes(self, insn):
        if insn.mnemonic in NEW_MNEMONICS:
            return set()
        return orig_gpr_writes(self, insn)

    dp._Prover.gpr_writes = gpr_writes

    class VectorExtraAnalyzer(orig_parent):
        """Extends atomics.Analyzer with strict validation for NEW_MNEMONICS."""

        def _check_operands(self, fn, rva: int, insn) -> None:
            m = insn.mnemonic
            if m not in NEW_MNEMONICS:
                super()._check_operands(fn, rva, insn)
                return

            img = self.image

            def bad(code: str, detail: str) -> None:
                fn.issues.append(Issue(code, rva, f"{m} {insn.op_str}: {detail}"))

            if not insn.bytes or insn.bytes[0] not in (0xC4, 0xC5):
                bad("unsupported", f"expected pure VEX encoding (0xC4/0xC5), got 0x{insn.bytes[0]:02x}" if insn.bytes else "empty instruction bytes")
                return
            if insn.prefix[0] in (0xF0, 0xF2, 0xF3):
                bad("unsupported", f"prefix 0x{insn.prefix[0]:02x} not supported on {m}")
                return
            if img.has_base_reloc(rva, rva + insn.size):
                bad("absolute_address", "instruction holds a load-address-dependent value")
                return

            ops = insn.operands
            mem_op = None
            is_store = False

            def check_vec(op) -> Optional[int]:
                if op.type != cs.X86_OP_REG:
                    return None
                name = insn.reg_name(op.reg)
                if name.startswith("xmm"):
                    w = 16
                elif name.startswith("ymm"):
                    w = 32
                else:
                    return None
                idx = int(name[3:])
                if not (0 <= idx <= 15) or op.size != w:
                    return None
                return w

            if m in ("vpsignb", "vpsadbw"):
                if len(ops) != 3:
                    bad("unsupported", f"{m} requires 3 operands")
                    return
                w0, w1 = check_vec(ops[0]), check_vec(ops[1])
                if w0 is None or w1 is None or w0 != w1:
                    bad("unsupported", f"{m} requires matching xmm/ymm dst and src1")
                    return
                if ops[2].type == cs.X86_OP_REG:
                    if check_vec(ops[2]) != w0:
                        bad("unsupported", f"{m} requires matching xmm/ymm src2")
                        return
                elif ops[2].type == cs.X86_OP_MEM:
                    if ops[2].size != w0:
                        bad("unsupported", f"mismatched memory width {ops[2].size}B vs {w0}B")
                        return
                    mem_op = ops[2]
                else:
                    bad("unsupported", f"{m} requires reg/mem src2")
                    return
            elif m == "vtestps":
                if len(ops) != 2:
                    bad("unsupported", "vtestps requires 2 operands")
                    return
                w0 = check_vec(ops[0])
                if w0 is None:
                    bad("unsupported", "vtestps requires xmm/ymm dst")
                    return
                if ops[1].type == cs.X86_OP_REG:
                    if check_vec(ops[1]) != w0:
                        bad("unsupported", "vtestps requires matching xmm/ymm src")
                        return
                elif ops[1].type == cs.X86_OP_MEM:
                    if ops[1].size != w0:
                        bad("unsupported", f"mismatched memory width {ops[1].size}B vs {w0}B")
                        return
                    mem_op = ops[1]
                else:
                    bad("unsupported", "vtestps requires reg/mem src")
                    return
            else:  # vpmaskmovd / vpmaskmovq / vmaskmovps
                if len(ops) != 3:
                    bad("unsupported", f"{m} requires 3 operands")
                    return
                op0, op1, op2 = ops
                if op0.type == cs.X86_OP_REG and op1.type == cs.X86_OP_REG and op2.type == cs.X86_OP_MEM:
                    w0, w1 = check_vec(op0), check_vec(op1)
                    if w0 is None or w1 is None or w0 != w1 or op2.size != w0:
                        bad("unsupported", f"{m} load requires matching xmm/ymm dst, mask and mem width")
                        return
                    mem_op = op2
                elif op0.type == cs.X86_OP_MEM and op1.type == cs.X86_OP_REG and op2.type == cs.X86_OP_REG:
                    w1, w2 = check_vec(op1), check_vec(op2)
                    if w1 is None or w2 is None or w1 != w2 or op0.size != w1:
                        bad("unsupported", f"{m} store requires matching mem, xmm/ymm mask and src width")
                        return
                    mem_op = op0
                    is_store = True
                else:
                    bad("unsupported", f"{m} requires (reg, reg, mem) load or (mem, reg, reg) store")
                    return

            if mem_op is not None:
                err = _check_mem_syntax(insn, mem_op)
                if err:
                    bad(*err)
                    return
                mem = mem_op.mem
                if mem.base and insn.reg_name(mem.base) == "rip":
                    target = rva + insn.size + mem.disp
                    why = self._data_problem(target, mem_op.size)
                    if why:
                        bad(*why)
                        return
                    if is_store:
                        sect = img.section_at(target)
                        if sect is not None and sect.is_immutable:
                            bad("data_write", f"masked store to read-only data at 0x{target:x}")
                            return
                    fn.data.add(target)

    class VectorExtraProbeAnalyzer(VectorExtraAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    linked._RUNTIME_TAIL = linked._RUNTIME_TAIL + "\n" + _VECTOR_EXTRA_RUNTIME
    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = pr.Analyzer = dp.Analyzer = at.Analyzer = VectorExtraAnalyzer
    dp.ProbeAnalyzer = at.ProbeAnalyzer = VectorExtraProbeAnalyzer
    return VectorExtraAnalyzer, VectorExtraProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


def _check_vector_extra_helpers(res: Result) -> None:
    called = set(re.findall(r"\b(x64ve_\w+)\(", res.c_source))
    defined = set(re.findall(r"X64V_INLINE\s+[\w\s\*]+?\s+(x64ve_\w+)\s*\(", res.c_source))
    missing = called - defined
    if missing:
        raise RuntimeError(f"undefined vector-extra helpers: {sorted(missing)}")


def _augment_manifest(res: Result) -> Result:
    ops = res.manifest["opcode_counts"]
    counts = {m: ops[m] for m in sorted(NEW_MNEMONICS) if m in ops}
    return Result(
        res.c_source,
        res.h_source,
        {
            **res.manifest,
            "translator": "vector_extra",
            "api_version": API_VERSION,
            "atomics_api_version": at.API_VERSION,
            "vector_extra_instructions": sum(counts.values()),
            "vector_extra_counts": counts,
            "vector_extra_mnemonics_supported": sorted(NEW_MNEMONICS),
        },
    )


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return at.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return at.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return at.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return at.opportunities(source, ranges, strict=strict)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None,
              ranges: Sequence[Tuple[int, int]] = (), prefix: str = "ve_",
              header_name: str = "vector_extra.h", optimize: bool = True) -> Result:
    res = at.translate(source, exports=exports, ranges=ranges, prefix=prefix,
                       header_name=header_name, optimize=optimize)
    _check_vector_extra_helpers(res)
    return _augment_manifest(res)


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "ve_",
                          header_name: str = "vector_extra.h", optimize: bool = True) -> Result:
    res = at.translate_conditional(source, rules, exports=exports, ranges=ranges,
                                   prefix=prefix, header_name=header_name, optimize=optimize)
    _check_vector_extra_helpers(res)
    return _augment_manifest(res)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return at.check_conditional(source, rules, exports=exports, ranges=ranges)


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(
        ["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
         *map(str, c_files), str(c_path), "-lm", "-o", str(out)],
        check=True,
    )
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "ve_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize),
                  c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None,
                      prefix: str = "ve_", flags: Sequence[str] = (), optimize: bool = True) -> Result:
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
    except (LiftError, PEError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
