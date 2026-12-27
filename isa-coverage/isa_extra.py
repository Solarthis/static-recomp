#!/usr/bin/env python3
"""Strict opt-in ordinary SIMD/integer ISA extension on address-values v1.1.

Lives solely inside static-recomp/isa-coverage/; zero sibling files modified.
Skips ALL system, privileged, security, debug-trap (int3), and TLS behavior.

Supported instructions (strict fail-closed validation):
  - lzcnt     r{16,32,64}, r/m{16,32,64}   (F3 0F BD; exact CF/ZF, 32-bit zero-ext)
  - blsi      r{32,64}, r/m{32,64}         (VEX BMI1; exact CF/ZF/SF/OF=0)
  - shld      r/m{16,32,64}, r, imm8|cl    (masked count, count==0 no-op, exact CF/ZF/SF/PF/OF)
  - btc       r/m{16,32,64}, r|imm8        (exact CF, UB-free signed bit offset for mem,reg)
  - lock btr  m{16,32,64}, r|imm8          (atomic __ATOMIC_SEQ_CST on x64a_writable_ptr)
  - vmovntps  m{128,256}, xmm/ymm          (pure VEX; strictly aligned 16/32B, no .rdata write)
  - pause                                  (F3 90 spin-loop hint -> ARM64 yield; optional via set_pause)

Explicitly refused (fail closed):
  - int3 / debug / breakpoint / system / privileged / security instructions
  - EVEX/XOP encodings, segment overrides, 0x67 addr-size, absolute memory operands,
    DIR_BASERELOC, immutable .rdata writes, lock on non-memory btr, invalid widths/prefixes
  - 16-bit shld with masked count > 16 (architecturally undefined on x86)
"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import sys
from typing import Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_AV_VERSIONS = {"1.1"}

PURE_ISA_MNEMONICS: frozenset[str] = frozenset({
    "lzcnt",
    "blsi",
    "shld",
    "btc",
    "lock btr",
    "vmovntps",
})
HINT_MNEMONICS: frozenset[str] = frozenset({"pause"})
NEW_MNEMONICS: frozenset[str] = PURE_ISA_MNEMONICS | HINT_MNEMONICS

_ALLOW_PAUSE = True


def set_pause(enabled: bool) -> None:
    global _ALLOW_PAUSE
    _ALLOW_PAUSE = bool(enabled)


def pause_enabled() -> bool:
    return _ALLOW_PAUSE


def _private_address_values():
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_isa_extra_av", HERE.parent / "address-values" / "address_values.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _AV_VERSIONS:
        raise RuntimeError(f"address-values API {mod.API_VERSION} not reviewed for isa-coverage/")
    return mod


av = _private_address_values()
ve = av.ve
at = ve.at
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

PEImage, PEError = av.PEImage, av.PEError
Issue, RangeReport, LiftError, Result = av.Issue, av.RangeReport, av.LiftError, av.Result
CFLAGS = list(av.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = av.SWITCH_ISSUE, av.CALL_ISSUE, av.RULE_ISSUE
JumpTable, PointerCall, find_switches = av.JumpTable, av.PointerCall, av.find_switches
Unproven = jump_tables.Unproven
set_estimates = av.set_estimates
entry_point = av.entry_point
Source = av.Source
Rules = av.Rules

_ISA_EXTRA_RUNTIME = r"""
/* Strict ordinary SIMD/integer helpers (prefix x64ie_). */
X64_INLINE uint64_t x64ie_lzcnt(X64State *st, uint64_t src, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t s = src & m;
    uint64_t r;
    if (s == 0ULL) {
        r = (uint64_t)bits;
        st->cf = 1;
        st->zf = 0;
    } else {
        r = (uint64_t)(__builtin_clzll(s) - (64 - bits));
        st->cf = 0;
        st->zf = (uint8_t)(r == 0ULL);
    }
    return r;
}

X64_INLINE uint64_t x64ie_blsi(X64State *st, uint64_t src, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t s = src & m;
    uint64_t r = ((0ULL - s) & s) & m;
    st->cf = (uint8_t)(s != 0ULL);
    st->zf = (uint8_t)(r == 0ULL);
    st->sf = (uint8_t)((r >> (bits - 1)) & 1ULL);
    st->of = 0;
    return r;
}

X64_INLINE uint64_t x64ie_shld(X64State *st, uint64_t dst, uint64_t src, uint64_t raw_cnt, int bits) {
    uint64_t mask_cnt = (bits == 64) ? 63ULL : 31ULL;
    uint64_t cnt = raw_cnt & mask_cnt;
    uint64_t m = x64_mask(bits);
    uint64_t d = dst & m;
    uint64_t s = src & m;
    if (cnt == 0ULL) {
        return d;
    }
    if (bits == 16 && cnt > 16ULL) {
        x64_trap(st, "undefined 16-bit shld count > 16");
    }
    uint64_t res;
    if (bits == 16 && cnt == 16ULL) {
        res = s;
        st->cf = (uint8_t)(d & 1ULL);
    } else {
        res = ((d << cnt) | (s >> ((uint64_t)bits - cnt))) & m;
        st->cf = (uint8_t)((d >> ((uint64_t)bits - cnt)) & 1ULL);
    }
    st->zf = (uint8_t)(res == 0ULL);
    st->sf = (uint8_t)((res >> (bits - 1)) & 1ULL);
    st->pf = (uint8_t)(!__builtin_parity((unsigned)(res & 0xFFULL)));
    if (cnt == 1ULL) {
        st->of = (uint8_t)(((res ^ d) >> (bits - 1)) & 1ULL);
    }
    return res;
}

/* UB-free signed bit offset split for x86 BT/BTC/BTR m{16,32,64}, r{16,32,64}. */
X64_INLINE void x64ie_bit_addr(uint64_t base, int64_t signed_bit, int bits, uint64_t *out_addr, uint64_t *out_bidx) {
    int shift = (bits == 16) ? 4 : (bits == 32) ? 5 : 6;
    uint64_t ubit = (uint64_t)signed_bit;
    int64_t q = (signed_bit < 0)
        ? (-1LL - (int64_t)((~ubit) >> shift))
        : (int64_t)(ubit >> shift);
    uint64_t wbytes = (uint64_t)(bits / 8);
    *out_addr = base + (uint64_t)q * wbytes;
    *out_bidx = ubit & (uint64_t)(bits - 1);
}

X64_INLINE uint64_t x64ie_btc_val(X64State *st, uint64_t dst, uint64_t bidx, int bits) {
    uint64_t m = x64_mask(bits);
    uint64_t d = dst & m;
    uint64_t k = bidx & (uint64_t)(bits - 1);
    st->cf = (uint8_t)((d >> k) & 1ULL);
    return (d ^ (1ULL << k)) & m;
}

X64_INLINE void x64ie_btc_mem_imm(X64State *st, uint64_t addr, uint64_t imm, int bits) {
    uint64_t w = (uint64_t)(bits / 8);
    uint64_t old = x64_load_n(st, addr, w);
    uint64_t nv = x64ie_btc_val(st, old, imm, bits);
    x64_store_n(st, addr, nv, w);
}

X64_INLINE void x64ie_btc_mem_reg(X64State *st, uint64_t base, int64_t sbit, int bits) {
    uint64_t waddr = 0, bidx = 0;
    x64ie_bit_addr(base, sbit, bits, &waddr, &bidx);
    x64ie_btc_mem_imm(st, waddr, bidx, bits);
}

X64_INLINE void x64ie_lock_btr_imm(X64State *st, uint64_t addr, uint64_t imm, int bits) {
    uint64_t k = imm & (uint64_t)(bits - 1);
    void *ptr = x64a_writable_ptr(st, addr, (uint64_t)(bits / 8));
    uint64_t old = 0;
    if (bits == 16) {
        uint16_t mask = (uint16_t)~(uint16_t)(1u << k);
        old = __atomic_fetch_and((uint16_t *)ptr, mask, __ATOMIC_SEQ_CST);
    } else if (bits == 32) {
        uint32_t mask = ~(uint32_t)(1u << k);
        old = __atomic_fetch_and((uint32_t *)ptr, mask, __ATOMIC_SEQ_CST);
    } else {
        uint64_t mask = ~(1ULL << k);
        old = __atomic_fetch_and((uint64_t *)ptr, mask, __ATOMIC_SEQ_CST);
    }
    st->cf = (uint8_t)((old >> k) & 1ULL);
}

X64_INLINE void x64ie_lock_btr_reg(X64State *st, uint64_t base, int64_t sbit, int bits) {
    uint64_t waddr = 0, bidx = 0;
    x64ie_bit_addr(base, sbit, bits, &waddr, &bidx);
    x64ie_lock_btr_imm(st, waddr, bidx, bits);
}

X64_INLINE void x64ie_vmovntps128(X64State *st, uint64_t addr, float32x4_t v) {
    if (addr & 15ULL) x64_trap(st, "unaligned vmovntps");
    x64v_store_f32x4(st, addr, v);
}

X64_INLINE void x64ie_vmovntps256(X64State *st, uint64_t addr, X64Ymm v) {
    if (addr & 31ULL) x64_trap(st, "unaligned vmovntps");
    x64v_store_f32x8(st, addr, v);
}

X64_INLINE void x64ie_pause(void) {
    __asm__ volatile("yield");
}
"""


def _is_32bit_gpr(name: str) -> bool:
    return name in {
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d", "eip",
    }


def _check_mem_syntax(insn, mem_op) -> Optional[Tuple[str, str]]:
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


def _wr(insn, reg_id, expr: str, fn_name: str) -> str:
    base, bits, high = pilot._reg_info(insn, reg_id, fn_name)
    return pilot._write_reg(base, bits, high, expr)


def _signed_expr(insn, op, bits: int, fn_name: str) -> str:
    raw = pilot._read_op(insn, op, fn_name)
    if bits == 16:
        return f"(int64_t)(int16_t)(uint16_t)({raw})"
    if bits == 32:
        return f"(int64_t)(int32_t)(uint32_t)({raw})"
    return f"(int64_t)(uint64_t)({raw})"


def _lift_isa_extra(insn, fn_name: str) -> List[str]:
    m = insn.mnemonic
    ops = insn.operands

    if m == "pause":
        if not _ALLOW_PAUSE or insn.bytes != b"\xf3\x90" or len(ops) != 0:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "unsupported pause form")
        return ["x64ie_pause();"]

    if m == "lzcnt":
        if len(ops) != 2 or ops[0].type != cs.X86_OP_REG or ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_MEM):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad lzcnt operands")
        bits = ops[0].size * 8
        if bits not in (16, 32, 64) or ops[1].size != ops[0].size:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad lzcnt width")
        src = pilot._read_op(insn, ops[1], fn_name)
        return [_wr(insn, ops[0].reg, f"x64ie_lzcnt(st, {src}, {bits})", fn_name)]

    if m == "blsi":
        if not insn.bytes or insn.bytes[0] not in (0xC4, 0xC5):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "blsi requires VEX encoding")
        if len(ops) != 2 or ops[0].type != cs.X86_OP_REG or ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_MEM):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad blsi operands")
        bits = ops[0].size * 8
        if bits not in (32, 64) or ops[1].size != ops[0].size:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad blsi width")
        src = pilot._read_op(insn, ops[1], fn_name)
        return [_wr(insn, ops[0].reg, f"x64ie_blsi(st, {src}, {bits})", fn_name)]

    if m == "shld":
        if len(ops) != 3 or ops[0].type not in (cs.X86_OP_REG, cs.X86_OP_MEM) or ops[1].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad shld operands")
        bits = ops[0].size * 8
        if bits not in (16, 32, 64) or ops[1].size != ops[0].size:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad shld width")
        if ops[2].type == cs.X86_OP_IMM:
            cnt_expr = f"{ops[2].imm & 0xFF}ULL"
        elif ops[2].type == cs.X86_OP_REG and insn.reg_name(ops[2].reg) == "cl":
            cnt_expr = "(st->rcx & 0xFFULL)"
        else:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad shld count operand")
        src_expr = pilot._read_op(insn, ops[1], fn_name)
        if ops[0].type == cs.X86_OP_REG:
            dst_expr = pilot._read_op(insn, ops[0], fn_name)
            val = f"x64ie_shld(st, {dst_expr}, {src_expr}, {cnt_expr}, {bits})"
            if bits == 32:
                # Per x86-64: shld r32 with count==0 leaves upper 32 bits unchanged; handle cleanly.
                return [
                    f"{{ uint64_t _sh_c = {cnt_expr} & 31ULL;",
                    f"  if (_sh_c) {{ {_wr(insn, ops[0].reg, f'x64ie_shld(st, {dst_expr}, {src_expr}, _sh_c, 32)', fn_name)} }} }}",
                ]
            return [_wr(insn, ops[0].reg, val, fn_name)]
        addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
        w = ops[0].size
        return [
            f"{{ uint64_t _sh_a = {addr}; uint64_t _sh_c = {cnt_expr} & {63 if bits == 64 else 31}ULL;",
            f"  if (_sh_c) {{ uint64_t _sh_d = x64_load_n(st, _sh_a, {w});",
            f"    x64_store_n(st, _sh_a, x64ie_shld(st, _sh_d, {src_expr}, _sh_c, {bits}), {w}); }} }}",
        ]

    if m == "btc":
        if len(ops) != 2 or ops[0].type not in (cs.X86_OP_REG, cs.X86_OP_MEM) or ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_IMM):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad btc operands")
        bits = ops[0].size * 8
        if bits not in (16, 32, 64):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad btc width")
        if ops[0].type == cs.X86_OP_REG:
            dst_expr = pilot._read_op(insn, ops[0], fn_name)
            idx_expr = f"{ops[1].imm & 0xFF}ULL" if ops[1].type == cs.X86_OP_IMM else pilot._read_op(insn, ops[1], fn_name)
            return [_wr(insn, ops[0].reg, f"x64ie_btc_val(st, {dst_expr}, {idx_expr}, {bits})", fn_name)]
        addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
        if ops[1].type == cs.X86_OP_IMM:
            return [f"x64ie_btc_mem_imm(st, {addr}, {ops[1].imm & 0xFF}ULL, {bits});"]
        sbit = _signed_expr(insn, ops[1], bits, fn_name)
        return [f"x64ie_btc_mem_reg(st, {addr}, {sbit}, {bits});"]

    if m == "lock btr":
        if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_IMM):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad lock btr operands")
        bits = ops[0].size * 8
        if bits not in (16, 32, 64):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad lock btr width")
        addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
        if ops[1].type == cs.X86_OP_IMM:
            return [f"x64ie_lock_btr_imm(st, {addr}, {ops[1].imm & 0xFF}ULL, {bits});"]
        sbit = _signed_expr(insn, ops[1], bits, fn_name)
        return [f"x64ie_lock_btr_reg(st, {addr}, {sbit}, {bits});"]

    if m == "vmovntps":
        if not insn.bytes or insn.bytes[0] not in (0xC4, 0xC5):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "vmovntps requires pure VEX encoding")
        if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad vmovntps operands")
        rname = insn.reg_name(ops[1].reg)
        if rname.startswith("xmm") and ops[0].size == 16 and ops[1].size == 16:
            idx = int(rname[3:])
            addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
            return [f"x64ie_vmovntps128(st, {addr}, st->ymm[{idx}].lo);"]
        if rname.startswith("ymm") and ops[0].size == 32 and ops[1].size == 32:
            idx = int(rname[3:])
            addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
            return [f"x64ie_vmovntps256(st, {addr}, st->ymm[{idx}]);"]
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "bad vmovntps register/width")

    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "unhandled isa-extra mnemonic")


def _install():
    orig_parent = av.Analyzer
    orig_lift_one = pilot._lift_single_instruction
    orig_flag_step = linked._flag_step
    orig_gpr_writes = dp._Prover.gpr_writes

    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | NEW_MNEMONICS

    def lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used):
        if insn.mnemonic in NEW_MNEMONICS:
            return _lift_isa_extra(insn, fn_name)
        return orig_lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used)

    pilot._lift_single_instruction = lift_one

    def flag_step(insn, undef, kind):
        m = insn.mnemonic
        if m == "pause" or m == "vmovntps":
            return undef, kind
        if m == "lzcnt":
            return linked.OF | linked.SF | linked.AF | linked.PF, None
        if m == "blsi":
            return linked.AF | linked.PF, None
        if m == "shld":
            if len(insn.operands) == 3 and insn.operands[2].type == cs.X86_OP_IMM and (insn.operands[2].imm & (63 if insn.operands[0].size == 8 else 31)) == 0:
                return undef, kind
            if len(insn.operands) == 3 and insn.operands[2].type == cs.X86_OP_IMM and (insn.operands[2].imm & (63 if insn.operands[0].size == 8 else 31)) == 1:
                return linked.AF, None
            return linked.OF | linked.AF, None
        if m in ("btc", "lock btr"):
            return linked.OF | linked.SF | linked.AF | linked.PF, None
        return orig_flag_step(insn, undef, kind)

    linked._flag_step = flag_step

    def gpr_writes(self, insn):
        m = insn.mnemonic
        if m in ("pause", "vmovntps", "lock btr"):
            return set()
        if m in ("lzcnt", "blsi", "shld", "btc"):
            if insn.operands and insn.operands[0].type == cs.X86_OP_REG:
                return {pilot._reg_info(insn, insn.operands[0].reg, "")[0]}
            return set()
        return orig_gpr_writes(self, insn)

    dp._Prover.gpr_writes = gpr_writes

    class IsaExtraAnalyzer(orig_parent):
        """Strict validation for NEW_MNEMONICS on top of address-values v1.1."""

        def _check_operands(self, fn, rva: int, insn) -> None:
            m = insn.mnemonic
            if m not in NEW_MNEMONICS:
                super()._check_operands(fn, rva, insn)
                return

            img = self.image

            def bad(code: str, detail: str) -> None:
                fn.issues.append(Issue(code, rva, f"{m} {insn.op_str}: {detail}"))

            if m == "pause":
                if not _ALLOW_PAUSE:
                    bad("unsupported", "pause disabled")
                elif insn.bytes != b"\xf3\x90" or len(insn.operands) != 0:
                    bad("unsupported", "expected canonical F3 90 pause")
                return

            if img.has_base_reloc(rva, rva + insn.size):
                bad("absolute_address", "instruction holds a load-address-dependent value")
                return

            ops = insn.operands
            mem_op = None
            is_store = False

            if m == "lzcnt":
                if insn.prefix[0] in (0xF0, 0xF2) or len(ops) != 2:
                    bad("unsupported", "invalid lzcnt prefix/arity")
                    return
                if ops[0].type != cs.X86_OP_REG or ops[0].size not in (2, 4, 8) or ops[1].size != ops[0].size:
                    bad("unsupported", "invalid lzcnt width/operands")
                    return
                if ops[1].type == cs.X86_OP_MEM:
                    mem_op = ops[1]
                elif ops[1].type != cs.X86_OP_REG:
                    bad("unsupported", "invalid lzcnt source")
                    return
            elif m == "blsi":
                if not insn.bytes or insn.bytes[0] not in (0xC4, 0xC5) or len(ops) != 2:
                    bad("unsupported", "blsi requires VEX encoding and 2 operands")
                    return
                if ops[0].type != cs.X86_OP_REG or ops[0].size not in (4, 8) or ops[1].size != ops[0].size:
                    bad("unsupported", "invalid blsi width/operands")
                    return
                if ops[1].type == cs.X86_OP_MEM:
                    mem_op = ops[1]
                elif ops[1].type != cs.X86_OP_REG:
                    bad("unsupported", "invalid blsi source")
                    return
            elif m == "shld":
                if insn.prefix[0] in (0xF0, 0xF2, 0xF3) or len(ops) != 3:
                    bad("unsupported", "invalid shld prefix/arity")
                    return
                if ops[0].size not in (2, 4, 8) or ops[1].type != cs.X86_OP_REG or ops[1].size != ops[0].size:
                    bad("unsupported", "invalid shld width/operands")
                    return
                if ops[2].type == cs.X86_OP_IMM:
                    if ops[0].size == 2 and (ops[2].imm & 31) > 16:
                        bad("unsupported", "undefined 16-bit shld count > 16")
                        return
                elif not (ops[2].type == cs.X86_OP_REG and insn.reg_name(ops[2].reg) == "cl"):
                    bad("unsupported", "invalid shld count operand")
                    return
                if ops[0].type == cs.X86_OP_MEM:
                    mem_op = ops[0]
                    is_store = True
                elif ops[0].type != cs.X86_OP_REG:
                    bad("unsupported", "invalid shld dest")
                    return
            elif m == "btc":
                if insn.prefix[0] in (0xF0, 0xF2, 0xF3) or len(ops) != 2:
                    bad("unsupported", "invalid btc prefix/arity")
                    return
                if ops[0].size not in (2, 4, 8):
                    bad("unsupported", "invalid btc width")
                    return
                if ops[1].type == cs.X86_OP_REG and ops[1].size != ops[0].size:
                    bad("unsupported", "mismatched btc register widths")
                    return
                if ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_IMM):
                    bad("unsupported", "invalid btc bit index")
                    return
                if ops[0].type == cs.X86_OP_MEM:
                    mem_op = ops[0]
                    is_store = True
                elif ops[0].type != cs.X86_OP_REG:
                    bad("unsupported", "invalid btc dest")
                    return
            elif m == "lock btr":
                if insn.prefix[0] != 0xF0 or len(ops) != 2:
                    bad("unsupported", "lock btr requires lock prefix and 2 operands")
                    return
                if ops[0].type != cs.X86_OP_MEM or ops[0].size not in (2, 4, 8):
                    bad("unsupported", "lock btr requires 16/32/64-bit memory destination")
                    return
                if ops[1].type == cs.X86_OP_REG and ops[1].size != ops[0].size:
                    bad("unsupported", "mismatched lock btr register widths")
                    return
                if ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_IMM):
                    bad("unsupported", "invalid lock btr bit index")
                    return
                mem_op = ops[0]
                is_store = True
            elif m == "vmovntps":
                if not insn.bytes or insn.bytes[0] not in (0xC4, 0xC5) or insn.prefix[0] in (0xF0, 0xF2, 0xF3):
                    bad("unsupported", "vmovntps requires pure VEX encoding")
                    return
                if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type != cs.X86_OP_REG:
                    bad("unsupported", "vmovntps requires (mem, xmm/ymm)")
                    return
                rname = insn.reg_name(ops[1].reg)
                ok128 = rname.startswith("xmm") and ops[0].size == 16 and ops[1].size == 16
                ok256 = rname.startswith("ymm") and ops[0].size == 32 and ops[1].size == 32
                if not (ok128 or ok256):
                    bad("unsupported", "invalid vmovntps register/width")
                    return
                mem_op = ops[0]
                is_store = True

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
                            bad("data_write", "write to read-only data")
                            return
                        if m in ("lock btr", "vmovntps") and (target % mem_op.size != 0):
                            bad("misaligned_data", "unaligned RIP-relative target")
                            return
                    fn.data.add(target)

    linked._RUNTIME_TAIL = linked._RUNTIME_TAIL + "\n" + _ISA_EXTRA_RUNTIME
    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = pr.Analyzer = dp.Analyzer = at.Analyzer = ve.Analyzer = av.Analyzer = IsaExtraAnalyzer
    return IsaExtraAnalyzer


Analyzer = _install()


def _check_helpers(res: Result) -> None:
    called = set(re.findall(r"\b(x64ie_\w+)\(", res.c_source))
    defined = set(re.findall(r"X64_INLINE\s+[\w\s\*]+?\s+(x64ie_\w+)\s*\(", res.c_source))
    missing = called - defined
    if missing:
        raise RuntimeError(f"undefined isa-extra helpers: {sorted(missing)}")


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return av.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return av.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return av.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return av.opportunities(source, ranges, strict=strict)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None,
              ranges: Sequence[Tuple[int, int]] = (), prefix: str = "ie_",
              header_name: str = "isa_extra.h", optimize: bool = True) -> Result:
    res = av.translate(source, exports=exports, ranges=ranges, prefix=prefix,
                       header_name=header_name, optimize=optimize)
    _check_helpers(res)
    return res
