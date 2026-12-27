#!/usr/bin/env python3
"""Atomic memory instruction support (lock cmpxchg, lock inc/dec, xchg mem)
layered read-only on top of static-recomp/dispatch/dispatch.py.

Lives solely inside static-recomp/atomics/; zero sibling files are modified.
Uses real sequentially consistent C11/Clang atomic builtins (__ATOMIC_SEQ_CST)
on stable, naturally aligned storage (guest stack or sparse mutable .data/.bss
pages). Does NOT claim guest multithreading over copied IntegratedCall.buffer
scratch memory or un-synchronized host threads sharing one X64MutInstance.

Supported forms (strictly memory-operand only, widths 8/16/32/64):
  - lock cmpxchg r/m{8,16,32,64}, r{8,16,32,64}
      Exact CMP acc, old flags (all 6 defined); on mismatch writes old to
      al/ax/eax/rax (8/16 preserve upper bits, 32 zero-extends to 64).
  - lock inc r/m{8,16,32,64}
  - lock dec r/m{8,16,32,64}
      Preserves CF exactly; defines OF, SF, ZF, AF, PF per Intel SDM.
  - xchg r/m{8,16,32,64}, r{8,16,32,64}  (and lock xchg ...)
      Implicit LOCK# on x86; preserves ALL flags and any fused compare;
      8/16 preserve upper bits (incl. ah/bh/ch/dh), 32 zero-extends to 64.

Explicitly rejected:
  - cmpxchg without lock prefix (out of requested scope)
  - xchg reg, reg (register-only form out of requested scope)
  - lock on any other opcode (add/sub/xadd/bts/btr/btc/cmpxchg8b/16b/etc.)
  - rep/repne prefixes, segment overrides, 32-bit addr size, absolute addr
  - immutable .rdata targets (data_write), loader/DIR_BASERELOC slots
  - unaligned RIP-relative atomic targets (static misaligned_data) and
    unaligned computed atomic addresses (runtime trap)
  - out-of-bounds or unmapped addresses (runtime trap)

API (drop-in compatible with static-recomp/dispatch/dispatch.py):
    issues = check("x.dll", exports=["f"])
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])
    exe    = build("x.dll", ["harness.c"], "out/app")
    # Also preserves translate_conditional, check_conditional, build_conditional,
    # find_calls, opportunities, entry_point, set_estimates, cb.CombinedAnalyzer.
"""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.1"
_DISPATCH_VERSIONS = {"1.0"}

FENCE_MNEMONICS: frozenset[str] = frozenset({
    "mfence",
    "sfence",
    "lfence",
})

ATOMIC_MNEMONICS: frozenset[str] = frozenset({
    "lock cmpxchg",
    "lock inc",
    "lock dec",
    "lock xchg",
    "xchg",
    "lock xadd",
    "lock add",
    "lock or",
    "lock and",
}) | FENCE_MNEMONICS


def _private_dispatch():
    """Load a private dispatch instance (with its entire dependency stack)."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_atomics_dispatch", HERE.parent / "dispatch" / "dispatch.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _DISPATCH_VERSIONS:
        raise RuntimeError(f"dispatch API {mod.API_VERSION} has not been reviewed for atomics/")
    return mod


dp = _private_dispatch()
pr = dp.pr
ct = dp.ct
bo = dp.bo
cb = dp.cb
linked = dp.linked
pilot = dp.pilot
cs = dp.cs
integ = dp.integ
jump_tables = dp.jump_tables

PEImage, PEError = dp.PEImage, dp.PEError
Issue, RangeReport, LiftError, Result = dp.Issue, dp.RangeReport, dp.LiftError, dp.Result
BITOP_MNEMONICS = dp.BITOP_MNEMONICS
PRECISION_MNEMONICS = dp.PRECISION_MNEMONICS
ESTIMATE_MNEMONICS = dp.ESTIMATE_MNEMONICS
CFLAGS = list(dp.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = dp.SWITCH_ISSUE, dp.CALL_ISSUE, dp.RULE_ISSUE
JumpTable, PointerCall, find_switches = dp.JumpTable, dp.PointerCall, dp.find_switches
Unproven = dp.Unproven
set_estimates = dp.set_estimates
entry_point = dp.entry_point
Source = dp.Source
Rules = dp.Rules

_ATOMIC_RUNTIME = r"""
/* Sequentially consistent atomic memory helpers on stable, naturally aligned storage.
 * Note: guest stack (st->mem) and sparse mutable .data/.bss pages are stable host
 * allocations owned by one X64MutInstance (single-instance-per-thread; IntegratedCall.buffer
 * is copied scratch inside st->mem, NOT shared guest memory across host threads).
 */
X64_INLINE void *x64a_writable_ptr(X64State *st, uint64_t addr, uint64_t n) {
    if (n > 1ULL && (addr & (n - 1ULL)) != 0ULL) {
        x64_trap(st, "unaligned atomic access");
    }
    uint64_t o = addr - X64_STACK_BASE;
    if (o <= X64_STACK_SIZE - n) {
        return (void *)(st->mem + o);
    }
    X64MutInstance *inst = st->inst;
    if (inst == NULL || !inst->alive) {
        x64_trap(st, "instance is NULL or freed");
    }
    for (size_t i = 0; i < k_mut_slice_count; i++) {
        const X64Slice *s = &k_mut_slices[i];
        o = addr - s->va_start;
        if (n <= s->vsize && o <= s->vsize - n) {
            size_t p_idx = (size_t)(o / X64_MUT_PAGE_SIZE);
            size_t p_off = (size_t)(o % X64_MUT_PAGE_SIZE);
            /* Guard against slice-relative page transitions if s->va_start was carved unaligned. */
            if (p_off + n > X64_MUT_PAGE_SIZE) {
                x64_trap(st, "atomic access crosses sparse page boundary");
            }
            uint8_t *pg = x64_mut_ensure_page(inst, i, p_idx);
            void *ptr = (void *)(pg + p_off);
            if (n > 1ULL && (((uintptr_t)ptr) & (n - 1ULL)) != 0ULL) {
                x64_trap(st, "atomic host pointer alignment mismatch");
            }
            return ptr;
        }
    }
    for (size_t i = 0; i < k_ro_slice_count; i++) {
        const X64Slice *s = &k_ro_slices[i];
        o = addr - s->va_start;
        if (o < s->vsize) {
            x64_trap(st, "attempted atomic write to immutable read-only section");
        }
    }
    x64_trap(st, "atomic access outside guest stack and mutable data");
}

#define X64A_DEFINE(B, WRITE_ACC) \
X64_INLINE void x64a_lock_cmpxchg##B(X64State *st, uint64_t addr, uint64_t src_val) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    uint##B##_t acc = (uint##B##_t)st->rax; \
    uint##B##_t expected = acc; \
    int ok = __atomic_compare_exchange_n(p, &expected, (uint##B##_t)src_val, 0, \
                                         __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); \
    (void)x64_sub(st, (uint64_t)acc, (uint64_t)expected, B); \
    if (!ok) { WRITE_ACC; } \
} \
X64_INLINE void x64a_lock_inc##B(X64State *st, uint64_t addr) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    uint##B##_t old = __atomic_fetch_add(p, (uint##B##_t)1, __ATOMIC_SEQ_CST); \
    (void)x64_inc(st, (uint64_t)old, B); \
} \
X64_INLINE void x64a_lock_dec##B(X64State *st, uint64_t addr) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    uint##B##_t old = __atomic_fetch_sub(p, (uint##B##_t)1, __ATOMIC_SEQ_CST); \
    (void)x64_dec(st, (uint64_t)old, B); \
} \
X64_INLINE uint64_t x64a_xchg##B(X64State *st, uint64_t addr, uint64_t src_val) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    return (uint64_t)__atomic_exchange_n(p, (uint##B##_t)src_val, __ATOMIC_SEQ_CST); \
} \
X64_INLINE uint64_t x64a_lock_xadd##B(X64State *st, uint64_t addr, uint64_t src_val) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    uint##B##_t old = __atomic_fetch_add(p, (uint##B##_t)src_val, __ATOMIC_SEQ_CST); \
    (void)x64_add(st, (uint64_t)old, (uint64_t)(uint##B##_t)src_val, B); \
    return (uint64_t)old; \
} \
X64_INLINE void x64a_lock_add##B(X64State *st, uint64_t addr, uint64_t src_val) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    uint##B##_t old = __atomic_fetch_add(p, (uint##B##_t)src_val, __ATOMIC_SEQ_CST); \
    (void)x64_add(st, (uint64_t)old, (uint64_t)(uint##B##_t)src_val, B); \
} \
X64_INLINE void x64a_lock_or##B(X64State *st, uint64_t addr, uint64_t src_val) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    uint##B##_t old = __atomic_fetch_or(p, (uint##B##_t)src_val, __ATOMIC_SEQ_CST); \
    uint##B##_t res = (uint##B##_t)(old | (uint##B##_t)src_val); \
    (void)x64_logic(st, (uint64_t)res, B); \
} \
X64_INLINE void x64a_lock_and##B(X64State *st, uint64_t addr, uint64_t src_val) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, (uint64_t)(B / 8)); \
    uint##B##_t old = __atomic_fetch_and(p, (uint##B##_t)src_val, __ATOMIC_SEQ_CST); \
    uint##B##_t res = (uint##B##_t)(old & (uint##B##_t)src_val); \
    (void)x64_logic(st, (uint64_t)res, B); \
}

X64A_DEFINE(8,  st->rax = (st->rax & ~0xFFULL)   | (uint64_t)expected)
X64A_DEFINE(16, st->rax = (st->rax & ~0xFFFFULL) | (uint64_t)expected)
X64A_DEFINE(32, st->rax = (uint64_t)(uint32_t)expected)
X64A_DEFINE(64, st->rax = (uint64_t)expected)
"""


def _atomic_operand_bits(insn, op, fn_name: str) -> int:
    bits = op.size * 8
    if bits not in (8, 16, 32, 64):
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
            f"unsupported atomic operand width {bits}-bit",
        )
    return bits


def _atomic_gpr_write_base(insn) -> set:
    m = insn.mnemonic
    ops = insn.operands
    if m == "lock cmpxchg":
        return {"rax"}
    if m in ("xchg", "lock xchg"):
        for op in ops:
            if op.type == cs.X86_OP_REG:
                return {pilot._reg_info(insn, op.reg, "")[0]}
    if m == "lock xadd" and len(ops) == 2 and ops[1].type == cs.X86_OP_REG:
        return {pilot._reg_info(insn, ops[1].reg, "")[0]}
    return set()


def _lift_atomic_instruction(insn, fn_name: str) -> List[str]:
    m = insn.mnemonic
    ops = insn.operands
    if insn.prefix[0] in (0xF2, 0xF3):
        raise pilot.UnsupportedInstructionError(
            fn_name, insn.address, insn.bytes, m, insn.op_str,
            f"prefix 0x{insn.prefix[0]:02x} not supported on atomic instruction",
        )

    if m in FENCE_MNEMONICS:
        if ops:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, f"{m} takes no operands")
        if m == "mfence":
            return ["__atomic_thread_fence(__ATOMIC_SEQ_CST);"]
        if m == "sfence":
            return ["__atomic_thread_fence(__ATOMIC_RELEASE);"]
        return ["__atomic_thread_fence(__ATOMIC_ACQUIRE);"]

    if m == "lock xadd":
        if insn.prefix[0] != 0xF0:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "missing lock prefix")
        if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected mem, reg")
        bits = _atomic_operand_bits(insn, ops[0], fn_name)
        if ops[1].size * 8 != bits:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched operand widths")
        addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
        src = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        # Compute address and src into temporaries BEFORE writing old back (handles aliasing like lock xadd [rcx], ecx!).
        return [
            f"{{ uint64_t _xa_addr = {addr};",
            f"  uint64_t _xa_src = {src};",
            f"  uint64_t _xa_old = x64a_lock_xadd{bits}(st, _xa_addr, _xa_src);",
            f"  {pilot._write_op(insn, ops[1], '_xa_old', fn_name)} }}",
        ]

    if m in ("lock add", "lock or", "lock and"):
        if insn.prefix[0] != 0xF0:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "missing lock prefix")
        if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_IMM):
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected mem, reg/imm")
        bits = _atomic_operand_bits(insn, ops[0], fn_name)
        if ops[1].type == cs.X86_OP_REG and ops[1].size * 8 != bits:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched operand widths")
        addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
        src = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        op_name = m.split()[1]
        return [f"x64a_lock_{op_name}{bits}(st, {addr}, {src});"]

    if m == "lock cmpxchg":
        if insn.prefix[0] != 0xF0:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "missing lock prefix")
        if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type != cs.X86_OP_REG:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected mem, reg")
        bits = _atomic_operand_bits(insn, ops[0], fn_name)
        if ops[1].size * 8 != bits:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched operand widths")
        addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
        src = pilot._read_op(insn, ops[1], fn_name, bits=bits)
        return [f"x64a_lock_cmpxchg{bits}(st, {addr}, {src});"]

    if m in ("lock inc", "lock dec"):
        if insn.prefix[0] != 0xF0:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "missing lock prefix")
        if len(ops) != 1 or ops[0].type != cs.X86_OP_MEM:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected single memory operand")
        bits = _atomic_operand_bits(insn, ops[0], fn_name)
        addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
        op_name = "inc" if m == "lock inc" else "dec"
        return [f"x64a_lock_{op_name}{bits}(st, {addr});"]

    if m in ("xchg", "lock xchg"):
        if len(ops) != 2:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "expected 2 operands")
        op0, op1 = ops
        if op0.type == cs.X86_OP_MEM and op1.type == cs.X86_OP_REG:
            mem_op, reg_op = op0, op1
        elif op0.type == cs.X86_OP_REG and op1.type == cs.X86_OP_MEM:
            mem_op, reg_op = op1, op0
        else:
            raise pilot.UnsupportedInstructionError(
                fn_name, insn.address, insn.bytes, m, insn.op_str,
                "only memory-operand xchg forms (implicit LOCK#) are supported",
            )
        bits = _atomic_operand_bits(insn, mem_op, fn_name)
        if reg_op.size * 8 != bits:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "mismatched operand widths")
        addr = pilot._mem_addr_expr(insn, mem_op, fn_name)
        src = pilot._read_op(insn, reg_op, fn_name, bits=bits)
        # Preserve width & high-byte semantics via pilot._write_op!
        return [
            f"{{ uint64_t _xa_old = x64a_xchg{bits}(st, {addr}, {src});",
            f"  {pilot._write_op(insn, reg_op, '_xa_old', fn_name)} }}",
        ]

    raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, "atomic mnemonic not implemented")


def _install():
    orig_parent = dp.Analyzer
    orig_lift_one = pilot._lift_single_instruction
    orig_flag_step = linked._flag_step
    orig_gpr_writes = dp._Prover.gpr_writes

    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | ATOMIC_MNEMONICS

    def lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used):
        if insn.mnemonic in ATOMIC_MNEMONICS:
            return _lift_atomic_instruction(insn, fn_name)
        return orig_lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used)

    pilot._lift_single_instruction = lift_one

    CF, AF = linked.CF, linked.AF

    def flag_step(insn, undef, kind):
        m = insn.mnemonic
        if m in ("lock cmpxchg", "lock xadd", "lock add"):
            return 0, None  # defines all 6 flags (CMP acc, old / ADD old, src)
        if m in ("lock or", "lock and"):
            return AF, None  # defines CF=0, OF=0, ZF, SF, PF; AF is architecturally undefined
        if m in ("lock inc", "lock dec"):
            return undef & CF, None  # preserves CF; defines OF, SF, ZF, AF, PF
        if m in ("xchg", "lock xchg") or m in FENCE_MNEMONICS:
            return undef, kind  # preserves ALL flags and any pending fused compare
        return orig_flag_step(insn, undef, kind)

    linked._flag_step = flag_step

    def gpr_writes(self, insn):
        if insn.mnemonic in ATOMIC_MNEMONICS:
            return _atomic_gpr_write_base(insn)
        return orig_gpr_writes(self, insn)

    dp._Prover.gpr_writes = gpr_writes

    class AtomicAnalyzer(orig_parent):
        """Extends dispatch.Analyzer with strict validation for supported atomics."""

        def _check_operands(self, fn, rva: int, insn) -> None:
            m = insn.mnemonic
            if m not in ATOMIC_MNEMONICS:
                super()._check_operands(fn, rva, insn)
                return

            img = self.image

            def bad(code: str, detail: str) -> None:
                fn.issues.append(Issue(code, rva, f"{m} {insn.op_str}: {detail}"))

            if insn.prefix[0] in (0xF2, 0xF3):
                bad("unsupported", f"prefix 0x{insn.prefix[0]:02x} not supported on atomic instruction")
                return
            if m in FENCE_MNEMONICS:
                if insn.prefix[0] in (0xF0, 0xF2, 0xF3):
                    bad("unsupported", f"prefix 0x{insn.prefix[0]:02x} invalid on {m}")
                    return
                if insn.operands:
                    bad("unsupported", f"{m} takes no operands")
                return
            if m in ("lock cmpxchg", "lock inc", "lock dec", "lock xadd", "lock add", "lock or", "lock and") and insn.prefix[0] != 0xF0:
                bad("unsupported", "expected lock prefix")
                return
            if img.has_base_reloc(rva, rva + insn.size):
                bad("absolute_address", "instruction holds a load-address-dependent value")
                return

            ops = insn.operands
            if m in ("lock cmpxchg", "lock xadd"):
                if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type != cs.X86_OP_REG:
                    bad("unsupported", f"{m} requires mem, reg")
                    return
                mem_op, other = ops[0], ops[1]
                if mem_op.size not in (1, 2, 4, 8) or other.size != mem_op.size:
                    bad("unsupported", f"unsupported operand widths ({mem_op.size}B, {other.size}B)")
                    return
            elif m in ("lock add", "lock or", "lock and"):
                if len(ops) != 2 or ops[0].type != cs.X86_OP_MEM or ops[1].type not in (cs.X86_OP_REG, cs.X86_OP_IMM):
                    bad("unsupported", f"{m} requires mem, reg/imm")
                    return
                mem_op, other = ops[0], ops[1]
                if mem_op.size not in (1, 2, 4, 8):
                    bad("unsupported", f"unsupported operand width {mem_op.size}B")
                    return
                if other.type == cs.X86_OP_REG and other.size != mem_op.size:
                    bad("unsupported", f"unsupported operand widths ({mem_op.size}B, {other.size}B)")
                    return
            elif m in ("lock inc", "lock dec"):
                if len(ops) != 1 or ops[0].type != cs.X86_OP_MEM:
                    bad("unsupported", f"{m} requires a single memory operand")
                    return
                mem_op = ops[0]
                if mem_op.size not in (1, 2, 4, 8):
                    bad("unsupported", f"unsupported operand width {mem_op.size}B")
                    return
            else:  # xchg / lock xchg
                if len(ops) != 2:
                    bad("unsupported", "xchg requires 2 operands")
                    return
                if ops[0].type == cs.X86_OP_MEM and ops[1].type == cs.X86_OP_REG:
                    mem_op, other = ops[0], ops[1]
                elif ops[0].type == cs.X86_OP_REG and ops[1].type == cs.X86_OP_MEM:
                    mem_op, other = ops[1], ops[0]
                else:
                    bad("unsupported", "only memory-operand xchg forms (implicit LOCK#) are supported")
                    return
                if mem_op.size not in (1, 2, 4, 8) or other.size != mem_op.size:
                    bad("unsupported", f"unsupported operand widths ({mem_op.size}B, {other.size}B)")
                    return

            mem = mem_op.mem
            if insn.prefix[3] == 0x67:
                bad("unsupported", "32-bit address size")
                return
            if mem.segment:
                bad("unsupported", "segment override")
                return
            if not mem.base and not mem.index:
                bad("absolute_address", "absolute memory operand")
                return
            if mem.base and insn.reg_name(mem.base) == "rip":
                target = rva + insn.size + mem.disp
                why = self._data_problem(target, mem_op.size)
                if why:
                    bad(*why)
                    return
                sect = img.section_at(target)
                if sect is not None and sect.is_immutable:
                    bad("data_write", f"atomic write to read-only data at 0x{target:x}")
                    return
                if mem_op.size > 1 and (target % mem_op.size) != 0:
                    bad("misaligned_data", f"atomic target 0x{target:x} is not {mem_op.size}-byte aligned")
                    return
                fn.data.add(target)

    class AtomicProbeAnalyzer(AtomicAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    linked._RUNTIME_TAIL = linked._RUNTIME_TAIL + "\n" + _ATOMIC_RUNTIME
    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = pr.Analyzer = dp.Analyzer = AtomicAnalyzer
    dp.ProbeAnalyzer = AtomicProbeAnalyzer
    return AtomicAnalyzer, AtomicProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


def _check_atomic_helpers(res: Result) -> None:
    called = set(re.findall(r"\b(x64a_\w+)\(", res.c_source))
    defined = set(re.findall(r"X64_INLINE\s+[\w\s\*]+?\s+(x64a_\w+)\s*\(", res.c_source))
    defined |= {f"x64a_lock_cmpxchg{b}" for b in (8, 16, 32, 64)}
    defined |= {f"x64a_lock_xadd{b}" for b in (8, 16, 32, 64)}
    defined |= {f"x64a_lock_add{b}" for b in (8, 16, 32, 64)}
    defined |= {f"x64a_lock_or{b}" for b in (8, 16, 32, 64)}
    defined |= {f"x64a_lock_and{b}" for b in (8, 16, 32, 64)}
    defined |= {f"x64a_lock_inc{b}" for b in (8, 16, 32, 64)}
    defined |= {f"x64a_lock_dec{b}" for b in (8, 16, 32, 64)}
    defined |= {f"x64a_xchg{b}" for b in (8, 16, 32, 64)} | {"x64a_writable_ptr"}
    missing = called - defined
    if missing:
        raise RuntimeError(f"undefined atomic helpers: {sorted(missing)}")


def _augment_manifest(res: Result) -> Result:
    ops = res.manifest["opcode_counts"]
    atomic_count = sum(n for m, n in ops.items() if m in ATOMIC_MNEMONICS)
    fence_count = sum(n for m, n in ops.items() if m in FENCE_MNEMONICS)
    return Result(
        res.c_source,
        res.h_source,
        {
            **res.manifest,
            "translator": "atomics",
            "api_version": API_VERSION,
            "dispatch_api_version": dp.API_VERSION,
            "atomic_instructions": atomic_count,
            "fence_instructions": fence_count,
            "atomic_mnemonics_supported": sorted(ATOMIC_MNEMONICS),
            "atomic_memory_model": "seq_cst_single_instance_per_thread_stable_storage",
        },
    )


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return dp.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return dp.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return dp.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return dp.opportunities(source, ranges, strict=strict)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None,
              ranges: Sequence[Tuple[int, int]] = (), prefix: str = "at_",
              header_name: str = "atomics.h", optimize: bool = True) -> Result:
    res = dp.translate(source, exports=exports, ranges=ranges, prefix=prefix,
                       header_name=header_name, optimize=optimize)
    _check_atomic_helpers(res)
    return _augment_manifest(res)


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "at_",
                          header_name: str = "atomics.h", optimize: bool = True) -> Result:
    res = dp.translate_conditional(source, rules, exports=exports, ranges=ranges,
                                   prefix=prefix, header_name=header_name, optimize=optimize)
    _check_atomic_helpers(res)
    return _augment_manifest(res)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return dp.check_conditional(source, rules, exports=exports, ranges=ranges)


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(
        ["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
         *map(str, c_files), str(c_path), "-lm", "-o", str(out)],
        check=True,
    )
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "at_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize),
                  c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None,
                      prefix: str = "at_", flags: Sequence[str] = (), optimize: bool = True) -> Result:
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
