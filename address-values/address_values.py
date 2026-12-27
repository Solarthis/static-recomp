#!/usr/bin/env python3
"""Conservative proven use-site allowance for opaque code-label values (`code_address`),
layered read-only on top of static-recomp/vector-extra/vector_extra.py.

Compatible with modules.Program, imports.Program, dispatch/scanner APIs, and
cb.CombinedAnalyzer subclassing. Lives solely in static-recomp/address-values/.

Hardened CFG proof (_prove_code_values):
  - Tracks exact fallthrough (rva + insn.size), NOT next sorted instruction.
  - Handles proven switch successors (fn.switches) and proven external tail exits;
    fails closed on any incomplete control flow or unproven indirect jump.
  - Starts strictly at fn.rva and tracks `visited`: unreachable candidates are
    NEVER returned as proven.
  - Queries Capstone `insn.regs_access()` (failing closed on error) unioned with
    explicit operands and a defense-in-depth implicit-GPR table (mul/imul/div/idiv,
    cmpxchg/xadd, cqo/cdq/cbw, string ops, cl shifts, rdtsc/cpuid/xlat).
  - Never treats partial-width non-candidate `lea` (<4B), `pop` (<8B), or `mov` (<4B)
    as full register kills.
  - Allows compiler-emitted `setcc r8b; movzx r32/r64, r8b` (same base GPR,
    exact fallthrough, no incoming branch at movzx) while refusing standalone
    partial `setcc` overwrites of a tainted GPR.
  - Win64 ABI exits: at `ret`, `rax` and all nonvolatile GPRs must be CLEAN
    (volatile scratch regs are dead); at `call`, external tail `jmp`, and
    conditional external `jcc`, ALL 16 GPRs must be CLEAN.
  - Never widens callable entries (`fn.function_addresses` is untouched).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.1"
_VECTOR_EXTRA_VERSIONS = {"1.0"}

_CLEAN = 0
_CODE = 1
_MAYBE = 2

_BASE_GPRS: Tuple[str, ...] = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)
_RET_LIVE_OUT: frozenset[str] = frozenset({
    "rax", "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15",
})

# Defense-in-depth implicit GPR usage for instructions with fixed architectural regs.
_IMPLICIT_GPRS: Dict[str, frozenset[str]] = {
    "mul": frozenset({"rax", "rdx"}),
    "div": frozenset({"rax", "rdx"}),
    "idiv": frozenset({"rax", "rdx"}),
    "cbw": frozenset({"rax"}),
    "cwde": frozenset({"rax"}),
    "cdqe": frozenset({"rax"}),
    "cwd": frozenset({"rax", "rdx"}),
    "cdq": frozenset({"rax", "rdx"}),
    "cqo": frozenset({"rax", "rdx"}),
    "cmpxchg": frozenset({"rax"}),
    "lock cmpxchg": frozenset({"rax"}),
    "cmpxchg8b": frozenset({"rax", "rbx", "rcx", "rdx"}),
    "lock cmpxchg8b": frozenset({"rax", "rbx", "rcx", "rdx"}),
    "cmpxchg16b": frozenset({"rax", "rbx", "rcx", "rdx"}),
    "lock cmpxchg16b": frozenset({"rax", "rbx", "rcx", "rdx"}),
    "cpuid": frozenset({"rax", "rbx", "rcx", "rdx"}),
    "rdtsc": frozenset({"rax", "rdx"}),
    "rdtscp": frozenset({"rax", "rcx", "rdx"}),
    "xlat": frozenset({"rax", "rbx"}),
    "xlatb": frozenset({"rax", "rbx"}),
}


def _join(a: int, b: int) -> int:
    return a if a == b else _MAYBE


def _private_vector_extra():
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_addrvals_vector_extra", HERE.parent / "vector-extra" / "vector_extra.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _VECTOR_EXTRA_VERSIONS:
        raise RuntimeError(f"vector-extra API {mod.API_VERSION} not reviewed for address-values/")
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
set_estimates = ve.set_estimates
entry_point = ve.entry_point
Source = ve.Source
Rules = ve.Rules


def _reg_base(insn, reg_id: int) -> Optional[Tuple[str, int]]:
    try:
        base, bits, _ = pilot._reg_info(insn, reg_id, "")
        if base in _BASE_GPRS:
            return base, bits
    except Exception:
        return None
    return None


def _all_gpr_access(insn) -> Optional[Set[str]]:
    """Return set of all base GPRs read or written (explicit + implicit).

    Returns None if Capstone regs_access() fails (caller must fail closed).
    """
    out: Set[str] = set()
    try:
        r_read, r_write = insn.regs_access()
    except Exception:
        return None
    for rid in (*r_read, *r_write):
        rb = _reg_base(insn, rid)
        if rb is not None:
            out.add(rb[0])
    for op in insn.operands:
        if op.type == cs.X86_OP_REG:
            rb = _reg_base(insn, op.reg)
            if rb is not None:
                out.add(rb[0])
        elif op.type == cs.X86_OP_MEM:
            if op.mem.base:
                rb = _reg_base(insn, op.mem.base)
                if rb is not None:
                    out.add(rb[0])
            if op.mem.index:
                ri = _reg_base(insn, op.mem.index)
                if ri is not None:
                    out.add(ri[0])
    m = insn.mnemonic
    if m in _IMPLICIT_GPRS:
        out |= _IMPLICIT_GPRS[m]
    if m == "imul" and len(insn.operands) == 1:
        out |= {"rax", "rdx"}
    if any(m.startswith(p) for p in ("movs", "stos", "scas", "lods", "cmps")) and m not in ("movsx", "movsxd"):
        out |= {"rax", "rcx", "rsi", "rdi"}
    return out


def _is_candidate_code_lea(img, rva: int, insn) -> Optional[int]:
    if insn.mnemonic != "lea" or len(insn.operands) != 2:
        return None
    dst, src = insn.operands
    if dst.type != cs.X86_OP_REG or dst.size != 8:
        return None
    if insn.reg_name(dst.reg) == "rsp":
        return None
    if src.type != cs.X86_OP_MEM:
        return None
    mem = src.mem
    if mem.segment or mem.index or not mem.base:
        return None
    if insn.reg_name(mem.base) != "rip":
        return None
    if insn.prefix[0] in (0xF0, 0xF2, 0xF3) or insn.prefix[3] == 0x67:
        return None
    if img.has_base_reloc(rva, rva + insn.size):
        return None
    target_rva = rva + insn.size + mem.disp
    sect = img.section_at(target_rva)
    if sect is None or not sect.is_code:
        return None
    if not (sect.rva <= target_rva < sect.rva + sect.vsize):
        return None
    return target_rva


def _is_cmov(m: str) -> bool:
    return m.startswith("cmov")


def _is_setcc(m: str) -> bool:
    return m.startswith("set")


def _is_jcc(m: str) -> bool:
    return m.startswith("j") and m != "jmp"


def _prove_code_values(img, fn, candidates: Dict[int, int]) -> Tuple[Set[int], Dict[int, str]]:
    """Conservative forward CFG fixed-point taint analysis starting at fn.rva."""
    if not candidates or not fn.insns:
        return set(), {r: "empty function instructions" for r in candidates}

    addr_set = set(fn.insns.keys())
    entry_rva = fn.rva
    if entry_rva not in addr_set:
        return set(), {r: f"entry 0x{entry_rva:x} not in function instructions" for r in candidates}

    switches = getattr(fn, "switches", {}) or {}
    pointer_tails = getattr(fn, "pointer_tails", {}) or {}
    tails_vals = set((getattr(fn, "tails", {}) or {}).values())
    for pt in pointer_tails.values():
        tails_vals |= set(getattr(pt, "targets", ()))

    # Build exact CFG successor map + track external exits + incoming branch targets.
    succs: Dict[int, List[int]] = {}
    ext_exit_at: Set[int] = set()
    branch_targets: Set[int] = set()
    cfg_error: Optional[str] = None

    for a, insn in fn.insns.items():
        m = insn.mnemonic
        ops = insn.operands
        fall = a + insn.size
        out: List[int] = []

        if m == "ret" or m in ("ud2", "int3"):
            out = []
        elif m == "jmp":
            if len(ops) == 1 and ops[0].type == cs.X86_OP_IMM:
                t = ops[0].imm - img.image_base
                if t in addr_set:
                    out.append(t)
                    branch_targets.add(t)
                elif t in tails_vals:
                    ext_exit_at.add(a)
                else:
                    cfg_error = f"incomplete CFG: jmp at 0x{a:x} to 0x{t:x} not local or proven tail"
                    break
            elif a in switches:
                sw = switches[a]
                sw_targets = list(getattr(sw, "targets", ()))
                if not sw_targets:
                    cfg_error = f"incomplete CFG: empty switch target list at 0x{a:x}"
                    break
                for t in sw_targets:
                    if t in addr_set:
                        out.append(t)
                        branch_targets.add(t)
                    else:
                        ext_exit_at.add(a)
            elif a in pointer_tails:
                pt = pointer_tails[a]
                pt_targets = list(getattr(pt, "targets", ()))
                if not pt_targets:
                    cfg_error = f"incomplete CFG: empty pointer tail list at 0x{a:x}"
                    break
                for t in pt_targets:
                    if t in addr_set:
                        out.append(t)
                        branch_targets.add(t)
                    else:
                        ext_exit_at.add(a)
            else:
                cfg_error = f"incomplete CFG: unproven indirect jmp at 0x{a:x}"
                break
        elif _is_jcc(m):
            if fall not in addr_set:
                cfg_error = f"incomplete CFG: jcc fallthrough 0x{fall:x} from 0x{a:x} outside function"
                break
            out.append(fall)
            if len(ops) == 1 and ops[0].type == cs.X86_OP_IMM:
                t = ops[0].imm - img.image_base
                if t in addr_set:
                    out.append(t)
                    branch_targets.add(t)
                else:
                    # Conditional external exit (tail branch): requires ALL 16 GPRs CLEAN!
                    ext_exit_at.add(a)
            else:
                cfg_error = f"incomplete CFG: non-immediate jcc at 0x{a:x}"
                break
        else:
            if fall not in addr_set:
                cfg_error = f"incomplete CFG: fallthrough 0x{fall:x} from 0x{a:x} outside function"
                break
            out.append(fall)
        succs[a] = out

    if cfg_error is not None:
        return set(), {r: cfg_error for r in candidates}

    # Helper: match compiler `setcc r8b; movzx r32/r64, r8b` (same base GPR, unbranched fallthrough).
    def is_full_setcc_movzx(rva: int, insn) -> Optional[str]:
        if len(insn.operands) != 1 or insn.operands[0].type != cs.X86_OP_REG:
            return None
        r0 = _reg_base(insn, insn.operands[0].reg)
        if not r0 or r0[1] != 8:
            return None
        # Only low byte (al/bl/cl/dl/sil/dil/bpl/r8b..r15b) — reject ah/bh/ch/dh!
        rname = insn.reg_name(insn.operands[0].reg)
        if rname in ("ah", "bh", "ch", "dh"):
            return None
        nxt_rva = rva + insn.size
        if nxt_rva in branch_targets or nxt_rva not in fn.insns:
            return None
        ninsn = fn.insns[nxt_rva]
        if ninsn.mnemonic != "movzx" or len(ninsn.operands) != 2:
            return None
        d, s = ninsn.operands
        if d.type != cs.X86_OP_REG or d.size not in (4, 8):
            return None
        if s.type != cs.X86_OP_REG or s.size != 1:
            return None
        dr = _reg_base(ninsn, d.reg)
        sr = _reg_base(ninsn, s.reg)
        if dr and sr and dr[0] == r0[0] and sr[0] == r0[0] and ninsn.reg_name(s.reg) == rname:
            return r0[0]
        return None

    in_states: Dict[int, Dict[str, int]] = {entry_rva: {g: _CLEAN for g in _BASE_GPRS}}
    worklist = [entry_rva]
    visited: Set[int] = set()
    skip_movzx_at: Set[int] = set()
    proven_ok = True
    fail_detail = ""

    def bad(detail: str) -> None:
        nonlocal proven_ok, fail_detail
        if proven_ok:
            proven_ok = False
            fail_detail = detail

    def step(rva: int, insn, st: Dict[str, int]) -> Dict[str, int]:
        nxt = dict(st)
        m = insn.mnemonic
        ops = insn.operands

        # 0. External exit guard (conditional external jcc or tail jmp / switch exit)
        if rva in ext_exit_at:
            live_bad = sorted(g for g, v in st.items() if v != _CLEAN)
            if live_bad:
                bad(f"0x{rva:x} {m}: code value live in {live_bad} at external exit")
                return nxt

        # 1. Any memory operand using a tainted base or index register is forbidden!
        for op in ops:
            if op.type == cs.X86_OP_MEM:
                if op.mem.base:
                    rb = _reg_base(insn, op.mem.base)
                    if rb and st.get(rb[0], _CLEAN) != _CLEAN:
                        bad(f"0x{rva:x} {m}: dereferences/indexes code value in {rb[0]}")
                        return nxt
                if op.mem.index:
                    ri = _reg_base(insn, op.mem.index)
                    if ri and st.get(ri[0], _CLEAN) != _CLEAN:
                        bad(f"0x{rva:x} {m}: indexes memory with code value in {ri[0]}")
                        return nxt

        # 2. Control transfer exits
        if m == "ret":
            live_bad = sorted(g for g, v in st.items() if v != _CLEAN and g in _RET_LIVE_OUT)
            if live_bad:
                bad(f"0x{rva:x} ret: code value live in {live_bad} at ret")
            return nxt
        if m == "call":
            live_bad = sorted(g for g, v in st.items() if v != _CLEAN)
            if live_bad:
                bad(f"0x{rva:x} call: code value live in {live_bad} at call")
            return nxt
        if m == "jmp":
            return nxt

        # 3. Candidate code-address lea
        if rva in candidates:
            dst_base = _reg_base(insn, ops[0].reg)[0]
            nxt[dst_base] = _CODE
            return nxt

        # 4. NOPs, fences, local conditional branches
        if linked._is_nop(insn) or _is_jcc(m) or m in ("mfence", "sfence", "lfence"):
            return nxt

        # 5. Verified `movzx r32/r64, r8` immediately completing a `setcc` pair
        if rva in skip_movzx_at:
            dst_base = _reg_base(insn, ops[0].reg)[0]
            nxt[dst_base] = _CLEAN
            return nxt

        # 6. Equality / ordering comparison: cmp / test
        if m in ("cmp", "test") and len(ops) == 2:
            op0, op1 = ops
            r0 = _reg_base(insn, op0.reg) if op0.type == cs.X86_OP_REG else None
            r1 = _reg_base(insn, op1.reg) if op1.type == cs.X86_OP_REG else None
            v0 = st.get(r0[0], _CLEAN) if r0 else _CLEAN
            v1 = st.get(r1[0], _CLEAN) if r1 else _CLEAN
            if v0 != _CLEAN or v1 != _CLEAN:
                if (r0 and v0 != _CLEAN and op0.size != 8) or (r1 and v1 != _CLEAN and op1.size != 8):
                    bad(f"0x{rva:x} {m}: partial-width comparison of code value")
                    return nxt
                if op0.type == cs.X86_OP_MEM or op1.type == cs.X86_OP_MEM:
                    bad(f"0x{rva:x} {m}: memory comparison against code value")
                    return nxt
                if (op0.type == cs.X86_OP_IMM and op0.imm != 0) or (op1.type == cs.X86_OP_IMM and op1.imm != 0):
                    bad(f"0x{rva:x} {m}: comparison of code value against non-zero immediate")
                    return nxt
            return nxt

        # 7. Pointer difference: sub dst, src
        if m == "sub" and len(ops) == 2:
            op0, op1 = ops
            r0 = _reg_base(insn, op0.reg) if op0.type == cs.X86_OP_REG else None
            r1 = _reg_base(insn, op1.reg) if op1.type == cs.X86_OP_REG else None
            v0 = st.get(r0[0], _CLEAN) if r0 else _CLEAN
            v1 = st.get(r1[0], _CLEAN) if r1 else _CLEAN
            if v0 != _CLEAN or v1 != _CLEAN:
                if r0 and r1 and r0[0] == r1[0] and op0.size == 8 and op1.size == 8:
                    nxt[r0[0]] = _CLEAN
                    return nxt
                if r0 and r1 and op0.size == 8 and op1.size == 8 and v0 == _CODE and v1 == _CODE:
                    nxt[r0[0]] = _CLEAN
                    return nxt
                bad(f"0x{rva:x} sub: unsupported subtraction involving code value ({m} {insn.op_str})")
            return nxt

        # 8. Zero idiom: xor r, r
        if m == "xor" and len(ops) == 2:
            op0, op1 = ops
            r0 = _reg_base(insn, op0.reg) if op0.type == cs.X86_OP_REG else None
            r1 = _reg_base(insn, op1.reg) if op1.type == cs.X86_OP_REG else None
            if r0 and r1 and r0[0] == r1[0] and op0.size in (4, 8):
                nxt[r0[0]] = _CLEAN
                return nxt
            if (r0 and st.get(r0[0], _CLEAN) != _CLEAN) or (r1 and st.get(r1[0], _CLEAN) != _CLEAN):
                bad(f"0x{rva:x} xor: non-zeroing xor on code value")
            return nxt

        # 9. Pure copy: mov dst, src
        if m == "mov" and len(ops) == 2:
            op0, op1 = ops
            r0 = _reg_base(insn, op0.reg) if op0.type == cs.X86_OP_REG else None
            r1 = _reg_base(insn, op1.reg) if op1.type == cs.X86_OP_REG else None
            v1 = st.get(r1[0], _CLEAN) if r1 else _CLEAN
            if op0.type == cs.X86_OP_MEM and v1 != _CLEAN:
                bad(f"0x{rva:x} mov: stores code value to memory (escape)")
                return nxt
            if r0:
                if v1 != _CLEAN:
                    if op0.size != 8 or op1.size != 8 or r0[0] == "rsp":
                        bad(f"0x{rva:x} mov: partial or rsp copy of code value")
                        return nxt
                    nxt[r0[0]] = v1
                else:
                    if st.get(r0[0], _CLEAN) != _CLEAN and op0.size < 4:
                        bad(f"0x{rva:x} mov: partial write into code value register {r0[0]}")
                        return nxt
                    nxt[r0[0]] = _CLEAN
            return nxt

        # 10. Conditional select: cmov* dst, src
        if _is_cmov(m) and len(ops) == 2:
            op0, op1 = ops
            r0 = _reg_base(insn, op0.reg) if op0.type == cs.X86_OP_REG else None
            r1 = _reg_base(insn, op1.reg) if op1.type == cs.X86_OP_REG else None
            v0 = st.get(r0[0], _CLEAN) if r0 else _CLEAN
            v1 = st.get(r1[0], _CLEAN) if r1 else _CLEAN
            if v0 != _CLEAN or v1 != _CLEAN:
                if not r0 or op0.size != 8 or (op1.type == cs.X86_OP_REG and op1.size != 8) or r0[0] == "rsp":
                    bad(f"0x{rva:x} {m}: partial/unsupported cmov involving code value")
                    return nxt
                nxt[r0[0]] = _join(v0, v1)
            return nxt

        # 11. Non-candidate lea: only kill taint on full >= 32-bit GPR overwrite!
        if m == "lea" and len(ops) == 2 and ops[0].type == cs.X86_OP_REG:
            r0 = _reg_base(insn, ops[0].reg)
            if r0:
                if ops[0].size < 4:
                    if st.get(r0[0], _CLEAN) != _CLEAN:
                        bad(f"0x{rva:x} lea: partial-width write into code value register {r0[0]}")
                    return nxt
                nxt[r0[0]] = _CLEAN
            return nxt

        # 12. setcc: allow tainted target ONLY when immediately completed by `movzx r32/64, r8`
        if _is_setcc(m) and len(ops) == 1 and ops[0].type == cs.X86_OP_REG:
            r0 = _reg_base(insn, ops[0].reg)
            if r0 and st.get(r0[0], _CLEAN) != _CLEAN:
                paired = is_full_setcc_movzx(rva, insn)
                if paired is not None:
                    skip_movzx_at.add(rva + insn.size)
                    return nxt
                bad(f"0x{rva:x} {m}: partial write into code value register {r0[0]}")
            return nxt

        # 13. push/pop (pop ONLY kills taint on full 64-bit destination!)
        if m == "push" and len(ops) == 1 and ops[0].type == cs.X86_OP_REG:
            r0 = _reg_base(insn, ops[0].reg)
            if r0 and st.get(r0[0], _CLEAN) != _CLEAN:
                bad(f"0x{rva:x} push: escapes code value onto stack")
            return nxt
        if m == "pop" and len(ops) == 1 and ops[0].type == cs.X86_OP_REG:
            r0 = _reg_base(insn, ops[0].reg)
            if r0:
                if ops[0].size != 8:
                    if st.get(r0[0], _CLEAN) != _CLEAN:
                        bad(f"0x{rva:x} pop: partial-width pop into code value register {r0[0]}")
                    return nxt
                nxt[r0[0]] = _CLEAN
            return nxt

        # 14. Strict catch-all: ALL explicit + implicit GPR reads/writes via regs_access()!
        accessed = _all_gpr_access(insn)
        if accessed is None:
            bad(f"0x{rva:x} {m}: unable to determine implicit GPR effects (regs_access failed)")
            return nxt
        for g in sorted(accessed):
            if st.get(g, _CLEAN) != _CLEAN:
                bad(f"0x{rva:x} {m}: unproven explicit/implicit consumer of code value in {g}")
                return nxt
        return nxt

    iters = 0
    max_iters = max(256, len(addrs := list(fn.insns.keys())) * 16)
    while worklist and proven_ok:
        iters += 1
        if iters > max_iters:
            bad("CFG dataflow iteration limit exceeded")
            break
        cur = worklist.pop(0)
        visited.add(cur)
        st = in_states[cur]
        out = step(cur, fn.insns[cur], st)
        if not proven_ok:
            break
        for s in succs[cur]:
            if s not in in_states:
                in_states[s] = dict(out)
                worklist.append(s)
            else:
                prev = in_states[s]
                merged = {g: _join(prev[g], out[g]) for g in _BASE_GPRS}
                if merged != prev:
                    in_states[s] = merged
                    worklist.append(s)

    if not proven_ok:
        return set(), {r: fail_detail for r in candidates}

    # Verify EVERY candidate was actually reached from fn.rva!
    unreachable = sorted(r for r in candidates if r not in visited)
    if unreachable:
        return set(), {r: f"candidate 0x{r:x} unreachable from entry 0x{entry_rva:x}" for r in candidates}

    return set(candidates.keys()), {}


def _install():
    orig_parent = ve.Analyzer

    class AddressValuesAnalyzer(orig_parent):
        """Extends vector_extra.Analyzer with hardened conservative code-label proof."""

        def _decode(self, fn) -> None:
            super()._decode(fn)
            candidates: Dict[int, int] = {}
            for i in fn.issues:
                if i.code != "code_address":
                    continue
                insn = fn.insns.get(i.rva)
                if insn is None:
                    continue
                target = _is_candidate_code_lea(self.image, i.rva, insn)
                if target is not None:
                    candidates[i.rva] = target
            if not candidates:
                return
            proven, reasons = _prove_code_values(self.image, fn, candidates)
            if proven:
                fn.issues[:] = [
                    i for i in fn.issues
                    if not (i.code == "code_address" and i.rva in proven)
                ]
            elif reasons:
                new_issues = []
                for i in fn.issues:
                    if i.code == "code_address" and i.rva in reasons:
                        new_issues.append(Issue("code_address", i.rva, f"{i.detail} [unproven use: {reasons[i.rva]}]"))
                    else:
                        new_issues.append(i)
                fn.issues[:] = new_issues

    class AddressValuesProbeAnalyzer(AddressValuesAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = pr.Analyzer = dp.Analyzer = at.Analyzer = ve.Analyzer = AddressValuesAnalyzer
    dp.ProbeAnalyzer = at.ProbeAnalyzer = ve.ProbeAnalyzer = AddressValuesProbeAnalyzer
    return AddressValuesAnalyzer, AddressValuesProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


def _augment_manifest(res: Result) -> Result:
    return Result(
        res.c_source,
        res.h_source,
        {
            **res.manifest,
            "translator": "address_values",
            "api_version": API_VERSION,
            "vector_extra_api_version": ve.API_VERSION,
            "atomics_api_version": at.API_VERSION,
            "code_value_proof": "cfg_fixed_point_exact_fallthrough_implicit_regs_no_escape",
        },
    )


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return ve.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return ve.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return ve.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return ve.opportunities(source, ranges, strict=strict)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None,
              ranges: Sequence[Tuple[int, int]] = (), prefix: str = "av_",
              header_name: str = "address_values.h", optimize: bool = True) -> Result:
    res = ve.translate(source, exports=exports, ranges=ranges, prefix=prefix,
                       header_name=header_name, optimize=optimize)
    return _augment_manifest(res)


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "av_",
                          header_name: str = "address_values.h", optimize: bool = True) -> Result:
    res = ve.translate_conditional(source, rules, exports=exports, ranges=ranges,
                                   prefix=prefix, header_name=header_name, optimize=optimize)
    return _augment_manifest(res)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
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
          exports: Optional[Sequence[str]] = None, prefix: str = "av_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize),
                  c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None,
                      prefix: str = "av_", flags: Sequence[str] = (), optimize: bool = True) -> Result:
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
