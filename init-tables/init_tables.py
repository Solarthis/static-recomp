#!/usr/bin/env python3
"""Strict static proof of bounded immutable init-function tables traversed by loops.

Composes read-only on top of a private copy of ../registry-v3/registry_v3.py (v1.0) WITHOUT
conditional rules. No sibling folder is modified.

What is proven for each indirect `call reg` / `call [mem]` inside a loop:
  1. The table base and loop bounds derive strictly from RIP-relative addresses or immediate
     constants inside ONE immutable PE section (sect.is_immutable, every slot within
     image.immutable_regions(sect)). Writable (.data/.bss) tables are refused.
  2. Every 8-byte slot in [table_start, table_end) is 8-byte aligned, with count in
     [1, MAX_TABLE_ENTRIES].
  3. Every non-zero slot has a single full 8-byte base relocation (_is_pointer_slot) and
     points to a known internal function entry (code section, in analyzer._entries()).
     Unrelocated non-zero values, data targets, mid-function targets, and unknown targets
     are refused.
  4. If ANY slot in the table is NULL (0, unrelocated), the call site MUST be dominated by
     an explicit null check (`test reg, reg; je/jne` or `cmp reg/mem, 0; je/jne`).
  5. Loop termination/bounds are proven by a sound abstract-interpretation post-fixpoint
     over the CFG (pointer cursor < / <= / != end with step +8, index < / <= / != N with
     step +1, byte-offset < / <= / != 8*N with step +8, and reverse loops with step -8/-1).
     Volatile GPRs are cleared on every call; non-volatile GPRs are preserved per Win64 ABI.
  6. All table slot RVAs are added to fn.data, and all unique non-null target RVAs are added
     to fn.pointer_calls[call_rva] = PointerCall(call_rva, "init_table", entries, targets)
     so Program.plan() proves and compiles every target and its transitive callees.

Nothing outside static-recomp/init-tables/ is modified.
"""

from __future__ import annotations

import bisect
import collections
import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import sys
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
API_VERSION = "1.0"
_RV3_VERSIONS = {"1.0"}

MAX_TABLE_ENTRIES = 1024
MAX_STEPS = 4096
M64 = (1 << 64) - 1

VOLATILE_GPRS: FrozenSet[str] = frozenset({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"})
ALL_GPRS: FrozenSet[str] = VOLATILE_GPRS | frozenset({"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"})

_REG_CANON: Dict[str, str] = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "rip": "rip",
    **{f"r{i}": f"r{i}" for i in range(8, 16)},
    **{f"r{i}d": f"r{i}" for i in range(8, 16)},
    **{f"r{i}w": f"r{i}" for i in range(8, 16)},
    **{f"r{i}b": f"r{i}" for i in range(8, 16)},
}


def _private_registry_v3():
    """Load a private copy of registry_v3 (and its stack), restoring sys.modules and sys.path."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_init_tables_rv3", ROOT / "registry-v3" / "registry_v3.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _RV3_VERSIONS:
        raise RuntimeError(f"registry-v3 API {mod.API_VERSION} has not been reviewed for init-tables/")
    return mod


v3 = _private_registry_v3()
rv2, fs, ut = v3.rv2, v3.fs, v3.ut
cs = rv2.cs if hasattr(rv2, "cs") else rv2.ct.cs
linked, pilot = v3.linked, v3.rv2.ct.pilot
PEImage, Issue, LiftError, Result = v3.PEImage, v3.Issue, v3.LiftError, v3.Result
PointerCall = rv2.ct.PointerCall if hasattr(rv2, "ct") else v3.PointerCall
Unproven = rv2.Unproven if hasattr(rv2, "Unproven") else Exception
LinkError = v3.LinkError
Options = v3.Options
INIT_TABLE_ISSUE = "unproven_init_table"


@dataclasses.dataclass(frozen=True)
class InitTableProof:
    call: int                     # RVA of indirect call instruction
    table_start: int              # RVA of first 8-byte slot (inclusive)
    table_end: int                # RVA past last 8-byte slot (exclusive)
    slot_count: int               # (table_end - table_start) // 8
    entries: Tuple[int, ...]      # every slot RVA in [table_start, table_end)
    null_slots: Tuple[int, ...]   # slot RVAs holding 0 (unrelocated)
    targets: Tuple[int, ...]      # unique sorted non-null internal function RVAs
    null_checked: bool            # True iff call is strictly guarded by non-null check
    bound_kind: str               # e.g. "pointer_lt", "pointer_ne", "index_lt", "byte_off_lt", "reverse_gt"
    section: str                  # immutable section name

    def to_dict(self) -> Dict[str, object]:
        return {
            "call": f"0x{self.call:x}",
            "table_start": f"0x{self.table_start:x}",
            "table_end": f"0x{self.table_end:x}",
            "slot_count": self.slot_count,
            "entries": [f"0x{e:x}" for e in self.entries],
            "null_slots": [f"0x{n:x}" for n in self.null_slots],
            "targets": [f"0x{t:x}" for t in self.targets],
            "null_checked": self.null_checked,
            "bound_kind": self.bound_kind,
            "section": self.section,
        }


# ---------------------------------------------------------------- table slot validation

def _slot_relocs(image, rva: int) -> List[int]:
    relocs = image.base_relocs
    return relocs[bisect.bisect_left(relocs, rva - 7):bisect.bisect_left(relocs, rva + 8)]


def _is_pointer_slot(image, rva: int) -> bool:
    """Exactly one base relocation touches [rva, rva+8), aligned at rva."""
    return _slot_relocs(image, rva) == [rva]


@dataclasses.dataclass(frozen=True)
class _ValidatedTable:
    start: int
    end: int
    section: str
    entries: Tuple[int, ...]
    null_slots: Tuple[int, ...]
    targets: Tuple[int, ...]


def _validate_table(image, start_rva: int, end_rva: int, known_entries: FrozenSet[int]) -> _ValidatedTable:
    """Strictly verify every 8-byte slot in [start_rva, end_rva). Raises Unproven on any defect."""
    if start_rva < 0 or end_rva <= start_rva:
        raise Unproven(f"invalid table range [0x{start_rva:x}, 0x{end_rva:x})")
    if start_rva % 8 or end_rva % 8:
        raise Unproven(f"table range [0x{start_rva:x}, 0x{end_rva:x}) is not 8-byte aligned")
    count = (end_rva - start_rva) // 8
    if count < 1 or count > MAX_TABLE_ENTRIES:
        raise Unproven(f"table slot count {count} out of allowed bounds [1, {MAX_TABLE_ENTRIES}]")

    sect = image.section_at(start_rva)
    if sect is None:
        raise Unproven(f"table at 0x{start_rva:x} is not inside a mapped section")
    if not sect.is_immutable:
        raise Unproven(f"table at 0x{start_rva:x} is in writable section {sect.name}")
    if end_rva > sect.end:
        raise Unproven(f"table [0x{start_rva:x}, 0x{end_rva:x}) crosses end of section {sect.name}")

    imm_regs = image.immutable_regions(sect)
    if not any(a <= start_rva and end_rva <= b for a, b in imm_regs):
        raise Unproven(f"table [0x{start_rva:x}, 0x{end_rva:x}) overlaps loader-patched or non-immutable region")

    base = image.image_base
    entries: List[int] = []
    null_slots: List[int] = []
    targets: Set[int] = set()

    for slot in range(start_rva, end_rva, 8):
        raw = image.read(slot, 8)
        val = int.from_bytes(raw, "little")
        entries.append(slot)
        if val == 0:
            if _slot_relocs(image, slot):
                raise Unproven(f"null table slot at 0x{slot:x} has an unexpected relocation")
            null_slots.append(slot)
            continue
        if not _is_pointer_slot(image, slot):
            raise Unproven(f"table entry at 0x{slot:x} (0x{val:x}) is not a relocated pointer")
        if val < base:
            raise Unproven(f"table entry at 0x{slot:x} (0x{val:x}) is below image base")
        tgt = val - base
        tsect = image.section_at(tgt)
        if tsect is None or not tsect.is_code:
            raise Unproven(f"table entry at 0x{slot:x} points to non-code address 0x{val:x}")
        if tgt not in known_entries:
            rf = image.runtime_function(tgt)
            if rf is not None and rf.begin != tgt:
                raise Unproven(f"table entry at 0x{slot:x} points mid-function at 0x{val:x}")
            raise Unproven(f"table entry at 0x{slot:x} targets unknown function entry 0x{val:x}")
        targets.add(tgt)

    if not targets:
        raise Unproven(f"table [0x{start_rva:x}, 0x{end_rva:x}) contains no non-null target entries")

    return _ValidatedTable(
        start=start_rva,
        end=end_rva,
        section=sect.name,
        entries=tuple(entries),
        null_slots=tuple(null_slots),
        targets=tuple(sorted(targets)),
    )


# ---------------------------------------------------------------- abstract domain

@dataclasses.dataclass(frozen=True)
class _Top:
    pass


@dataclasses.dataclass(frozen=True)
class _Const:
    val: int


@dataclasses.dataclass(frozen=True)
class _Ptr:
    """Pointer in [base + lo, base + hi] (byte offsets, inclusive, 8-byte aligned)."""
    base: int          # anchor RVA in an immutable section (or 0 if general)
    lo: int            # inclusive offset >= 0 (Wait: base + lo is RVA)
    hi: int            # inclusive offset >= lo


@dataclasses.dataclass(frozen=True)
class _Idx:
    """Non-negative integer index or byte-offset in [lo, hi] with alignment `step` (1 or 8)."""
    lo: int
    hi: int
    step: int = 1


@dataclasses.dataclass(frozen=True)
class _SlotVal:
    """Value loaded from immutable aligned table range [start, end) (exclusive end)."""
    start: int
    end: int
    non_null: bool
    bound_kind: str


_TOP = _Top()
_Val = Union[_Top, _Const, _Ptr, _Idx, _SlotVal]


def _join_val(a: _Val, b: _Val) -> _Val:
    if a == b:
        return a
    if isinstance(a, _Top) or isinstance(b, _Top):
        return _TOP
    if isinstance(a, _Const) and isinstance(b, _Const):
        if a.val == b.val:
            return a
        if 0 <= a.val <= MAX_TABLE_ENTRIES * 8 and 0 <= b.val <= MAX_TABLE_ENTRIES * 8:
            lo, hi = min(a.val, b.val), max(a.val, b.val)
            step = 8 if (lo % 8 == 0 and hi % 8 == 0) else 1
            return _Idx(lo, hi, step)
        return _TOP
    if isinstance(a, _Idx) and isinstance(b, _Const):
        a, b = b, a
    if isinstance(a, _Const) and isinstance(b, _Idx):
        if 0 <= a.val <= MAX_TABLE_ENTRIES * 8:
            lo, hi = min(a.val, b.lo), max(a.val, b.hi)
            step = b.step if (a.val % b.step == 0) else 1
            return _Idx(lo, hi, step)
        return _TOP
    if isinstance(a, _Idx) and isinstance(b, _Idx):
        lo, hi = min(a.lo, b.lo), max(a.hi, b.hi)
        if hi <= MAX_TABLE_ENTRIES * 8:
            step = 8 if (a.step == 8 and b.step == 8 and lo % 8 == 0 and hi % 8 == 0) else 1
            return _Idx(lo, hi, step)
        return _TOP
    if isinstance(a, _Ptr) and isinstance(b, _Ptr):
        lo_a, hi_a = a.base + a.lo, a.base + a.hi
        lo_b, hi_b = b.base + b.lo, b.base + b.hi
        if lo_a % 8 == 0 and lo_b % 8 == 0 and hi_a % 8 == 0 and hi_b % 8 == 0:
            base = min(a.base, b.base)
            lo = min(lo_a, lo_b) - base
            hi = max(hi_a, hi_b) - base
            if 0 <= hi - lo <= MAX_TABLE_ENTRIES * 8:
                return _Ptr(base, lo, hi)
        return _TOP
    if isinstance(a, _SlotVal) and isinstance(b, _SlotVal):
        bk = a.bound_kind if a.bound_kind == b.bound_kind else (
            b.bound_kind if a.bound_kind == "exact" else a.bound_kind
        )
        lo, hi = min(a.start, b.start), max(a.end, b.end)
        if (hi - lo) // 8 <= MAX_TABLE_ENTRIES:
            return _SlotVal(lo, hi, a.non_null and b.non_null, bk)
        return _TOP
    return _TOP


@dataclasses.dataclass(frozen=True)
class _Cmp:
    kind: str         # "test_self" | "cmp_zero" | "cmp_val"
    lhs_reg: Optional[str]
    rhs_val: _Val
    lhs_mem_ptr: Optional[_Ptr] = None
    lhs_mem_regs: FrozenSet[str] = frozenset()


@dataclasses.dataclass(frozen=True)
class _State:
    regs: Tuple[Tuple[str, _Val], ...]
    cmp: Optional[_Cmp] = None
    bound_kind: str = "exact"
    guarded_mem: Optional[Tuple[_Ptr, FrozenSet[str]]] = None

    def get(self, reg: str) -> _Val:
        for k, v in self.regs:
            if k == reg:
                return v
        return _TOP

    def set(self, reg: str, val: _Val) -> "_State":
        d = dict(self.regs)
        if isinstance(val, _Top):
            d.pop(reg, None)
        else:
            d[reg] = val
        gm = self.guarded_mem
        if gm is not None and reg in gm[1]:
            gm = None
        return _State(tuple(sorted(d.items())), self.cmp, self.bound_kind, gm)

    def clear_regs(self, names: Iterable[str]) -> "_State":
        drop = set(names)
        return _State(tuple((k, v) for k, v in self.regs if k not in drop), None, self.bound_kind, None)

    def with_cmp(self, c: Optional[_Cmp]) -> "_State":
        return _State(self.regs, c, self.bound_kind, self.guarded_mem)

    def with_bound(self, bk: str) -> "_State":
        return _State(self.regs, self.cmp, bk, self.guarded_mem)

    def with_guarded_mem(self, gm: Optional[Tuple[_Ptr, FrozenSet[str]]]) -> "_State":
        return _State(self.regs, self.cmp, self.bound_kind, gm)

    def join(self, other: "_State") -> "_State":
        d1, d2 = dict(self.regs), dict(other.regs)
        out = {}
        for k in d1.keys() & d2.keys():
            jv = _join_val(d1[k], d2[k])
            if not isinstance(jv, _Top):
                out[k] = jv
        if self.cmp == other.cmp:
            cmp_v = self.cmp
        elif (self.cmp is not None and other.cmp is not None
              and self.cmp.kind == other.cmp.kind == "cmp_zero"
              and self.cmp.lhs_reg == other.cmp.lhs_reg
              and self.cmp.lhs_mem_ptr is not None and other.cmp.lhs_mem_ptr is not None
              and self.cmp.lhs_mem_regs == other.cmp.lhs_mem_regs):
            jp = _join_val(self.cmp.lhs_mem_ptr, other.cmp.lhs_mem_ptr)
            cmp_v = _Cmp("cmp_zero", None, _Const(0), lhs_mem_ptr=jp, lhs_mem_regs=self.cmp.lhs_mem_regs) \
                if isinstance(jp, _Ptr) else None
        else:
            cmp_v = None
        bk = self.bound_kind if self.bound_kind == other.bound_kind else (
            other.bound_kind if self.bound_kind == "exact" else self.bound_kind
        )
        if self.guarded_mem is not None and other.guarded_mem is not None and self.guarded_mem[1] == other.guarded_mem[1]:
            jg = _join_val(self.guarded_mem[0], other.guarded_mem[0])
            gm = (jg, self.guarded_mem[1]) if isinstance(jg, _Ptr) else None
        else:
            gm = None
        return _State(tuple(sorted(out.items())), cmp_v, bk, gm)


def _canon(insn, reg_id: int) -> Optional[str]:
    if not reg_id:
        return None
    name = insn.reg_name(reg_id)
    return _REG_CANON.get(name)


def _is_imm_section_rva(image, rva: int) -> bool:
    sect = image.section_at(rva)
    return sect is not None and sect.is_immutable and rva % 8 == 0


def _mem_slot_ptr(insn, op, st: _State) -> Optional[_Ptr]:
    """If memory op addresses an 8-byte aligned range derived from a _Ptr, return that _Ptr."""
    if op.type != cs.X86_OP_MEM or op.size != 8 or op.mem.segment:
        return None
    mem = op.mem
    base_reg = _canon(insn, mem.base) if mem.base else None
    idx_reg = _canon(insn, mem.index) if mem.index else None
    if base_reg is None:
        return None
    bv = st.get(base_reg)
    if not isinstance(bv, _Ptr):
        return None
    disp = mem.disp
    if idx_reg is None:
        if disp % 8 != 0:
            return None
        lo, hi = bv.lo + disp, bv.hi + disp
        if lo < 0 and bv.base + lo >= 0:
            return _Ptr(bv.base + lo, 0, hi - lo)
        return _Ptr(bv.base, lo, hi) if lo >= 0 else None
    iv = st.get(idx_reg)
    if isinstance(iv, _Const) and 0 <= iv.val <= MAX_TABLE_ENTRIES * 8:
        iv = _Idx(iv.val, iv.val, 8 if iv.val % 8 == 0 else 1)
    if not isinstance(iv, _Idx):
        return None
    scale = mem.scale
    if (scale * iv.step) % 8 != 0 or disp % 8 != 0:
        return None
    lo = bv.lo + iv.lo * scale + disp
    hi = bv.hi + iv.hi * scale + disp
    if lo < 0:
        if bv.base + lo < 0:
            return None
        return _Ptr(bv.base + lo, 0, hi - lo)
    if hi - lo > MAX_TABLE_ENTRIES * 8:
        return None
    return _Ptr(bv.base, lo, hi)


def _refine_branch(st: _State, jcc: str, taken: bool) -> Optional[_State]:
    """Apply sound branch refinement for null checks and loop bounds. Returns None if infeasible."""
    c = st.cmp
    if c is None:
        return st

    # Null check refinement: test reg, reg / cmp reg, 0 / cmp [ptr], 0
    if c.kind in ("test_self", "cmp_zero") and jcc in ("je", "jne", "jz", "jnz"):
        is_eq = jcc in ("je", "jz")
        is_zero = (is_eq and taken) or (not is_eq and not taken)
        if c.lhs_reg is not None:
            v = st.get(c.lhs_reg)
            if isinstance(v, _SlotVal):
                if is_zero:
                    return st.set(c.lhs_reg, _Const(0))
                return st.set(c.lhs_reg, _SlotVal(v.start, v.end, True, v.bound_kind))
            if isinstance(v, _Idx):
                if is_zero:
                    return None if v.lo > 0 else st.set(c.lhs_reg, _Const(0))
                if v.lo == 0 and v.hi == 0:
                    return None
                return st.set(c.lhs_reg, _Idx(max(v.lo, v.step), v.hi, v.step))
            if isinstance(v, _Const):
                if is_zero and v.val != 0:
                    return None
                if not is_zero and v.val == 0:
                    return None
        if c.lhs_mem_ptr is not None:
            if not is_zero:
                return st.with_guarded_mem((c.lhs_mem_ptr, c.lhs_mem_regs))
            return st.with_guarded_mem(None)
        return st

    # Bound refinement: cmp lhs_reg, rhs_val
    if c.kind == "cmp_val" and c.lhs_reg is not None:
        lhs = st.get(c.lhs_reg)
        rhs = c.rhs_val
        # Normalize (jcc, taken) to effective unsigned relation on (lhs, rhs)
        rel_map = {
            ("jb", True): "<",   ("jb", False): ">=",
            ("jae", True): ">=", ("jae", False): "<",
            ("jbe", True): "<=", ("jbe", False): ">",
            ("ja", True): ">",   ("ja", False): "<=",
            ("je", True): "==",  ("je", False): "!=",
            ("jz", True): "==",  ("jz", False): "!=",
            ("jne", True): "!=", ("jne", False): "==",
            ("jnz", True): "!=", ("jnz", False): "==",
            ("jl", True): "<",   ("jl", False): ">=",
            ("jge", True): ">=", ("jge", False): "<",
            ("jle", True): "<=", ("jle", False): ">",
            ("jg", True): ">",   ("jg", False): "<=",
        }
        rel = rel_map.get((jcc, taken))
        if rel is None:
            return st

        # Pointer vs exact pointer end: ptr < end  /  ptr <= last  /  ptr != end  /  ptr >= start
        if isinstance(lhs, _Ptr) and isinstance(rhs, _Ptr) and rhs.lo == rhs.hi:
            l_lo, l_hi = lhs.base + lhs.lo, lhs.base + lhs.hi
            r_rva = rhs.base + rhs.lo
            if r_rva % 8 != 0:
                return st
            if rel == "<":
                new_hi = min(l_hi, r_rva - 8)
                if new_hi < l_lo:
                    return None
                return st.set(c.lhs_reg, _Ptr(lhs.base, l_lo - lhs.base, new_hi - lhs.base)).with_bound("pointer_lt")
            if rel == "<=":
                new_hi = min(l_hi, r_rva)
                if new_hi < l_lo:
                    return None
                return st.set(c.lhs_reg, _Ptr(lhs.base, l_lo - lhs.base, new_hi - lhs.base)).with_bound("pointer_le")
            if rel == "!=":
                if l_lo == l_hi == r_rva:
                    return None
                if l_hi == r_rva and l_lo <= r_rva - 8:
                    return st.set(c.lhs_reg, _Ptr(lhs.base, l_lo - lhs.base, r_rva - 8 - lhs.base)).with_bound("pointer_ne")
                return st.with_bound("pointer_ne")
            if rel == ">=":
                new_lo = max(l_lo, r_rva)
                if new_lo > l_hi:
                    return None
                return st.set(c.lhs_reg, _Ptr(lhs.base, new_lo - lhs.base, l_hi - lhs.base)).with_bound("reverse_ge")
            if rel == ">":
                new_lo = max(l_lo, r_rva + 8)
                if new_lo > l_hi:
                    return None
                return st.set(c.lhs_reg, _Ptr(lhs.base, new_lo - lhs.base, l_hi - lhs.base)).with_bound("reverse_gt")
            if rel == "==":
                if l_lo <= r_rva <= l_hi:
                    return st.set(c.lhs_reg, _Ptr(lhs.base, r_rva - lhs.base, r_rva - lhs.base))
                return None

        # Index/byte-offset vs constant bound
        if isinstance(lhs, _Idx) and isinstance(rhs, _Const):
            rv = rhs.val
            if rv < 0 or rv > MAX_TABLE_ENTRIES * 8:
                return st
            bk_prefix = "byte_off" if lhs.step == 8 else "index"
            if rel == "<":
                hi_lim = rv - lhs.step if (rv % lhs.step == 0) else (rv // lhs.step) * lhs.step
                new_hi = min(lhs.hi, hi_lim)
                if new_hi < lhs.lo:
                    return None
                return st.set(c.lhs_reg, _Idx(lhs.lo, new_hi, lhs.step)).with_bound(f"{bk_prefix}_lt")
            if rel == "<=":
                new_hi = min(lhs.hi, rv)
                if new_hi < lhs.lo:
                    return None
                return st.set(c.lhs_reg, _Idx(lhs.lo, new_hi, lhs.step)).with_bound(f"{bk_prefix}_le")
            if rel == "!=":
                if lhs.lo == lhs.hi == rv:
                    return None
                if lhs.hi == rv and lhs.lo <= rv - lhs.step:
                    return st.set(c.lhs_reg, _Idx(lhs.lo, rv - lhs.step, lhs.step)).with_bound(f"{bk_prefix}_ne")
                return st.with_bound(f"{bk_prefix}_ne")
            if rel == ">=":
                new_lo = max(lhs.lo, rv)
                if new_lo > lhs.hi:
                    return None
                return st.set(c.lhs_reg, _Idx(new_lo, lhs.hi, lhs.step)).with_bound(f"reverse_{bk_prefix}_ge")
            if rel == ">":
                new_lo = max(lhs.lo, rv + lhs.step)
                if new_lo > lhs.hi:
                    return None
                return st.set(c.lhs_reg, _Idx(new_lo, lhs.hi, lhs.step)).with_bound(f"reverse_{bk_prefix}_gt")
            if rel == "==":
                if lhs.lo <= rv <= lhs.hi:
                    return st.set(c.lhs_reg, _Idx(rv, rv, lhs.step))
                return None

        # Constant index vs constant bound (e.g., first iteration before widening)
        if isinstance(lhs, _Const) and isinstance(rhs, _Const):
            lv, rv = lhs.val, rhs.val
            ok = {
                "<": lv < rv, "<=": lv <= rv, ">": lv > rv, ">=": lv >= rv,
                "==": lv == rv, "!=": lv != rv,
            }[rel]
            return st if ok else None

    return st


# ---------------------------------------------------------------- sound abstract interpreter

class _InitTableProver:
    """Proves exact bounded immutable init-table loop call targets within a single function."""

    def __init__(self, image, fn, known_entries: FrozenSet[int]) -> None:
        self.image = image
        self.fn = fn
        self.known_entries = known_entries
        self.base = image.image_base

    def _eval_op(self, insn, op, st: _State) -> _Val:
        if op.type == cs.X86_OP_IMM:
            return _Const(op.imm & M64)
        if op.type == cs.X86_OP_REG:
            r = _canon(insn, op.reg)
            return st.get(r) if r else _TOP
        if op.type == cs.X86_OP_MEM:
            ptr = _mem_slot_ptr(insn, op, st)
            if ptr is not None:
                start_rva = ptr.base + ptr.lo
                end_rva = ptr.base + ptr.hi + 8
                # Only materialize a _SlotVal if the range sits strictly in immutable memory
                sect = self.image.section_at(start_rva)
                if sect is not None and sect.is_immutable and end_rva <= sect.end:
                    return _SlotVal(start_rva, end_rva, non_null=False, bound_kind=st.bound_kind)
        return _TOP

    def _step(self, insn, st: _State) -> _State:
        m = insn.mnemonic
        ops = insn.operands

        if m in ("nop", "endbr64"):
            return st

        if m == "lea" and len(ops) == 2 and ops[0].type == cs.X86_OP_REG and ops[0].size == 8:
            dst = _canon(insn, ops[0].reg)
            mem = ops[1].mem
            if dst and not mem.segment:
                breg = _canon(insn, mem.base) if mem.base else None
                ireg = _canon(insn, mem.index) if mem.index else None
                if breg == "rip" and ireg is None:
                    rva = insn.address + insn.size + mem.disp - self.base
                    # Allow table_end equal to section end (exclusive end bound)
                    sect = self.image.section_at(rva)
                    if sect is None and rva > 0:
                        sect = self.image.section_at(rva - 8)
                        if sect is not None and sect.is_immutable and rva == sect.end and rva % 8 == 0:
                            return st.set(dst, _Ptr(rva, 0, 0))
                    if _is_imm_section_rva(self.image, rva):
                        return st.set(dst, _Ptr(rva, 0, 0))
                    return st.set(dst, _TOP)
                if breg and ireg is None:
                    bv = st.get(breg)
                    if isinstance(bv, _Ptr) and mem.disp % 8 == 0:
                        nlo, nhi = bv.lo + mem.disp, bv.hi + mem.disp
                        if nlo >= 0 and nhi - nlo <= MAX_TABLE_ENTRIES * 8:
                            return st.set(dst, _Ptr(bv.base, nlo, nhi))
                        if nlo < 0 and bv.base + nlo >= 0 and nhi - nlo <= MAX_TABLE_ENTRIES * 8:
                            return st.set(dst, _Ptr(bv.base + nlo, 0, nhi - nlo))
                    if isinstance(bv, _Idx) and (bv.lo + mem.disp) >= 0 and (mem.disp % bv.step == 0):
                        return st.set(dst, _Idx(bv.lo + mem.disp, bv.hi + mem.disp, bv.step))
                    if isinstance(bv, _Const) and 0 <= bv.val + mem.disp <= MAX_TABLE_ENTRIES * 8:
                        return st.set(dst, _Const(bv.val + mem.disp))
            return st.set(dst, _TOP) if dst else st

        if m in ("xor", "sub") and len(ops) == 2 and ops[0].type == cs.X86_OP_REG and ops[1].type == cs.X86_OP_REG:
            if ops[0].reg == ops[1].reg and ops[0].size in (4, 8):
                dst = _canon(insn, ops[0].reg)
                return st.set(dst, _Const(0)).with_cmp(_Cmp("test_self", dst, _Const(0))) if dst else st

        if m in ("mov", "movabs", "movzx", "movsx", "movsxd") and len(ops) == 2 and ops[0].type == cs.X86_OP_REG:
            dst = _canon(insn, ops[0].reg)
            if not dst:
                return st
            if ops[0].size == 8:
                val = self._eval_op(insn, ops[1], st)
                return st.set(dst, val)
            if ops[0].size == 4:
                val = self._eval_op(insn, ops[1], st)
                if isinstance(val, (_Const, _Idx)):
                    return st.set(dst, val)
            return st.set(dst, _TOP)

        if m in ("add", "sub", "inc", "dec") and ops and ops[0].type == cs.X86_OP_REG:
            dst = _canon(insn, ops[0].reg)
            if not dst:
                return st
            cur = st.get(dst)
            delta = 0
            if m == "inc":
                delta = 1
            elif m == "dec":
                delta = -1
            elif len(ops) == 2 and ops[1].type == cs.X86_OP_IMM:
                # Sign-extend immediate for 64-bit arithmetic
                imm = ops[1].imm
                delta = imm if m == "add" else -imm
            else:
                return st.set(dst, _TOP).with_cmp(None)
            if isinstance(cur, _Ptr) and delta % 8 == 0:
                nlo, nhi = cur.lo + delta, cur.hi + delta
                if nlo >= 0 and nhi - nlo <= MAX_TABLE_ENTRIES * 8:
                    return st.set(dst, _Ptr(cur.base, nlo, nhi)).with_cmp(None)
                if nlo < 0 and cur.base + nlo >= 0 and nhi - nlo <= MAX_TABLE_ENTRIES * 8:
                    return st.set(dst, _Ptr(cur.base + nlo, 0, nhi - nlo)).with_cmp(None)
            elif isinstance(cur, _Const) and 0 <= cur.val + delta <= MAX_TABLE_ENTRIES * 8:
                return st.set(dst, _Const(cur.val + delta)).with_cmp(None)
            elif isinstance(cur, _Idx):
                nlo, nhi = cur.lo + delta, cur.hi + delta
                if nlo >= 0 and nhi <= MAX_TABLE_ENTRIES * 8 and delta % cur.step == 0:
                    return st.set(dst, _Idx(nlo, nhi, cur.step)).with_cmp(None)
            return st.set(dst, _TOP).with_cmp(None)

        if m == "test" and len(ops) == 2 and ops[0].type == ops[1].type == cs.X86_OP_REG and ops[0].reg == ops[1].reg:
            r = _canon(insn, ops[0].reg)
            return st.with_cmp(_Cmp("test_self", r, _Const(0)) if r else None)

        if m == "cmp" and len(ops) == 2:
            if ops[0].type == cs.X86_OP_REG:
                lr = _canon(insn, ops[0].reg)
                rv = self._eval_op(insn, ops[1], st)
                if lr and isinstance(rv, _Const) and rv.val == 0:
                    return st.with_cmp(_Cmp("cmp_zero", lr, rv))
                if lr and not isinstance(rv, _Top):
                    return st.with_cmp(_Cmp("cmp_val", lr, rv))
            elif ops[0].type == cs.X86_OP_MEM and ops[1].type == cs.X86_OP_IMM and ops[1].imm == 0:
                ptr = _mem_slot_ptr(insn, ops[0], st)
                if ptr is not None:
                    regs = frozenset(
                        r for r in (_canon(insn, ops[0].mem.base), _canon(insn, ops[0].mem.index)) if r
                    )
                    return st.with_cmp(_Cmp("cmp_zero", None, _Const(0), lhs_mem_ptr=ptr, lhs_mem_regs=regs))
            return st.with_cmp(None)

        if m == "call":
            return st.clear_regs(VOLATILE_GPRS)

        if m in ("push", "pop"):
            if m == "pop" and ops and ops[0].type == cs.X86_OP_REG:
                r = _canon(insn, ops[0].reg)
                if r:
                    return st.set(r, _TOP)
            return st

        # Any other instruction conservatively clears registers it writes (and flags/cmp)
        if ops and ops[0].type == cs.X86_OP_REG and m not in ("jmp", "ret"):
            r = _canon(insn, ops[0].reg)
            if r:
                return st.set(r, _TOP).with_cmp(None)
        return st.with_cmp(None) if m not in ("jmp", "ret") else st

    def analyze(self, sites: Sequence[int]) -> Tuple[Dict[int, InitTableProof], Dict[int, str]]:
        """Run fixed-point analysis over self.fn; return (proofs, refusal_reasons) for requested call RVAs."""
        insns = self.fn.insns
        start_rva = self.fn.rva
        states: Dict[int, _State] = {}
        todo = collections.deque([(start_rva, _State(tuple()))])
        steps = 0
        call_obs: Dict[int, List[_Val]] = collections.defaultdict(list)

        while todo:
            steps += 1
            if steps > MAX_STEPS:
                return {}, {r: "loop bound analysis did not converge within step limit" for r in sites}
            rva, incoming = todo.popleft()
            if rva not in insns:
                continue
            old = states.get(rva)
            if old is not None:
                merged = old.join(incoming)
                if merged == old:
                    continue
                states[rva] = merged
                cur = merged
            else:
                states[rva] = incoming
                cur = incoming

            insn = insns[rva]
            m = insn.mnemonic
            ops = insn.operands

            if rva in sites and m == "call":
                val = self._eval_op(insn, ops[0], cur)
                if ops[0].type == cs.X86_OP_MEM and isinstance(val, _SlotVal) and cur.guarded_mem is not None:
                    gptr, _gregs = cur.guarded_mem
                    if gptr.base + gptr.lo == val.start and gptr.base + gptr.hi + 8 == val.end:
                        val = _SlotVal(val.start, val.end, True, val.bound_kind)
                call_obs[rva].append(val)

            if m == "ret":
                continue

            if m == "jmp":
                if rva in getattr(self.fn, "switches", {}):
                    for t in self.fn.switches[rva].targets:
                        todo.append((t, cur))
                elif ops and ops[0].type == cs.X86_OP_IMM and rva not in getattr(self.fn, "tails", ()):
                    todo.append((ops[0].imm - self.base, cur))
                continue

            if m in pilot._JCC_MNEMONICS:
                tgt = ops[0].imm - self.base
                fall = rva + insn.size
                t_st = _refine_branch(cur, m, True)
                f_st = _refine_branch(cur, m, False)
                if t_st is not None:
                    todo.append((tgt, t_st))
                if f_st is not None:
                    todo.append((fall, f_st))
                continue

            nxt = self._step(insn, cur)
            todo.append((rva + insn.size, nxt))

        proofs: Dict[int, InitTableProof] = {}
        reasons: Dict[int, str] = {}
        for r in sites:
            obs = call_obs.get(r, [])
            if not obs:
                reasons[r] = "indirect call site was not reached by init-table analysis"
                continue
            joined = obs[0]
            for o in obs[1:]:
                joined = _join_val(joined, o)
            if not isinstance(joined, _SlotVal):
                reasons[r] = "target is not loaded from a proven bounded immutable table"
                continue
            try:
                tbl = _validate_table(self.image, joined.start, joined.end, self.known_entries)
            except Unproven as exc:
                reasons[r] = str(exc)
                continue
            if tbl.null_slots and not joined.non_null:
                reasons[r] = (
                    f"table [0x{tbl.start:x}, 0x{tbl.end:x}) contains {len(tbl.null_slots)} "
                    f"null slot(s) without a dominating null check"
                )
                continue
            proofs[r] = InitTableProof(
                call=r,
                table_start=tbl.start,
                table_end=tbl.end,
                slot_count=len(tbl.entries),
                entries=tbl.entries,
                null_slots=tbl.null_slots,
                targets=tbl.targets,
                null_checked=joined.non_null,
                bound_kind=joined.bound_kind,
                section=tbl.section,
            )
        return proofs, reasons


# ---------------------------------------------------------------- analyzer & Program composition

def _make_init_table_analyzer(parent_cls: type, sink: Optional[Dict[int, List[Dict[str, object]]]] = None) -> type:
    """Wrap any registry-v3 analyzer class so bounded immutable init-table calls are proven first."""

    class InitTableAnalyzer(parent_cls):
        def _decode(self, fn) -> None:
            super()._decode(fn)
            if not hasattr(fn, "init_tables"):
                fn.init_tables = {}
            sites = [
                r for r, i in fn.insns.items()
                if i.mnemonic == "call" and i.operands and i.operands[0].type != cs.X86_OP_IMM
            ]
            if not sites:
                return
            prover = _InitTableProver(self.image, fn, self._entries())
            proofs, _reasons = prover.analyze(sites)
            if not proofs:
                return
            settled_rvas = {r for r in proofs if r not in fn.pointer_calls}
            table_ends = {p.table_end for r, p in proofs.items() if r in settled_rvas}
            base = self.image.image_base

            def is_settled_end_lea(iss) -> bool:
                if iss.code != "unknown_data" or iss.rva not in fn.insns:
                    return False
                insn = fn.insns[iss.rva]
                if insn.mnemonic != "lea" or len(insn.operands) != 2 or insn.operands[1].type != cs.X86_OP_MEM:
                    return False
                mem = insn.operands[1].mem
                if not mem.base or insn.reg_name(mem.base) != "rip":
                    return False
                target = insn.address + insn.size + mem.disp - base
                if target not in table_ends:
                    return False
                sect = self.image.section_at(target - 8) if target >= 8 else None
                return sect is not None and sect.is_immutable and target == sect.end

            fn.issues[:] = [
                iss for iss in fn.issues
                if not (iss.rva in settled_rvas and iss.code in ("indirect_branch", "unproven_call"))
                and not is_settled_end_lea(iss)
            ]
            records: List[Dict[str, object]] = []
            for r, proof in proofs.items():
                fn.init_tables[r] = proof
                if r not in fn.pointer_calls:
                    fn.pointer_calls[r] = PointerCall(r, "init_table", proof.entries, proof.targets)
                fn.data |= set(proof.entries)
                records.append({"function": f"0x{fn.rva:x}", **proof.to_dict()})
            if sink is not None and records:
                sink[fn.rva] = records

    return InitTableAnalyzer


Analyzer = _make_init_table_analyzer(v3.Analyzer)


class Program(v3.Program):
    """registry_v3.Program composed with strict bounded immutable init-table proofs (no conditional rules)."""

    def __init__(self, source, *, analyzer_class=None, rules=None, **kw) -> None:
        if rules:
            raise ValueError("init-tables composes with registry-v3 without conditional rules")
        self._unit_proofs: Dict[int, List[Dict[str, object]]] = {}
        self._has_dynamic = bool(kw.get("dynamic_calls", False))
        # When dynamic_calls=False, install InitTableAnalyzer directly.
        # When dynamic_calls=True, _dynamic_analyzer wraps InitTableAnalyzer BELOW dynamic dispatch
        # so proven init-table loops stay statically proven and are never downgraded to dispatch.
        if not self._has_dynamic:
            base = analyzer_class or v3.Analyzer
            analyzer_class = _make_init_table_analyzer(base, self._unit_proofs)
        super().__init__(source, analyzer_class=analyzer_class, rules=None, **kw)

    def _dynamic_analyzer(self, parent):
        return super()._dynamic_analyzer(_make_init_table_analyzer(parent, self._unit_proofs))

    def _header(self) -> str:
        text = super()._header()
        old = self.tag
        self.tag = hashlib.sha256(f"init_tables:{API_VERSION}\n{text}".encode()).hexdigest()[:16]
        return rv2._swap_once(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def _make(self, start: int, end: Optional[int] = None):
        unit = super()._make(start, end)
        if not hasattr(unit, "c_source"):
            self._unit_proofs.pop(start, None)
        return unit

    def compile(self, units, output, *, flags: Sequence[str] = ()) -> pathlib.Path:
        out = super().compile(units, output, flags=flags)
        side = out.with_suffix(".json")
        meta = json.loads(side.read_text())
        proofs = []
        unit_list = [units] if hasattr(units, "rva") else list(units)
        for u in unit_list:
            proofs.extend(getattr(self, "_unit_proofs", {}).get(u.rva, ()))
        meta["init_tables"] = {"api_version": API_VERSION, "proofs": proofs}
        side.write_text(json.dumps(meta, indent=1) + "\n")
        return out

    def link(self, objects, output, **kw) -> Dict[str, object]:
        objects = [pathlib.Path(o).resolve() for o in objects]
        m = super().link(objects, output, **kw)
        proofs: List[Dict[str, object]] = []
        for o in objects:
            try:
                it = json.loads(o.with_suffix(".json").read_text()).get("init_tables", {})
                proofs.extend(it.get("proofs", ()))
            except (OSError, ValueError):
                pass
        m["init_tables"] = {
            "api_version": API_VERSION,
            "conditional_rules": False,
            "table_calls_proven": len(proofs),
            "proofs": proofs,
        }
        out = pathlib.Path(output).resolve()
        out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def find_init_tables(source, *, exports: Optional[Sequence[str]] = None, **kw) -> Dict[str, object]:
    """Analyze exports (without compiling) and return proven init tables and refusals."""
    img = source if isinstance(source, PEImage) else PEImage(source)
    prog = Program(img, **kw)
    names = list(exports) if exports is not None else sorted(img.exports.keys())
    plan = prog.plan(names)
    proofs: List[Dict[str, object]] = []
    for _rva, plist in getattr(prog, "_unit_proofs", {}).items():
        proofs.extend(plist)
    return {
        "api_version": API_VERSION,
        "complete": plan.complete,
        "proofs": proofs,
        "refused": {f"0x{r:x}": [str(i) for i in iss] for r, iss in plan.refused.items()},
    }
