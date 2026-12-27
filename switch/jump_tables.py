"""Static proof of bounded switch jump tables, as an add-on for the ../linked analyzer and its subclasses.

For every `jmp reg` a value-range analysis over the function's control flow must show that the register can only hold
addresses computed from a bounded index into a read-only, loader-independent table. Every entry that index can select is
read from the file and must be a location inside the same function. Otherwise the jump stays refused.

    Analyzer = install(linked_module, AnalyzerClass)      # returns a subclass; linked_module's emitter learns switches
"""

from __future__ import annotations

import bisect
import dataclasses
import inspect
import itertools
import re
import textwrap
from typing import Dict, FrozenSet, List, Optional, Tuple

MAX_ENTRIES = 1024        # table entries one jump may select from
_MAX_SET = 1024           # largest set of values tracked one by one
_MAX_ROUNDS = 64          # decode/prove rounds per function
_MAX_STEPS = 200000     # instruction visits per analysis of one function
_GROWTH = 64              # times a range may grow at one place before it is given up
M64 = (1 << 64) - 1
_ASSIGN = re.compile(r"st->(r\w+) = ")
_VOLATILE = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")
_KEEPS_FLAGS = {"mov", "movabs", "movzx", "movsx", "movsxd", "lea", "push", "pop", "nop", "cdqe", "cwde", "cbw", "not", "jmp"}
_INVERSE = {"a": "be", "be": "a", "ae": "b", "b": "ae", "e": "ne", "ne": "e", "l": "ge", "ge": "l", "g": "le", "le": "g"}
_AS_UNSIGNED = {"l": "b", "ge": "ae", "g": "a", "le": "be"}


@dataclasses.dataclass(frozen=True)
class JumpTable:
    jump: int                       # RVA of the jmp
    register: str
    entries: Tuple[int, ...]        # RVAs of the table entries it can select
    targets: Tuple[int, ...]        # RVAs of the case labels, unique

    def to_dict(self) -> Dict[str, object]:
        return {"jump": f"0x{self.jump:x}", "table": f"0x{self.entries[0]:x}", "entries": len(self.entries),
                "targets": [f"0x{t:x}" for t in self.targets]}


class Unproven(Exception):
    pass


# ---------------------------------------------------------------- value ranges: (lo, hi) inclusive, or a frozenset

def _bounds(r) -> Tuple[int, int]:
    return (min(r), max(r)) if isinstance(r, frozenset) else r


def _values(r, limit: int = _MAX_SET) -> Optional[FrozenSet[int]]:
    if isinstance(r, frozenset):
        return r if len(r) <= limit else None
    return frozenset(range(r[0], r[1] + 1)) if r[1] - r[0] < limit else None


def _meet(a, b):
    """Values in both, or None if there are none."""
    if isinstance(b, frozenset):
        a, b = b, a
    lo, hi = _bounds(b)
    if isinstance(a, frozenset):
        out = frozenset(v for v in a if (v in b if isinstance(b, frozenset) else lo <= v <= hi))
        return out or None
    lo, hi = max(lo, a[0]), min(hi, a[1])
    return (lo, hi) if lo <= hi else None


def _join(a, b):
    if a == b:
        return a
    x, y = _values(a), _values(b)
    if x is not None and y is not None and len(x | y) <= _MAX_SET:
        return x | y
    (p, q), (r, s) = _bounds(a), _bounds(b)
    return min(p, r), max(q, s)


def _add(a, b, bits: int):
    """a + b modulo 2**bits, or None when nothing useful is known."""
    mask = (1 << bits) - 1
    x, y = _values(a), _values(b)
    if x is not None and y is not None and len(x) * len(y) <= _MAX_SET:
        return frozenset((i + j) & mask for i in x for j in y)
    (p, q), (r, s) = _bounds(a), _bounds(b)
    lo, hi = p + r, q + s
    return (lo & mask, hi & mask) if lo >> bits == hi >> bits else None


def _map(r, fn):
    x = _values(r)
    return None if x is None else frozenset(map(fn, x))


class _State:
    """What is known before one instruction.

    A location (register or stack slot) holds an expression (symbol, width): the low `width` bits, zero-extended, of the
    value the symbol names. Locations with one symbol hold the same value, so a check on a copy bounds them all.
    `made` records values computed as (expression + constant) modulo 2**bits, so a check on the source bounds them too."""
    __slots__ = ("loc", "facts", "made", "depth", "cmp")

    def __init__(self) -> None:
        self.loc: Dict[object, Tuple[object, int]] = {}
        self.facts: Dict[Tuple[object, int], object] = {}
        self.made: Dict[object, Tuple[Tuple[object, int], int, int]] = {}
        self.depth: Optional[int] = 0
        self.cmp = None      # (expression, range of the right operand, bits) of the live unsigned/equality compare

    def copy(self) -> "_State":
        s = _State()
        s.loc, s.facts, s.made, s.depth, s.cmp = dict(self.loc), dict(self.facts), dict(self.made), self.depth, self.cmp
        return s

    def range(self, e, deep: int = 4):
        sym, w = e
        r = (0, (1 << w) - 1)
        if sym in self.made and deep:
            src, delta, bits = self.made[sym]
            g = _add(self.range(src, deep - 1), frozenset([delta]), bits)
            r = g if g is not None and _bounds(g)[1] < 1 << w else r
        known = [(k, self.facts[(sym, k)]) for k in (64, 32, 16, 8) if (sym, k) in self.facts]
        for k, f in known:
            if k >= w:
                g = f if _bounds(f)[1] < 1 << w else _map(f, lambda v: v & ((1 << w) - 1))
            else:  # a narrower check bounds the whole value only if the rest is known to be zero
                g = f if any(j >= w and _bounds(h)[1] < 1 << k for j, h in known) else None
            r = (g is not None and _meet(r, g)) or r
        return r

    def define(self, sym, r=None, width: int = 64):
        """Name a new value. Anything that still refers to an older value of this name is forgotten."""
        for k in [k for k, e in self.loc.items() if e[0] == sym]:
            del self.loc[k]
        for w in (8, 16, 32, 64):
            self.facts.pop((sym, w), None)
        for k in [k for k, v in self.made.items() if k == sym or v[0][0] == sym]:
            del self.made[k]
        if self.cmp and self.cmp[0][0] == sym:
            self.cmp = None
        if r is not None and r != (0, (1 << width) - 1):
            self.facts[(sym, width)] = r
        return sym, 64

    def drop_slots(self, off: Optional[int] = None, size: int = 0) -> None:
        for k in [k for k in self.loc if isinstance(k, tuple)
                  and (off is None or k[0] < off + size and off < k[0] + k[1])]:
            del self.loc[k]


class _Prover:
    """Range analysis of one decoded function."""

    def __init__(self, linked, analyzer, fn, data_problem, begins=frozenset()) -> None:
        self.linked, self.pilot, self.cs = linked, linked.pilot, linked.cs
        self.image, self.fn, self.data_problem = analyzer.image, fn, data_problem
        self.begins = begins                              # entries of all known functions
        self.source: Dict[object, FrozenSet[int]] = {}    # symbol -> table entries its value was read from

    # ---- operands ----
    def _reg(self, insn, reg) -> Optional[Tuple[str, int, bool]]:
        try:
            return self.pilot._reg_info(insn, reg, "")
        except (self.pilot.LiftError, KeyError, ValueError):
            return None

    def _get(self, st: _State, rva: int, name):
        if name not in st.loc:
            st.loc[name] = st.define((rva, name, "first use"))
        return st.loc[name]

    def _slot(self, insn, op, st: _State) -> Optional[Tuple[int, int]]:
        if op.mem.base and insn.reg_name(op.mem.base) == "rsp" and not op.mem.index and not op.mem.segment \
                and st.depth is not None:
            return op.mem.disp - st.depth, op.size
        return None

    def _address(self, insn, rva: int, op, st: _State):
        mem = op.mem
        if mem.segment or insn.prefix[3] == 0x67:
            return None
        total = frozenset([mem.disp & M64])
        if mem.base and insn.reg_name(mem.base) == "rip":
            return frozenset([(insn.address + insn.size + mem.disp) & M64])
        for reg, scale in ((mem.base, 1), (mem.index, mem.scale)):
            if not reg:
                continue
            info = self._reg(insn, reg)
            if info is None or info[0] == "rsp" or info[1] != 64:
                return None
            r = st.range(self._get(st, rva, info[0]))
            if scale != 1:
                lo, hi = _bounds(r)
                r = _map(r, lambda v: v * scale & M64) or ((lo * scale, hi * scale) if hi * scale <= M64 else None)
            total = r and _add(total, r, 64)
            if total is None:
                return None
        return total

    def _read(self, insn, rva: int, op, st: _State):
        """(expression or None, range, table entries read) of an operand, zero-extended."""
        cs, full = self.cs, (0, (1 << 8 * op.size) - 1)
        if op.type == cs.X86_OP_IMM:
            return None, frozenset([op.imm & ((1 << 8 * insn.operands[0].size) - 1)]), None
        if op.type == cs.X86_OP_REG:
            info = self._reg(insn, op.reg)
            if info is None or info[2] or info[0] == "rsp":
                return None, full, None
            sym, w = self._get(st, rva, info[0])
            e = sym, min(w, info[1])
            return e, st.range(e), self.source.get(sym)
        slot = self._slot(insn, op, st)
        if slot:
            if slot not in st.loc:
                st.loc[slot] = st.define((rva, slot, "first load"), full)
            e = st.loc[slot]
            return e, st.range(e), self.source.get(e[0])
        addr = self._address(insn, rva, op, st)
        addr = addr and _values(addr, MAX_ENTRIES)
        base = self.image.image_base
        if not addr or op.size > 8 or any(a < base or self.data_problem(a - base, op.size) for a in addr):
            return None, full, None
        seen = frozenset(a - base for a in addr)
        return None, frozenset(int.from_bytes(self.image.read(a, op.size), "little") for a in seen), seen

    def _write(self, insn, rva: int, op, st: _State, e, r, src=None, made=None) -> None:
        """Store expression e (or a new value in range r) in a register or stack slot."""
        size = 8 * op.size
        r = r if r is not None else (0, (1 << size) - 1)
        if op.type == self.cs.X86_OP_MEM:
            slot = self._slot(insn, op, st)
            st.drop_slots(*(slot or (None, 0)))
            if not slot or op.size > 8:
                return
            name, tag = slot, "store"
        else:
            info = self._reg(insn, op.reg)
            if info is None:
                return
            name, tag = info[0], "write"
            if name == "rsp":
                st.depth = None
                st.drop_slots()
                return
            if size < 32:  # the rest of the register keeps its old bits
                st.loc[name] = st.define((rva, name, "partial"), None if info[2] else r, size)
                return
        if e is None or e[1] > size:
            sym = rva, name, tag
            e = st.define(sym, r) if e is None else (e[0], size)
            if e[0] == sym:
                self.source.pop(sym, None)
                if src:
                    self.source[sym] = src
                if made and made[0][0] != sym:      # not when a loop has just reused the source's name
                    st.made[sym] = made
        st.loc[name] = e

    def gpr_writes(self, insn) -> set:
        """General registers an instruction may change (calls are handled separately)."""
        names = set()
        for reg in insn.regs_access()[1]:
            info = self._reg(insn, reg)
            if info:
                names.add(info[0])
        m = insn.mnemonic
        if insn.operands and insn.operands[0].type == self.cs.X86_OP_REG and m not in ("cmp", "test", "push"):
            info = self._reg(insn, insn.operands[0].reg)
            if info:
                names.add(info[0])
        if m in self.linked._IMPLICIT_AX_DX or m == "imul" and len(insn.operands) == 1:
            names |= {"rax", "rdx"}
        return names

    # ---- one instruction ----
    def step(self, rva: int, insn, st: _State) -> None:
        cs, m, ops = self.cs, insn.mnemonic, list(insn.operands)
        if self.linked._is_nop(insn):
            return
        if m == "call":
            for r in _VOLATILE:
                st.loc.pop(r, None)
            st.drop_slots()
            st.cmp = None
            return
        cc = self.linked._cc_of(m)
        if m in ("jmp", "ret") or m in self.pilot._JCC_MNEMONICS:
            return
        flags = None
        if m in ("cmp", "sub"):
            right = self._read(insn, rva, ops[1], st)[1]
            e = self._read(insn, rva, ops[0], st)[0]     # last, because reading can name a value
            flags = e and (e, right, 8 * ops[0].size)
        is_rsp = bool(ops) and ops[0].type == cs.X86_OP_REG and insn.reg_name(ops[0].reg) == "rsp"
        if m == "push":
            e = self._read(insn, rva, ops[0], st)[0]
            if st.depth is not None:
                st.depth += 8
                st.drop_slots(-st.depth, 8)
                if e:
                    st.loc[(-st.depth, 8)] = e
        elif m == "pop":
            slot = None if st.depth is None else (-st.depth, 8)
            e = st.loc.get(slot)
            self._write(insn, rva, ops[0], st, e, None)
            if st.depth is not None:
                st.depth -= 8
        elif is_rsp and m in ("add", "sub") and ops[1].type == cs.X86_OP_IMM and st.depth is not None:
            st.depth += ops[1].imm if m == "sub" else -ops[1].imm
        elif is_rsp and m == "lea" and st.depth is not None and ops[1].mem.base \
                and insn.reg_name(ops[1].mem.base) == "rsp" and not ops[1].mem.index:
            st.depth -= ops[1].mem.disp
        elif m not in ("cmp", "test"):
            self._compute(insn, rva, m, ops, cc, st)
        if flags and flags[0][0][0] == rva and flags[0][0][2] != "first use" and flags[0][0][2] != "first load":
            flags = None         # sub in a loop: the name now means the new result, not the value compared
        if m in ("cmp", "sub"):
            st.cmp = flags
        elif m not in _KEEPS_FLAGS and not (cc and (m.startswith("cmov") or m.startswith("set"))):
            st.cmp = None

    def _compute(self, insn, rva, m, ops, cc, st) -> None:
        cs = self.cs
        if m == "cdqe":
            sym, w = self._get(st, rva, "rax")
            e = sym, min(w, 32)
            r = st.range(e)
            if _bounds(r)[1] < 1 << 31:
                st.loc["rax"] = e
            else:
                src = self.source.get(sym)
                wide = _map(r, lambda v: v | (M64 ^ 0xFFFFFFFF) if v >> 31 else v)
                st.loc["rax"] = st.define((rva, "rax", "write"), wide)
                self.source[(rva, "rax", "write")] = src or frozenset()
            return
        plain = ops and ops[0].type in (cs.X86_OP_REG, cs.X86_OP_MEM) and (
            ops[0].type == cs.X86_OP_MEM or self._reg(insn, ops[0].reg))
        size = 8 * ops[0].size if ops else 0
        mask = (1 << size) - 1
        if plain and size <= 64:
            if m in ("mov", "movabs", "movzx"):
                return self._write(insn, rva, ops[0], st, *self._read(insn, rva, ops[1], st))
            if m in ("movsx", "movsxd"):
                n = 8 * ops[1].size
                e, r, src = self._read(insn, rva, ops[1], st)
                if _bounds(r)[1] < 1 << (n - 1):
                    return self._write(insn, rva, ops[0], st, e, r, src)
                r = _map(r, lambda v: (v - (1 << n) if v >> (n - 1) else v) & mask)
                return self._write(insn, rva, ops[0], st, None, r, src)
            if m == "lea" and ops[0].type == cs.X86_OP_REG:
                a = self._address(insn, rva, ops[1], st)
                parts = [self._reg(insn, x) for x in (ops[1].mem.base, ops[1].mem.index) if x]
                src = self._sources(st, [p[0] for p in parts if p])
                if a is not None and _bounds(a)[1] > mask:
                    a = _map(a, lambda v: v & mask)
                made = None
                if len(parts) == 1 and parts[0] and ops[1].mem.base and parts[0][0] != "rsp" and insn.prefix[3] != 0x67:
                    sym, w = self._get(st, rva, parts[0][0])
                    if size == 64 or size == 32:
                        made = (sym, min(w, size)), ops[1].mem.disp & mask, size
                return self._write(insn, rva, ops[0], st, None, a, src, made)
            if m == "xor" and all(o.type == cs.X86_OP_REG for o in ops) and ops[0].reg == ops[1].reg:
                return self._write(insn, rva, ops[0], st, None, frozenset([0]))
            if m == "sbb" and len(ops) == 2:         # the borrow is 0 or 1
                a, b = self._read(insn, rva, ops[0], st)[1], self._read(insn, rva, ops[1], st)[1]
                if ops[0].type == ops[1].type == cs.X86_OP_REG and ops[0].reg == ops[1].reg:
                    r = frozenset([0, mask])
                else:
                    one = _values(b, 1)
                    r = _add(a, frozenset([-min(one) & mask, (-min(one) - 1) & mask]), size) if one else None
                return self._write(insn, rva, ops[0], st, None, r)
            if m in ("add", "sub", "and", "or", "xor", "inc", "dec", "shl", "sal", "shr") and len(ops) in (1, 2):
                e, a, s1 = self._read(insn, rva, ops[0], st)
                _, b, s2 = self._read(insn, rva, ops[1], st) if len(ops) == 2 else (None, frozenset([1]), None)
                one = _values(b, 1)
                c = min(one) if one else None
                r = made = None
                if e and c is not None and m in ("add", "inc", "sub", "dec"):
                    made = e, (c if m in ("add", "inc") else -c) & mask, size
                if m in ("add", "inc"):
                    r = _add(a, b, size)
                elif m in ("sub", "dec"):
                    r = _add(a, frozenset([-c & mask]), size) if c is not None else None
                elif m == "and":
                    r = (c is not None and _map(a, lambda v: v & c)) or (0, min(_bounds(a)[1], _bounds(b)[1]))
                elif m in ("shl", "sal", "shr"):
                    if c is not None:
                        n = c & (63 if size == 64 else 31)
                        if m == "shr":
                            r = _map(a, lambda v: v >> n) or tuple(v >> n for v in _bounds(a))
                        else:
                            r = _map(a, lambda v: v << n & mask)
                elif c is not None:
                    r = _map(a, (lambda v: v | c) if m == "or" else (lambda v: v ^ c))
                src = (s1 or frozenset()) | (s2 or frozenset()) if m == "add" else None
                return self._write(insn, rva, ops[0], st, None, r, src, made)
            if cc and m.startswith("cmov"):
                r = _join(self._read(insn, rva, ops[0], st)[1], self._read(insn, rva, ops[1], st)[1])
                return self._write(insn, rva, ops[0], st, None, r)
            if cc and m.startswith("set"):
                return self._write(insn, rva, ops[0], st, None, (0, 1))
        # everything else: forget what it may change
        for r in self.gpr_writes(insn):
            if r == "rsp":
                st.depth = None
                st.drop_slots()
            st.loc.pop(r, None)
        if ops and ops[0].type == cs.X86_OP_MEM and m not in ("cmp", "test"):
            slot = self._slot(insn, ops[0], st)
            st.drop_slots(*(slot or (None, 0)))

    def _sources(self, st, names) -> Optional[FrozenSet[int]]:
        out = frozenset().union(*(self.source.get(st.loc[n][0]) or frozenset() for n in names if n in st.loc))
        return out or None

    # ---- control flow ----
    @staticmethod
    def _refine(st: _State, cc: str) -> _State:
        if not st.cmp:
            return st
        e, right, bits = st.cmp
        now, top = st.range(e), (1 << bits) - 1
        lo, hi = _bounds(right)
        if cc in _AS_UNSIGNED:   # signed order equals unsigned order only when neither side can be negative
            if max(_bounds(now)[1], hi) > top >> 1:
                return st
            cc = _AS_UNSIGNED[cc]
        want = {"a": (lo + 1, top), "ae": (lo, top), "b": (0, hi - 1), "be": (0, hi), "e": right}.get(cc)
        if cc == "ne" and lo == hi:
            a, b = _bounds(now)
            want = (a + (a == lo), b - (b == lo))
        if want is None or not isinstance(want, frozenset) and want[0] > want[1]:
            return st
        got = _meet(now, want)
        if got is None:          # this edge cannot be taken; keep what was known instead of claiming more
            return st
        st = st.copy()
        st.facts[e] = got
        return st

    def _merge(self, rva: int, old: _State, new: _State, growth: Dict[object, int]) -> Optional[_State]:
        """State covering both, or None if old already covers new."""
        out = _State()
        out.depth = old.depth if old.depth == new.depth else None
        out.cmp = old.cmp if old.cmp == new.cmp else None
        fresh = {}
        for k, e in old.loc.items():
            if k not in new.loc or isinstance(k, tuple) and out.depth is None:
                continue
            phi = rva, k, "merge"
            if e[0] == phi or e != new.loc[k]:
                fresh[phi] = _join(old.range(e), new.range(new.loc[k]))
                a, b = self.source.get(e[0]), self.source.get(new.loc[k][0])
                self.source[phi] = (a or frozenset()) | (b or frozenset())
                e = phi, 64
            out.loc[k] = e
        used = {e[0] for e in out.loc.values()} | ({out.cmp[0][0]} if out.cmp else set())
        for k, v in old.made.items():
            if k in used and k not in fresh and v[0][0] not in fresh and new.made.get(k) == v:
                out.made[k] = v
                used.add(v[0][0])
        for key, f in old.facts.items():
            if key[0] in used and key[0] not in fresh:
                fresh[key] = _join(f, new.range(key))
        for key, f in fresh.items():
            key = key if len(key) == 2 else (key, 64)
            if old.facts.get(key) != f:
                growth[key] = growth.get(key, 0) + 1
            if growth.get(key, 0) <= _GROWTH and _bounds(f) != (0, (1 << key[1]) - 1):
                out.facts[key] = f
        same = (out.loc, out.facts, out.made, out.depth, out.cmp) == (
            old.loc, {k: v for k, v in old.facts.items() if k[0] in used},
            {k: v for k, v in old.made.items() if k in used}, old.depth, old.cmp)
        return None if same else out

    def _successors(self, rva: int, insn) -> List[int]:
        m, fn = insn.mnemonic, self.fn
        if m == "ret":
            return []
        out = [] if m == "jmp" else [rva + insn.size]
        if rva in fn.switches:
            out += fn.switches[rva].targets
        elif (m == "jmp" or m in self.pilot._JCC_MNEMONICS) and rva not in fn.tails \
                and insn.operands[0].type == self.cs.X86_OP_IMM:
            out.append(insn.operands[0].imm - self.image.image_base)
        return out

    def run(self) -> Dict[int, _State]:
        fn = self.fn
        # Paths are merged only where several edges meet; elsewhere the state simply follows its one predecessor.
        edges: Dict[int, int] = {fn.rva: 1}
        for rva, insn in fn.insns.items():
            for t in self._successors(rva, insn):
                edges[t] = edges.get(t, 0) + 1
        states: Dict[int, _State] = {}
        growth: Dict[int, Dict[object, int]] = {}
        latest: Dict[Tuple[int, int, int], _State] = {(-1, 0, fn.rva): _State()}   # newest state on each edge
        todo = list(latest)
        steps = 0
        while todo:
            edge = todo.pop()
            st, rva = latest.pop(edge, None), edge[2]
            if st is None or rva not in fn.insns:
                continue         # already handled, or decoding stopped here and reported why
            if rva in states:
                st = self._advance(rva, states[rva], st, edges[rva] > 1, growth.setdefault(rva, {}))
                if st is None:
                    continue
            steps += 1
            if steps > min(400 * len(fn.insns) + 10000, _MAX_STEPS):
                raise Unproven("range analysis did not settle")
            states[rva] = st
            for i, t, out in self._outgoing(rva, st):
                latest[(rva, i, t)] = out
                todo.append((rva, i, t))
        # Independent of the order above: every edge must lead to a state that already covers it.
        for rva, st in states.items():
            for _, t, out in self._outgoing(rva, st):
                if t in fn.insns and (t not in states or self._advance(t, states[t], out, edges[t] > 1, {})):
                    raise Unproven("range analysis is not self-consistent")
        return states

    def _outgoing(self, rva: int, st: _State):
        insn, st = self.fn.insns[rva], st.copy()
        m = insn.mnemonic
        self.step(rva, insn, st)
        cc = self.linked._cc_of(m) if m in self.pilot._JCC_MNEMONICS else None
        return [(i, t, self._refine(st, _INVERSE.get(cc, "") if i == 0 else cc) if cc else st)
                for i, t in enumerate(self._successors(rva, insn))]

    def _advance(self, rva: int, old: _State, new: _State, join: bool, growth) -> Optional[_State]:
        """The new state before rva, or None if the old one already covers it."""
        if join:
            return self._merge(rva, old, new, growth)
        same = (new.loc, new.facts, new.made, new.depth, new.cmp) == (old.loc, old.facts, old.made, old.depth, old.cmp)
        return None if same else new

    def table(self, rva: int, states: Dict[int, _State], limit: int) -> JumpTable:
        """The jump table behind the jmp at rva; raises Unproven with the reason if there is no proof."""
        insn, st = self.fn.insns[rva], states[rva].copy()
        op = insn.operands[0]
        info = self._reg(insn, op.reg) if op.type == self.cs.X86_OP_REG else None
        if info is None:
            raise Unproven("only `jmp register` is supported")
        e = self._get(st, rva, info[0])
        found, entries = _values(st.range(e), MAX_ENTRIES), self.source.get(e[0])
        if found is None or not entries:
            raise Unproven(f"{info[0]} is not a bounded index into a read-only jump table")
        base, targets = self.image.image_base, set()
        for v in found:
            t = v - base
            if not self.fn.rva < t < limit or t in self.begins:
                raise Unproven(f"a table entry leads to 0x{v:x}, outside this function")
            targets.add(t)
        return JumpTable(rva, info[0], tuple(sorted(entries)), tuple(sorted(targets)))


def report(functions) -> List[Dict[str, object]]:
    """One record per indirect jump in analyzed functions."""
    out = []
    for fn in functions:
        out += [{"function": f"0x{fn.rva:x}", "proven": True, **t.to_dict()} for t in fn.switches.values()]
        out += [{"function": f"0x{fn.rva:x}", "proven": False, "jump": f"0x{i.rva:x}", "reason": i.detail}
                for i in fn.issues if i.code == "unproven_switch"]
    return sorted(out, key=lambda d: int(d["jump"], 16))


# ---------------------------------------------------------------- hooks into ../linked

def _patched(module, func, *edits):
    """Recompile an upstream function with small replacements, or fail if its text is not what this file was written for."""
    src = textwrap.dedent(inspect.getsource(func))
    for old, new in edits:
        if src.count(old) != 1:
            raise RuntimeError(f"upstream {func.__name__} changed near {old!r}; switch/ must be reviewed")
        src = src.replace(old, new)
    space: Dict[str, object] = {}
    exec(compile("from __future__ import annotations\n" + src, f"<{func.__name__} with switches>", "exec"),
         module.__dict__, space)
    return space[func.__name__]


def _switch_statements(fn, rva: int, base: int) -> List[str]:
    """The target set is proven; the default arm only guards against an error in this file or a callee breaking the ABI."""
    t = fn.switches[rva]
    return [f"switch (st->{t.register}) {{", *(f"    case 0x{base + x:x}ULL: goto L_{base + x:x};" for x in t.targets),
            '    default: x64_trap(st, "jump table target was not proven");', "}"]


def install(linked, analyzer_cls):
    """Return a subclass of analyzer_cls that accepts proven jump tables, and teach linked's emitter to print them.

    linked must be a private module instance: its _emit_function is replaced."""
    if hasattr(linked, "_switch_statements"):
        raise RuntimeError("switch support is already installed in this module instance")
    core = next(c for c in analyzer_cls.__mro__ if "_decode" in c.__dict__)
    decode = _patched(linked, core._decode, (
        '                bad("indirect_branch", f"{m} {insn.op_str}")\n',
        '                if rva in fn.switches:\n'
        '                    todo.extend(fn.switches[rva].targets)\n'
        '                    break\n'
        '                bad("indirect_branch", f"{m} {insn.op_str}")\n'))
    flow = _patched(linked, core._flow, (
        '        if (m == "jmp" or m in pilot._JCC_MNEMONICS) and rva not in fn.tails:\n',
        '        if rva in fn.switches:\n'
        '            todo.extend((t, state) for t in fn.switches[rva].targets)\n'
        '        elif (m == "jmp" or m in pilot._JCC_MNEMONICS) and rva not in fn.tails:\n'))
    linked._switch_statements = _switch_statements
    linked._emit_function = _patched(
        linked, linked._emit_function,
        ("pilot._JCC_MNEMONICS) and r not in fn.tails}\n",
         "pilot._JCC_MNEMONICS) and r not in fn.tails and r not in fn.switches}\n"
         "    labels |= {t for s in fn.switches.values() for t in s.targets}\n"),
        ('        elif m == "jmp":\n',
         '        elif rva in fn.switches:\n            stmts = _switch_statements(fn, rva, base)\n        elif m == "jmp":\n'))

    class SwitchAnalyzer(analyzer_cls):
        def function(self, rva: int):
            fn = super().function(rva)
            if not hasattr(fn, "switches"):
                fn.switches = {}
            return fn

        def _begins(self):
            if not hasattr(self, "_switch_begins"):
                self._switch_begins = frozenset(f.begin for f in self.image.runtime_functions) | set(self.image.exports.values())
            return self._switch_begins

        def _table_problem(self, rva: int, size: int) -> bool:
            """True unless the bytes are read-only and loader-independent. Same rule as ../linked, whatever the analyzer
            allows for ordinary data: a translator with writable globals must still not trust a writable table."""
            if not hasattr(self, "_switch_regions"):
                self._switch_regions = {}
            sect = self.image.section_at(rva) if rva >= 0 else None
            if sect is None or sect.is_code or not sect.is_immutable:
                return True
            if sect.rva not in self._switch_regions:
                self._switch_regions[sect.rva] = sorted(self.image.immutable_regions(sect))
            regions = self._switch_regions[sect.rva]
            i = bisect.bisect_right(regions, (rva, float("inf"))) - 1
            return i < 0 or rva + size > regions[i][1]

        def _limit(self, fn) -> int:
            """Case labels must lie before this. Without .pdata the end is only a guess, so stop at the next export."""
            if self.image.runtime_function(fn.rva):
                return fn.end
            return min([fn.end, *(e for e in self.image.exports.values() if e > fn.rva)])

        def _decode(self, fn) -> None:
            """Decode, prove, decode the new targets, and repeat until the proof holds for the complete control flow."""
            before = list(fn.issues)
            fn.switches, given_up = {}, {}
            for _ in range(_MAX_ROUNDS):
                fn.issues[:] = before
                for part in (fn.insns, fn.calls, fn.tails, fn.data):
                    part.clear()
                decode(self, fn)
                jumps = [r for r, i in fn.insns.items() if i.mnemonic == "jmp" and i.operands[0].type != linked.cs.X86_OP_IMM]
                if not jumps:
                    return
                found = {}
                prover = _Prover(linked, self, fn, self._table_problem, self._begins())
                try:
                    states = prover.run()
                    for r in jumps:
                        try:
                            found[r] = prover.table(r, states, self._limit(fn))
                        except (Unproven, KeyError) as exc:
                            given_up.setdefault(r, str(exc))
                except Unproven as exc:
                    given_up.update({r: str(exc) for r in jumps})
                found = {r: t for r, t in found.items() if r not in given_up}
                if found == fn.switches:
                    break
                fn.switches = found
            else:
                given_up.update({r: "the set of targets did not settle" for r in fn.switches})
                fn.switches = {}
            for t in fn.switches.values():
                fn.data |= set(t.entries)
            for r, why in sorted(given_up.items()):
                fn.issues.append(linked.Issue("unproven_switch", r, why))
                if not any(i.code == "indirect_branch" and i.rva == r for i in fn.issues):
                    fn.issues.append(linked.Issue("indirect_branch", r, why))

        def _flow(self, fn) -> None:
            flow(self, fn)

        def _translate(self, fn) -> None:
            super()._translate(fn)
            if not fn.switches:
                return
            prover = _Prover(linked, self, fn, None)       # the proof and the generated code must agree on what is written
            for rva, stmts in fn.stmts.items():
                for reg in set(itertools.chain.from_iterable(_ASSIGN.findall(s) for s in stmts)):
                    if reg != "rsp" and reg not in prover.gpr_writes(fn.insns[rva]):
                        fn.issues.append(linked.Issue("unproven_switch", rva, f"unexpected write to {reg}"))

    return SwitchAnalyzer

