#!/usr/bin/env python3
"""Method calls on local objects and calls through local function pointers, proven strictly.
Opt-in backend on top of ../address-values/address_values.py; nothing changes unless this module is chosen.

    import object_calls as oc
    prog = oc.program("x.exe")                     # wide_entry.Program: plan, compile_each, link as before
    prog = oc.closed_program("x.exe")              # closed_calls.Program: plan_closed, context as before
    modules.Program("x.exe", backend=".../object_calls.py")

What the layers below refuse as `unproven_call` or `unproven_switch` gets a second look by an abstract interpretation that
follows the addresses of the function's own stack frame. Every register and every 8-byte stack slot holds either a finite
set of exact values (numbers, or "entry rsp + n") or "unknown". Called functions are interpreted with the state of the
call site, so what a constructor or method writes is computed, never assumed. A call is accepted only if every value the
target can have is a known function entry, read from relocated read-only slots or taken with `lea`. See README.md.
"""

from __future__ import annotations

import functools
import importlib.util
import itertools
import pathlib
import re
import sys
from typing import Dict, FrozenSet, List, NamedTuple, Optional, Tuple

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_ADDRESS_VALUES_VERSIONS = {"1.1"}
KIND = "object"                # PointerCall.kind of these proofs; unconditional
MAX_VALUES = 64                # values followed per register or slot
MAX_DEPTH = 12                 # nested calls followed
MAX_STEPS = 60000              # instructions visited per proven function, callees included
MAX_OFFSET = 1 << 20           # furthest stack offset followed
M64 = (1 << 64) - 1


def _load(name: str, path: pathlib.Path):
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    return mod


av = _load("_object_address_values", HERE.parent / "address-values" / "address_values.py")
if av.API_VERSION not in _ADDRESS_VALUES_VERSIONS:
    raise RuntimeError(f"address-values API {av.API_VERSION} has not been reviewed for object-calls/")
globals().update({k: v for k, v in vars(av).items() if not k.startswith("_") and k not in (
    "HERE", "API_VERSION", "annotations", "main")})            # same API as the layer below
jump_tables, dp, ct, cb, linked, pilot, cs = av.jump_tables, av.dp, av.ct, av.cb, av.linked, av.pilot, av.cs
Issue, PointerCall, CALL_ISSUE, SWITCH_ISSUE = av.Issue, av.PointerCall, av.CALL_ISSUE, av.SWITCH_ISSUE
Unproven = jump_tables.Unproven
_DYNAMIC = {CALL_ISSUE, SWITCH_ISSUE, "indirect_branch"}
_STRICT_KINDS = {"constant", "table", "checked"}               # of the layers below, valid for any caller
_READS_ONLY = {"cmp", "test", "bt", "ucomiss", "ucomisd", "comiss", "comisd", "ptest", "mul", "div", "idiv", "imul"}
_MOVES16 = {"movaps", "movups", "movdqa", "movdqu", "movapd", "movupd"}
_STORES = re.compile(r"x64\w*store\w*\(|x64a_\w+\(|writable|memcpy\(st->mem")


# ---------------------------------------------------------------- values

class Off(NamedTuple):
    """The rsp the proven function was entered with, plus n."""
    n: int


class Val(NamedTuple):
    items: Optional[FrozenSet[object]]     # ints and Off, or None: unknown
    frame: bool                            # may be, or be computed from, an address of the stack frame


def _val(items, frame: bool = False) -> Val:
    items = frozenset(items)
    if not items or len(items) > MAX_VALUES or any(isinstance(i, Off) and abs(i.n) > MAX_OFFSET for i in items):
        return Val(None, frame or any(isinstance(i, Off) for i in items) or not items)
    return Val(items, frame or any(isinstance(i, Off) for i in items))


UNKNOWN, UNKNOWN_FRAME = Val(None, False), Val(None, True)


def _join(a: Val, b: Val) -> Val:
    if a == b:
        return a
    if a.items is None or b.items is None:
        return Val(None, a.frame or b.frame)
    return _val(a.items | b.items, a.frame or b.frame)


def _add(a: Val, b: Val, sign: int = 1) -> Val:
    frame = a.frame or b.frame
    if a.items is None or b.items is None or len(a.items) * len(b.items) > 4096:
        return Val(None, frame)
    out = set()
    for x, y in itertools.product(a.items, b.items):
        if isinstance(x, Off) and isinstance(y, Off) or isinstance(y, Off) and sign < 0:
            return Val(None, frame)
        if isinstance(y, Off):
            x, y = y, x
        if isinstance(x, Off):
            out.add(Off(x.n + sign * (y - (1 << 64) if y >> 63 else y)))
        else:
            out.add(x + sign * y & M64)
    return _val(out, frame)


def _narrow(v: Val, size: int) -> Val:
    """The low `size` bytes, zero-extended."""
    if size == 8 or v.items is None:
        return v
    if any(isinstance(i, Off) for i in v.items):
        return UNKNOWN_FRAME
    return _val({i & ((1 << 8 * size) - 1) for i in v.items}, v.frame)


class State:
    """regs: register -> Val, "xmm3" -> (low, high). mem: offset -> Val of the 8 bytes there. Missing means
    unknown, and in memory also: may be a frame address if `spilled`."""
    __slots__ = ("regs", "mem", "spilled", "exposed")

    def __init__(self) -> None:
        self.regs: Dict[str, object] = {}
        self.mem: Dict[int, Val] = {}
        self.spilled = False      # a frame address was written to the stack: unknown stack contents may be one
        self.exposed = False      # a frame address may be known elsewhere: nothing in memory is trusted any more

    def copy(self) -> "State":
        s = State()
        s.regs, s.mem, s.spilled, s.exposed = dict(self.regs), dict(self.mem), self.spilled, self.exposed
        return s

    def key(self):
        return (frozenset(self.regs.items()), frozenset(self.mem.items()), self.spilled, self.exposed)

    def reg(self, name: str) -> Val:
        return self.regs.get(name, UNKNOWN)

    def xmm(self, name: str) -> Tuple[Val, Val]:
        return self.regs.get(name, (UNKNOWN, UNKNOWN))

    def expose(self) -> None:
        self.exposed = True
        self.mem.clear()

    def join(self, o: "State") -> "State":
        s = State()
        for k in self.regs.keys() | o.regs.keys():
            if k.startswith("xmm"):
                (a, b), (c, d) = self.xmm(k), o.xmm(k)
                v = _join(a, c), _join(b, d)
                unknown = (UNKNOWN, UNKNOWN)
            else:
                v, unknown = _join(self.reg(k), o.reg(k)), UNKNOWN
            if v != unknown:
                s.regs[k] = v
        s.spilled, s.exposed = self.spilled or o.spilled, self.exposed or o.exposed
        if not s.exposed:
            for k in self.mem.keys() & o.mem.keys():
                v = _join(self.mem[k], o.mem[k])
                if v != UNKNOWN_FRAME:
                    s.mem[k] = v
        return s


# ---------------------------------------------------------------- the interpreter

class Interpreter:
    """Proves call targets of one function. A new one is used for every proof, so results do not depend on history."""

    def __init__(self, analyzer, raw) -> None:
        self.an, self.raw, self.image, self.base = analyzer, raw, analyzer.image, analyzer.image.image_base
        self.entries = analyzer._entries()
        self.steps = 0
        self.active: List[int] = []
        self.memo: Dict[tuple, Optional[State]] = {}
        self.slots: Dict[int, set] = {}                        # value -> read-only slots it was read from
        self.ranges: Dict[int, tuple] = {}
        self.usable: Dict[int, Optional[object]] = {}

    # ---- operands ----
    def _name(self, insn, reg) -> Optional[Tuple[str, int, bool]]:
        try:
            return pilot._reg_info(insn, reg, "")
        except (pilot.LiftError, KeyError, ValueError):
            return None

    def _index(self, fn, rva: int, insn, reg, st: State) -> Val:
        """A whole 64-bit register; the bounds the switch prover knows for an index help if the value itself is unknown."""
        info = self._name(insn, reg)
        if info is None or info[1] != 64:
            return UNKNOWN_FRAME
        v = st.reg(info[0])
        if v.items is not None or info[0] == "rsp":
            return v
        if fn.rva not in self.ranges:
            prover = dp._Prover(linked, self.an, fn, self.an._table_problem, self.an._begins())
            try:
                self.ranges[fn.rva] = prover.run()
            except Unproven:
                self.ranges[fn.rva] = {}
        known = self.ranges[fn.rva].get(rva)
        e = known and known.loc.get(info[0])
        values = e and jump_tables._values(known.range(e), MAX_VALUES)
        return Val(frozenset(values), v.frame) if values else v

    def _address(self, fn, rva: int, insn, op, st: State) -> Val:
        mem = op.mem
        if mem.segment or insn.prefix[3] == 0x67:
            return UNKNOWN_FRAME
        if mem.base and insn.reg_name(mem.base) == "rip":
            return _val({insn.address + insn.size + mem.disp & M64})
        total = _val({mem.disp & M64})
        if mem.base:
            total = _add(total, self._index(fn, rva, insn, mem.base, st))
        if mem.index:
            i = self._index(fn, rva, insn, mem.index, st)
            if mem.scale != 1:
                i = Val(None, i.frame) if i.items is None or any(isinstance(x, Off) for x in i.items) else _val(
                    {x * mem.scale & M64 for x in i.items}, i.frame)
            total = _add(total, i)
        return total

    def _constant(self, a: int, size: int) -> Optional[int]:
        """The value at a fixed address, if it is read-only and the loader leaves it alone or relocates it as a pointer."""
        rva = a - self.base
        if rva < 0 or self.an._table_problem(rva, size):
            return None
        v = int.from_bytes(self.image.read(rva, size), "little")
        if self.image.has_base_reloc(rva, rva + size):
            if size != 8 or not ct._is_pointer_slot(self.image, rva):
                return None
            self.slots.setdefault(v, set()).add(rva)
        elif 0 <= v - self.base < self.image.image_size:       # looks like an address but is only a number
            return None
        return v

    def _load(self, a: Val, size: int, st: State) -> Val:
        unknown = Val(None, st.spilled or st.exposed)
        if a.items is None:
            return unknown
        out: Optional[Val] = None
        for i in a.items:
            if isinstance(i, Off):
                v = _narrow(st.mem[i.n], size) if i.n in st.mem and size <= 8 else unknown
            else:
                c = self._constant(i, size) if size <= 8 else None
                v = _val({c}) if c is not None else unknown if self._touches_stack(i, size) else Val(None, st.exposed)
            out = v if out is None else _join(out, v)
        return out

    @staticmethod
    def _touches_stack(i: object, size: int) -> bool:
        return isinstance(i, Off) or i < linked.STACK_BASE + linked.STACK_SIZE and i + size > linked.STACK_BASE

    def _store(self, a: Val, size: int, v: Val, st: State) -> None:
        if a.items is None:                                    # may hit any slot, and may publish v
            st.mem.clear()
            if v.frame:
                st.expose()
            return
        if v.frame:
            if not all(isinstance(i, Off) for i in a.items):
                st.expose()
            st.spilled = True
        offs = {i.n for i in a.items if isinstance(i, Off)}
        if any(not isinstance(i, Off) and self._touches_stack(i, size) for i in a.items):
            st.mem.clear()
        for k in [k for k in st.mem if any(o < k + 8 and k < o + size for o in offs)]:
            if len(a.items) > 1 and size == 8 and all(o == k or o >= k + 8 or k >= o + 8 for o in offs):
                st.mem[k] = _join(st.mem[k], v)                # one of several slots changes
                if st.mem[k] == UNKNOWN_FRAME:
                    del st.mem[k]
            else:
                del st.mem[k]
        if len(a.items) == 1 and offs and size == 8 and v != UNKNOWN_FRAME and not st.exposed:
            st.mem[min(offs)] = v

    def _read(self, fn, rva: int, insn, op, st: State) -> Val:
        if op.type == cs.X86_OP_IMM:
            return _val({op.imm & ((1 << 8 * insn.operands[0].size) - 1)})
        if op.type == cs.X86_OP_MEM:
            return self._load(self._address(fn, rva, insn, op, st), op.size, st)
        info = self._name(insn, op.reg)
        if info is None:
            return UNKNOWN_FRAME
        return Val(None, st.reg(info[0]).frame) if info[2] else _narrow(st.reg(info[0]), op.size)

    def _write(self, fn, rva: int, insn, op, v: Val, st: State) -> None:
        if op.type == cs.X86_OP_MEM:
            return self._store(self._address(fn, rva, insn, op, st), op.size, v, st)
        name = self._name(insn, op.reg)[0]
        if op.size < 4:                                        # the rest of the register stays
            v = Val(None, v.frame or st.reg(name).frame)
        st.regs[name] = _narrow(v, op.size) if op.size >= 4 else v

    def _xmm(self, insn, op) -> Optional[str]:
        """Any vector register, under its xmm name."""
        n = insn.reg_name(op.reg) if op.type == cs.X86_OP_REG else ""
        return "xmm" + n[3:] if n[:3] in ("xmm", "ymm", "zmm") else None

    # ---- one instruction ----
    def step(self, fn, rva: int, insn, st: State) -> Optional[bool]:
        """Update st; returns True if the instruction was treated as writing memory."""
        m, ops = insn.mnemonic, list(insn.operands)
        if linked._is_nop(insn) or m in ("jmp", "ret") or m in pilot._JCC_MNEMONICS:
            return False
        if m == "call":
            self._call(fn, rva, insn, st)
            return True
        gpr = lambda i: len(ops) > i and (ops[i].type == cs.X86_OP_MEM or ops[i].type == cs.X86_OP_IMM  # noqa: E731
                                          or self._name(insn, ops[i].reg) is not None)
        to_memory = bool(ops) and ops[0].type == cs.X86_OP_MEM
        if m == "push":
            v = self._read(fn, rva, insn, ops[0], st)
            st.regs["rsp"] = _add(st.reg("rsp"), _val({-8 & M64}))
            self._store(st.reg("rsp"), 8, v, st)
            return True
        if m == "pop" and ops[0].type == cs.X86_OP_REG and ops[0].size == 8:
            v = self._load(st.reg("rsp"), 8, st)
            st.regs["rsp"] = _add(st.reg("rsp"), _val({8}))
            self._write(fn, rva, insn, ops[0], v, st)
            return False
        if gpr(0) and ops[0].size <= 8 and insn.prefix[0] not in (0xF0, 0xF2, 0xF3):
            size, two = ops[0].size, len(ops) == 2 and gpr(1)
            v = None
            if two and m in ("mov", "movabs", "movzx"):
                v = self._read(fn, rva, insn, ops[1], st)
            elif two and m == "lea" and ops[0].type == cs.X86_OP_REG:
                v = _narrow(self._address(fn, rva, insn, ops[1], st), size)
            elif two and m in ("add", "sub") and size >= 4:
                v = _narrow(_add(self._read(fn, rva, insn, ops[0], st), self._read(fn, rva, insn, ops[1], st),
                                 1 if m == "add" else -1), size)
            elif two and m == "xor" and ops[0].type == ops[1].type == cs.X86_OP_REG and ops[0].reg == ops[1].reg:
                v = _val({0})
            elif two and m.startswith("cmov"):
                v = _join(self._read(fn, rva, insn, ops[0], st), self._read(fn, rva, insn, ops[1], st))
            if v is not None:
                self._write(fn, rva, insn, ops[0], v, st)
                return to_memory
        if len(ops) == 2 and insn.prefix[0] != 0xF0:           # pairs of pointers moved through a vector register
            a, b = self._xmm(insn, ops[0]), self._xmm(insn, ops[1])
            zero = _val({0})
            if m == "movq" and a and ops[0].size == 16:
                st.regs[a] = (st.xmm(b)[0] if b else self._read(fn, rva, insn, ops[1], st)), zero
                return False
            if m == "movq" and b and gpr(0):
                self._write(fn, rva, insn, ops[0], st.xmm(b)[0], st)
                return to_memory
            if m in ("movhps", "movhpd"):
                if a and ops[1].type == cs.X86_OP_MEM:
                    st.regs[a] = st.xmm(a)[0], self._load(self._address(fn, rva, insn, ops[1], st), 8, st)
                    return False
                if b and to_memory:
                    self._store(self._address(fn, rva, insn, ops[0], st), 8, st.xmm(b)[1], st)
                    return True
            if m in ("punpcklqdq", "movlhps", "unpcklpd") and a and b:
                st.regs[a] = st.xmm(a)[0], st.xmm(b)[0]
                return False
            if m in _MOVES16 and (a or b) and all(o.size == 16 for o in ops):
                if a and b:
                    st.regs[a] = st.xmm(b)
                    return False
                at = self._address(fn, rva, insn, ops[0 if b else 1], st)
                halves = at, _add(at, _val({8}))
                if a:
                    st.regs[a] = tuple(self._load(h, 8, st) for h in halves)
                    return False
                pair = st.xmm(b)
                for h, v in zip(halves, pair):
                    self._store(h, 8, v, st)
                return True
        return self._other(fn, rva, insn, ops, st)

    def _other(self, fn, rva: int, insn, ops, st: State) -> bool:
        """Everything else: forget what it may write; the result may be a frame address if any input may be."""
        m = insn.mnemonic
        reads, writes = insn.regs_access()
        explicit = {o.reg for o in ops if o.type == cs.X86_OP_REG} | set(insn.regs_read)
        parts = {r for o in ops if o.type == cs.X86_OP_MEM for r in (o.mem.base, o.mem.index)} - explicit
        reads = set(reads) - parts                             # where a value is read from does not make it an address
        frame, out = False, set()
        for reg in {*reads, *writes, *explicit}:
            n = insn.reg_name(reg)
            if n[:3] in ("xmm", "ymm", "zmm"):
                frame |= any(v.frame for v in st.xmm("xmm" + n[3:]))
                if reg in writes or ops and ops[0].type == cs.X86_OP_REG and ops[0].reg == reg:
                    out.add("xmm" + n[3:])
            else:
                info = self._name(insn, reg)
                frame |= info is not None and info[0] != "rsp" and st.reg(info[0]).frame
        compares = m in ("cmp", "test", "bt", "ucomiss", "ucomisd", "comiss", "comisd", "ptest")
        mems = [i for i, o in enumerate(ops) if o.type == cs.X86_OP_MEM]
        if m == "lea":
            frame |= any(self._name(insn, r) and st.reg(self._name(insn, r)[0]).frame for r in (
                ops[1].mem.base, ops[1].mem.index) if r and insn.reg_name(r) != "rip")
            mems = []
        for i in mems:
            at = self._address(fn, rva, insn, ops[i], st)
            frame |= any(self._load(_add(at, _val({8 * n})), min(8, ops[i].size), st).frame for n in range((ops[i].size + 7) // 8))
        stored = False
        for i in mems:
            if m in _READS_ONLY and not insn.prefix[0] == 0xF0 or i and "xchg" not in m and "xadd" not in m:
                continue
            self._store(self._address(fn, rva, insn, ops[i], st), ops[i].size, Val(None, frame), st)
            stored = True
        if not compares:
            prover = jump_tables._Prover(linked, self.an, fn, None)
            for r in prover.gpr_writes(insn):
                st.regs[r] = Val(None, frame or r == "rsp")
            for x in out:
                st.regs[x] = Val(None, frame), Val(None, frame)
        return stored

    # ---- calls ----
    def _lost(self, st: State, rsp: Val) -> None:
        """After code that was not followed: everything it could reach is unknown."""
        known = any(v.frame for k, v in st.regs.items() if k != "rsp" and not k.startswith("xmm")) or any(
            v.frame for k, p in st.regs.items() if k.startswith("xmm") for v in p)
        st.mem.clear()
        if known or st.spilled:
            st.expose()
        st.regs = {"rsp": rsp}
        if st.exposed:
            st.regs.update({r: UNKNOWN_FRAME for r in linked._REGS if r != "rsp"})
            st.regs.update({f"xmm{i}": (UNKNOWN_FRAME, UNKNOWN_FRAME) for i in range(16)})

    def _call(self, fn, rva: int, insn, st: State) -> None:
        rsp = st.reg("rsp")
        if rva in fn.calls:
            targets = [fn.calls[rva]]
        else:
            try:
                targets = self.targets(fn, rva, st)[0]
            except Unproven:
                return self._lost(st, rsp)
        if rsp.items is None or len(rsp.items) != 1 or not isinstance(min(rsp.items), Off):
            return self._lost(st, rsp)
        self._store(_add(rsp, _val({-8 & M64})), 8, UNKNOWN, st)              # the return address
        st.regs["rsp"] = _add(rsp, _val({-8 & M64}))
        out = self._enter(targets, st)
        if out is None or out.reg("rsp") != rsp:
            return self._lost(st, rsp)
        st.regs, st.mem, st.spilled, st.exposed = dict(out.regs), dict(out.mem), out.spilled, out.exposed

    def targets(self, fn, rva: int, st: State) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
        """(functions, read-only slots) of an indirect call or jump in this state."""
        known = fn.pointer_calls.get(rva) or fn.pointer_tails.get(rva)
        if known is not None:
            if known.kind not in _STRICT_KINDS:
                raise Unproven(f"target kind {known.kind} is not followed")
            return known.targets, known.entries
        insn = fn.insns[rva]
        op = insn.operands[0]
        if op.size != 8 or op.type == cs.X86_OP_MEM and (op.mem.segment or insn.prefix[3] == 0x67):
            raise Unproven("unsupported form of target")
        v = self._read(fn, rva, insn, op, st)
        if v.items is None:
            if op.type == cs.X86_OP_MEM and self._address(fn, rva, insn, op, st).items is None:
                raise Unproven("the method table is not known: object from a caller, not set on every path, "
                               "or possibly overwritten or published")
            raise Unproven("the function pointer is not known: from a caller, not set on every path, writable, "
                           "or possibly overwritten or published")
        for i in v.items:
            if isinstance(i, Off):
                raise Unproven("the target is a stack address")
            if i - self.base not in self.entries:
                raise Unproven("a target is null" if i == 0 else f"0x{i:x} is not a known internal function entry")
        return (tuple(sorted(i - self.base for i in v.items)),
                tuple(sorted(set().union(*(self.slots.get(i, ()) for i in v.items)))))

    def _function(self, rva: int):
        """The callee as the strict layers below see it, or None if any of it is not understood."""
        if rva not in self.usable:
            sect = self.image.section_at(rva)
            fn = self.raw.function(rva) if sect is not None and sect.is_code else None
            if fn is not None and ({i.code for i in fn.issues} - _DYNAMIC or not fn.insns):
                fn = None
            if fn is not None and fn.stmts and disagreement(fn):
                fn = None
            self.usable[rva] = fn
        return self.usable[rva]

    def _enter(self, targets, st: State) -> Optional[State]:
        """State after the return of whichever target runs; st.rsp points at the return address. None: not known."""
        out: Optional[State] = None
        for t in targets:
            key = t, st.key()
            if key not in self.memo:
                fn = self._function(t) if t not in self.active and len(self.active) < MAX_DEPTH else None
                self.memo[key] = self.run(fn, st)[1] if fn is not None else None
            got = self.memo[key]
            if got is None:
                return None
            out = got if out is None else out.join(got)
        return out

    # ---- a function ----
    def run(self, fn, entry: State, root: bool = False) -> Tuple[Dict[int, State], Optional[State]]:
        """(state before every reached instruction, state after return or None)."""
        flow = jump_tables._Prover(linked, self.an, fn, None)
        states, todo = {fn.rva: entry.copy()}, [fn.rva]
        self.active.append(fn.rva)
        exits: List[Optional[State]] = []
        done: Dict[int, Optional[State]] = {}                  # exits per instruction, the newest is the widest
        try:
            while todo:
                rva = todo.pop()
                self.steps += 1
                if self.steps > MAX_STEPS:
                    raise Unproven("object analysis is too large")
                insn, st = fn.insns[rva], states[rva].copy()
                m = insn.mnemonic
                if m == "ret":
                    if insn.operands:
                        done[rva] = None
                    else:
                        st.regs["rsp"] = _add(st.reg("rsp"), _val({8}))
                        done[rva] = st
                    continue
                if rva in fn.tails:
                    done[rva] = None if root else self._enter([fn.tails[rva]], st)
                    if m == "jmp":
                        continue
                elif m == "jmp" and insn.operands[0].type != cs.X86_OP_IMM and rva not in fn.switches:
                    if not root:
                        try:
                            done[rva] = self._enter(self.targets(fn, rva, st)[0], st)
                        except Unproven:
                            done[rva] = None
                    continue
                self.step(fn, rva, insn, st)
                for t in flow._successors(rva, insn):
                    if t not in fn.insns:                      # decoding stopped here and reported why
                        done[rva] = None
                        continue
                    new = states[t].join(st) if t in states else st.copy()
                    if t not in states or new.key() != states[t].key():
                        states[t] = new
                        if t not in todo:
                            todo.append(t)
        finally:
            self.active.pop()
        exits = list(done.values())
        out: Optional[State] = None
        if exits and None not in exits:
            for e in exits:
                out = e if out is None else out.join(e)
        return states, out


def entry_state(known_args) -> State:
    st = State()
    st.regs["rsp"] = _val({Off(0)})
    for reg, (values, _) in (known_args or {}).items():        # only closed-calls sets these, for its own context
        st.regs[reg] = _val(values)
    return st


def disagreement(fn) -> Optional[Tuple[int, str]]:
    """The proof and the generated code must agree on which instructions write memory."""
    for rva, stmts in fn.stmts.items():
        insn = fn.insns[rva]
        m, ops = insn.mnemonic, insn.operands
        if m in ("call", "push") or not any(_STORES.search(s) for s in stmts):
            continue
        writes = [i for i, o in enumerate(ops) if o.type == cs.X86_OP_MEM and (
            i == 0 and m not in _READS_ONLY or "xchg" in m or "xadd" in m)]
        if not writes:
            return rva, f"unexpected memory write by {m}"
    return None


# ---------------------------------------------------------------- installation in the private stack

def _install():
    parent = cb.CombinedAnalyzer

    class ObjectCallAnalyzer(parent):
        def _raw(self):
            """The strict layers below, with no rules and no caller knowledge; used to look into callees."""
            if not hasattr(self, "_object_raw") or len(self._object_raw.functions) > 512:
                self._object_raw = parent(self.image)
                self._object_raw.rules = {}
            return self._object_raw

        def _decode(self, fn) -> None:
            super()._decode(fn)
            sites = sorted({i.rva for i in fn.issues if i.code in (CALL_ISSUE, SWITCH_ISSUE) and i.rva in fn.insns})
            sites += [r for r, p in {**fn.pointer_calls, **fn.pointer_tails}.items() if p.kind in (dp.CONDITIONAL, dp.PROBE)]
            if not sites:
                return
            work = Interpreter(self, self._raw())
            why: Dict[int, str] = {}
            try:
                states = work.run(fn, entry_state(self.known_args), root=True)[0]
            except Unproven as exc:
                states, why = {}, {r: str(exc) for r in sites}
            for r in sites:
                if r in states:
                    for part in (fn.pointer_calls, fn.pointer_tails):
                        if r in part and part[r].kind in (dp.CONDITIONAL, dp.PROBE):
                            held = part.pop(r)
                            break
                    else:
                        held = None
                    try:
                        targets, slots = work.targets(fn, r, states[r].copy())
                        self._settle(fn, r, PointerCall(r, KIND, slots, targets))
                    except Unproven as exc:
                        why[r] = str(exc)
                        if held is not None:
                            part[r] = held
            for n, i in enumerate(fn.issues):
                if i.code in _DYNAMIC and i.rva in why:
                    fn.issues[n] = Issue(i.code, i.rva, f"{i.detail}; {why[i.rva]}")

        def _translate(self, fn) -> None:
            super()._translate(fn)
            if any(p.kind == KIND for p in itertools.chain(fn.pointer_calls.values(), fn.pointer_tails.values())):
                bad = disagreement(fn)
                if bad:
                    fn.issues.append(Issue(CALL_ISSUE, *bad))

    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = av.pr.Analyzer = dp.Analyzer = av.at.Analyzer = av.ve.Analyzer = \
        av.Analyzer = ObjectCallAnalyzer
    return ObjectCallAnalyzer


Analyzer = _install()
del globals()["ProbeAnalyzer"]             # belongs to the layer below; probing is not part of this module


# ---------------------------------------------------------------- the existing programs, with this backend

@functools.lru_cache(maxsize=None)
def wide_entry():
    """The module behind program(); its LinkError reports missing functions."""
    return _load("_object_wide_entry", HERE.parent / "wide-entry" / "wide_entry.py")


@functools.lru_cache(maxsize=None)
def closed_calls():
    return _load("_object_closed_calls", HERE.parent / "closed-calls" / "closed_calls.py")


class _Backend:
    """This module, however it was imported."""
    def __getattr__(self, name):
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


def program(source, **options):
    """wide_entry.Program (separate compilation, imports, heap, many arguments)."""
    return wide_entry().Program(source, backend=_Backend(), **options)


def closed_program(source, **options):
    """closed_calls.Program: also follows the four register arguments between the functions of a closed program."""
    return closed_calls().Program(source, backend=_Backend(), **options)
