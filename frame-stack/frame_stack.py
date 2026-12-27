#!/usr/bin/env python3
"""Win64 frame pointers, stack realignment and stack probes on top of ../isa-extended/isa_extended.py (v1.0).

Drop-in backend: the API of isa_extended.py. Nothing outside this folder is changed; the layers below are a private copy.

    issues = check("x.dll", exports=["f"])                # [] means translate() succeeds
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])
    exe    = build("x.dll", ["harness.c"], "out/app")
    modules / imports / heap / wide_entry / win32_imports .Program("x.exe", backend=".../frame_stack.py")

The stack proof of linked/ knows one number, the distance of rsp from its value at entry. This one replaces it. Before every
instruction it knows (all depths count bytes below the rsp at entry, E):
  rsp    lo <= E - rsp <= hi and rsp mod 16. lo == hi is an exact depth; only `and rsp, -32/-64` opens a range.
  regs   general registers that hold exactly E - depth: made by mov/lea/add/sub from rsp or from each other, lost on any
         other write, on a call (volatile registers) and where paths with different values meet.
  rax    its constant, and whether a stack probe has seen it: for `mov eax, N; call __chkstk; sub rsp, rax`.
rsp may only change by push, pop, add/sub/lea with a constant, `and` with -8/-16/-32/-64, from an exact register (mov, lea,
leave) or by the probed rax. Everything else is dynamic_stack. ret and tail jumps need the exact depth 0; calls need
rsp mod 16 == 0 and 40 bytes below E; an exact and a realigned path must not meet.

What the proof takes from a register is checked again when the code runs: a callee that breaks the ABI and changes the frame
pointer stops the program before rsp is loaded from it. So does an indexed write into the frame that hits the return address.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import inspect
import pathlib
import subprocess
import sys
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_ISA_EXTENDED_VERSIONS = {"1.0"}
_REVIEWED = {     # the functions of linked/ that this file replaces, edits or relies on
    "_flow": "6b30601f9414941d680013dc629a64ebbf621580fe27c8f938c116463e829eec",
    "_translate": "a711fc7c8e4a214101fe1c535c3f1593f48eee3d22b1f9bc5fb84687e0979ad5",
    "_check_leaf": "609f4ddaba5373fbeaef169b96dd64d3cc528a50f11db19eb65386739511a28d",
}


def _private_isa_extended():
    """isa_extended with its whole stack; sys.path and modules others imported are put back."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("_frame_stack_ix", HERE.parent / "isa-extended" / "isa_extended.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _ISA_EXTENDED_VERSIONS:
        raise RuntimeError(f"isa-extended API {mod.API_VERSION} has not been reviewed for frame-stack/")
    return mod


ix = _private_isa_extended()
ie, av, ve, at, dp, pr, ct, bo, cb = ix.ie, ix.av, ix.ve, ix.at, ix.dp, ix.pr, ix.ct, ix.bo, ix.cb
linked, pilot, cs, integ, jump_tables = ix.linked, ix.pilot, ix.cs, ix.integ, ix.jump_tables

PEImage, PEError = ix.PEImage, ix.PEError
Issue, RangeReport, LiftError, Result = ix.Issue, ix.RangeReport, ix.LiftError, ix.Result
CFLAGS = list(ix.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = ix.SWITCH_ISSUE, ix.CALL_ISSUE, ix.RULE_ISSUE
JumpTable, PointerCall, find_switches = ix.JumpTable, ix.PointerCall, ix.find_switches
Unproven = ix.Unproven
set_pause, pause_enabled = ix.set_pause, ix.pause_enabled
set_estimates, entry_point = ix.set_estimates, ix.entry_point
Source, Rules = ix.Source, ix.Rules
PURE_ISA_MNEMONICS, HINT_MNEMONICS, EXTENDED_MNEMONICS = ix.PURE_ISA_MNEMONICS, ix.HINT_MNEMONICS, ix.EXTENDED_MNEMONICS
NEW_MNEMONICS: FrozenSet[str] = ix.NEW_MNEMONICS | {"leave"}

M64 = (1 << 64) - 1
ALIGNMENTS = (8, 16, 32, 64)
_VOLATILE = frozenset({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"})

# Stack probes: rax is the size, every general register is kept, and memory changes only below the caller's rsp, where Win64
# code must not expect anything. The guest stack is always mapped, so the call can be left out. Recognized by every byte.
_BND = b"\xf2"
_MSVC_PROBE = (
    "4883ec10 4c891424 4c895c2408 4d33db 4c8d542418 4c2bd0 4d0f42d3 654c8b1c2510000000 4d3bd3", "7316",
    "6641 81e200f0 4d8d9b00f0ffff 41c60300 4d3bd3", "75f0", "4c8b1424 4c8b5c2408 4883c410", "c3")


def _probe_patterns() -> Dict[bytes, str]:
    plain = b"".join(map(bytes.fromhex, _MSVC_PROBE))
    # built for MPX, the same with bnd branches; the loop is one byte longer
    a, _, b, _, c, d = map(bytes.fromhex, _MSVC_PROBE)
    bnd = a + _BND + b"\x73\x17" + b + _BND + b"\x75\xef" + c + _BND + d
    gnu = bytes.fromhex("5150483d00100000488d4c2418721948 81e90010000048830900482d00100000483d0010000077e74829c1488309005859c3")
    return {plain: "__chkstk", bnd: "__chkstk (bnd)", gnu: "___chkstk_ms"}


PROBES = _probe_patterns()


class _Refused(Exception):
    def __init__(self, code: str, detail: str) -> None:
        self.code, self.detail = code, detail
        super().__init__(detail)


# ---------------------------------------------------------------- what is known before one instruction

@dataclasses.dataclass(frozen=True)
class Stack:
    lo: int = 0                                         # E - hi <= rsp <= E - lo
    hi: int = 0
    mod: int = 8                                        # rsp % 16
    regs: FrozenSet[Tuple[str, int]] = frozenset()      # (register, depth): it holds exactly E - depth
    rax: Optional[Tuple[int, bool]] = None              # (constant, seen by a stack probe)

    @property
    def exact(self) -> bool:
        return self.lo == self.hi

    def __str__(self) -> str:
        return str(self.lo) if self.exact else f"{self.lo}..{self.hi} (realigned)"

    def depth_of(self, reg: str) -> Optional[int]:
        return next((d for r, d in self.regs if r == reg), None)

    def move(self, down: int) -> "Stack":
        return dataclasses.replace(self, lo=self.lo + down, hi=self.hi + down, mod=(self.mod - down) % 16)

    def at(self, depth: int) -> "Stack":
        return dataclasses.replace(self, lo=depth, hi=depth, mod=(8 - depth) % 16)

    def lose(self, names: Iterable[str]) -> "Stack":
        names = set(names)
        return dataclasses.replace(self, regs=frozenset(p for p in self.regs if p[0] not in names),
                                   rax=None if "rax" in names else self.rax)

    def join(self, other: "Stack") -> "Stack":
        """Both paths; raises _Refused where they cannot be described together."""
        if self.exact != other.exact or self.mod != other.mod or self.exact and self.lo != other.lo:
            raise _Refused("stack_mismatch", f"rsp depth is {self} or {other} here")
        return Stack(min(self.lo, other.lo), max(self.hi, other.hi), self.mod, self.regs & other.regs,
                     self.rax if self.rax == other.rax else None)


class _Tracker:
    """The effect of single instructions of one function on Stack."""

    def __init__(self, analyzer, fn) -> None:
        self.fn, self.probes = fn, getattr(fn, "probes", {})
        self._prover = dp._Prover(linked, analyzer, fn, None)
        self._written: Dict[int, Set[str]] = {}

    def writes(self, rva: int, insn) -> Set[str]:
        """General registers an instruction may change. The table repeats some implicit ones, in case a layer below misses them."""
        if rva not in self._written:
            self._written[rva] = self._prover.gpr_writes(insn) | av._IMPLICIT_GPRS.get(insn.mnemonic, frozenset())
        return self._written[rva]

    # ---- memory operands in the frame ----
    def access(self, insn, s: Stack) -> Tuple[int, List[str]]:
        """(highest byte above E that is touched, checks to run first). Refuses writes over the return address."""
        m, reach, checks = insn.mnemonic, 0, []
        if m == "leave":
            d = s.depth_of("rbp")
            return (8 - d if d is not None else 0), []
        for i, op in enumerate(insn.operands):
            if op.type != cs.X86_OP_MEM or m == "lea" or not op.mem.base and not op.mem.index:
                continue
            base = insn.reg_name(op.mem.base) if op.mem.base else None
            index = insn.reg_name(op.mem.index) if op.mem.index else None
            writes = i == 0 and m not in linked._READ_ONLY_OP0 and m not in ("call", "jmp") \
                and not (m == "imul" and len(insn.operands) == 1)
            if base == "rsp":
                lo, hi = op.mem.disp - s.hi, op.mem.disp - s.lo
                if not index and op.mem.disp < 0:
                    raise _Refused("stack_access", "access below rsp")
            else:
                d = s.depth_of(base)
                if d is None and op.mem.scale == 1:                 # [rax + rbp - 0x40]
                    d = s.depth_of(index)
                if d is None or m in ix.PREFETCH_MNEMONICS:
                    continue
                lo = hi = op.mem.disp - d
            if m in ix.STRING_MNEMONICS:                            # [rdi], rcx times
                checks.append(f"if (st->rcx && st->rdi < rsp + 8ULL && (st->rdi >= rsp || st->rcx > (rsp - st->rdi) / {op.size}ULL)) "
                              'x64_trap(st, "write over the return address");')
                continue
            if index:
                # Where it goes is only known at run time. An operand that starts above the return address reads arguments.
                reach = max(reach, hi + op.size if hi >= 8 else 0)
                if writes:
                    addr = pilot._mem_addr_expr(insn, op, f"fn_{self.fn.rva:x}")
                    checks.append(f"if ({addr} - (rsp - {op.size - 1}ULL) < {op.size + 7}ULL) "
                                  'x64_trap(st, "write over the return address");')
                continue
            if writes and hi > -op.size and lo < 8:
                raise _Refused("stack_access", "write over the return address")
            reach = max(reach, hi + op.size)
        return reach, checks

    # ---- registers ----
    def step(self, rva: int, insn, s: Stack) -> Tuple[Stack, List[str], List[str]]:
        """(state after it, checks to run before it, checks to run after it)."""
        m, ops = insn.mnemonic, insn.operands
        R, I = cs.X86_OP_REG, cs.X86_OP_IMM
        if m == "call":
            if rva not in self.probes:
                return s.lose(_VOLATILE), [], []
            if s.rax is None:
                raise _Refused("dynamic_stack", "stack probe for a size that is not constant")
            return dataclasses.replace(s, rax=(s.rax[0], True)), [], []

        def same(reg: str) -> str:
            """The proof relies on the value of a register that callees had to preserve: look at it again."""
            return f'if (st->{reg} != rsp - 0x{s.depth_of(reg) & M64:x}ULL) x64_trap(st, "frame pointer was changed");'

        dst = insn.reg_name(ops[0].reg) if ops and ops[0].type == R and ops[0].size == 8 else None
        imm = ops[1].imm if len(ops) == 2 and ops[1].type == I else None
        written = self.writes(rva, insn)
        kept = s.lose(written)
        plain = insn.prefix[2] != 0x66 and insn.prefix[3] != 0x67 and insn.prefix[1] == 0
        source, shift = None, 0                         # dst = source + shift
        if dst and m == "mov" and ops[1].type == R and ops[1].size == 8:
            source = insn.reg_name(ops[1].reg)
        elif dst and m == "lea" and plain and ops[1].mem.base and not ops[1].mem.index:
            source, shift = insn.reg_name(ops[1].mem.base), ops[1].mem.disp
        elif dst and m in ("add", "sub") and imm is not None:
            source, shift = dst, imm if m == "add" else -imm

        if m == "push":
            if not plain:
                raise _Refused("dynamic_stack", "16-bit push")
            return s.move(8), [], []
        if m == "pop" and dst != "rsp":
            if not dst or not plain:
                raise _Refused("dynamic_stack", "pop of less than 8 bytes")
            return kept.move(-8), [], []
        if m == "leave":
            d = s.depth_of("rbp")
            if bytes(insn.bytes) != b"\xc9":
                raise _Refused("dynamic_stack", "leave with a prefix")
            if d is None:
                raise _Refused("dynamic_stack", "leave, but rbp does not hold a known stack address")
            return kept.at(d).move(-8), [same("rbp")], []
        if dst == "rsp":
            if source == "rsp":
                return s.move(-shift), [], []
            d = s.depth_of(source) if source else None
            if d is not None:
                return kept.at(d - shift), [same(source)], []
            if m == "and" and imm is not None and -imm & M64 in ALIGNMENTS:
                a = -imm & M64
                if a == 8:                              # Clang's -mstackrealign in leaf functions: rsp is always a multiple
                    return s, [], []
                lo, hi = (s.lo + 8, s.hi + a - 8) if s.mod == 8 else (s.lo, s.hi + a - 16)
                after = f'if (rsp - st->rsp - {lo}ULL > {hi - lo}ULL) x64_trap(st, "rsp is not where it was proven to be");'
                return dataclasses.replace(s, lo=lo, hi=hi, mod=0), [], [after]
            if m == "sub" and ops[1].type == R and insn.reg_name(ops[1].reg) == "rax" and s.rax and s.rax[1]:
                n = s.rax[0]
                return s.move(n), [f'if (st->rax != {n}ULL) x64_trap(st, "stack probe changed rax");'], []
        if "rsp" in written:
            raise _Refused("dynamic_stack", f"{m} {insn.op_str}: rsp is not statically known")

        if source:
            d = s.lo if source == "rsp" and s.exact else s.depth_of(source)
            if d is not None and abs(d - shift) <= 1 << 20:
                kept = dataclasses.replace(kept, regs=kept.regs | {(dst, d - shift)})
        if m in ("mov", "movabs") and imm is not None and ops[0].type == R and insn.reg_name(ops[0].reg) in ("eax", "rax"):
            kept = dataclasses.replace(kept, rax=(imm & ((1 << 8 * ops[0].size) - 1), False))
        return kept, [], []


# ---------------------------------------------------------------- in place of linked.Analyzer._flow

def _flow(self, fn) -> None:
    """Prove rsp and flag state at every instruction. State: (Stack, undefined flags, compare width)."""
    states, todo = fn.states, [(fn.rva, (Stack(), linked.ALL_FLAGS, None))]
    tracker = _Tracker(self, fn)
    fn.frame_checks, fn.frame_writes = {}, set()        # RVA -> (checks before, checks after); proven writers of rsp
    limit = linked.MAX_FRAME

    def bad(rva: int, code: str, detail: str) -> None:
        fn.issues.append(Issue(code, rva, detail))

    while todo:
        rva, new = todo.pop()
        old = states.get(rva)
        try:
            if old is not None:
                new = (old[0].join(new[0]), old[1] | new[1], old[2] if old[2] == new[2] else None)
                if new == old:
                    continue
            states[rva] = new
            insn = fn.insns[rva]
            s, undef, kind = new
            m, ops = insn.mnemonic, insn.operands
            if linked._is_nop(insn):
                todo.append((rva + insn.size, new))
                continue
            if linked._flag_reads(m) & undef:
                return bad(rva, "undefined_flags", f"{m} depends on flags with no defined value")
            reach, before = tracker.access(insn, s)
            fn.reach = max(fn.reach, reach)
            if m == "ret":
                if (s.lo, s.hi) != (0, 0):
                    return bad(rva, "stack_mismatch", f"ret with {s} bytes still on the stack")
                continue
            if m == "call":
                if rva not in tracker.probes and (s.mod or s.lo < 40):
                    return bad(rva, "stack_abi", f"call with depth {s}: misaligned or no 32-byte shadow space")
                fn.depth = max(fn.depth, s.hi + 8)
                undef, kind = linked.ALL_FLAGS, None
            s, first, after = tracker.step(rva, insn, s)
        except _Refused as exc:
            return bad(rva, exc.code, exc.detail)
        if s.lo < 0 or s.hi > limit or s.lo % 8 or s.hi % 8:
            return bad(rva, "stack_mismatch", f"rsp depth {s} is out of range")
        fn.depth = max(fn.depth, s.hi)
        if rva in fn.tails and (s.lo, s.hi) != (0, 0):
            return bad(rva, "stack_mismatch", f"tail jump with {s} bytes still on the stack")
        fn.frame_checks[rva] = (before + first, after)  # the last visit has the final state
        if m != "call" and "rsp" in tracker.writes(rva, insn):
            fn.frame_writes.add(rva)
        undef, kind = linked._flag_step(insn, undef, kind)
        state = (s, undef, kind)
        if rva in fn.switches:
            todo.extend((t, state) for t in fn.switches[rva].targets)
        elif (m == "jmp" or m in pilot._JCC_MNEMONICS) and rva not in fn.tails:
            todo.append((ops[0].imm - self.image.image_base, state))
        if m != "jmp":
            todo.append((rva + insn.size, state))
    if fn.reach > limit:
        bad(fn.rva, "stack_access", "stack argument area is too large")


# ---------------------------------------------------------------- hooks

def _install():
    """Extend the private stack. Only this module and programs that use it as their backend see these changes."""
    parent = ix.Analyzer
    core = [c for c in parent.__mro__ if "_flow" in c.__dict__][-1]
    for name, want in _REVIEWED.items():
        if hashlib.sha256(inspect.getsource(core.__dict__[name]).encode()).hexdigest() != want:
            raise RuntimeError(f"linked/ {name} changed; frame-stack/ must be reviewed")
    # the switch adapter runs its own edited copy of core._flow; nothing calls core._flow itself any more
    adapter = [c for c in parent.__mro__ if "_table_problem" in c.__dict__ and "_flow" in c.__dict__]
    if len(adapter) != 1 or "leave" in pilot.SUPPORTED_MNEMONICS:
        raise RuntimeError("the layers below changed; frame-stack/ must be reviewed")
    core._flow = adapter[0]._flow = _flow

    translate_below = jump_tables._patched(linked, core._translate, (
        'if "rsp" in written and not (\n', 'if "rsp" in written and rva not in fn.frame_writes and not (\n'))

    def translate_function(self, fn) -> None:
        translate_below(self, fn)
        tracker = _Tracker(self, fn)
        for rva, out in fn.stmts.items():
            insn = fn.insns[rva]
            if rva in tracker.probes:
                fn.stmts[rva] = [f"(void)0;  /* {tracker.probes[rva]}: the guest stack is always mapped */"]
                continue
            extra = {r for text in out for r in jump_tables._ASSIGN.findall(text)} - tracker.writes(rva, insn)
            if extra:                                   # the proof and the generated code must agree on what is written
                fn.issues.append(Issue("dynamic_stack", rva, f"{insn.mnemonic}: unexpected write to {sorted(extra)}"))
            before, after = fn.frame_checks.get(rva, ((), ()))
            fn.stmts[rva] = [*before, *out, *after]

    core._translate = translate_function

    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | {"leave"}
    lift_below, writes_below = pilot._lift_single_instruction, dp._Prover.gpr_writes

    def lift_one(insn, fn_name, *rest):
        if insn.mnemonic != "leave":
            return lift_below(insn, fn_name, *rest)
        if bytes(insn.bytes) != b"\xc9":
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, "leave", insn.op_str, "leave with a prefix")
        return ["st->rsp = st->rbp;", "st->rbp = x64_load64(st, st->rsp);", "st->rsp = st->rsp + 8ULL;"]

    def gpr_writes(self, insn):
        return {"rsp", "rbp"} if insn.mnemonic == "leave" else writes_below(self, insn)

    pilot._lift_single_instruction, dp._Prover.gpr_writes = lift_one, gpr_writes

    class FrameStackAnalyzer(parent):
        def _probe(self, rva: int) -> Optional[str]:
            """The name of the stack probe at rva, if it is one."""
            if not hasattr(self, "_probe_names"):
                self._probe_names: Dict[int, Optional[str]] = {}
            if rva not in self._probe_names:
                sect, found = self.image.section_at(rva), None
                if sect is not None and sect.is_code and not sect.flags & 0x80000000:
                    for code, name in PROBES.items():
                        try:
                            if self.image.read(rva, len(code)) == code and not self.image.has_base_reloc(rva, rva + len(code)):
                                found = name
                        except PEError:
                            pass
                self._probe_names[rva] = found
            return self._probe_names[rva]

        def _decode(self, fn) -> None:
            super()._decode(fn)
            fn.probes = {}
            for site, target in list(fn.calls.items()):
                name = self._probe(target)
                if name:
                    fn.probes[site] = name
                    del fn.calls[site]

    class FrameStackProbeAnalyzer(FrameStackAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    cb.CombinedAnalyzer = ct.ad.Analyzer = FrameStackAnalyzer
    for layer in (ct, pr, dp, at, ve, av, ie, ix):
        layer.Analyzer = FrameStackAnalyzer
    for layer in (dp, at, ve, av, ix):
        layer.ProbeAnalyzer = FrameStackProbeAnalyzer
    return FrameStackAnalyzer, FrameStackProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


# ---------------------------------------------------------------- API

def _finish(res: Result) -> Result:
    text = res.c_source
    return Result(text, res.h_source, {
        **res.manifest, "translator": "frame_stack", "api_version": API_VERSION, "isa_extended_api_version": ix.API_VERSION,
        "frame_pointer_checks": text.count('"frame pointer was changed"'),
        "realignments": text.count('"rsp is not where it was proven to be"'),
        "stack_probes": text.count(": the guest stack is always mapped */")})


def check(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds."""
    return ix.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return ix.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return ix.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return ix.opportunities(source, ranges, strict=strict)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return ix.check_conditional(source, rules, exports=exports, ranges=ranges)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "fs_", header_name: str = "frame_stack.h", optimize: bool = True) -> Result:
    return _finish(ix.translate(source, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize))


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "fs_",
                          header_name: str = "frame_stack.h", optimize: bool = True) -> Result:
    return _finish(ix.translate_conditional(source, rules, exports=exports, ranges=ranges, prefix=prefix,
                                            header_name=header_name, optimize=optimize))


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "fs_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    """Translate and compile together with c_files, which include TRANSLATED_H."""
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize), c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None, prefix: str = "fs_",
                      flags: Sequence[str] = (), optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate_conditional(source, rules, exports=exports, prefix=prefix, header_name=out.name + ".h",
                                        optimize=optimize), c_files, out, flags)
