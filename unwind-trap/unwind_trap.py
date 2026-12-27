#!/usr/bin/env python3
"""Win64 split functions, exception-handler flags and trap instructions on top of ../frame-stack/frame_stack.py (v1.0).

Drop-in backend: the API of frame_stack.py. Nothing outside this folder is changed; the layers below are a private copy.

    set_trap_insns(True)             # default False: int3 and ud2 end a path; reaching one stops the program
    set_allow_eh_no_unwind(True)     # default False: functions with an exception/unwind handler, which is never run
    set_chained_unwind(False)        # default True: UNW_FLAG_CHAININFO fragments are blocks of their primary function
    issues = check("x.dll", exports=["f"])               # [] means translate() succeeds
    be     = instance(trap_insns=True)                   # an independent copy of this module with these options
    modules / imports / heap / wide_entry / win32_imports .Program("x.exe", backend=be)

Options are read when an analyzer or Program is created. They are part of the shared header, and so of X64M_TAG: objects made
with different options do not link together. A backend given as a path is a new copy with the default options.

  int3, ud2   exactly CC and 0F 0B. No successor: what follows is not decoded, and the stack depth does not matter.
  handlers    UNWIND_INFO is validated, the handler is not translated. No fault, throw or unwind ever reaches guest code:
              every fault stops the program, and the functions that raise exceptions have no native mapping.
  fragments   a jump, switch or fall-through from a function into a fragment whose chain leads back to that function stays
              inside it, under the same proofs. A fragment is never an entry of its own.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import inspect
import pathlib
import re
import struct
import subprocess
import sys
from typing import Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_FRAME_STACK_VERSIONS = {"1.0"}
_REVIEWED = {     # functions of linked/ and dispatch/ that this file edits or relies on
    "_bounds": "5f47c31e0a9fc8941848fa7577de79faa98026e20a2bd04f4c514da2133d1651",
    "_decode": "621ec13eb79b1905574a7e484bad2f7db96d620b18dde27e32fe81a689644084",
    "_closed": "b7921578746b738c5ecbafadc11bb1b39f69566f2c58ff38e90ec7a18c6d1d67",
}
EH_MODEL = "trap_on_fault_no_unwind"
TRAPS = {b"\xcc": "int3", b"\x0f\x0b": "ud2"}           # every other encoding, such as F3 CC, is refused
MAX_CHAIN = 16                                          # links from a fragment to its primary function
UNW_EHANDLER, UNW_UHANDLER, UNW_CHAININFO = 1, 2, 4


def _load(name: str, path: pathlib.Path):
    """A module with its whole stack; sys.path and modules others imported are put back."""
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


def _private_frame_stack():
    mod = _load("_unwind_trap_fs", HERE.parent / "frame-stack" / "frame_stack.py")
    if mod.API_VERSION not in _FRAME_STACK_VERSIONS:
        raise RuntimeError(f"frame-stack API {mod.API_VERSION} has not been reviewed for unwind-trap/")
    return mod


fs = _private_frame_stack()
ix, ie, av, ve, at, dp, pr, ct, bo, cb = fs.ix, fs.ie, fs.av, fs.ve, fs.at, fs.dp, fs.pr, fs.ct, fs.bo, fs.cb
linked, pilot, cs, integ, jump_tables = fs.linked, fs.pilot, fs.cs, fs.integ, fs.jump_tables

PEImage, PEError = fs.PEImage, fs.PEError
Issue, RangeReport, LiftError, Result = fs.Issue, fs.RangeReport, fs.LiftError, fs.Result
CFLAGS = list(fs.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = fs.SWITCH_ISSUE, fs.CALL_ISSUE, fs.RULE_ISSUE
JumpTable, PointerCall, find_switches = fs.JumpTable, fs.PointerCall, fs.find_switches
Unproven, Stack = fs.Unproven, fs.Stack
set_pause, pause_enabled = fs.set_pause, fs.pause_enabled
set_estimates, entry_point = fs.set_estimates, fs.entry_point
Source, Rules = fs.Source, fs.Rules
PURE_ISA_MNEMONICS, HINT_MNEMONICS, EXTENDED_MNEMONICS = fs.PURE_ISA_MNEMONICS, fs.HINT_MNEMONICS, fs.EXTENDED_MNEMONICS
NEW_MNEMONICS = fs.NEW_MNEMONICS                        # int3 and ud2 are optional and not listed
RuntimeFunction = PEImage.__init__.__globals__["RuntimeFunction"]


# ---------------------------------------------------------------- options

class Options(NamedTuple):
    trap_insns: bool = False
    allow_eh_no_unwind: bool = False
    chained_unwind: bool = True

    def __str__(self) -> str:
        return " ".join(f"{k}={int(v)}" for k, v in self._asdict().items())


_options = Options()
_MARK = re.compile(r"/\* unwind-trap [^\n]* \*/\n")


def options() -> Options:
    """The options that the next analyzer or Program will use."""
    return _options


def _set(**change) -> None:
    """Also written into the shared runtime text, from which modules.py makes X64M_TAG."""
    global _options
    _options = _options._replace(**{k: bool(v) for k, v in change.items()})
    linked._RUNTIME_TAIL = _MARK.sub("", linked._RUNTIME_TAIL) + f"/* unwind-trap {API_VERSION}: {_options} */\n"


def set_trap_insns(enabled: bool) -> None:
    _set(trap_insns=enabled)


def trap_insns_enabled() -> bool:
    return _options.trap_insns


def set_allow_eh_no_unwind(enabled: bool) -> None:
    _set(allow_eh_no_unwind=enabled)


def allow_eh_no_unwind_enabled() -> bool:
    return _options.allow_eh_no_unwind


def set_chained_unwind(enabled: bool) -> None:
    _set(chained_unwind=enabled)


def chained_unwind_enabled() -> bool:
    return _options.chained_unwind


def instance(**change):
    """An independent copy of this module with the given options, for use as a backend."""
    unknown = set(change) - set(Options._fields)
    if unknown:
        raise TypeError(f"unknown options {sorted(unknown)}")
    mod = _load("_unwind_trap_instance", pathlib.Path(__file__).resolve())
    mod._set(**change)
    return mod


# ---------------------------------------------------------------- UNWIND_INFO

class BadUnwind(Exception):
    pass


class UnwindInfo(NamedTuple):
    version: int
    flags: int
    prolog: int
    codes: Tuple[Tuple[int, int, int], ...]             # (prolog offset, operation, operation info)
    handler: Optional[int]                              # RVA, with EHANDLER or UHANDLER
    parent: Optional[RuntimeFunction]                   # with CHAININFO


class UnwindIndex:
    """Validated unwind information of one image. Answers are kept, because a scan asks for the same ones again."""

    def __init__(self, image) -> None:
        self.image = image
        self._owners: Dict[int, Union[RuntimeFunction, str]] = {}

    def _bytes(self, rva: int, size: int) -> bytes:
        """Bytes that are in the file, cannot be written and are not changed by the loader."""
        sect = self.image.section_at(rva)
        if sect is None or sect.flags & 0x80000000 or rva + size > sect.rva + sect.raw_size:
            raise BadUnwind(f"unwind data at 0x{rva:x} is not file-backed read-only data")
        if self.image.has_base_reloc(rva, rva + size):
            raise BadUnwind(f"unwind data at 0x{rva:x} is relocated")
        return self.image.read(rva, size)

    def _code(self, begin: int, end: int, what: str) -> None:
        sect = self.image.section_at(begin)
        if sect is None or not sect.is_code or sect.flags & 0x80000000 or not begin < end <= sect.rva + sect.raw_size:
            raise BadUnwind(f"{what} 0x{begin:x} is not in read-only, file-backed code")

    @staticmethod
    def _codes(raw: bytes, version: int, prolog: int) -> Tuple[Tuple[int, int, int], ...]:
        out, at_, last = [], 0, prolog
        while at_ < len(raw):
            offset, op, info = raw[at_], raw[at_ + 1] & 15, raw[at_ + 1] >> 4
            slots = {0: 1, 1: 2 + info, 2: 1, 3: 1, 4: 2, 5: 3, 8: 2, 9: 3}.get(op)
            epilog = op == 6 and version == 2           # its offset is not one into the prologue
            if epilog:
                slots = 1
            if op == 10:                                # an interrupt handler: rsp at entry is not that of a call
                raise BadUnwind("machine frame")
            if slots is None or op == 1 and info > 1:
                raise BadUnwind(f"unknown unwind operation {op}/{info}")
            if not epilog:
                if offset > last:
                    raise BadUnwind("unwind codes outside the prologue or out of order")
                last = offset
            at_ += 2 * slots
            if at_ > len(raw):
                raise BadUnwind("truncated unwind codes")
            out.append((offset, op, info))
        return tuple(out)

    def info(self, rf: RuntimeFunction) -> UnwindInfo:
        """The complete, validated UNWIND_INFO of a .pdata entry. Raises BadUnwind."""
        if rf.unwind & 3 or not rf.unwind:              # bit 0 would mean: use the entry of another function
            raise BadUnwind(f"invalid unwind data address 0x{rf.unwind:x}")
        head, prolog, count, _ = self._bytes(rf.unwind, 4)
        version, flags = head & 7, head >> 3
        if version not in (1, 2):
            raise BadUnwind(f"unknown unwind version {version}")
        if flags > UNW_CHAININFO:
            raise BadUnwind(f"invalid unwind flags {flags}")
        if prolog > rf.end - rf.begin:
            raise BadUnwind("prologue is longer than the function")
        codes = self._codes(self._bytes(rf.unwind + 4, 2 * count), version, prolog)
        rest, handler, parent = rf.unwind + 4 + 2 * (count + 1 & ~1), None, None
        if flags == UNW_CHAININFO:
            parent = RuntimeFunction(*struct.unpack("<III", self._bytes(rest, 12)))
        elif flags:
            handler, = struct.unpack("<I", self._bytes(rest, 4))
            self._code(handler, handler + 1, "exception handler")
            other = self.image.runtime_function(handler)
            if other is not None and other.begin != handler:
                raise BadUnwind(f"exception handler 0x{handler:x} is inside another function")
        return UnwindInfo(version, flags, prolog, codes, handler, parent)

    def is_chained(self, rf: Optional[RuntimeFunction]) -> bool:
        """What the flags say, right or wrong."""
        try:
            return rf is not None and bool(self.image.read(rf.unwind, 1)[0] >> 3 & UNW_CHAININFO)
        except PEError:
            return False

    def _walk(self, rf: RuntimeFunction) -> RuntimeFunction:
        seen: Set[int] = set()
        while True:
            self._code(rf.begin, rf.end, "function")
            info = self.info(rf)
            if info.parent is None:
                return rf
            seen.add(rf.begin)
            if len(seen) > MAX_CHAIN:
                raise BadUnwind(f"chain of more than {MAX_CHAIN} fragments")
            if self.image.runtime_function(info.parent.begin) != info.parent:
                raise BadUnwind(f"chained to 0x{info.parent.begin:x}, which is not that .pdata entry")
            if info.parent.begin in seen:
                raise BadUnwind("cyclic chain")
            rf = info.parent

    def primary(self, rf: RuntimeFunction) -> RuntimeFunction:
        """The function a fragment belongs to; rf itself if it is not a fragment. Raises BadUnwind."""
        if rf.begin not in self._owners:
            try:
                self._owners[rf.begin] = self._walk(rf)
            except BadUnwind as exc:
                self._owners[rf.begin] = str(exc)
        got = self._owners[rf.begin]
        if isinstance(got, str):
            raise BadUnwind(got)
        return got

    def fragment_issue(self, rf: RuntimeFunction, rva: int, doing: str) -> Issue:
        """Why a fragment cannot be used from outside its own function."""
        try:
            return Issue("chained_unwind", rva, f"{doing} split fragment 0x{rf.begin:x} of function 0x{self.primary(rf).begin:x}")
        except BadUnwind as exc:
            return Issue("bad_unwind", rva, f"{doing} split fragment 0x{rf.begin:x}: {exc}")


# ---------------------------------------------------------------- used inside the edited functions of the layers below

def _is_trap(fn, insn) -> bool:
    """An accepted int3 or ud2: control never continues after it."""
    return insn is not None and getattr(fn, "ut_traps", False) and bytes(insn.bytes) in TRAPS


class _Regions:
    """The code that belongs to a function: its own range and, once something leads there, its fragments."""

    def __init__(self, analyzer, fn) -> None:
        self.fn, self.image = fn, analyzer.image
        self.unwind = getattr(fn, "ut_unwind", None)    # None: fragments are not followed
        self.own = fn.rva, self.image.read(fn.rva, fn.end - fn.rva)
        fn.ut_fragments, fn.ut_regions = {}, self
        self.size = fn.end - fn.rva

    def find(self, rva: int) -> Optional[Tuple[int, bytes]]:
        """(start, bytes) of the region around rva, None outside the function."""
        fn = self.fn
        if fn.rva <= rva < fn.end:
            return self.own
        rf = self.image.runtime_function(rva) if self.unwind is not None and rva >= 0 else None
        if rf is None or not self.unwind.is_chained(rf):
            return None
        if rf.begin not in fn.ut_fragments:
            try:
                if self.unwind.primary(rf).begin != fn.rva:
                    return None
            except BadUnwind:
                return None                             # reported where the jump is
            if self.size + rf.end - rf.begin > linked.MAX_FUNCTION_BYTES:
                fn.issues.append(Issue("bad_target", rf.begin, "the function and its split fragments are too large"))
                return None
            self.size += rf.end - rf.begin
            fn.ut_fragments[rf.begin] = rf.end, self.image.read(rf.begin, rf.end - rf.begin)
        return rf.begin, fn.ut_fragments[rf.begin][1]


def _in_fragment(fn, rva: int) -> bool:
    return not fn.rva <= rva < fn.end and fn.ut_regions.find(rva) is not None


def _uses_layer(fn) -> bool:
    return bool(getattr(fn, "ut_fragments", None)) or getattr(fn, "ut_handler", None) is not None \
        or any(_is_trap(fn, i) for i in fn.insns.values())


# ---------------------------------------------------------------- hooks

def _install():
    """Extend the private stack. Only this module and programs that use it as their backend see these changes."""
    parent = fs.Analyzer
    core = [c for c in parent.__mro__ if "_flow" in c.__dict__][-1]
    adapter, = [c for c in parent.__mro__ if "_table_problem" in c.__dict__]
    follower, = [c for c in parent.__mro__ if "_closed" in c.__dict__]
    for name, want in _REVIEWED.items():
        if hashlib.sha256(inspect.getsource((follower if name == "_closed" else core).__dict__[name]).encode()).hexdigest() != want:
            raise RuntimeError(f"{name} of the layers below changed; unwind-trap/ must be reviewed")
    if core._flow is not fs._flow or adapter._flow is not fs._flow or {"int3", "ud2"} & pilot.SUPPORTED_MNEMONICS:
        raise RuntimeError("the layers below changed; unwind-trap/ must be reviewed")
    for mod in (linked, jump_tables, fs):
        mod._ut_is_trap, mod._ut_regions, mod._ut_in_fragment = _is_trap, _Regions, _in_fragment
    patched = jump_tables._patched

    # decoding: regions instead of one range, and no successor after a trap. The first edit is that of the switch layer,
    # whose edited copy of this function is replaced in the closure that calls it.
    decode = patched(linked, core._decode, (
        '                bad("indirect_branch", f"{m} {insn.op_str}")\n',
        '                if rva in fn.switches:\n'
        '                    todo.extend(fn.switches[rva].targets)\n'
        '                    break\n'
        '                bad("indirect_branch", f"{m} {insn.op_str}")\n'),
        ('    code = img.read(fn.rva, fn.end - fn.rva)\n', '    regions = _ut_regions(self, fn)\n'),
        ('            if not fn.rva <= rva < fn.end:\n', '            region = regions.find(rva)\n            if region is None:\n'),
        ('            off = rva - fn.rva\n', '            start, code = region\n            off = rva - start\n'),
        ('elif fn.rva <= target < fn.end and target != fn.rva:', 'elif target != fn.rva and regions.find(target) is not None:'),
        ('            if m == "ret":\n', '            if m == "ret" or _ut_is_trap(fn, insn):\n'))
    names = adapter._decode.__code__.co_freevars
    if "decode" not in names:
        raise RuntimeError("the switch layer changed; unwind-trap/ must be reviewed")
    adapter._decode.__closure__[names.index("decode")].cell_contents = decode

    # the stack proof: a trap ends the path before states are compared, so any proven depth may arrive there
    core._flow = adapter._flow = fs._flow = patched(fs, fs._flow, (
        '        old = states.get(rva)\n',
        '        if _ut_is_trap(fn, fn.insns.get(rva)):\n'
        '            states.setdefault(rva, new)\n'
        '            continue\n'
        '        old = states.get(rva)\n'))

    # the value prover behind switches and pointer calls
    prover = jump_tables._Prover
    prover._successors = patched(jump_tables, prover._successors, (
        '    if m == "ret":\n', '    if m == "ret" or _ut_is_trap(fn, insn):\n'))
    prover.table = patched(jump_tables, prover.table, (
        'if not self.fn.rva < t < limit or t in self.begins:',
        'if (not self.fn.rva < t < limit or t in self.begins) and not _ut_in_fragment(self.fn, t):'))

    lift_below, emit_below = pilot._lift_single_instruction, linked._emit_function

    def lift_one(insn, fn_name, start, end, addrs, *rest):
        if bytes(insn.bytes) in TRAPS:
            return [f'x64_trap(st, "guest {TRAPS[bytes(insn.bytes)]} trap");']
        if insn.mnemonic in pilot._JCC_MNEMONICS and insn.operands[0].type == cs.X86_OP_IMM:
            target = insn.operands[0].imm
            if target in addrs and not start <= target < end:       # into or out of a fragment; decoding has checked it
                start, end = target, target + 1
        return lift_below(insn, fn_name, start, end, addrs, *rest)

    def emit_function(fn, by_rva, deep, base, opt) -> str:
        """Instructions are printed by address. If a fragment lies in front of the function, start with a jump to the entry."""
        text = emit_below(fn, by_rva, deep, base, opt)
        notes = [f"    /* fn 0x{fn.rva:x}: eh_model {EH_MODEL} */\n"] if getattr(fn, "ut_handler", None) is not None else []
        used = [f"0x{a:x}-0x{b:x}" for a, (b, _) in sorted(getattr(fn, "ut_fragments", {}).items())]
        notes += [f"    /* fn 0x{fn.rva:x}: split fragments {' '.join(used)} */\n"] if used else []

        def after(anchor: str, new: str) -> None:
            nonlocal text
            if text.count(anchor) != 1:
                raise RuntimeError("upstream _emit_function changed; unwind-trap/ must be reviewed")
            text = text.replace(anchor, anchor + new)

        if min(fn.insns) < fn.rva:
            label = f"L_{base + fn.rva:x}"
            if f"\n{label}: ;\n" not in text:
                first = fn.rva
                while linked._is_nop(fn.insns[first]):  # not printed; what follows was decoded, as a nop has a successor
                    first += fn.insns[first].size
                insn = fn.insns[first]
                line = f"\nL_{base + first:x}: ;\n" if f"\nL_{base + first:x}: ;\n" in text else \
                    f"\n    /* 0x{first:x}: {insn.mnemonic} {insn.op_str} */\n"
                if text.count(line) != 1:
                    raise RuntimeError("upstream _emit_function changed; unwind-trap/ must be reviewed")
                text = text.replace(line, f"\n{label}: ;{line}")
            after('x64_trap(st, "guest stack exhausted");\n' if opt else "    X64State *const st = ctx; (void)mem; (void)rsp;\n",
                  f"    goto {label};\n")
        if any(_is_trap(fn, i) for i in fn.insns.values()):         # a function may consist of nothing else
            after("    X64State regs, *const st = &regs;\n" if opt else "    X64State *const st = ctx; (void)mem; (void)rsp;\n",
                  "    (void)st; (void)ra;\n")
        if notes:
            after("uint64_t rsp, uint64_t ra) {\n", "".join(notes))
        return text

    pilot._lift_single_instruction, linked._emit_function = lift_one, emit_function

    class UnwindTrapAnalyzer(parent):
        def __init__(self, image) -> None:
            super().__init__(image)
            self.ut_options, self.ut_unwind = _options, UnwindIndex(image)

        def _bounds(self, rva: int):
            end, covered, bad = super()._bounds(rva)
            out, rf = [], self.image.runtime_function(rva)
            for i in bad:
                if i.code == "exception_handler" and self.ut_options.allow_eh_no_unwind:
                    try:
                        self.ut_unwind.info(rf)
                    except BadUnwind as exc:
                        out.append(Issue("bad_unwind", rva, str(exc)))
                elif i.code == "chained_unwind" and self.ut_options.chained_unwind:
                    out.append(self.ut_unwind.fragment_issue(rf, rva, "not a function entry:"))
                else:
                    out.append(i)
            return end, covered, out

        def _check_operands(self, fn, rva: int, insn) -> None:
            if not self.ut_options.trap_insns or insn.mnemonic not in TRAPS.values():
                return super()._check_operands(fn, rva, insn)

            def bad(code: str, detail: str) -> None:
                fn.issues.append(Issue(code, rva, f"{insn.mnemonic}: {detail}"))

            if bytes(insn.bytes) not in TRAPS:
                return bad("unsupported", f"redundant prefix in {bytes(insn.bytes).hex()}")
            if self.image.has_base_reloc(rva, rva + insn.size):
                return bad("absolute_address", "instruction holds a load-address-dependent value")
            first = fn.rva
            while first != rva and first in fn.insns and linked._is_nop(fn.insns[first]):
                first += fn.insns[first].size
            if first == rva and insn.mnemonic == "int3":
                bad("unsupported", "a function that starts with int3 may be padding")

        def _decode(self, fn) -> None:
            rf, chained = self.image.runtime_function(fn.rva), self.ut_options.chained_unwind
            fn.ut_traps = self.ut_options.trap_insns
            fn.ut_unwind = self.ut_unwind if chained and rf is not None else None
            fn.ut_handler = self.ut_unwind.info(rf).handler if rf is not None and self.ut_options.allow_eh_no_unwind \
                and self.image.read(rf.unwind, 1)[0] >> 3 else None
            super()._decode(fn)
            if chained:
                for site, target in sorted([*fn.calls.items(), *fn.tails.items()]):
                    other = self.image.runtime_function(target)
                    if self.ut_unwind.is_chained(other):
                        fn.issues.append(self.ut_unwind.fragment_issue(other, site, f"{fn.insns[site].mnemonic} into"))
            for rva, insn in fn.insns.items():          # a fragment is printed after the function, so it cannot continue there
                if rva < fn.rva == rva + insn.size and insn.mnemonic not in ("jmp", "ret") and not _is_trap(fn, insn):
                    fn.issues.append(Issue("bad_flow", rva, "a split fragment runs into the start of its function"))

        def _closed(self, roots):
            """dispatch/ follows arguments through a closure with a second analyzer, of its own class. That one refuses what
            only this layer accepts and then loses the callees, so closures that use this layer get one of this class."""
            if any(_uses_layer(fn) for fn in linked.Analyzer.closure(self, roots)):
                if not hasattr(self, "_ut_deep"):
                    self._ut_deep, self._ut_results = UnwindTrapAnalyzer(self.image), {}
                    self._ut_deep.ut_options = self.ut_options
                    self._ut_deep.rules, self._ut_deep.follow, self._ut_deep.probe = self.rules, True, self.probe
                before = {k: self.__dict__.pop(k) for k in ("_deep", "_deep_results") if k in self.__dict__}
                self._deep, self._deep_results = self._ut_deep, self._ut_results
                try:
                    return super()._closed(roots)
                finally:
                    del self._deep, self._deep_results
                    self.__dict__.update(before)
            return super()._closed(roots)

    class UnwindTrapProbeAnalyzer(UnwindTrapAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    cb.CombinedAnalyzer = ct.ad.Analyzer = UnwindTrapAnalyzer
    for layer in (ct, pr, dp, at, ve, av, ie, ix, fs):
        layer.Analyzer = UnwindTrapAnalyzer
    for layer in (dp, at, ve, av, ix, fs):
        layer.ProbeAnalyzer = UnwindTrapProbeAnalyzer
    _set()
    return UnwindTrapAnalyzer, UnwindTrapProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


# ---------------------------------------------------------------- API

def features(text: str) -> Dict[str, object]:
    """What generated C uses of this layer. For a Program: features("".join(u.c_source for u in plan.units.values()))."""
    eh = re.findall(rf"/\* fn (0x[0-9a-f]+): eh_model {EH_MODEL} \*/", text)
    split = re.findall(r"/\* fn (0x[0-9a-f]+): split fragments ([^*]+) \*/", text)
    out: Dict[str, object] = {"trap_terminators": len(re.findall(r'x64_trap\(st, "guest (?:int3|ud2) trap"\);', text)),
                              "split_functions": {f: parts.split() for f, parts in split}}
    if eh:
        out.update(eh_model=EH_MODEL, eh_functions=eh)
    return out


def _finish(res: Result, used: Options) -> Result:
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "unwind_trap", "api_version": API_VERSION, "frame_stack_api_version": fs.API_VERSION,
        **used._asdict(), **features(res.c_source)})


def check(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds."""
    return fs.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return fs.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return fs.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return fs.opportunities(source, ranges, strict=strict)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return fs.check_conditional(source, rules, exports=exports, ranges=ranges)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "ut_", header_name: str = "unwind_trap.h", optimize: bool = True) -> Result:
    return _finish(fs.translate(source, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize), _options)


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "ut_",
                          header_name: str = "unwind_trap.h", optimize: bool = True) -> Result:
    return _finish(fs.translate_conditional(source, rules, exports=exports, ranges=ranges, prefix=prefix,
                                            header_name=header_name, optimize=optimize), _options)


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "ut_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    """Translate and compile together with c_files, which include TRANSLATED_H."""
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize), c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None, prefix: str = "ut_",
                      flags: Sequence[str] = (), optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate_conditional(source, rules, exports=exports, prefix=prefix, header_name=out.name + ".h",
                                        optimize=optimize), c_files, out, flags)
