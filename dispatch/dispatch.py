#!/usr/bin/env python3
"""Calls whose target is chosen at run time, on top of ../precision/precision.py.

Strict (default). Same API as precision.py, so it can replace it. Targets must be proven from the file:

    issues = check("x.exe", exports=["f"])
    reps   = check_ranges("x.exe", [(0x1000, 0x1040)])
    result = translate("x.exe", exports=["f"])          # Result(.c_source, .h_source, .manifest)
    exe    = build("x.exe", ["harness.c"], "out/app")

Conditional, only through separately named functions. The caller names the functions a call may reach; the generated code
compares the run-time value with exactly those and stops on anything else:

    rules  = {"*": ["cb_add", "cb_mul"], 0x1234: [0x1500]}      # call-site RVA -> export names or function RVAs
    result = translate_conditional("x.exe", rules, exports=["f"])

    opportunities("x.exe", ranges)       # which strictly refused ranges are held back only by such calls; not coverage
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib.util
import itertools
import pathlib
import re
import subprocess
import sys
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_PRECISION_VERSIONS = {"1.0"}


def _private_precision():
    """A fresh precision with its whole stack; sys.path and modules others imported are put back."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("_dispatch_precision", HERE.parent / "precision" / "precision.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _PRECISION_VERSIONS:
        raise RuntimeError(f"precision API {mod.API_VERSION} has not been reviewed for dispatch/")
    return mod


pr = _private_precision()
ct, bo, cb, linked, pilot, cs, integ = pr.ct, pr.bo, pr.cb, pr.linked, pr.pilot, pr.cs, pr.integ
jump_tables = ct.jump_tables
PEImage, PEError, Issue, RangeReport, LiftError, Result = (
    pr.PEImage, pr.PEError, pr.Issue, pr.RangeReport, pr.LiftError, pr.Result)
BITOP_MNEMONICS, PRECISION_MNEMONICS, ESTIMATE_MNEMONICS = pr.BITOP_MNEMONICS, pr.PRECISION_MNEMONICS, pr.ESTIMATE_MNEMONICS
CFLAGS, SWITCH_ISSUE, CALL_ISSUE, set_estimates = list(pr.CFLAGS), pr.SWITCH_ISSUE, pr.CALL_ISSUE, pr.set_estimates
JumpTable, PointerCall, find_switches = pr.JumpTable, pr.PointerCall, pr.find_switches
Unproven = ct.Unproven
RULE_ISSUE = "bad_dispatch"
CONDITIONAL, PROBE = "conditional", "probe"      # PointerCall kinds that are not proofs
ARG_REGS = ("rcx", "rdx", "r8", "r9")
MAX_ARG_VALUES = 64            # values followed per argument
MAX_CLOSED_FUNCTIONS = 128     # largest closure in which arguments are followed from callers to callees
Source = Union[PEImage, str, pathlib.Path, bytes]
Rules = Mapping[Union[str, int], Sequence[Union[str, int]]]
Args = Dict[str, Tuple[FrozenSet[int], Optional[frozenset]]]      # register -> (every value, where they came from)
_DYNAMIC = {CALL_ISSUE, SWITCH_ISSUE, "indirect_branch"}

_rules: Dict[Union[str, int], Tuple[int, ...]] = {}               # only set inside translate_conditional()
_TAIL = 1 << 41                # stands for "the callee of this jump" while the unchanged emitter runs


class _Prover(ct._CallProver):
    """The call prover, starting with what every caller is known to pass."""
    args: Args = {}

    def entry_state(self):
        st = jump_tables._State()
        for reg, (values, src) in self.args.items():
            sym = self.fn.rva, reg, "argument"
            st.loc[reg] = st.define(sym, values)
            if src:
                self.source[sym] = src
        return st

    run = jump_tables._patched(jump_tables, jump_tables._Prover.run, (
        "{(-1, 0, fn.rva): _State()}", "{(-1, 0, fn.rva): self.entry_state()}"))

    def resolve(self, rva: int, states, entries) -> PointerCall:
        try:
            p = self.pointer_call(rva, states, entries)[0]
            return dataclasses.replace(p, kind="argument") if self.args else p     # it failed without the callers' values
        except Unproven:
            # `if (f == a || f == b) f();` with the addresses of a and b taken in this function
            if rva not in states:
                raise
            insn, st = self.fn.insns[rva], states[rva].copy()
            _, r, src = self._read(insn, rva, insn.operands[0], st)
            found, base = jump_tables._values(r, ct.MAX_TARGETS), self.image.image_base
            if src or not found or insn.operands[0].size != 8 or not all(
                    v - base in entries and v - base in self.fn.function_addresses for v in found):
                raise
            return PointerCall(rva, "checked", (), tuple(sorted(v - base for v in found)))

    def arguments(self, rva: int, states) -> Args:
        out: Args = {}
        if rva in states:
            st = states[rva]
            for reg in ARG_REGS:
                e = st.loc.get(reg)
                values = e and jump_tables._values(st.range(e), MAX_ARG_VALUES)
                if values:
                    out[reg] = values, self.source.get(e[0]) or None
        return out


def _join_args(a: Optional[Args], b: Args) -> Args:
    if a is None:
        return b
    out: Args = {}
    for reg in a.keys() & b.keys():
        values = a[reg][0] | b[reg][0]
        if len(values) <= MAX_ARG_VALUES:
            src = a[reg][1] and b[reg][1] and a[reg][1] | b[reg][1]
            out[reg] = values, src or None
    return out


def _install():
    """Extend the private stack: function records, analyzer and emitter. Nothing outside this module sees these changes."""
    parent, record, emit = cb.CombinedAnalyzer, linked.Function, linked._emit_function

    @dataclasses.dataclass
    class Function(record):
        pointer_tails: Dict[int, PointerCall] = dataclasses.field(default_factory=dict)       # jump RVA -> callees
        arguments: Dict[int, Args] = dataclasses.field(default_factory=dict)                  # call site -> known arguments
        function_addresses: set = dataclasses.field(default_factory=set)                      # taken with lea

        @property
        def targets(self) -> List[int]:
            return sorted(set(super().targets).union(*(p.targets for p in self.pointer_tails.values())))

        def sites(self) -> List[Tuple[int, Tuple[int, ...]]]:
            return [(r, (t,)) for r, t in itertools.chain(self.calls.items(), self.tails.items())] + [
                (r, p.targets) for r, p in itertools.chain(self.pointer_calls.items(), self.pointer_tails.items())]

    def operand(insn) -> str:
        op = insn.operands[0]
        if op.type == cs.X86_OP_REG:
            return f"st->{pilot._reg_info(insn, op.reg, '')[0]}"
        return f"x64_load64(st, {pilot._mem_addr_expr(insn, op, '')})"

    class DispatchAnalyzer(parent):
        probe = False              # True only in opportunities()
        thorough = False           # also follow arguments when a root is refused anyway; for reports

        def __init__(self, image) -> None:
            super().__init__(image)
            self.rules = dict(_rules)
            self.known_args: Args = {}
            self.follow = False    # record arguments, for the closed-program proof

        def site_problem(self, fn, rva: int) -> Optional[str]:
            """Why a call or jump cannot be dispatched to internal functions even with a list of targets."""
            insn = fn.insns[rva]
            op = insn.operands[0]
            if op.size != 8:
                return "not a 64-bit target"
            if op.type == cs.X86_OP_MEM:
                if op.mem.segment or insn.prefix[3] == 0x67 or not (op.mem.base or op.mem.index):
                    return "unsupported address form"
                if op.mem.base and insn.reg_name(op.mem.base) == "rip":
                    why = self._data_problem(rva + insn.size + op.mem.disp, 8)
                    if why:
                        return "import or loader-managed pointer: " + why[1]
            return None

        def _decode(self, fn) -> None:
            super()._decode(fn)
            entries, base = self._entries(), self.image.image_base

            def taken(i) -> bool:
                """`lea reg, [function]`: the value is exact because the image always has its preferred base. Calling it
                still needs a proof, and reading from it stops in the load check."""
                insn = fn.insns.get(i.rva)
                if i.code != "code_address" or insn is None or insn.mnemonic != "lea" or insn.operands[0].size != 8:
                    return False
                t = insn.address + insn.size + insn.operands[1].mem.disp - base
                if t in entries:
                    fn.function_addresses.add(t)
                return t in entries

            for rva, insn in fn.insns.items():             # including those the layer below has already settled
                taken(Issue("code_address", rva, "")) if insn.mnemonic == "lea" and insn.operands[1].mem.base \
                    and insn.reg_name(insn.operands[1].mem.base) == "rip" else None
            fn.issues[:] = [i for i in fn.issues if not taken(i)]
            open_sites = sorted({i.rva for i in fn.issues if i.code in (CALL_ISSUE, SWITCH_ISSUE) and i.rva in fn.insns})
            if open_sites or self.follow:
                prover = _Prover(linked, self, fn, self._table_problem, self._begins())
                prover.args = self.known_args
                try:
                    states = prover.run()
                except Unproven:
                    states = {}
                for r in open_sites:
                    try:
                        p = prover.resolve(r, states, entries)
                    except Unproven:
                        p = self._chosen(fn, r)
                    if p is not None:
                        self._settle(fn, r, p)
                if self.follow:
                    fn.arguments = {r: prover.arguments(r, states) for r, _ in fn.sites()}

        def _settle(self, fn, r: int, p: PointerCall) -> None:
            (fn.pointer_calls if fn.insns[r].mnemonic == "call" else fn.pointer_tails)[r] = p
            fn.issues[:] = [i for i in fn.issues if not (i.rva == r and i.code in _DYNAMIC)]
            fn.data |= set(p.entries)
            insn = fn.insns[r]
            op = insn.operands[0]
            if op.type == cs.X86_OP_MEM and op.mem.base and insn.reg_name(op.mem.base) == "rip":
                fn.data.add(r + insn.size + op.mem.disp)

        def _chosen(self, fn, r: int) -> Optional[PointerCall]:
            """The caller's own list for this site, if there is one. Jumps may be switches, so "*" does not cover them."""
            rule = self.rules.get(r, self.rules.get("*") if fn.insns[r].mnemonic == "call" else None)
            if not (rule or self.probe) or self.site_problem(fn, r):
                return None
            return PointerCall(r, CONDITIONAL, (), rule) if rule else PointerCall(r, PROBE, (), ())

        def _flow(self, fn) -> None:
            tails = fn.tails
            fn.tails = {**tails, **{r: _TAIL + r for r in fn.pointer_tails}}
            try:
                super()._flow(fn)
            finally:
                fn.tails = tails

        def _translate(self, fn) -> None:
            super()._translate(fn)
            for r in fn.pointer_tails:
                fn.touched |= set(re.findall(r"st->(r\w+)", operand(fn.insns[r])))
            if fn.pointer_calls or fn.pointer_tails or self.follow:
                prover = _Prover(linked, self, fn, None)   # the proof and the generated code must agree on what is written
                for rva, stmts in fn.stmts.items():
                    for reg in set(itertools.chain.from_iterable(jump_tables._ASSIGN.findall(s) for s in stmts)):
                        if reg != "rsp" and reg not in prover.gpr_writes(fn.insns[rva]):
                            fn.issues.append(Issue(CALL_ISSUE, rva, f"unexpected write to {reg}"))

        # ---- whole closures ----
        def closure(self, roots: Iterable[int]) -> list:
            """Everything the roots reach. If only dynamic calls lack a proof, follow function pointers and method tables
            from callers to callees: apart from the roots, only code in this closure can call these functions."""
            roots = list(roots)
            fns = super().closure(roots)
            codes = {i.code for f in fns for i in f.issues}
            top = set(roots)
            weak = codes or any(p.kind in (CONDITIONAL, PROBE) for f in fns if f.rva not in top
                                for p in itertools.chain(f.pointer_calls.values(), f.pointer_tails.values()))
            if weak and codes <= _DYNAMIC and len(fns) <= MAX_CLOSED_FUNCTIONS \
                    and (self.thorough or not any(f.issues for f in fns if f.rva in top)):
                fns = self._closed(roots) or fns
            return self._stack_arguments(fns)

        def _closed(self, roots) -> Optional[list]:
            if not hasattr(self, "_deep"):
                self._deep = DispatchAnalyzer(self.image)
                self._deep.rules, self._deep.follow, self._deep.probe = self.rules, True, self.probe
                self._deep_results: Dict[tuple, Function] = {}
            args: Dict[int, Args] = {r: {} for r in roots}     # {} means: called with anything
            out, todo, steps = {}, list(args), 0
            while todo:
                rva = todo.pop()
                steps += 1
                if steps > 16 * MAX_CLOSED_FUNCTIONS or len(args) > MAX_CLOSED_FUNCTIONS:
                    return None
                key = rva, tuple(sorted((k, v[0], v[1] or frozenset()) for k, v in args[rva].items()))
                if key not in self._deep_results:
                    if len(self._deep_results) > 8 * MAX_CLOSED_FUNCTIONS:
                        self._deep_results.clear()
                    self._deep.known_args = args[rva]
                    self._deep.functions.pop(rva, None)
                    self._deep_results[key] = self._deep.function(rva)
                fn = out[rva] = self._deep_results[key]
                for site, targets in fn.sites():
                    for t in targets:
                        old = args.get(t)
                        new = _join_args(old, fn.arguments.get(site, {}))
                        if new != old:                         # sets only grow and are bounded, so this ends
                            args[t] = new
                            todo.append(t)
            return [self.function(r) if r in roots else out[r] for r in sorted(out)]

        def _stack_arguments(self, fns) -> list:
            """The layer below checks what tail callees read above the return address, but does not know pointer tails."""
            by_rva, out = {f.rva: f for f in fns}, []
            for f in fns:
                seen, todo = set(), [t for p in f.pointer_tails.values() for t in p.targets]
                while todo:
                    g = by_rva[todo.pop()]
                    if g.rva not in seen:
                        seen.add(g.rva)
                        todo += list(g.tails.values()) + [t for p in g.pointer_tails.values() for t in p.targets]
                far = [g for g in seen if by_rva[g].reach > linked.ARG_LIMIT]
                if far:
                    f = dataclasses.replace(f, issues=[*f.issues, Issue(
                        "too_many_args", f.rva, f"tail callee 0x{far[0]:x} reads more than {linked.WRAPPER_ARGS} arguments")])
                out.append(f)
            return out

    def emit_function(fn, by_rva, deep, base, opt) -> str:
        tails = fn.tails
        fn.tails = {**tails, **{r: _TAIL + r for r in fn.pointer_tails}}
        try:
            text = emit(fn, by_rva, deep, base, opt)
        finally:
            fn.tails = tails

        def once(old: str, new: str) -> None:
            nonlocal text
            if text.count(old) != 1:
                raise RuntimeError("upstream _emit_function changed; dispatch/ must be reviewed")
            text = text.replace(old, new)

        for r, p in fn.pointer_tails.items():
            insn = fn.insns[r]
            head = f"    /* 0x{r:x}: {insn.mnemonic} {insn.op_str} */\n"
            once(head, f"{head}    const uint64_t callee_{r:x} = {operand(insn)};\n")
            line = "(ctx, mem, st->rsp, ra); return;"
            once(f"    fn_{_TAIL + r:x}{line}\n", "\n".join([
                f"    switch (callee_{r:x}) {{", *(f"        case 0x{base + t:x}ULL: fn_{t:x}{line}" for t in p.targets),
                '        default: x64_trap(st, "call target was not proven");', "    }", ""]))
        for r, p in itertools.chain(fn.pointer_calls.items(), fn.pointer_tails.items()):
            if p.kind == PROBE:
                raise RuntimeError("a probe must never be translated")
            if p.kind == CONDITIONAL:                          # not a proof: the default arm is a normal outcome
                a = text.index(f"    switch (callee_{r:x}) {{")
                old = 'x64_trap(st, "call target was not proven");'
                b = text.index(old, a)
                text = (f'{text[:b]}x64_trap(st, callee_{r:x} ? "call target is not in the allowed set" '
                        f': "call target is null");{text[b + len(old):]}')
        return text

    if hasattr(record, "pointer_tails"):
        raise RuntimeError("dispatch support is already installed in this module instance")
    linked.Function, linked._emit_function = Function, emit_function
    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = pr.Analyzer = DispatchAnalyzer
    return DispatchAnalyzer


Analyzer = _install()


def _image(source: Source) -> PEImage:
    return source if isinstance(source, PEImage) else PEImage(source)


def entry_point(source: Source) -> int:
    """RVA of the program's own entry function, 0 if there is none. Not a root unless an export or range names it."""
    img = _image(source)
    return img._file("<I", img._file("<I", 0x3C)[0] + 24 + 16)[0]


# ---------------------------------------------------------------- strict API

def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds. PEError only for an unusable file."""
    return pr.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    """Per-range reports (start_rva, end_rva exclusive); bad ranges are reported, not raised. Always strict."""
    return pr.check_ranges(source, ranges)


def _roots(img: PEImage, exports, ranges) -> List[int]:
    return [img.exports[n] for n in (exports if exports is not None else () if ranges else sorted(img.exports))
            if n in img.exports] + [a for a, _ in ranges]


def report(functions) -> List[Dict[str, object]]:
    """One record per indirect call or function-pointer jump. "proven" is False for caller-chosen targets."""
    out = []
    for fn in functions:
        f = f"0x{fn.rva:x}"
        for what, found in (("call", fn.pointer_calls), ("jump", fn.pointer_tails)):
            out += [{"function": f, "site": what, "proven": p.kind != CONDITIONAL, **p.to_dict()} for p in found.values()]
        out += [{"function": f, "site": "call" if i.code == CALL_ISSUE else "jump", "proven": False,
                 "call": f"0x{i.rva:x}", "reason": i.detail} for i in fn.issues if i.code in (CALL_ISSUE, SWITCH_ISSUE)]
    return sorted(out, key=lambda d: (int(d["call"], 16), d["function"]))


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    """Every indirect call and unproven indirect jump in the chosen code and what it calls: targets, or the "reason"."""
    img = _image(source)
    an = cb.CombinedAnalyzer(img)
    an.thorough = True
    return report(an.closure(_roots(img, exports, ranges)))


@contextlib.contextmanager
def _one_analyzer(img: PEImage):
    """Every layer analyzes the same code again for its part of the manifest; let them share one analyzer meanwhile."""
    cls = cb.CombinedAnalyzer
    shared = cls(img)
    cb.CombinedAnalyzer = lambda image: shared if image is img else cls(image)
    try:
        yield
    finally:
        cb.CombinedAnalyzer = cls


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "dp_", header_name: str = "dispatch.h", optimize: bool = True) -> Result:
    """All or nothing: raises LiftError listing every problem. Every call target is proven."""
    img = _image(source)
    with _one_analyzer(img):
        res = pr.translate(img, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize)
        calls = find_calls(img, exports=exports, ranges=ranges)
    base = img.image_base
    names = "\n".join(f"#define {prefix}addr_{re.sub(r'[^A-Za-z0-9_]', '_', n)} 0x{base + r:x}ULL"
                      for n, r in sorted(img.exports.items()))
    at = res.h_source.rindex("#endif")
    header = f"{res.h_source[:at]}/* guest addresses of the exports: values to pass, never host pointers */\n{names}\n{res.h_source[at:]}"
    return Result(res.c_source, header, {
        **res.manifest, "translator": "dispatch", "api_version": API_VERSION, "precision_api_version": pr.API_VERSION,
        "pointer_calls": calls, "conditional": any(not c["proven"] for c in calls)})


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "dp_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    """Link an arm64 executable. The C files include TRANSLATED_H. Nothing is written on refusal."""
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize),
                  c_files, out, flags)


# ---------------------------------------------------------------- conditional API

def _resolve_rules(img: PEImage, rules: Rules) -> Dict[Union[str, int], Tuple[int, ...]]:
    entries, out, bad = Analyzer(img)._entries(), {}, []
    if not isinstance(rules, Mapping) or not rules:
        bad.append(Issue(RULE_ISSUE, 0, "no rules given"))
        rules = {}
    for site, targets in rules.items():
        where = site if type(site) is int else 0
        if site != "*" and type(site) is not int:
            bad.append(Issue(RULE_ISSUE, 0, f"{site!r} is neither a call-site RVA nor '*'"))
        if isinstance(targets, (str, bytes)) or not isinstance(targets, Iterable):
            bad.append(Issue(RULE_ISSUE, where, "targets must be a list"))
            continue
        found = set()
        for t in targets:
            rva = img.exports.get(t) if isinstance(t, str) else t if type(t) is int else None
            if rva is None or rva not in entries:
                bad.append(Issue(RULE_ISSUE, where, f"{hex(t) if type(t) is int else repr(t)} is not a known internal function"))
            else:
                found.add(rva)
        if not found or len(found) > ct.MAX_TARGETS:
            bad.append(Issue(RULE_ISSUE, where, f"needs 1 to {ct.MAX_TARGETS} valid targets"))
        out[site] = tuple(sorted(found))
    if bad:
        raise LiftError(bad)
    return out


@contextlib.contextmanager
def _active(rules):
    global _rules
    saved, _rules = _rules, rules
    try:
        yield
    finally:
        _rules = saved


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "dp_", header_name: str = "dispatch.h",
                          optimize: bool = True) -> Result:
    """Like translate(), but a call without a proof may reach the functions listed for it. Each must be a known internal
    function that can be translated itself. Any other run-time value stops the program. Proven calls ignore the rules.
    manifest["conditional"] tells whether a rule was used; such a result says nothing about strict coverage."""
    img = _image(source)
    with _active(_resolve_rules(img, rules)):
        res = translate(img, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize)
        used = {int(c["call"], 16) for c in res.manifest["pointer_calls"] if not c["proven"]}
        unused = sorted(s for s in _rules if s != "*" and s not in used)
    if unused:
        raise LiftError([Issue(RULE_ISSUE, s, "no unproven call or jump here in the translated code") for s in unused])
    return res


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    try:
        translate_conditional(source, rules, exports=exports, ranges=ranges)
        return []
    except LiftError as exc:
        return list(exc.issues)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None, prefix: str = "dp_",
                      flags: Sequence[str] = (), optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate_conditional(source, rules, exports=exports, prefix=prefix, header_name=out.name + ".h",
                                        optimize=optimize), c_files, out, flags)


# ---------------------------------------------------------------- measurement aid

class ProbeAnalyzer(Analyzer):
    """Treats every call without a proof as reaching nothing, so that all other checks still run. Never translates."""
    probe = True

    def function(self, rva: int):
        fn = self.functions.get(rva)
        if fn is None:
            fn = super().function(rva)
            fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
        return fn


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    """For each range: "strict" (translatable now), "calls_only" (only internal-looking calls without a proof are in the
    way), "calls_and_jumps" (also jumps, which may be unproven switches), or "blocked" (something else as well).
    The unknown callees are not examined, so everything except "strict" is an upper bound and not coverage.
    strict: an analyzer to reuse for the strict answer, such as a scan's own bounded subclass of cb.CombinedAnalyzer."""
    img, out = _image(source), []
    strict, probe = strict or Analyzer(img), ProbeAnalyzer(img)
    for a, b in ranges:
        rec: Dict[str, object] = {"start_rva": f"0x{a:x}", "end_rva": f"0x{b:x}"}
        if strict.check_range(a, b).compatible:
            out.append({**rec, "class": "strict", "sites": []})
            continue
        # insns are dropped, so take the end of the function from .pdata; without it the range must match exactly
        sect, rf = img.section_at(a), img.runtime_function(a)
        blockers, sites = set(), []
        if sect is None or not a < b <= sect.end or rf is None or rf.begin != a or b < rf.end \
                or not probe._is_padding(rf.end, b):
            blockers.add("bad_range")
        else:
            try:
                fns = probe.closure([a])
                blockers = {i.code for f in fns for i in f.issues}
                sites = [("call", p.call) for f in fns for p in f.pointer_calls.values() if p.kind == PROBE] + [
                    ("jump", p.call) for f in fns for p in f.pointer_tails.values() if p.kind == PROBE]
            except LiftError as exc:
                blockers = {i.code for i in exc.issues}
        kind = "blocked" if blockers or not sites else \
            "calls_and_jumps" if any(k == "jump" for k, _ in sites) else "calls_only"
        out.append({**rec, "class": kind, "sites": [{"site": k, "rva": f"0x{r:x}"} for k, r in sorted(set(sites))],
                    "other_blockers": sorted(blockers)})
    return out


def main() -> int:
    import argparse
    import json
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("image")
    ap.add_argument("--export", action="append", dest="exports")
    ap.add_argument("--cflag", action="append", default=[])
    ap.add_argument("--baseline", action="store_true", help="generate unoptimized code")
    ap.add_argument("--no-estimates", action="store_true", help="refuse rcp and rsqrt")
    ap.add_argument("--conditional", metavar="RULES.json", help='{"*": ["export"], "0x1234": ["0x1500"]}')
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--calls", action="store_true", help="list indirect calls and jumps; always strict")
    mode.add_argument("--output", metavar="FILE.c")
    mode.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"))
    o = ap.parse_args()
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
    except (LiftError, PEError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
