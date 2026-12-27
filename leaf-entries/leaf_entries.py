#!/usr/bin/env python3
"""Verified Win64 leaf functions without `.pdata` as function entries. Opt-in backend on top of
../object-calls/object_calls.py; nothing changes unless this module is chosen.

    import leaf_entries as le
    prog = le.program("x.exe")                     # wide_entry.Program: plan, compile_each, link as before
    prog = le.closed_program("x.exe")              # closed_calls.Program: plan_closed, context as before
    modules.Program("x.exe", backend=".../leaf_entries.py")
    le.is_verified_leaf("x.exe", 0x1230)           # and le.why_not_leaf(): None, or the reason

The Win64 ABI lets compilers leave a leaf function out of `.pdata`, so no table says that a function starts there. The
layers below translate such a function when it is called directly, but refuse its address (`lea`) and calls through a
pointer or method table. Here an address counts as a function entry, in addition to the known ones, if the bytes prove a
complete leaf function and nothing suggests that the address is a label inside other code. See README.md for the rules.
Every answer depends only on the image, the address and the function that uses it, never on what was analyzed before.
"""

from __future__ import annotations

import bisect
import contextlib
import importlib.util
import itertools
import pathlib
import sys
from typing import Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_OBJECT_CALLS_VERSIONS = {"1.0"}
MAX_LEAF_BYTES = 4096          # longest leaf, and how far back enclosing code is looked for
MAX_LEAF_CLOSURE = 64          # leaves one leaf may depend on through tail jumps and taken addresses
_MAX_RECORDS = 4096            # kept per image; everything kept depends only on its address, so forgetting is harmless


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


oc = _load("_leaf_object_calls", HERE.parent / "object-calls" / "object_calls.py")
if oc.API_VERSION not in _OBJECT_CALLS_VERSIONS:
    raise RuntimeError(f"object-calls API {oc.API_VERSION} has not been reviewed for leaf-entries/")
globals().update({k: v for k, v in vars(oc).items() if not k.startswith("_") and k not in (
    "HERE", "API_VERSION", "annotations", "program", "closed_program", "disagreement")})      # same API as the layer below
av, jump_tables, dp, ct, cb, linked, pilot, cs = oc.av, oc.jump_tables, oc.dp, oc.ct, oc.cb, oc.linked, oc.pilot, oc.cs
PEImage, Issue, Result, PointerCall = av.PEImage, av.Issue, av.Result, av.PointerCall
Unproven = jump_tables.Unproven
_STOPS = {"ret", "int3", "ud2", "hlt"}
# tails of the multi-byte NOPs compilers and assemblers pad with; more 66/2e prefixes only make them longer
_NOP_TAILS = tuple(map(bytes.fromhex, ("0f1f00", "0f1f4000", "0f1f440000", "0f1f8000000000", "0f1f840000000000")))


# ---------------------------------------------------------------- the proof for one address

class _LeafProof(oc.Analyzer.__mro__[1]):
    """address-values and everything below it, with its own strict entries. Looks at one possible leaf at a time and
    reports what the leaf still needs instead of deciding it: other code addresses it takes."""

    def __init__(self, image) -> None:
        super().__init__(image)
        self.rules = {}                                        # never a caller's choice
        self.leas: Set[int] = set()

    def _bounds(self, rva: int):
        end, covered, bad = super()._bounds(rva)
        return min(end, rva + MAX_LEAF_BYTES), covered, bad

    def _decode(self, fn) -> None:
        super()._decode(fn)
        self.leas = set()
        for i in list(fn.issues):
            t = _lea_target(self.image, fn, i)
            if t is not None:
                self.leas.add(t)
                fn.issues.remove(i)


class _Record(NamedTuple):
    """What the bytes at an address say if a function started there. Compact, because many are kept."""
    why: Optional[str]                         # None: a leaf, provided that `needs` are functions
    end: int                                   # end of the last decoded instruction
    code: Tuple[Tuple[int, int], ...]          # (address, size) of the instructions its control flow reaches
    tails: FrozenSet[int]                      # tail jumps out of it that go to no known entry
    leas: FrozenSet[int]                       # code addresses it takes that are no known entry


def _lea_target(image, fn, issue) -> Optional[int]:
    """The target of a refused `lea r64, [rip + code]`."""
    insn = fn.insns.get(issue.rva) if issue.code == "code_address" else None
    return av._is_candidate_code_lea(image, issue.rva, insn) if insn is not None else None


class LeafVerifier:
    """All answers for one image. `within` names the function whose code is being analyzed."""

    def __init__(self, image) -> None:
        self.image = image
        self.proof = _LeafProof(image)
        self.known: FrozenSet[int] = self.proof._entries()     # exports, .pdata starts, CFG table
        self.lone = sorted(t for t in self.known if image.runtime_function(t) is None)
        self.ends = [f.end for f in image.runtime_functions]
        self.records: Dict[int, _Record] = {}
        self.answers: Dict[int, Optional[str]] = {}
        self.kept: Tuple[Dict[int, Optional[str]], Dict[int, Optional[str]]] = {}, {}      # of _boundary and _alone
        self.behind: Dict[int, int] = {}                       # of _behind_padding
        self.callers: List[object] = []

    @contextlib.contextmanager
    def within(self, fn) -> Iterator[None]:
        self.callers.append(fn)
        try:
            yield
        finally:
            self.callers.pop()

    # ---- the public answer ----
    def why_not(self, t: int, caller_fn=None) -> Optional[str]:
        """None if t is a verified leaf entry for code in caller_fn, else the first reason against it."""
        if type(t) is not int or t < 0:
            return "not an address in the image"
        if caller_fn is not None and t != caller_fn.rva and (caller_fn.rva < t < caller_fn.end or t in caller_fn.insns):
            return "a label inside the function that uses it"
        if t not in self.answers:
            self.answers[t] = self._decide(t)
        return self.answers[t]

    def accepts(self, t: int) -> bool:
        """For the function being analyzed right now."""
        return self.why_not(t, self.callers[-1] if self.callers else None) is None

    @staticmethod
    def _keep(kept: Dict[int, Optional[str]], compute, t: int) -> Optional[str]:
        if t not in kept:
            why = compute(t)
            if len(kept) >= 16 * _MAX_RECORDS:
                kept.clear()
            kept[t] = why
        return kept[t]

    # ---- where a function may start ----
    def _boundary(self, t: int) -> Optional[str]:
        return self._keep(self.kept[0], self._find_boundary, t)

    def _find_boundary(self, t: int) -> Optional[str]:
        img = self.image
        sect = img.section_at(t)
        if sect is None or not sect.is_code:
            return "not in an executable section"
        if sect.flags & 0x80000000:
            return "the code section is writable"
        if t >= sect.rva + sect.raw_size:
            return "not in the file"
        rf = img.runtime_function(t)
        if rf is not None:
            return f"inside the .pdata range of 0x{rf.begin:x}"
        if self._skip_padding(t, t + 1) != t:
            return "starts with padding"                       # so it is not the end of the padding, where a function starts
        if t == sect.rva or self._gap(t) == t:
            return None
        if t % 16:
            return "not 16-byte aligned"
        before = img.read(max(sect.rva, t - 8), t - max(sect.rva, t - 8))
        if before[-1] not in (0xCC, 0x90) and not before.endswith(_NOP_TAILS):
            return "no padding in front of it"
        return None

    def _gap(self, t: int) -> int:
        """Start of the bytes around t that no .pdata entry covers."""
        i = bisect.bisect_right(self.ends, t) - 1
        return max(self.image.section_at(t).rva, self.ends[i] if i >= 0 else 0)

    def _skip_padding(self, at: int, stop: int) -> int:
        """The first address from `at` that is neither int3 nor nop, or something >= stop."""
        sect = self.image.section_at(at)
        while at < stop and at < sect.end:
            code = self.image.read(at, min(15, sect.end - at))
            if code[0] == 0xCC:
                at += 1
                continue
            insn = next(self.proof._md.disasm(code, 0, 1), None)
            if insn is None or not linked._is_nop(insn):
                break
            at += insn.size
        return at

    def _behind_padding(self, at: int) -> int:
        """Where the next function could start: the end of the padding at `at`, searched no further than any use needs."""
        if at not in self.behind:
            if len(self.behind) >= 16 * _MAX_RECORDS:
                self.behind.clear()
            self.behind[at] = self._skip_padding(at, at + MAX_LEAF_BYTES)
        return self.behind[at]

    # ---- one possible function ----
    def record(self, u: int) -> _Record:
        got = self.records.get(u)
        if got is None:
            if len(self.records) >= _MAX_RECORDS:
                self.records.clear()
            fn = self.proof.function(u)
            leas = self.proof.leas
            self.proof.functions.clear()
            self.proof.leas = set()
            got = self.records[u] = _Record(
                self._shape(fn), max((r + i.size for r, i in fn.insns.items()), default=u), self._reached(fn),
                frozenset(t for t in fn.tails.values() if t not in self.known), frozenset(leas - self.known))
        return got

    def _shape(self, fn) -> Optional[str]:
        """Why this is not a Win64 leaf, looking at nothing but its own instructions."""
        if fn.issues:
            i = fn.issues[0]
            return f"{i.code} at 0x{i.rva:x}: {i.detail}"
        if not fn.insns:
            return "no instruction"
        # _check_leaf has passed; the same again, and what it does not look at
        if fn.calls or fn.pointer_calls or fn.depth or fn.written & (linked._NONVOLATILE | {"rsp"}):
            return "no_unwind: not a Win64 leaf"
        if not fn.tails and not fn.pointer_tails and not any(i.mnemonic == "ret" for i in fn.insns.values()):
            return "never returns"
        for r, insn in fn.insns.items():
            if insn.mnemonic == "ret" and insn.operands:
                return f"ret with an operand at 0x{r:x}"
            if insn.mnemonic != "vzeroupper" and not linked._is_nop(insn):
                try:
                    written = {insn.reg_name(w) for w in insn.regs_access()[1]}
                except cs.CsError:
                    return f"unknown register use at 0x{r:x}"
                if any(w[:3] in ("xmm", "ymm", "zmm") and int(w[3:]) >= 6 for w in written):
                    return f"no_unwind: writes a nonvolatile vector register at 0x{r:x}"
        return None

    def _reached(self, fn) -> Tuple[Tuple[int, int], ...]:
        """Decoding continues behind int3 and similar; real control flow does not."""
        seen, todo = set(), [fn.rva]
        while todo:
            r = todo.pop()
            insn = fn.insns.get(r)
            if insn is None or r in seen:
                continue
            seen.add(r)
            m = insn.mnemonic
            if m == "jmp" or m in pilot._JCC_MNEMONICS:
                if insn.operands[0].type == cs.X86_OP_IMM:
                    todo.append(insn.operands[0].imm - self.image.image_base)
                elif r in fn.switches:
                    todo += fn.switches[r].targets
            if m != "jmp" and m not in _STOPS:
                todo.append(r + insn.size)
        return tuple(sorted((r, fn.insns[r].size) for r in seen))

    # ---- code around it ----
    def _enclosing(self, t: int) -> Optional[int]:
        """A place before t, in the same bytes without .pdata, whose code would contain t if a function started there,
        or which takes the address of t and so may use it as a label.
        Every plausible start in reach is tried, whether or not anything refers to it, so the answer has no history."""
        lo = max(self._gap(t), t - MAX_LEAF_BYTES + 1)
        starts = {u for u in range((lo + 15) & ~15, t, 16) if self._boundary(u) is None}
        starts |= {u for u in self.lone[bisect.bisect_left(self.lone, lo):bisect.bisect_left(self.lone, t)]}
        if lo == self._gap(t):
            starts.add(self._behind_padding(lo))
        todo, seen = sorted(starts), set()
        while todo:
            u = todo.pop()
            if u >= t or u in seen:
                continue
            seen.add(u)
            rec = self.record(u)
            if t in rec.leas:                                  # `lea reg, [label]` followed by a computed jump looks like this
                return u
            if rec.why is None:
                if t < rec.end:
                    return u
                todo.append(self._behind_padding(rec.end))     # what follows a complete leaf is another possible start
            else:
                i = bisect.bisect_right(rec.code, (t, 16)) - 1
                if i >= 0 and t < sum(rec.code[i]):
                    return u
        return None

    def _alone(self, t: int) -> Optional[str]:
        """Everything about t except the functions it refers to."""
        return self._keep(self.kept[1], self._find_alone, t)

    def _find_alone(self, t: int) -> Optional[str]:
        why = self._boundary(t)
        if why is None:
            why = self.record(t).why
        if why is None:
            u = self._enclosing(t)
            why = None if u is None else f"a label of the code that starts at 0x{u:x}"
        return why

    def _decide(self, t: int) -> Optional[str]:
        """Follow tail jumps and taken addresses to other leaves. All must be verified, without a cycle."""
        needs: Dict[int, FrozenSet[int]] = {}
        todo = [t]
        while todo:
            u = todo.pop()
            if u in needs:
                continue
            if len(needs) >= MAX_LEAF_CLOSURE:
                return f"depends on more than {MAX_LEAF_CLOSURE} other leaves"
            why = self._alone(u)
            rec = self.record(u) if why is None else None
            if rec is not None and rec.leas:
                end = super(_LeafProof, self.proof)._bounds(u)[0]           # as in the unit of u itself
                own = sorted(x for x in rec.leas if u <= x < end)
                why = f"takes the address of a label inside itself (0x{own[0]:x})" if own else None
            if why is not None:
                return why if u == t else f"needs 0x{u:x}, which is not a leaf entry: {why}"
            needs[u] = rec.tails | rec.leas
            todo += sorted(needs[u])
        while needs:
            free = [u for u, n in needs.items() if not n & needs.keys()]
            if not free:
                return "refers to itself through other leaves"
            for u in free:
                del needs[u]
        return None


def _verifier(image) -> LeafVerifier:
    """One per image, kept on the image itself."""
    v = vars(image).get("_leaf_entries_verifier")
    if v is None or type(v) is not LeafVerifier:
        v = image._leaf_entries_verifier = LeafVerifier(image)
    return v


class _Entries(frozenset):
    """The known entries. `in` also accepts a verified leaf; iteration and set operations see only the known ones."""
    verifier: LeafVerifier

    def __contains__(self, t) -> bool:
        return frozenset.__contains__(self, t) or self.verifier.accepts(t)


# ---------------------------------------------------------------- installation in the private stack

class _LeafLayer:
    """Mixed into an analyzer class: its entries include verified leaves."""

    def is_verified_leaf(self, rva: int, caller_fn=None) -> bool:
        return _verifier(self.image).why_not(rva, caller_fn) is None

    _verified_leaf = is_verified_leaf

    def _entries(self):
        if not hasattr(self, "_leaf_known"):
            self._leaf_known = _Entries(super()._entries())
            self._leaf_known.verifier = _verifier(self.image)
        return self._leaf_known

    def _decode(self, fn) -> None:
        v = _verifier(self.image)
        with v.within(fn):
            super()._decode(fn)
            left = {i.rva: _lea_target(self.image, fn, i) for i in fn.issues if i.code == "code_address"}
            if not left:
                return
            # a label that is only compared: address-values must see the leaves it is compared with as code addresses too
            leaves = {r: t for r, t in _code_leas(self.image, fn) if t not in v.known and t in fn.function_addresses}
            if leaves and None not in left.values() and av._prove_code_values(self.image, fn, {**leaves, **left})[0]:
                fn.issues[:] = [i for i in fn.issues if i.code != "code_address"]
            for n, i in enumerate(fn.issues):
                if i.code == "code_address" and left.get(i.rva) is not None:
                    fn.issues[n] = Issue(i.code, i.rva, f"{i.detail}; no leaf entry: {v.why_not(left[i.rva], fn)}")


def _code_leas(image, fn) -> Iterator[Tuple[int, int]]:
    for r, insn in fn.insns.items():
        t = av._is_candidate_code_lea(image, r, insn) if insn.mnemonic == "lea" else None
        if t is not None:
            yield r, t


def _install():
    objects = cb.CombinedAnalyzer
    if objects is not oc.Analyzer:
        raise RuntimeError("object-calls is not the outermost layer")

    class RawLeafAnalyzer(_LeafLayer, objects.__mro__[1]):
        """The layers below object-calls; used to look into callees."""

    class LeafEntryAnalyzer(_LeafLayer, objects):
        def _raw(self):
            if not hasattr(self, "_object_raw") or len(self._object_raw.functions) > 512:
                self._object_raw = RawLeafAnalyzer(self.image)
                self._object_raw.rules = {}
            return self._object_raw

        def _closed(self, roots):
            """dispatch would make a plain analyzer of its own here. It would not know the leaves, and would miss the callees
            of calls that only object-calls can prove."""
            if not hasattr(self, "_deep"):
                self._deep = LeafEntryAnalyzer(self.image)     # only its function() is used, as in closed-calls
                self._deep.rules, self._deep.follow, self._deep.probe = self.rules, True, self.probe
                self._deep_results = {}
            fns = super()._closed(roots)
            have = {f.rva for f in fns or ()}
            return fns if all(t in have for f in fns or () for t in f.targets) else None

    targets = oc.Interpreter.targets

    def targets_within(self, fn, rva: int, st):
        with _verifier(self.image).within(fn):                 # fn may be a callee of the function being proven
            return targets(self, fn, rva, st)

    oc.Interpreter.targets = targets_within
    cb.CombinedAnalyzer = ct.ad.Analyzer = ct.Analyzer = av.pr.Analyzer = dp.Analyzer = av.at.Analyzer = av.ve.Analyzer = \
        av.Analyzer = oc.Analyzer = LeafEntryAnalyzer
    return LeafEntryAnalyzer


Analyzer = _install()


# ---------------------------------------------------------------- API

def _image(source):
    return source if isinstance(source, PEImage) else PEImage(source)


def why_not_leaf(source, rva: int, caller_fn=None) -> Optional[str]:
    """None if rva is a verified leaf entry, else the reason why it is not."""
    return _verifier(_image(source)).why_not(rva, caller_fn)


def is_verified_leaf(source, rva: int, caller_fn=None) -> bool:
    return why_not_leaf(source, rva, caller_fn) is None


def leaf_entries(image, functions: Iterable) -> List[int]:
    """The leaves without any record that the given analyzed functions take the address of or reach through a pointer."""
    known = _verifier(image).known
    return sorted({t for f in functions for t in itertools.chain(f.function_addresses, *(
        p.targets for p in itertools.chain(f.pointer_calls.values(), f.pointer_tails.values()) if p.kind != "import"))
        if t not in known})


def check(source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return av.check(source, exports=exports, ranges=ranges)


def check_ranges(source, ranges: Iterable[Tuple[int, int]]) -> list:
    return av.check_ranges(source, ranges)


def find_calls(source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return av.find_calls(source, exports=exports, ranges=ranges)


def translate(source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (), prefix: str = "le_",
              header_name: str = "leaf_entries.h", optimize: bool = True) -> Result:
    """All or nothing, like the layers below. The manifest lists the leaves whose entry was verified here."""
    img = _image(source)
    res = av.translate(img, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize)
    fns = Analyzer(img).closure(dp._roots(img, exports, ranges))
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "leaf_entries", "api_version": API_VERSION, "object_calls_api_version": oc.API_VERSION,
        "verified_leaf_entries": [f"0x{t:x}" for t in leaf_entries(img, fns)]})


def build(source, c_files, output, *, exports: Optional[Sequence[str]] = None, prefix: str = "le_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    """Link an arm64 executable. The C files include TRANSLATED_H. Nothing is written on refusal."""
    out = pathlib.Path(output)
    return av._build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize), c_files, out, flags)


class _Backend:
    """This module, however it was imported."""
    def __getattr__(self, name):
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


def program(source, **options):
    """wide_entry.Program (separate compilation, imports, heap, many arguments)."""
    return oc.wide_entry().Program(source, backend=_Backend(), **options)


def closed_program(source, **options):
    """closed_calls.Program: also follows the four register arguments between the functions of a closed program."""
    return oc.closed_calls().Program(source, backend=_Backend(), **options)
