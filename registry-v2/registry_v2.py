#!/usr/bin/env python3
"""Unified dynamic-dispatch & strict runtime stack on a single private address-values v1.1 stack.

Composes WITHOUT modifying any sibling folder:
  1. isa-coverage/isa_extra.py    (lzcnt, blsi, shld, btc, lock btr, vmovntps, optional pause)
  2. isa-extended/isa_extended.py (adcx, adox, reg-reg xchg, [lock] cmpxchg16b/8b, lock bts/btc/sub/xor,
                                   pext, pdep, sarx, shrd, prefetch*, rep stosb/w/d/q,
                                   plus 3 lower-layer soundness fixes)
  3. leaf-entries/leaf_entries.py (verified Win64 leaf entries without .pdata — including in
                                   registry relocation/export/guard/code-address evidence)
  4. tls-runtime/tls_runtime.py   (five gs: TEB/TLS reads + DIR_TLS startup callbacks + atomic TLS RMW,
                                   with strict enable_tls and analysis-only allow_callbacks_deferred=True)
  5. win32-imports/win32_imports.py (185 functions / 561 DLL pairs + wide 32-arg entries + bounded guest heap)
  6. registry/registry.py semantics (opt-in dynamic_calls=True guest-address switch dispatch registry;
                                     NEVER summed with strict coverage)

Default is strict mode: dynamic_calls=False, enable_tls=True, enable_leaves=True, allow_callbacks_deferred=False.
"""

from __future__ import annotations

import bisect
import contextlib
import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import sys
from typing import Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_AV_VERSIONS = {"1.1"}
_IE_VERSIONS = {"1.0"}
_IX_VERSIONS = {"1.0"}
_TR_VERSIONS = {"1.0"}
_WI_VERSIONS = {"1.0"}

REGISTRY = 0  # RVA 0 is the PE header, never a function: it stands for the dispatch registry
EVIDENCE = ("export", "relocation", "guard table", "code address")
_OPEN = {"unproven_call", "unproven_switch", "indirect_branch"}

MAX_LEAF_BYTES = 4096
MAX_LEAF_CLOSURE = 64
_MAX_RECORDS = 4096
_STOPS = {"ret", "int3", "ud2", "hlt"}
_NOP_TAILS = tuple(map(bytes.fromhex, (
    "0f1f00", "0f1f4000", "0f1f440000", "0f1f8000000000", "0f1f840000000000",
)))


def _load_private(name: str, path: pathlib.Path):
    resolved = path.resolve()
    before_mods = dict(sys.modules)
    before_path = list(sys.path)
    try:
        sys.path.insert(0, str(resolved.parent))
        spec = importlib.util.spec_from_file_location(name, resolved)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before_mods)
        sys.path[:] = before_path
    return mod


# 1. Load tls_runtime privately -> provides our SINGLE private address-values v1.1 stack.
_tr = _load_private("_rv2_tls_runtime", HERE.parent / "tls-runtime" / "tls_runtime.py")
if _tr.API_VERSION not in _TR_VERSIONS:
    raise RuntimeError(f"tls-runtime API {_tr.API_VERSION} not reviewed for registry-v2/")
if _tr.av.API_VERSION not in _AV_VERSIONS:
    raise RuntimeError(f"address-values API {_tr.av.API_VERSION} not reviewed for registry-v2/")

# 2. Load isa_extra privately (we rebind its stack refs to _tr's stack before calling _ie._install()).
_ie = _load_private("_rv2_isa_extra", HERE.parent / "isa-coverage" / "isa_extra.py")
if _ie.API_VERSION not in _IE_VERSIONS:
    raise RuntimeError(f"isa-coverage API {_ie.API_VERSION} not reviewed for registry-v2/")

# 3. Load isa_extended privately (we rebind its stack refs to _tr's stack and _ie before calling _ix._install()).
_ix = _load_private("_rv2_isa_extended", HERE.parent / "isa-extended" / "isa_extended.py")
if _ix.API_VERSION not in _IX_VERSIONS:
    raise RuntimeError(f"isa-extended API {_ix.API_VERSION} not reviewed for registry-v2/")

# 4. Load win32_imports privately (separate compilation + wide-entry 32 + bounded heap + 185/561 import table).
_wi = _load_private("_rv2_win32_imports", HERE.parent / "win32-imports" / "win32_imports.py")
if _wi.API_VERSION not in _WI_VERSIONS:
    raise RuntimeError(f"win32-imports API {_wi.API_VERSION} not reviewed for registry-v2/")

# Re-export the single unified private address-values v1.1 stack.
av = _tr.av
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
mv = _tr.mv
hp, im, md = _wi.hp, _wi.im, _wi.md
Plan, ImportUnit, IMPORT_ISSUE = md.Plan, im.ImportUnit, im.IMPORT_ISSUE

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

# Exported ISA / TLS / Win32 constants.
PURE_ISA_MNEMONICS: frozenset[str] = _ie.PURE_ISA_MNEMONICS
HINT_MNEMONICS: frozenset[str] = _ie.HINT_MNEMONICS
EXTENDED_MNEMONICS: frozenset[str] = _ix.EXTENDED_MNEMONICS
NEW_MNEMONICS: frozenset[str] = _ie.NEW_MNEMONICS | _ix.EXTENDED_MNEMONICS
TLSValidationError = _tr.TLSValidationError
TLSInfo = _tr.TLSInfo
TLS_WINDOW_BASE = _tr.TLS_WINDOW_BASE
TLS_ARRAY_BASE = _tr.TLS_ARRAY_BASE
TEB_BASE = _tr.TEB_BASE
TLS_BLOCK_BASE = _tr.TLS_BLOCK_BASE
THREAD_ID_BASE = _tr.THREAD_ID_BASE
CALLBACK_ISSUE = _tr.CALLBACK_ISSUE
DEFERRED_ISSUE = _tr.DEFERRED_ISSUE
SUPPORTED_IMPORTS = _wi.SUPPORTED
ADDED_IMPORTS = _wi.ADDED
CLOCK_MODES = _wi.CLOCK_MODES
DEFAULT_MAX_ARGS = _wi.DEFAULT_MAX_ARGS
DEFAULT_HEAP = _wi.DEFAULT_HEAP
PROCESS_HEAP = _wi.PROCESS_HEAP
TLS_SLOTS = _wi.TLS_SLOTS

# Runtime/lift gating flags (default True; switched by context managers or Program).
_RUNTIME_TLS_ENABLED = True
_LIFT_TLS_ENABLED = True


def set_pause(enabled: bool) -> None:
    _ie.set_pause(enabled)


def pause_enabled() -> bool:
    return _ie.pause_enabled()


@contextlib.contextmanager
def _tls_mode(enabled: bool, deferred: bool = False):
    global _LIFT_TLS_ENABLED, _RUNTIME_TLS_ENABLED
    old_lift, old_rt = _LIFT_TLS_ENABLED, _RUNTIME_TLS_ENABLED
    _LIFT_TLS_ENABLED = bool(enabled)
    _RUNTIME_TLS_ENABLED = bool(enabled)
    try:
        with _tr._deferral(deferred or not enabled):
            yield
    finally:
        _LIFT_TLS_ENABLED = old_lift
        _RUNTIME_TLS_ENABLED = old_rt


# ---------------------------------------------------------------- registry dataclasses & errors

@dataclasses.dataclass(frozen=True)
class DynamicUnit(md.Unit):
    """A unit that dispatches at run time or takes the address of functions."""
    dynamic_calls: Tuple[int, ...] = ()
    dynamic_jumps: Tuple[int, ...] = ()              # tail calls through a pointer
    takes: Tuple[int, ...] = ()                      # functions and imports whose address this code can produce


@dataclasses.dataclass(frozen=True)
class RegistryUnit(md.Unit):
    members: Tuple[dict, ...] = ()                   # {"rva", "name", "evidence"}
    excluded: Tuple[int, ...] = ()
    unresolved: Tuple[dict, ...] = ()                # relocated pointers to code that is not a known function start


class LinkError(_wi.LinkError):
    """As in win32-imports; .missing[REGISTRY] means that the registry object itself is not linked."""

    def __init__(self, missing, problems=(), names=None) -> None:
        super().__init__(missing, problems, names)
        self.args = (re.sub(r"\bfunction 0x0 is", "the function registry is", str(self)),)


# ---------------------------------------------------------------- leaf verification on the unified stack

class _Record(NamedTuple):
    why: Optional[str]
    end: int
    code: Tuple[Tuple[int, int], ...]
    tails: FrozenSet[int]
    leas: FrozenSet[int]


def _lea_target(image, fn, issue) -> Optional[int]:
    insn = fn.insns.get(issue.rva) if issue.code == "code_address" else None
    return av._is_candidate_code_lea(image, issue.rva, insn) if insn is not None else None


def _code_leas(image, fn) -> Iterator[Tuple[int, int]]:
    for r, insn in fn.insns.items():
        t = av._is_candidate_code_lea(image, r, insn) if insn.mnemonic == "lea" else None
        if t is not None:
            yield r, t


class _Entries(frozenset):
    """Known entries; `in` also accepts verified Win64 leaf entries."""
    verifier: "LeafVerifier"

    def __contains__(self, t) -> bool:
        return frozenset.__contains__(self, t) or self.verifier.accepts(t)


class LeafVerifier:
    """Leaf entry verifier backed by the unified core analyzer (isa_extended + isa_extra + tls_runtime + address-values)."""

    def __init__(self, image, proof_cls) -> None:
        self.image = image
        self.proof = proof_cls(image)
        self.known: FrozenSet[int] = self.proof._entries()
        self.lone = sorted(t for t in self.known if image.runtime_function(t) is None)
        self.ends = [f.end for f in image.runtime_functions]
        self.records: Dict[int, _Record] = {}
        self.answers: Dict[int, Optional[str]] = {}
        self.kept: Tuple[Dict[int, Optional[str]], Dict[int, Optional[str]]] = {}, {}
        self.behind: Dict[int, int] = {}
        self.callers: List[object] = []

    @contextlib.contextmanager
    def within(self, fn) -> Iterator[None]:
        self.callers.append(fn)
        try:
            yield
        finally:
            self.callers.pop()

    def why_not(self, t: int, caller_fn=None) -> Optional[str]:
        if type(t) is not int or t < 0:
            return "not an address in the image"
        if caller_fn is not None and t != caller_fn.rva and (caller_fn.rva < t < caller_fn.end or t in caller_fn.insns):
            return "a label inside the function that uses it"
        if t not in self.answers:
            self.answers[t] = self._decide(t)
        return self.answers[t]

    def accepts(self, t: int) -> bool:
        return self.why_not(t, self.callers[-1] if self.callers else None) is None

    @staticmethod
    def _keep(kept: Dict[int, Optional[str]], compute, t: int) -> Optional[str]:
        if t not in kept:
            why = compute(t)
            if len(kept) >= 16 * _MAX_RECORDS:
                kept.clear()
            kept[t] = why
        return kept[t]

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
            return "starts with padding"
        if t == sect.rva or self._gap(t) == t:
            return None
        if t % 16:
            return "not 16-byte aligned"
        before = img.read(max(sect.rva, t - 8), t - max(sect.rva, t - 8))
        if before[-1] not in (0xCC, 0x90) and not before.endswith(_NOP_TAILS):
            return "no padding in front of it"
        return None

    def _gap(self, t: int) -> int:
        i = bisect.bisect_right(self.ends, t) - 1
        return max(self.image.section_at(t).rva, self.ends[i] if i >= 0 else 0)

    def _skip_padding(self, at: int, stop: int) -> int:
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
        if at not in self.behind:
            if len(self.behind) >= 16 * _MAX_RECORDS:
                self.behind.clear()
            self.behind[at] = self._skip_padding(at, at + MAX_LEAF_BYTES)
        return self.behind[at]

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
                self._shape(fn),
                max((r + i.size for r, i in fn.insns.items()), default=u),
                self._reached(fn),
                frozenset(t for t in fn.tails.values() if t not in self.known),
                frozenset(leas - self.known),
            )
        return got

    def _shape(self, fn) -> Optional[str]:
        if fn.issues:
            i = fn.issues[0]
            return f"{i.code} at 0x{i.rva:x}: {i.detail}"
        if not fn.insns:
            return "no instruction"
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

    def _enclosing(self, t: int) -> Optional[int]:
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
            if t in rec.leas:
                return u
            if rec.why is None:
                if t < rec.end:
                    return u
                todo.append(self._behind_padding(rec.end))
            else:
                i = bisect.bisect_right(rec.code, (t, 16)) - 1
                if i >= 0 and t < sum(rec.code[i]):
                    return u
        return None

    def _alone(self, t: int) -> Optional[str]:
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
                end = self.proof._full_bounds(u)[0]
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


# ---------------------------------------------------------------- install onto the single private stack

def _install():
    # Bind _ie and _ix stack references to _tr's single private address-values v1.1 stack.
    stack_refs = (
        ("av", av),
        ("ve", ve),
        ("at", at),
        ("dp", dp),
        ("pr", pr),
        ("ct", ct),
        ("bo", bo),
        ("cb", cb),
        ("linked", linked),
        ("pilot", pilot),
        ("cs", cs),
        ("integ", integ),
        ("jump_tables", jump_tables),
        ("Issue", Issue),
    )
    for attr, val in stack_refs:
        setattr(_ie, attr, val)
        setattr(_ix, attr, val)
    _ix.ie = _ie

    # Record TlsRuntimeAnalyzer before installing isa_extra + isa_extended.
    tr_cls = _tr.Analyzer
    base_av_cls = tr_cls.__mro__[1]

    # Gate tls_runtime's lift_one and flag_step on _LIFT_TLS_ENABLED so enable_tls=False refuses gs: everywhere.
    tr_lift_one = pilot._lift_single_instruction
    tr_flag_step = linked._flag_step

    def _gated_tr_lift(insn, *args, **kwargs):
        if not _LIFT_TLS_ENABLED and _tr.teb_load(insn) is not None:
            raise pilot.UnsupportedInstructionError(
                args[0] if args else "", insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                "gs: TEB/TLS read disabled",
            )
        return tr_lift_one(insn, *args, **kwargs)

    def _gated_tr_flags(insn, undef, kind):
        if not _LIFT_TLS_ENABLED and _tr.teb_load(insn) is not None:
            return undef, kind
        return tr_flag_step(insn, undef, kind)

    pilot._lift_single_instruction = _gated_tr_lift
    linked._flag_step = _gated_tr_flags

    # Gate TlsRuntimeAnalyzer on self.tls_enabled (default True).
    orig_tr_init = tr_cls.__init__
    orig_tr_fn = tr_cls.function
    orig_tr_closure = tr_cls.closure
    orig_tr_check_ops = tr_cls._check_operands

    tr_cls.tls_enabled = True

    def _gated_tr_init(self, image, *args, **kwargs):
        orig_tr_init(self, image, *args, **kwargs)
        self.tls_enabled = bool(type(self).tls_enabled)
        if not self.tls_enabled:
            self._tls_error = None
            self._tls = None
            self._tls_callbacks = ()
            self.tls_deferred = True

    def _gated_tr_function(self, rva: int):
        if not self.tls_enabled:
            return base_av_cls.function(self, rva)
        return orig_tr_fn(self, rva)

    def _gated_tr_closure(self, roots):
        if not self.tls_enabled:
            return base_av_cls.closure(self, roots)
        return orig_tr_closure(self, roots)

    def _gated_tr_check_ops(self, fn, rva: int, insn) -> None:
        if not self.tls_enabled:
            return base_av_cls._check_operands(self, fn, rva, insn)
        return orig_tr_check_ops(self, fn, rva, insn)

    tr_cls.__init__ = _gated_tr_init
    tr_cls.function = _gated_tr_function
    tr_cls.closure = _gated_tr_closure
    tr_cls._check_operands = _gated_tr_check_ops

    # Install isa_extra onto the single private stack (on top of TlsRuntimeAnalyzer).
    _ie._install()

    # Install isa_extended on top of isa_extra (includes the 3 lower-layer soundness fixes).
    ix_cls, _ix_probe_cls = _ix._install()

    # Keep jump_tables._Prover.gpr_writes in sync with dp._Prover.gpr_writes.
    if jump_tables._Prover is not dp._Prover:
        jump_tables._Prover.gpr_writes = dp._Prover.gpr_writes

    # Gate runtime_head TLS constants when _RUNTIME_TLS_ENABLED is False so
    # enable_tls=False emits X64TLS_PRESENT 0 with zero callback prototypes or #error.
    tr_runtime_head = cb._combined_runtime_head

    def _gated_runtime_head(*, prefix, pe_sha256, **rest) -> str:
        if not _RUNTIME_TLS_ENABLED:
            had = pe_sha256 in _tr._TLS_CACHE
            saved = _tr._TLS_CACHE.get(pe_sha256)
            _tr._TLS_CACHE[pe_sha256] = None
            try:
                return tr_runtime_head(prefix=prefix, pe_sha256=pe_sha256, **rest)
            finally:
                if had:
                    _tr._TLS_CACHE[pe_sha256] = saved
                else:
                    _tr._TLS_CACHE.pop(pe_sha256, None)
        return tr_runtime_head(prefix=prefix, pe_sha256=pe_sha256, **rest)

    cb._combined_runtime_head = _gated_runtime_head

    # Build _LeafProofBase + UnifiedV2Analyzer on top of IsaExtendedAnalyzer.
    class _LeafProofBase(ix_cls):
        """Core analyzer (isa_extended + isa_extra + tls_runtime + address-values) for proving one candidate leaf."""

        def __init__(self, image) -> None:
            super().__init__(image)
            self.rules = {}
            self.leas: Set[int] = set()

        def _full_bounds(self, rva: int):
            return super()._bounds(rva)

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

    _proof_cls_cache: Dict[Tuple[bool, bool], type] = {}

    def _get_proof_cls(tls_enabled: bool, tls_deferred: bool) -> type:
        key = (bool(tls_enabled), bool(tls_deferred))
        cls = _proof_cls_cache.get(key)
        if cls is None:
            cls = type(
                f"_LeafProofV2_t{int(key[0])}_d{int(key[1])}",
                (_LeafProofBase,),
                {"tls_enabled": key[0], "tls_deferred": key[1]},
            )
            _proof_cls_cache[key] = cls
        return cls

    def _verifier_for(image, tls_enabled: bool, tls_deferred: bool) -> LeafVerifier:
        key = (bool(tls_enabled), bool(tls_deferred), bool(pause_enabled()))
        store = vars(image).get("_rv2_leaf_verifiers")
        if store is None:
            store = {}
            image._rv2_leaf_verifiers = store
        v = store.get(key)
        if v is None:
            v = LeafVerifier(image, _get_proof_cls(key[0], key[1]))
            dp_hook = vars(image).get("_rv2_fast_dp")
            if dp_hook is not None:
                v.proof._data_problem = dp_hook.__get__(v.proof, type(v.proof))
            store[key] = v
        return v

    class UnifiedV2Analyzer(ix_cls):
        """isa_extended + isa_extra + tls_runtime + leaf_entries on top of address-values v1.1."""

        tls_enabled = True
        tls_deferred = False
        leaves_enabled = True

        def _leaf_verifier(self) -> LeafVerifier:
            return _verifier_for(self.image, self.tls_enabled, self.tls_deferred)

        def is_verified_leaf(self, rva: int, caller_fn=None) -> bool:
            if not self.leaves_enabled:
                return False
            return self._leaf_verifier().why_not(rva, caller_fn) is None

        _verified_leaf = is_verified_leaf

        def _entries(self):
            if not self.leaves_enabled:
                return super()._entries()
            key = (self.tls_enabled, self.tls_deferred, bool(pause_enabled()))
            cache = getattr(self, "_rv2_entries_cache", None)
            if cache is None:
                cache = {}
                self._rv2_entries_cache = cache
            if key not in cache:
                ent = _Entries(super()._entries())
                ent.verifier = self._leaf_verifier()
                cache[key] = ent
            return cache[key]

        def _decode(self, fn) -> None:
            if not self.leaves_enabled:
                super()._decode(fn)
                return
            v = self._leaf_verifier()
            with v.within(fn):
                super()._decode(fn)
                left = {i.rva: _lea_target(self.image, fn, i) for i in fn.issues if i.code == "code_address"}
                if not left:
                    return
                leaves = {r: t for r, t in _code_leas(self.image, fn) if t not in v.known and t in fn.function_addresses}
                if leaves and None not in left.values() and av._prove_code_values(self.image, fn, {**leaves, **left})[0]:
                    fn.issues[:] = [i for i in fn.issues if i.code != "code_address"]
                for n, i in enumerate(fn.issues):
                    if i.code == "code_address" and left.get(i.rva) is not None:
                        fn.issues[n] = Issue(i.code, i.rva, f"{i.detail}; no leaf entry: {v.why_not(left[i.rva], fn)}")

    cb.CombinedAnalyzer = (
        ct.ad.Analyzer
    ) = ct.Analyzer = pr.Analyzer = dp.Analyzer = at.Analyzer = ve.Analyzer = av.Analyzer = UnifiedV2Analyzer
    return UnifiedV2Analyzer, ix_cls, tr_cls, _verifier_for


Analyzer, IsaExtendedAnalyzer, TlsAnalyzer, _verifier_for = _install()


# ---------------------------------------------------------------- helpers & analyzer class cache

_an_cls_cache: Dict[Tuple[bool, bool, bool], type] = {}


def _analyzer_class(*, enable_tls: bool, enable_leaves: bool, allow_callbacks_deferred: bool) -> type:
    tls_on = bool(enable_tls)
    leaves_on = bool(enable_leaves)
    tls_def = bool(allow_callbacks_deferred or not tls_on)
    key = (tls_on, leaves_on, tls_def)
    cls = _an_cls_cache.get(key)
    if cls is None:
        cls = type(
            f"UnifiedV2Analyzer_t{int(tls_on)}_l{int(leaves_on)}_d{int(tls_def)}",
            (Analyzer,),
            {"tls_enabled": tls_on, "leaves_enabled": leaves_on, "tls_deferred": tls_def},
        )
        _an_cls_cache[key] = cls
    return cls


def _image(source) -> PEImage:
    return source if isinstance(source, PEImage) else PEImage(source)


def _no_deferred_output(img, enable_tls: bool, deferred: bool) -> None:
    if enable_tls and deferred:
        _tr._no_deferred_output(img, True)


def _swap_once(text: str, old: str, new: str, count: int = 1) -> str:
    if text.count(old) != count:
        raise RuntimeError(f"upstream layout changed near {old!r}; registry-v2/ must be reviewed")
    return text.replace(old, new)


def _check_helpers(res: Result) -> None:
    _ie._check_helpers(res)
    if _ix._RUNTIME not in res.c_source:
        raise RuntimeError("the translated source lacks the isa-extended helpers")


def get_tls_info(source, *, allow_callbacks_deferred: bool = False) -> Optional[TLSInfo]:
    return _tr.get_tls_info(_image(source), allow_callbacks_deferred=allow_callbacks_deferred)


def callback_report(source) -> List[Dict[str, object]]:
    img = _image(source)
    info = get_tls_info(img)
    an_cls = _analyzer_class(enable_tls=True, enable_leaves=True, allow_callbacks_deferred=True)
    an = an_cls(img)
    out = []
    with _tls_mode(True, True):
        for n, rva in enumerate(info.callbacks if info else ()):
            issues = [i for f in an.closure([rva]) for i in f.issues]
            out.append({"index": n, "rva": f"0x{rva:x}", "compatible": not issues, "issues": [i.to_dict() for i in issues]})
    return out


def why_not_leaf(
    source,
    rva: int,
    caller_fn=None,
    *,
    enable_tls: bool = True,
    allow_callbacks_deferred: bool = False,
) -> Optional[str]:
    img = _image(source)
    with _tls_mode(enable_tls, allow_callbacks_deferred):
        return _verifier_for(img, enable_tls, allow_callbacks_deferred or not enable_tls).why_not(rva, caller_fn)


def is_verified_leaf(
    source,
    rva: int,
    caller_fn=None,
    *,
    enable_tls: bool = True,
    allow_callbacks_deferred: bool = False,
) -> bool:
    return why_not_leaf(
        source, rva, caller_fn,
        enable_tls=enable_tls,
        allow_callbacks_deferred=allow_callbacks_deferred,
    ) is None


def imports(source, backend=None) -> List[Dict[str, object]]:
    return _wi.imports(source, backend or _Backend())


# ---------------------------------------------------------------- whole-image API

@contextlib.contextmanager
def _with_analyzer(an_cls: type):
    mods = (cb, ct.ad, ct, pr, dp, at, ve, av)
    saved = [getattr(m, "CombinedAnalyzer" if m is cb else "Analyzer") for m in mods]
    for m in mods:
        setattr(m, "CombinedAnalyzer" if m is cb else "Analyzer", an_cls)
    try:
        yield
    finally:
        for m, s in zip(mods, saved):
            setattr(m, "CombinedAnalyzer" if m is cb else "Analyzer", s)


def check(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
    enable_tls: bool = True,
    enable_leaves: bool = True,
    allow_callbacks_deferred: bool = False,
) -> List[Issue]:
    an_cls = _analyzer_class(
        enable_tls=enable_tls, enable_leaves=enable_leaves, allow_callbacks_deferred=allow_callbacks_deferred,
    )
    with _tls_mode(enable_tls, allow_callbacks_deferred), _with_analyzer(an_cls):
        return av.check(source, exports=exports, ranges=ranges)


def check_ranges(
    source: Source,
    ranges: Iterable[Tuple[int, int]],
    *,
    enable_tls: bool = True,
    enable_leaves: bool = True,
    allow_callbacks_deferred: bool = False,
) -> List[RangeReport]:
    an_cls = _analyzer_class(
        enable_tls=enable_tls, enable_leaves=enable_leaves, allow_callbacks_deferred=allow_callbacks_deferred,
    )
    with _tls_mode(enable_tls, allow_callbacks_deferred), _with_analyzer(an_cls):
        return av.check_ranges(source, ranges)


def find_calls(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
    enable_tls: bool = True,
    enable_leaves: bool = True,
    allow_callbacks_deferred: bool = False,
) -> List[Dict[str, object]]:
    an_cls = _analyzer_class(
        enable_tls=enable_tls, enable_leaves=enable_leaves, allow_callbacks_deferred=allow_callbacks_deferred,
    )
    with _tls_mode(enable_tls, allow_callbacks_deferred), _with_analyzer(an_cls):
        return av.find_calls(source, exports=exports, ranges=ranges)


def translate(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
    prefix: str = "rv2_",
    header_name: str = "registry_v2.h",
    optimize: bool = True,
    enable_tls: bool = True,
    enable_leaves: bool = True,
    allow_callbacks_deferred: bool = False,
) -> Result:
    img = _image(source)
    _no_deferred_output(img, enable_tls, allow_callbacks_deferred)
    an_cls = _analyzer_class(
        enable_tls=enable_tls, enable_leaves=enable_leaves, allow_callbacks_deferred=allow_callbacks_deferred,
    )
    with _tls_mode(enable_tls, allow_callbacks_deferred), _with_analyzer(an_cls):
        res = av.translate(img, exports=exports, ranges=ranges, prefix=prefix,
                           header_name=header_name, optimize=optimize)
    _check_helpers(res)
    info = get_tls_info(img) if enable_tls else None
    return Result(
        res.c_source,
        res.h_source,
        {
            **res.manifest,
            "translator": "registry_v2",
            "api_version": API_VERSION,
            "address_values_api_version": av.API_VERSION,
            "isa_extra_api_version": _ie.API_VERSION,
            "isa_extended_api_version": _ix.API_VERSION,
            "tls_runtime_api_version": _tr.API_VERSION,
            "enable_tls": bool(enable_tls),
            "enable_leaves": bool(enable_leaves),
            "pause_enabled": pause_enabled(),
            "tls_callback_status": info.callback_status if info else "none",
        },
    )


class _Backend:
    def __getattr__(self, name):
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


# ---------------------------------------------------------------- unified Program

class Program(_wi.Program):
    """Unified win32_imports.Program backed by isa_extended + isa_extra + leaf_entries + tls_runtime + optional registry.

    Strict default: dynamic_calls=False, enable_tls=True, enable_leaves=True, allow_callbacks_deferred=False.
    With dynamic_calls=True, unproven calls (and fully covered tail jumps) dispatch through the guest-address
    registry switch at RVA 0, and verified non-.pdata leaf entries are recognized in all evidence kinds.
    """

    def __init__(
        self,
        source,
        *,
        dynamic_calls: bool = False,
        enable_tls: bool = True,
        enable_leaves: bool = True,
        allow_callbacks_deferred: bool = False,
        max_args: int = DEFAULT_MAX_ARGS,
        heap_size: int = DEFAULT_HEAP,
        clock_mode: str = "deterministic",
        evidence: Iterable[str] = EVIDENCE,
        exclude: Iterable[Union[str, int]] = (),
        analyzer_class=None,
        **options,
    ) -> None:
        self.dynamic_calls = bool(dynamic_calls)
        self.enable_tls = bool(enable_tls)
        self.enable_leaves = bool(enable_leaves)
        self._pause_snapshot = bool(pause_enabled())
        self.evidence = tuple(sorted(set(evidence)))
        exclude = tuple(exclude)
        if set(self.evidence) - set(EVIDENCE) or not self.evidence:
            raise ValueError(f"evidence must be some of {', '.join(EVIDENCE)}")
        if not self.dynamic_calls and (exclude or set(self.evidence) != set(EVIDENCE)):
            raise ValueError("evidence and exclude need dynamic_calls=True")
        if self.dynamic_calls and options.get("rules"):
            raise ValueError("rules and dynamic_calls cannot be combined")

        img = _image(source)
        if self.enable_tls:
            info = _tr._cached(img)
            if isinstance(info, TLSValidationError):
                raise LiftError([Issue(info.code, 0, info.detail)])
            self.callbacks_deferred = bool(allow_callbacks_deferred and info and info.callbacks)
            self.tls_info = _tr.get_tls_info(img, allow_callbacks_deferred=allow_callbacks_deferred)
        else:
            self.callbacks_deferred = False
            self.tls_info = None

        base_an = _analyzer_class(
            enable_tls=self.enable_tls,
            enable_leaves=self.enable_leaves,
            allow_callbacks_deferred=allow_callbacks_deferred,
        )
        if analyzer_class is None:
            chosen_an = base_an
        else:
            if not issubclass(analyzer_class, Analyzer):
                raise ValueError("analyzer_class must be a subclass of registry_v2.Analyzer")
            chosen_an = type(
                f"Custom_{analyzer_class.__name__}_t{int(self.enable_tls)}_l{int(self.enable_leaves)}_d{int(allow_callbacks_deferred or not self.enable_tls)}",
                (analyzer_class,),
                {
                    "tls_enabled": self.enable_tls,
                    "leaves_enabled": self.enable_leaves,
                    "tls_deferred": bool(allow_callbacks_deferred or not self.enable_tls),
                },
            )

        with _tls_mode(self.enable_tls, allow_callbacks_deferred):
            super().__init__(
                img,
                clock_mode=clock_mode,
                max_args=max_args,
                heap_size=heap_size,
                backend=_Backend(),
                analyzer_class=chosen_an,
                **options,
            )

        self.exclude: Set[int] = set()
        self._thunks: Dict[int, int] = {}
        self._taken: Dict[int, Set[int]] = {}
        self._base_known: FrozenSet[int] = frozenset()
        self.known: FrozenSet[int] = frozenset()

        if not self.dynamic_calls:
            return

        self._thunks = self._import_thunks()
        self._analyzer_class = self._dynamic_analyzer(self._analyzer_class)
        self._an = self._analyzer()
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            entries = self._an._entries()
        self._base_known = frozenset(entries)
        if self.enable_leaves and isinstance(entries, _Entries):
            known = _Entries(self._base_known)
            known.verifier = entries.verifier
            self.known = known
        else:
            self.known = self._base_known
        self.exclude = {self._function(e) for e in exclude}

    # ---- dynamic dispatch analysis ----
    def _function(self, e: Union[str, int]) -> int:
        rva = e if type(e) is int else self.image.exports.get(e)
        if rva is None:
            raise ValueError(f"{repr(e)} is not a known function")
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            ok = (rva in self.known or rva in self.imports)
        if not ok:
            raise ValueError(f"{hex(rva)} is not a known function")
        return rva

    def _import_thunks(self) -> Dict[int, int]:
        """Code that is exactly `jmp qword ptr [slot]` for a mapped win32-imports slot."""
        out: Dict[int, int] = {}
        for s in self.image.sections:
            if not s.is_code:
                continue
            code = self.image.read(s.rva, s.end - s.rva)
            at = code.find(b"\xff\x25")
            while 0 <= at <= len(code) - 6:
                rva = s.rva + at
                slot = rva + 6 + struct.unpack_from("<i", code, at + 2)[0]
                if slot in self.imports and self.imports[slot].supported and self.image.runtime_function(rva) is None:
                    out[rva] = slot
                at = code.find(b"\xff\x25", at + 1)
        return out

    def _dynamic_analyzer(self, parent):
        prog, be, img, _mv = self, self.backend, self.image, self.cb.mv

        class RegistryV2Analyzer(parent):
            """Outermost layer: sees only what every proof below (including isa-extended, tls, leaves) left open."""

            def _entries(self):
                if not hasattr(self, "_registry_entries"):
                    base = super()._entries()
                    merged = frozenset(base) | prog._thunks.keys()
                    if prog.enable_leaves and isinstance(base, _Entries):
                        ent = _Entries(merged)
                        ent.verifier = base.verifier
                        self._registry_entries = ent
                    else:
                        self._registry_entries = merged
                return self._registry_entries

            def _data_problem(self, rva: int, size: int):
                """Relocated pointers in writable data are ordinary data here (preferred base); import slots stay out of reach."""
                why = super()._data_problem(rva, size)
                if why and why[0] == "loader_reloc":
                    sect = img.section_at(rva)
                    if sect is not None and any(a <= rva and rva + size <= b for a, b in _mv.mutable_regions(img, sect)):
                        return None
                return why

            def _covered(self, fn) -> bool:
                """Every byte of the function is decoded or padding, so no case of an unproven switch can be hidden."""
                rf = img.runtime_function(fn.rva)
                if rf is not None:
                    limit = rf.end
                else:
                    later = [e for e in self._entries() if e > fn.rva]
                    limit = min(later + [img.section_at(fn.rva).end])
                at = fn.rva
                for r in sorted(fn.insns):
                    if r > at and not self._is_padding(at, r):
                        return False
                    at = r + fn.insns[r].size
                return at <= limit and self._is_padding(at, limit)

            def _decode(self, fn) -> None:
                super()._decode(fn)
                taken = set(fn.function_addresses)
                for i in list(fn.issues):  # address of a mapped import used as a value
                    insn = fn.insns.get(i.rva)
                    if i.code == "loader_data" and insn is not None and insn.mnemonic == "mov" and insn.operands[0].type == be.cs.X86_OP_REG:
                        slot = im.import_slot(insn, img.image_base, be.cs, prog.imports)
                        if slot is not None and prog.imports[slot].supported:
                            taken.add(slot)
                            fn.issues.remove(i)
                for r in sorted({i.rva for i in fn.issues if i.code in _OPEN and i.rva in fn.insns}):
                    call = fn.insns[r].mnemonic == "call"
                    why = self.site_problem(fn, r)
                    if why is None and not call and not self._covered(fn):
                        why = "may be a switch: some bytes of this function are not explained"
                    if why is None:
                        self._settle(fn, r, be.PointerCall(r, "dynamic", (), (REGISTRY,)))
                    else:
                        fn.issues.append(be.Issue("no_dynamic_call", r, why))
                prog._taken[fn.rva] = taken

        return RegistryV2Analyzer

    # ---- unit generation ----
    def _make(self, start: int, end: Optional[int] = None):
        if self.dynamic_calls and start == REGISTRY and end is None:
            return (self.Issue("no_registry", 0, "the registry is formed by plan()"),)
        self._taken.pop(start, None)
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            unit = super()._make(start, end)
        takes = tuple(sorted(self._taken.pop(start, ())))
        if not self.dynamic_calls or not isinstance(unit, md.Unit) or not (takes or REGISTRY in unit.requires):
            return unit
        text, calls, jumps = unit.c_source, [], []
        sym, entry = re.escape(self.symbol(REGISTRY)), f"0x{self.image.image_base:x}ULL"
        site = re.compile(
            rf"    switch \(callee_([0-9a-f]+)\) \{{\n"
            rf"        case {entry}: ({sym}\(ctx, mem, st->rsp, (?:ra|0x[0-9a-f]+ULL)\);) (break|return);\n"
            r"        default: x64_trap\(st, \"call target was not proven\"\);\n"
            r"    \}\n"
        )

        def dispatch(m) -> str:
            (calls if m.group(3) == "break" else jumps).append(int(m.group(1), 16))
            return (
                f"    ctx->inst->callee = callee_{m.group(1)};\n"
                f"    {m.group(2)}\n"
                + ("    return;\n" if m.group(3) == "return" else "")
            )

        text = site.sub(dispatch, text)
        if f"case {entry}:" in text or bool(calls or jumps) != (REGISTRY in unit.requires):
            raise RuntimeError("the generated dynamic calls differ from the analyzed ones; registry-v2/ must be reviewed")
        fields = {f.name: getattr(unit, f.name) for f in dataclasses.fields(md.Unit)}
        fields.update(
            c_source=text,
            conditional=unit.conditional or bool(calls or jumps),
            impossible=tuple(t for t in unit.impossible if t != REGISTRY),
        )
        return DynamicUnit(**fields, dynamic_calls=tuple(calls), dynamic_jumps=tuple(jumps), takes=takes)

    def unit(self, start: int, end: Optional[int] = None):
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            return super().unit(start, end)

    def measure(self, ranges, *args, **kwargs):
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            return super().measure(ranges, *args, **kwargs)

    # ---- registry formation ----
    def name(self, rva: int) -> str:
        if rva in self.imports:
            return str(self.imports[rva])
        if rva in self._thunks:
            return f"thunk of {self.imports[self._thunks[rva]]}"
        return next((n for n, r in sorted(self.image.exports.items()) if r == rva), "")

    def _file_evidence(self) -> Tuple[Dict[int, Set[str]], List[dict]]:
        img, found, unresolved = self.image, {}, {}
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            if "export" in self.evidence:
                for r in img.exports.values():
                    if r in self.known:
                        found.setdefault(r, set()).add("export")
            if "guard table" in self.evidence:
                for r in self.backend.ct.guard_functions(img):
                    if r in self.known:
                        found.setdefault(r, set()).add("guard table")
            if "relocation" in self.evidence:
                for at in img.base_relocs:
                    sect = img.section_at(at)
                    if sect is None or sect.is_code or not self.backend.ct._is_pointer_slot(img, at) or at + 8 > sect.end:
                        continue
                    t = int.from_bytes(img.read(at, 8), "little") - img.image_base
                    code = img.section_at(t) if t >= 0 else None
                    if t in self.known:
                        found.setdefault(t, set()).add("relocation")
                    elif code is not None and code.is_code:
                        why = "inside a function" if img.runtime_function(t) else "no record proves that a function starts there"
                        unresolved.setdefault(t, {"rva": f"0x{t:x}", "pointer_at": f"0x{at:x}", "reason": why})
        return found, [unresolved[t] for t in sorted(unresolved)]

    def plan(self, entries) -> Plan:
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            if not self.dynamic_calls:
                return super().plan(entries)
            names = self._entries(entries)
            todo, units, refused = list(names.values()), {}, {}
            members: Dict[int, Set[str]] = {}
            unresolved: List[dict] = []
            needed = False
            while todo:
                r = todo.pop()
                if r in units or r in refused:
                    continue
                got = self._units.get(r)
                if got is None:
                    got = self._units[r] = self._make(r)
                if not isinstance(got, md.Unit):
                    refused[r] = got
                    continue
                units[r] = got
                todo += [t for t in got.requires if t != REGISTRY]
                if REGISTRY in got.requires and not needed:
                    needed = True
                    found, unresolved = self._file_evidence()
                    for t, why in found.items():
                        members.setdefault(t, set()).update(why)
                if "code address" in self.evidence:
                    for t in getattr(got, "takes", ()):
                        members.setdefault(t, set()).add("code address")
                if needed:
                    todo += [t for t in members if t not in self.exclude]
            if needed:
                stray = self.exclude - members.keys()
                if stray:
                    raise self.LiftError([self.Issue("bad_exclude", t, "excluded, but it would not be an entry") for t in sorted(stray)])
                units[REGISTRY] = self._registry(members, unresolved)
            return Plan(names, dict(sorted(units.items())), dict(sorted(refused.items())))

    def _registry(self, members: Dict[int, Set[str]], unresolved: List[dict]) -> RegistryUnit:
        base, sym = self.image.image_base, self.symbol(REGISTRY)
        linked_rvas = sorted(members.keys() - self.exclude)
        excluded = sorted(self.exclude)
        c = [
            f"void {sym}{md._FN_ARGS} {{",
            "    const uint64_t callee = ctx->inst->callee;",
            "    ctx->inst->callee = 0;",
            "    switch (callee) {",
        ]
        c += [
            f"    case 0x{base + t:x}ULL: {self.symbol(t)}(ctx, mem, rsp, ra); return;    /* {self.name(t) or 'internal'} */"
            for t in linked_rvas
        ]
        c += [
            "    default: break;",
            "    }",
            "    const uint64_t o = callee - X64M_IMAGE;",
            '    const char *why = "outside this image";',
        ]
        idle = sorted(self._base_known - set(linked_rvas) - set(excluded))
        for name, rvas in (("known", idle), ("left_out", excluded)):
            c.insert(0, f"static const uint32_t {name}[] = {{{', '.join(f'0x{r:x}' for r in rvas + [0xFFFFFFFF])}}};")
        c.insert(0, f"#define X64M_IMAGE 0x{base:x}ULL")
        for s in self.image.sections:
            c.append(f"    if (o >= 0x{s.rva:x} && o < 0x{s.end:x}) why = \"{'code, but not the start of a known function' if s.is_code else 'data'}\";")
        c += [
            f"    if (o < 0x{min((s.rva for s in self.image.sections), default=0):x}) why = \"the file header\";",
            '    if (callee - X64_HEAP_BASE < X64_HEAP_SIZE) why = "heap memory";',
            '    if (callee - X64_STACK_BASE < X64_STACK_SIZE) why = "stack memory";',
            '    if (!callee) why = "null";',
            '    for (const uint32_t *p = known; *p != 0xFFFFFFFFu; p++) if (o == *p) why = "a function whose address nothing in the file takes";',
            '    for (const uint32_t *p = left_out; *p != 0xFFFFFFFFu; p++) if (o == *p) why = "a function that was excluded from the registry";',
            "    char text[160];",
            '    snprintf(text, sizeof text, "dynamic call to 0x%llx: %s", (unsigned long long)callee, why);',
            "    x64_trap_msg(text);",
            "}",
        ]
        return RegistryUnit(
            REGISTRY, 0, sym, "\n".join(c), tuple(linked_rvas), (), tuple(linked_rvas), 0, True, 0,
            tuple({"rva": f"0x{t:x}", "name": self.name(t), "evidence": sorted(members[t])} for t in linked_rvas),
            tuple(excluded), tuple(unresolved),
        )

    # ---- shared C ----
    def _header(self) -> str:
        if self.enable_tls:
            _tr._cached(self.image)
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            text = super()._header()
        if self.dynamic_calls:
            text = md._swap(
                text,
                "\n} X64MutInstance;",
                "\n    uint64_t callee;               /* guest address on its way to the registry */\n} X64MutInstance;",
            )
        old = self.tag
        mode_key = (
            f"registry_v2:{API_VERSION}:"
            f"dyn={int(self.dynamic_calls)}:ev={','.join(self.evidence)}:"
            f"tls={int(self.enable_tls)}:leaves={int(self.enable_leaves)}:"
            f"pause={int(self._pause_snapshot)}:def={int(self.callbacks_deferred)}\n{text}"
        )
        self.tag = hashlib.sha256(mode_key.encode()).hexdigest()[:16]
        return _swap_once(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        _no_deferred_output(self.image, self.enable_tls, self.callbacks_deferred)
        _mv, image = self.cb.mv, self.image
        carve = _mv._carve_reloc_holes
        if self.dynamic_calls:
            _mv._carve_reloc_holes = lambda img, slices: list(slices) if img is image else carve(img, slices)
        try:
            with _tls_mode(self.enable_tls, self.callbacks_deferred):
                text = super().runtime_source()
        finally:
            if self.dynamic_calls:
                _mv._carve_reloc_holes = carve
        old = "    if (inst == NULL || !inst->alive || inst->stack == NULL) x64_trap_msg("
        return _swap_once(text, old, "    x64tls_require_attached(inst);\n" + old, 2)

    def support(self, *args, **options):
        _no_deferred_output(self.image, self.enable_tls, self.callbacks_deferred)
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            return super().support(*args, **options)

    # ---- linking ----
    def requirements(self, objects: Sequence, entries=(), **kwargs) -> LinkError:
        e = super().requirements(objects, entries, **kwargs)
        problems = list(e.problems)
        if self.dynamic_calls:
            units = []
            for o in map(pathlib.Path, objects):
                try:
                    units += [(o.name, u) for u in json.loads(o.with_suffix(".json").read_text())["units"]]
                except (OSError, ValueError, KeyError):
                    pass
            registry = next((u for _, u in units if "members" in u), None)
            if registry and "code address" in self.evidence:
                have = {m["rva"] for m in registry["members"]} | {f"0x{t:x}" for t in registry["excluded"]}
                for name, u in units:
                    problems += [
                        f"the registry does not know 0x{t:x}, whose address {name} takes"
                        for t in u.get("takes", ())
                        if f"0x{t:x}" not in have
                    ]
        return LinkError(e.missing, problems, self.imports)

    def link(self, objects, output, **options) -> Dict[str, object]:
        _no_deferred_output(self.image, self.enable_tls, self.callbacks_deferred)
        with _tls_mode(self.enable_tls, self.callbacks_deferred):
            m = super().link(objects, output, **options)
        registry = next((u for u in m["units"] if "members" in u), None)
        if registry:
            m["registry"] = {
                "api_version": API_VERSION,
                "evidence": list(self.evidence),
                "members": registry["members"],
                "unresolved": registry["unresolved"],
                "excluded": [f"0x{t:x}" for t in registry["excluded"]],
                "dynamic_calls": sum(len(u.get("dynamic_calls", ())) for u in m["units"]),
                "dynamic_jumps": sum(len(u.get("dynamic_jumps", ())) for u in m["units"]),
            }
        m["registry_v2"] = {
            "api_version": API_VERSION,
            "dynamic_calls": self.dynamic_calls,
            "enable_tls": self.enable_tls,
            "enable_leaves": self.enable_leaves,
            "pause_enabled": self._pause_snapshot,
            "isa_extended_api_version": _ix.API_VERSION,
            "tls_callback_status": self.tls_info.callback_status if self.tls_info else "none",
        }
        m["tls_runtime"] = {
            "api_version": _tr.API_VERSION,
            "tls_directory": self.tls_info and self.tls_info.to_dict(),
            "tls_callback_status": self.tls_info.callback_status if self.tls_info else "none",
        }
        out = pathlib.Path(output).resolve()
        out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def program(source, **options) -> Program:
    return Program(source, **options)
