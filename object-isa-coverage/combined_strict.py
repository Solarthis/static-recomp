#!/usr/bin/env python3
"""Strict read-only composition of isa-coverage/isa_extra.py and object-calls/object_calls.py
on top of address-values/ v1.1 — without mutating any sibling file.

Public interface:
    API_VERSION = "1.0"
    Unproven = jump_tables.Unproven
    set_pause(enabled: bool) -> None
    program(source, **options)         # wide_entry.Program with this backend
    closed_program(source, **options)  # closed_calls.Program with this backend
    check(source, *, exports=None, ranges=())
    check_ranges(source, ranges)
    translate(source, *, exports=None, ranges=(), prefix="cs_", header_name="combined_strict.h", optimize=True)
"""

from __future__ import annotations

import functools
import importlib.util
import itertools
import pathlib
import re
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_AV_VERSIONS = {"1.1"}
_OC_VERSIONS = {"1.0"}
_IE_VERSIONS = {"1.0"}
_M64 = (1 << 64) - 1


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


# Load object_calls privately (brings its own private address-values v1.1 stack).
_oc = _load_private("_cs_object_calls", HERE.parent / "object-calls" / "object_calls.py")
if _oc.API_VERSION not in _OC_VERSIONS:
    raise RuntimeError(f"object-calls API {_oc.API_VERSION} not reviewed for object-isa-coverage/")
if _oc.av.API_VERSION not in _AV_VERSIONS:
    raise RuntimeError(f"address-values API {_oc.av.API_VERSION} not reviewed for object-isa-coverage/")

# Load isa_extra privately to reuse its exact helpers, runtime C, and strict operand checker,
# then install it directly onto _oc's single private address-values stack.
_ie = _load_private("_cs_isa_extra", HERE.parent / "isa-coverage" / "isa_extra.py")
if _ie.API_VERSION not in _IE_VERSIONS:
    raise RuntimeError(f"isa-coverage API {_ie.API_VERSION} not reviewed for object-isa-coverage/")

av = _oc.av
ve = av.ve
at = ve.at
dp = _oc.dp
pr = av.pr
ct = _oc.ct
bo = av.bo
cb = _oc.cb
linked = _oc.linked
pilot = _oc.pilot
cs = _oc.cs
integ = av.integ
jump_tables = _oc.jump_tables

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
KIND = _oc.KIND

PURE_ISA_MNEMONICS: frozenset[str] = _ie.PURE_ISA_MNEMONICS
HINT_MNEMONICS: frozenset[str] = _ie.HINT_MNEMONICS
NEW_MNEMONICS: frozenset[str] = _ie.NEW_MNEMONICS

# Match all memory-writing helpers emitted by base layers AND isa_extra.
_COMBINED_STORES = re.compile(
    r"x64\w*store\w*\(|x64a_\w+\(|x64ie_(?:vmovntps\d+|btc_mem_\w+|lock_btr_\w+)\(|writable|memcpy\(st->mem"
)
_ALWAYS_MEM_WRITE_IE = frozenset({"vmovntps", "lock btr"})
_OP0_MEM_WRITE_IE = frozenset({"shld", "btc"})


def set_pause(enabled: bool) -> None:
    _ie.set_pause(enabled)


def pause_enabled() -> bool:
    return _ie.pause_enabled()


def disagreement(fn) -> Optional[Tuple[int, str]]:
    """Verify the proof and generated C agree on which instructions write memory,
    including isa_extra helpers (vmovntps, shld, btc, lock btr)."""
    for rva, stmts in fn.stmts.items():
        insn = fn.insns[rva]
        m, ops = insn.mnemonic, insn.operands
        has_store = any(_COMBINED_STORES.search(s) for s in stmts)
        if m in _ALWAYS_MEM_WRITE_IE or (m in _OP0_MEM_WRITE_IE and ops and ops[0].type == cs.X86_OP_MEM):
            if not has_store:
                return rva, f"missing store tracking for {m}"
        if m in ("call", "push") or not has_store:
            continue
        writes = [
            i for i, o in enumerate(ops)
            if o.type == cs.X86_OP_MEM and (i == 0 and m not in _oc._READS_ONLY or "xchg" in m or "xadd" in m)
        ]
        if not writes:
            return rva, f"unexpected memory write by {m}"
    return None


def _signed_bit_word_addr(base: object, signed_bit: int, bits: int) -> Optional[object]:
    """Mirror x64ie_bit_addr() for exact signed bit offset -> word address."""
    shift = 4 if bits == 16 else (5 if bits == 32 else 6)
    ubit = signed_bit & _M64
    if signed_bit < 0:
        q = -1 - ((~ubit & _M64) >> shift)
    else:
        q = ubit >> shift
    delta = q * (bits // 8)
    if isinstance(base, _oc.Off):
        off_n = base.n + delta
        if abs(off_n) > _oc.MAX_OFFSET:
            return None
        return _oc.Off(off_n)
    if isinstance(base, int):
        return (base + delta) & _M64
    return None


def _signed_val(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    v = val & mask
    sign_bit = 1 << (bits - 1)
    return v - (1 << bits) if (v & sign_bit) else v


def _install_combined():
    # Bind _ie's stack references to _oc's single private stack.
    for attr, val in (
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
    ):
        setattr(_ie, attr, val)

    # Record ObjectCallAnalyzer and its parent (AddressValuesAnalyzer) before installing isa_extra.
    oc_cls = _oc.Analyzer
    base_av_cls = oc_cls.__mro__[1]

    # Install isa_extra's lifting, flags, gpr_writes, runtime C, and operand checker onto _oc's stack.
    # IsaExtraAnalyzer inherits from ObjectCallAnalyzer.
    ie_cls = _ie._install()

    # Keep jump_tables._Prover.gpr_writes in sync even if it differs from dp._Prover.
    if jump_tables._Prover is not dp._Prover:
        jump_tables._Prover.gpr_writes = dp._Prover.gpr_writes

    # Close soundness gap in lower-layer jump_tables._Prover._compute:
    # btc/lock btr mem, reg uses a SIGNED register bit offset and can modify ANY word relative
    # to the base address, not just [base, base+size). Drop ALL stack slots conservatively.
    def _wrap_lower_compute(cls):
        orig_compute = cls._compute

        def _safe_compute(self, insn, rva, m, ops, cc, st):
            if (
                m in ("btc", "lock btr")
                and len(ops) == 2
                and ops[0].type == cs.X86_OP_MEM
                and ops[1].type == cs.X86_OP_REG
            ):
                for r in self.gpr_writes(insn):
                    if r == "rsp":
                        st.depth = None
                    st.loc.pop(r, None)
                st.drop_slots()
                return
            return orig_compute(self, insn, rva, m, ops, cc, st)

        cls._compute = _safe_compute

    _wrap_lower_compute(jump_tables._Prover)

    # Ensure object_calls' Interpreter and ObjectCallAnalyzer._translate use combined disagreement().
    _oc._STORES = _COMBINED_STORES
    _oc.disagreement = disagreement

    # Sound Interpreter.step overrides for isa_extra instructions.
    orig_step = _oc.Interpreter.step

    def _combined_step(self, fn, rva: int, insn, st) -> Optional[bool]:
        m = insn.mnemonic
        ops = list(insn.operands)

        if m == "pause":
            return False

        if m == "vmovntps" and len(ops) == 2 and ops[0].type == cs.X86_OP_MEM:
            # 16- or 32-byte non-temporal store: conservatively invalidate overlapping slots
            # and propagate any frame-address taint from the source vector register.
            xmm = self._xmm(insn, ops[1])
            frame = any(v.frame for v in st.xmm(xmm)) if xmm else True
            at_addr = self._address(fn, rva, insn, ops[0], st)
            self._store(at_addr, ops[0].size, _oc.Val(None, frame), st)
            return True

        if m in ("btc", "lock btr") and len(ops) == 2 and ops[0].type == cs.X86_OP_MEM:
            base_val = self._address(fn, rva, insn, ops[0], st)
            wbytes = ops[0].size
            bits = wbytes * 8
            if ops[1].type == cs.X86_OP_IMM:
                # x86 masks immediate bit offsets into [0, bits-1]; writes only [base, base+wbytes).
                self._store(base_val, wbytes, _oc.Val(None, False), st)
                return True
            if ops[1].type == cs.X86_OP_REG:
                # Register bit offset is signed and can reach ANY word relative to base!
                bit_val = self._read(fn, rva, insn, ops[1], st)
                if (
                    base_val.items is not None
                    and bit_val.items is not None
                    and not any(isinstance(b, _oc.Off) for b in bit_val.items)
                    and len(base_val.items) * len(bit_val.items) <= _oc.MAX_VALUES
                ):
                    targets = set()
                    ok = True
                    for b_item, bit_item in itertools.product(base_val.items, bit_val.items):
                        addr_t = _signed_bit_word_addr(b_item, _signed_val(bit_item, bits), bits)
                        if addr_t is None:
                            ok = False
                            break
                        targets.add(addr_t)
                    if ok and targets:
                        self._store(_oc._val(targets, base_val.frame), wbytes, _oc.Val(None, False), st)
                        return True
                # Unbounded signed bit offset: fail closed across all stack memory.
                st.mem.clear()
                if bit_val.frame:
                    st.expose()
                return True

        if m == "shld" and len(ops) == 3 and ops[0].type == cs.X86_OP_MEM:
            mask_cnt = 63 if ops[0].size == 8 else 31
            if ops[2].type == cs.X86_OP_IMM and (ops[2].imm & mask_cnt) == 0:
                return False
            src_frame = self._read(fn, rva, insn, ops[1], st).frame
            if ops[2].type == cs.X86_OP_REG:
                src_frame = src_frame or self._read(fn, rva, insn, ops[2], st).frame
            at_addr = self._address(fn, rva, insn, ops[0], st)
            self._store(at_addr, ops[0].size, _oc.Val(None, src_frame), st)
            return True

        return orig_step(self, fn, rva, insn, st)

    _oc.Interpreter.step = _combined_step

    class _RawIsaAnalyzer(ie_cls):
        """Strict callee analyzer for Interpreter._raw(): includes isa_extra operand
        checks without recursively running ObjectCallAnalyzer."""

        def _decode(self, fn) -> None:
            base_av_cls._decode(self, fn)

        def _translate(self, fn) -> None:
            base_av_cls._translate(self, fn)

    class CombinedStrictAnalyzer(ie_cls):
        """Full composition: isa_extra operand/lift/flags/gpr_writes + ObjectCallAnalyzer
        with isa_extra-aware callee analysis (_raw)."""

        def _raw(self):
            if not hasattr(self, "_object_raw") or len(self._object_raw.functions) > 512:
                self._object_raw = _RawIsaAnalyzer(self.image)
                self._object_raw.rules = {}
            return self._object_raw

    cb.CombinedAnalyzer = (
        ct.ad.Analyzer
    ) = ct.Analyzer = pr.Analyzer = dp.Analyzer = at.Analyzer = ve.Analyzer = av.Analyzer = CombinedStrictAnalyzer
    return CombinedStrictAnalyzer


Analyzer = _install_combined()


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return av.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return av.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return av.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return av.opportunities(source, ranges, strict=strict)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None,
              ranges: Sequence[Tuple[int, int]] = (), prefix: str = "cs_",
              header_name: str = "combined_strict.h", optimize: bool = True) -> Result:
    res = av.translate(source, exports=exports, ranges=ranges, prefix=prefix,
                       header_name=header_name, optimize=optimize)
    _ie._check_helpers(res)
    return Result(
        res.c_source,
        res.h_source,
        {
            **res.manifest,
            "translator": "combined_strict",
            "api_version": API_VERSION,
            "isa_extra_api_version": _ie.API_VERSION,
            "object_calls_api_version": _oc.API_VERSION,
            "address_values_api_version": av.API_VERSION,
            "pause_enabled": pause_enabled(),
        },
    )


@functools.lru_cache(maxsize=None)
def wide_entry():
    return _load_private("_cs_wide_entry", HERE.parent / "wide-entry" / "wide_entry.py")


@functools.lru_cache(maxsize=None)
def closed_calls():
    return _load_private("_cs_closed_calls", HERE.parent / "closed-calls" / "closed_calls.py")


class _Backend:
    def __getattr__(self, name):
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


def program(source, **options):
    """wide_entry.Program backed by combined_strict."""
    return wide_entry().Program(source, backend=_Backend(), **options)


def closed_program(source, **options):
    """closed_calls.Program backed by combined_strict."""
    return closed_calls().Program(source, backend=_Backend(), **options)
