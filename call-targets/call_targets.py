#!/usr/bin/env python3
"""Statically proven internal function-pointer calls, on top of ../switch/adapter.py (switches, bit operations, SIMD, globals).

`call reg` and `call [memory]` are translated only when the file itself proves the complete set of functions they can reach.
Same API as adapter.py, so it can replace it:

    issues = check("x.dll", exports=["f"])
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])          # Result(.c_source, .h_source, .manifest)
    exe    = build("x.dll", ["harness.c"], "out/app")
    calls  = find_calls("x.dll")

`cb.CombinedAnalyzer` is the active analyzer class; subclass it for memoized or bounded scans.
"""

from __future__ import annotations

import bisect
import dataclasses
import importlib.util
import itertools
import pathlib
import re
import subprocess
import sys
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_ADAPTER_VERSIONS = {"1.0"}


def _private_adapter():
    """A fresh adapter with its whole stack; sys.path and modules others imported are put back."""
    before, path = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("_call_targets_adapter", HERE.parent / "switch" / "adapter.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = path
    if mod.API_VERSION not in _ADAPTER_VERSIONS:
        raise RuntimeError(f"switch adapter API {mod.API_VERSION} has not been reviewed for call-targets/")
    return mod


ad = _private_adapter()
jump_tables, bo, cb, linked, pilot, cs = ad.jump_tables, ad.bo, ad.cb, ad.linked, ad.pilot, ad.cs
PEImage, PEError, Issue, RangeReport, LiftError, Result = (
    ad.PEImage, ad.PEError, ad.Issue, ad.RangeReport, ad.LiftError, ad.Result)
BITOP_MNEMONICS, CFLAGS, JumpTable, find_switches = ad.BITOP_MNEMONICS, list(ad.CFLAGS), ad.JumpTable, ad.find_switches
SWITCH_ISSUE = ad.SWITCH_ISSUE
CALL_ISSUE = "unproven_call"           # always accompanied by "indirect_branch"
MAX_TARGETS = jump_tables.MAX_ENTRIES
Unproven = jump_tables.Unproven
Source = Union[PEImage, str, pathlib.Path, bytes]


@dataclasses.dataclass(frozen=True)
class PointerCall:
    call: int                       # RVA of the call instruction
    kind: str                       # "constant": one address in the code; "table": read from read-only data
    entries: Tuple[int, ...]        # RVAs of the table entries it can select, if any
    targets: Tuple[int, ...]        # RVAs of the functions it can reach, unique

    def to_dict(self) -> Dict[str, object]:
        return {"call": f"0x{self.call:x}", "kind": self.kind, "entries": [f"0x{e:x}" for e in self.entries],
                "targets": [f"0x{t:x}" for t in self.targets]}


class _CallProver(jump_tables._Prover):
    """The switch prover, which also remembers where a code address came from:
    ("code", RVA of the lea) or ("data", RVA of the table entry, entry size)."""

    def _read(self, insn, rva, op, st):
        e, r, seen = super()._read(insn, rva, op, st)
        if e is None and op.type == cs.X86_OP_MEM and seen:
            for a in seen:             # the loader may only have adjusted a whole pointer, never part of the value
                if self.image.has_base_reloc(a, a + op.size) and not (op.size == 8 and _is_pointer_slot(self.image, a)):
                    return None, (0, (1 << 8 * op.size) - 1), None
            seen = frozenset(("data", a, op.size) for a in seen)
        return e, r, seen

    def _compute(self, insn, rva, m, ops, cc, st):
        if cc and m.startswith("cmov"):                      # one of two known pointers
            src = [self._read(insn, rva, o, st) for o in ops]
            super()._compute(insn, rva, m, ops, cc, st)
            if all(s for _, _, s in src):
                self._note(insn, ops[0], st, rva, src[0][2] | src[1][2])
            return
        super()._compute(insn, rva, m, ops, cc, st)
        if m == "and" and ops[0].type == cs.X86_OP_REG and ops[0].size >= 4 and ops[1].type == cs.X86_OP_IMM:
            # `and eax, 24` leaves 0, 8, 16 or 24, not everything up to 24: compilers scale an index this way
            mask, info = ops[1].imm & ((1 << 8 * ops[0].size) - 1), self._reg(insn, ops[0].reg)
            e = st.loc.get(info[0]) if info else None
            if e == ((rva, info[0], "write"), 64) and bin(mask).count("1") <= 8:
                top = jump_tables._bounds(st.range(e))[1]
                subsets, v = {0}, mask
                while v:
                    subsets.add(v)
                    v = (v - 1) & mask
                now = jump_tables._meet(st.range(e), frozenset(v for v in subsets if v <= top))
                if now is not None:
                    st.facts[(e[0], 64)] = now
            return
        if m == "lea" and ops[0].size == 8 and ops[1].mem.base and insn.reg_name(ops[1].mem.base) == "rip":
            sect = self.image.section_at(insn.address + insn.size + ops[1].mem.disp - self.image.image_base)
            if sect is not None and sect.is_code:
                self._note(insn, ops[0], st, rva, frozenset([("code", rva)]))

    def _note(self, insn, op, st, rva, src) -> None:
        info = self._reg(insn, op.reg)
        if info and info[0] in st.loc and st.loc[info[0]][0] == (rva, info[0], "write"):
            self.source[(rva, info[0], "write")] = src

    def step(self, rva, insn, st) -> None:
        super().step(rva, insn, st)
        ops = insn.operands
        if insn.mnemonic == "test" and ops[0].type == ops[1].type == cs.X86_OP_REG and ops[0].reg == ops[1].reg:
            e = self._read(insn, rva, ops[0], st)[0]         # sets every flag exactly like a compare with 0
            st.cmp = e and (e, frozenset([0]), 8 * ops[0].size)

    def pointer_call(self, rva: int, states, entries: FrozenSet[int]) -> Tuple[PointerCall, set]:
        """(proof, RVAs of the lea instructions it relies on); raises Unproven with the reason if there is no proof."""
        if rva not in states:
            raise Unproven("the call was not reached by the analysis")
        insn, st = self.fn.insns[rva], states[rva].copy()
        op = insn.operands[0]
        if op.size != 8:
            raise Unproven("not a 64-bit target")
        _, r, src = self._read(insn, rva, op, st)
        found = jump_tables._values(r, MAX_TARGETS)
        if found is None or not src:
            raise Unproven("the target is not a constant function address or a bounded entry of a read-only function table")
        base = self.image.image_base
        for s in src:
            if s[0] == "data" and s[2] == 8 and not _is_pointer_slot(self.image, s[1]) and any(self.image.read(s[1], 8)):
                raise Unproven(f"the table entry at 0x{s[1]:x} is not a relocated pointer")
        for v in sorted(found):
            if v - base not in entries:
                sect = self.image.section_at(v - base) if v >= base else None
                if v == 0:
                    raise Unproven("a table entry is null")
                if sect is not None and sect.is_code and self.image.runtime_function(v - base) is None:
                    raise Unproven(f"no record proves that a function starts at 0x{v:x} (leaf without .pdata)")
                raise Unproven(f"0x{v:x} is not a known internal function entry")
        data = tuple(sorted({s[1] for s in src if s[0] == "data"}))
        return (PointerCall(rva, "table" if data else "constant", data, tuple(sorted(v - base for v in found))),
                {s[1] for s in src if s[0] == "code"})


def _is_pointer_slot(image, rva: int) -> bool:
    """Exactly one base relocation touches these 8 bytes, and it covers all of them."""
    relocs = image.base_relocs                               # sorted
    return relocs[bisect.bisect_left(relocs, rva - 7):bisect.bisect_left(relocs, rva + 8)] == [rva]


def guard_functions(image) -> FrozenSet[int]:
    """Function starts listed in the image's Control Flow Guard table: the linker's own record of every function whose
    address is taken. Empty when there is no table or it is not plain read-only data."""
    rva, size = image.dirs[10]
    if not size or image._rva("<I", rva)[0] < 148:
        return frozenset()
    table, count, flags = image._rva("<QQI", rva + 128)
    sect, step = image.section_at(table - image.image_base) if table >= image.image_base else None, 4 + (flags >> 28)
    if not flags & 0x400 or sect is None or not sect.is_immutable or table - image.image_base + count * step > sect.end:
        return frozenset()
    out, last = [], -1
    for n in range(count):
        entry = image.read(table - image.image_base + n * step, step)
        t = int.from_bytes(entry[:4], "little")
        code = image.section_at(t)
        if t <= last or code is None or not code.is_code:
            return frozenset()                               # not the sorted list a linker writes
        last = t
        if step == 4 or not entry[4] & 3:                    # suppressed targets do not count
            out.append(t)
    return frozenset(out)


def _install():
    """Extend the private stack: function records, analyzer and emitter."""
    parent, emit = cb.CombinedAnalyzer, linked._emit_function
    pseudo = 1 << 40              # stands for "the callee of this call" while the unchanged emitter runs

    @dataclasses.dataclass
    class Function(linked.Function):
        pointer_calls: Dict[int, PointerCall] = dataclasses.field(default_factory=dict)

        @property
        def targets(self) -> List[int]:
            return sorted(set(super().targets).union(*(p.targets for p in self.pointer_calls.values())))

    def operand(insn) -> str:
        op = insn.operands[0]
        if op.type == cs.X86_OP_REG:
            return f"st->{pilot._reg_info(insn, op.reg, '')[0]}"
        return f"x64_load64(st, {pilot._mem_addr_expr(insn, op, '')})"

    class CallAnalyzer(parent):
        def _entries(self) -> FrozenSet[int]:
            """Known function entries: exports, .pdata starts and the CFG table, except inside another .pdata function."""
            if not hasattr(self, "_call_entries"):
                img = self.image
                known = {f.begin for f in img.runtime_functions} | set(img.exports.values()) | guard_functions(img)
                self._call_entries = frozenset(
                    t for t in known if img.runtime_function(t) is None or img.runtime_function(t).begin == t)
            return self._call_entries

        def _decode(self, fn) -> None:
            super()._decode(fn)
            fn.pointer_calls = {}
            sites = [r for r, i in fn.insns.items() if i.mnemonic == "call" and i.operands[0].type != cs.X86_OP_IMM]
            if not sites:
                return
            why: Dict[int, str] = {}
            leas: set = set()
            prover = _CallProver(linked, self, fn, self._table_problem, self._begins())
            try:
                states = prover.run()
                for r in sites:
                    try:
                        fn.pointer_calls[r], used = prover.pointer_call(r, states, self._entries())
                        leas |= used
                    except Unproven as exc:
                        why[r] = str(exc)
            except Unproven as exc:
                why = {r: str(exc) for r in sites}
            entries, base = self._entries(), self.image.image_base

            def settled(i) -> bool:
                if i.code == "indirect_branch":
                    return i.rva in fn.pointer_calls
                if i.code == "code_address" and i.rva in leas:     # the address of a function that is only called
                    insn = fn.insns[i.rva]
                    return insn.address + insn.size + insn.operands[1].mem.disp - base in entries
                return False

            fn.issues[:] = [i for i in fn.issues if not settled(i)]
            fn.issues += [Issue(CALL_ISSUE, r, w) for r, w in sorted(why.items())]
            for p in fn.pointer_calls.values():
                fn.data |= set(p.entries)

        def _translate(self, fn) -> None:
            super()._translate(fn)
            if not fn.pointer_calls:
                return
            for r in fn.pointer_calls:
                fn.touched |= set(re.findall(r"st->(r\w+)", operand(fn.insns[r])))
            prover = _CallProver(linked, self, fn, None)   # the proof and the generated code must agree on what is written
            for rva, stmts in fn.stmts.items():
                for reg in set(itertools.chain.from_iterable(jump_tables._ASSIGN.findall(s) for s in stmts)):
                    if reg != "rsp" and reg not in prover.gpr_writes(fn.insns[rva]):
                        fn.issues.append(Issue(CALL_ISSUE, rva, f"unexpected write to {reg}"))

    def emit_function(fn, by_rva, deep, base, opt) -> str:
        if not fn.pointer_calls:
            return emit(fn, by_rva, deep, base, opt)
        calls, deep = fn.calls, dict(deep)
        fn.calls = dict(calls)
        for r, p in fn.pointer_calls.items():
            fn.calls[r] = pseudo + r
            deep[pseudo + r] = set().union(*(deep[t] for t in p.targets))    # registers any of them may use
        try:
            text = emit(fn, by_rva, deep, base, opt)
        finally:
            fn.calls = calls
        for r, p in fn.pointer_calls.items():
            insn = fn.insns[r]
            head = f"    /* 0x{r:x}: {insn.mnemonic} {insn.op_str} */\n"
            args = f"(ctx, mem, st->rsp, 0x{base + r + insn.size:x}ULL);"
            line = f"    fn_{pseudo + r:x}{args}\n"
            if text.count(head) != 1 or text.count(line) != 1:
                raise RuntimeError("upstream _emit_function changed; call-targets/ must be reviewed")
            text = text.replace(head, f"{head}    const uint64_t callee_{r:x} = {operand(insn)};\n")
            text = text.replace(line, "\n".join([
                f"    switch (callee_{r:x}) {{", *(f"        case 0x{base + t:x}ULL: fn_{t:x}{args} break;" for t in p.targets),
                '        default: x64_trap(st, "call target was not proven");', "    }", ""]))
        return text

    if hasattr(linked.Function, "pointer_calls"):
        raise RuntimeError("call support is already installed in this module instance")
    linked.Function, linked._emit_function = Function, emit_function
    cb.CombinedAnalyzer = ad.Analyzer = CallAnalyzer
    return CallAnalyzer


Analyzer = _install()


def _image(source: Source):
    return source if isinstance(source, PEImage) else PEImage(source)


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds. PEError only for an unusable file."""
    return ad.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    """Per-range reports (start_rva, end_rva exclusive); bad ranges are reported, not raised.
    `callees` and `callee_issues` include every function a proven pointer call can reach."""
    return ad.check_ranges(source, ranges)


def report(functions) -> List[Dict[str, object]]:
    """One record per indirect call in analyzed functions."""
    out = []
    for fn in functions:
        out += [{"function": f"0x{fn.rva:x}", "proven": True, **p.to_dict()} for p in fn.pointer_calls.values()]
        out += [{"function": f"0x{fn.rva:x}", "proven": False, "call": f"0x{i.rva:x}", "reason": i.detail}
                for i in fn.issues if i.code == CALL_ISSUE]
    return sorted(out, key=lambda d: int(d["call"], 16))


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    """Every indirect call in the chosen code and what it calls; "proven" plus kind/entries/targets, or the "reason"."""
    img = _image(source)
    roots = [img.exports[n] for n in (exports if exports is not None else () if ranges else sorted(img.exports))
             if n in img.exports] + [a for a, _ in ranges]
    return report(cb.CombinedAnalyzer(img).closure(roots))


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "ct_", header_name: str = "call_targets.h", optimize: bool = True) -> Result:
    """All or nothing: raises LiftError listing every problem. The manifest gains "pointer_calls"."""
    img = _image(source)
    res = ad.translate(img, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize)
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "call-targets", "api_version": API_VERSION, "switch_api_version": ad.API_VERSION,
        "pointer_calls": find_calls(img, exports=exports, ranges=ranges)})


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "ct_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    """Link an arm64 executable. The C files include TRANSLATED_H. Nothing is written on refusal."""
    out = pathlib.Path(output)
    res = translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize)
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def main() -> int:
    import argparse
    import json
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("dll")
    ap.add_argument("--export", action="append", dest="exports")
    ap.add_argument("--cflag", action="append", default=[])
    ap.add_argument("--baseline", action="store_true", help="generate unoptimized code")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--calls", action="store_true")
    mode.add_argument("--output", metavar="FILE.c")
    mode.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"))
    o = ap.parse_args()
    try:
        if o.calls:
            found = find_calls(o.dll, exports=o.exports)
            print(json.dumps(found, indent=1))
            return int(not all(c["proven"] for c in found))
        if o.check:
            issues = check(o.dll, exports=o.exports)
            print("\n".join(map(str, issues)) or "compatible")
            return int(bool(issues))
        if o.output:
            translate(o.dll, exports=o.exports, header_name=pathlib.Path(o.output).stem + ".h",
                      optimize=not o.baseline).write(o.output)
        else:
            build(o.dll, o.build[1:], o.build[0], exports=o.exports, flags=o.cflag, optimize=not o.baseline)
    except (LiftError, PEError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
