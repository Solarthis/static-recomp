#!/usr/bin/env python3
"""float64, half precision and rcp/rsqrt on top of ../call-targets/call_targets.py. Same API, so it can replace it:

    issues = check("x.dll", exports=["f"])
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])          # Result(.c_source, .h_source, .manifest)
    exe    = build("x.dll", ["harness.c"], "out/app")

`cb.CombinedAnalyzer` is the active analyzer class; subclass it for memoized or bounded scans.
set_estimates(False) refuses rcp/rsqrt again: x86 leaves their exact bits to the CPU (see README.md).
"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_CALL_TARGETS_VERSIONS = {"1.0"}


def _load_private(name: str, path: pathlib.Path):
    """A fresh module with its whole stack; sys.path and modules others imported are put back."""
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


def _private_call_targets():
    return _load_private("_precision_call_targets", HERE.parent / "call-targets" / "call_targets.py")


ct = _private_call_targets()
if ct.API_VERSION not in _CALL_TARGETS_VERSIONS:
    raise RuntimeError(f"call-targets API {ct.API_VERSION} has not been reviewed for precision/")
lp = _load_private("_precision_lift", HERE / "lift_precision.py")
bo, cb, linked, pilot, cs, integ = ct.bo, ct.cb, ct.linked, ct.pilot, ct.cs, ct.cb.integ
PEImage, PEError, Issue, RangeReport, LiftError, Result = (
    ct.PEImage, ct.PEError, ct.Issue, ct.RangeReport, ct.LiftError, ct.Result)
BITOP_MNEMONICS, CFLAGS, SWITCH_ISSUE, CALL_ISSUE = ct.BITOP_MNEMONICS, list(ct.CFLAGS), ct.SWITCH_ISSUE, ct.CALL_ISSUE
JumpTable, PointerCall, Analyzer = ct.JumpTable, ct.PointerCall, ct.Analyzer
find_switches, find_calls = ct.find_switches, ct.find_calls
PRECISION_MNEMONICS = lp.mnemonics(integ.vector._CMP_SUFFIXES)
ESTIMATE_MNEMONICS = lp.ESTIMATES
Source = Union[PEImage, str, pathlib.Path, bytes]


def _install():
    """Add the instructions to the private stack. Nothing outside this module sees these changes."""
    base = integ.VECTOR_MNEMONICS
    if cb.VECTOR_MNEMONICS != base or base & PRECISION_MNEMONICS:
        raise RuntimeError("upstream instruction sets changed; precision/ must be reviewed")
    lift = lp.lifter(integ.simd.Lifter)(integ.vector, pilot, cs)
    lift_one, step = pilot._lift_single_instruction, linked._flag_step

    def lift_any(insn, fn_name, *rest) -> List[str]:
        if insn.mnemonic not in integ.VECTOR_MNEMONICS or insn.mnemonic in base:
            return lift_one(insn, fn_name, *rest)
        out: List[str] = []
        try:
            for op in insn.operands:
                need = integ._required_alignment(insn, op) if op.type == cs.X86_OP_MEM else 0
                if need:
                    addr = pilot._mem_addr_expr(insn, op, fn_name)
                    out.append(f'if ({addr} & {need - 1}ULL) x64_trap(st, "misaligned SIMD access");')
            return out + lift.lift(insn, fn_name)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                                                    f"operand form not handled ({exc})") from exc

    def flag_step(insn, undef, kind):
        return (0, None) if insn.mnemonic in lp.FLAG_SETTERS else step(insn, undef, kind)

    required = integ._required_alignment

    def required_alignment(insn, op) -> int:
        """comisd reads 8 bytes at any address; the decoder's 16-byte operand size is wrong."""
        return 0 if insn.mnemonic == "comisd" else required(insn, op)

    integ._required_alignment = required_alignment
    pilot._lift_single_instruction, linked._flag_step = lift_any, flag_step
    linked._RUNTIME_TAIL += lp.RUNTIME

    def set_estimates(on: bool) -> None:
        """Accept (default) or refuse rcp/rsqrt. Applies to analyzers created afterwards."""
        cb.VECTOR_MNEMONICS = integ.VECTOR_MNEMONICS = base | (PRECISION_MNEMONICS if on else PRECISION_MNEMONICS - ESTIMATE_MNEMONICS)

    set_estimates(True)
    return set_estimates


set_estimates = _install()


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds. PEError only for an unusable file."""
    return ct.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    """Per-range reports (start_rva, end_rva exclusive); bad ranges are reported, not raised."""
    return ct.check_ranges(source, ranges)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "pr_", header_name: str = "precision.h", optimize: bool = True) -> Result:
    """All or nothing: raises LiftError listing every problem."""
    res = ct.translate(source, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize)
    used = set(re.findall(r"\b(x64d_\w+)\(", res.c_source))
    known = set(re.findall(r"\b(x64d_\w+)\(", re.sub(r"##name", "", lp.RUNTIME))) | {
        f"x64d_{n}" for n in re.findall(r"X64D_BIN\((\w+),", lp.RUNTIME)}
    if used - known:
        raise RuntimeError(f"generated code uses undefined helpers: {sorted(used - known)}")
    counts: Dict[str, int] = res.manifest["opcode_counts"]
    pick = lambda names: {m: n for m, n in counts.items() if m in names}  # noqa: E731
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "precision", "api_version": API_VERSION, "call_targets_api_version": ct.API_VERSION,
        "precision_opcodes": pick(PRECISION_MNEMONICS), "estimate_opcodes": pick(ESTIMATE_MNEMONICS)})


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "pr_", flags: Sequence[str] = (),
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
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("dll")
    ap.add_argument("--export", action="append", dest="exports")
    ap.add_argument("--cflag", action="append", default=[])
    ap.add_argument("--baseline", action="store_true", help="generate unoptimized code")
    ap.add_argument("--no-estimates", action="store_true", help="refuse rcp and rsqrt")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--output", metavar="FILE.c")
    mode.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"))
    o = ap.parse_args()
    set_estimates(not o.no_estimates)
    try:
        if o.check:
            issues = check(o.dll, exports=o.exports)
            print("\n".join(f"{i.code} at 0x{i.rva:x}: {i.detail}" for i in issues) or "compatible")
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
