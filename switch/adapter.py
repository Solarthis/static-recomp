#!/usr/bin/env python3
"""Switch tables + bit operations + sparse writable globals, SIMD, calls and read-only data in one translator.

Takes ../bitops (v1.1, itself on ../combined) as a private module instance and adds jump_tables.py to its analyzer and
emitter. Same API as bitops.py, so it can replace it:

    issues = check("x.dll", exports=["f"])
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])          # Result(.c_source, .h_source, .manifest)
    exe    = build("x.dll", ["harness.c"], "out/app")
    tables = find_switches("x.dll")

`cb.CombinedAnalyzer` is the active analyzer class; subclass it for memoized or bounded scans.
"""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_BITOPS_VERSIONS = {"1.1"}


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _private_stack():
    """A fresh bitops/combined/integrated/linked stack; sys.path and modules others imported are put back."""
    before, path = dict(sys.modules), list(sys.path)
    try:
        tables = _load("_switch_adapter_tables", HERE / "jump_tables.py")
        mod = _load("_switch_adapter_bitops", HERE.parent / "bitops" / "bitops.py")
    finally:
        sys.modules.update(before)
        sys.path[:] = path
    if mod.API_VERSION not in _BITOPS_VERSIONS:
        raise RuntimeError(f"bitops API {mod.API_VERSION} has not been reviewed for switch/")
    return tables, mod


jump_tables, bo = _private_stack()
cb, linked, pilot, cs = bo.cb, bo.linked, bo.pilot, bo.cs
Analyzer = cb.CombinedAnalyzer = jump_tables.install(linked, cb.CombinedAnalyzer)
PEImage, PEError, Issue, RangeReport, LiftError, Result = (
    bo.PEImage, bo.PEError, bo.Issue, bo.RangeReport, bo.LiftError, bo.Result)
BITOP_MNEMONICS, CFLAGS = bo.BITOP_MNEMONICS, list(bo.CFLAGS)
JumpTable = jump_tables.JumpTable
SWITCH_ISSUE = "unproven_switch"       # always accompanied by "indirect_branch"
Source = Union[PEImage, str, pathlib.Path, bytes]


def _image(source: Source):
    return source if isinstance(source, PEImage) else PEImage(source)


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds. PEError only for an unusable file."""
    return cb.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    """Per-range reports (start_rva, end_rva exclusive); bad ranges are reported, not raised."""
    return cb.check_ranges(source, ranges)


def find_switches(source: Source, *, exports: Optional[Sequence[str]] = None,
                  ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    """One record per indirect jump in the chosen code and what it calls; "proven" plus the table, or the "reason"."""
    img = _image(source)
    roots = [img.exports[n] for n in (exports if exports is not None else () if ranges else sorted(img.exports))
             if n in img.exports] + [a for a, _ in ranges]
    return jump_tables.report(cb.CombinedAnalyzer(img).closure(roots))


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "sb_", header_name: str = "switch_bitops.h", optimize: bool = True) -> Result:
    """All or nothing: raises LiftError listing every problem. The manifest gains "switches"."""
    img = _image(source)
    res = bo.translate(img, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize)
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "switch+bitops", "api_version": API_VERSION, "bitops_api_version": bo.API_VERSION,
        "switches": find_switches(img, exports=exports, ranges=ranges)})


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "sb_", flags: Sequence[str] = ()) -> Result:
    """Link an arm64 executable. The C files include TRANSLATED_H. Nothing is written on refusal."""
    out = pathlib.Path(output)
    res = translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h")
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
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--switches", action="store_true")
    mode.add_argument("--output", metavar="FILE.c")
    mode.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"))
    o = ap.parse_args()
    try:
        if o.switches:
            found = find_switches(o.dll, exports=o.exports)
            print(json.dumps(found, indent=1))
            return int(not all(s["proven"] for s in found))
        if o.check:
            issues = check(o.dll, exports=o.exports)
            print("\n".join(map(str, issues)) or "compatible")
            return int(bool(issues))
        if o.output:
            translate(o.dll, exports=o.exports, header_name=pathlib.Path(o.output).stem + ".h").write(o.output)
        else:
            build(o.dll, o.build[1:], o.build[0], exports=o.exports, flags=o.cflag)
    except (LiftError, PEError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
