#!/usr/bin/env python3
"""../integrated plus compiler-generated switch statements that use read-only jump tables.

    tables = find_switches("x.dll")                 # every indirect jump: proven table, or why not
    issues = check("x.dll", exports=["f"])          # [] means translate() will succeed
    result = translate("x.dll", exports=["f"])      # raises PEError or LiftError
    exe    = build("x.dll", ["harness.c"], "out/app")
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


jump_tables = _load("_switch_jump_tables", HERE / "jump_tables.py")
_saved = {k: v for k, v in sys.modules.items() if k.startswith("_integrated_")}
base = _load("_switch_integrated", HERE.parent / "integrated" / "translate.py")   # private: safe to extend
sys.modules.update(_saved)
linked = base.linked
Analyzer = linked.Analyzer = base.Analyzer = jump_tables.install(linked, base.Analyzer)
PEImage, PEError, Issue, LiftError, Result = base.PEImage, base.PEError, base.Issue, base.LiftError, base.Result
JumpTable, CFLAGS = jump_tables.JumpTable, base.CFLAGS
_base_translate = base.translate


def _roots(img, exports, ranges) -> List[int]:
    return [img.exports[n] for n in (exports if exports is not None else () if ranges else sorted(img.exports))
            if n in img.exports] + [a for a, _ in ranges]


def find_switches(source, *, exports: Optional[Sequence[str]] = None,
                  ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    """One record per indirect jump in the chosen code (default: all exports and what they call).

    Proven: {"function", "jump", "proven": True, "table", "entries", "targets"}; else "proven": False and "reason"."""
    img = source if isinstance(source, PEImage) else PEImage(source)
    out = []
    for fn in Analyzer(img).closure(_roots(img, exports, ranges)):
        out += [{"function": f"0x{fn.rva:x}", "proven": True, **t.to_dict()} for t in fn.switches.values()]
        out += [{"function": f"0x{fn.rva:x}", "proven": False, "jump": f"0x{i.rva:x}", "reason": i.detail}
                for i in fn.issues if i.code == "unproven_switch"]
    return sorted(out, key=lambda d: int(d["jump"], 16))


def translate(source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "translated_"):
    """As integrated.translate(); the manifest also lists the switches."""
    img = source if isinstance(source, PEImage) else PEImage(source)
    res = _base_translate(img, exports=exports, ranges=ranges, prefix=prefix)
    return Result(res.c_source, res.h_source, {**res.manifest, "translator": "switch",
                                              "switches": find_switches(img, exports=exports, ranges=ranges)})


base.translate = translate          # so that check(), build() and main() below include switches
check, build = base.check, base.build


def check_ranges(source, ranges: Iterable[Tuple[int, int]]):
    """Per-range compatibility reports (start_rva, end_rva exclusive); bad ranges are reported, not raised."""
    return base.check_ranges(source, ranges)


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 2 and argv[0] == "--switches":
        try:
            found = find_switches(argv[1])
        except (PEError, LiftError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(found, indent=2))
        return 0 if all(s["proven"] for s in found) else 1
    return base.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
