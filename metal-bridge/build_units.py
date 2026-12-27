#!/usr/bin/env python3
"""Translate build/fixture_scene.dll via ../modules with ../vector-extra backend
into individual ARM64 Mach-O .o units, compile native Obj-C/Metal host.m, and link
both standard (-O2) and ASan/UBSan (-O1 -fsanitize=address,undefined) binaries.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
MODULES_DIR = HERE.parent / "modules"
VECTOR_EXTRA_PY = HERE.parent / "vector-extra" / "vector_extra.py"
BUILD = HERE / "build"
DLL = BUILD / "fixture_scene.dll"
UNITS_DIR = BUILD / "units"
SUPPORT_DIR = BUILD / "metal_host.support"
HOST_O = BUILD / "host.o"
OUT_APP = BUILD / "metal_host"
OUT_ASAN = BUILD / "metal_host_asan"

sys.path.insert(0, str(MODULES_DIR))
import modules as md  # noqa: E402


def main() -> int:
    prog = md.Program(DLL, backend=VECTOR_EXTRA_PY)
    entries = sorted(prog.image.exports)
    plan = prog.plan(entries)
    if not plan.complete:
        print(f"Plan incomplete: {plan.refused}", file=sys.stderr)
        return 1
    objs = prog.compile_each(plan.units.values(), UNITS_DIR, jobs=2)
    req_err = prog.requirements(objs, entries)
    if req_err.missing or req_err.problems:
        print(f"Link requirements failed: {req_err}", file=sys.stderr)
        return 1
    print(f"Compiled {len(objs)} ARM64 Mach-O units: {[o.name for o in objs]}")

    support_objs = prog.support(SUPPORT_DIR, entries, prefix="mb_")
    entries_h = SUPPORT_DIR / "entries.h"

    subprocess.run(
        [
            "clang", "-arch", "arm64", "-O2", "-fobjc-arc",
            "-Wall", "-Wextra", "-Werror",
            f'-DTRANSLATED_H="{entries_h}"',
            "-c", str(HERE / "host.m"), "-o", str(HOST_O),
        ],
        check=True,
    )
    subprocess.run(
        [
            "clang", "-arch", "arm64",
            str(HOST_O), *map(str, objs), *map(str, support_objs),
            "-framework", "Metal", "-framework", "Foundation", "-lm",
            "-o", str(OUT_APP),
        ],
        check=True,
    )

    # Also build ASan + UBSan instrumented binary from the unit .c + support .c sources.
    san_flags = [
        "-arch", "arm64", "-O1", "-g", "-ffp-contract=off",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
        "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
    ]
    unit_cs = [o.with_suffix(".c") for o in objs]
    support_cs = [SUPPORT_DIR / "runtime.c", SUPPORT_DIR / "entries.c"]
    host_san_o = BUILD / "host_asan.o"
    subprocess.run(
        [
            "clang", *san_flags, "-fobjc-arc",
            f'-DTRANSLATED_H="{entries_h}"',
            "-c", str(HERE / "host.m"), "-o", str(host_san_o),
        ],
        check=True,
    )
    san_objs = []
    for c_file in [*unit_cs, *support_cs]:
        out_o = BUILD / (c_file.stem + "_asan.o")
        subprocess.run(
            ["clang", *san_flags, "-std=c11", f"-I{SUPPORT_DIR}", "-c", str(c_file), "-o", str(out_o)],
            check=True,
        )
        san_objs.append(out_o)
    subprocess.run(
        [
            "clang", "-arch", "arm64", "-fsanitize=address,undefined",
            str(host_san_o), *map(str, san_objs),
            "-framework", "Metal", "-framework", "Foundation", "-lm",
            "-o", str(OUT_ASAN),
        ],
        check=True,
    )

    (BUILD / "scene_build_summary.json").write_text(
        json.dumps(
            {
                "entries": entries,
                "objects": len(objs),
                "functions": len(plan.units),
                "tag": prog.tag,
                "unit_requires": {
                    f"0x{r:x}": [f"0x{t:x}" for t in u.requires]
                    for r, u in plan.units.items()
                },
            },
            indent=2,
        )
        + "\n"
    )
    print(f"Linked {OUT_APP.name} and {OUT_ASAN.name} ({len(plan.units)} functions in {len(objs)} units)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
