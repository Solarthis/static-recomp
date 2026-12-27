"""Shared by test_fast.py: builds the frame-runtime fixture with and without inline checks."""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT, B = HERE.parent, HERE / "build"
FRAME = ROOT / "frame-runtime"
sys.path.insert(0, str(HERE))
import fast  # noqa: E402

API = [ln.split("(")[0].split()[-1] for ln in (FRAME / "fixture.h").read_text().splitlines() if ln.startswith("API ")]
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
VECTOR = ROOT / "vector-extra" / "vector_extra.py"
OPTIONS = {"gcc_O2": {}, "clang_O2": {}, "vector": {"backend": VECTOR}}


def program(b, inline, **more):
    return fast.Program(B / f"{b}.exe", **{"dynamic_calls": True, "heap_size": 1 << 20, "fast": inline, **OPTIONS.get(b, {}), **more})


def native(name, flags=()):
    o = B / f"{name}.native.o"
    subprocess.run(["clang++", "-std=c++17", "-ffreestanding", "-fno-builtin", "-fno-exceptions", "-fno-rtti", "-ffp-contract=off", "-O2", "-Wall", "-Wextra", "-Werror",
                    *flags, "-c", str(FRAME / "fixture.cpp"), "-o", str(o)], check=True)
    return o


def both(b, name, harness, api, extra=(), flags=(), **options):
    """One program with both translations: exports with base_ use calls for memory access, those with fast_ inline checks."""
    objects, heads = list(extra), {}
    for inline, prefix in ((False, "base_"), (True, "fast_")):
        prog = program(b, inline, **options)
        plan = prog.plan(api)
        if not plan.complete:
            raise SystemExit(f"{name}: {plan.refused}")
        objects += prog.compile_each(plan.units.values(), B / f"{name}.{prefix}units", jobs=2, flags=flags)
        objects += prog.support(B / f"{name}.{prefix}support", api, prefix=prefix, flags=flags)
        heads[prefix] = B / f"{name}.{prefix}support" / "entries.h"
    subprocess.run(["clang", "-O2", "-Wall", "-Wextra", "-Werror", *flags, f'-DBASE_H="{heads["base_"]}"', f'-DFAST_H="{heads["fast_"]}"', str(HERE / harness),
                    *map(str, objects), "-lm", "-o", str(B / name)], check=True)
    return prog


def pair(b, extra=()):
    return both(b, f"{b}_pair", "pair.c", API, [native(f"{b}_pair"), *extra])
