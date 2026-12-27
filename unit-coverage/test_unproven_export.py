#!/usr/bin/env python3
"""Regression test: top-level Unproven export across atomics, vector-extra, and
thread-local when used directly as backends to imports.Program with NO shim.

Uses ONLY original source-built PE32+ fixtures compiled in a temp directory
with x86_64-w64-mingw32-gcc/dlltool (zero game files touched).
"""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
IMPORTS_PATH = RECOMP_DIR / "imports" / "imports.py"
BACKENDS = (
    ("atomics", RECOMP_DIR / "atomics" / "atomics.py"),
    ("vector_extra", RECOMP_DIR / "vector-extra" / "vector_extra.py"),
    ("thread_local", RECOMP_DIR / "thread-local" / "thread_local.py"),
)


def _load_mod(path: pathlib.Path, mod_name: str):
    before_mods = dict(sys.modules)
    before_path = list(sys.path)
    try:
        sys.path.insert(0, str(path.parent))
        spec = importlib.util.spec_from_file_location(mod_name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before_mods)
        sys.path[:] = before_path
    return mod


def _build_fixture(td: pathlib.Path) -> pathlib.Path:
    def_path = td / "ucrt.def"
    lib_path = td / "libucrt.a"
    src_path = td / "reg_import_fixture.c"
    exe_path = td / "reg_import_fixture.exe"

    def_path.write_text("LIBRARY ucrtbase.dll\nEXPORTS\nsin\n", encoding="utf-8")
    subprocess.run(
        ["x86_64-w64-mingw32-dlltool", "-d", str(def_path), "-l", str(lib_path), "-m", "i386:x86-64"],
        check=True,
        capture_output=True,
    )
    src_path.write_text(
        r"""
__declspec(dllimport) double sin(double);
#define API __declspec(dllexport)

double (*volatile g_keep)(double);

/* Register-loaded supported import call: proven and accepted. */
API double reg_ok(double x) {
    double (*p)(double) = sin;
    return p(x) + p(x + 1.0) * p(x + 2.0);
}

/* Register-loaded import mixed with unresolved indirect call: refused cleanly. */
API double reg_mixed(double x, int k) {
    double (*p)(double) = k ? sin : g_keep;
    return p(x) + p(x + 1.0);
}

/* Unresolved register-loaded import stored to global: refused cleanly. */
API void reg_store(void) {
    g_keep = sin;
}

/* Entry calling unresolved global function pointer: refused cleanly. */
API double reg_unresolved(double x) {
    return g_keep(x);
}
""",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "x86_64-w64-mingw32-gcc",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-s",
            "-Wl,-e,reg_ok,--no-insert-timestamp",
            str(src_path),
            str(lib_path),
            "-o",
            str(exe_path),
        ],
        check=True,
        capture_output=True,
    )
    return exe_path


def main() -> int:
    imp = _load_mod(IMPORTS_PATH, "_test_imp")
    with tempfile.TemporaryDirectory(prefix="uc_unproven_") as td:
        exe = _build_fixture(pathlib.Path(td))
        for label, path in BACKENDS:
            be = _load_mod(path, f"_test_be_{label}")
            # 1. Export identity check (NO proxy shim)
            assert hasattr(be, "Unproven"), f"{label}: missing top-level Unproven"
            assert be.Unproven is be.dp.Unproven, f"{label}: Unproven != dp.Unproven"
            assert be.Unproven is be.ct.Unproven, f"{label}: Unproven != ct.Unproven"
            assert be.Unproven is be.jump_tables.Unproven, f"{label}: Unproven != jump_tables.Unproven"
            assert issubclass(be.Unproven, Exception), f"{label}: Unproven not Exception"

            # 2. Direct imports.Program integration (NO shim)
            prog = imp.Program(exe, backend=be, optimize=True, rules=None)
            p_ok = prog.plan(["reg_ok"])
            assert p_ok.complete, f"{label}: reg_ok should plan complete, got {p_ok.refused}"
            for name in ("reg_mixed", "reg_store", "reg_unresolved"):
                p_bad = prog.plan([name])
                assert not p_bad.complete, f"{label}: {name} should be refused"

            # 3. Force prover.run() to raise Unproven on a function with `mov reg, [slot]`
            #    and verify imports.Program catches backend.Unproven cleanly (no AttributeError).
            orig_run = be.ct._CallProver.run
            raised = [0]

            def boom_run(self):
                raised[0] += 1
                raise be.Unproven("forced unproven regression test")

            be.ct._CallProver.run = boom_run
            try:
                prog_u = imp.Program(exe, backend=be, optimize=True, rules=None)
                p_forced = prog_u.plan(["reg_ok"])
                assert raised[0] >= 1, f"{label}: ImportProver.run was not exercised"
                assert not p_forced.complete, f"{label}: forced Unproven must refuse reg_ok"
            finally:
                be.ct._CallProver.run = orig_run

            print(f"PASS {label}: Unproven export identical, direct imports.Program OK, forced Unproven caught ({raised[0]}x)")

    print("ALL UNPROVEN REGRESSION TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
