#!/usr/bin/env python3
"""Verification, negative refusal, non-widening, modules/imports compatibility,
and regression tests for static-recomp/address-values/.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import address_values as av  # noqa: E402

BUILD = HERE / "build"
DLL = BUILD / "fixture_addr.dll"
BAD_DLL = BUILD / "bad_addr.dll"
C_DLL = BUILD / "fixture_c_addr.dll"
VECTOR_EXTRA_DLL = HERE.parent / "vector-extra" / "build" / "fixture_vector_extra.dll"
ATOMICS_DLL = HERE.parent / "atomics" / "build" / "fixture_atomics.dll"
MODULES_DIR = HERE.parent / "modules"
IMPORTS_DIR = HERE.parent / "imports"

passed = 0
failed = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def sym_vas(dll: pathlib.Path) -> dict:
    out = subprocess.check_output(["x86_64-w64-mingw32-nm", str(dll)], text=True)
    res = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in ("local_label_a", "local_label_b", "local_label_c"):
            res[parts[2]] = int(parts[0], 16)
    return res


print("=== 1. Contrast against frozen vector-extra/ (previously refused with code_address) ===")
img = av.PEImage(DLL.read_bytes())
vas = sym_vas(DLL)
check("found_local_labels", len(vas) == 3, str(vas))

# Unmodified vector-extra/ MUST refuse fixture_addr.dll with code_address!
r_ve = subprocess.run(
    [sys.executable, str(HERE.parent / "vector-extra" / "vector_extra.py"), str(DLL), "--check"],
    capture_output=True, text=True,
)
check("vector_extra_refuses_fixture_addr", r_ve.returncode != 0 and "code_address" in r_ve.stdout, r_ve.stdout)

# address_values.py MUST accept all positive exports cleanly!
issues = av.check(DLL)
check("address_values_accepts_fixture_addr", issues == [], str(issues))

# Verify NO widening of callable entries (local_label_* NOT added to function_addresses!)
an = av.Analyzer(img)
local_rvas = {va - img.image_base for va in vas.values()}
widened = False
for name, rva in img.exports.items():
    fn = an.function(rva)
    if fn.function_addresses & local_rvas:
        widened = True
check("no_callable_entry_widening", not widened)

print("=== 2. Negative Win64 DLL refusals (every export MUST stay refused) ===")
bad_img = av.PEImage(BAD_DLL.read_bytes())
for exp in sorted(bad_img.exports):
    iss = av.check(BAD_DLL, exports=[exp])
    check(f"reject_{exp}", bool(iss), "unexpectedly accepted!")

print("=== 3. API, scanner/check_ranges, modules/ & imports/ Program compatibility ===")
check("api_version_1_1", av.API_VERSION == "1.1")
check("exports_ve_and_at_mnemonics", av.NEW_MNEMONICS == av.ve.NEW_MNEMONICS and av.ATOMIC_MNEMONICS == av.at.ATOMIC_MNEMONICS)
rva0 = img.exports["av_diff_labels"]
reps = av.check_ranges(DLL, [(rva0, rva0 + 0x12)])
check("check_ranges_ok", len(reps) == 1 and reps[0].self_compatible, str(reps))
opps = av.opportunities(DLL, [(rva0, rva0 + 0x12)], strict=av.cb.CombinedAnalyzer(img))
check("opportunities_strict_ok", isinstance(opps, list))

# Real compiler-built C fixture (GCC computed-goto labels-as-values):
# refused by frozen vector-extra/, accepted by address_values.py v1.1!
r_vec = subprocess.run(
    [sys.executable, str(HERE.parent / "vector-extra" / "vector_extra.py"), str(C_DLL), "--check"],
    capture_output=True, text=True,
)
check("vector_extra_refuses_fixture_c_addr", r_vec.returncode != 0 and "code_address" in r_vec.stdout, r_vec.stdout)
c_issues = av.check(C_DLL)
check("address_values_accepts_fixture_c_addr", c_issues == [], str(c_issues))
c_res = av.translate(C_DLL)
check("fixture_c_addr_translates", len(c_res.manifest["entry_points"]) == 2)

# Unreachable candidate test: synthesize a fake unreachable candidate in _prove_code_values
# and verify it is NOT returned as proven!
an_u = av.Analyzer(img)
fn_u = an_u.function(img.exports["av_eq_same_label"])
proven_u, reasons_u = av._prove_code_values(img, fn_u, {0x9999: 0x1000})
check("unreachable_candidate_not_proven", proven_u == set() and 0x9999 in reasons_u, str((proven_u, reasons_u)))

sys.path.insert(0, str(MODULES_DIR))
import modules as md  # noqa: E402
prog = md.Program(DLL, backend=HERE / "address_values.py")
entries = sorted(prog.image.exports)
plan = prog.plan(entries)
check("modules_program_plan_complete", plan.complete and len(plan.units) == len(entries), str(plan.refused))
objs = prog.compile_each(plan.units.values(), BUILD / "modules.units", jobs=2)
prog.link(objs, BUILD / "modules_app", entries=entries, prefix="av_", c_files=[HERE / "harness.c"])
r_m = subprocess.run(
    [str(BUILD / "modules_app"), str(DLL), hex(vas["local_label_a"]), hex(vas["local_label_b"]), hex(vas["local_label_c"])],
    capture_output=True, text=True,
)
check("modules_app_runs", r_m.returncode == 0 and "0 failed" in r_m.stdout, r_m.stdout + r_m.stderr)

sys.path.insert(0, str(IMPORTS_DIR))
import imports as imp  # noqa: E402
iprog = imp.Program(DLL, backend=HERE / "address_values.py")
iplan = iprog.plan(entries)
check("imports_program_plan_complete", iplan.complete and len(iplan.units) == len(entries), str(iplan.refused))
iobjs = iprog.compile_each(iplan.units.values(), BUILD / "imports.units", jobs=2)
iprog.link(iobjs, BUILD / "imports_app", entries=entries, prefix="av_", c_files=[HERE / "harness.c"])
r_i = subprocess.run(
    [str(BUILD / "imports_app"), str(DLL), hex(vas["local_label_a"]), hex(vas["local_label_b"]), hex(vas["local_label_c"])],
    capture_output=True, text=True,
)
check("imports_app_runs", r_i.returncode == 0 and "0 failed" in r_i.stdout, r_i.stdout + r_i.stderr)

print("=== 4. Regressions on frozen vector-extra/ and atomics/ fixtures (read-only) ===")
if VECTOR_EXTRA_DLL.exists():
    rv = av.translate(VECTOR_EXTRA_DLL)
    check("regression_vector_extra_39", rv.manifest["vector_extra_instructions"] == 39)
if ATOMICS_DLL.exists():
    ra = av.translate(ATOMICS_DLL)
    check("regression_atomics_38", ra.manifest["atomic_instructions"] == 38)

print(f"\naddress-values verification tests: {passed} passed, {failed} failed")
raise SystemExit(0 if failed == 0 else 1)
