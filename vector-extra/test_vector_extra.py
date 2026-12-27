#!/usr/bin/env python3
"""Verification, negative refusal, trap, NEON-lowering, API, and regression tests
for static-recomp/vector-extra/.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import vector_extra as ve  # noqa: E402

BUILD = HERE / "build"
DLL = BUILD / "fixture_vector_extra.dll"
BAD_DLL = BUILD / "bad_vector_extra.dll"
OBJ = BUILD / "lifted_vector_extra_arm64.o"
HARNESS = BUILD / "harness"
ATOMICS_DLL = HERE.parent / "atomics" / "build" / "fixture_atomics.dll"
DISPATCH_EXE = HERE.parent / "dispatch" / "build" / "clang_O1.exe"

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


print("=== 1. API constants, isolation from unmodified atomics/, and manifest ===")
expected_new = {"vpsignb", "vtestps", "vpmaskmovd", "vpmaskmovq", "vmaskmovps", "vpsadbw"}
check("new_mnemonics_exact", ve.NEW_MNEMONICS == expected_new, str(ve.NEW_MNEMONICS))
check("new_mnemonics_disjoint_from_atomics", ve.NEW_MNEMONICS.isdisjoint(ve.ATOMIC_MNEMONICS))
check("atomic_mnemonics_preserved", ve.ATOMIC_MNEMONICS == ve.at.ATOMIC_MNEMONICS and len(ve.ATOMIC_MNEMONICS) == 12)
check("api_version_1_0", ve.API_VERSION == "1.0")
check("atomics_api_version_1_1", ve.at.API_VERSION == "1.1")

# Verify unmodified atomics/ v1.1 refuses fixture_vector_extra.dll
r_at = subprocess.run(
    [sys.executable, str(HERE.parent / "atomics" / "atomics.py"), str(DLL), "--check"],
    capture_output=True, text=True,
)
check("atomics_v1_1_still_rejects_vector_extra_dll", r_at.returncode != 0)

manifest = json.loads((BUILD / "lifted_vector_extra.json").read_text())
counts = manifest.get("vector_extra_counts", {})
check("all_6_new_mnemonics_exercised", set(counts.keys()) == expected_new, str(counts))
check("manifest_records_translator", manifest.get("translator") == "vector_extra")
check("manifest_records_atomics_version", manifest.get("atomics_api_version") == "1.1")
check("manifest_preserves_atomic_instructions", manifest.get("atomic_instructions", 0) >= 2)

print("=== 2. Verify real ARM64 NEON instructions emitted ===")
dis = subprocess.check_output(["objdump", "-d", str(OBJ)], text=True)
check("neon_vpsadbw_uabdl_or_uabd_emitted", ("uabd" in dis or "sabd" in dis) and "uaddlp" in dis)
check("neon_vpsignb_select_emitted", "bsl" in dis or "bit" in dis or "bif" in dis)
check("neon_vtestps_bic_emitted", "bic" in dis)

print("=== 3. Runtime traps (active masked lanes OOB / RO MUST trap) ===")
trap_modes = [
    (1, "trap_maskmovd128_load_oob_end"),
    (2, "trap_maskmovd256_store_oob_end"),
    (3, "trap_maskmovq256_load_unmapped"),
    (4, "trap_maskmovps256_store_ro"),
    (5, "trap_maskmovd128_load_oob_start"),
    (6, "trap_maskmovps128_store_ro_single_lane"),
]
for mode, name in trap_modes:
    r = subprocess.run([str(HARNESS), str(DLL), str(mode)], capture_output=True, text=True)
    check(name, r.returncode != 0, f"rc={r.returncode} stderr={r.stderr.strip()}")

print("=== 4. Negative Win64 DLL rejections (bad_vector_extra.dll) ===")
bad_img = ve.PEImage(BAD_DLL.read_bytes())
for exp in sorted(bad_img.exports):
    issues = ve.check(BAD_DLL, exports=[exp])
    check(f"reject_{exp}", bool(issues), "unexpectedly accepted")

print("=== 5. API, subclassing, and flag propagation ===")
check("has_dp_and_linked", hasattr(ve, "dp") and hasattr(ve, "linked") and hasattr(ve, "cb"))
check("has_translate_and_check_ranges", callable(ve.translate) and callable(ve.check_ranges))
img = ve.PEImage(DLL.read_bytes())
sub_ok = issubclass(ve.cb.CombinedAnalyzer, ve.at.dp.Analyzer)
check("subclass_combined_analyzer_ok", sub_ok)
rva = img.exports["ve_vpsignb128_rr"]
reps = ve.check_ranges(DLL, [(rva, rva + 0x20)])
check("check_ranges_ok", len(reps) == 1)
opps = ve.opportunities(DLL, [(rva, rva + 0x20)], strict=ve.cb.CombinedAnalyzer(img))
check("opportunities_strict_ok", isinstance(opps, list))
calls = ve.find_calls(DLL)
check("find_calls_ok", isinstance(calls, list))

# Check flag_step semantics using synthetic objects
class _FakeInsn:
    def __init__(self, mnemonic: str):
        self.mnemonic = mnemonic

check("flag_step_vtestps_defines_all", ve.linked._flag_step(_FakeInsn("vtestps"), 0x3F, "cmp") == (0, None))
for m in ("vpsignb", "vpsadbw", "vpmaskmovd", "vpmaskmovq", "vmaskmovps"):
    check(f"flag_step_{m}_preserves", ve.linked._flag_step(_FakeInsn(m), 0x15, "cmp") == (0x15, "cmp"))

print("=== 6. Combined mixed atomics + dispatch regression (read-only) ===")
if ATOMICS_DLL.exists():
    res_at = ve.translate(ATOMICS_DLL)
    check(
        "regression_atomics_fixture_translates",
        res_at.manifest.get("atomic_instructions") == 38 and len(res_at.manifest["functions"]) == 36,
        f"atomics={res_at.manifest.get('atomic_instructions')} fns={len(res_at.manifest['functions'])}",
    )
else:
    check("regression_atomics_fixture_exists", False, str(ATOMICS_DLL))

if DISPATCH_EXE.exists():
    import importlib.util
    spec = importlib.util.spec_from_file_location("_ref_at", HERE.parent / "atomics" / "atomics.py")
    ref_at = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = ref_at
    spec.loader.exec_module(ref_at)
    dp_img = ve.PEImage(DISPATCH_EXE)
    strict_exports = [n for n in sorted(dp_img.exports) if ref_at.check(dp_img, exports=[n]) == []]
    ve_ok = all(ve.check(dp_img, exports=[n]) == [] for n in strict_exports)
    check(
        f"regression_dispatch_clang_O1_strict_{len(strict_exports)}",
        len(strict_exports) == 21 and ve_ok,
        f"len={len(strict_exports)} ve_ok={ve_ok}",
    )
    at_calls = ref_at.find_calls(dp_img, exports=strict_exports)
    ve_calls = ve.find_calls(dp_img, exports=strict_exports)
    check("regression_dispatch_proofs_identical", at_calls == ve_calls)
else:
    check("regression_dispatch_exe_exists", False, str(DISPATCH_EXE))

print(f"\nvector-extra verification tests: {passed} passed, {failed} failed")
raise SystemExit(0 if failed == 0 else 1)
