#!/usr/bin/env python3
"""Rejection, API, subclassing, ARM64-opcode & regression tests for static-recomp/atomics/."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
DISPATCH_DIR = HERE.parent / "dispatch"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(DISPATCH_DIR))

import atomics as at  # noqa: E402
import dispatch as dp  # noqa: E402

PASSED = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def main() -> int:
    dll = HERE / "build" / "fixture_atomics.dll"
    bad_dll = HERE / "build" / "bad_atomics.dll"
    harness = HERE / "build" / "harness"
    obj = HERE / "build" / "lifted_atomics_arm64.o"
    manifest = json.loads((HERE / "build" / "lifted_atomics.json").read_text(encoding="utf-8"))

    print("=== 1. Coverage & isolation from unmodified dispatch/ ===")
    check("all_12_atomic_fence_mnems_exercised",
          at.ATOMIC_MNEMONICS.issubset(set(manifest["opcode_counts"].keys())),
          f"missing={sorted(at.ATOMIC_MNEMONICS - set(manifest['opcode_counts'].keys()))}")
    check("dispatch_still_rejects_atomics_dll", bool(dp.check(dll)))
    check("atomics_accepts_atomics_dll", at.check(dll) == [])
    check("api_version_1_1", at.API_VERSION == "1.1" and manifest["api_version"] == "1.1")
    check("manifest_seq_cst_model", manifest["atomic_memory_model"] == "seq_cst_single_instance_per_thread_stable_storage")

    print("=== 2. Verify real ARM64 atomic & barrier instructions emitted ===")
    dis = subprocess.run(["objdump", "-d", str(obj)], text=True, capture_output=True, check=False).stdout
    has_cas = bool(re.search(r"\b(casal|casalb|casalh|ldaxr)\b", dis))
    has_add = bool(re.search(r"\b(ldaddal|ldaddalb|ldaddalh|ldaxr)\b", dis))
    has_swp = bool(re.search(r"\b(swpal|swpalb|swpalh|ldaxr)\b", dis))
    has_or  = bool(re.search(r"\b(ldsetal|ldsetalb|ldsetalh|ldaxr)\b", dis))
    has_and = bool(re.search(r"\b(ldclral|ldclralb|ldclralh|ldaxr)\b", dis))
    has_dmb = bool(re.search(r"\bdmb\b", dis))
    check("arm64_real_cas_emitted", has_cas)
    check("arm64_real_ldadd_emitted", has_add)
    check("arm64_real_swp_emitted", has_swp)
    check("arm64_real_ldset_emitted", has_or)
    check("arm64_real_ldclr_emitted", has_and)
    check("arm64_real_dmb_emitted", has_dmb)

    print("=== 3. Runtime traps (alignment, bounds) ===")
    traps = [
        ("trap_unaligned_cas64", "1", "unaligned atomic"),
        ("trap_unaligned_inc32", "2", "unaligned atomic"),
        ("trap_unaligned_xchg16", "3", "unaligned atomic"),
        ("trap_oob_atomic", "4", "outside guest stack"),
    ]
    for name, mode, substr in traps:
        p = subprocess.run([str(harness), str(dll), mode], text=True, capture_output=True, check=False)
        check(name, p.returncode != 0 and substr in p.stderr.lower(), f"rc={p.returncode} err={p.stderr!r}")

    print("=== 4. Negative Win64 DLL rejections (bad_atomics.dll) ===")
    img_bad = at.PEImage(bad_dll)
    expected = {
        "bad_cmpxchg_nolock":      "unsupported",
        "bad_xchg_reg_reg":        "unsupported",
        "bad_lock_sub":            "unsupported",
        "bad_lock_xor":            "unsupported",
        "bad_lock_cmpxchg8b":      "unsupported",
        "bad_lock_cmpxchg16b":     "unsupported",
        "bad_lock_inc_ro":         "data_write",
        "bad_xchg_ro":             "data_write",
        "bad_lock_cmpxchg_ro":     "data_write",
        "bad_misaligned_rip_atomic": "misaligned_data",
    }
    for exp_name, code in expected.items():
        if exp_name not in img_bad.exports:
            check(f"reject_{exp_name}", False, "missing export")
            continue
        issues = at.check(img_bad, exports=[exp_name])
        codes = {i.code for i in issues}
        check(f"reject_{exp_name}", code in codes, f"issues={[i.to_dict() for i in issues]}")

    print("=== 5. API & cb.CombinedAnalyzer subclassing compatibility ===")
    class SubAnalyzer(at.cb.CombinedAnalyzer):
        pass
    img_ok = at.PEImage(dll)
    rva = img_ok.exports["at_inc_data32"]
    rf = img_ok.runtime_function(rva)
    end = rf.end if rf else rva + 12
    sub_an = SubAnalyzer(img_ok)
    rep_sub = sub_an.check_range(rva, end)
    check("subclass_combined_analyzer_ok", rep_sub.compatible, str(rep_sub.to_dict()))
    reps = at.check_ranges(img_ok, [(rva, end)])
    check("check_ranges_ok", len(reps) == 1 and reps[0].compatible)
    opps = at.opportunities(img_ok, [(rva, end)], strict=sub_an)
    check("opportunities_strict_ok", len(opps) == 1 and opps[0]["class"] == "strict")
    check("find_calls_ok", at.find_calls(img_ok, exports=["at_inc_data32"]) == [])

    # Verify AF is marked undefined after lock or/and via linked._flag_step
    md = at.pilot._make_disassembler()
    lor_i = next(md.disasm(bytes.fromhex("f0480911"), 0))
    land_i = next(md.disasm(bytes.fromhex("f02111"), 0))
    check("lock_or_marks_af_undef", (at.linked._flag_step(lor_i, 0, None)[0] & at.linked.AF) != 0)
    check("lock_and_marks_af_undef", (at.linked._flag_step(land_i, 0, None)[0] & at.linked.AF) != 0)
    # Verify slice-relative page transition guard exists in emitted runtime
    c_text = (HERE / "build" / "lifted_atomics.c").read_text(encoding="utf-8")
    check("has_page_cross_guard", "crosses sparse page boundary" in c_text)
    check("has_host_align_guard", "host pointer alignment mismatch" in c_text)

    print("=== 6. Regression against dispatch/ fixture (read-only) ===")
    dp_exes = sorted((DISPATCH_DIR / "build").glob("*.exe"))
    if dp_exes:
        dp_exe = dp_exes[0]
        dp_img = dp.PEImage(dp_exe)
        strict_exports = [n for n in sorted(dp_img.exports) if dp.check(dp_img, exports=[n]) == []]
        if strict_exports:
            at_ok = all(at.check(dp_img, exports=[n]) == [] for n in strict_exports)
            check(f"regression_dispatch_{dp_exe.name}_strict_{len(strict_exports)}", at_ok)
            # Also verify strict proof preservation (st_checked/st_fold/etc.)
            dp_calls = dp.find_calls(dp_img, exports=strict_exports)
            at_calls = at.find_calls(dp_img, exports=strict_exports)
            check("regression_dispatch_proofs_identical", dp_calls == at_calls,
                  f"dp={dp_calls[:2]} at={at_calls[:2]}")
        else:
            print("  [SKIP] no strict exports in dispatch exe")
    else:
        print("  [SKIP] no dispatch fixture exe built")

    print(f"\natomics verification tests: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
