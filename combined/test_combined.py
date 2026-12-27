#!/usr/bin/env python3
"""Verification & negative tests for static-recomp/combined/."""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import combine as cb  # noqa: E402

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
    dll = HERE / "build" / "fixture_combined.dll"
    bad_dll = HERE / "build" / "bad_combined.dll"
    harness = HERE / "build" / "harness"
    manifest = json.loads((HERE / "build" / "lifted_combined.json").read_text(encoding="utf-8"))

    sha_before = hashlib.sha256(dll.read_bytes()).hexdigest()

    print("=== 1. Safety caps & zero-embed manifest ===")
    check("cap_16mib_preserved", cb.MAX_MUTABLE_BYTES == (16 << 20))
    check("virt_cap_512mib", cb.MAX_MUTABLE_VIRTUAL_BYTES == (512 << 20))
    check("embedded_bytes_zero", manifest["embedded_data_bytes"] == 0)
    check("has_simd_insns", manifest["simd_instructions"] > 0, str(manifest["simd_instructions"]))
    check("has_ro_slice", len(manifest["immutable_slices"]) >= 1)
    check("has_large_mut_virt", manifest["mutable_virtual_bytes_total"] >= 64_787_864)
    check("raw_mut_le_16mib", manifest["mutable_raw_bytes_total"] <= (16 << 20))

    print("=== 2. Runtime traps (bounds, immutable separation, budget, lifecycle) ===")
    traps = [
        ("trap_null_instance",        "1", "null or freed"),
        ("trap_write_to_rdata",       "2", "immutable read-only section"),
        ("trap_oob_read_bss",         "3", "outside guest stack"),
        ("trap_page_budget_exceeded", "4", "budget exceeded"),
        ("trap_post_free_call",       "5", "null or freed"),
    ]
    for name, mode, substr in traps:
        p = subprocess.run([str(harness), str(dll), mode], text=True, capture_output=True, check=False)
        check(name, p.returncode != 0 and substr in p.stderr.lower(), f"rc={p.returncode} err={p.stderr!r}")

    print("=== 3. Original PE unmodified ===")
    sha_after = hashlib.sha256(dll.read_bytes()).hexdigest()
    check("original_dll_sha256_unchanged", sha_before == sha_after == manifest["pe_sha256"])

    print("=== 4. Negative Win64 DLL rejections ===")
    img_bad = cb.PEImage(bad_dll)
    an = cb.CombinedAnalyzer(img_bad)
    expected = {
        "bad_reloc_ptr":   {"loader_reloc"},
        "bad_import":      {"indirect_branch"},
        "bad_indirect":    {"indirect_branch"},
        "bad_const_write": {"data_write"},
        "bad_rsqrt":       {"unsupported_precision", "unsupported"},
        "bad_double":      {"unsupported_precision", "unsupported"},
    }
    for exp_name, allowed in expected.items():
        rva = img_bad.exports.get(exp_name)
        if rva is None:
            check(f"reject_{exp_name}", False, "missing export")
            continue
        issues = an.function(rva).issues
        codes = {i.code for i in issues}
        check(f"reject_{exp_name}", bool(codes & allowed), f"issues={[i.to_dict() for i in issues]}")

    print("=== 5. check_ranges API smoke ===")
    img_ok = cb.PEImage(dll)
    rva0 = img_ok.exports["cb_get_step_count"]
    rf0 = img_ok.runtime_function(rva0)
    end0 = rf0.end if rf0 else rva0 + 7
    reps = cb.check_ranges(dll, [(rva0, end0)])
    check("check_ranges_ok", len(reps) == 1 and reps[0].compatible, str(reps[0].to_dict()))

    print(f"\ncombined verification tests: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
