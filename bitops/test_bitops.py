#!/usr/bin/env python3
"""Rejection, undefined-flag, API, and regression tests for static-recomp/bitops/."""

from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
COMBINED_DIR = HERE.parent / "combined"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(COMBINED_DIR))

import bitops as bo  # noqa: E402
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
    dll = HERE / "build" / "fixture_bitops.dll"
    bad_dll = HERE / "build" / "bad_bitops.dll"
    manifest = json.loads((HERE / "build" / "lifted_bitops.json").read_text(encoding="utf-8"))

    print("=== 1. Coverage & isolation from unmodified combined/ ===")
    check("all_15_bitops_exercised",
          bo.BITOP_MNEMONICS.issubset(set(manifest["opcode_counts"].keys())),
          f"missing={sorted(bo.BITOP_MNEMONICS - set(manifest['opcode_counts'].keys()))}")
    check("combined_still_rejects_bitops_dll", bool(cb.check(dll)))
    check("bitops_accepts_bitops_dll", bo.check(dll) == [])
    check("caps_preserved", bo.cb.MAX_MUTABLE_BYTES == (16 << 20) and bo.cb.MAX_MUTABLE_VIRTUAL_BYTES == (512 << 20))

    print("=== 2. Explicit rejections (bad_bitops.dll) ===")
    img_bad = bo.PEImage(bad_dll)
    expected = {
        "bad_bt_mem_reg":     "unsupported",
        "bad_bswap16":        "unsupported",
        "bad_movbe_ro_write": "data_write",
        "bad_andn_undef_pf":  "undefined_flags",
        "bad_bextr_undef_sf": "undefined_flags",
        "bad_blsr_undef_pf":  "undefined_flags",
        "bad_tzcnt_undef_sf": "undefined_flags",
        "bad_bt_undef_of":    "undefined_flags",
        "bad_lock_bts":       "unsupported",
        "bad_lock_btr":       "unsupported",
        "bad_bts_mem_reg":    "unsupported",
        "bad_btr_mem_reg":    "unsupported",
        "bad_bts_ro_write":   "data_write",
        "bad_btr_ro_write":   "data_write",
        "bad_bzhi_undef_pf":  "undefined_flags",
        "bad_bts_undef_of":   "undefined_flags",
        "bad_btr_undef_sf":   "undefined_flags",
    }
    for exp_name, code in expected.items():
        rva = img_bad.exports.get(exp_name)
        if rva is None:
            check(f"reject_{exp_name}", False, "missing export")
            continue
        issues = bo.check(img_bad, exports=[exp_name])
        codes = {i.code for i in issues}
        check(f"reject_{exp_name}", code in codes, f"issues={[i.to_dict() for i in issues]}")

    print("=== 3. check_ranges API compatibility ===")
    img_ok = bo.PEImage(dll)
    rva = img_ok.exports["bo_rorx32"]
    rf = img_ok.runtime_function(rva)
    end = rf.end if rf else rva + 5
    reps = bo.check_ranges(img_ok, [(rva, end)])
    check("check_ranges_rorx32", len(reps) == 1 and reps[0].compatible, str(reps[0].to_dict()))

    print("=== 4. Regression check on combined fixture (if present) ===")
    cb_dll = HERE.parent / "combined" / "build" / "fixture_combined.dll"
    if cb_dll.exists():
        check("bitops_accepts_combined_dll", bo.check(cb_dll) == [])
    else:
        print("  [SKIP] combined fixture not built")

    print(f"\nbitops verification tests: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
