#!/usr/bin/env python3
"""Verification & negative test suite for static-recomp/mutable-view/."""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
LINKED_DIR = HERE.parent / "linked"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(LINKED_DIR))

import lift_linked as linked  # noqa: E402
import mutable_view as mv  # noqa: E402
from pe_image import PEImage  # noqa: E402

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
    dll = HERE / "build" / "fixture_mut.dll"
    bad_dll = HERE / "build" / "bad_mut_fixture.dll"
    harness = HERE / "build" / "harness"
    manifest = json.loads((HERE / "build" / "lifted_mut.json").read_text(encoding="utf-8"))

    sha_before = hashlib.sha256(dll.read_bytes()).hexdigest()

    print("=== 1. Upstream linked/ separation & zero-embed manifest ===")
    try:
        linked.lift_linked(dll)
        check("upstream_refuses_mutable_dll", False)
    except linked.LinkedLiftError as exc:
        check("upstream_refuses_mutable_dll", any(i.code == "mutable_data" for i in exc.issues))

    check("embedded_bytes_zero", manifest["embedded_data_bytes"] == 0)
    check("has_ro_slice", len(manifest["immutable_slices"]) == 1)
    check("has_data_and_bss_slices", {s["section_name"] for s in manifest["mutable_slices"]} == {".data", ".bss"})
    check("bss_raw_size_zero", any(s["section_name"] == ".bss" and s["raw_size"] == 0 for s in manifest["mutable_slices"]))

    print("=== 2. Runtime traps (bounds, immutable separation, lifecycle) ===")
    r7 = subprocess.run([str(harness), str(dll), "7"], text=True, capture_output=True, check=False)
    check("negative_init_and_reset_api", r7.returncode == 0, f"rc={r7.returncode} err={r7.stderr}")

    traps = [
        ("trap_null_instance",      "1", "null or freed"),
        ("trap_oob_read_past_data", "2", "outside guest stack"),
        ("trap_oob_read_before",    "3", "outside guest stack"),
        ("trap_oob_write_past",     "4", "outside guest stack"),
        ("trap_write_to_rdata",     "5", "immutable read-only section"),
        ("trap_call_after_free",    "6", "null or freed"),
        ("trap_cross_boundary_wr",  "8", "outside guest stack"),
    ]
    for name, mode, substr in traps:
        p = subprocess.run([str(harness), str(dll), mode], text=True, capture_output=True, check=False)
        check(name, p.returncode != 0 and substr in p.stderr.lower(), f"rc={p.returncode} err={p.stderr!r}")

    print("=== 3. Original PE file unmodified ===")
    sha_after = hashlib.sha256(dll.read_bytes()).hexdigest()
    check("original_dll_sha256_unchanged", sha_before == sha_after == manifest["pe_sha256"])

    print("=== 4. Negative Win64 DLL rejections (imports, reloc ptr, const write, indirect, float) ===")
    if bad_dll.exists():
        img_bad = PEImage(bad_dll)
        an = mv.MutableAnalyzer(img_bad)
        expected = {
            "bad_reloc_ptr_read": {"loader_reloc", "loader_data"},
            "bad_import_call":    {"indirect_branch", "unsupported", "loader_data"},
            "bad_indirect_call":  {"indirect_branch"},
            "bad_const_write":    {"data_write"},
            "bad_float_op":       {"unsupported"},
        }
        for exp_name, allowed_codes in expected.items():
            rva = img_bad.exports.get(exp_name)
            if rva is None:
                check(f"reject_{exp_name}", False, "export missing")
                continue
            fn = an.function(rva)
            codes = {i.code for i in fn.issues}
            check(f"reject_{exp_name}", bool(codes & allowed_codes), f"issues={[i.to_dict() for i in fn.issues]}")
    else:
        check("bad_mut_dll_exists", False, f"missing {bad_dll}")

    print("=== 5. Loader-managed slot overlap check (unit test) ===")
    img = PEImage(dll)
    orig_protected = list(img.protected)
    try:
        # Pretend first 8 bytes of .data are loader-patched
        img.protected = [(0x2000, 0x2008)]
        an2 = mv.MutableAnalyzer(img)
        res = an2._data_problem(0x2000, 4)
        check("reject_loader_protected_data_slot", res is not None and res[0] == "loader_data", str(res))
        # Adjacent unpatched bytes remain allowed
        res_ok = an2._data_problem(0x2008, 4)
        check("allow_unpatched_data_slot", res_ok is None, str(res_ok))
    finally:
        img.protected = orig_protected

    print("=== 6. Sparse large-BSS (64 MiB virtual, 16 MiB page budget, mixed prefix) ===")
    check("mutable_page_budget_kept_16mib", mv.MAX_MUTABLE_BYTES == (16 << 20))
    lb_dll = HERE / "build" / "fixture_large_bss.dll"
    lb_manifest_p = HERE / "build" / "lifted_large_bss.json"
    lb_harness = HERE / "build" / "harness_sparse"
    if lb_dll.exists() and lb_manifest_p.exists() and lb_harness.exists():
        lb_m = json.loads(lb_manifest_p.read_text(encoding="utf-8"))
        check("large_bss_virtual_gt_64m", lb_m["mutable_virtual_bytes_total"] >= 64_787_864)
        check("large_bss_raw_le_16m", lb_m["mutable_raw_bytes_total"] <= (16 << 20))
        check("large_bss_budget_16m", lb_m["mutable_page_budget_bytes"] == (16 << 20))
        # Exact mixed slice (64,787,984 B virtual, 120 B file-backed prefix)
        from pe_image import Section
        mixed_sect = Section(".data", 0x2000, 64_787_984, 0x600, 120, 0xC0000040)
        fake_img = object.__new__(PEImage)
        fake_img.data = img.data
        fake_img.section_at = lambda rva: mixed_sect if 0x2000 <= rva < 0x2000 + 64_787_984 else None  # type: ignore[attr-defined]
        sd = mv._build_slice_descs(fake_img, [(0x2000, 0x2000 + 64_787_984)], writable=True)
        check("mixed_120_prefix_64m_tail_desc", sd[0].vsize == 64_787_984 and sd[0].raw_size == 120)

        sparse_traps = [
            ("trap_page_budget_exceeded", "1", "budget exceeded"),
            ("trap_large_bss_oob_read",   "2", "outside guest stack"),
            ("trap_large_bss_oob_write",  "3", "outside guest stack"),
        ]
        for name, mode, substr in sparse_traps:
            p = subprocess.run([str(lb_harness), str(lb_dll), mode], text=True, capture_output=True, check=False)
            check(name, p.returncode != 0 and substr in p.stderr.lower(), f"rc={p.returncode} err={p.stderr!r}")
    else:
        check("large_bss_artifacts_present", False)

    print(f"\nmutable-view verification tests: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
