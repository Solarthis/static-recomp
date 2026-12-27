#!/usr/bin/env python3
"""Verification & negative tests for static-recomp/region-view/."""

from __future__ import annotations

import json
import pathlib
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
LINKED_DIR = HERE.parent / "linked"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(LINKED_DIR))

import lift_linked as linked  # noqa: E402
import region_view as rv  # noqa: E402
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
    dll = HERE / "build" / "fixture_bigro.dll"
    rodata = HERE / "build" / "big_rodata.bin"
    lifted_c = HERE / "build" / "lifted_bigro.c"
    manifest_p = HERE / "build" / "lifted_bigro.json"
    harness = HERE / "build" / "harness"

    print("=== 1. Upstream linked/ cap preservation & refusal ===")
    check("upstream_cap_untouched_8mib", linked.MAX_DATA_BYTES == (8 << 20), f"got {linked.MAX_DATA_BYTES}")
    try:
        linked.lift_linked(dll)
        check("upstream_refuses_bigro_data_limit", False, "expected LinkedLiftError(data_limit)")
    except linked.LinkedLiftError as exc:
        codes = [i.code for i in exc.issues]
        check("upstream_refuses_bigro_data_limit", "data_limit" in codes, f"codes={codes}")

    print("=== 2. Zero embedded payload verification ===")
    c_text = lifted_c.read_text(encoding="utf-8")
    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    check("manifest_embedded_bytes_zero", manifest["embedded_data_bytes"] == 0)
    check("manifest_view_gt_8mib", manifest["immutable_virtual_bytes_total"] > (8 << 20))
    check("generated_c_compact", len(c_text) < 100_000, f"len={len(c_text)}")
    blob = rodata.read_bytes()
    # Verify NO 16-byte chunk from start/quarters/end is embedded as hex or decimal initializer
    leaked = False
    for off in (0, len(blob) // 4, len(blob) // 2, (len(blob) * 3) // 4, len(blob) - 16):
        sample = blob[off : off + 16]
        hex_pat = ", ".join(f"0x{b:02x}" for b in sample[:8])
        dec_pat = ",".join(str(b) for b in sample[:12])
        if hex_pat in c_text or dec_pat in c_text:
            leaked = True
            break
    check("no_rodata_payload_in_generated_c", not leaked)

    print("=== 3. Zero-fill tail slice calculation unit test ===")
    img = PEImage(dll)
    # Build a synthetic immutable slice where vsize > raw_size to verify zero-fill boundary math.
    from pe_image import Section
    fake_sect = Section(".rdata", 0x2000, 0x100, 0x600, 0x40, 0x40000040)
    fake_img = object.__new__(PEImage)
    fake_img.data = img.data
    fake_img.section_at = lambda rva: fake_sect if 0x2000 <= rva < 0x2100 else None  # type: ignore[attr-defined]
    slices = rv._compute_immutable_slices(fake_img, [(0x2000, 0x2100)])
    check("tail_slice_preserves_vsize", slices[0].vsize == 0x100 and slices[0].raw_size == 0x40)
    slices_bss = rv._compute_immutable_slices(fake_img, [(0x2080, 0x2100)])
    check("tail_only_slice_zero_raw", slices_bss[0].vsize == 0x80 and slices_bss[0].raw_size == 0)

    print("=== 4. Runtime backing-view validation & trap tests ===")
    r7 = subprocess.run([str(harness), str(dll), "7"], text=True, capture_output=True, check=False)
    check("backing_view_api_rejections", r7.returncode == 0, f"rc={r7.returncode} err={r7.stderr}")

    trap_cases = [
        ("trap_unbound_call",       "1", "no validated pe backing view bound"),
        ("trap_oob_past_end",       "2", "outside guest stack and immutable data"),
        ("trap_oob_before_start",   "3", "outside guest stack and immutable data"),
        ("trap_write_to_rodata",    "4", "store outside guest stack"),
        ("trap_after_unbind",       "5", "no validated pe backing view bound"),
        ("trap_forged_view_struct", "6", "sha-256 mismatch"),
    ]
    for name, mode, substr in trap_cases:
        proc = subprocess.run([str(harness), str(dll), mode], text=True, capture_output=True, check=False)
        ok = (proc.returncode != 0) and (substr in proc.stderr.lower())
        check(name, ok, f"rc={proc.returncode} err={proc.stderr!r}")

    print("=== 5. Wrong PE file rejected via CLI/Python API ===")
    bad_pe = b"MZ" + b"\x00" * 128
    try:
        rv.lift_linked_view(bad_pe)
        check("reject_bad_pe", False)
    except Exception:
        check("reject_bad_pe", True)

    print(f"\nregion-view verification tests: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
