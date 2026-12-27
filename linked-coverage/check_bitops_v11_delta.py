#!/usr/bin/env python3
"""Incremental coverage & compile check for static-recomp/bitops/ v1.1 vs v1.0.

Measures `bitops.py` v1.1 (15 mnemonics: adds mulx, bzhi, bts, btr) on the
identical 5,000-range FDS sample, preserving all earlier reports and writing a
separate aggregate report (`aggregate_report_bitops_v11.json`).

Recomputes static membership across all 5,000 ranges, freshly lifts and compiles
(`clang *bo.CFLAGS -c` + Mach-O ARM64 MH_OBJECT header check) EVERY full-closure
candidate whose closure uses any of the 4 newly added mnemonics, and explicitly
labels unchanged closures carried forward from v1.0 (`622` static / `619` compiled,
`76,171 B`).

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never modifies sibling directories, never executes/links game code, never
  retains target bytes, addresses, RVAs, operands, Issue.detail strings,
  disassembly, or translated code.
"""

from __future__ import annotations

import argparse
import collections
import gc
import json
import pathlib
import resource
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
BITOPS_DIR = RECOMP_DIR / "bitops"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(BITOPS_DIR))

import bitops as bo  # noqa: E402
import check_bitops_coverage as boc  # noqa: E402
import check_linked_coverage as lc  # noqa: E402
import plan_blockers as pb  # noqa: E402

NEW_V11_MNEMS = frozenset({"mulx", "bzhi", "bts", "btr"})


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _closure_has_any_mnem(an, root_rva: int, mnems: frozenset[str]) -> Tuple[bool, Dict[str, int]]:
    seen: Set[int] = set()
    todo = [root_rva]
    hits: Dict[str, int] = {}
    while todo:
        rva = todo.pop()
        if rva in seen:
            continue
        seen.add(rva)
        meta = an._fn_meta.get(rva)
        if meta is not None:
            for m, cnt in meta[2].items():
                if m in mnems:
                    hits[m] = hits.get(m, 0) + cnt
        fn = an.functions.get(rva)
        if fn is not None:
            todo.extend(t for t in fn.targets if t not in seen)
    return bool(hits), hits


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_bitops_v11.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    prior_v10 = json.loads((HERE / "aggregate_report_bitops.json").read_text(encoding="utf-8"))
    v10_self_r = int(prior_v10["bitops_compatibility"]["self_compatible"]["ranges"])
    v10_self_b = int(prior_v10["bitops_compatibility"]["self_compatible"]["bytes"])
    v10_full_r = int(prior_v10["bitops_compatibility"]["full_closure_compatible"]["ranges"])
    v10_full_b = int(prior_v10["bitops_compatibility"]["full_closure_compatible"]["bytes"])
    v10_comp_r = int(prior_v10["compile_only_check"]["all_tested"]["compiled_arm64_obj_ok"])
    v10_comp_b = int(prior_v10["compile_only_check"]["all_tested"]["compiled_arm64_obj_ok_bytes"])
    v10_comp_i = int(prior_v10["compile_only_check"]["all_tested"]["compiled_arm64_obj_ok_instructions"])

    image = bo.PEImage(exe_path)
    cache = boc._install_cache_on_cbmod(bo.cb, image)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    bnd_cls = boc._make_bounded_analyzer_cls(bo.cb)
    parity = boc._verify_parity(bo.cb, bnd_cls, image, cache, sample_ranges)

    an = bnd_cls(image, cache)
    sampled_bytes = sampled_insns = 0
    v11_self_r = v11_self_b = v11_self_i = 0
    v11_self_new_r = v11_self_new_b = 0
    v11_full_r = v11_full_b = v11_full_i = 0
    unchanged_full_r = unchanged_full_b = unchanged_full_i = 0
    changed_full: List[Tuple[int, int, int]] = []  # (a, b, insns)
    new_mnems_self: collections.Counter[str] = collections.Counter()
    new_mnems_closure_static: collections.Counter[str] = collections.Counter()
    rem_bitmanip_self: collections.Counter[str] = collections.Counter()
    self_issue_any: collections.Counter[str] = collections.Counter()

    for a, b in sample_ranges:
        rep = an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count

        if rep.self_compatible:
            v11_self_r += 1
            v11_self_b += sz
            v11_self_i += rep.instruction_count
            has_new_self = False
            for m in NEW_V11_MNEMS:
                if m in rep.opcode_counts:
                    new_mnems_self[m] += rep.opcode_counts[m]
                    has_new_self = True
            if has_new_self:
                v11_self_new_r += 1
                v11_self_new_b += sz
        else:
            for c in {iss.code for iss in rep.issues}:
                self_issue_any[c] += 1
            for iss in rep.issues:
                if iss.code == "unsupported":
                    fam, mnem = pb._classify_unsupported(iss.detail)
                    if fam == "unsup_bmi_bitmanip":
                        rem_bitmanip_self[mnem] += 1

        if rep.compatible:
            v11_full_r += 1
            v11_full_b += sz
            v11_full_i += rep.instruction_count
            has_new_cl, hits = _closure_has_any_mnem(an, a, NEW_V11_MNEMS)
            if has_new_cl:
                changed_full.append((a, b, rep.instruction_count))
                for m, cnt in hits.items():
                    new_mnems_closure_static[m] += cnt
            else:
                unchanged_full_r += 1
                unchanged_full_b += sz
                unchanged_full_i += rep.instruction_count

    cached_funcs = len(an.functions)
    del an
    gc.collect()

    # Freshly lift & compile EVERY changed full-closure candidate (temp-only arm64 -c)
    c_att_r = len(changed_full)
    c_att_b = sum(b - a for a, b, _ic in changed_full)
    c_att_i = sum(ic for _a, _b, ic in changed_full)
    c_lift_ok = c_lift_fail = c_lift_fail_b = 0
    c_lift_fail_codes: collections.Counter[str] = collections.Counter()
    c_ok = c_ok_b = c_ok_i = 0
    c_arch_ok = c_arch_mismatch = c_comp_fail = 0
    c_comp_fail_reasons: collections.Counter[str] = collections.Counter()
    c_zero_embed_ok = c_sha_ok = c_budgets_ok = 0
    new_mnems_compiled_closure: collections.Counter[str] = collections.Counter()
    c_ok_with_simd = 0

    cflags_compile = [*bo.CFLAGS, "-c"]
    with tempfile.TemporaryDirectory(prefix="linked_bo_v11_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic) in enumerate(changed_full):
            sz = b - a
            try:
                res = bo.translate(image, ranges=[(a, b)], prefix=f"b11_{i}_", header_name=f"b11_{i}.h")
                c_lift_ok += 1
            except bo.LiftError as exc:
                c_lift_fail += 1
                c_lift_fail_b += sz
                for c in sorted({iss.code for iss in exc.issues}):
                    c_lift_fail_codes[c] += 1
                continue
            except RuntimeError:
                c_lift_fail += 1
                c_lift_fail_b += sz
                c_lift_fail_codes["runtime_error_codegen"] += 1
                continue

            mf = res.manifest
            if mf.get("embedded_data_bytes") == 0:
                c_zero_embed_ok += 1
            if mf.get("pe_sha256") == actual_sha:
                c_sha_ok += 1
            m_raw = int(mf.get("mutable_raw_bytes_total", -1))
            m_virt = int(mf.get("mutable_virtual_bytes_total", -1))
            if 0 <= m_raw <= bo.cb.MAX_MUTABLE_BYTES and 0 <= m_virt <= bo.cb.MAX_MUTABLE_VIRTUAL_BYTES:
                c_budgets_ok += 1

            c_path = td_path / f"b11_{i}.c"
            o_path = td_path / f"b11_{i}.o"
            c_path.write_text(res.c_source, encoding="utf-8")
            proc = subprocess.run(
                ["clang", *cflags_compile, str(c_path), "-o", str(o_path)],
                capture_output=True,
                check=False,
            )
            try:
                c_path.unlink()
            except OSError:
                pass
            if proc.returncode != 0:
                c_comp_fail += 1
                c_comp_fail_reasons["clang_nonzero_exit"] += 1
            elif not o_path.exists():
                c_comp_fail += 1
                c_comp_fail_reasons["missing_object_file"] += 1
            elif not lc._is_arm64_macho_object(o_path):
                c_arch_mismatch += 1
                c_comp_fail_reasons["non_arm64_or_non_mh_object"] += 1
            else:
                c_ok += 1
                c_ok_b += sz
                c_ok_i += ic
                c_arch_ok += 1
                if int(mf.get("simd_instructions", 0)) > 0:
                    c_ok_with_simd += 1
                for m, cnt in mf.get("opcode_counts", {}).items():
                    if m in NEW_V11_MNEMS:
                        new_mnems_compiled_closure[m] += cnt
            try:
                o_path.unlink()
            except OSError:
                pass

    unchanged_matches_v10 = (unchanged_full_r == v10_full_r and unchanged_full_b == v10_full_b)
    comb_comp_r = v10_comp_r + c_ok
    comb_comp_b = v10_comp_b + c_ok_b
    comb_comp_i = v10_comp_i + c_ok_i

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "bitops_v1_1_incremental_over_v1_0_5000",
        "bitops_api_version": bo.API_VERSION,
        "bitop_mnemonics_count": len(bo.BITOP_MNEMONICS),
        "newly_added_mnemonics": sorted(NEW_V11_MNEMS),
        "compile_flags": cflags_compile,
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "execution_metadata": {
            "total_elapsed_seconds": total_elapsed,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": round(max_rss_bytes / (1024 * 1024), 2),
            "threads": 1,
            "memoized_functions_analyzed": cached_funcs,
            "bounded_parity_vs_unmodified_bitops_v1_1": parity,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "v1_0_carried_forward_baseline_NOT_recompiled": {
            "source_report": "aggregate_report_bitops.json",
            "self_compatible_ranges": v10_self_r,
            "self_compatible_bytes": v10_self_b,
            "full_closure_static_ranges": v10_full_r,
            "full_closure_static_bytes": v10_full_b,
            "compiled_ranges": v10_comp_r,
            "compiled_bytes": v10_comp_b,
            "compiled_instructions": v10_comp_i,
            "unchanged_static_check_matches_v1_0_exact": unchanged_matches_v10,
            "unchanged_static_ranges_verified": unchanged_full_r,
            "unchanged_static_bytes_verified": unchanged_full_b,
        },
        "v1_1_static_compatibility": {
            "self_compatible_ranges": v11_self_r,
            "self_compatible_pct": _pct(v11_self_r, n_sampled),
            "self_compatible_bytes": v11_self_b,
            "self_compatible_bytes_pct": _pct(v11_self_b, sampled_bytes),
            "delta_self_ranges_vs_v1_0": v11_self_r - v10_self_r,
            "delta_self_bytes_vs_v1_0": v11_self_b - v10_self_b,
            "self_containing_new_4_mnems_ranges": v11_self_new_r,
            "self_containing_new_4_mnems_bytes": v11_self_new_b,
            "full_closure_ranges": v11_full_r,
            "full_closure_pct": _pct(v11_full_r, n_sampled),
            "full_closure_bytes": v11_full_b,
            "full_closure_bytes_pct": _pct(v11_full_b, sampled_bytes),
            "delta_full_ranges_vs_v1_0": v11_full_r - v10_full_r,
            "delta_full_bytes_vs_v1_0": v11_full_b - v10_full_b,
        },
        "fresh_compile_checks_changed_closures_only": {
            "attempted_ranges": c_att_r,
            "attempted_bytes": c_att_b,
            "attempted_instructions": c_att_i,
            "lifted_ok": c_lift_ok,
            "lift_failed": c_lift_fail,
            "lift_failed_bytes": c_lift_fail_b,
            "lift_fail_codes": dict(c_lift_fail_codes.most_common()),
            "compiled_arm64_obj_ok": c_ok,
            "compiled_arm64_obj_ok_bytes": c_ok_b,
            "compiled_arm64_obj_ok_instructions": c_ok_i,
            "compiled_with_simd_ranges": c_ok_with_simd,
            "arch_verified_arm64_mh_object": c_arch_ok,
            "arch_mismatch": c_arch_mismatch,
            "compile_failed": c_comp_fail,
            "compile_fail_reasons": dict(c_comp_fail_reasons.most_common()),
            "manifest_zero_embedded_ok": c_zero_embed_ok,
            "manifest_sha256_match_ok": c_sha_ok,
            "manifest_within_both_budgets_ok": c_budgets_ok,
        },
        "combined_total_vs_v1_0": {
            "compiled_arm64_obj_ok_ranges": comb_comp_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(comb_comp_r, n_sampled),
            "compiled_arm64_obj_ok_bytes": comb_comp_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(comb_comp_b, sampled_bytes),
            "compiled_arm64_obj_ok_instructions": comb_comp_i,
            "delta_compiled_ranges_vs_619": c_ok,
            "delta_compiled_bytes_vs_76171": c_ok_b,
            "delta_compiled_instructions_vs_v1_0": c_ok_i,
            "carried_forward_ranges_not_recompiled": v10_comp_r,
            "freshly_compiled_ranges": c_ok,
        },
        "new_4_mnemonic_usage": {
            "self_accepted": dict(new_mnems_self.most_common()),
            "closure_static": dict(new_mnems_closure_static.most_common()),
            "freshly_compiled_closure": dict(new_mnems_compiled_closure.most_common()),
        },
        "remaining_bitmanip_self_mnemonics": dict(rem_bitmanip_self.most_common(15)),
        "remaining_self_issue_ranges_any_by_code": dict(self_issue_any.most_common()),
        "artifacts_policy": {
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_disassembly": False,
        },
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = lc._hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    print(
        f"Wrote {args.output} ({len(text)} bytes); "
        f"v1.1_self={v11_self_r} (+{v11_self_r - v10_self_r}), "
        f"v1.1_full={v11_full_r} (+{v11_full_r - v10_full_r}), "
        f"fresh_compile={c_ok}/{c_att_r} (+{c_ok_b} B), "
        f"unchanged_matches_v1_0={unchanged_matches_v10}, "
        f"combined={comb_comp_r} ({comb_comp_b} B), "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
