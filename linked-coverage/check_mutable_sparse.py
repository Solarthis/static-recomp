#!/usr/bin/env python3
"""Retest the 158 incremental mutable-view candidates under sparse paging (v1.1).

Preserves all earlier reports and writes a separate aggregate report
(`aggregate_report_mutable_sparse.json`). Uses existing limits untouched:
  - MAX_MUTABLE_BYTES = 16 MiB (allocated data-page budget / file-backed prefix)
  - MAX_MUTABLE_VIRTUAL_BYTES = 512 MiB (bounded sparse virtual span)

Clearly separates:
  - Carried-forward baseline (117 ranges, 8,649 B: 91 linked + 26 region-view)
  - Prior v1.0 mutable-view result (153 ranges, 9,853 B: 117 + 36 backed-only)
  - Newly retested 158 incremental candidates (36 prior ok + 122 former mutable_limit)

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never executes, links, or modifies the game executable or launcher.
- Never modifies static-recomp/mutable-view/ or any sibling folder.
- Temp-only `clang -arch arm64 -O2 -std=c11 -c` with Mach-O ARM64 MH_OBJECT
  verification and immediate cleanup.
- Zero game bytes, addresses, RVAs, slice offsets, Issue.detail strings,
  disassembly, or translated code retained.
"""

from __future__ import annotations

import argparse
import bisect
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
LINKED_DIR = RECOMP_DIR / "linked"
MUTABLE_DIR = RECOMP_DIR / "mutable-view"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(LINKED_DIR))
sys.path.insert(0, str(MUTABLE_DIR))

import check_linked_coverage as lc  # noqa: E402
import check_mutable_coverage as mc  # noqa: E402
from lift_linked import LinkedLiftError, PEImage  # noqa: E402
import mutable_view as mv  # noqa: E402


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _closure_raw_and_virt(
    an: mc._BoundedMutableAnalyzer,
    meta_cache: Dict[str, object],
    root_rva: int,
) -> Tuple[int, int, int, bool, bool]:
    """Return (raw_bytes_total, virt_bytes_total, slice_count, touches_backed, touches_bss)."""
    seen_fn: Set[int] = set()
    todo = [root_rva]
    refs: Set[int] = set()
    while todo:
        rva = todo.pop()
        if rva in seen_fn:
            continue
        seen_fn.add(rva)
        fn = an.functions.get(rva)
        if fn is None:
            continue
        refs |= fn.data
        todo.extend(t for t in fn.targets if t not in seen_fn)
    matched: Set[Tuple[int, int, int]] = set()
    touches_backed = False
    touches_bss = False
    for d in refs:
        sect = an.image.section_at(d)
        if sect is None or not mv.is_mutable_data_section(sect):
            continue
        rel = d - sect.rva
        if rel < sect.raw_size:
            touches_backed = True
        else:
            touches_bss = True
        carved = meta_cache["carved_map"][sect.rva]
        starts = meta_cache["carved_starts"][sect.rva]
        idx = bisect.bisect_right(starts, d) - 1
        if idx >= 0:
            a, b = carved[idx]
            if a <= d < b:
                matched.add((sect.rva, a, b))
    raw_tot = 0
    virt_tot = 0
    for sr, a, b in matched:
        sect = an.image.section_at(sr)
        rel = a - sect.rva
        vsz = b - a
        rsz = min(vsz, sect.raw_size - rel) if rel < sect.raw_size else 0
        virt_tot += vsz
        raw_tot += rsz
    return raw_tot, virt_tot, len(matched), touches_backed, touches_bss


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_mutable_sparse.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    # Read prior report metadata strictly for comparison labeling (read-only).
    prior_rv = json.loads((HERE / "aggregate_report_region_view.json").read_text(encoding="utf-8"))
    prior_mv = json.loads((HERE / "aggregate_report_mutable_view.json").read_text(encoding="utf-8"))

    t_pe = time.monotonic()
    image = PEImage(exe_path)
    pe_elapsed = round(time.monotonic() - t_pe, 3)

    t_mc = time.monotonic()
    meta_cache = mc._install_readonly_metadata_cache(image)
    mc_elapsed = round(time.monotonic() - t_mc, 3)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    # Identify baseline 117 full-closure set
    base_an = lc._BoundedAnalyzer(image)
    base_full_set: Set[int] = set()
    sampled_bytes = sampled_insns = 0
    for a, b in sample_ranges:
        rep = base_an.check_range(a, b)
        sampled_bytes += b - a
        sampled_insns += rep.instruction_count
        if rep.compatible:
            base_full_set.add(a)
    del base_an
    gc.collect()

    # Identify mutable-view full-closure candidates + classify former mutable_limit (v1.0) vs within-16MiB-virt
    mut_an = mc._BoundedMutableAnalyzer(image, meta_cache)
    incremental: List[Tuple[int, int, int, bool, int, int, bool, bool]] = []
    mut_full_count = 0
    mut_full_bytes = 0
    mut_self_count = 0
    mut_self_bytes = 0

    for a, b in sample_ranges:
        rep = mut_an.check_range(a, b)
        sz = b - a
        if rep.self_compatible:
            mut_self_count += 1
            mut_self_bytes += sz
        if rep.compatible:
            mut_full_count += 1
            mut_full_bytes += sz
            if a not in base_full_set:
                raw_tot, virt_tot, _sc, tb, tbss = _closure_raw_and_virt(mut_an, meta_cache, a)
                was_former_mut_limit = virt_tot > mv.MAX_MUTABLE_BYTES
                incremental.append((a, b, rep.instruction_count, was_former_mut_limit, raw_tot, virt_tot, tb, tbss))

    cached_funcs = len(mut_an.functions)
    del mut_an
    gc.collect()

    # Counters (overall incremental + former mutable_limit subset + prior backed-only subset)
    def _group() -> Dict[str, object]:
        return {
            "attempted_ranges": 0,
            "attempted_bytes": 0,
            "attempted_instructions": 0,
            "lifted_ok_ranges": 0,
            "lift_failed_ranges": 0,
            "lift_failed_bytes": 0,
            "lift_fail_codes": collections.Counter(),
            "compiled_arm64_obj_ok_ranges": 0,
            "compiled_arm64_obj_ok_bytes": 0,
            "compiled_arm64_obj_ok_instructions": 0,
            "arch_verified_arm64_mh_object": 0,
            "arch_mismatch_ranges": 0,
            "compile_failed_ranges": 0,
            "compile_fail_reasons": collections.Counter(),
            "manifest_zero_embedded_ok": 0,
            "manifest_zero_embedded_fail": 0,
            "manifest_sha_ok": 0,
            "manifest_page_budget_16mib_ok": 0,
            "manifest_virt_cap_512mib_ok": 0,
            "manifest_within_both_budgets_ok": 0,
            "raw_bytes_list": [],
            "virt_bytes_list": [],
            "slice_counts": [],
            "c_src_bytes_list": [],
        }

    g_all = _group()
    g_former = _group()
    g_prior_ok = _group()

    precheck_raw_over_16mib = 0
    precheck_virt_over_512mib = 0

    with tempfile.TemporaryDirectory(prefix="linked_mv_sparse_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic, was_former, raw_tot, virt_tot, _tb, _tbss) in enumerate(incremental):
            sz = b - a
            if raw_tot > mv.MAX_MUTABLE_BYTES:
                precheck_raw_over_16mib += 1
            if virt_tot > mv.MAX_MUTABLE_VIRTUAL_BYTES:
                precheck_virt_over_512mib += 1

            targets = [g_all, g_former if was_former else g_prior_ok]
            for g in targets:
                g["attempted_ranges"] += 1
                g["attempted_bytes"] += sz
                g["attempted_instructions"] += ic

            try:
                res = mv.lift_mutable_view(image, ranges=[(a, b)], prefix=f"mvs_{i}_", header_name=f"mvs_{i}.h")
            except LinkedLiftError as exc:
                codes = sorted({iss.code for iss in exc.issues})
                for g in targets:
                    g["lift_failed_ranges"] += 1
                    g["lift_failed_bytes"] += sz
                    for c in codes:
                        g["lift_fail_codes"][c] += 1
                continue

            mf = res.manifest
            m_raw = int(mf.get("mutable_raw_bytes_total", -1))
            m_virt = int(mf.get("mutable_virtual_bytes_total", -1))
            m_slices = len(mf.get("mutable_slices", []))
            for g in targets:
                g["lifted_ok_ranges"] += 1
                if mf.get("embedded_data_bytes") == 0:
                    g["manifest_zero_embedded_ok"] += 1
                else:
                    g["manifest_zero_embedded_fail"] += 1
                if mf.get("pe_sha256") == actual_sha:
                    g["manifest_sha_ok"] += 1
                if mf.get("mutable_page_budget_bytes") == mv.MAX_MUTABLE_BYTES:
                    g["manifest_page_budget_16mib_ok"] += 1
                if mf.get("mutable_virtual_cap_bytes") == mv.MAX_MUTABLE_VIRTUAL_BYTES:
                    g["manifest_virt_cap_512mib_ok"] += 1
                if 0 <= m_raw <= mv.MAX_MUTABLE_BYTES and 0 <= m_virt <= mv.MAX_MUTABLE_VIRTUAL_BYTES:
                    g["manifest_within_both_budgets_ok"] += 1
                g["raw_bytes_list"].append(m_raw)
                g["virt_bytes_list"].append(m_virt)
                g["slice_counts"].append(m_slices)
                g["c_src_bytes_list"].append(len(res.c_source))

            c_path = td_path / f"mvs_{i}.c"
            o_path = td_path / f"mvs_{i}.o"
            c_path.write_text(res.c_source, encoding="utf-8")
            proc = subprocess.run(
                ["clang", "-arch", "arm64", "-O2", "-std=c11", "-c", str(c_path), "-o", str(o_path)],
                capture_output=True,
                check=False,
            )
            try:
                c_path.unlink()
            except OSError:
                pass
            if proc.returncode != 0:
                for g in targets:
                    g["compile_failed_ranges"] += 1
                    g["compile_fail_reasons"]["clang_nonzero_exit"] += 1
            elif not o_path.exists():
                for g in targets:
                    g["compile_failed_ranges"] += 1
                    g["compile_fail_reasons"]["missing_object_file"] += 1
            elif not lc._is_arm64_macho_object(o_path):
                for g in targets:
                    g["arch_mismatch_ranges"] += 1
                    g["compile_fail_reasons"]["non_arm64_or_non_mh_object"] += 1
            else:
                for g in targets:
                    g["compiled_arm64_obj_ok_ranges"] += 1
                    g["compiled_arm64_obj_ok_bytes"] += sz
                    g["compiled_arm64_obj_ok_instructions"] += ic
                    g["arch_verified_arm64_mh_object"] += 1
            try:
                o_path.unlink()
            except OSError:
                pass

    def _finalize(g: Dict[str, object]) -> Dict[str, object]:
        rl = g["raw_bytes_list"]
        vl = g["virt_bytes_list"]
        sl = g["slice_counts"]
        cl = g["c_src_bytes_list"]
        return {
            "attempted_ranges": g["attempted_ranges"],
            "attempted_bytes": g["attempted_bytes"],
            "attempted_instructions": g["attempted_instructions"],
            "lifted_ok_ranges": g["lifted_ok_ranges"],
            "lift_failed_ranges": g["lift_failed_ranges"],
            "lift_failed_bytes": g["lift_failed_bytes"],
            "lift_fail_codes": dict(g["lift_fail_codes"].most_common()),
            "compiled_arm64_obj_ok_ranges": g["compiled_arm64_obj_ok_ranges"],
            "compiled_arm64_obj_ok_bytes": g["compiled_arm64_obj_ok_bytes"],
            "compiled_arm64_obj_ok_instructions": g["compiled_arm64_obj_ok_instructions"],
            "arch_verified_arm64_mh_object": g["arch_verified_arm64_mh_object"],
            "arch_mismatch_ranges": g["arch_mismatch_ranges"],
            "compile_failed_ranges": g["compile_failed_ranges"],
            "compile_fail_reasons": dict(g["compile_fail_reasons"].most_common()),
            "manifest_checks": {
                "zero_embedded_ok": g["manifest_zero_embedded_ok"],
                "zero_embedded_fail": g["manifest_zero_embedded_fail"],
                "pe_sha256_match_ok": g["manifest_sha_ok"],
                "page_budget_16mib_ok": g["manifest_page_budget_16mib_ok"],
                "virtual_cap_512mib_ok": g["manifest_virt_cap_512mib_ok"],
                "within_both_budgets_ok": g["manifest_within_both_budgets_ok"],
            },
            "mutable_raw_bytes_min_max": {"min": min(rl) if rl else 0, "max": max(rl) if rl else 0},
            "mutable_virtual_bytes_min_max": {"min": min(vl) if vl else 0, "max": max(vl) if vl else 0},
            "mutable_slice_count_min_max": {"min": min(sl) if sl else 0, "max": max(sl) if sl else 0},
            "generated_c_source_bytes_min_max": {"min": min(cl) if cl else 0, "max": max(cl) if cl else 0},
        }

    # Carried-forward baseline (linked + region-view) from prior report (explicitly labeled!)
    cf_r = int(prior_rv["combined_with_fallback"]["compiled_arm64_obj_ok_ranges"])
    cf_b = int(prior_rv["combined_with_fallback"]["compiled_arm64_obj_ok_bytes"])
    cf_i = int(prior_rv["combined_with_fallback"]["compiled_arm64_obj_ok_instructions"])
    prior_153_r = int(prior_mv["new_candidate_compile_check"]["exact_combined_compiled_ranges_if_unsampled"])
    prior_153_b = int(prior_mv["new_candidate_compile_check"]["exact_combined_compiled_bytes_if_unsampled"])

    comb_r = cf_r + int(g_all["compiled_arm64_obj_ok_ranges"])
    comb_b = cf_b + int(g_all["compiled_arm64_obj_ok_bytes"])
    comb_i = cf_i + int(g_all["compiled_arm64_obj_ok_instructions"])

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "mutable_view_sparse_v1_1_retest",
        "mutable_api_version": mv.MUTABLE_API_VERSION,
        "limits_unchanged": {
            "max_mutable_page_budget_bytes": mv.MAX_MUTABLE_BYTES,
            "max_mutable_virtual_bytes_cap": mv.MAX_MUTABLE_VIRTUAL_BYTES,
            "sparse_page_size_bytes": mv.SPARSE_PAGE_SIZE,
            "overridden": False,
        },
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "execution_metadata": {
            "pe_image_load_seconds": pe_elapsed,
            "metadata_cache_build_seconds": mc_elapsed,
            "total_elapsed_seconds": total_elapsed,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": round(max_rss_bytes / (1024 * 1024), 2),
            "threads": 1,
            "memoized_functions_analyzed": cached_funcs,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
            "mutable_self_compatible_ranges": mut_self_count,
            "mutable_self_compatible_bytes": mut_self_bytes,
            "mutable_full_closure_ranges": mut_full_count,
            "mutable_full_closure_bytes": mut_full_bytes,
        },
        "budget_precheck_over_158_incremental": {
            "exceeds_16mib_raw_data_page_budget": precheck_raw_over_16mib,
            "exceeds_512mib_virtual_span_cap": precheck_virt_over_512mib,
        },
        "carried_forward_baseline_NOT_recompiled_in_this_run": {
            "source_report": "aggregate_report_region_view.json",
            "description": "91 linked (8 MiB embedded cap) + 26 region-view fallback (0 embedded payload).",
            "ranges": cf_r,
            "bytes": cf_b,
            "instructions": cf_i,
        },
        "prior_v1_0_mutable_view_comparison": {
            "source_report": "aggregate_report_mutable_view.json",
            "combined_ranges": prior_153_r,
            "combined_bytes": prior_153_b,
            "delta_ranges_v1_1_vs_v1_0": comb_r - prior_153_r,
            "delta_bytes_v1_1_vs_v1_0": comb_b - prior_153_b,
        },
        "retested_158_incremental_all": _finalize(g_all),
        "retested_122_former_mutable_limit_subset": _finalize(g_former),
        "retested_36_prior_backed_ok_subset": _finalize(g_prior_ok),
        "combined_with_carried_forward_baseline": {
            "compiled_arm64_obj_ok_ranges": comb_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(comb_r, n_sampled),
            "compiled_arm64_obj_ok_bytes": comb_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(comb_b, sampled_bytes),
            "compiled_arm64_obj_ok_instructions": comb_i,
            "compiled_arm64_obj_ok_pct_of_sampled_instructions": _pct(comb_i, sampled_insns),
            "includes_carried_forward_baseline_ranges": cf_r,
            "includes_carried_forward_baseline_bytes": cf_b,
        },
        "artifacts_policy": {
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_diagnostics": False,
        },
        "limitations": [
            "The 117 baseline ranges (91 linked + 26 region-view, 8,649 B) are carried forward from aggregate_report_region_view.json and were not recompiled in this run.",
            "Existing sparse mutable-view limits (16 MiB allocated data-page budget, 512 MiB virtual span cap, 4 KiB lazy pages) were enforced untouched.",
            "Compile-only arm64 -c success with verified Mach-O MH_OBJECT header and zero embedded payload does NOT imply runtime execution, linking, or full-title semantics.",
            "Zero game bytes, addresses, RVAs, slice offsets, Issue.detail strings, disassembly, or translated code were retained.",
        ],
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
        f"former_122={g_former['compiled_arm64_obj_ok_ranges']}/{g_former['attempted_ranges']}, "
        f"all_158={g_all['compiled_arm64_obj_ok_ranges']}/{g_all['attempted_ranges']}, "
        f"combined={comb_r} ({comb_b} B, delta_vs_153=+{comb_r - prior_153_r} / +{comb_b - prior_153_b} B), "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
