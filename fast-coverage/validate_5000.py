#!/usr/bin/env python3
"""Sequential 5,000/5,000 root-by-root validation of fast_coverage.py vs dispatch.

Reuses `static-recomp/linked-coverage/check_dispatch_coverage.py` classes
WITHOUT edits. Runs Pass 1 (fast_coverage) and Pass 2 (original bounded
dispatch reference) sequentially in memory inside a single low-priority worker,
verifies every single one of the 5,000 deterministic roots, and writes strictly
aggregate results (`aggregate_report_full5000_validation.json`).

Also verifies `--compile-changed` fail-closed behavior on invalid baselines and
sample mismatches without modifying any sibling directory or running atomics.
"""

from __future__ import annotations

import collections
import gc
import json
import pathlib
import resource
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
LINKED_COV_DIR = RECOMP_DIR / "linked-coverage"
DISPATCH_DIR = RECOMP_DIR / "dispatch"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(LINKED_COV_DIR))
sys.path.insert(0, str(DISPATCH_DIR))

import fast_coverage as fc  # noqa: E402


def _test_fail_closed_guards(actual_sha: str) -> Dict[str, object]:
    """Verify _validate_baseline_report fails closed on invalid/mismatched baselines."""
    results: Dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="fc_guard_") as td:
        tp = pathlib.Path(td)

        # 1. Missing file
        try:
            fc._validate_baseline_report(tp / "missing.json", actual_sha, 5000, require_valid=True)
            results["rejects_missing_baseline"] = False
        except RuntimeError:
            results["rejects_missing_baseline"] = True

        # 2. Bad SHA-256
        bad_sha = tp / "bad_sha.json"
        bad_sha.write_text(json.dumps({
            "target_identity": {"sha256": "0" * 64},
            "sampling": {"method": fc.EXPECTED_SAMPLING_METHOD, "matches_coverage_check_py": True, "sampled_ranges": 5000},
            "dispatch_strict_static_compatibility": {"full_closure_ranges": 673, "full_closure_bytes": 103665},
        }), encoding="utf-8")
        try:
            fc._validate_baseline_report(bad_sha, actual_sha, 5000, require_valid=True)
            results["rejects_bad_sha256"] = False
        except RuntimeError:
            results["rejects_bad_sha256"] = True

        # 3. Mismatched sample count
        bad_samp = tp / "bad_samp.json"
        bad_samp.write_text(json.dumps({
            "target_identity": {"sha256": actual_sha},
            "sampling": {"method": fc.EXPECTED_SAMPLING_METHOD, "matches_coverage_check_py": True, "sampled_ranges": 1000},
            "dispatch_strict_static_compatibility": {"full_closure_ranges": 673, "full_closure_bytes": 103665},
        }), encoding="utf-8")
        try:
            fc._validate_baseline_report(bad_samp, actual_sha, 5000, require_valid=True)
            results["rejects_sample_mismatch"] = False
        except RuntimeError:
            results["rejects_sample_mismatch"] = True

        # 4. Mismatched sampling method
        bad_meth = tp / "bad_meth.json"
        bad_meth.write_text(json.dumps({
            "target_identity": {"sha256": actual_sha},
            "sampling": {"method": "random", "matches_coverage_check_py": True, "sampled_ranges": 5000},
            "dispatch_strict_static_compatibility": {"full_closure_ranges": 673, "full_closure_bytes": 103665},
        }), encoding="utf-8")
        try:
            fc._validate_baseline_report(bad_meth, actual_sha, 5000, require_valid=True)
            results["rejects_method_mismatch"] = False
        except RuntimeError:
            results["rejects_method_mismatch"] = True

        # 5. Missing matches_coverage_check_py flag
        bad_flag = tp / "bad_flag.json"
        bad_flag.write_text(json.dumps({
            "target_identity": {"sha256": actual_sha},
            "sampling": {"method": fc.EXPECTED_SAMPLING_METHOD, "matches_coverage_check_py": False, "sampled_ranges": 5000},
            "dispatch_strict_static_compatibility": {"full_closure_ranges": 673, "full_closure_bytes": 103665},
        }), encoding="utf-8")
        try:
            fc._validate_baseline_report(bad_flag, actual_sha, 5000, require_valid=True)
            results["rejects_unverified_sample_flag"] = False
        except RuntimeError:
            results["rejects_unverified_sample_flag"] = True

    results["all_passed"] = all(results.values())
    return results


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = fc._fail_closed_target()

    # Load fast_coverage target adapter (dispatch.py)
    bo_fast = fc._load_adapter(fc.DEFAULT_ADAPTER, mod_name="_val_fast_dispatch")
    tmp_img = bo_fast.PEImage(exe_path)
    all_rfs = sorted(((rf.begin, rf.end) for rf in tmp_img.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = fc._deterministic_sample(len(all_rfs), 5000)
    sample_ranges = [all_rfs[i] for i in idxs]
    del tmp_img
    gc.collect()

    # Pass 1: fast_coverage.py (prover skipping DISABLED!)
    fast_scan = fc._run_fast_scan_in_memory(bo_fast, exe_path, sample_ranges)
    fast_per_root = fast_scan["per_root"]
    fast_summary = {
        "elapsed_seconds": fast_scan["elapsed"],
        "sampled_instructions": fast_scan["sampled_insns"],
        "self_compatible_ranges": fast_scan["self_r"],
        "self_compatible_bytes": fast_scan["self_b"],
        "full_closure_ranges": fast_scan["full_r"],
        "full_closure_bytes": fast_scan["full_b"],
        "memoized_functions": fast_scan["cached_fns"],
        "self_ranges_any_dedup": dict(fast_scan["self_issue_any"].most_common()),
        "optimization_counters": dict(fast_scan["stats"]),
    }
    del fast_scan["image"], fast_scan, bo_fast
    gc.collect()
    print(
        f"[pass 1/2] fast done in {fast_summary['elapsed_seconds']}s: "
        f"self={fast_summary['self_compatible_ranges']}, full={fast_summary['full_closure_ranges']}, "
        f"insns={fast_summary['sampled_instructions']}, cached={fast_summary['memoized_functions']}",
        flush=True,
    )

    # Pass 2: original bounded dispatch reference (reusing check_dispatch_coverage.py WITHOUT edits!)
    import check_bitops_coverage as boc  # noqa: E402
    import check_dispatch_coverage as cdc  # noqa: E402
    import dispatch as bo_ref  # noqa: E402

    ref_img = bo_ref.PEImage(exe_path)
    ref_cache = boc._install_cache_on_cbmod(bo_ref.cb, ref_img)
    ref_cls = cdc._make_bounded_dispatch_analyzer_cls(ref_cache)
    bo_ref.Analyzer._data_problem = cdc._make_cached_data_problem(ref_img, ref_cache)

    t_ref = time.monotonic()
    ref_an = ref_cls(ref_img)
    ref_per_root: Dict[int, Tuple[bool, bool, int, Tuple[int, ...], Tuple[int, ...], Tuple[str, ...]]] = {}
    ref_self_r = ref_self_b = ref_full_r = ref_full_b = ref_insns = 0
    ref_self_issue_any: collections.Counter[str] = collections.Counter()
    for a, b in sample_ranges:
        rep, _cl = ref_an.check_range_with_closure(a, b)
        sz = b - a
        ref_insns += rep.instruction_count
        icodes = tuple(sorted(fc._dedup_codes(rep.issues)))
        ref_per_root[a] = (
            bool(rep.self_compatible),
            bool(rep.compatible),
            int(rep.instruction_count),
            tuple(rep.callees),
            tuple(rep.data_refs),
            icodes,
        )
        if rep.self_compatible:
            ref_self_r += 1
            ref_self_b += sz
        else:
            for c in icodes:
                ref_self_issue_any[c] += 1
        if rep.compatible:
            ref_full_r += 1
            ref_full_b += sz
    ref_elapsed = round(time.monotonic() - t_ref, 3)
    ref_cached = len(ref_an.functions)
    del ref_an, ref_img, ref_cache
    gc.collect()
    print(
        f"[pass 2/2] ref done in {ref_elapsed}s: "
        f"self={ref_self_r}, full={ref_full_r}, insns={ref_insns}, cached={ref_cached}",
        flush=True,
    )

    # Root-by-root exact comparison across ALL 5,000 roots (aggregate counts ONLY — zero RVAs!)
    mismatches_total = 0
    mismatch_by_field: collections.Counter[str] = collections.Counter()
    insn_delta_sum = 0
    for a, _b in sample_ranges:
        fv = fast_per_root[a]
        rv = ref_per_root[a]
        any_m = False
        if fv[0] != rv[0]:
            mismatch_by_field["self_compatible_bool"] += 1
            any_m = True
        if fv[1] != rv[1]:
            mismatch_by_field["full_compatible_bool"] += 1
            any_m = True
        if fv[2] != rv[2]:
            mismatch_by_field["instruction_count"] += 1
            insn_delta_sum += fv[2] - rv[2]
            any_m = True
        if fv[3] != rv[3]:
            mismatch_by_field["callees_tuple"] += 1
            any_m = True
        if fv[4] != rv[4]:
            mismatch_by_field["data_refs_tuple"] += 1
            any_m = True
        if fv[5] != rv[5]:
            mismatch_by_field["self_issue_codes"] += 1
            any_m = True
        if any_m:
            mismatches_total += 1

    # Fail-closed guard unit checks
    guard_tests = _test_fail_closed_guards(actual_sha)

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "fast_coverage_full_5000_root_validation",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "validation_summary": {
            "roots_compared": len(sample_ranges),
            "roots_exact_match_all_fields": len(sample_ranges) - mismatches_total,
            "roots_with_any_mismatch": mismatches_total,
            "mismatch_counts_by_field": dict(mismatch_by_field),
            "sampled_instruction_delta_fast_minus_ref": fast_summary["sampled_instructions"] - ref_insns,
            "per_root_instruction_delta_sum": insn_delta_sum,
            "self_issue_code_histograms_identical": (
                fast_summary["self_ranges_any_dedup"] == dict(ref_self_issue_any.most_common())
            ),
            "all_5000_exact_match": (mismatches_total == 0),
        },
        "fast_pass_v2_provers_enabled": fast_summary,
        "reference_bounded_dispatch_pass": {
            "source_module": "linked-coverage/check_dispatch_coverage.py (unmodified)",
            "elapsed_seconds": ref_elapsed,
            "sampled_instructions": ref_insns,
            "self_compatible_ranges": ref_self_r,
            "self_compatible_bytes": ref_self_b,
            "full_closure_ranges": ref_full_r,
            "full_closure_bytes": ref_full_b,
            "memoized_functions": ref_cached,
            "self_ranges_any_dedup": dict(ref_self_issue_any.most_common()),
        },
        "speedup_comparison": {
            "fast_v2_vs_same_session_ref": round(ref_elapsed / fast_summary["elapsed_seconds"], 2) if fast_summary["elapsed_seconds"] else None,
            "fast_v2_vs_prior_442_661s": round(fc.PRIOR_STRICT_SECONDS / fast_summary["elapsed_seconds"], 2) if fast_summary["elapsed_seconds"] else None,
            "functions_decoded_reduction_factor": round(ref_cached / fast_summary["memoized_functions"], 2) if fast_summary["memoized_functions"] else None,
        },
        "fail_closed_guard_tests": guard_tests,
        "execution_metadata": {
            "total_elapsed_seconds": total_elapsed,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": round(max_rss_bytes / (1024 * 1024), 2),
            "threads": 1,
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "linked_or_executed": False,
            "retained_addresses_or_per_range_details": False,
            "retained_title_code_or_bytes": False,
        },
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = fc._hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    out_path = HERE / "aggregate_report_full5000_validation.json"
    out_path.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out_path}; mismatches={mismatches_total}/5000, "
        f"insns_fast={fast_summary['sampled_instructions']} vs ref={ref_insns}, "
        f"fast={fast_summary['elapsed_seconds']}s vs ref={ref_elapsed}s "
        f"({report['speedup_comparison']['fast_v2_vs_same_session_ref']}x), "
        f"guards_ok={guard_tests['all_passed']}, hygiene={hyg['passed']}"
    )
    if mismatches_total != 0 or not guard_tests["all_passed"] or not hyg["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
