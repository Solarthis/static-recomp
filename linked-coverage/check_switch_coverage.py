#!/usr/bin/env python3
"""Measure static-recomp/switch/adapter.py on the identical 5,000-range FDS sample.

Uses `import adapter as bo` with `switch/` on sys.path (v1.1 bitops inside,
`bo.cb.CombinedAnalyzer`, proven tables in `fn.switches`). Compares directly
against prior `bitops` v1.1 (`625/5,000`, `79,606 B`), preserving all earlier
reports and writing a separate aggregate report (`aggregate_report_switch.json`).

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Counts `unproven_switch` + `indirect_branch` at the same RVA ONLY ONCE per
  occurrence, and separates remaining indirect calls vs indirect jumps without
  retaining raw diagnostic detail strings or addresses.
- Freshly compiles (`clang *bo.CFLAGS -c` + Mach-O ARM64 MH_OBJECT header check)
  every full-closure candidate whose closure contains any proven switch table,
  and accurately labels carried-forward unchanged results from bitops v1.1.
- Never modifies sibling directories, never executes/links game code, never
  retains target bytes, addresses, RVAs, operands, disassembly, or details.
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
SWITCH_DIR = RECOMP_DIR / "switch"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SWITCH_DIR))

import adapter as bo  # noqa: E402
import check_bitops_coverage as boc  # noqa: E402
import check_linked_coverage as lc  # noqa: E402


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _closure_switch_stats(an, root_rva: int) -> Tuple[int, List[int]]:
    """Return (proven_table_count, entry_counts_list) across the reachable closure."""
    seen: Set[int] = set()
    todo = [root_rva]
    tbl_count = 0
    entry_counts: List[int] = []
    while todo:
        rva = todo.pop()
        if rva in seen:
            continue
        seen.add(rva)
        fn = an.functions.get(rva)
        if fn is None:
            continue
        sw = getattr(fn, "switches", None)
        if sw:
            for t in sw.values():
                tbl_count += 1
                entry_counts.append(len(t.targets))
        todo.extend(t for t in fn.targets if t not in seen)
    return tbl_count, entry_counts


def _dedup_indirect_stats(issues) -> Dict[str, int]:
    """Count unproven_switch + indirect_branch ONCE per RVA, splitting call vs jmp."""
    by_rva: Dict[int, List] = collections.defaultdict(list)
    for iss in issues:
        if iss.code in ("indirect_branch", "unproven_switch"):
            by_rva[iss.rva].append(iss)
    ind_call = 0
    ind_jmp_unproven = 0
    ind_jmp_other = 0
    for _rva, lst in by_rva.items():
        codes = {i.code for i in lst}
        has_unproven = "unproven_switch" in codes
        is_call = any(i.code == "indirect_branch" and i.detail.lower().startswith("call ") for i in lst)
        is_jmp = any(i.code == "indirect_branch" and i.detail.lower().startswith("jmp ") for i in lst)
        if has_unproven:
            ind_jmp_unproven += 1
        elif is_call:
            ind_call += 1
        elif is_jmp:
            ind_jmp_other += 1
        else:
            ind_jmp_other += 1
    return {
        "dedup_total": ind_call + ind_jmp_unproven + ind_jmp_other,
        "indirect_call": ind_call,
        "indirect_jmp_unproven_switch": ind_jmp_unproven,
        "indirect_jmp_other": ind_jmp_other,
    }


def _dedup_issue_codes(issues) -> Set[str]:
    """Collapse unproven_switch + indirect_branch into one combined key per range."""
    codes = {i.code for i in issues}
    if "unproven_switch" in codes or "indirect_branch" in codes:
        codes.discard("unproven_switch")
        codes.discard("indirect_branch")
        codes.add("indirect_branch_or_unproven_switch")
    return codes


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_switch.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    prior_v11 = json.loads((HERE / "aggregate_report_bitops_v11.json").read_text(encoding="utf-8"))
    p_self_r = int(prior_v11["v1_1_static_compatibility"]["self_compatible_ranges"])
    p_self_b = int(prior_v11["v1_1_static_compatibility"]["self_compatible_bytes"])
    p_full_r = int(prior_v11["v1_1_static_compatibility"]["full_closure_ranges"])
    p_full_b = int(prior_v11["v1_1_static_compatibility"]["full_closure_bytes"])
    p_comp_r = int(prior_v11["combined_total_vs_v1_0"]["compiled_arm64_obj_ok_ranges"])
    p_comp_b = int(prior_v11["combined_total_vs_v1_0"]["compiled_arm64_obj_ok_bytes"])
    p_comp_i = int(prior_v11["combined_total_vs_v1_0"]["compiled_arm64_obj_ok_instructions"])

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
    sw_self_r = sw_self_b = sw_self_i = 0
    sw_full_r = sw_full_b = sw_full_i = 0
    sw_self_only_r = sw_self_only_b = 0

    unchanged_full_r = unchanged_full_b = unchanged_full_i = 0
    changed_full: List[Tuple[int, int, int, int]] = []  # (a, b, insns, sw_tbl_count)

    # Proven switch stats
    self_fns_with_proven_sw = 0
    self_proven_tables = 0
    self_proven_entries: List[int] = []
    self_ok_fns_with_proven_sw = 0
    full_ok_with_proven_sw = 0
    full_ok_proven_tables = 0
    full_ok_proven_entries: List[int] = []

    # Deduplicated indirect call vs jump stats (self + callee on self_ok)
    self_ind_totals = collections.Counter()
    self_ind_ranges = collections.Counter()
    callee_self_ok_ind_ranges = collections.Counter()
    self_issue_any_dedup = collections.Counter()
    callee_self_ok_codes_dedup = collections.Counter()

    # Track coarse proven-table presence across ALL analyzed functions (even blocked ones!)
    for a, b in sample_ranges:
        rep = an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count

        fn = an.functions.get(a)
        fn_sw = getattr(fn, "switches", None) if fn is not None else None
        if fn_sw:
            self_fns_with_proven_sw += 1
            self_proven_tables += len(fn_sw)
            self_proven_entries.extend(len(t.targets) for t in fn_sw.values())

        if rep.self_compatible:
            sw_self_r += 1
            sw_self_b += sz
            sw_self_i += rep.instruction_count
            if fn_sw:
                self_ok_fns_with_proven_sw += 1
        else:
            for c in _dedup_issue_codes(rep.issues):
                self_issue_any_dedup[c] += 1
            st = _dedup_indirect_stats(rep.issues)
            for k, v in st.items():
                self_ind_totals[k] += v
                if v > 0:
                    self_ind_ranges[k] += 1

        if rep.compatible:
            sw_full_r += 1
            sw_full_b += sz
            sw_full_i += rep.instruction_count
            tbl_cnt, e_cnts = _closure_switch_stats(an, a)
            if tbl_cnt > 0:
                full_ok_with_proven_sw += 1
                full_ok_proven_tables += tbl_cnt
                full_ok_proven_entries.extend(e_cnts)
                changed_full.append((a, b, rep.instruction_count, tbl_cnt))
            else:
                unchanged_full_r += 1
                unchanged_full_b += sz
                unchanged_full_i += rep.instruction_count
        elif rep.self_compatible:
            sw_self_only_r += 1
            sw_self_only_b += sz
            for c in _dedup_issue_codes(rep.callee_issues):
                callee_self_ok_codes_dedup[c] += 1
            cst = _dedup_indirect_stats(rep.callee_issues)
            for k, v in cst.items():
                if v > 0:
                    callee_self_ok_ind_ranges[k] += 1

    cached_funcs = len(an.functions)
    # Count proven switch tables across ALL memoized functions (aggregate count only)
    all_memo_fns_with_sw = 0
    all_memo_proven_tables = 0
    for fn in an.functions.values():
        fsw = getattr(fn, "switches", None)
        if fsw:
            all_memo_fns_with_sw += 1
            all_memo_proven_tables += len(fsw)
    del an
    gc.collect()

    # Freshly compile ALL changed full-closure candidates (temp-only arm64 -c)
    c_att_r = len(changed_full)
    c_att_b = sum(b - a for a, b, _ic, _tc in changed_full)
    c_att_i = sum(ic for _a, _b, ic, _tc in changed_full)
    c_lift_ok = c_lift_fail = c_lift_fail_b = 0
    c_lift_fail_codes: collections.Counter[str] = collections.Counter()
    c_ok = c_ok_b = c_ok_i = 0
    c_arch_ok = c_arch_mismatch = c_comp_fail = 0
    c_comp_fail_reasons: collections.Counter[str] = collections.Counter()
    c_zero_embed_ok = c_sha_ok = c_budgets_ok = 0

    cflags_compile = [*bo.CFLAGS, "-c"]
    with tempfile.TemporaryDirectory(prefix="linked_sw_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic, _tc) in enumerate(changed_full):
            sz = b - a
            try:
                res = bo.translate(image, ranges=[(a, b)], prefix=f"sw_{i}_", header_name=f"sw_{i}.h")
                c_lift_ok += 1
            except bo.LiftError as exc:
                c_lift_fail += 1
                c_lift_fail_b += sz
                for c in sorted(_dedup_issue_codes(exc.issues)):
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

            c_path = td_path / f"sw_{i}.c"
            o_path = td_path / f"sw_{i}.o"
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
            try:
                o_path.unlink()
            except OSError:
                pass

    unchanged_matches_v11 = (unchanged_full_r == p_full_r and unchanged_full_b == p_full_b)
    comb_comp_r = p_comp_r + c_ok
    comb_comp_b = p_comp_b + c_ok_b
    comb_comp_i = p_comp_i + c_ok_i

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "switch_adapter_vs_bitops_v1_1_5000",
        "switch_adapter_api_version": bo.API_VERSION,
        "bitops_api_version": bo.bo.API_VERSION,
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
            "bounded_parity_vs_unmodified_switch_adapter": parity,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "prior_bitops_v1_1_carried_forward_baseline_NOT_recompiled": {
            "source_report": "aggregate_report_bitops_v11.json",
            "self_compatible_ranges": p_self_r,
            "self_compatible_bytes": p_self_b,
            "full_closure_static_ranges": p_full_r,
            "full_closure_static_bytes": p_full_b,
            "compiled_ranges": p_comp_r,
            "compiled_bytes": p_comp_b,
            "compiled_instructions": p_comp_i,
            "unchanged_static_matches_v1_1_exact": unchanged_matches_v11,
            "unchanged_static_ranges_verified": unchanged_full_r,
            "unchanged_static_bytes_verified": unchanged_full_b,
        },
        "switch_adapter_static_compatibility": {
            "self_compatible_ranges": sw_self_r,
            "self_compatible_pct": _pct(sw_self_r, n_sampled),
            "self_compatible_bytes": sw_self_b,
            "self_compatible_bytes_pct": _pct(sw_self_b, sampled_bytes),
            "delta_self_ranges_vs_v1_1": sw_self_r - p_self_r,
            "delta_self_bytes_vs_v1_1": sw_self_b - p_self_b,
            "full_closure_ranges": sw_full_r,
            "full_closure_pct": _pct(sw_full_r, n_sampled),
            "full_closure_bytes": sw_full_b,
            "full_closure_bytes_pct": _pct(sw_full_b, sampled_bytes),
            "delta_full_ranges_vs_v1_1": sw_full_r - p_full_r,
            "delta_full_bytes_vs_v1_1": sw_full_b - p_full_b,
            "self_ok_but_callee_blocked_ranges": sw_self_only_r,
            "self_ok_but_callee_blocked_bytes": sw_self_only_b,
        },
        "proven_switch_tables": {
            "sampled_self_ranges_with_proven_table": self_fns_with_proven_sw,
            "sampled_self_proven_tables_total": self_proven_tables,
            "sampled_self_entry_count_min_max": {
                "min": min(self_proven_entries) if self_proven_entries else 0,
                "max": max(self_proven_entries) if self_proven_entries else 0,
            },
            "sampled_self_ok_with_proven_table": self_ok_fns_with_proven_sw,
            "full_closure_ok_with_proven_table": full_ok_with_proven_sw,
            "full_closure_ok_proven_tables_total": full_ok_proven_tables,
            "full_closure_ok_entry_count_min_max": {
                "min": min(full_ok_proven_entries) if full_ok_proven_entries else 0,
                "max": max(full_ok_proven_entries) if full_ok_proven_entries else 0,
            },
            "all_memoized_functions_with_proven_table": all_memo_fns_with_sw,
            "all_memoized_proven_tables_total": all_memo_proven_tables,
        },
        "fresh_compile_checks_changed_candidates_only": {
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
            "arch_verified_arm64_mh_object": c_arch_ok,
            "arch_mismatch": c_arch_mismatch,
            "compile_failed": c_comp_fail,
            "compile_fail_reasons": dict(c_comp_fail_reasons.most_common()),
            "manifest_zero_embedded_ok": c_zero_embed_ok,
            "manifest_sha256_match_ok": c_sha_ok,
            "manifest_within_both_budgets_ok": c_budgets_ok,
        },
        "combined_total_vs_625": {
            "compiled_arm64_obj_ok_ranges": comb_comp_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(comb_comp_r, n_sampled),
            "compiled_arm64_obj_ok_bytes": comb_comp_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(comb_comp_b, sampled_bytes),
            "compiled_arm64_obj_ok_instructions": comb_comp_i,
            "delta_compiled_ranges_vs_625": c_ok,
            "delta_compiled_bytes_vs_79606": c_ok_b,
            "carried_forward_ranges_not_recompiled": p_comp_r,
            "freshly_compiled_ranges": c_ok,
        },
        "remaining_indirect_deduplicated_once_per_rva": {
            "self_instances": dict(self_ind_totals),
            "self_ranges_any": dict(self_ind_ranges),
            "callee_on_self_ok_ranges_any": dict(callee_self_ok_ind_ranges),
        },
        "remaining_issue_codes_deduplicated": {
            "self_ranges_any": dict(self_issue_any_dedup.most_common()),
            "callee_on_self_ok_ranges_any": dict(callee_self_ok_codes_dedup.most_common()),
        },
        "artifacts_policy": {
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_disassembly": False,
            "retained_raw_diagnostics": False,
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
        f"sw_self={sw_self_r} (+{sw_self_r - p_self_r}), "
        f"sw_full={sw_full_r} (+{sw_full_r - p_full_r}), "
        f"proven_self={self_fns_with_proven_sw} ({self_proven_tables} tbls), "
        f"fresh_compile={c_ok}/{c_att_r}, "
        f"combined={comb_comp_r} ({comb_comp_b} B), "
        f"unchanged_matches_v1_1={unchanged_matches_v11}, "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
