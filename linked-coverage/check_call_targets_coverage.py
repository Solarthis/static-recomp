#!/usr/bin/env python3
"""Measure static-recomp/call-targets/call_targets.py on the identical 5,000-range sample.

Uses `import call_targets as bo` (same `bo.cb.CombinedAnalyzer` API, built on
switch/adapter.py + bitops v1.1 + combined). Compares directly against prior
`switch/adapter.py` (`628/5,000`, `80,372 B`), preserving all earlier reports
and writing a separate aggregate report (`aggregate_report_call_targets.json`).

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Counts `unproven_call` + `indirect_branch` (and `unproven_switch` +
  `indirect_branch`) ONLY ONCE per occurrence RVA.
- Classifies unresolved calls into fixed aggregate category labels ONLY —
  zero raw `detail` strings, addresses, RVAs, code, or disassembly retained.
- Freshly compiles changed candidates (closures with proven `fn.pointer_calls`)
  via temp-only `clang *bo.CFLAGS -c` + Mach-O ARM64 MH_OBJECT check, and
  explicitly labels carried-forward results from `aggregate_report_switch.json`.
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
CT_DIR = RECOMP_DIR / "call-targets"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(CT_DIR))

import call_targets as bo  # noqa: E402
import check_bitops_coverage as boc  # noqa: E402
import check_linked_coverage as lc  # noqa: E402


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _categorize_unproven_call(detail: str) -> str:
    """Map call_targets.py Unproven detail strictly to fixed non-leaking labels."""
    dlow = detail.lower()
    if "not reached" in dlow:
        return "not_reached_by_analysis"
    if "not a 64-bit" in dlow:
        return "not_64bit_target"
    if "not a constant function address" in dlow or "bounded entry" in dlow:
        return "not_constant_or_bounded_ro_table"
    if "not a relocated pointer" in dlow:
        return "table_entry_not_relocated_ptr"
    if "is null" in dlow:
        return "table_entry_null"
    if "leaf without .pdata" in dlow:
        return "leaf_without_pdata"
    if "not a known internal function entry" in dlow:
        return "not_known_internal_entry"
    if "unexpected write" in dlow:
        return "unexpected_write"
    return "other_unproven_call"


def _closure_pcall_stats(an, root_rva: int) -> Tuple[int, int, int, List[int]]:
    """Return (site_count, const_count, table_count, target_counts) across closure."""
    seen: Set[int] = set()
    todo = [root_rva]
    sites = const_n = table_n = 0
    t_counts: List[int] = []
    while todo:
        rva = todo.pop()
        if rva in seen:
            continue
        seen.add(rva)
        fn = an.functions.get(rva)
        if fn is None:
            continue
        pcs = getattr(fn, "pointer_calls", None)
        if pcs:
            for p in pcs.values():
                sites += 1
                if p.kind == "constant":
                    const_n += 1
                else:
                    table_n += 1
                t_counts.append(len(p.targets))
        todo.extend(t for t in fn.targets if t not in seen)
    return sites, const_n, table_n, t_counts


def _dedup_indirect(issues) -> Tuple[Dict[str, int], collections.Counter]:
    """Count unproven_call/unproven_switch + indirect_branch ONCE per RVA."""
    by_rva: Dict[int, List] = collections.defaultdict(list)
    for iss in issues:
        if iss.code in ("indirect_branch", "unproven_call", "unproven_switch"):
            by_rva[iss.rva].append(iss)
    call_cnt = jmp_sw_cnt = jmp_other_cnt = 0
    call_cats: collections.Counter[str] = collections.Counter()
    for _rva, lst in by_rva.items():
        codes = {i.code for i in lst}
        if "unproven_call" in codes:
            call_cnt += 1
            uc = next(i for i in lst if i.code == "unproven_call")
            call_cats[_categorize_unproven_call(uc.detail)] += 1
        elif "unproven_switch" in codes:
            jmp_sw_cnt += 1
        else:
            is_call = any(i.code == "indirect_branch" and i.detail.lower().startswith("call ") for i in lst)
            if is_call:
                call_cnt += 1
                call_cats["indirect_call_no_unproven_tag"] += 1
            else:
                jmp_other_cnt += 1
    return {
        "dedup_total": call_cnt + jmp_sw_cnt + jmp_other_cnt,
        "unresolved_call": call_cnt,
        "unproven_switch_jmp": jmp_sw_cnt,
        "other_indirect_jmp": jmp_other_cnt,
    }, call_cats


def _dedup_codes(issues) -> Set[str]:
    codes = {i.code for i in issues}
    if codes & {"indirect_branch", "unproven_call", "unproven_switch"}:
        codes -= {"indirect_branch", "unproven_call", "unproven_switch"}
        codes.add("indirect_or_unproven_call_or_switch")
    return codes


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_call_targets.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    prior_sw = json.loads((HERE / "aggregate_report_switch.json").read_text(encoding="utf-8"))
    p_self_r = int(prior_sw["switch_adapter_static_compatibility"]["self_compatible_ranges"])
    p_self_b = int(prior_sw["switch_adapter_static_compatibility"]["self_compatible_bytes"])
    p_full_r = int(prior_sw["switch_adapter_static_compatibility"]["full_closure_ranges"])
    p_full_b = int(prior_sw["switch_adapter_static_compatibility"]["full_closure_bytes"])
    p_comp_r = int(prior_sw["combined_total_vs_625"]["compiled_arm64_obj_ok_ranges"])
    p_comp_b = int(prior_sw["combined_total_vs_625"]["compiled_arm64_obj_ok_bytes"])
    p_comp_i = int(prior_sw["combined_total_vs_625"]["compiled_arm64_obj_ok_instructions"])

    image = bo.PEImage(exe_path)
    cache = boc._install_cache_on_cbmod(bo.cb, image)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    bnd_cls = boc._make_bounded_analyzer_cls(bo.cb)
    # Use 10 small deterministic ranges for exact parity (avoids duplicate uncompacted expansion of sample[0]).
    small_pool = [(a, b) for a, b in sample_ranges if (b - a) <= 64]
    parity_src = small_pool if len(small_pool) >= 10 else sample_ranges
    parity = boc._verify_parity(bo.cb, bnd_cls, image, cache, parity_src)

    an = bnd_cls(image, cache)
    sampled_bytes = sampled_insns = 0
    ct_self_r = ct_self_b = ct_self_i = 0
    ct_full_r = ct_full_b = ct_full_i = 0
    ct_self_only_r = ct_self_only_b = 0

    unchanged_full_r = unchanged_full_b = unchanged_full_i = 0
    changed_full: List[Tuple[int, int, int, int]] = []  # (a, b, insns, pcall_sites)

    # Proven pointer call counters
    self_ranges_with_pcall = 0
    self_pcall_sites = self_pcall_const = self_pcall_table = 0
    self_ok_with_pcall = 0
    full_ok_with_pcall = 0
    full_ok_pcall_sites = full_ok_pcall_const = full_ok_pcall_table = 0
    full_ok_pcall_targets: List[int] = []

    # Deduplicated indirect & unresolved call category counters
    self_ind_inst: collections.Counter[str] = collections.Counter()
    self_ind_ranges: collections.Counter[str] = collections.Counter()
    self_unres_call_cats_inst: collections.Counter[str] = collections.Counter()
    self_unres_call_cats_ranges: collections.Counter[str] = collections.Counter()
    callee_self_ok_unres_cats_inst: collections.Counter[str] = collections.Counter()
    callee_self_ok_unres_cats_ranges: collections.Counter[str] = collections.Counter()
    callee_self_ok_ind_ranges: collections.Counter[str] = collections.Counter()
    self_issue_any_dedup: collections.Counter[str] = collections.Counter()
    callee_self_ok_codes_dedup: collections.Counter[str] = collections.Counter()

    for a, b in sample_ranges:
        rep = an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count

        fn = an.functions.get(a)
        pcs = getattr(fn, "pointer_calls", None) if fn is not None else None
        if pcs:
            self_ranges_with_pcall += 1
            for p in pcs.values():
                self_pcall_sites += 1
                if p.kind == "constant":
                    self_pcall_const += 1
                else:
                    self_pcall_table += 1

        if rep.self_compatible:
            ct_self_r += 1
            ct_self_b += sz
            ct_self_i += rep.instruction_count
            if pcs:
                self_ok_with_pcall += 1
        else:
            for c in _dedup_codes(rep.issues):
                self_issue_any_dedup[c] += 1
            st, ccats = _dedup_indirect(rep.issues)
            for k, v in st.items():
                self_ind_inst[k] += v
                if v > 0:
                    self_ind_ranges[k] += 1
            for cat, cnt in ccats.items():
                self_unres_call_cats_inst[cat] += cnt
                self_unres_call_cats_ranges[cat] += 1

        if rep.compatible:
            ct_full_r += 1
            ct_full_b += sz
            ct_full_i += rep.instruction_count
            sc, cn, tn, tcnts = _closure_pcall_stats(an, a)
            if sc > 0:
                full_ok_with_pcall += 1
                full_ok_pcall_sites += sc
                full_ok_pcall_const += cn
                full_ok_pcall_table += tn
                full_ok_pcall_targets.extend(tcnts)
                changed_full.append((a, b, rep.instruction_count, sc))
            else:
                unchanged_full_r += 1
                unchanged_full_b += sz
                unchanged_full_i += rep.instruction_count
        elif rep.self_compatible:
            ct_self_only_r += 1
            ct_self_only_b += sz
            for c in _dedup_codes(rep.callee_issues):
                callee_self_ok_codes_dedup[c] += 1
            cst, cccats = _dedup_indirect(rep.callee_issues)
            for k, v in cst.items():
                if v > 0:
                    callee_self_ok_ind_ranges[k] += 1
            for cat, cnt in cccats.items():
                callee_self_ok_unres_cats_inst[cat] += cnt
                callee_self_ok_unres_cats_ranges[cat] += 1

    cached_funcs = len(an.functions)
    memo_fns_with_pcall = 0
    memo_pcall_sites = memo_pcall_const = memo_pcall_table = 0
    for fn in an.functions.values():
        fpcs = getattr(fn, "pointer_calls", None)
        if fpcs:
            memo_fns_with_pcall += 1
            for p in fpcs.values():
                memo_pcall_sites += 1
                if p.kind == "constant":
                    memo_pcall_const += 1
                else:
                    memo_pcall_table += 1
    del an
    gc.collect()

    # Freshly compile ALL changed full-closure candidates (temp-only arm64 -c)
    c_att_r = len(changed_full)
    c_att_b = sum(b - a for a, b, _ic, _sc in changed_full)
    c_att_i = sum(ic for _a, _b, ic, _sc in changed_full)
    c_lift_ok = c_lift_fail = c_lift_fail_b = 0
    c_lift_fail_codes: collections.Counter[str] = collections.Counter()
    c_ok = c_ok_b = c_ok_i = 0
    c_arch_ok = c_arch_mismatch = c_comp_fail = 0
    c_comp_fail_reasons: collections.Counter[str] = collections.Counter()
    c_zero_embed_ok = c_sha_ok = c_budgets_ok = 0

    cflags_compile = [*bo.CFLAGS, "-c"]
    with tempfile.TemporaryDirectory(prefix="linked_ct_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic, _sc) in enumerate(changed_full):
            sz = b - a
            try:
                res = bo.translate(image, ranges=[(a, b)], prefix=f"ct_{i}_", header_name=f"ct_{i}.h")
                c_lift_ok += 1
            except bo.LiftError as exc:
                c_lift_fail += 1
                c_lift_fail_b += sz
                for c in sorted(_dedup_codes(exc.issues)):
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

            c_path = td_path / f"ct_{i}.c"
            o_path = td_path / f"ct_{i}.o"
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

    unchanged_matches_sw = (unchanged_full_r == p_full_r and unchanged_full_b == p_full_b)
    comb_comp_r = p_comp_r + c_ok
    comb_comp_b = p_comp_b + c_ok_b
    comb_comp_i = p_comp_i + c_ok_i

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "call_targets_vs_switch_5000",
        "call_targets_api_version": bo.API_VERSION,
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
            "bounded_parity_vs_unmodified_call_targets": parity,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "prior_switch_carried_forward_baseline_NOT_recompiled": {
            "source_report": "aggregate_report_switch.json",
            "self_compatible_ranges": p_self_r,
            "self_compatible_bytes": p_self_b,
            "full_closure_static_ranges": p_full_r,
            "full_closure_static_bytes": p_full_b,
            "compiled_ranges": p_comp_r,
            "compiled_bytes": p_comp_b,
            "compiled_instructions": p_comp_i,
            "unchanged_static_matches_switch_exact": unchanged_matches_sw,
            "unchanged_static_ranges_verified": unchanged_full_r,
            "unchanged_static_bytes_verified": unchanged_full_b,
        },
        "call_targets_static_compatibility": {
            "self_compatible_ranges": ct_self_r,
            "self_compatible_pct": _pct(ct_self_r, n_sampled),
            "self_compatible_bytes": ct_self_b,
            "self_compatible_bytes_pct": _pct(ct_self_b, sampled_bytes),
            "delta_self_ranges_vs_switch": ct_self_r - p_self_r,
            "delta_self_bytes_vs_switch": ct_self_b - p_self_b,
            "full_closure_ranges": ct_full_r,
            "full_closure_pct": _pct(ct_full_r, n_sampled),
            "full_closure_bytes": ct_full_b,
            "full_closure_bytes_pct": _pct(ct_full_b, sampled_bytes),
            "delta_full_ranges_vs_switch": ct_full_r - p_full_r,
            "delta_full_bytes_vs_switch": ct_full_b - p_full_b,
            "self_ok_but_callee_blocked_ranges": ct_self_only_r,
            "self_ok_but_callee_blocked_bytes": ct_self_only_b,
        },
        "proven_pointer_calls": {
            "sampled_self_ranges_with_proven_call": self_ranges_with_pcall,
            "sampled_self_sites_total": self_pcall_sites,
            "sampled_self_constant": self_pcall_const,
            "sampled_self_table": self_pcall_table,
            "sampled_self_ok_with_proven_call": self_ok_with_pcall,
            "full_closure_ok_with_proven_call": full_ok_with_pcall,
            "full_closure_ok_sites_total": full_ok_pcall_sites,
            "full_closure_ok_constant": full_ok_pcall_const,
            "full_closure_ok_table": full_ok_pcall_table,
            "full_closure_ok_targets_per_site_min_max": {
                "min": min(full_ok_pcall_targets) if full_ok_pcall_targets else 0,
                "max": max(full_ok_pcall_targets) if full_ok_pcall_targets else 0,
            },
            "all_memoized_functions_with_proven_call": memo_fns_with_pcall,
            "all_memoized_sites_total": memo_pcall_sites,
            "all_memoized_constant": memo_pcall_const,
            "all_memoized_table": memo_pcall_table,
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
        "combined_total_vs_628": {
            "compiled_arm64_obj_ok_ranges": comb_comp_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(comb_comp_r, n_sampled),
            "compiled_arm64_obj_ok_bytes": comb_comp_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(comb_comp_b, sampled_bytes),
            "compiled_arm64_obj_ok_instructions": comb_comp_i,
            "delta_compiled_ranges_vs_628": c_ok,
            "delta_compiled_bytes_vs_80372": c_ok_b,
            "carried_forward_ranges_not_recompiled": p_comp_r,
            "freshly_compiled_ranges": c_ok,
        },
        "remaining_indirect_deduplicated_once_per_rva": {
            "self_instances": dict(self_ind_inst),
            "self_ranges_any": dict(self_ind_ranges),
            "callee_on_self_ok_ranges_any": dict(callee_self_ok_ind_ranges),
        },
        "unresolved_call_categories_aggregate_only": {
            "self_instances": dict(self_unres_call_cats_inst.most_common()),
            "self_ranges_any": dict(self_unres_call_cats_ranges.most_common()),
            "callee_on_self_ok_instances": dict(callee_self_ok_unres_cats_inst.most_common()),
            "callee_on_self_ok_ranges_any": dict(callee_self_ok_unres_cats_ranges.most_common()),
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
        f"ct_self={ct_self_r} (+{ct_self_r - p_self_r}), "
        f"ct_full={ct_full_r} (+{ct_full_r - p_full_r}), "
        f"proven_self={self_ranges_with_pcall} ({self_pcall_sites} sites), "
        f"fresh_compile={c_ok}/{c_att_r}, "
        f"combined={comb_comp_r} ({comb_comp_b} B), "
        f"unchanged_matches_sw={unchanged_matches_sw}, "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
