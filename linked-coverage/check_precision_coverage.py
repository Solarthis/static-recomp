#!/usr/bin/env python3
"""Measure static-recomp/precision/precision.py on the identical 5,000-range FDS sample.

Runs `bo.set_estimates(False)` and `bo.set_estimates(True)` sequentially in
independent fresh subprocesses (for clean module state and bounded memory),
then merges both aggregate results into `aggregate_report_precision.json`.

Preserves all earlier reports under `static-recomp/linked-coverage/`.

Safety & hygiene guarantees:
- Fail-closed verification of Florida Driving Sim `launcher-state.json`
  `executablePath` and exact SHA-256 against `coverage/aggregate_report.json`.
- Read-only target access; zero linking or execution on game inputs.
- Temporary `clang *bo.CFLAGS -c` compile checks on changed candidates ONLY,
  with Mach-O ARM64 MH_OBJECT header verification and immediate deletion.
- Zero game bytes, addresses, RVAs, operands, Issue.detail strings,
  disassembly, or translated code retained.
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
PRECISION_DIR = RECOMP_DIR / "precision"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(PRECISION_DIR))

EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _fail_closed_target():
    import check_linked_coverage as lc  # noqa: E402

    exe_path, cov_sha = lc._read_expected_identity()
    if exe_path.name != "game_scarlett_master.exe":
        raise RuntimeError(f"unexpected target basename: {exe_path.name}")
    if cov_sha != EXPECTED_SHA256:
        raise RuntimeError("coverage report SHA-256 does not match pinned digest")
    actual_sha = lc._verify_sha256(exe_path, EXPECTED_SHA256)
    return exe_path, actual_sha


def _closure_mnem_hits(an, root_rva: int, mnems: frozenset[str]) -> Tuple[Dict[str, int], Dict[str, int]]:
    """Return (self_hits, callee_only_hits) across reachable closure."""
    self_hits: Dict[str, int] = {}
    root_meta = an._fn_meta.get(root_rva)
    if root_meta is not None:
        for m, cnt in root_meta[2].items():
            if m in mnems:
                self_hits[m] = self_hits.get(m, 0) + cnt
    seen: Set[int] = {root_rva}
    fn_root = an.functions.get(root_rva)
    todo = list(fn_root.targets) if fn_root is not None else []
    callee_hits: Dict[str, int] = {}
    while todo:
        rva = todo.pop()
        if rva in seen:
            continue
        seen.add(rva)
        meta = an._fn_meta.get(rva)
        if meta is not None:
            for m, cnt in meta[2].items():
                if m in mnems:
                    callee_hits[m] = callee_hits.get(m, 0) + cnt
        fn = an.functions.get(rva)
        if fn is not None:
            todo.extend(t for t in fn.targets if t not in seen)
    return self_hits, callee_hits


def _dedup_codes(issues) -> Set[str]:
    codes = {i.code for i in issues}
    if codes & {"indirect_branch", "unproven_call", "unproven_switch"}:
        codes -= {"indirect_branch", "unproven_call", "unproven_switch"}
        codes.add("indirect_or_unproven_call_or_switch")
    return codes


def _run_single_mode(estimates_on: bool, samples: int, out_json: pathlib.Path) -> None:
    import check_bitops_coverage as boc  # noqa: E402
    import check_linked_coverage as lc  # noqa: E402
    import precision as bo  # noqa: E402

    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    bo.set_estimates(estimates_on)

    prior_ct = json.loads((HERE / "aggregate_report_call_targets.json").read_text(encoding="utf-8"))
    p_self_r = int(prior_ct["call_targets_static_compatibility"]["self_compatible_ranges"])
    p_self_b = int(prior_ct["call_targets_static_compatibility"]["self_compatible_bytes"])
    p_full_r = int(prior_ct["call_targets_static_compatibility"]["full_closure_ranges"])
    p_full_b = int(prior_ct["call_targets_static_compatibility"]["full_closure_bytes"])
    p_comp_r = int(prior_ct["combined_total_vs_628"]["compiled_arm64_obj_ok_ranges"])
    p_comp_b = int(prior_ct["combined_total_vs_628"]["compiled_arm64_obj_ok_bytes"])
    p_comp_i = int(prior_ct["combined_total_vs_628"]["compiled_arm64_obj_ok_instructions"])

    image = bo.PEImage(exe_path)
    cache = boc._install_cache_on_cbmod(bo.cb, image)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    bnd_cls = boc._make_bounded_analyzer_cls(bo.cb)
    small_pool = [(a, b) for a, b in sample_ranges if (b - a) <= 64]
    parity = boc._verify_parity(bo.cb, bnd_cls, image, cache, small_pool if len(small_pool) >= 10 else sample_ranges)

    an = bnd_cls(image, cache)
    sampled_bytes = sampled_insns = 0
    self_r = self_b = self_i = 0
    full_r = full_b = full_i = 0
    self_only_r = self_only_b = 0

    unchanged_full_r = unchanged_full_b = unchanged_full_i = 0
    changed_full: List[Tuple[int, int, int, bool, bool]] = []  # (a, b, insns, est_self, est_callee)

    # Track precision / estimate usage across static full-closure
    prec_ops_self: collections.Counter[str] = collections.Counter()
    prec_ops_closure: collections.Counter[str] = collections.Counter()
    est_ops_closure: collections.Counter[str] = collections.Counter()
    est_self_r = est_self_b = 0
    est_callee_only_r = est_callee_only_b = 0

    self_issue_any: collections.Counter[str] = collections.Counter()
    callee_self_ok_any: collections.Counter[str] = collections.Counter()
    prec_mnems = bo.PRECISION_MNEMONICS
    est_mnems = bo.ESTIMATE_MNEMONICS

    for a, b in sample_ranges:
        rep = an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count

        if rep.self_compatible:
            self_r += 1
            self_b += sz
            self_i += rep.instruction_count
            for m, cnt in rep.opcode_counts.items():
                if m in prec_mnems:
                    prec_ops_self[m] += cnt
        else:
            for c in _dedup_codes(rep.issues):
                self_issue_any[c] += 1

        if rep.compatible:
            full_r += 1
            full_b += sz
            full_i += rep.instruction_count
            p_self, p_cal = _closure_mnem_hits(an, a, prec_mnems)
            if p_self or p_cal:
                for m, cnt in p_self.items():
                    prec_ops_closure[m] += cnt
                for m, cnt in p_cal.items():
                    prec_ops_closure[m] += cnt
                e_self, e_cal = _closure_mnem_hits(an, a, est_mnems)
                has_es = bool(e_self)
                has_ec = bool(e_cal)
                if has_es:
                    est_self_r += 1
                    est_self_b += sz
                elif has_ec:
                    est_callee_only_r += 1
                    est_callee_only_b += sz
                for m, cnt in e_self.items():
                    est_ops_closure[m] += cnt
                for m, cnt in e_cal.items():
                    est_ops_closure[m] += cnt
                changed_full.append((a, b, rep.instruction_count, has_es, has_ec))
            else:
                unchanged_full_r += 1
                unchanged_full_b += sz
                unchanged_full_i += rep.instruction_count
        elif rep.self_compatible:
            self_only_r += 1
            self_only_b += sz
            for c in _dedup_codes(rep.callee_issues):
                callee_self_ok_any[c] += 1

    cached_funcs = len(an.functions)
    del an
    gc.collect()

    # Compile changed candidates ONLY (temp-only clang *bo.CFLAGS -c + Mach-O ARM64 MH_OBJECT check)
    c_att_r = len(changed_full)
    c_att_b = sum(b - a for a, b, _ic, _es, _ec in changed_full)
    c_att_i = sum(ic for _a, _b, ic, _es, _ec in changed_full)
    c_lift_ok = c_lift_fail = c_lift_fail_b = 0
    c_lift_fail_codes: collections.Counter[str] = collections.Counter()
    c_ok = c_ok_b = c_ok_i = 0
    c_ok_est_self_r = c_ok_est_self_b = 0
    c_ok_est_cal_only_r = c_ok_est_cal_only_b = 0
    c_ok_exact_only_r = c_ok_exact_only_b = 0
    c_arch_ok = c_arch_mismatch = c_comp_fail = 0
    c_comp_fail_reasons: collections.Counter[str] = collections.Counter()
    c_zero_embed_ok = c_sha_ok = c_budgets_ok = 0

    cflags_compile = [*bo.CFLAGS, "-c"]
    with tempfile.TemporaryDirectory(prefix="linked_prec_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic, has_es, has_ec) in enumerate(changed_full):
            sz = b - a
            try:
                res = bo.translate(image, ranges=[(a, b)], prefix=f"pr_{i}_", header_name=f"pr_{i}.h")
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

            c_path = td_path / f"pr_{i}.c"
            o_path = td_path / f"pr_{i}.o"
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
                if has_es:
                    c_ok_est_self_r += 1
                    c_ok_est_self_b += sz
                elif has_ec:
                    c_ok_est_cal_only_r += 1
                    c_ok_est_cal_only_b += sz
                else:
                    c_ok_exact_only_r += 1
                    c_ok_exact_only_b += sz
            try:
                o_path.unlink()
            except OSError:
                pass

    unchanged_matches = (unchanged_full_r == p_full_r and unchanged_full_b == p_full_b)
    comb_r = p_comp_r + c_ok
    comb_b = p_comp_b + c_ok_b
    comb_i = p_comp_i + c_ok_i

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    elapsed = round(time.monotonic() - t0, 3)

    mode_data = {
        "estimates_enabled": estimates_on,
        "precision_api_version": bo.API_VERSION,
        "precision_mnemonics_count": len(prec_mnems),
        "estimate_mnemonics_count": len(est_mnems),
        "elapsed_seconds": elapsed,
        "max_rss_bytes": max_rss_bytes,
        "max_rss_mib": round(max_rss_bytes / (1024 * 1024), 2),
        "memoized_functions_analyzed": cached_funcs,
        "parity_vs_unmodified": parity,
        "sampling": {
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "baseline_check": {
            "unchanged_static_matches_631_exact": unchanged_matches,
            "unchanged_static_ranges": unchanged_full_r,
            "unchanged_static_bytes": unchanged_full_b,
            "regressions_ranges": max(0, p_full_r - unchanged_full_r),
            "regressions_bytes": max(0, p_full_b - unchanged_full_b),
            "carried_forward_compiled_ranges": p_comp_r,
            "carried_forward_compiled_bytes": p_comp_b,
        },
        "static_compatibility": {
            "self_compatible_ranges": self_r,
            "self_compatible_pct": _pct(self_r, n_sampled),
            "self_compatible_bytes": self_b,
            "self_compatible_bytes_pct": _pct(self_b, sampled_bytes),
            "delta_self_ranges_vs_baseline": self_r - p_self_r,
            "delta_self_bytes_vs_baseline": self_b - p_self_b,
            "full_closure_ranges": full_r,
            "full_closure_pct": _pct(full_r, n_sampled),
            "full_closure_bytes": full_b,
            "full_closure_bytes_pct": _pct(full_b, sampled_bytes),
            "delta_full_ranges_vs_baseline": full_r - p_full_r,
            "delta_full_bytes_vs_baseline": full_b - p_full_b,
            "self_ok_but_callee_blocked_ranges": self_only_r,
            "self_ok_but_callee_blocked_bytes": self_only_b,
            "full_using_estimates_self_ranges": est_self_r,
            "full_using_estimates_self_bytes": est_self_b,
            "full_using_estimates_callee_only_ranges": est_callee_only_r,
            "full_using_estimates_callee_only_bytes": est_callee_only_b,
        },
        "fresh_compile_checks_changed_only": {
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
            "compiled_exact_only_ranges": c_ok_exact_only_r,
            "compiled_exact_only_bytes": c_ok_exact_only_b,
            "compiled_using_estimates_self_ranges": c_ok_est_self_r,
            "compiled_using_estimates_self_bytes": c_ok_est_self_b,
            "compiled_using_estimates_callee_only_ranges": c_ok_est_cal_only_r,
            "compiled_using_estimates_callee_only_bytes": c_ok_est_cal_only_b,
            "arch_verified_arm64_mh_object": c_arch_ok,
            "arch_mismatch": c_arch_mismatch,
            "compile_failed": c_comp_fail,
            "compile_fail_reasons": dict(c_comp_fail_reasons.most_common()),
            "manifest_zero_embedded_ok": c_zero_embed_ok,
            "manifest_sha256_match_ok": c_sha_ok,
            "manifest_within_both_budgets_ok": c_budgets_ok,
        },
        "combined_total_vs_628": {
            "compiled_arm64_obj_ok_ranges": comb_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(comb_r, n_sampled),
            "compiled_arm64_obj_ok_bytes": comb_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(comb_b, sampled_bytes),
            "compiled_arm64_obj_ok_instructions": comb_i,
            "delta_compiled_ranges_vs_628": c_ok,
            "delta_compiled_bytes_vs_80372": c_ok_b,
            "carried_forward_ranges_not_recompiled": p_comp_r,
            "freshly_compiled_ranges": c_ok,
        },
        "opcode_usage": {
            "precision_self_accepted": dict(prec_ops_self.most_common(25)),
            "precision_full_closure": dict(prec_ops_closure.most_common(25)),
            "estimate_full_closure": dict(est_ops_closure.most_common(25)),
        },
        "remaining_blockers_deduplicated": {
            "self_ranges_any": dict(self_issue_any.most_common()),
            "callee_on_self_ok_ranges_any": dict(callee_self_ok_any.most_common()),
        },
    }
    out_json.write_text(json.dumps(mode_data, indent=2) + "\n", encoding="utf-8")
    print(
        f"[estimates={estimates_on}] self={self_r} (+{self_r - p_self_r}), "
        f"full={full_r} (+{full_r - p_full_r}), compile={c_ok}/{c_att_r} "
        f"(exact={c_ok_exact_only_r}, est_self={c_ok_est_self_r}, est_cal={c_ok_est_cal_only_r}), "
        f"unchanged_match={unchanged_matches}, elapsed={elapsed}s, rss={mode_data['max_rss_mib']} MiB"
    )


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_precision.json")
    ap.add_argument("--worker-mode", choices=("no_estimates", "with_estimates"))
    ap.add_argument("--worker-out", type=pathlib.Path)
    args = ap.parse_args(argv)

    if args.worker_mode:
        if not args.worker_out:
            ap.error("--worker-out required with --worker-mode")
        _run_single_mode(args.worker_mode == "with_estimates", args.samples, args.worker_out)
        return 0

    import check_linked_coverage as lc  # noqa: E402

    exe_path, actual_sha = _fail_closed_target()
    with tempfile.TemporaryDirectory(prefix="prec_agg_") as td:
        td_path = pathlib.Path(td)
        no_est_path = td_path / "no_est.json"
        wi_est_path = td_path / "wi_est.json"

        for mode, opath in (("no_estimates", no_est_path), ("with_estimates", wi_est_path)):
            subprocess.run(
                [sys.executable, str(pathlib.Path(__file__).resolve()),
                 "--samples", str(args.samples),
                 "--worker-mode", mode,
                 "--worker-out", str(opath)],
                check=True,
            )

        no_est = json.loads(no_est_path.read_text(encoding="utf-8"))
        wi_est = json.loads(wi_est_path.read_text(encoding="utf-8"))

    # Compute exact incremental split between estimates=False and estimates=True
    est_only_static_r = wi_est["static_compatibility"]["full_closure_ranges"] - no_est["static_compatibility"]["full_closure_ranges"]
    est_only_static_b = wi_est["static_compatibility"]["full_closure_bytes"] - no_est["static_compatibility"]["full_closure_bytes"]
    est_only_comp_r = wi_est["combined_total_vs_628"]["compiled_arm64_obj_ok_ranges"] - no_est["combined_total_vs_628"]["compiled_arm64_obj_ok_ranges"]
    est_only_comp_b = wi_est["combined_total_vs_628"]["compiled_arm64_obj_ok_bytes"] - no_est["combined_total_vs_628"]["compiled_arm64_obj_ok_bytes"]

    report = {
        "schema_version": 1,
        "report_kind": "precision_v1_0_estimates_off_and_on_vs_628_5000",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "baseline_carried_forward_NOT_recompiled": {
            "source_report": "aggregate_report_call_targets.json",
            "self_compatible_ranges": 3083,
            "self_compatible_bytes": 549431,
            "full_closure_static_ranges": 631,
            "full_closure_static_bytes": 81028,
            "compiled_ranges": 628,
            "compiled_bytes": 80372,
            "compiled_instructions": 21569,
        },
        "estimates_false_exact_double_half_only": no_est,
        "estimates_true_default_plus_rcp_rsqrt": wi_est,
        "delta_estimates_true_minus_false": {
            "static_self_ranges": wi_est["static_compatibility"]["self_compatible_ranges"] - no_est["static_compatibility"]["self_compatible_ranges"],
            "static_self_bytes": wi_est["static_compatibility"]["self_compatible_bytes"] - no_est["static_compatibility"]["self_compatible_bytes"],
            "static_full_ranges": est_only_static_r,
            "static_full_bytes": est_only_static_b,
            "compiled_ranges": est_only_comp_r,
            "compiled_bytes": est_only_comp_b,
            "compiled_requiring_estimates_self_ranges": wi_est["fresh_compile_checks_changed_only"]["compiled_using_estimates_self_ranges"],
            "compiled_requiring_estimates_self_bytes": wi_est["fresh_compile_checks_changed_only"]["compiled_using_estimates_self_bytes"],
            "compiled_requiring_estimates_callee_only_ranges": wi_est["fresh_compile_checks_changed_only"]["compiled_using_estimates_callee_only_ranges"],
            "compiled_requiring_estimates_callee_only_bytes": wi_est["fresh_compile_checks_changed_only"]["compiled_using_estimates_callee_only_bytes"],
        },
        "artifacts_policy": {
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_disassembly": False,
            "retained_raw_diagnostics": False,
        },
        "limitations": [
            "628 baseline ranges (80,372 B) are carried forward from aggregate_report_call_targets.json and were not recompiled; unchanged static set match is verified in both modes.",
            "With estimates=True, rcp/rsqrt instructions use approximate reciprocal semantics (x86 leaves exact bits to the CPU; not bit-exact to Zen 2).",
            "Compile-only arm64 -c verification with Mach-O MH_OBJECT checks does NOT imply runtime correctness, linking, or Win64 OS/API behavior.",
            "Only the 5,000-range deterministic .pdata sample is measured; leaf functions outside .pdata are excluded.",
        ],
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
    print(f"Wrote {args.output} ({len(text)} bytes); hygiene={hyg['passed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
