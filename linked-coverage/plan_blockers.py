#!/usr/bin/env python3
"""Read-only compiler-planning blocker analysis on the 5,000-range FDS sample.

Uses static-recomp/combined/combine.py (unmodified, with in-process read-only
metadata caching) to split generic `unsupported` issues into aggregate
instruction families and identify single-blocker and pair-blocker opportunity
bounds across COMPLETE call closures (keeping capped/uncertain closures strictly
separate).

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never modifies sibling directories, never executes/links game code, never
  retains addresses, RVAs, operands, Issue.detail strings, code, or disassembly.
- Strictly distinguishes opportunity bounds from measured compile coverage
  (455/5,000, 9.10% ranges, 53,149 B / 3.15% bytes from aggregate_report_combined.json).
"""

from __future__ import annotations

import argparse
import collections
import gc
import json
import pathlib
import re
import resource
import sys
import time
from typing import Dict, List, Optional, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
COMBINED_DIR = RECOMP_DIR / "combined"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(COMBINED_DIR))

import check_combined_coverage as cc  # noqa: E402
import check_linked_coverage as lc  # noqa: E402
import combine as cb  # noqa: E402

UNCERTAIN_CODES = frozenset({
    "closure_limit",
    "bad_flow",
    "no_unwind",
    "unknown_data",
    "chained_unwind",
    "bad_target",
    "bad_unwind",
    "bad_range",
})

_BMI_BITMANIP = frozenset({
    "andn", "bextr", "blsi", "blsmsk", "blsr", "bzhi", "mulx",
    "pdep", "pext", "rorx", "sarx", "shlx", "shrx",
    "lzcnt", "tzcnt", "popcnt", "bsf", "bsr", "bswap", "movbe",
    "bt", "btc", "btr", "bts",
})
_ATOMIC_NO_LOCK = frozenset({"xchg", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xadd"})
_DOUBLE_SHIFT = frozenset({"shld", "shrd"})
_TRAP = frozenset({"int3", "int", "int1", "into", "ud0", "ud1", "ud2"})
_FENCE_CACHE = frozenset({
    "pause", "lfence", "mfence", "sfence", "clwb", "clflush", "clflushopt", "clzero",
})
_STRING_BASE = ("movs", "stos", "scas", "cmps", "lods")
_SYS_OTHER = frozenset({
    "cpuid", "rdtsc", "rdtscp", "xgetbv", "syscall", "sysenter", "sysexit", "sysret",
    "monitor", "mwait", "monitorx", "mwaitx", "rdpru", "endbr64", "endbr32", "rdpmc",
})
_SIMD_STATE = frozenset({
    "vzeroupper", "vzeroall", "ldmxcsr", "stmxcsr", "vldmxcsr", "vstmxcsr",
    "fxsave", "fxsave64", "fxrstor", "fxrstor64", "xsave", "xsavec", "xsaveopt",
    "xrstor", "emms", "femms",
})


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _classify_unsupported(detail: str) -> Tuple[str, str]:
    """Return (family_name, bare_mnemonic) from an unsupported Issue.detail string.
    Never retains operands, addresses, or raw detail text."""
    # Expected format: "<mnem> <op_str>: <reason>" or raw reason
    if ": " in detail:
        head, reason = detail.split(": ", 1)
    else:
        head, reason = "", detail
    rlow = reason.lower()
    hlow = head.lower().strip()

    # Extract bare mnemonic (keeping lock/rep prefix tag if present)
    toks = hlow.split()
    if len(toks) >= 2 and toks[0] in ("lock", "rep", "repne", "repe"):
        mnem = f"{toks[0]} {toks[1]}"
        pfx = toks[0]
        base = toks[1]
    elif toks:
        mnem = toks[0]
        pfx = ""
        base = toks[0]
    else:
        mnem = "<none>"
        pfx = ""
        base = ""

    if "segment override" in rlow:
        if "gs:" in hlow and ("0x58" in hlow) and ("+" not in hlow):
            return "unsup_seg_gs_tls_0x58", mnem
        return "unsup_seg_other", mnem
    if "32-bit address size" in rlow:
        return "unsup_addr32", mnem
    if "pop to memory" in rlow:
        return "unsup_pop_mem", mnem
    if "operand-size prefix on a branch" in rlow:
        return "unsup_branch_opsize", mnem

    if pfx == "lock":
        return "unsup_lock_atomic", mnem
    if pfx in ("rep", "repne", "repe"):
        return "unsup_rep_string", mnem
    if base in _TRAP:
        return "unsup_trap_int3_ud2", mnem
    if base in _FENCE_CACHE or base.startswith("prefetch"):
        return "unsup_fence_pause_prefetch_cache", mnem
    if base in _SYS_OTHER:
        return "unsup_system_other", mnem
    if base in _BMI_BITMANIP:
        return "unsup_bmi_bitmanip", mnem
    if base in _ATOMIC_NO_LOCK:
        return "unsup_atomic_no_lock", mnem
    if base in _DOUBLE_SHIFT:
        return "unsup_double_shift", mnem
    if base in _SIMD_STATE:
        return "unsup_simd_state_misc", mnem
    if base.startswith("crc32") or base.startswith(("aes", "vaes", "sha", "pclmul", "vpclmul")):
        return "unsup_crypto_crc_aes_sha", mnem
    if base in ("insertq", "extrq", "movntss", "movntsd"):
        return "unsup_sse4a_zen2", mnem
    if base.startswith(_STRING_BASE) and base not in ("movsx", "movsxd", "movss", "movsd"):
        return "unsup_rep_string", mnem
    if (
        base.endswith(("ss", "sd"))
        or base in ("comiss", "comisd", "ucomiss", "ucomisd", "vcomiss", "vcomisd", "vucomiss", "vucomisd")
    ) and base not in ("movsb", "movsw", "movsq"):
        return "unsup_simd_scalar_fp_other", mnem
    if base.startswith(("v", "movap", "movup", "movdq", "movlh", "movhl", "movhp", "movlp",
                        "movnt", "movmsk", "pmov", "pxor", "por", "pand", "padd", "psub",
                        "pmul", "pcmp", "pshu", "psll", "psrl", "psra", "pmin", "pmax",
                        "pabs", "pack", "punpck", "pblend", "pext", "pins", "ptest",
                        "pavg", "psad", "phadd", "phsub", "pmadd", "lddqu", "cvt", "shuf",
                        "unpck", "blend", "round", "dpps", "dppd", "hadd", "hsub")):
        return "unsup_simd_vec_other", mnem
    if "undefined" in rlow and "flag" in rlow:
        return "unsup_undefined_flag", mnem
    if "ret with immediate" in rlow:
        return "unsup_ret_imm16", mnem
    if "unsupported" in rlow and "register" in rlow:
        return "unsup_register", mnem
    return "unsup_other_gpr_misc", mnem


def _classify_precision(detail: str) -> str:
    dlow = detail.lower()
    if "avx-512" in dlow or "zmm" in dlow or "evex" in dlow:
        return "prec_avx512"
    if "double" in dlow or "pd" in dlow or "sd" in dlow or "float64" in dlow:
        return "prec_float64"
    if "rcp" in dlow or "rsqrt" in dlow or "approx" in dlow:
        return "prec_approx_rcp_rsqrt"
    if "mxcsr" in dlow or "round" in dlow or "daz" in dlow or "ftz" in dlow:
        return "prec_rounding_mxcsr"
    return "prec_other"


def _issue_tag(iss) -> Tuple[str, str]:
    """Return (blocker_tag, mnemonic_or_empty)."""
    if iss.code == "unsupported":
        fam, mnem = _classify_unsupported(iss.detail)
        return fam, mnem
    return iss.code, ""


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_blocker_plan.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    # Read actual compile coverage baseline from prior report (read-only)
    prior_cb = json.loads((HERE / "aggregate_report_combined.json").read_text(encoding="utf-8"))
    real_compiled_r = int(prior_cb["compile_only_check"]["all_tested"]["compiled_arm64_obj_ok"])
    real_compiled_b = int(prior_cb["compile_only_check"]["all_tested"]["compiled_arm64_obj_ok_bytes"])

    image = cb.PEImage(exe_path)
    cb_cache = cc._install_cb_readonly_cache(image)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    an = cc._BoundedCombinedAnalyzer(image, cb_cache)

    sampled_bytes = 0
    already_full_ok_r = already_full_ok_b = 0
    uncertain_r = uncertain_b = 0
    uncertain_reasons: collections.Counter[str] = collections.Counter()
    complete_blocked_r = complete_blocked_b = 0

    # Aggregate unsupported family stats (instances & ranges across self + complete closures)
    unsup_fam_self_inst: collections.Counter[str] = collections.Counter()
    unsup_fam_self_ranges: collections.Counter[str] = collections.Counter()
    unsup_fam_closure_inst: collections.Counter[str] = collections.Counter()
    unsup_fam_closure_ranges: collections.Counter[str] = collections.Counter()
    unsup_fam_mnems: Dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    unsup_other_mnems: collections.Counter[str] = collections.Counter()
    prec_sub_inst: collections.Counter[str] = collections.Counter()

    # Exact closure blocker sets for COMPLETE (non-uncertain, non-capped) blocked ranges
    # Only-blocker by single tag (family OR non-unsupported Issue.code)
    sole_all_r: collections.Counter[str] = collections.Counter()
    sole_all_b: collections.Counter[str] = collections.Counter()
    sole_all_i: collections.Counter[str] = collections.Counter()

    # Pair-only blocker (exact 2-tag closure set)
    pair_exact_r: collections.Counter[Tuple[str, str]] = collections.Counter()
    pair_exact_b: collections.Counter[Tuple[str, str]] = collections.Counter()
    pair_exact_i: collections.Counter[Tuple[str, str]] = collections.Counter()

    # Separate unsupported-family-only view (ranges whose ONLY closure blockers are unsup_* families!)
    unsup_only_1fam_r: collections.Counter[str] = collections.Counter()
    unsup_only_1fam_b: collections.Counter[str] = collections.Counter()
    unsup_only_2fam_r: collections.Counter[Tuple[str, str]] = collections.Counter()
    unsup_only_2fam_b: collections.Counter[Tuple[str, str]] = collections.Counter()
    unsup_only_total_r = unsup_only_total_b = 0

    # Also track any-pair co-occurrence & blocker count distribution
    tag_count_dist_r: collections.Counter[int] = collections.Counter()
    tag_count_dist_b: collections.Counter[int] = collections.Counter()
    exact_combo_r: collections.Counter[str] = collections.Counter()
    exact_combo_b: collections.Counter[str] = collections.Counter()

    # Cumulative greedy opportunity ladder over COMPLETE blocked closures
    complete_blocked_sets: List[Tuple[frozenset[str], int, int]] = []  # (tags, bytes, insns)

    for a, b in sample_ranges:
        rep = an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz

        if rep.compatible:
            already_full_ok_r += 1
            already_full_ok_b += sz
            continue

        all_issues = list(rep.issues) + list(rep.callee_issues)
        all_codes = {iss.code for iss in all_issues}
        u_hit = all_codes & UNCERTAIN_CODES

        # Track self unsupported breakdown across all sampled ranges
        self_fams = set()
        for iss in rep.issues:
            if iss.code == "unsupported":
                fam, mnem = _classify_unsupported(iss.detail)
                unsup_fam_self_inst[fam] += 1
                self_fams.add(fam)
                unsup_fam_mnems[fam][mnem] += 1
                if fam == "unsup_other_gpr_misc":
                    unsup_other_mnems[mnem] += 1
            elif iss.code == "unsupported_precision":
                prec_sub_inst[_classify_precision(iss.detail)] += 1
        for f in self_fams:
            unsup_fam_self_ranges[f] += 1

        if u_hit:
            uncertain_r += 1
            uncertain_b += sz
            for uc in sorted(u_hit):
                uncertain_reasons[uc] += 1
            continue

        # Complete, non-capped, non-uncertain blocked closure
        complete_blocked_r += 1
        complete_blocked_b += sz
        tags: Set[str] = set()
        cl_fams: Set[str] = set()
        for iss in all_issues:
            tag, mnem = _issue_tag(iss)
            tags.add(tag)
            if iss.code == "unsupported":
                unsup_fam_closure_inst[tag] += 1
                cl_fams.add(tag)
                if not self_fams:
                    unsup_fam_mnems[tag][mnem] += 1
        for f in cl_fams:
            unsup_fam_closure_ranges[f] += 1

        ftags = frozenset(tags)
        complete_blocked_sets.append((ftags, sz, rep.instruction_count))
        n_t = len(ftags)
        tag_count_dist_r[n_t] += 1
        tag_count_dist_b[n_t] += sz
        combo_key = " + ".join(sorted(ftags))
        exact_combo_r[combo_key] += 1
        exact_combo_b[combo_key] += sz

        if n_t == 1:
            t0_name = next(iter(ftags))
            sole_all_r[t0_name] += 1
            sole_all_b[t0_name] += sz
            sole_all_i[t0_name] += rep.instruction_count
        elif n_t == 2:
            pa, pb = sorted(ftags)
            pair_exact_r[(pa, pb)] += 1
            pair_exact_b[(pa, pb)] += sz
            pair_exact_i[(pa, pb)] += rep.instruction_count

        if all(t.startswith("unsup_") for t in ftags):
            unsup_only_total_r += 1
            unsup_only_total_b += sz
            if n_t == 1:
                t0_name = next(iter(ftags))
                unsup_only_1fam_r[t0_name] += 1
                unsup_only_1fam_b[t0_name] += sz
            elif n_t == 2:
                pa, pb = sorted(ftags)
                unsup_only_2fam_r[(pa, pb)] += 1
                unsup_only_2fam_b[(pa, pb)] += sz

    cached_funcs = len(an.functions)
    del an
    gc.collect()

    # Build top pairs with CUMULATIVE unlock (sole(A) + sole(B) + exact_pair(A,B))
    all_pair_rows = []
    for (pa, pb), pr in pair_exact_r.items():
        cum_r = pr + sole_all_r[pa] + sole_all_r[pb]
        cum_b = pair_exact_b[(pa, pb)] + sole_all_b[pa] + sole_all_b[pb]
        all_pair_rows.append({
            "pair": f"{pa} + {pb}",
            "pair_only_ranges": pr,
            "pair_only_bytes": pair_exact_b[(pa, pb)],
            "cumulative_with_singles_ranges": cum_r,
            "cumulative_with_singles_bytes": cum_b,
            "cumulative_pct_of_sampled_ranges": _pct(cum_r, n_sampled),
            "cumulative_pct_of_sampled_bytes": _pct(cum_b, sampled_bytes),
        })
    all_pair_rows.sort(key=lambda d: (-d["pair_only_ranges"], -d["cumulative_with_singles_ranges"], d["pair"]))

    unsup_pair_rows = []
    for (pa, pb), pr in unsup_only_2fam_r.items():
        cum_r = pr + unsup_only_1fam_r[pa] + unsup_only_1fam_r[pb]
        cum_b = unsup_only_2fam_b[(pa, pb)] + unsup_only_1fam_b[pa] + unsup_only_1fam_b[pb]
        unsup_pair_rows.append({
            "pair": f"{pa} + {pb}",
            "pair_only_ranges": pr,
            "pair_only_bytes": unsup_only_2fam_b[(pa, pb)],
            "cumulative_with_singles_ranges": cum_r,
            "cumulative_with_singles_bytes": cum_b,
        })
    unsup_pair_rows.sort(key=lambda d: (-d["pair_only_ranges"], -d["cumulative_with_singles_ranges"], d["pair"]))

    # Greedy 10-step opportunity ladder (strictly over COMPLETE blocked closures, never uncertain/capped!)
    all_tags = sorted({t for fts, _s, _i in complete_blocked_sets for t in fts})
    chosen: Set[str] = set()
    unlocked_indices: Set[int] = set()
    greedy_ladder = []
    cum_gain_r = 0
    cum_gain_b = 0
    for step in range(1, 13):
        best_tag = None
        best_dr = best_db = 0
        best_new_idx: List[int] = []
        for cand in all_tags:
            if cand in chosen:
                continue
            trial = chosen | {cand}
            new_idx = []
            dr = db = 0
            for idx_s, (fts, sz, _ic) in enumerate(complete_blocked_sets):
                if idx_s in unlocked_indices:
                    continue
                if fts <= trial:
                    new_idx.append(idx_s)
                    dr += 1
                    db += sz
            if (dr, db) > (best_dr, best_db):
                best_tag, best_dr, best_db, best_new_idx = cand, dr, db, new_idx
        if best_tag is None or best_dr == 0:
            break
        chosen.add(best_tag)
        unlocked_indices.update(best_new_idx)
        cum_gain_r += best_dr
        cum_gain_b += best_db
        greedy_ladder.append({
            "step": step,
            "added_blocker_or_family": best_tag,
            "delta_ranges": best_dr,
            "delta_bytes": best_db,
            "cumulative_opp_gain_ranges": cum_gain_r,
            "cumulative_opp_gain_bytes": cum_gain_b,
            "cumulative_opp_total_ranges": already_full_ok_r + cum_gain_r,
            "cumulative_opp_total_pct_of_sampled_ranges": _pct(already_full_ok_r + cum_gain_r, n_sampled),
            "cumulative_opp_total_bytes": already_full_ok_b + cum_gain_b,
            "cumulative_opp_total_pct_of_sampled_bytes": _pct(already_full_ok_b + cum_gain_b, sampled_bytes),
        })

    # Format top mnemonics per family (bare mnemonic strings only!)
    top_mnems_by_fam = {
        fam: dict(cnt.most_common(12))
        for fam, cnt in sorted(unsup_fam_mnems.items(), key=lambda kv: -unsup_fam_closure_inst[kv[0]])
    }

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "combined_blocker_planning_pass_5000",
        "combined_api_version": cb.API_VERSION,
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
        },
        "coverage_partition_5000": {
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "real_compiled_baseline_NOT_rerun": {
                "source_report": "aggregate_report_combined.json",
                "ranges": real_compiled_r,
                "ranges_pct": _pct(real_compiled_r, n_sampled),
                "bytes": real_compiled_b,
                "bytes_pct": _pct(real_compiled_b, sampled_bytes),
                "note": "3 of 458 static full-closure candidates failed translate() with too_many_args (656 B).",
            },
            "static_full_closure_compatible": {
                "ranges": already_full_ok_r,
                "ranges_pct": _pct(already_full_ok_r, n_sampled),
                "bytes": already_full_ok_b,
                "bytes_pct": _pct(already_full_ok_b, sampled_bytes),
            },
            "complete_blocked_closures_analyzed": {
                "ranges": complete_blocked_r,
                "ranges_pct": _pct(complete_blocked_r, n_sampled),
                "bytes": complete_blocked_b,
                "bytes_pct": _pct(complete_blocked_b, sampled_bytes),
            },
            "uncertain_or_capped_closures_EXCLUDED_from_only_blocker": {
                "ranges": uncertain_r,
                "ranges_pct": _pct(uncertain_r, n_sampled),
                "bytes": uncertain_b,
                "bytes_pct": _pct(uncertain_b, sampled_bytes),
                "reason_counts_any": dict(uncertain_reasons.most_common()),
            },
        },
        "unsupported_family_breakdown": {
            "self_instances": dict(unsup_fam_self_inst.most_common()),
            "self_ranges_any": dict(unsup_fam_self_ranges.most_common()),
            "complete_closure_instances": dict(unsup_fam_closure_inst.most_common()),
            "complete_closure_ranges_any": dict(unsup_fam_closure_ranges.most_common()),
            "top_mnemonics_by_family": top_mnems_by_fam,
            "other_gpr_misc_mnemonics": dict(unsup_other_mnems.most_common(20)),
            "unsupported_precision_self_instances": dict(prec_sub_inst.most_common()),
        },
        "only_blocker_opportunity_bounds_NOT_compile_coverage": {
            "blocker_tag_count_distribution_complete_closures": {
                str(k): {"ranges": tag_count_dist_r[k], "bytes": tag_count_dist_b[k]}
                for k in sorted(tag_count_dist_r)
            },
            "single_blocker_all_tags": [
                {
                    "tag": t,
                    "ranges": r,
                    "ranges_pct_of_sampled": _pct(r, n_sampled),
                    "bytes": sole_all_b[t],
                    "bytes_pct_of_sampled": _pct(sole_all_b[t], sampled_bytes),
                    "instructions": sole_all_i[t],
                }
                for t, r in sole_all_r.most_common(25)
            ],
            "pair_blocker_all_tags_top20": all_pair_rows[:20],
            "unsupported_families_only_total": {
                "ranges": unsup_only_total_r,
                "ranges_pct_of_sampled": _pct(unsup_only_total_r, n_sampled),
                "bytes": unsup_only_total_b,
                "bytes_pct_of_sampled": _pct(unsup_only_total_b, sampled_bytes),
            },
            "unsupported_families_only_single": [
                {"family": f, "ranges": r, "bytes": unsup_only_1fam_b[f]}
                for f, r in unsup_only_1fam_r.most_common(20)
            ],
            "unsupported_families_only_pair_top15": unsup_pair_rows[:15],
            "top_exact_closure_blocker_combos": [
                {"combo": c, "ranges": r, "bytes": exact_combo_b[c]}
                for c, r in exact_combo_r.most_common(20)
            ],
            "greedy_opportunity_ladder_complete_closures_only": greedy_ladder,
            "warning": "All unlock counts above are static syntactic closure opportunity bounds on complete, non-capped closures ONLY — NOT implemented compiler support, NOT runtime semantics, and NOT extrapolated beyond the 5,000-range sample.",
        },
        "artifacts_policy": {
            "arm_compilation_rerun": False,
            "linked_or_executed": False,
            "retained_code_or_addresses_or_disassembly": False,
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
        f"Wrote {args.output} ({len(text)} bytes); complete_blocked={complete_blocked_r}, "
        f"uncertain_or_capped={uncertain_r}, unsup_only={unsup_only_total_r}, "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
