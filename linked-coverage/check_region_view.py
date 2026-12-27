#!/usr/bin/env python3
"""Measure static-recomp/region-view/ fallback impact on the exact 5,000-range sample.

Runs original `lift_linked()` first (preserving its 8 MiB embedded-data cap),
falling back to `region_view.lift_linked_view()` ONLY on pure `data_limit`
refusals. Writes a separate aggregate-only report without touching earlier
reports or any folder outside `static-recomp/linked-coverage/`.

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never executes, links, or modifies the game executable or launcher.
- Temp-only `clang -arch arm64 -O2 -std=c11 -c` compile checks inside a
  TemporaryDirectory deleted immediately per file.
- Verifies Mach-O 64-bit ARM64 MH_OBJECT headers and zero embedded payload in
  every fallback manifest and generated C source.
- Zero game bytes, addresses, RVAs, slice offsets, Issue.detail strings,
  disassembly, or translated code retained.
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import resource
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
LINKED_DIR = RECOMP_DIR / "linked"
REGION_VIEW_DIR = RECOMP_DIR / "region-view"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(LINKED_DIR))
sys.path.insert(0, str(REGION_VIEW_DIR))

import check_linked_coverage as lc  # noqa: E402
from lift_linked import LinkedLiftError, MAX_DATA_BYTES, PEImage, lift_linked  # noqa: E402
from region_view import VIEW_API_VERSION, lift_linked_view  # noqa: E402


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_region_view.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    t_pe = time.monotonic()
    image = PEImage(exe_path)
    pe_elapsed = round(time.monotonic() - t_pe, 3)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    analyzer = lc._BoundedAnalyzer(image)
    sampled_bytes = 0
    sampled_insns = 0
    self_ok_r = self_ok_b = self_ok_i = 0
    full_ok_candidates: List[Tuple[int, int, int]] = []  # (start, end, insn_count)

    for a, b in sample_ranges:
        rep = analyzer.check_range(a, b)
        sz = rep.end_rva - rep.start_rva
        sampled_bytes += sz
        sampled_insns += rep.instruction_count
        if rep.self_compatible:
            self_ok_r += 1
            self_ok_b += sz
            self_ok_i += rep.instruction_count
        if rep.compatible:
            full_ok_candidates.append((rep.start_rva, rep.end_rva, rep.instruction_count))

    cached_funcs = len(analyzer.functions)
    del analyzer

    cand_r = len(full_ok_candidates)
    cand_b = sum(e - s for s, e, _ic in full_ok_candidates)
    cand_i = sum(ic for _s, _e, ic in full_ok_candidates)

    # Original lift_linked counters
    orig_lifted_r = orig_lifted_b = orig_lifted_i = 0
    orig_ok_r = orig_ok_b = orig_ok_i = 0
    orig_arch_ok = orig_arch_mismatch = orig_compile_fail = 0
    orig_non_datalimit_refusals = orig_non_datalimit_bytes = 0
    orig_non_datalimit_codes: collections.Counter[str] = collections.Counter()

    # Fallback lift_linked_view counters (ONLY triggered on pure data_limit)
    fb_attempted_r = fb_attempted_b = fb_attempted_i = 0
    fb_lifted_r = fb_lifted_b = fb_lifted_i = 0
    fb_ok_r = fb_ok_b = fb_ok_i = 0
    fb_lift_fail_r = fb_lift_fail_b = fb_lift_fail_i = 0
    fb_lift_fail_codes: collections.Counter[str] = collections.Counter()
    fb_manifest_zero_embedded_ok = 0
    fb_manifest_zero_embedded_fail = 0
    fb_source_no_embedded_array_ok = 0
    fb_source_no_embedded_array_fail = 0
    fb_manifest_sha_match_ok = 0
    fb_manifest_cap_preserved_ok = 0
    fb_manifest_mode_ok = 0
    fb_arch_ok = fb_arch_mismatch = fb_compile_fail = 0
    fb_compile_fail_reasons: collections.Counter[str] = collections.Counter()
    fb_slice_counts: List[int] = []
    fb_virtual_bytes_list: List[int] = []
    fb_c_source_bytes_list: List[int] = []
    fb_size_buckets: collections.Counter[str] = collections.Counter()
    comb_size_buckets: collections.Counter[str] = collections.Counter()

    with tempfile.TemporaryDirectory(prefix="linked_rv_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (s_rva, e_rva, ic) in enumerate(full_ok_candidates):
            sz = e_rva - s_rva
            use_fallback = False
            try:
                res = lift_linked(image, ranges=[(s_rva, e_rva)], prefix=f"orig_{i}_", header_name=f"orig_{i}.h")
                orig_lifted_r += 1
                orig_lifted_b += sz
                orig_lifted_i += ic
            except LinkedLiftError as exc:
                codes = sorted({iss.code for iss in exc.issues})
                if codes == ["data_limit"]:
                    use_fallback = True
                else:
                    orig_non_datalimit_refusals += 1
                    orig_non_datalimit_bytes += sz
                    for c in codes:
                        orig_non_datalimit_codes[c] += 1
                    continue

            if not use_fallback:
                c_path = td_path / f"orig_{i}.c"
                o_path = td_path / f"orig_{i}.o"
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
                if proc.returncode == 0 and o_path.exists():
                    if lc._is_arm64_macho_object(o_path):
                        orig_ok_r += 1
                        orig_ok_b += sz
                        orig_ok_i += ic
                        orig_arch_ok += 1
                        comb_size_buckets[lc._bucket(sz)] += 1
                    else:
                        orig_arch_mismatch += 1
                else:
                    orig_compile_fail += 1
                try:
                    o_path.unlink()
                except OSError:
                    pass
                continue

            # Fallback: lift_linked_view ONLY for pure data_limit refusals
            fb_attempted_r += 1
            fb_attempted_b += sz
            fb_attempted_i += ic
            try:
                rv_res = lift_linked_view(image, ranges=[(s_rva, e_rva)], prefix=f"rv_{i}_", header_name=f"rv_{i}.h")
                fb_lifted_r += 1
                fb_lifted_b += sz
                fb_lifted_i += ic
            except LinkedLiftError as exc:
                fb_lift_fail_r += 1
                fb_lift_fail_b += sz
                fb_lift_fail_i += ic
                for c in sorted({iss.code for iss in exc.issues}):
                    fb_lift_fail_codes[c] += 1
                continue

            mf = rv_res.manifest
            if mf.get("embedded_data_bytes") == 0:
                fb_manifest_zero_embedded_ok += 1
            else:
                fb_manifest_zero_embedded_fail += 1
            if mf.get("mode") == "external_readonly_pe_view":
                fb_manifest_mode_ok += 1
            if mf.get("pe_sha256") == actual_sha:
                fb_manifest_sha_match_ok += 1
            if mf.get("linked_embedded_cap_bytes") == MAX_DATA_BYTES:
                fb_manifest_cap_preserved_ok += 1
            if ("static const _Alignas(16) uint8_t x64_ro_" not in rv_res.c_source) and (len(rv_res.c_source) < 262144):
                fb_source_no_embedded_array_ok += 1
            else:
                fb_source_no_embedded_array_fail += 1

            fb_slice_counts.append(len(mf.get("immutable_slices", [])))
            fb_virtual_bytes_list.append(int(mf.get("immutable_virtual_bytes_total", 0)))
            fb_c_source_bytes_list.append(len(rv_res.c_source))

            c_path = td_path / f"rv_{i}.c"
            o_path = td_path / f"rv_{i}.o"
            c_path.write_text(rv_res.c_source, encoding="utf-8")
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
                fb_compile_fail += 1
                fb_compile_fail_reasons["clang_nonzero_exit"] += 1
            elif not o_path.exists():
                fb_compile_fail += 1
                fb_compile_fail_reasons["missing_object_file"] += 1
            elif not lc._is_arm64_macho_object(o_path):
                fb_arch_mismatch += 1
                fb_compile_fail_reasons["non_arm64_or_non_mh_object"] += 1
            else:
                fb_ok_r += 1
                fb_ok_b += sz
                fb_ok_i += ic
                fb_arch_ok += 1
                fb_size_buckets[lc._bucket(sz)] += 1
                comb_size_buckets[lc._bucket(sz)] += 1
            try:
                o_path.unlink()
            except OSError:
                pass

    full_ok_candidates.clear()
    comb_r = orig_ok_r + fb_ok_r
    comb_b = orig_ok_b + fb_ok_b
    comb_i = orig_ok_i + fb_ok_i

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "linked_plus_region_view_data_limit_fallback",
        "view_api_version": VIEW_API_VERSION,
        "linked_embedded_cap_bytes_unchanged": MAX_DATA_BYTES,
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "execution_metadata": {
            "pe_image_load_seconds": pe_elapsed,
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
            "self_compatible_ranges": self_ok_r,
            "self_compatible_bytes": self_ok_b,
            "full_closure_candidates_ranges": cand_r,
            "full_closure_candidates_bytes": cand_b,
            "full_closure_candidates_instructions": cand_i,
        },
        "original_lift_linked_only": {
            "lifted_ok_ranges": orig_lifted_r,
            "compiled_arm64_obj_ok_ranges": orig_ok_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(orig_ok_r, n_sampled),
            "compiled_arm64_obj_ok_bytes": orig_ok_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(orig_ok_b, sampled_bytes),
            "compiled_arm64_obj_ok_instructions": orig_ok_i,
            "compiled_arm64_obj_ok_pct_of_sampled_instructions": _pct(orig_ok_i, sampled_insns),
            "arch_verified_arm64_mh_object": orig_arch_ok,
            "arch_mismatch_ranges": orig_arch_mismatch,
            "compile_failed_ranges": orig_compile_fail,
            "non_data_limit_refusals_ranges": orig_non_datalimit_refusals,
            "non_data_limit_refusals_bytes": orig_non_datalimit_bytes,
            "non_data_limit_refusal_codes": dict(orig_non_datalimit_codes.most_common()),
        },
        "region_view_fallback_on_data_limit_only": {
            "attempted_ranges": fb_attempted_r,
            "attempted_bytes": fb_attempted_b,
            "attempted_instructions": fb_attempted_i,
            "lifted_ok_ranges": fb_lifted_r,
            "lift_failed_ranges": fb_lift_fail_r,
            "lift_failed_bytes": fb_lift_fail_b,
            "lift_fail_codes": dict(fb_lift_fail_codes.most_common()),
            "compiled_arm64_obj_ok_ranges": fb_ok_r,
            "compiled_arm64_obj_ok_bytes": fb_ok_b,
            "compiled_arm64_obj_ok_instructions": fb_ok_i,
            "arch_verified_arm64_mh_object": fb_arch_ok,
            "arch_mismatch_ranges": fb_arch_mismatch,
            "compile_failed_ranges": fb_compile_fail,
            "compile_fail_reasons": dict(fb_compile_fail_reasons.most_common()),
            "manifest_checks": {
                "embedded_data_bytes_zero_ok": fb_manifest_zero_embedded_ok,
                "embedded_data_bytes_zero_fail": fb_manifest_zero_embedded_fail,
                "c_source_no_embedded_ro_array_ok": fb_source_no_embedded_array_ok,
                "c_source_no_embedded_ro_array_fail": fb_source_no_embedded_array_fail,
                "mode_external_readonly_pe_view_ok": fb_manifest_mode_ok,
                "pe_sha256_matches_target_ok": fb_manifest_sha_match_ok,
                "linked_cap_8mib_preserved_ok": fb_manifest_cap_preserved_ok,
            },
            "slice_count_min_max": {
                "min": min(fb_slice_counts) if fb_slice_counts else 0,
                "max": max(fb_slice_counts) if fb_slice_counts else 0,
            },
            "immutable_virtual_bytes_min_max": {
                "min": min(fb_virtual_bytes_list) if fb_virtual_bytes_list else 0,
                "max": max(fb_virtual_bytes_list) if fb_virtual_bytes_list else 0,
            },
            "generated_c_source_bytes_min_max": {
                "min": min(fb_c_source_bytes_list) if fb_c_source_bytes_list else 0,
                "max": max(fb_c_source_bytes_list) if fb_c_source_bytes_list else 0,
            },
            "size_buckets": {lbl: fb_size_buckets[lbl] for lbl, _, _ in lc.SIZE_BUCKETS},
        },
        "combined_with_fallback": {
            "compiled_arm64_obj_ok_ranges": comb_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(comb_r, n_sampled),
            "compiled_arm64_obj_ok_pct_of_candidates_ranges": _pct(comb_r, cand_r),
            "compiled_arm64_obj_ok_bytes": comb_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(comb_b, sampled_bytes),
            "compiled_arm64_obj_ok_pct_of_candidates_bytes": _pct(comb_b, cand_b),
            "compiled_arm64_obj_ok_instructions": comb_i,
            "compiled_arm64_obj_ok_pct_of_sampled_instructions": _pct(comb_i, sampled_insns),
            "gain_ranges_over_original": fb_ok_r,
            "gain_bytes_over_original": fb_ok_b,
            "gain_instructions_over_original": fb_ok_i,
            "remaining_refused_ranges": cand_r - comb_r,
            "remaining_refused_bytes": cand_b - comb_b,
            "size_buckets": {lbl: comb_size_buckets[lbl] for lbl, _, _ in lc.SIZE_BUCKETS},
        },
        "artifacts_policy": {
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_diagnostics": False,
        },
        "limitations": [
            "region_view fallback is invoked strictly on pure data_limit refusals while keeping linked.MAX_DATA_BYTES = 8 MiB untouched.",
            "Compile-only arm64 -c success with verified Mach-O MH_OBJECT header and zero embedded payload does NOT verify runtime view binding, execution, linking, or full-title semantics.",
            "Only the 5,000-range deterministic .pdata sample is measured; leaf functions outside .pdata are excluded.",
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
        f"Wrote {args.output} ({len(text)} bytes); orig={orig_ok_r}, rv_fallback={fb_ok_r}/{fb_attempted_r}, "
        f"combined={comb_r}/{cand_r} ({comb_b} B, {_pct(comb_r, n_sampled)}% ranges / {_pct(comb_b, sampled_bytes)}% bytes), "
        f"zero_embed={fb_manifest_zero_embedded_ok}/{fb_lifted_r}, elapsed={total_elapsed}s, "
        f"rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
