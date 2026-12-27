#!/usr/bin/env python3
"""Measure static-recomp/combined/combine.py on the exact 5,000-range FDS sample.

Compares self and callee-complete acceptance and overlap against the prior
275-range mutable-view (v1.1) baseline, then runs individual temp-only
arm64 Mach-O object compile checks (`clang *cb.CFLAGS -c`). Writes a separate
aggregate-only report (`aggregate_report_combined.json`), preserving all earlier
reports untouched.

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never executes, links, or modifies the game executable or launcher.
- Never modifies static-recomp/combined/ or any sibling directory.
- Caches read-only section/reloc metadata in-process only without altering
  any check or safety limit.
- Zero game bytes, addresses, RVAs, slice offsets, Issue.detail strings,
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
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
COMBINED_DIR = RECOMP_DIR / "combined"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(COMBINED_DIR))

import check_linked_coverage as lc  # noqa: E402
import check_mutable_coverage as mc  # noqa: E402
import combine as cb  # noqa: E402


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _install_cb_readonly_cache(image) -> Dict[str, object]:
    """Install in-process read-only metadata cache on cb.mv (identical semantics)."""
    cmv = cb.mv
    imm_map: Dict[int, List[Tuple[int, int]]] = {}
    imm_starts: Dict[int, List[int]] = {}
    mut_map: Dict[int, List[Tuple[int, int]]] = {}
    mut_starts: Dict[int, List[int]] = {}
    carved_map: Dict[int, List[Tuple[int, int]]] = {}
    carved_starts: Dict[int, List[int]] = {}

    prot_sorted = sorted(image.protected)
    prot_starts = [a for a, _ in prot_sorted]

    for sect in image.sections:
        if sect.is_immutable:
            regs = image.immutable_regions(sect)
            imm_map[sect.rva] = regs
            imm_starts[sect.rva] = [a for a, _ in regs]
        if cmv.is_mutable_data_section(sect):
            regs = cmv.mutable_regions(image, sect)
            mut_map[sect.rva] = regs
            mut_starts[sect.rva] = [a for a, _ in regs]
            carved = cmv._carve_reloc_holes(image, regs)
            carved_map[sect.rva] = carved
            carved_starts[sect.rva] = [a for a, _ in carved]

    orig_mut_reg = cmv.mutable_regions
    orig_carve = cmv._carve_reloc_holes

    def cached_mut_reg(img, sect):
        if img is image and sect.rva in mut_map:
            return mut_map[sect.rva]
        return orig_mut_reg(img, sect)

    def cached_carve(img, slices):
        if img is image:
            for rva, regs in mut_map.items():
                if slices is regs or (len(slices) == len(regs) and slices == regs):
                    return carved_map[rva]
        return orig_carve(img, slices)

    cmv.mutable_regions = cached_mut_reg
    cmv._carve_reloc_holes = cached_carve

    return {
        "imm_map": imm_map,
        "imm_starts": imm_starts,
        "mut_map": mut_map,
        "mut_starts": mut_starts,
        "carved_map": carved_map,
        "carved_starts": carved_starts,
        "prot_sorted": prot_sorted,
        "prot_starts": prot_starts,
    }


class _BoundedCombinedAnalyzer(cb.CombinedAnalyzer):
    """Memory-bounded CombinedAnalyzer reusing cached read-only metadata."""

    def __init__(self, image, meta_cache: Dict[str, object]) -> None:
        super().__init__(image)
        self._mc = meta_cache
        self._fn_meta: Dict[int, Tuple[int, int, Dict[str, int]]] = {}

    def _data_problem(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
        sect = self.image.section_at(rva) if rva >= 0 else None
        if sect is None:
            return "unknown_data", f"0x{rva & ((1 << 64) - 1):x} is not inside a section"
        if sect.is_code:
            return "code_address", f"0x{rva:x} is in executable section {sect.name}"
        if sect.is_immutable:
            regs = self._mc["imm_map"][sect.rva]
            starts = self._mc["imm_starts"][sect.rva]
            if not mc._contains_range(regs, starts, rva, size):
                return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
            return None
        if cb.mv.is_mutable_data_section(sect):
            if mc._overlaps_any(self._mc["prot_sorted"], self._mc["prot_starts"], rva, size):
                return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
            if self.image.has_base_reloc(rva, rva + size):
                return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
            regs = self._mc["mut_map"][sect.rva]
            starts = self._mc["mut_starts"][sect.rva]
            if not mc._contains_range(regs, starts, rva, size):
                return "loader_data", f"0x{rva:x} crosses section end or loader-patched slot in {sect.name}"
            return None
        return "unsupported_section", f"0x{rva:x} is in unsupported section {sect.name} (flags=0x{sect.flags:08x})"

    def function(self, rva: int):
        fn = self.functions.get(rva)
        if fn is None:
            fn = super().function(rva)
            counts: Dict[str, int] = {}
            last_end = fn.rva
            for r, ins in fn.insns.items():
                counts[ins.mnemonic] = counts.get(ins.mnemonic, 0) + 1
                end_r = r + ins.size
                if end_r > last_end:
                    last_end = end_r
            self._fn_meta[rva] = (last_end, sum(counts.values()), counts)
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
        return fn

    def check_range(self, start: int, end: int):
        own: List = []
        fn = None
        callee_issues: List = []
        sect = self.image.section_at(start) if isinstance(start, int) and start >= 0 else None
        if sect is None or not isinstance(end, int) or end <= start or end > sect.end:
            own.append(cb.Issue("bad_range", start if isinstance(start, int) else 0, "not a range inside one section"))
        else:
            fn = self.function(start)
            own += fn.issues
            if not own:
                last_end, _cnt, _ops = self._fn_meta[start]
                rf = self.image.runtime_function(start)
                last = rf.end if rf else last_end
                if end < last:
                    own.append(cb.Issue("bad_range", start, f"range cuts the function, which ends at 0x{last:x}"))
                elif not self._is_padding(last, end):
                    own.append(cb.Issue("bad_range", last, "range continues past the function into other bytes"))
            try:
                callee_issues = [i for f in self.closure([start]) if f is not fn for i in f.issues]
            except cb.LiftError as exc:
                callee_issues = list(exc.issues)
        if fn is not None and start in self._fn_meta:
            _last_end, insn_cnt, counts = self._fn_meta[start]
        else:
            insn_cnt, counts = 0, {}
        return cb.RangeReport(
            start,
            end,
            not own and not callee_issues,
            not own,
            tuple(own),
            tuple(callee_issues),
            tuple(fn.targets) if fn else (),
            tuple(sorted(fn.data)) if fn else (),
            insn_cnt,
            dict(sorted(counts.items())),
        )


def _verify_parity(image, meta_cache: Dict[str, object], sample_ranges: Sequence[Tuple[int, int]]) -> Dict[str, object]:
    idxs = lc._deterministic_sample(len(sample_ranges), min(10, len(sample_ranges)))
    subset = [sample_ranges[i] for i in idxs]
    ref_an = cb.CombinedAnalyzer(image)
    bnd_an = _BoundedCombinedAnalyzer(image, meta_cache)
    mismatches = 0
    for a, b in subset:
        r = ref_an.check_range(a, b)
        x = bnd_an.check_range(a, b)
        if (
            r.compatible != x.compatible
            or r.self_compatible != x.self_compatible
            or r.issues != x.issues
            or r.callee_issues != x.callee_issues
            or r.callees != x.callees
            or r.data_refs != x.data_refs
            or r.instruction_count != x.instruction_count
        ):
            mismatches += 1
    del ref_an, bnd_an
    gc.collect()
    if mismatches:
        raise RuntimeError(f"_BoundedCombinedAnalyzer parity mismatch on {mismatches}/{len(subset)} ranges")
    return {"subset_size": len(subset), "mismatches": 0, "exact_match": True}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--max-compiles", type=int, default=600)
    ap.add_argument("--sample-compiles-if-over", type=int, default=400)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_combined.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    t_pe = time.monotonic()
    image = cb.PEImage(exe_path)
    pe_elapsed = round(time.monotonic() - t_pe, 3)

    t_mc = time.monotonic()
    cb_cache = _install_cb_readonly_cache(image)
    # Also install on standalone mutable_view instance used for exact prior-275 comparison
    mv_image = mc.PEImage(exe_path)
    mv_cache = mc._install_readonly_metadata_cache(mv_image)
    mc_elapsed = round(time.monotonic() - t_mc, 3)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    # Prior 275 mutable-view baseline sets (exact same 5,000 ranges)
    mv_an = mc._BoundedMutableAnalyzer(mv_image, mv_cache)
    prior_self_set: Set[int] = set()
    prior_full_set: Set[int] = set()
    sampled_bytes = sampled_insns = 0
    prior_self_bytes = prior_full_bytes = 0
    for a, b in sample_ranges:
        rep = mv_an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count
        if rep.self_compatible:
            prior_self_set.add(a)
            prior_self_bytes += sz
        if rep.compatible:
            prior_full_set.add(a)
            prior_full_bytes += sz
    del mv_an, mv_image, mv_cache
    gc.collect()

    # Parity check vs unmodified CombinedAnalyzer
    parity = _verify_parity(image, cb_cache, sample_ranges)

    # Full 5,000-range combined scan
    cb_an = _BoundedCombinedAnalyzer(image, cb_cache)
    cb_self_r = cb_self_b = cb_self_i = 0
    cb_full_r = cb_full_b = cb_full_i = 0
    cb_self_only_r = cb_self_only_b = 0

    ov_self = {k: {"ranges": 0, "bytes": 0} for k in ("both", "prior_only", "combined_only", "neither")}
    ov_full = {k: {"ranges": 0, "bytes": 0, "insns": 0} for k in ("both", "prior_only", "combined_only", "neither")}
    prior_only_full_codes: collections.Counter[str] = collections.Counter()
    prior_only_self_codes: collections.Counter[str] = collections.Counter()

    self_issue_any: collections.Counter[str] = collections.Counter()
    self_issue_first: collections.Counter[str] = collections.Counter()
    self_issue_inst: collections.Counter[str] = collections.Counter()
    callee_issue_self_ok: collections.Counter[str] = collections.Counter()
    self_issue_combos: collections.Counter[str] = collections.Counter()

    full_candidates: List[Tuple[int, int, int, bool]] = []  # (a, b, insns, was_in_prior_275)
    new_self_with_simd = 0
    new_full_with_simd = 0
    cb_self_with_simd = 0
    cb_full_with_simd = 0
    accepted_opcodes: collections.Counter[str] = collections.Counter()

    for a, b in sample_ranges:
        rep = cb_an.check_range(a, b)
        sz = b - a
        has_simd = any(m in cb.VECTOR_MNEMONICS for m in rep.opcode_counts)
        p_s = a in prior_self_set
        p_f = a in prior_full_set
        c_s = bool(rep.self_compatible)
        c_f = bool(rep.compatible)

        if c_s:
            cb_self_r += 1
            cb_self_b += sz
            cb_self_i += rep.instruction_count
            if has_simd:
                cb_self_with_simd += 1
            if not p_s and has_simd:
                new_self_with_simd += 1
        else:
            self_issue_first[rep.issues[0].code] += 1
            codes = sorted({iss.code for iss in rep.issues})
            for c in codes:
                self_issue_any[c] += 1
            for iss in rep.issues:
                self_issue_inst[iss.code] += 1
            self_issue_combos[" + ".join(codes)] += 1
            if p_s:
                for c in codes:
                    prior_only_self_codes[c] += 1

        if c_f:
            cb_full_r += 1
            cb_full_b += sz
            cb_full_i += rep.instruction_count
            if has_simd:
                cb_full_with_simd += 1
            if not p_f and has_simd:
                new_full_with_simd += 1
            for op, cnt in rep.opcode_counts.items():
                accepted_opcodes[op] += cnt
            full_candidates.append((a, b, rep.instruction_count, p_f))
        else:
            if p_f:
                for c in {iss.code for iss in (rep.issues or rep.callee_issues)}:
                    prior_only_full_codes[c] += 1
            if c_s:
                cb_self_only_r += 1
                cb_self_only_b += sz
                for c in {iss.code for iss in rep.callee_issues}:
                    callee_issue_self_ok[c] += 1

        sk = "both" if (p_s and c_s) else "prior_only" if p_s else "combined_only" if c_s else "neither"
        ov_self[sk]["ranges"] += 1
        ov_self[sk]["bytes"] += sz

        fk = "both" if (p_f and c_f) else "prior_only" if p_f else "combined_only" if c_f else "neither"
        ov_full[fk]["ranges"] += 1
        ov_full[fk]["bytes"] += sz
        ov_full[fk]["insns"] += rep.instruction_count

    cached_funcs = len(cb_an.functions)
    del cb_an
    gc.collect()

    # Compile-only check (all if <= max_compiles, otherwise deterministic subset)
    total_cands = len(full_candidates)
    is_subset = total_cands > args.max_compiles
    if is_subset:
        c_idxs = lc._deterministic_sample(total_cands, args.sample_compiles_if_over)
        compile_sel = [full_candidates[i] for i in c_idxs]
    else:
        compile_sel = list(full_candidates)
    full_candidates.clear()

    def _cgrp() -> Dict[str, object]:
        return {
            "attempted_ranges": 0,
            "attempted_bytes": 0,
            "attempted_instructions": 0,
            "lifted_ok": 0,
            "lift_failed": 0,
            "lift_failed_bytes": 0,
            "lift_fail_codes": collections.Counter(),
            "compiled_arm64_obj_ok": 0,
            "compiled_arm64_obj_ok_bytes": 0,
            "compiled_arm64_obj_ok_instructions": 0,
            "compiled_with_simd_ranges": 0,
            "arch_verified_arm64_mh_object": 0,
            "arch_mismatch": 0,
            "compile_failed": 0,
            "compile_fail_reasons": collections.Counter(),
            "zero_embedded_ok": 0,
            "zero_embedded_fail": 0,
            "sha_ok": 0,
            "within_budgets_ok": 0,
            "c_src_bytes": [],
        }

    cg_all = _cgrp()
    cg_prior = _cgrp()
    cg_new = _cgrp()

    cflags_compile = [*cb.CFLAGS, "-c"]
    with tempfile.TemporaryDirectory(prefix="linked_cb_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic, was_prior) in enumerate(compile_sel):
            sz = b - a
            targets = [cg_all, cg_prior if was_prior else cg_new]
            for g in targets:
                g["attempted_ranges"] += 1
                g["attempted_bytes"] += sz
                g["attempted_instructions"] += ic
            try:
                res = cb.translate(image, ranges=[(a, b)], prefix=f"cb_{i}_", header_name=f"cb_{i}.h")
            except cb.LiftError as exc:
                codes = sorted({iss.code for iss in exc.issues})
                for g in targets:
                    g["lift_failed"] += 1
                    g["lift_failed_bytes"] += sz
                    for c in codes:
                        g["lift_fail_codes"][c] += 1
                continue
            except RuntimeError:
                for g in targets:
                    g["lift_failed"] += 1
                    g["lift_failed_bytes"] += sz
                    g["lift_fail_codes"]["runtime_error_codegen"] += 1
                continue

            mf = res.manifest
            has_simd_m = int(mf.get("simd_instructions", 0)) > 0
            m_raw = int(mf.get("mutable_raw_bytes_total", -1))
            m_virt = int(mf.get("mutable_virtual_bytes_total", -1))
            for g in targets:
                g["lifted_ok"] += 1
                if mf.get("embedded_data_bytes") == 0:
                    g["zero_embedded_ok"] += 1
                else:
                    g["zero_embedded_fail"] += 1
                if mf.get("pe_sha256") == actual_sha:
                    g["sha_ok"] += 1
                if 0 <= m_raw <= cb.MAX_MUTABLE_BYTES and 0 <= m_virt <= cb.MAX_MUTABLE_VIRTUAL_BYTES:
                    g["within_budgets_ok"] += 1
                g["c_src_bytes"].append(len(res.c_source))

            c_path = td_path / f"cb_{i}.c"
            o_path = td_path / f"cb_{i}.o"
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
                for g in targets:
                    g["compile_failed"] += 1
                    g["compile_fail_reasons"]["clang_nonzero_exit"] += 1
            elif not o_path.exists():
                for g in targets:
                    g["compile_failed"] += 1
                    g["compile_fail_reasons"]["missing_object_file"] += 1
            elif not lc._is_arm64_macho_object(o_path):
                for g in targets:
                    g["arch_mismatch"] += 1
                    g["compile_fail_reasons"]["non_arm64_or_non_mh_object"] += 1
            else:
                for g in targets:
                    g["compiled_arm64_obj_ok"] += 1
                    g["compiled_arm64_obj_ok_bytes"] += sz
                    g["compiled_arm64_obj_ok_instructions"] += ic
                    g["arch_verified_arm64_mh_object"] += 1
                    if has_simd_m:
                        g["compiled_with_simd_ranges"] += 1
            try:
                o_path.unlink()
            except OSError:
                pass

    def _fin(g: Dict[str, object]) -> Dict[str, object]:
        cl = g["c_src_bytes"]
        return {
            "attempted_ranges": g["attempted_ranges"],
            "attempted_bytes": g["attempted_bytes"],
            "attempted_instructions": g["attempted_instructions"],
            "lifted_ok": g["lifted_ok"],
            "lift_failed": g["lift_failed"],
            "lift_failed_bytes": g["lift_failed_bytes"],
            "lift_fail_codes": dict(g["lift_fail_codes"].most_common()),
            "compiled_arm64_obj_ok": g["compiled_arm64_obj_ok"],
            "compiled_arm64_obj_ok_bytes": g["compiled_arm64_obj_ok_bytes"],
            "compiled_arm64_obj_ok_instructions": g["compiled_arm64_obj_ok_instructions"],
            "compiled_with_simd_ranges": g["compiled_with_simd_ranges"],
            "arch_verified_arm64_mh_object": g["arch_verified_arm64_mh_object"],
            "arch_mismatch": g["arch_mismatch"],
            "compile_failed": g["compile_failed"],
            "compile_fail_reasons": dict(g["compile_fail_reasons"].most_common()),
            "manifest_checks": {
                "zero_embedded_ok": g["zero_embedded_ok"],
                "zero_embedded_fail": g["zero_embedded_fail"],
                "pe_sha256_match_ok": g["sha_ok"],
                "within_both_budgets_ok": g["within_budgets_ok"],
            },
            "c_source_bytes_min_max": {"min": min(cl) if cl else 0, "max": max(cl) if cl else 0},
        }

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    simd_ops_top = {k: v for k, v in accepted_opcodes.most_common() if k in cb.VECTOR_MNEMONICS}

    report = {
        "schema_version": 1,
        "report_kind": "combined_translate_compatibility_5000",
        "combined_api_version": cb.API_VERSION,
        "compile_flags": cflags_compile,
        "vector_mnemonics_count": len(cb.VECTOR_MNEMONICS),
        "limits_unchanged": {
            "max_mutable_page_budget_bytes": cb.MAX_MUTABLE_BYTES,
            "max_mutable_virtual_bytes_cap": cb.MAX_MUTABLE_VIRTUAL_BYTES,
            "sparse_page_size_bytes": cb.SPARSE_PAGE_SIZE,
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
            "bounded_parity_vs_unmodified_combined": parity,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "prior_275_mutable_view_baseline": {
            "self_compatible_ranges": len(prior_self_set),
            "self_compatible_bytes": prior_self_bytes,
            "full_closure_ranges": len(prior_full_set),
            "full_closure_pct_of_sampled_ranges": _pct(len(prior_full_set), n_sampled),
            "full_closure_bytes": prior_full_bytes,
            "full_closure_pct_of_sampled_bytes": _pct(prior_full_bytes, sampled_bytes),
        },
        "combined_compatibility": {
            "self_compatible": {
                "ranges": cb_self_r,
                "ranges_pct": _pct(cb_self_r, n_sampled),
                "bytes": cb_self_b,
                "bytes_pct": _pct(cb_self_b, sampled_bytes),
                "instructions": cb_self_i,
                "instructions_pct": _pct(cb_self_i, sampled_insns),
                "with_simd_ranges": cb_self_with_simd,
                "new_over_prior_with_simd_ranges": new_self_with_simd,
            },
            "full_closure_compatible": {
                "ranges": cb_full_r,
                "ranges_pct": _pct(cb_full_r, n_sampled),
                "bytes": cb_full_b,
                "bytes_pct": _pct(cb_full_b, sampled_bytes),
                "instructions": cb_full_i,
                "instructions_pct": _pct(cb_full_i, sampled_insns),
                "with_simd_ranges": cb_full_with_simd,
                "new_over_prior_with_simd_ranges": new_full_with_simd,
            },
            "self_ok_but_callee_blocked": {
                "ranges": cb_self_only_r,
                "ranges_pct": _pct(cb_self_only_r, n_sampled),
                "bytes": cb_self_only_b,
            },
        },
        "overlap_vs_prior_275": {
            "self_vs_prior_2079": ov_self,
            "full_vs_prior_275": ov_full,
            "prior_self_only_refusal_codes": dict(prior_only_self_codes.most_common()),
            "prior_full_only_refusal_codes": dict(prior_only_full_codes.most_common()),
        },
        "compile_only_check": {
            "total_full_candidates": total_cands,
            "is_tested_subset": is_subset,
            "subset_note": (
                f"Tested deterministic subset of {len(compile_sel)}/{total_cands} full-closure candidates."
                if is_subset
                else f"All {len(compile_sel)} full-closure candidates tested individually."
            ),
            "all_tested": _fin(cg_all),
            "prior_275_subset": _fin(cg_prior),
            "new_in_combined_subset": _fin(cg_new),
            "compiled_pct_of_sampled_ranges": _pct(cg_all["compiled_arm64_obj_ok"], n_sampled) if not is_subset else None,
            "compiled_pct_of_sampled_bytes": _pct(cg_all["compiled_arm64_obj_ok_bytes"], sampled_bytes) if not is_subset else None,
        },
        "self_issue_summary": {
            "ranges_any_by_code": dict(self_issue_any.most_common()),
            "ranges_first_by_code": dict(self_issue_first.most_common()),
            "instances_by_code": dict(self_issue_inst.most_common()),
            "top_code_combos": dict(self_issue_combos.most_common(15)),
        },
        "callee_issue_self_ok_ranges_any_by_code": dict(callee_issue_self_ok.most_common()),
        "accepted_simd_opcodes_top": dict(list(simd_ops_top.items())[:25]),
        "artifacts_policy": {
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_diagnostics": False,
        },
        "limitations": [
            "Static compatibility and compile-only arm64 -c verification with Mach-O MH_OBJECT checks do NOT verify runtime correctness, linking, or Win64 OS/API behavior.",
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
        f"Wrote {args.output} ({len(text)} bytes); "
        f"cb_self={cb_self_r} ({_pct(cb_self_r, n_sampled)}%, +{ov_self['combined_only']['ranges']}), "
        f"cb_full={cb_full_r} ({_pct(cb_full_r, n_sampled)}%, +{ov_full['combined_only']['ranges']}, -{ov_full['prior_only']['ranges']}), "
        f"compile={cg_all['compiled_arm64_obj_ok']}/{cg_all['attempted_ranges']} (subset={is_subset}), "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
