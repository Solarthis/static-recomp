#!/usr/bin/env python3
"""Measure static-recomp/bitops/bitops.py on the identical 5,000-range FDS sample.

Preserves all earlier reports and writes a separate aggregate-only report
(`aggregate_report_bitops.json`). Compares self and full-closure acceptance,
overlap, losses, bytes, and remaining integer blockers against `combined`
(`458` static / `455` compiled), and compiles ALL full-closure candidates
individually (if <= 750) with strict `clang *bo.CFLAGS -c` + Mach-O ARM64
MH_OBJECT header verification.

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
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
BITOPS_DIR = RECOMP_DIR / "bitops"
COMBINED_DIR = RECOMP_DIR / "combined"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(BITOPS_DIR))
sys.path.insert(0, str(COMBINED_DIR))

import bitops as bo  # noqa: E402
import check_combined_coverage as cc  # noqa: E402
import check_linked_coverage as lc  # noqa: E402
import check_mutable_coverage as mc  # noqa: E402
import combine as cb_orig  # noqa: E402
import plan_blockers as pb  # noqa: E402


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _install_cache_on_cbmod(cb_mod, image) -> Dict[str, object]:
    cmv = cb_mod.mv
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


def _make_bounded_analyzer_cls(cb_mod):
    class _Bounded(cb_mod.CombinedAnalyzer):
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
                if not mc._contains_range(self._mc["imm_map"][sect.rva], self._mc["imm_starts"][sect.rva], rva, size):
                    return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
                return None
            if cb_mod.mv.is_mutable_data_section(sect):
                if mc._overlaps_any(self._mc["prot_sorted"], self._mc["prot_starts"], rva, size):
                    return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
                if self.image.has_base_reloc(rva, rva + size):
                    return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
                if not mc._contains_range(self._mc["mut_map"][sect.rva], self._mc["mut_starts"][sect.rva], rva, size):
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
                own.append(cb_mod.Issue("bad_range", start if isinstance(start, int) else 0, "not a range inside one section"))
            else:
                fn = self.function(start)
                own += fn.issues
                if not own:
                    last_end, _cnt, _ops = self._fn_meta[start]
                    rf = self.image.runtime_function(start)
                    last = rf.end if rf else last_end
                    if end < last:
                        own.append(cb_mod.Issue("bad_range", start, f"range cuts the function, which ends at 0x{last:x}"))
                    elif not self._is_padding(last, end):
                        own.append(cb_mod.Issue("bad_range", last, "range continues past the function into other bytes"))
                try:
                    callee_issues = [i for f in self.closure([start]) if f is not fn for i in f.issues]
                except cb_mod.LiftError as exc:
                    callee_issues = list(exc.issues)
            if fn is not None and start in self._fn_meta:
                _last_end, insn_cnt, counts = self._fn_meta[start]
            else:
                insn_cnt, counts = 0, {}
            return cb_mod.RangeReport(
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

    return _Bounded


def _verify_parity(cb_mod, bnd_cls, image, cache, sample_ranges: Sequence[Tuple[int, int]]) -> Dict[str, object]:
    idxs = lc._deterministic_sample(len(sample_ranges), min(10, len(sample_ranges)))
    subset = [sample_ranges[i] for i in idxs]
    ref_an = cb_mod.CombinedAnalyzer(image)
    bnd_an = bnd_cls(image, cache)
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
        raise RuntimeError(f"bounded bitops analyzer parity mismatch on {mismatches}/{len(subset)} ranges")
    return {"subset_size": len(subset), "mismatches": 0, "exact_match": True}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--max-compiles", type=int, default=750)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_bitops.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    prior_cb_rep = json.loads((HERE / "aggregate_report_combined.json").read_text(encoding="utf-8"))
    prior_compiled_r = int(prior_cb_rep["compile_only_check"]["all_tested"]["compiled_arm64_obj_ok"])
    prior_compiled_b = int(prior_cb_rep["compile_only_check"]["all_tested"]["compiled_arm64_obj_ok_bytes"])

    t_pe = time.monotonic()
    bo_img = bo.PEImage(exe_path)
    cb_img = cb_orig.PEImage(exe_path)
    pe_elapsed = round(time.monotonic() - t_pe, 3)

    bo_cache = _install_cache_on_cbmod(bo.cb, bo_img)
    cb_cache = _install_cache_on_cbmod(cb_orig, cb_img)

    all_rfs = sorted(((rf.begin, rf.end) for rf in bo_img.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    # Prior combined baseline sets (exact same 5,000 ranges)
    cb_an = cc._BoundedCombinedAnalyzer(cb_img, cb_cache)
    prior_self_set: Set[int] = set()
    prior_full_set: Set[int] = set()
    sampled_bytes = sampled_insns = 0
    prior_self_b = prior_full_b = 0
    for a, b in sample_ranges:
        rep = cb_an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count
        if rep.self_compatible:
            prior_self_set.add(a)
            prior_self_b += sz
        if rep.compatible:
            prior_full_set.add(a)
            prior_full_b += sz
    del cb_an, cb_img, cb_cache
    gc.collect()

    # Parity check vs unmodified bitops analyzer
    bo_bnd_cls = _make_bounded_analyzer_cls(bo.cb)
    parity = _verify_parity(bo.cb, bo_bnd_cls, bo_img, bo_cache, sample_ranges)

    # Full 5,000-range bitops scan
    bo_an = bo_bnd_cls(bo_img, bo_cache)
    bo_self_r = bo_self_b = bo_self_i = 0
    bo_full_r = bo_full_b = bo_full_i = 0
    bo_self_only_r = bo_self_only_b = 0

    ov_self = {k: {"ranges": 0, "bytes": 0} for k in ("both", "prior_only", "bitops_only", "neither")}
    ov_full = {k: {"ranges": 0, "bytes": 0, "insns": 0} for k in ("both", "prior_only", "bitops_only", "neither")}
    prior_self_only_codes: collections.Counter[str] = collections.Counter()
    prior_full_only_codes: collections.Counter[str] = collections.Counter()

    self_issue_any: collections.Counter[str] = collections.Counter()
    self_unsup_fam_self_inst: collections.Counter[str] = collections.Counter()
    self_unsup_fam_self_ranges: collections.Counter[str] = collections.Counter()
    remaining_bitmanip_mnems: collections.Counter[str] = collections.Counter()
    remaining_int_other_mnems: collections.Counter[str] = collections.Counter()
    callee_issue_self_ok: collections.Counter[str] = collections.Counter()

    full_candidates: List[Tuple[int, int, int, bool]] = []  # (a, b, insns, was_in_prior_458)
    bitop_opcodes_self: collections.Counter[str] = collections.Counter()

    for a, b in sample_ranges:
        rep = bo_an.check_range(a, b)
        sz = b - a
        p_s = a in prior_self_set
        p_f = a in prior_full_set
        b_s = bool(rep.self_compatible)
        b_f = bool(rep.compatible)

        if b_s:
            bo_self_r += 1
            bo_self_b += sz
            bo_self_i += rep.instruction_count
            for op, cnt in rep.opcode_counts.items():
                if op in bo.BITOP_MNEMONICS:
                    bitop_opcodes_self[op] += cnt
        else:
            codes = sorted({iss.code for iss in rep.issues})
            for c in codes:
                self_issue_any[c] += 1
            if p_s:
                for c in codes:
                    prior_self_only_codes[c] += 1
            fams_seen = set()
            for iss in rep.issues:
                if iss.code == "unsupported":
                    fam, mnem = pb._classify_unsupported(iss.detail)
                    self_unsup_fam_self_inst[fam] += 1
                    fams_seen.add(fam)
                    if fam == "unsup_bmi_bitmanip":
                        remaining_bitmanip_mnems[mnem] += 1
                    elif fam in ("unsup_lock_atomic", "unsup_atomic_no_lock", "unsup_double_shift", "unsup_other_gpr_misc", "unsup_rep_string"):
                        remaining_int_other_mnems[mnem] += 1
            for f in fams_seen:
                self_unsup_fam_self_ranges[f] += 1

        if b_f:
            bo_full_r += 1
            bo_full_b += sz
            bo_full_i += rep.instruction_count
            full_candidates.append((a, b, rep.instruction_count, p_f))
        else:
            if p_f:
                for c in {iss.code for iss in (rep.issues or rep.callee_issues)}:
                    prior_full_only_codes[c] += 1
            if b_s:
                bo_self_only_r += 1
                bo_self_only_b += sz
                for c in {iss.code for iss in rep.callee_issues}:
                    callee_issue_self_ok[c] += 1

        sk = "both" if (p_s and b_s) else "prior_only" if p_s else "bitops_only" if b_s else "neither"
        ov_self[sk]["ranges"] += 1
        ov_self[sk]["bytes"] += sz

        fk = "both" if (p_f and b_f) else "prior_only" if p_f else "bitops_only" if b_f else "neither"
        ov_full[fk]["ranges"] += 1
        ov_full[fk]["bytes"] += sz
        ov_full[fk]["insns"] += rep.instruction_count

    cached_funcs = len(bo_an.functions)
    del bo_an
    gc.collect()

    # Compile-only check (ALL full_candidates if <= max_compiles)
    total_cands = len(full_candidates)
    is_subset = total_cands > args.max_compiles
    if is_subset:
        c_idxs = lc._deterministic_sample(total_cands, args.max_compiles)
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
            "compiled_with_bitops_ranges": 0,
            "compiled_with_simd_ranges": 0,
            "arch_verified_arm64_mh_object": 0,
            "arch_mismatch": 0,
            "compile_failed": 0,
            "compile_fail_reasons": collections.Counter(),
            "zero_embedded_ok": 0,
            "zero_embedded_fail": 0,
            "sha_ok": 0,
            "within_budgets_ok": 0,
        }

    cg_all = _cgrp()
    cg_prior = _cgrp()
    cg_new = _cgrp()
    bitop_opcodes_compiled_closure: collections.Counter[str] = collections.Counter()

    cflags_compile = [*bo.CFLAGS, "-c"]
    with tempfile.TemporaryDirectory(prefix="linked_bo_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic, was_prior) in enumerate(compile_sel):
            sz = b - a
            targets = [cg_all, cg_prior if was_prior else cg_new]
            for g in targets:
                g["attempted_ranges"] += 1
                g["attempted_bytes"] += sz
                g["attempted_instructions"] += ic
            try:
                res = bo.translate(bo_img, ranges=[(a, b)], prefix=f"bo_{i}_", header_name=f"bo_{i}.h")
            except bo.LiftError as exc:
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
            has_bo = int(mf.get("bitop_instructions", 0)) > 0
            has_simd = int(mf.get("simd_instructions", 0)) > 0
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
                if 0 <= m_raw <= bo.cb.MAX_MUTABLE_BYTES and 0 <= m_virt <= bo.cb.MAX_MUTABLE_VIRTUAL_BYTES:
                    g["within_budgets_ok"] += 1

            c_path = td_path / f"bo_{i}.c"
            o_path = td_path / f"bo_{i}.o"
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
                    if has_bo:
                        g["compiled_with_bitops_ranges"] += 1
                    if has_simd:
                        g["compiled_with_simd_ranges"] += 1
                for op, cnt in mf.get("opcode_counts", {}).items():
                    if op in bo.BITOP_MNEMONICS:
                        bitop_opcodes_compiled_closure[op] += cnt
            try:
                o_path.unlink()
            except OSError:
                pass

    def _fin(g: Dict[str, object]) -> Dict[str, object]:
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
            "compiled_with_bitops_ranges": g["compiled_with_bitops_ranges"],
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
        }

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "bitops_coverage_vs_combined_5000",
        "bitops_api_version": bo.API_VERSION,
        "bitop_mnemonics_added": sorted(bo.BITOP_MNEMONICS),
        "compile_flags": cflags_compile,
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
            "bounded_parity_vs_unmodified_bitops": parity,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "prior_combined_baseline": {
            "self_compatible_ranges": len(prior_self_set),
            "self_compatible_bytes": prior_self_b,
            "full_closure_static_ranges": len(prior_full_set),
            "full_closure_static_bytes": prior_full_b,
            "prior_compiled_ranges_ref": prior_compiled_r,
            "prior_compiled_bytes_ref": prior_compiled_b,
        },
        "bitops_compatibility": {
            "self_compatible": {
                "ranges": bo_self_r,
                "ranges_pct": _pct(bo_self_r, n_sampled),
                "bytes": bo_self_b,
                "bytes_pct": _pct(bo_self_b, sampled_bytes),
                "instructions": bo_self_i,
            },
            "full_closure_compatible": {
                "ranges": bo_full_r,
                "ranges_pct": _pct(bo_full_r, n_sampled),
                "bytes": bo_full_b,
                "bytes_pct": _pct(bo_full_b, sampled_bytes),
                "instructions": bo_full_i,
            },
            "self_ok_but_callee_blocked": {
                "ranges": bo_self_only_r,
                "bytes": bo_self_only_b,
            },
        },
        "overlap_and_delta_vs_combined": {
            "self_overlap": ov_self,
            "full_overlap": ov_full,
            "prior_self_only_refusal_codes": dict(prior_self_only_codes.most_common()),
            "prior_full_only_refusal_codes": dict(prior_full_only_codes.most_common()),
            "incremental_compiled_ranges_vs_455": cg_all["compiled_arm64_obj_ok"] - prior_compiled_r if not is_subset else None,
            "incremental_compiled_bytes_vs_53149": cg_all["compiled_arm64_obj_ok_bytes"] - prior_compiled_b if not is_subset else None,
        },
        "compile_only_check": {
            "total_full_candidates": total_cands,
            "is_tested_subset": is_subset,
            "subset_note": (
                f"Tested deterministic subset of {len(compile_sel)}/{total_cands}."
                if is_subset
                else f"All {len(compile_sel)} full-closure candidates recompiled individually (0 carried forward)."
            ),
            "all_tested": _fin(cg_all),
            "prior_458_subset": _fin(cg_prior),
            "new_in_bitops_subset": _fin(cg_new),
            "compiled_pct_of_sampled_ranges": _pct(cg_all["compiled_arm64_obj_ok"], n_sampled) if not is_subset else None,
            "compiled_pct_of_sampled_bytes": _pct(cg_all["compiled_arm64_obj_ok_bytes"], sampled_bytes) if not is_subset else None,
        },
        "bitop_opcode_usage": {
            "self_accepted": dict(bitop_opcodes_self.most_common()),
            "compiled_closure_total": dict(bitop_opcodes_compiled_closure.most_common()),
        },
        "remaining_blockers": {
            "self_issue_ranges_any_by_code": dict(self_issue_any.most_common()),
            "self_unsupported_family_instances": dict(self_unsup_fam_self_inst.most_common()),
            "self_unsupported_family_ranges_any": dict(self_unsup_fam_self_ranges.most_common()),
            "remaining_bitmanip_self_mnemonics": dict(remaining_bitmanip_mnems.most_common(15)),
            "remaining_other_int_self_mnemonics": dict(remaining_int_other_mnems.most_common(20)),
            "callee_issue_self_ok_ranges_any_by_code": dict(callee_issue_self_ok.most_common()),
        },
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
        f"bo_self={bo_self_r} (+{ov_self['bitops_only']['ranges']}, -{ov_self['prior_only']['ranges']}), "
        f"bo_full={bo_full_r} (+{ov_full['bitops_only']['ranges']}, -{ov_full['prior_only']['ranges']}), "
        f"compile={cg_all['compiled_arm64_obj_ok']}/{cg_all['attempted_ranges']} (subset={is_subset}, "
        f"delta_vs_455=+{cg_all['compiled_arm64_obj_ok'] - prior_compiled_r}), "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
