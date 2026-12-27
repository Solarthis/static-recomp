#!/usr/bin/env python3
"""Measure static-recomp/mutable-view/ impact on the identical 5,000-range sample.

Compares `MutableAnalyzer` + `lift_mutable_view()` against the prior `linked`
+ `region-view` baseline (117 full-closure compiled candidates), writing a
separate aggregate report (`aggregate_report_mutable_view.json`) and preserving
all earlier reports untouched.

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never executes, links, or modifies the game executable or launcher.
- Never modifies static-recomp/mutable-view/, linked/, or any sibling folder.
- Caches read-only section/reloc metadata in-process only without altering
  protection rules or limits (`MAX_MUTABLE_BYTES = 16 MiB`).
- Compiles at most 200 NEW full-closure candidates (temp-only `clang -arch
  arm64 -O2 -std=c11 -c`), verifies Mach-O ARM64 MH_OBJECT header and zero
  embedded payload, and deletes temp files immediately.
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
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
LINKED_DIR = RECOMP_DIR / "linked"
MUTABLE_DIR = RECOMP_DIR / "mutable-view"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(LINKED_DIR))
sys.path.insert(0, str(MUTABLE_DIR))

import check_linked_coverage as lc  # noqa: E402
from lift_linked import Issue, LinkedLiftError, PEImage, RangeReport  # noqa: E402
import mutable_view as mv  # noqa: E402


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _contains_range(slices: Sequence[Tuple[int, int]], starts: Sequence[int], rva: int, size: int) -> bool:
    idx = bisect.bisect_right(starts, rva) - 1
    if idx < 0:
        return False
    a, b = slices[idx]
    return a <= rva and rva + size <= b


def _overlaps_any(ranges: Sequence[Tuple[int, int]], starts: Sequence[int], rva: int, size: int) -> bool:
    end = rva + size
    idx = bisect.bisect_right(starts, rva) - 1
    if idx >= 0 and ranges[idx][1] > rva:
        return True
    nxt = idx + 1
    return nxt < len(ranges) and ranges[nxt][0] < end


def _install_readonly_metadata_cache(image: PEImage) -> Dict[str, object]:
    """Build read-only cached region/reloc tables (100% identical semantics)."""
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
        if mv.is_mutable_data_section(sect):
            regs = mv.mutable_regions(image, sect)
            mut_map[sect.rva] = regs
            mut_starts[sect.rva] = [a for a, _ in regs]
            carved = mv._carve_reloc_holes(image, regs)
            carved_map[sect.rva] = carved
            carved_starts[sect.rva] = [a for a, _ in carved]

    # Patch process-local helper only so repeated lift_mutable_view() calls reuse cached slices.
    orig_mutable_regions = mv.mutable_regions
    orig_carve = mv._carve_reloc_holes

    def cached_mutable_regions(img: PEImage, sect):
        if img is image and sect.rva in mut_map:
            return mut_map[sect.rva]
        return orig_mutable_regions(img, sect)

    def cached_carve(img: PEImage, slices: Sequence[Tuple[int, int]]):
        if img is image:
            for rva, regs in mut_map.items():
                if slices is regs or (len(slices) == len(regs) and slices == regs):
                    return carved_map[rva]
        return orig_carve(img, slices)

    mv.mutable_regions = cached_mutable_regions
    mv._carve_reloc_holes = cached_carve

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


class _BoundedMutableAnalyzer(mv.MutableAnalyzer):
    """Memory-bounded MutableAnalyzer reusing cached read-only metadata."""

    def __init__(self, image: PEImage, meta_cache: Dict[str, object]) -> None:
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
            if not _contains_range(regs, starts, rva, size):
                return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
            return None
        if mv.is_mutable_data_section(sect):
            if _overlaps_any(self._mc["prot_sorted"], self._mc["prot_starts"], rva, size):
                return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
            if self.image.has_base_reloc(rva, rva + size):
                return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
            regs = self._mc["mut_map"][sect.rva]
            starts = self._mc["mut_starts"][sect.rva]
            if not _contains_range(regs, starts, rva, size):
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

    def check_range(self, start: int, end: int) -> RangeReport:
        own: List[Issue] = []
        fn = None
        callee_issues: List[Issue] = []
        sect = self.image.section_at(start) if isinstance(start, int) and start >= 0 else None
        if sect is None or not isinstance(end, int) or end <= start or end > sect.end:
            own.append(Issue("bad_range", start if isinstance(start, int) else 0, "not a range inside one section"))
        else:
            fn = self.function(start)
            own += fn.issues
            if not own:
                last_end, _cnt, _ops = self._fn_meta[start]
                rf = self.image.runtime_function(start)
                last = rf.end if rf else last_end
                if end < last:
                    own.append(Issue("bad_range", start, f"range cuts the function, which ends at 0x{last:x}"))
                elif not self._is_padding(last, end):
                    own.append(Issue("bad_range", last, "range continues past the function into other bytes"))
            try:
                callee_issues = [i for f in self.closure([start]) if f is not fn for i in f.issues]
            except LinkedLiftError as exc:
                callee_issues = list(exc.issues)
        if fn is not None and start in self._fn_meta:
            _last_end, insn_cnt, counts = self._fn_meta[start]
        else:
            insn_cnt, counts = 0, {}
        return RangeReport(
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

    def closure_mutable_bytes(self, root_rva: int) -> Tuple[int, int, bool, bool]:
        """Return (mut_total_bytes, mut_slice_count, touches_backed_data, touches_bss_tail)
        using cached carved slices — exact match to lift_mutable_view()'s mutable_limit check."""
        seen_fn: Set[int] = set()
        todo = [root_rva]
        refs: Set[int] = set()
        while todo:
            rva = todo.pop()
            if rva in seen_fn:
                continue
            seen_fn.add(rva)
            fn = self.functions.get(rva)
            if fn is None:
                continue
            refs |= fn.data
            todo.extend(t for t in fn.targets if t not in seen_fn)
        matched_slices: Set[Tuple[int, int, int]] = set()  # (sect_rva, slice_a, slice_b)
        touches_backed = False
        touches_bss = False
        for d in refs:
            sect = self.image.section_at(d)
            if sect is None or not mv.is_mutable_data_section(sect):
                continue
            rel = d - sect.rva
            if rel < sect.raw_size:
                touches_backed = True
            else:
                touches_bss = True
            carved = self._mc["carved_map"][sect.rva]
            starts = self._mc["carved_starts"][sect.rva]
            idx = bisect.bisect_right(starts, d) - 1
            if idx >= 0:
                a, b = carved[idx]
                if a <= d < b:
                    matched_slices.add((sect.rva, a, b))
        total = sum(b - a for _sr, a, b in matched_slices)
        return total, len(matched_slices), touches_backed, touches_bss


def _verify_mutable_parity(image: PEImage, meta_cache: Dict[str, object], sample_ranges: Sequence[Tuple[int, int]]) -> Dict[str, object]:
    """Assert exact agreement vs unmodified MutableAnalyzer on a 10-range subset."""
    idxs = lc._deterministic_sample(len(sample_ranges), min(10, len(sample_ranges)))
    subset = [sample_ranges[i] for i in idxs]
    ref_an = mv.MutableAnalyzer(image)
    bnd_an = _BoundedMutableAnalyzer(image, meta_cache)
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
        raise RuntimeError(f"_BoundedMutableAnalyzer parity mismatch on {mismatches}/{len(subset)} ranges")
    return {"subset_size": len(subset), "mismatches": 0, "exact_match": True}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--max-new-compiles", type=int, default=200)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_mutable_view.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = lc._read_expected_identity()
    actual_sha = lc._verify_sha256(exe_path, expected_sha)

    t_pe = time.monotonic()
    image = PEImage(exe_path)
    pe_elapsed = round(time.monotonic() - t_pe, 3)

    t_mc = time.monotonic()
    meta_cache = _install_readonly_metadata_cache(image)
    mc_elapsed = round(time.monotonic() - t_mc, 3)

    # Summarize carved mutable section topology (counts/sizes only, zero RVAs!)
    carved_stats = []
    for sect in image.sections:
        if mv.is_mutable_data_section(sect):
            c_slices = meta_cache["carved_map"][sect.rva]
            sizes = [b - a for a, b in c_slices]
            carved_stats.append({
                "section_name": sect.name,
                "virtual_bytes": sect.vsize,
                "raw_backed_bytes": sect.raw_size,
                "unbacked_bss_bytes": sect.vsize - sect.raw_size,
                "carved_slice_count": len(c_slices),
                "slices_over_16mib_cap": sum(1 for s in sizes if s > mv.MAX_MUTABLE_BYTES),
                "max_slice_bytes": max(sizes) if sizes else 0,
                "slices_under_64kib": sum(1 for s in sizes if s <= 65536),
            })

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    # Step 1: baseline linked analyzer (same 117 full-closure expected)
    base_an = lc._BoundedAnalyzer(image)
    base_self_set: Set[int] = set()
    base_full_set: Set[int] = set()
    sampled_bytes = sampled_insns = 0
    base_self_bytes = base_full_bytes = 0
    for a, b in sample_ranges:
        rep = base_an.check_range(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count
        if rep.self_compatible:
            base_self_set.add(a)
            base_self_bytes += sz
        if rep.compatible:
            base_full_set.add(a)
            base_full_bytes += sz
    del base_an
    gc.collect()

    # Step 2: parity check vs unmodified MutableAnalyzer (10 deterministic ranges)
    parity = _verify_mutable_parity(image, meta_cache, sample_ranges)

    # Step 3: full 5,000-range scan with _BoundedMutableAnalyzer
    mut_an = _BoundedMutableAnalyzer(image, meta_cache)
    mut_self_set: Set[int] = set()
    mut_full_set: Set[int] = set()
    mut_self_bytes = mut_self_insns = 0
    mut_full_bytes = mut_full_insns = 0
    mut_self_only_r = mut_self_only_b = 0

    new_self_candidates: List[Tuple[int, int, int]] = []
    new_full_candidates: List[Tuple[int, int, int]] = []
    lost_full_candidates: List[Tuple[int, int]] = []

    self_issue_any: collections.Counter[str] = collections.Counter()
    self_issue_first: collections.Counter[str] = collections.Counter()
    self_issue_inst: collections.Counter[str] = collections.Counter()
    callee_issue_self_ok: collections.Counter[str] = collections.Counter()

    # Exact mutable_limit pre-classification across ALL full_ok candidates (zero sampling error!)
    exact_new_mut_limit_r = exact_new_mut_limit_b = exact_new_mut_limit_i = 0
    exact_new_within_cap_r = exact_new_within_cap_b = exact_new_within_cap_i = 0
    exact_new_backed_only = exact_new_bss_only = exact_new_both = exact_new_no_mut_ref = 0
    exact_new_mut_limit_bss = exact_new_mut_limit_backed_only = 0

    for a, b in sample_ranges:
        rep = mut_an.check_range(a, b)
        sz = b - a
        if rep.self_compatible:
            mut_self_set.add(a)
            mut_self_bytes += sz
            mut_self_insns += rep.instruction_count
            if a not in base_self_set:
                new_self_candidates.append((a, b, rep.instruction_count))
        else:
            self_issue_first[rep.issues[0].code] += 1
            for c in {iss.code for iss in rep.issues}:
                self_issue_any[c] += 1
            for iss in rep.issues:
                self_issue_inst[iss.code] += 1

        if rep.compatible:
            mut_full_set.add(a)
            mut_full_bytes += sz
            mut_full_insns += rep.instruction_count
            if a not in base_full_set:
                new_full_candidates.append((a, b, rep.instruction_count))
                mtot, _msc, tb, tbss = mut_an.closure_mutable_bytes(a)
                if tb and tbss:
                    exact_new_both += 1
                elif tb:
                    exact_new_backed_only += 1
                elif tbss:
                    exact_new_bss_only += 1
                else:
                    exact_new_no_mut_ref += 1
                if mtot > mv.MAX_MUTABLE_BYTES:
                    exact_new_mut_limit_r += 1
                    exact_new_mut_limit_b += sz
                    exact_new_mut_limit_i += rep.instruction_count
                    if tbss:
                        exact_new_mut_limit_bss += 1
                    else:
                        exact_new_mut_limit_backed_only += 1
                else:
                    exact_new_within_cap_r += 1
                    exact_new_within_cap_b += sz
                    exact_new_within_cap_i += rep.instruction_count
        else:
            if a in base_full_set:
                lost_full_candidates.append((a, b))
            if rep.self_compatible:
                mut_self_only_r += 1
                mut_self_only_b += sz
                for c in {iss.code for iss in rep.callee_issues}:
                    callee_issue_self_ok[c] += 1

    cached_funcs = len(mut_an.functions)
    del mut_an
    gc.collect()

    # Step 4: Compile check up to args.max_new_compiles (200) NEW full-closure candidates
    n_new_full = len(new_full_candidates)
    new_full_bytes = sum(b - a for a, b, _ic in new_full_candidates)
    new_full_insns = sum(ic for _a, _b, ic in new_full_candidates)
    is_sampled_compile = n_new_full > args.max_new_compiles
    if is_sampled_compile:
        c_idxs = lc._deterministic_sample(n_new_full, args.max_new_compiles)
        compile_sel = [new_full_candidates[i] for i in c_idxs]
    else:
        compile_sel = list(new_full_candidates)

    c_attempted = len(compile_sel)
    c_attempted_b = sum(b - a for a, b, _ic in compile_sel)
    c_attempted_i = sum(ic for _a, _b, ic in compile_sel)
    c_lifted = c_lift_fail = c_lift_fail_b = c_lift_fail_i = 0
    c_lift_fail_codes: collections.Counter[str] = collections.Counter()
    c_lift_fail_bytes_by_code: collections.Counter[str] = collections.Counter()
    c_ok = c_ok_b = c_ok_i = 0
    c_arch_ok = c_arch_mismatch = c_compile_fail = 0
    c_compile_fail_reasons: collections.Counter[str] = collections.Counter()
    c_zero_embed_ok = c_zero_embed_fail = 0
    c_sha_ok = c_no_ro_array_ok = 0
    mut_vbytes_list: List[int] = []
    mut_slices_list: List[int] = []
    c_ok_size_buckets: collections.Counter[str] = collections.Counter()

    with tempfile.TemporaryDirectory(prefix="linked_mv_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic) in enumerate(compile_sel):
            sz = b - a
            try:
                res = mv.lift_mutable_view(image, ranges=[(a, b)], prefix=f"mv_{i}_", header_name=f"mv_{i}.h")
                c_lifted += 1
            except LinkedLiftError as exc:
                c_lift_fail += 1
                c_lift_fail_b += sz
                c_lift_fail_i += ic
                for code in sorted({iss.code for iss in exc.issues}):
                    c_lift_fail_codes[code] += 1
                    c_lift_fail_bytes_by_code[code] += sz
                continue

            mf = res.manifest
            if mf.get("embedded_data_bytes") == 0:
                c_zero_embed_ok += 1
            else:
                c_zero_embed_fail += 1
            if mf.get("pe_sha256") == actual_sha:
                c_sha_ok += 1
            if "static const _Alignas(16) uint8_t x64_ro_" not in res.c_source:
                c_no_ro_array_ok += 1
            mut_vbytes_list.append(int(mf.get("mutable_virtual_bytes_total", 0)))
            mut_slices_list.append(len(mf.get("mutable_slices", [])))

            c_path = td_path / f"mv_{i}.c"
            o_path = td_path / f"mv_{i}.o"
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
                c_compile_fail += 1
                c_compile_fail_reasons["clang_nonzero_exit"] += 1
            elif not o_path.exists():
                c_compile_fail += 1
                c_compile_fail_reasons["missing_object_file"] += 1
            elif not lc._is_arm64_macho_object(o_path):
                c_arch_mismatch += 1
                c_compile_fail_reasons["non_arm64_or_non_mh_object"] += 1
            else:
                c_ok += 1
                c_ok_b += sz
                c_ok_i += ic
                c_arch_ok += 1
                c_ok_size_buckets[lc._bucket(sz)] += 1
            try:
                o_path.unlink()
            except OSError:
                pass

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    # Note: prior combined baseline was 117 ranges / 8,649 B (linked + region-view)
    base_full_r = len(base_full_set)
    # If all new candidates were compiled directly, total is exact; otherwise clearly flag estimate!
    if not is_sampled_compile:
        total_comp_exact_r = base_full_r + c_ok
        total_comp_exact_b = base_full_bytes + c_ok_b
        est_note = "Exact: all new full-closure candidates were individually compiled."
    else:
        total_comp_exact_r = None
        total_comp_exact_b = None
        est_note = (
            f"Sampled: {c_attempted} of {n_new_full} new full-closure candidates were compiled "
            f"(exact mutable_limit count was computed across all {n_new_full} new candidates without sampling)."
        )

    report = {
        "schema_version": 1,
        "report_kind": "mutable_view_incremental_over_linked_region_view",
        "mutable_api_version": mv.MUTABLE_API_VERSION,
        "max_mutable_bytes_cap": mv.MAX_MUTABLE_BYTES,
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
            "bounded_parity_vs_unmodified_mutable_analyzer": parity,
        },
        "mutable_section_carved_topology": carved_stats,
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "baseline_linked_plus_region_view": {
            "self_compatible_ranges": len(base_self_set),
            "self_compatible_bytes": base_self_bytes,
            "full_closure_ranges": base_full_r,
            "full_closure_pct_of_sampled_ranges": _pct(base_full_r, n_sampled),
            "full_closure_bytes": base_full_bytes,
            "full_closure_pct_of_sampled_bytes": _pct(base_full_bytes, sampled_bytes),
        },
        "mutable_analyzer_compatibility": {
            "self_compatible": {
                "ranges": len(mut_self_set),
                "ranges_pct": _pct(len(mut_self_set), n_sampled),
                "bytes": mut_self_bytes,
                "bytes_pct": _pct(mut_self_bytes, sampled_bytes),
                "instructions": mut_self_insns,
                "incremental_over_baseline_ranges": len(new_self_candidates),
                "incremental_over_baseline_bytes": sum(b - a for a, b, _ic in new_self_candidates),
            },
            "full_closure_compatible": {
                "ranges": len(mut_full_set),
                "ranges_pct": _pct(len(mut_full_set), n_sampled),
                "bytes": mut_full_bytes,
                "bytes_pct": _pct(mut_full_bytes, sampled_bytes),
                "instructions": mut_full_insns,
                "incremental_over_baseline_ranges": n_new_full,
                "incremental_over_baseline_bytes": new_full_bytes,
                "incremental_over_baseline_instructions": new_full_insns,
                "lost_vs_baseline_full_ranges": len(lost_full_candidates),
            },
            "self_ok_but_callee_blocked": {
                "ranges": mut_self_only_r,
                "ranges_pct": _pct(mut_self_only_r, n_sampled),
                "bytes": mut_self_only_b,
            },
        },
        "exact_new_full_candidates_mutable_limit_analysis": {
            "total_new_full_candidates": n_new_full,
            "total_new_full_bytes": new_full_bytes,
            "total_new_full_instructions": new_full_insns,
            "within_16mib_mutable_cap": {
                "ranges": exact_new_within_cap_r,
                "bytes": exact_new_within_cap_b,
                "instructions": exact_new_within_cap_i,
            },
            "exceeds_16mib_mutable_cap_mutable_limit": {
                "ranges": exact_new_mut_limit_r,
                "bytes": exact_new_mut_limit_b,
                "instructions": exact_new_mut_limit_i,
                "touches_unbacked_bss": exact_new_mut_limit_bss,
                "backed_data_only": exact_new_mut_limit_backed_only,
            },
            "mutable_ref_kind_breakdown": {
                "backed_data_only": exact_new_backed_only,
                "unbacked_bss_only": exact_new_bss_only,
                "both_backed_and_bss": exact_new_both,
                "no_mutable_ref_in_closure": exact_new_no_mut_ref,
            },
        },
        "new_candidate_compile_check": {
            "cap_max_new_compiles": args.max_new_compiles,
            "is_sampled_subset": is_sampled_compile,
            "estimation_note": est_note,
            "attempted_ranges": c_attempted,
            "attempted_bytes": c_attempted_b,
            "attempted_instructions": c_attempted_i,
            "lifted_ok_ranges": c_lifted,
            "lift_failed_ranges": c_lift_fail,
            "lift_failed_bytes": c_lift_fail_b,
            "lift_failed_instructions": c_lift_fail_i,
            "lift_fail_codes_ranges": dict(c_lift_fail_codes.most_common()),
            "lift_fail_codes_bytes": dict(c_lift_fail_bytes_by_code.most_common()),
            "compiled_arm64_obj_ok_ranges": c_ok,
            "compiled_arm64_obj_ok_bytes": c_ok_b,
            "compiled_arm64_obj_ok_instructions": c_ok_i,
            "compiled_ok_pct_of_attempted_ranges": _pct(c_ok, c_attempted),
            "compiled_ok_pct_of_attempted_bytes": _pct(c_ok_b, c_attempted_b),
            "arch_verified_arm64_mh_object": c_arch_ok,
            "arch_mismatch_ranges": c_arch_mismatch,
            "compile_failed_ranges": c_compile_fail,
            "compile_fail_reasons": dict(c_compile_fail_reasons.most_common()),
            "manifest_embedded_data_bytes_zero_ok": c_zero_embed_ok,
            "manifest_embedded_data_bytes_zero_fail": c_zero_embed_fail,
            "manifest_sha256_match_ok": c_sha_ok,
            "c_source_no_embedded_ro_array_ok": c_no_ro_array_ok,
            "mutable_slice_count_min_max": {
                "min": min(mut_slices_list) if mut_slices_list else 0,
                "max": max(mut_slices_list) if mut_slices_list else 0,
            },
            "mutable_virtual_bytes_min_median_max": {
                "min": min(mut_vbytes_list) if mut_vbytes_list else 0,
                "median": sorted(mut_vbytes_list)[len(mut_vbytes_list) // 2] if mut_vbytes_list else 0,
                "max": max(mut_vbytes_list) if mut_vbytes_list else 0,
            },
            "compiled_size_buckets": {lbl: c_ok_size_buckets[lbl] for lbl, _, _ in lc.SIZE_BUCKETS},
            "exact_combined_compiled_ranges_if_unsampled": total_comp_exact_r,
            "exact_combined_compiled_bytes_if_unsampled": total_comp_exact_b,
            "exact_combined_pct_of_sampled_ranges_if_unsampled": _pct(total_comp_exact_r, n_sampled) if total_comp_exact_r is not None else None,
            "exact_combined_pct_of_sampled_bytes_if_unsampled": _pct(total_comp_exact_b, sampled_bytes) if total_comp_exact_b is not None else None,
        },
        "self_issue_summary": {
            "ranges_any_by_code": dict(self_issue_any.most_common()),
            "ranges_first_by_code": dict(self_issue_first.most_common()),
            "instances_by_code": dict(self_issue_inst.most_common()),
        },
        "callee_issue_self_ok_ranges_any_by_code": dict(callee_issue_self_ok.most_common()),
        "artifacts_policy": {
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_diagnostics": False,
        },
        "limitations": [
            "Read-only metadata caching (immutable_regions, mutable_regions, _carve_reloc_holes) is strictly in-process and preserves identical protection rules and limits (MAX_MUTABLE_BYTES = 16 MiB).",
            "In this PE, .data contains a ~64.8 MiB unbacked BSS tail; any closure referencing that unbacked tail pulls in a slice exceeding MAX_MUTABLE_BYTES = 16 MiB and is refused with mutable_limit.",
            "Compile-only arm64 -c success with verified Mach-O MH_OBJECT header and zero embedded payload does NOT verify runtime execution, linking, or full-title semantics.",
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
        f"mut_self={len(mut_self_set)} (+{len(new_self_candidates)}), "
        f"mut_full={len(mut_full_set)} (+{n_new_full}, within_cap={exact_new_within_cap_r}, mut_limit={exact_new_mut_limit_r}), "
        f"new_compile_ok={c_ok}/{c_attempted} (lift_fail={c_lift_fail}), "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
