#!/usr/bin/env python3
"""Strict-only coverage & opportunity-bound measurement for static-recomp/dispatch/.

Uses `import dispatch as bo` (STRICT API only — zero conditional rules, zero
made-up targets) on the exact same deterministic 5,000-range FDS sample as
`aggregate_report_precision.json` (estimates=True baseline: 668 full static,
663 compiled / 100,294 B).

Preserves `dispatch.closure` (including `argument` and `checked` proofs and
`pointer_tails`) completely untouched, verifies parity against unmodified
`bo.check_ranges()`, freshly compiles ONLY changed strict candidates with
temporary `clang *bo.CFLAGS -c` + Mach-O ARM64 MH_OBJECT + manifest checks
(`conditional == False`, zero embedded payload, budgets, SHA-256), and
separately summarizes `bo.opportunities()` as **upper bounds, never coverage**.

Preserves all earlier reports under `static-recomp/linked-coverage/`.

Safety & hygiene guarantees:
- Fail-closed verification of Florida Driving Sim `launcher-state.json`
  `executablePath` (`game_scarlett_master.exe`) and exact SHA-256.
- Strictly read-only access to target; zero linking or execution on game inputs.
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
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
DISPATCH_DIR = RECOMP_DIR / "dispatch"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(DISPATCH_DIR))

import check_bitops_coverage as boc  # noqa: E402
import check_linked_coverage as lc  # noqa: E402
import check_mutable_coverage as mc  # noqa: E402
import dispatch as bo  # noqa: E402

EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _fail_closed_target():
    exe_path, cov_sha = lc._read_expected_identity()
    if exe_path.name != "game_scarlett_master.exe":
        raise RuntimeError(f"unexpected target basename: {exe_path.name}")
    if cov_sha != EXPECTED_SHA256:
        raise RuntimeError("coverage report SHA-256 mismatch")
    actual_sha = lc._verify_sha256(exe_path, EXPECTED_SHA256)
    return exe_path, actual_sha


def _dedup_codes(issues) -> Set[str]:
    codes = {i.code for i in issues}
    if codes & {"indirect_branch", "unproven_call", "unproven_switch"}:
        codes -= {"indirect_branch", "unproven_call", "unproven_switch"}
        codes.add("indirect_or_unproven_call_or_switch")
    return codes


def _make_cached_data_problem(image, cache: Dict[str, object]):
    def _cached_dp(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
        if self.image is not image:
            return bo.cb.CombinedAnalyzer.__bases__[0]._data_problem(self, rva, size)
        sect = self.image.section_at(rva) if rva >= 0 else None
        if sect is None:
            return "unknown_data", f"0x{rva & ((1 << 64) - 1):x} is not inside a section"
        if sect.is_code:
            return "code_address", f"0x{rva:x} is in executable section {sect.name}"
        if sect.is_immutable:
            if not mc._contains_range(cache["imm_map"][sect.rva], cache["imm_starts"][sect.rva], rva, size):
                return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
            return None
        if bo.cb.mv.is_mutable_data_section(sect):
            if mc._overlaps_any(cache["prot_sorted"], cache["prot_starts"], rva, size):
                return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
            if self.image.has_base_reloc(rva, rva + size):
                return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
            if not mc._contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size):
                return "loader_data", f"0x{rva:x} crosses section end or loader-patched slot in {sect.name}"
            return None
        return "unsupported_section", f"0x{rva:x} is in unsupported section {sect.name} (flags=0x{sect.flags:08x})"

    return _cached_dp


def _make_bounded_dispatch_analyzer_cls(cache: Dict[str, object]):
    """Bounded subclass of bo.cb.CombinedAnalyzer that preserves dispatch.closure()
    (argument proofs, _closed(), _stack_arguments()) completely untouched!"""

    class _BoundedDispatch(bo.cb.CombinedAnalyzer):
        def __init__(self, image) -> None:
            super().__init__(image)
            self._mc = cache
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
            if bo.cb.mv.is_mutable_data_section(sect):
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
                # Release heavy CsInsn/stmt/state caches ONLY; preserve pointer_calls,
                # pointer_tails, function_addresses, switches, arguments, issues, targets, data.
                fn.insns.clear()
                fn.stmts.clear()
                fn.states.clear()
            return fn

        # NOTE: intentionally do NOT override closure() — preserves argument/checked proofs verbatim!

        def check_range_with_closure(self, start: int, end: int):
            own: List = []
            fn = None
            callee_issues: List = []
            closure_fns: List = []
            sect = self.image.section_at(start) if isinstance(start, int) and start >= 0 else None
            if sect is None or not isinstance(end, int) or end <= start or end > sect.end:
                own.append(bo.Issue("bad_range", start if isinstance(start, int) else 0, "not a range inside one section"))
            else:
                fn = self.function(start)
                own += fn.issues
                if not own:
                    last_end, _cnt, _ops = self._fn_meta[start]
                    rf = self.image.runtime_function(start)
                    last = rf.end if rf else last_end
                    if end < last:
                        own.append(bo.Issue("bad_range", start, f"range cuts the function, which ends at 0x{last:x}"))
                    elif not self._is_padding(last, end):
                        own.append(bo.Issue("bad_range", last, "range continues past the function into other bytes"))
                try:
                    closure_fns = self.closure([start])
                    # When closure() runs _closed(), even the root's issues may settle cleanly.
                    root_in_cl = next((f for f in closure_fns if f.rva == start), None)
                    if root_in_cl is not None and not root_in_cl.issues and fn.issues:
                        # Only accept if own had no range-boundary errors
                        if not any(i.code == "bad_range" for i in own):
                            own = []
                    callee_issues = [i for f in closure_fns if f is not fn and f is not root_in_cl for i in f.issues]
                except bo.LiftError as exc:
                    callee_issues = list(exc.issues)
            if fn is not None and start in self._fn_meta:
                _last_end, insn_cnt, counts = self._fn_meta[start]
            else:
                insn_cnt, counts = 0, {}
            rep = bo.RangeReport(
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
            return rep, closure_fns

        def check_range(self, start: int, end: int):
            rep, _fns = self.check_range_with_closure(start, end)
            return rep

    return _BoundedDispatch


def _verify_parity(image, bnd_cls, sample_ranges: Sequence[Tuple[int, int]]) -> Dict[str, object]:
    """Verify exact agreement vs unmodified bo.check_ranges() on 10 small deterministic ranges."""
    small = [(a, b) for a, b in sample_ranges if (b - a) <= 64]
    pool = small if len(small) >= 10 else list(sample_ranges)
    idxs = lc._deterministic_sample(len(pool), min(10, len(pool)))
    subset = [pool[i] for i in idxs]
    ref_reps = bo.check_ranges(image, subset)
    bnd = bnd_cls(image)
    bnd_reps = [bnd.check_range(a, b) for a, b in subset]
    mismatches = 0
    for r, x in zip(ref_reps, bnd_reps):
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
    del ref_reps, bnd_reps, bnd
    gc.collect()
    if mismatches:
        raise RuntimeError(f"_BoundedDispatch parity mismatch on {mismatches}/{len(subset)} ranges")
    return {"subset_size": len(subset), "mismatches": 0, "exact_match": True}


def _classify_closure_dispatch_features(closure_fns) -> Dict[str, int]:
    """Inspect closure_fns strictly for aggregate counts of new dispatch features."""
    pcall_arg = pcall_chk = pcall_const = pcall_table = 0
    ptail_arg = ptail_chk = ptail_const = ptail_table = 0
    lea_fn_addrs = 0
    for f in closure_fns:
        lea_fn_addrs += len(getattr(f, "function_addresses", ()))
        for p in getattr(f, "pointer_calls", {}).values():
            if p.kind == "argument":
                pcall_arg += 1
            elif p.kind == "checked":
                pcall_chk += 1
            elif p.kind == "constant":
                pcall_const += 1
            elif p.kind == "table":
                pcall_table += 1
        for p in getattr(f, "pointer_tails", {}).values():
            if p.kind == "argument":
                ptail_arg += 1
            elif p.kind == "checked":
                ptail_chk += 1
            elif p.kind == "constant":
                ptail_const += 1
            elif p.kind == "table":
                ptail_table += 1
    return {
        "pcall_argument": pcall_arg,
        "pcall_checked": pcall_chk,
        "pcall_constant": pcall_const,
        "pcall_table": pcall_table,
        "ptail_argument": ptail_arg,
        "ptail_checked": ptail_chk,
        "ptail_constant": ptail_const,
        "ptail_table": ptail_table,
        "lea_function_addresses": lea_fn_addrs,
    }


def _gain_bucket(feats: Dict[str, int]) -> str:
    """Distinguish new proof gains from simple known-address (lea) acceptance."""
    if feats["pcall_argument"] or feats["ptail_argument"]:
        return "new_proof_argument"
    if feats["pcall_checked"] or feats["ptail_checked"]:
        return "new_proof_checked"
    if feats["ptail_constant"] or feats["ptail_table"]:
        return "new_proof_pointer_tail_const_or_table"
    if feats["pcall_constant"] or feats["pcall_table"]:
        return "call_targets_const_or_table"
    if feats["lea_function_addresses"] > 0:
        return "known_address_lea_only_no_new_proof"
    return "other_delta"


def _has_dispatch_change(feats: Dict[str, int]) -> bool:
    return any(feats[k] > 0 for k in (
        "pcall_argument", "pcall_checked", "pcall_constant", "pcall_table",
        "ptail_argument", "ptail_checked", "ptail_constant", "ptail_table",
        "lea_function_addresses",
    ))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--max-compiles", type=int, default=500)
    ap.add_argument("--skip-opportunities", action="store_true")
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_dispatch.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    prior_pr = json.loads((HERE / "aggregate_report_precision.json").read_text(encoding="utf-8"))
    pe_on = prior_pr["estimates_true_default_plus_rcp_rsqrt"]
    p_self_r = int(pe_on["static_compatibility"]["self_compatible_ranges"])
    p_self_b = int(pe_on["static_compatibility"]["self_compatible_bytes"])
    p_full_r = int(pe_on["static_compatibility"]["full_closure_ranges"])
    p_full_b = int(pe_on["static_compatibility"]["full_closure_bytes"])
    p_comp_r = int(pe_on["combined_total_vs_628"]["compiled_arm64_obj_ok_ranges"])
    p_comp_b = int(pe_on["combined_total_vs_628"]["compiled_arm64_obj_ok_bytes"])
    p_comp_i = int(pe_on["combined_total_vs_628"]["compiled_arm64_obj_ok_instructions"])

    image = bo.PEImage(exe_path)
    cache = boc._install_cache_on_cbmod(bo.cb, image)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = lc._deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)

    bnd_cls = _make_bounded_dispatch_analyzer_cls(cache)
    # Also run parity BEFORE installing the global _data_problem cache so reference is 100% unmodified!
    parity = _verify_parity(image, bnd_cls, sample_ranges)
    # Install O(log N) read-only _data_problem cache on bo.Analyzer so _deep and ProbeAnalyzer benefit too.
    bo.Analyzer._data_problem = _make_cached_data_problem(image, cache)

    # STRICT analysis pass (zero rules, preserves dispatch.closure())
    t_strict = time.monotonic()
    an = bnd_cls(image)
    sampled_bytes = sampled_insns = 0
    dp_self_r = dp_self_b = dp_self_i = 0
    dp_full_r = dp_full_b = dp_full_i = 0
    dp_self_only_r = dp_self_only_b = 0

    unchanged_full_r = unchanged_full_b = unchanged_full_i = 0
    changed_full: List[Tuple[int, int, int, str, Dict[str, int]]] = []  # (a, b, insns, bucket, feats)
    changed_buckets_static_r: collections.Counter[str] = collections.Counter()
    changed_buckets_static_b: collections.Counter[str] = collections.Counter()
    changed_feat_totals: collections.Counter[str] = collections.Counter()

    # Self-level dispatch feature stats (even if callee blocked)
    self_with_lea_fn = 0
    self_with_new_proof = 0
    self_proof_totals: collections.Counter[str] = collections.Counter()

    self_issue_any: collections.Counter[str] = collections.Counter()
    callee_self_ok_any: collections.Counter[str] = collections.Counter()
    strict_ok_set: Set[int] = set()

    for a, b in sample_ranges:
        rep, cl_fns = an.check_range_with_closure(a, b)
        sz = b - a
        sampled_bytes += sz
        sampled_insns += rep.instruction_count

        fn_root = an.functions.get(a)
        if fn_root is not None:
            if getattr(fn_root, "function_addresses", ()):
                self_with_lea_fn += 1
            r_has_proof = False
            for p in getattr(fn_root, "pointer_calls", {}).values():
                self_proof_totals[f"call_{p.kind}"] += 1
                r_has_proof = True
            for p in getattr(fn_root, "pointer_tails", {}).values():
                self_proof_totals[f"tail_{p.kind}"] += 1
                r_has_proof = True
            if r_has_proof:
                self_with_new_proof += 1

        if rep.self_compatible:
            dp_self_r += 1
            dp_self_b += sz
            dp_self_i += rep.instruction_count
        else:
            for c in _dedup_codes(rep.issues):
                self_issue_any[c] += 1

        if rep.compatible:
            strict_ok_set.add(a)
            dp_full_r += 1
            dp_full_b += sz
            dp_full_i += rep.instruction_count
            feats = _classify_closure_dispatch_features(cl_fns)
            if _has_dispatch_change(feats):
                bkt = _gain_bucket(feats)
                changed_buckets_static_r[bkt] += 1
                changed_buckets_static_b[bkt] += sz
                for fk, fv in feats.items():
                    changed_feat_totals[fk] += fv
                changed_full.append((a, b, rep.instruction_count, bkt, feats))
            else:
                unchanged_full_r += 1
                unchanged_full_b += sz
                unchanged_full_i += rep.instruction_count
        elif rep.self_compatible:
            dp_self_only_r += 1
            dp_self_only_b += sz
            for c in _dedup_codes(rep.callee_issues):
                callee_self_ok_any[c] += 1

    strict_elapsed = round(time.monotonic() - t_strict, 3)
    cached_funcs = len(an.functions)
    print(f"[phase] strict pass done in {strict_elapsed}s: self={dp_self_r}, full={dp_full_r}, changed={len(changed_full)}, cached={cached_funcs}", flush=True)

    # Separate opportunities upper-bound summary (NEVER counted as coverage!)
    opp_summary: Dict[str, object] = {"status": "skipped"}
    if not args.skip_opportunities:
        t_opp = time.monotonic()
        opp_classes_r: collections.Counter[str] = collections.Counter()
        opp_classes_b: collections.Counter[str] = collections.Counter()
        opp_sites_calls_only: List[int] = []
        opp_sites_calls_and_jumps: List[int] = []
        opp_blocked_other_codes: collections.Counter[str] = collections.Counter()
        # Run bo.opportunities() strictly reusing our memoized strict analyzer `an`,
        # discarding all RVAs immediately in-memory!
        # Also note: bo.opportunities() creates ProbeAnalyzer(image) once per call, so pass all 5,000 in ONE call
        # to reuse a single memoized ProbeAnalyzer.
        opp_rows = bo.opportunities(image, sample_ranges, strict=an)
        for (a, b), row in zip(sample_ranges, opp_rows):
            sz = b - a
            cls_name = str(row["class"])
            opp_classes_r[cls_name] += 1
            opp_classes_b[cls_name] += sz
            sites = row.get("sites", [])
            if cls_name == "calls_only":
                opp_sites_calls_only.append(len(sites))
            elif cls_name == "calls_and_jumps":
                opp_sites_calls_and_jumps.append(len(sites))
            elif cls_name == "blocked":
                for bc in row.get("other_blockers", []):
                    opp_blocked_other_codes[bc] += 1
        del opp_rows
        gc.collect()
        print(f"[phase] opportunities done in {round(time.monotonic() - t_opp, 3)}s: {dict(opp_classes_r)}", flush=True)
        opp_summary = {
            "status": "measured_upper_bounds_NOT_coverage",
            "elapsed_seconds": round(time.monotonic() - t_opp, 3),
            "counts_ranges": dict(opp_classes_r),
            "counts_bytes": dict(opp_classes_b),
            "calls_only_pct_of_sampled_ranges": _pct(opp_classes_r["calls_only"], n_sampled),
            "calls_only_pct_of_sampled_bytes": _pct(opp_classes_b["calls_only"], sampled_bytes),
            "calls_and_jumps_pct_of_sampled_ranges": _pct(opp_classes_r["calls_and_jumps"], n_sampled),
            "calls_and_jumps_pct_of_sampled_bytes": _pct(opp_classes_b["calls_and_jumps"], sampled_bytes),
            "calls_only_sites_per_range_min_max": {
                "min": min(opp_sites_calls_only) if opp_sites_calls_only else 0,
                "max": max(opp_sites_calls_only) if opp_sites_calls_only else 0,
                "total": sum(opp_sites_calls_only),
            },
            "calls_and_jumps_sites_per_range_min_max": {
                "min": min(opp_sites_calls_and_jumps) if opp_sites_calls_and_jumps else 0,
                "max": max(opp_sites_calls_and_jumps) if opp_sites_calls_and_jumps else 0,
                "total": sum(opp_sites_calls_and_jumps),
            },
            "blocked_top_other_blockers": dict(opp_blocked_other_codes.most_common(15)),
            "warning": "calls_only and calls_and_jumps are upper bounds ONLY (unknown callees are unexamined). Never add to strict coverage.",
        }

    del an
    gc.collect()

    # Compile-only check on changed STRICT candidates only (temp arm64 clang -c + Mach-O + manifest check)
    total_changed = len(changed_full)
    is_subset = total_changed > args.max_compiles
    if is_subset:
        c_idxs = lc._deterministic_sample(total_changed, args.max_compiles)
        compile_sel = [changed_full[i] for i in c_idxs]
    else:
        compile_sel = list(changed_full)
    changed_full.clear()

    c_att_r = len(compile_sel)
    c_att_b = sum(b - a for a, b, _ic, _bkt, _ft in compile_sel)
    c_att_i = sum(ic for _a, _b, ic, _bkt, _ft in compile_sel)
    c_lift_ok = c_lift_fail = c_lift_fail_b = 0
    c_lift_fail_codes: collections.Counter[str] = collections.Counter()
    c_ok = c_ok_b = c_ok_i = 0
    c_ok_buckets_r: collections.Counter[str] = collections.Counter()
    c_ok_buckets_b: collections.Counter[str] = collections.Counter()
    c_arch_ok = c_arch_mismatch = c_comp_fail = 0
    c_comp_fail_reasons: collections.Counter[str] = collections.Counter()
    c_zero_embed_ok = c_sha_ok = c_budgets_ok = c_non_conditional_ok = 0

    cflags_compile = [*bo.CFLAGS, "-c"]
    with tempfile.TemporaryDirectory(prefix="linked_dp_cov_") as td:
        td_path = pathlib.Path(td)
        for i, (a, b, ic, bkt, _ft) in enumerate(compile_sel):
            sz = b - a
            try:
                res = bo.translate(image, ranges=[(a, b)], prefix=f"dp_{i}_", header_name=f"dp_{i}.h")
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
            if mf.get("conditional") is False:
                c_non_conditional_ok += 1
            m_raw = int(mf.get("mutable_raw_bytes_total", -1))
            m_virt = int(mf.get("mutable_virtual_bytes_total", -1))
            if 0 <= m_raw <= bo.cb.MAX_MUTABLE_BYTES and 0 <= m_virt <= bo.cb.MAX_MUTABLE_VIRTUAL_BYTES:
                c_budgets_ok += 1

            c_path = td_path / f"dp_{i}.c"
            o_path = td_path / f"dp_{i}.o"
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
                c_ok_buckets_r[bkt] += 1
                c_ok_buckets_b[bkt] += sz
            try:
                o_path.unlink()
            except OSError:
                pass

    unchanged_matches_668 = (unchanged_full_r == p_full_r and unchanged_full_b == p_full_b)
    comb_r = (p_comp_r + c_ok) if not is_subset else None
    comb_b = (p_comp_b + c_ok_b) if not is_subset else None
    comb_i = (p_comp_i + c_ok_i) if not is_subset else None

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "dispatch_strict_and_opportunities_vs_precision_663_5000",
        "dispatch_api_version": bo.API_VERSION,
        "mode": "strict_only_no_conditional_rules",
        "compile_flags": cflags_compile,
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "execution_metadata": {
            "strict_pass_elapsed_seconds": strict_elapsed,
            "total_elapsed_seconds": total_elapsed,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": round(max_rss_bytes / (1024 * 1024), 2),
            "threads": 1,
            "memoized_functions_analyzed": cached_funcs,
            "bounded_parity_vs_unmodified_check_ranges": parity,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
            "sampled_instructions": sampled_insns,
        },
        "baseline_precision_estimates_on_carried_forward_NOT_recompiled": {
            "source_report": "aggregate_report_precision.json",
            "self_compatible_ranges": p_self_r,
            "self_compatible_bytes": p_self_b,
            "full_closure_static_ranges": p_full_r,
            "full_closure_static_bytes": p_full_b,
            "compiled_ranges": p_comp_r,
            "compiled_bytes": p_comp_b,
            "compiled_instructions": p_comp_i,
            "unchanged_static_matches_668_exact": unchanged_matches_668,
            "unchanged_static_ranges_verified": unchanged_full_r,
            "unchanged_static_bytes_verified": unchanged_full_b,
            "regressions_ranges": max(0, p_full_r - unchanged_full_r),
            "regressions_bytes": max(0, p_full_b - unchanged_full_b),
        },
        "dispatch_strict_static_compatibility": {
            "self_compatible_ranges": dp_self_r,
            "self_compatible_pct": _pct(dp_self_r, n_sampled),
            "self_compatible_bytes": dp_self_b,
            "self_compatible_bytes_pct": _pct(dp_self_b, sampled_bytes),
            "delta_self_ranges_vs_precision": dp_self_r - p_self_r,
            "delta_self_bytes_vs_precision": dp_self_b - p_self_b,
            "full_closure_ranges": dp_full_r,
            "full_closure_pct": _pct(dp_full_r, n_sampled),
            "full_closure_bytes": dp_full_b,
            "full_closure_bytes_pct": _pct(dp_full_b, sampled_bytes),
            "delta_full_ranges_vs_precision": dp_full_r - p_full_r,
            "delta_full_bytes_vs_precision": dp_full_b - p_full_b,
            "self_ok_but_callee_blocked_ranges": dp_self_only_r,
            "self_ok_but_callee_blocked_bytes": dp_self_only_b,
            "self_ranges_with_lea_function_addr": self_with_lea_fn,
            "self_ranges_with_proven_call_or_tail": self_with_new_proof,
            "self_proof_totals_by_kind": dict(self_proof_totals.most_common()),
        },
        "new_gain_classification_proof_vs_lea_only": {
            "static_ranges_by_bucket": dict(changed_buckets_static_r.most_common()),
            "static_bytes_by_bucket": dict(changed_buckets_static_b.most_common()),
            "feature_totals_in_changed_closures": dict(changed_feat_totals),
        },
        "fresh_compile_checks_changed_strict_only": {
            "total_changed_candidates": total_changed,
            "is_tested_subset": is_subset,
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
            "compiled_ranges_by_bucket": dict(c_ok_buckets_r.most_common()),
            "compiled_bytes_by_bucket": dict(c_ok_buckets_b.most_common()),
            "arch_verified_arm64_mh_object": c_arch_ok,
            "arch_mismatch": c_arch_mismatch,
            "compile_failed": c_comp_fail,
            "compile_fail_reasons": dict(c_comp_fail_reasons.most_common()),
            "manifest_checks": {
                "conditional_false_ok": c_non_conditional_ok,
                "zero_embedded_ok": c_zero_embed_ok,
                "pe_sha256_match_ok": c_sha_ok,
                "within_both_budgets_ok": c_budgets_ok,
            },
        },
        "combined_strict_total_vs_663": {
            "compiled_arm64_obj_ok_ranges": comb_r,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(comb_r, n_sampled) if comb_r is not None else None,
            "compiled_arm64_obj_ok_bytes": comb_b,
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(comb_b, sampled_bytes) if comb_b is not None else None,
            "compiled_arm64_obj_ok_instructions": comb_i,
            "delta_compiled_ranges_vs_663": c_ok if not is_subset else None,
            "delta_compiled_bytes_vs_100294": c_ok_b if not is_subset else None,
            "carried_forward_ranges_not_recompiled": p_comp_r,
            "freshly_compiled_ranges": c_ok,
        },
        "opportunities_upper_bounds_NOT_coverage": opp_summary,
        "remaining_strict_blockers_deduplicated": {
            "self_ranges_any": dict(self_issue_any.most_common()),
            "callee_on_self_ok_ranges_any": dict(callee_self_ok_any.most_common()),
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "linked_or_executed": False,
            "retained_translated_code_or_data": False,
            "retained_addresses_or_disassembly": False,
        },
        "limitations": [
            "STRICT mode only: zero conditional dispatch rules or target lists were supplied or fabricated.",
            "bo.opportunities() classes calls_only and calls_and_jumps are upper bounds ONLY (unknown callees are unexamined) and are NEVER added to strict coverage.",
            "663 baseline ranges (100,294 B) are carried forward from aggregate_report_precision.json (estimates=True) and were not recompiled.",
            "Compile-only arm64 -c verification with Mach-O MH_OBJECT checks does NOT verify runtime execution, linking, or Win64 OS/API behavior.",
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
    print(
        f"Wrote {args.output} ({len(text)} bytes); "
        f"dp_self={dp_self_r} (+{dp_self_r - p_self_r}), "
        f"dp_full={dp_full_r} (+{dp_full_r - p_full_r}), "
        f"fresh_compile={c_ok}/{c_att_r}, "
        f"combined={comb_r} ({comb_b} B), "
        f"unchanged_matches_668={unchanged_matches_668}, "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
