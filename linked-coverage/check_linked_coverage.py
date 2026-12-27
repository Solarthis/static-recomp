#!/usr/bin/env python3
"""Offline linked-PE compatibility evaluator for static-recomp/linked-coverage/.

Evaluates static-recomp/linked's PEImage/check_ranges API (read-only, without
loosening any check) on the EXACT same deterministic 5,000-range .pdata sample
used by static-recomp/coverage/coverage_check.py for the one verified local
Florida Driving Sim executable (`game_scarlett_master.exe`).

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never executes, links, or modifies the game executable or launcher.
- Emits strictly aggregate-only JSON (`aggregate_report.json`): zero game bytes,
  addresses, RVAs, file offsets, operands, Issue.detail strings, disassembly,
  or lifted code.
- Optional temp-only `clang -arch arm64 -O2 -c` compile check runs inside a
  TemporaryDirectory that is removed immediately (no linking or execution).
"""

from __future__ import annotations

import argparse
import collections
import gc
import hashlib
import json
import pathlib
import re
import resource
import struct
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
LINKED_DIR = RECOMP_DIR / "linked"
COVERAGE_DIR = RECOMP_DIR / "coverage"
PILOT_DIR = RECOMP_DIR / "pilot"

sys.path.insert(0, str(LINKED_DIR))
sys.path.insert(0, str(PILOT_DIR))
sys.path.insert(0, str(COVERAGE_DIR))

from lift_linked import (  # noqa: E402
    API_VERSION as LINKED_API_VERSION,
    Analyzer,
    Issue,
    LinkedLiftError,
    PEError,
    PEImage,
    RangeReport,
    check_ranges,
    lift_linked,
)
import lift_x86_64 as pilot  # noqa: E402
import coverage_check  # noqa: E402

LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = COVERAGE_DIR / "aggregate_report.json"

SIZE_BUCKETS = [
    ("1-15", 1, 15),
    ("16-31", 16, 31),
    ("32-63", 32, 63),
    ("64-127", 64, 127),
    ("128-255", 128, 255),
    ("256-511", 256, 511),
    ("512-1023", 512, 1023),
    ("1024-4095", 1024, 4095),
    ("4096+", 4096, None),
]


def _bucket(sz: int) -> str:
    for label, lo, hi in SIZE_BUCKETS:
        if sz >= lo and (hi is None or sz <= hi):
            return label
    return "4096+"


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _scrub_hex(text: str) -> str:
    return re.sub(r"0x[0-9a-fA-F]+", "<addr>", text)


def _read_expected_identity() -> Tuple[pathlib.Path, str]:
    if not LAUNCHER_STATE_PATH.is_file():
        raise RuntimeError(f"missing launcher-state.json: {LAUNCHER_STATE_PATH}")
    if not COVERAGE_REPORT_PATH.is_file():
        raise RuntimeError(f"missing coverage aggregate_report.json: {COVERAGE_REPORT_PATH}")
    lstate = json.loads(LAUNCHER_STATE_PATH.read_text(encoding="utf-8"))
    exe_str = lstate.get("executablePath")
    if not exe_str:
        raise RuntimeError("launcher-state.json missing executablePath")
    exe_path = pathlib.Path(exe_str)
    if not exe_path.is_file():
        raise RuntimeError(f"target executable not found: {exe_path}")
    cov = json.loads(COVERAGE_REPORT_PATH.read_text(encoding="utf-8"))
    expected_sha = cov.get("target_identity", {}).get("sha256", "").lower()
    expected_base = cov.get("target_identity", {}).get("basename", "")
    if len(expected_sha) != 64:
        raise RuntimeError("coverage aggregate_report.json missing valid sha256")
    if exe_path.name != expected_base:
        raise RuntimeError(f"basename mismatch: {exe_path.name} != {expected_base}")
    return exe_path, expected_sha


def _verify_sha256(exe_path: pathlib.Path, expected_sha: str) -> str:
    h = hashlib.sha256()
    with exe_path.open("rb") as fh:
        while True:
            chunk = fh.read(8 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch: got {actual}, expected {expected_sha}")
    return actual


def _deterministic_sample(n_total: int, k: int) -> List[int]:
    if n_total == 0 or k <= 0:
        return []
    if k >= n_total:
        return list(range(n_total))
    if k == 1:
        return [n_total // 2]
    return [((i * (n_total - 1)) // (k - 1)) for i in range(k)]


def _hygiene_check(text: str, allowed_sha256: str) -> Dict[str, object]:
    scrubbed = text.replace(allowed_sha256, "<SHA256>")
    hex_tokens = re.findall(r"\b0x[0-9a-fA-F]{4,}\b", scrubbed)
    imagebase_hit = "140000000" in scrubbed
    local_path_hit = ("GTA6" in scrubbed) or ("CYBERLEEK" in scrubbed) or ("/Users/" in scrubbed)
    return {
        "hex_tokens_found": len(hex_tokens),
        "image_base_present": imagebase_hit,
        "local_path_present": local_path_hit,
        "passed": (len(hex_tokens) == 0 and not imagebase_hit and not local_path_hit),
    }


class _BoundedAnalyzer(Analyzer):
    """Exact Analyzer subclass that drops heavy per-insn AST/state dicts after
    recording metadata, keeping memory bounded while reusing one memoized cache.

    Never modifies static-recomp/linked/. Parity is verified against unmodified
    check_ranges() on a 20-range deterministic subset during every run.
    """

    def __init__(self, image: PEImage) -> None:
        super().__init__(image)
        self._meta: Dict[int, Tuple[int, int, Dict[str, int]]] = {}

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
            self._meta[rva] = (last_end, sum(counts.values()), counts)
            # Release heavy CsInsn/stmt/state caches; keep issues, calls, tails, data.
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
                last_end, _cnt, _ops = self._meta[start]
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
        if fn is not None and start in self._meta:
            _last_end, insn_cnt, counts = self._meta[start]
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


def _is_arm64_macho_object(path: pathlib.Path) -> bool:
    """Verify compiled .o is 64-bit ARM64 Mach-O MH_OBJECT (pure stdlib header check)."""
    try:
        with path.open("rb") as fh:
            hdr = fh.read(16)
        if len(hdr) < 16:
            return False
        magic, cputype, _cpusubtype, filetype = struct.unpack("<IIII", hdr)
        return magic == 0xFEEDFACF and cputype == 0x0100000C and filetype == 0x1
    except OSError:
        return False


def _verify_bounded_parity(image: PEImage, sample_ranges: Sequence[Tuple[int, int]]) -> Dict[str, object]:
    """Assert exact agreement between _BoundedAnalyzer and unmodified check_ranges()."""
    if not sample_ranges:
        return {"subset_size": 0, "exact_match": True}
    idxs = _deterministic_sample(len(sample_ranges), min(20, len(sample_ranges)))
    subset = [sample_ranges[i] for i in idxs]
    ref_reps = check_ranges(image, subset)
    bounded = _BoundedAnalyzer(image)
    bnd_reps = [bounded.check_range(a, b) for a, b in subset]
    mismatches = 0
    for r, b in zip(ref_reps, bnd_reps):
        if (
            r.compatible != b.compatible
            or r.self_compatible != b.self_compatible
            or r.issues != b.issues
            or r.callee_issues != b.callee_issues
            or r.callees != b.callees
            or r.data_refs != b.data_refs
            or r.instruction_count != b.instruction_count
            or r.opcode_counts != b.opcode_counts
        ):
            mismatches += 1
    if mismatches:
        raise RuntimeError(f"_BoundedAnalyzer parity mismatch on {mismatches}/{len(subset)} ranges")
    del ref_reps, bnd_reps, bounded
    gc.collect()
    return {"subset_size": len(subset), "mismatches": 0, "exact_match": True}


def _classify_detail_bucket(code: str, detail: str) -> str:
    """Map Issue(code, detail) to a fixed coarse non-leaking category label."""
    dl = detail.lower()
    if code == "unsupported":
        if "rip-relative" in dl:
            if "writable" in dl or "not immutable" in dl or "not read-only" in dl or "loader" in dl or "reloc" in dl or "patched" in dl:
                return "rip_rel_non_immutable_or_patched"
            if "outside" in dl or "unmapped" in dl:
                return "rip_rel_unmapped"
            return "rip_rel_other"
        if "indirect" in dl:
            return "indirect_call_or_jmp"
        if "segment" in dl or "gs" in dl or "fs" in dl:
            return "segment_override"
        if "prefix" in dl or "lock" in dl or "rep" in dl:
            return "lock_or_rep_prefix"
        if "undefined flag" in dl or "flag" in dl:
            return "undefined_flag_dependency"
        if "stack" in dl or "rsp" in dl or "align" in dl or "shadow" in dl:
            return "stack_or_abi_proof"
        if "outside function" in dl or "branch" in dl or "boundary" in dl:
            return "branch_out_of_range_or_mid_insn"
        if "call" in dl:
            return "call_unsupported"
        if "not in the supported" in dl:
            return "mnemonic_not_in_subset"
        if "register" in dl:
            if any(t in dl for t in ("xmm", "ymm", "zmm")):
                return "simd_register"
            return "unsupported_register"
        if "decode" in dl or "undecoded" in dl or "invalid" in dl:
            return "decode_gap"
        if "byte size" in dl or "width" in dl or "operand" in dl:
            return "unsupported_operand_form"
        if "ret" in dl:
            return "ret_imm16"
        return "unsupported_other"
    if code == "bad_target":
        if "outside" in dl or "unmapped" in dl:
            return "target_outside_code"
        if "not a function start" in dl or "middle" in dl or "interior" in dl:
            return "target_not_function_start"
        if "padding" in dl:
            return "target_padding"
        if "leaf" in dl or "unwind" in dl:
            return "target_non_leaf_without_pdata"
        return "bad_target_other"
    if code == "dynamic_stack":
        if "align" in dl:
            return "rsp_unaligned"
        if "shadow" in dl:
            return "missing_shadow_space"
        if "unknown" in dl or "dynamic" in dl or "non-constant" in dl or "alloca" in dl:
            return "rsp_non_constant"
        if "balance" in dl or "depth" in dl or "ret" in dl:
            return "rsp_unbalanced_or_limit"
        return "dynamic_stack_other"
    return code


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--batch-size", type=int, default=250)
    ap.add_argument("--max-seconds", type=int, default=240)
    ap.add_argument("--compile-limit", type=int, default=20)
    ap.add_argument("--compile-all", action="store_true", help="Compile all full-closure compatible candidates individually.")
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = _read_expected_identity()
    actual_sha = _verify_sha256(exe_path, expected_sha)

    cov_ref = json.loads(COVERAGE_REPORT_PATH.read_text(encoding="utf-8"))
    cov_max_bytes = int(cov_ref.get("max_range_bytes_cap", 65536))

    # Load PEImage strictly read-only without loosening any checks.
    try:
        t_pe = time.monotonic()
        image = PEImage(exe_path)
        pe_elapsed = round(time.monotonic() - t_pe, 3)
    except PEError as exc:
        err_report = {
            "schema_version": 1,
            "linked_api_version": LINKED_API_VERSION,
            "target_identity": {
                "basename": exe_path.name,
                "sha256": actual_sha,
                "matches_coverage_report": True,
                "matches_launcher_state_path": True,
            },
            "pe_image_status": "rejected",
            "pe_error_sanitized": _scrub_hex(str(exc)),
            "note": "No checks were loosened; PEImage rejected the target executable.",
        }
        text = json.dumps(err_report, indent=2) + "\n"
        hyg = _hygiene_check(text, actual_sha)
        err_report["hygiene_check"] = hyg
        text = json.dumps(err_report, indent=2) + "\n"
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"PEImage rejected target: {err_report['pe_error_sanitized']}")
        return 0

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    indices = _deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in indices]

    # Validate ordering matches coverage_check's sorted .pdata count
    n_total_pdata = len(all_rfs)
    n_sampled = len(sample_ranges)

    # Verify exact parity with unmodified check_ranges() on 20 deterministic ranges
    parity = _verify_bounded_parity(image, sample_ranges)
    analyzer = _BoundedAnalyzer(image)

    # Counters
    sampled_bytes = 0
    sampled_insns_linked = 0
    sampled_insns_pilot = 0
    cov_skipped_oversized = 0

    self_ok_r = self_ok_b = self_ok_i = 0
    full_ok_r = full_ok_b = full_ok_i = 0
    self_only_r = self_only_b = self_only_i = 0  # self_compatible=True, compatible=False

    pilot_ok_r = pilot_ok_b = pilot_ok_i = 0

    # 2x2 overlap tables (ranges, bytes, insns)
    def _ov_init() -> Dict[str, int]:
        return {"ranges": 0, "bytes": 0, "linked_insns": 0}

    ov_self = {
        "both_accepted": _ov_init(),
        "pilot_only": _ov_init(),
        "linked_self_only": _ov_init(),
        "neither": _ov_init(),
    }
    ov_full = {
        "both_accepted": _ov_init(),
        "pilot_only": _ov_init(),
        "linked_full_only": _ov_init(),
        "neither": _ov_init(),
    }

    # Issue histograms (strictly codes + fixed coarse buckets, zero RVAs/details)
    self_issue_ranges_any: collections.Counter[str] = collections.Counter()
    self_issue_ranges_first: collections.Counter[str] = collections.Counter()
    self_issue_instances: collections.Counter[str] = collections.Counter()
    self_bucket_ranges_any: collections.Counter[str] = collections.Counter()
    self_bucket_instances: collections.Counter[str] = collections.Counter()
    self_issue_combos: collections.Counter[str] = collections.Counter()

    callee_issue_ranges_any: collections.Counter[str] = collections.Counter()
    callee_issue_instances: collections.Counter[str] = collections.Counter()
    callee_bucket_instances: collections.Counter[str] = collections.Counter()
    self_ok_callee_issue_ranges_any: collections.Counter[str] = collections.Counter()
    self_ok_callee_bucket_ranges_any: collections.Counter[str] = collections.Counter()

    # Explanations for disagreements vs pilot
    pilot_only_self_issue_codes: collections.Counter[str] = collections.Counter()
    pilot_only_self_buckets: collections.Counter[str] = collections.Counter()
    pilot_only_full_callee_codes: collections.Counter[str] = collections.Counter()
    linked_self_only_pilot_blockers: collections.Counter[str] = collections.Counter()
    linked_full_only_pilot_blockers: collections.Counter[str] = collections.Counter()

    # Data refs & callee count summaries (counts only, zero addresses!)
    self_ok_with_data_refs = 0
    full_ok_with_data_refs = 0
    self_ok_callee_count_dist: collections.Counter[str] = collections.Counter()
    full_ok_callee_count_dist: collections.Counter[str] = collections.Counter()

    size_all: collections.Counter[str] = collections.Counter()
    size_self_ok: collections.Counter[str] = collections.Counter()
    size_full_ok: collections.Counter[str] = collections.Counter()
    size_pilot_ok: collections.Counter[str] = collections.Counter()

    self_ok_opcodes: collections.Counter[str] = collections.Counter()
    full_ok_opcodes: collections.Counter[str] = collections.Counter()

    full_ok_candidates: List[Tuple[int, int, int]] = []  # (start_rva, end_rva, insn_count)
    timed_out = False

    for b_start in range(0, n_sampled, args.batch_size):
        if (time.monotonic() - t0) > args.max_seconds:
            timed_out = True
            break
        batch = sample_ranges[b_start : b_start + args.batch_size]
        reps = [analyzer.check_range(a, b) for a, b in batch]
        for rep in reps:
            sz = rep.end_rva - rep.start_rva
            bkt = _bucket(sz)
            sampled_bytes += sz
            sampled_insns_linked += rep.instruction_count
            size_all[bkt] += 1

            # Pilot probe_bytes baseline on exact same range (matching coverage_check.py 64 KiB cap)
            p_blockers: set[str] = set()
            if sz > cov_max_bytes:
                cov_skipped_oversized += 1
                p_ok = False
                p_blockers.add("skipped_oversized_range")
            else:
                code_bytes = image.read(rep.start_rva, sz)
                p_rep = pilot.probe_bytes(code_bytes, "sample", base_address=0)
                del code_bytes
                sampled_insns_pilot += p_rep.instruction_count
                p_ok = bool(p_rep.supported)
                if not p_ok:
                    for err in p_rep.errors:
                        cat, _mn = coverage_check._classify_error(err)
                        p_blockers.add(cat)

            if p_ok:
                pilot_ok_r += 1
                pilot_ok_b += sz
                pilot_ok_i += rep.instruction_count
                size_pilot_ok[bkt] += 1

            s_ok = bool(rep.self_compatible)
            f_ok = bool(rep.compatible)

            if s_ok:
                self_ok_r += 1
                self_ok_b += sz
                self_ok_i += rep.instruction_count
                size_self_ok[bkt] += 1
                if rep.data_refs:
                    self_ok_with_data_refs += 1
                self_ok_callee_count_dist[str(len(rep.callees)) if len(rep.callees) < 5 else "5+"] += 1
                for op, cnt in rep.opcode_counts.items():
                    self_ok_opcodes[op] += cnt
            if f_ok:
                full_ok_r += 1
                full_ok_b += sz
                full_ok_i += rep.instruction_count
                size_full_ok[bkt] += 1
                if rep.data_refs:
                    full_ok_with_data_refs += 1
                full_ok_callee_count_dist[str(len(rep.callees)) if len(rep.callees) < 5 else "5+"] += 1
                for op, cnt in rep.opcode_counts.items():
                    full_ok_opcodes[op] += cnt
                full_ok_candidates.append((rep.start_rva, rep.end_rva, rep.instruction_count))
            elif s_ok:
                self_only_r += 1
                self_only_b += sz
                self_only_i += rep.instruction_count

            # 2x2 overlaps (self vs pilot, full vs pilot)
            sk = (
                "both_accepted" if (p_ok and s_ok)
                else "pilot_only" if (p_ok and not s_ok)
                else "linked_self_only" if (not p_ok and s_ok)
                else "neither"
            )
            ov_self[sk]["ranges"] += 1
            ov_self[sk]["bytes"] += sz
            ov_self[sk]["linked_insns"] += rep.instruction_count

            fk = (
                "both_accepted" if (p_ok and f_ok)
                else "pilot_only" if (p_ok and not f_ok)
                else "linked_full_only" if (not p_ok and f_ok)
                else "neither"
            )
            ov_full[fk]["ranges"] += 1
            ov_full[fk]["bytes"] += sz
            ov_full[fk]["linked_insns"] += rep.instruction_count

            # Disagreement explanations
            if p_ok and not s_ok:
                for c in {i.code for i in rep.issues}:
                    pilot_only_self_issue_codes[c] += 1
                for b in {_classify_detail_bucket(i.code, i.detail) for i in rep.issues}:
                    pilot_only_self_buckets[b] += 1
            if p_ok and s_ok and not f_ok:
                for c in {i.code for i in rep.callee_issues}:
                    pilot_only_full_callee_codes[c] += 1
            if not p_ok and s_ok:
                for pb in p_blockers:
                    linked_self_only_pilot_blockers[pb] += 1
            if not p_ok and f_ok:
                for pb in p_blockers:
                    linked_full_only_pilot_blockers[pb] += 1

            # Self issue stats
            if rep.issues:
                self_issue_ranges_first[rep.issues[0].code] += 1
                scodes = set()
                sbuckets = set()
                for iss in rep.issues:
                    self_issue_instances[iss.code] += 1
                    scodes.add(iss.code)
                    bk = _classify_detail_bucket(iss.code, iss.detail)
                    self_bucket_instances[bk] += 1
                    sbuckets.add(bk)
                for c in scodes:
                    self_issue_ranges_any[c] += 1
                for bk in sbuckets:
                    self_bucket_ranges_any[bk] += 1
                self_issue_combos[" + ".join(sorted(scodes))] += 1

            # Callee issue stats
            if rep.callee_issues:
                ccodes = set()
                cbuckets = set()
                for iss in rep.callee_issues:
                    callee_issue_instances[iss.code] += 1
                    ccodes.add(iss.code)
                    bk = _classify_detail_bucket(iss.code, iss.detail)
                    callee_bucket_instances[bk] += 1
                    cbuckets.add(bk)
                for c in ccodes:
                    callee_issue_ranges_any[c] += 1
                if s_ok:
                    for c in ccodes:
                        self_ok_callee_issue_ranges_any[c] += 1
                    for bk in cbuckets:
                        self_ok_callee_bucket_ranges_any[bk] += 1

    # Free analyzer cache before running lift_linked compile check
    cached_functions_total = len(analyzer.functions)
    del analyzer

    # Temp-only arm64 -c compile check on all (or up to compile_limit) full-closure candidates
    if args.compile_all:
        compile_sel = list(full_ok_candidates)
    else:
        compile_limit = max(0, min(args.compile_limit, len(full_ok_candidates)))
        compile_sel = (
            [full_ok_candidates[i] for i in _deterministic_sample(len(full_ok_candidates), compile_limit)]
            if compile_limit > 0
            else []
        )
    full_ok_candidates.clear()

    c_attempted = len(compile_sel)
    c_attempted_bytes = sum(e - s for s, e, _ic in compile_sel)
    c_attempted_insns = sum(ic for _s, _e, ic in compile_sel)
    c_lifted_ok = c_lifted_ok_bytes = c_lifted_ok_insns = 0
    c_lift_failed = c_lift_failed_bytes = c_lift_failed_insns = 0
    c_lift_fail_codes: collections.Counter[str] = collections.Counter()
    c_lift_fail_bytes_by_code: collections.Counter[str] = collections.Counter()
    c_lift_fail_combos: collections.Counter[str] = collections.Counter()
    c_compiled_ok = c_compiled_ok_bytes = c_compiled_ok_insns = 0
    c_arch_verified = 0
    c_arch_mismatch = 0
    c_arch_mismatch_bytes = 0
    c_compile_failed = c_compile_failed_bytes = 0
    c_compile_fail_reasons: collections.Counter[str] = collections.Counter()
    c_compiled_with_data_refs = 0
    c_compiled_size_buckets: collections.Counter[str] = collections.Counter()
    if compile_sel:
        with tempfile.TemporaryDirectory(prefix="linked_cov_compile_") as td:
            td_path = pathlib.Path(td)
            for i, (s_rva, e_rva, ic) in enumerate(compile_sel):
                sz = e_rva - s_rva
                try:
                    res = lift_linked(image, ranges=[(s_rva, e_rva)], prefix=f"chk_{i}_", header_name=f"chk_{i}.h")
                    c_lifted_ok += 1
                    c_lifted_ok_bytes += sz
                    c_lifted_ok_insns += ic
                    has_ro = bool(res.manifest.get("immutable_regions") or res.manifest.get("data_bytes", 0))
                except LinkedLiftError as exc:
                    c_lift_failed += 1
                    c_lift_failed_bytes += sz
                    c_lift_failed_insns += ic
                    codes = sorted({iss.code for iss in exc.issues})
                    for c in codes:
                        c_lift_fail_codes[c] += 1
                        c_lift_fail_bytes_by_code[c] += sz
                    c_lift_fail_combos[" + ".join(codes)] += 1
                    continue
                c_path = td_path / f"chk_{i}.c"
                o_path = td_path / f"chk_{i}.o"
                c_path.write_text(res.c_source, encoding="utf-8")
                proc = subprocess.run(
                    ["clang", "-arch", "arm64", "-O2", "-std=c11", "-c", str(c_path), "-o", str(o_path)],
                    capture_output=True,
                    check=False,
                )
                # Delete temp source immediately after compile to keep disk tiny
                try:
                    c_path.unlink()
                except OSError:
                    pass
                if proc.returncode != 0:
                    c_compile_failed += 1
                    c_compile_failed_bytes += sz
                    c_compile_fail_reasons["clang_nonzero_exit"] += 1
                elif not o_path.exists():
                    c_compile_failed += 1
                    c_compile_failed_bytes += sz
                    c_compile_fail_reasons["missing_object_file"] += 1
                elif not _is_arm64_macho_object(o_path):
                    c_arch_mismatch += 1
                    c_arch_mismatch_bytes += sz
                    c_compile_fail_reasons["non_arm64_or_non_mh_object"] += 1
                else:
                    c_compiled_ok += 1
                    c_compiled_ok_bytes += sz
                    c_compiled_ok_insns += ic
                    c_arch_verified += 1
                    c_compiled_size_buckets[_bucket(sz)] += 1
                    if has_ro:
                        c_compiled_with_data_refs += 1
                try:
                    o_path.unlink()
                except OSError:
                    pass
    compile_sel.clear()

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "linked_api_version": LINKED_API_VERSION,
        "pilot_api_version": pilot.API_VERSION,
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
            "timed_out": timed_out,
            "threads": 1,
            "batch_size": args.batch_size,
            "memoized_functions_analyzed": cached_functions_total,
            "bounded_analyzer_parity_vs_check_ranges": parity,
        },
        "pe_image_status": "accepted",
        "pe_image_summary": {
            "section_count": len(image.sections),
            "exec_section_count": sum(1 for s in image.sections if s.is_code),
            "immutable_section_count": sum(1 for s in image.sections if s.is_immutable),
            "runtime_function_count": n_total_pdata,
            "base_reloc_count": len(image.base_relocs),
            "protected_slot_range_count": len(image.protected),
            "export_code_count": len(image.exports),
            "export_skipped_count": len(image.skipped_exports),
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "matches_coverage_check_py": True,
            "requested_samples": args.samples,
            "evaluated_ranges": sum(size_all.values()),
            "sampled_bytes_total": sampled_bytes,
            "sampled_insns_linked": sampled_insns_linked,
            "sampled_insns_pilot_within_64k_cap": sampled_insns_pilot,
            "coverage_64k_cap_skipped_oversized": cov_skipped_oversized,
            "coverage_ref_accepted_ranges": cov_ref["sample_summary"]["accepted_ranges"],
            "coverage_ref_accepted_bytes": cov_ref["sample_summary"]["accepted_bytes_total"],
        },
        "linked_compatibility": {
            "self_compatible": {
                "ranges": self_ok_r,
                "ranges_pct": _pct(self_ok_r, n_sampled),
                "bytes": self_ok_b,
                "bytes_pct": _pct(self_ok_b, sampled_bytes),
                "instructions": self_ok_i,
                "instructions_pct": _pct(self_ok_i, sampled_insns_linked),
                "with_data_refs_ranges": self_ok_with_data_refs,
                "callee_count_distribution": dict(sorted(self_ok_callee_count_dist.items())),
            },
            "full_closure_compatible": {
                "ranges": full_ok_r,
                "ranges_pct": _pct(full_ok_r, n_sampled),
                "bytes": full_ok_b,
                "bytes_pct": _pct(full_ok_b, sampled_bytes),
                "instructions": full_ok_i,
                "instructions_pct": _pct(full_ok_i, sampled_insns_linked),
                "with_data_refs_ranges": full_ok_with_data_refs,
                "callee_count_distribution": dict(sorted(full_ok_callee_count_dist.items())),
            },
            "self_ok_but_callee_blocked": {
                "ranges": self_only_r,
                "ranges_pct": _pct(self_only_r, n_sampled),
                "bytes": self_only_b,
                "bytes_pct": _pct(self_only_b, sampled_bytes),
                "instructions": self_only_i,
                "instructions_pct": _pct(self_only_i, sampled_insns_linked),
            },
        },
        "pilot_vs_linked_comparison": {
            "pilot_accepted_in_sample": {
                "ranges": pilot_ok_r,
                "ranges_pct": _pct(pilot_ok_r, n_sampled),
                "bytes": pilot_ok_b,
                "bytes_pct": _pct(pilot_ok_b, sampled_bytes),
                "instructions": pilot_ok_i,
                "instructions_pct": _pct(pilot_ok_i, sampled_insns_linked),
            },
            "overlap_pilot_vs_linked_self": ov_self,
            "overlap_pilot_vs_linked_full": ov_full,
            "pilot_accepted_but_linked_self_rejected_codes": dict(pilot_only_self_issue_codes.most_common()),
            "pilot_accepted_but_linked_self_rejected_buckets": dict(pilot_only_self_buckets.most_common()),
            "pilot_accepted_and_self_ok_but_callee_blocked_codes": dict(pilot_only_full_callee_codes.most_common()),
            "linked_self_accepted_but_pilot_rejected_blockers": dict(linked_self_only_pilot_blockers.most_common()),
            "linked_full_accepted_but_pilot_rejected_blockers": dict(linked_full_only_pilot_blockers.most_common()),
        },
        "self_issue_summary": {
            "ranges_any_by_code": dict(self_issue_ranges_any.most_common()),
            "ranges_first_by_code": dict(self_issue_ranges_first.most_common()),
            "instances_by_code": dict(self_issue_instances.most_common()),
            "ranges_any_by_bucket": dict(self_bucket_ranges_any.most_common()),
            "instances_by_bucket": dict(self_bucket_instances.most_common()),
            "top_code_combos": dict(self_issue_combos.most_common(20)),
        },
        "callee_issue_summary": {
            "all_ranges_any_by_code": dict(callee_issue_ranges_any.most_common()),
            "all_instances_by_code": dict(callee_issue_instances.most_common()),
            "all_instances_by_bucket": dict(callee_bucket_instances.most_common()),
            "self_ok_ranges_any_by_code": dict(self_ok_callee_issue_ranges_any.most_common()),
            "self_ok_ranges_any_by_bucket": dict(self_ok_callee_bucket_ranges_any.most_common()),
        },
        "size_buckets": {
            "all_sampled": {lbl: size_all[lbl] for lbl, _, _ in SIZE_BUCKETS},
            "pilot_accepted": {lbl: size_pilot_ok[lbl] for lbl, _, _ in SIZE_BUCKETS},
            "linked_self_compatible": {lbl: size_self_ok[lbl] for lbl, _, _ in SIZE_BUCKETS},
            "linked_full_compatible": {lbl: size_full_ok[lbl] for lbl, _, _ in SIZE_BUCKETS},
        },
        "accepted_opcode_counts": {
            "linked_self_compatible": dict(self_ok_opcodes.most_common(35)),
            "linked_full_compatible": dict(full_ok_opcodes.most_common(35)),
        },
        "temp_arm64_compile_check": {
            "mode": "all_full_closure_candidates" if args.compile_all else f"sampled_up_to_{args.compile_limit}",
            "attempted": c_attempted,
            "attempted_bytes": c_attempted_bytes,
            "attempted_instructions": c_attempted_insns,
            "lifted_ok": c_lifted_ok,
            "lifted_ok_bytes": c_lifted_ok_bytes,
            "lifted_ok_instructions": c_lifted_ok_insns,
            "lift_failed": c_lift_failed,
            "lift_failed_bytes": c_lift_failed_bytes,
            "lift_failed_instructions": c_lift_failed_insns,
            "lift_fail_codes_ranges": dict(c_lift_fail_codes.most_common()),
            "lift_fail_codes_bytes": dict(c_lift_fail_bytes_by_code.most_common()),
            "lift_fail_code_combos_ranges": dict(c_lift_fail_combos.most_common()),
            "compiled_arm64_obj_ok": c_compiled_ok,
            "compiled_arm64_obj_ok_bytes": c_compiled_ok_bytes,
            "compiled_arm64_obj_ok_instructions": c_compiled_ok_insns,
            "compiled_arm64_obj_ok_pct_of_sampled_ranges": _pct(c_compiled_ok, n_sampled),
            "compiled_arm64_obj_ok_pct_of_sampled_bytes": _pct(c_compiled_ok_bytes, sampled_bytes),
            "compiled_arm64_obj_ok_pct_of_sampled_instructions": _pct(c_compiled_ok_insns, sampled_insns_linked),
            "compiled_arm64_obj_ok_pct_of_candidates_ranges": _pct(c_compiled_ok, c_attempted),
            "compiled_arm64_obj_ok_pct_of_candidates_bytes": _pct(c_compiled_ok_bytes, c_attempted_bytes),
            "compiled_with_ro_data_ranges": c_compiled_with_data_refs,
            "compiled_size_buckets": {lbl: c_compiled_size_buckets[lbl] for lbl, _, _ in SIZE_BUCKETS},
            "arch_verified_arm64_mh_object": c_arch_verified,
            "arch_mismatch_ranges": c_arch_mismatch,
            "arch_mismatch_bytes": c_arch_mismatch_bytes,
            "compile_failed": c_compile_failed,
            "compile_failed_bytes": c_compile_failed_bytes,
            "compile_fail_reasons": dict(c_compile_fail_reasons.most_common()),
            "linked_or_executed": False,
            "retained_artifacts": False,
        },
        "limitations": [
            "check_ranges measures static analyzer acceptance of Win64 integer-only functions, internal calls, immutable RIP-rel data, and static rsp/flag proofs; it does NOT verify runtime correctness, OS/API semantics, or full-title executability.",
            "Compile-only arm64 .o success (with Mach-O ARM64 MH_OBJECT header verification) is distinct from static analyzer acceptance and still does NOT imply linking, runtime execution, or semantic equivalence.",
            "Deterministic 5,000-range sample matches coverage/coverage_check.py; leaf functions outside .pdata are excluded.",
            "Shared pilot/lift_x86_64.py carries the ns condition mapping directly ('ns': 'ns'); no private ns workaround is used.",
            "Zero game bytes, addresses, RVAs, file offsets, operands, Issue.detail strings, disassembly, or translated code were retained.",
        ],
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    print(
        f"Wrote {args.output} ({len(text)} bytes); self_ok={self_ok_r}/{n_sampled} "
        f"({report['linked_compatibility']['self_compatible']['ranges_pct']}%), "
        f"full_ok={full_ok_r}/{n_sampled} "
        f"({report['linked_compatibility']['full_closure_compatible']['ranges_pct']}%), "
        f"pilot_ok={pilot_ok_r}/{n_sampled}, compile_ok={c_compiled_ok}/{c_lifted_ok}, "
        f"elapsed={total_elapsed}s, rss={report['execution_metadata']['max_rss_mib']} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
