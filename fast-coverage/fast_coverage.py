#!/usr/bin/env python3
"""Reusable, exact STRICT coverage runner (static-recomp/fast-coverage/).

Accelerates strict compatibility verification of `dispatch/dispatch.py` and any
dispatch-compatible successor adapter (e.g., `atomics/atomics.py`) on the
deterministic 5,000-range FDS `.pdata` sample while preserving exact decoded
reachability, instruction counts, self issue sets, `dispatch.closure()` argument
proofs, and `_stack_arguments()` checks.

Optimizations (prover skipping DISABLED to preserve exact decoded reachability):
  1. Never expands callees for roots that are already non-`self_compatible`
     (`dispatch.closure()` never runs `_closed()` when a root has own issues).
  2. Short-circuit DFS on `self_compatible` roots stops immediately upon hitting
     any callee with a non-`_DYNAMIC` blocker (or memoized `known_hard_bad`
     node, propagated strictly backward along the witnessed DFS path).
  3. Runs unmodified `self.closure([root])` verbatim whenever all reachable
     callees are clean or `_DYNAMIC`-only within `MAX_CLOSED_FUNCTIONS` (128),
     preserving `argument`/`checked` proofs and `_stack_arguments()`.
  4. O(log N) read-only caches for `immutable_regions`, `mutable_regions`,
     `_carve_reloc_holes`, and `_data_problem`, plus immediate release of heavy
     `CsInsn`/`stmts`/`states` caches after recording metadata.

Safety & hygiene guarantees:
- Fail-closed check of Florida Driving Sim `launcher-state.json`
  `executablePath` (`game_scarlett_master.exe`) and pinned SHA-256.
- STRICT mode only: zero conditional rules, zero synthetic targets.
- `--compile-changed` fails closed on invalid/mismatched baseline reports or
  sample specs and never treats lost ranges as carried forward based on totals.
- Optional temp-only `clang *bo.CFLAGS -c` + Mach-O ARM64 MH_OBJECT + manifest
  checks strictly on changed candidates (deleted immediately).
- Zero target bytes, addresses, RVAs, operands, raw diagnostics, disassembly,
  translated units, or object files retained.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import contextlib
import gc
import hashlib
import importlib.util
import json
import pathlib
import re
import resource
import struct
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
DEFAULT_ADAPTER = RECOMP_DIR / "dispatch" / "dispatch.py"
DEFAULT_BASELINE_REPORT = RECOMP_DIR / "linked-coverage" / "aggregate_report_dispatch.json"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
PRIOR_STRICT_SECONDS = 442.661
PRIOR_STRICT_RSS_MIB = 3770.62
PRIOR_SAMPLED_INSNS = 405211
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"

_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _fail_closed_target() -> Tuple[pathlib.Path, str]:
    if not LAUNCHER_STATE_PATH.is_file():
        raise RuntimeError("missing launcher-state.json")
    if not COVERAGE_REPORT_PATH.is_file():
        raise RuntimeError("missing coverage/aggregate_report.json")
    lstate = json.loads(LAUNCHER_STATE_PATH.read_text(encoding="utf-8"))
    exe_str = lstate.get("executablePath")
    if not exe_str:
        raise RuntimeError("launcher-state.json missing executablePath")
    exe_path = pathlib.Path(exe_str)
    if not exe_path.is_file():
        raise RuntimeError("target executable not found")
    if exe_path.name != EXPECTED_BASENAME:
        raise RuntimeError(f"target basename mismatch: {exe_path.name}")
    cov = json.loads(COVERAGE_REPORT_PATH.read_text(encoding="utf-8"))
    cov_sha = cov.get("target_identity", {}).get("sha256", "").lower()
    if cov_sha != EXPECTED_SHA256:
        raise RuntimeError("coverage report SHA-256 does not match pinned digest")
    h = hashlib.sha256()
    with exe_path.open("rb") as fh:
        while True:
            chunk = fh.read(8 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    actual_sha = h.hexdigest().lower()
    if actual_sha != EXPECTED_SHA256:
        raise RuntimeError(f"SHA-256 mismatch: got {actual_sha}, expected {EXPECTED_SHA256}")
    return exe_path, actual_sha


def _deterministic_sample(n_total: int, k: int) -> List[int]:
    if n_total == 0 or k <= 0:
        return []
    if k >= n_total:
        return list(range(n_total))
    if k == 1:
        return [n_total // 2]
    return [((i * (n_total - 1)) // (k - 1)) for i in range(k)]


def _is_arm64_macho_object(path: pathlib.Path) -> bool:
    try:
        with path.open("rb") as fh:
            hdr = fh.read(16)
        if len(hdr) < 16:
            return False
        magic, cputype, _sub, filetype = struct.unpack("<IIII", hdr)
        return magic == 0xFEEDFACF and cputype == 0x0100000C and filetype == 0x1
    except OSError:
        return False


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


def _dedup_codes(issues) -> Set[str]:
    codes = {i.code for i in issues}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return codes


def _load_adapter(adapter_path: pathlib.Path, mod_name: str = "_fast_cov_adapter"):
    """Load a dispatch-compatible adapter cleanly without leaking sys.modules/sys.path."""
    resolved = adapter_path.resolve()
    if not resolved.is_file():
        raise RuntimeError(f"adapter not found: {resolved}")
    before_mods = dict(sys.modules)
    before_path = list(sys.path)
    try:
        sys.path.insert(0, str(resolved.parent))
        spec = importlib.util.spec_from_file_location(mod_name, resolved)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before_mods)
        sys.path[:] = before_path
    for attr in ("PEImage", "Issue", "RangeReport", "LiftError", "CFLAGS", "cb", "check_ranges", "translate"):
        if not hasattr(mod, attr):
            raise RuntimeError(f"adapter {resolved.name} missing required attribute '{attr}'")
    return mod


def _validate_baseline_report(
    baseline_path: Optional[pathlib.Path],
    actual_sha: str,
    n_sampled: int,
    *,
    require_valid: bool,
) -> Optional[Dict[str, object]]:
    """Fail-closed baseline report validator (identity + sample spec + schema)."""
    if baseline_path is None:
        if require_valid:
            raise RuntimeError("baseline report is required when --compile-changed is set")
        return None
    if not baseline_path.is_file():
        if require_valid:
            raise RuntimeError(f"baseline report not found: {baseline_path}")
        return None
    rep = json.loads(baseline_path.read_text(encoding="utf-8"))
    if not isinstance(rep, dict):
        raise RuntimeError("baseline report is not a JSON object")
    b_sha = rep.get("target_identity", {}).get("sha256", "").lower()
    if b_sha != actual_sha:
        raise RuntimeError(f"baseline SHA-256 mismatch: {b_sha!r} != {actual_sha!r}")
    samp = rep.get("sampling", {})
    if samp.get("method") != EXPECTED_SAMPLING_METHOD:
        raise RuntimeError(f"baseline sampling method mismatch: {samp.get('method')!r}")
    if samp.get("matches_coverage_check_py") is not True:
        raise RuntimeError("baseline sampling does not assert matches_coverage_check_py=true")
    if int(samp.get("sampled_ranges", -1)) != n_sampled:
        raise RuntimeError(
            f"baseline sampled_ranges mismatch: {samp.get('sampled_ranges')} != {n_sampled}"
        )
    # Extract required baseline counts cleanly
    ds = rep.get("dispatch_strict_static_compatibility") or rep.get("strict_static_compatibility")
    if not isinstance(ds, dict) or "full_closure_ranges" not in ds or "full_closure_bytes" not in ds:
        raise RuntimeError("baseline report missing strict static compatibility fields")
    return rep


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


def _build_ro_cache(bo, image) -> Dict[str, object]:
    """Install O(log N) read-only region/reloc cache on bo.cb.mv (identical semantics)."""
    cmv = bo.cb.mv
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
        "orig_mut_reg": orig_mut_reg,
        "orig_carve": orig_carve,
    }


@contextlib.contextmanager
def _ro_data_problem_cache(bo, image, cache: Dict[str, object]):
    """Temporarily install O(log N) _data_problem cache ONLY (NO prover skipping!)."""
    analyzer_cls = bo.cb.CombinedAnalyzer
    orig_dp = analyzer_cls._data_problem

    def cached_dp(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
        if self.image is not image:
            return orig_dp(self, rva, size)
        sect = self.image.section_at(rva) if rva >= 0 else None
        if sect is None:
            return "unknown_data", f"0x{rva & ((1 << 64) - 1):x} is not inside a section"
        if sect.is_code:
            return "code_address", f"0x{rva:x} is in executable section {sect.name}"
        if sect.is_immutable:
            if not _contains_range(cache["imm_map"][sect.rva], cache["imm_starts"][sect.rva], rva, size):
                return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
            return None
        if bo.cb.mv.is_mutable_data_section(sect):
            if _overlaps_any(cache["prot_sorted"], cache["prot_starts"], rva, size):
                return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
            if self.image.has_base_reloc(rva, rva + size):
                return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
            if not _contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size):
                return "loader_data", f"0x{rva:x} crosses section end or loader-patched slot in {sect.name}"
            return None
        return "unsupported_section", f"0x{rva:x} is in unsupported section {sect.name} (flags=0x{sect.flags:08x})"

    analyzer_cls._data_problem = cached_dp
    try:
        yield
    finally:
        analyzer_cls._data_problem = orig_dp


def _detect_adapter_mnem_families(bo) -> Dict[str, frozenset[str]]:
    """Collect UNION of declared new-mnemonic sets, keeping per-family separation."""
    families: Dict[str, frozenset[str]] = {}
    atomic = getattr(bo, "ATOMIC_MNEMONICS", None)
    if atomic:
        families["atomic"] = frozenset(atomic)
    vector = getattr(bo, "NEW_MNEMONICS", None)
    if vector:
        families["vector"] = frozenset(vector)
    extra = getattr(bo, "EXTRA_MNEMONICS", None)
    if extra:
        families["extra"] = frozenset(extra)
    return families


def _detect_adapter_new_mnems(bo) -> Tuple[str, frozenset[str]]:
    """Return ('UNION(...)', union_frozenset) across all declared mnemonic families."""
    families = _detect_adapter_mnem_families(bo)
    if not families:
        return "", frozenset()
    union_set: Set[str] = set()
    attr_names: List[str] = []
    attr_map = {"atomic": "ATOMIC_MNEMONICS", "vector": "NEW_MNEMONICS", "extra": "EXTRA_MNEMONICS"}
    for key, vals in families.items():
        attr_names.append(attr_map.get(key, key))
        union_set.update(vals)
    label = attr_names[0] if len(attr_names) == 1 else f"UNION({','.join(attr_names)})"
    return label, frozenset(union_set)


def _make_fast_analyzer_cls(bo):
    """Create bounded fast subclass preserving dispatch.closure() and ALL provers verbatim."""
    base_cls = bo.cb.CombinedAnalyzer
    max_fns = getattr(getattr(bo, "linked", None), "MAX_FUNCTIONS", 4096)
    max_closed = getattr(bo, "MAX_CLOSED_FUNCTIONS", None)
    if max_closed is None:
        dp = getattr(bo, "dp", None) or getattr(bo, "dispatch", None)
        max_closed = getattr(dp, "MAX_CLOSED_FUNCTIONS", 128)

    class _FastStrictAnalyzer(base_cls):
        def __init__(self, image, stats: Dict[str, int]) -> None:
            super().__init__(image)
            self._stats = stats
            self._fn_meta: Dict[int, Tuple[int, int, Dict[str, int]]] = {}
            self._known_hard_bad: Set[int] = set()
            self._known_clean: Set[int] = set()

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
                if any(i.code not in _DYNAMIC_CODES for i in fn.issues):
                    self._known_hard_bad.add(rva)
                fn.insns.clear()
                fn.stmts.clear()
                fn.states.clear()
            return fn

        # NOTE: intentionally do NOT override closure() — preserves argument/checked proofs verbatim!

        def _mark_bad_path(self, node: int, parent: Dict[int, Optional[int]]) -> None:
            cur: Optional[int] = node
            while cur is not None and cur not in self._known_hard_bad:
                self._known_hard_bad.add(cur)
                cur = parent.get(cur)

        def check_range_fast(self, start: int, end: int):
            own: List = []
            fn = None
            callee_issues: List = []
            closure_fns: List = []
            sect = self.image.section_at(start) if isinstance(start, int) and start >= 0 else None
            if sect is None or not isinstance(end, int) or end <= start or end > sect.end:
                own.append(bo.Issue("bad_range", start if isinstance(start, int) else 0, "not a range inside one section"))
                self._stats["blocked_roots_skipped_closure"] += 1
                return bo.RangeReport(start, end, False, False, tuple(own), (), (), (), 0, {}), []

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

            if own:
                self._stats["blocked_roots_skipped_closure"] += 1
                _le, insn_cnt, counts = self._fn_meta[start]
                return bo.RangeReport(
                    start, end, False, False, tuple(own), (),
                    tuple(fn.targets), tuple(sorted(fn.data)), insn_cnt, dict(sorted(counts.items())),
                ), []

            if start in self._known_clean:
                self._stats["clean_roots_fast_hit"] += 1
                _le, insn_cnt, counts = self._fn_meta[start]
                return bo.RangeReport(
                    start, end, True, True, (), (),
                    tuple(fn.targets), tuple(sorted(fn.data)), insn_cnt, dict(sorted(counts.items())),
                ), [fn]

            visited: Set[int] = {start}
            parent: Dict[int, Optional[int]] = {start: None}
            stack: List[int] = list(fn.targets)
            for t in stack:
                if t not in parent:
                    parent[t] = start
            saw_dynamic = False
            hit_hard_bad = False
            hit_limit = False
            hard_witness_issue = None
            while stack:
                c = stack.pop()
                if c in visited:
                    continue
                if c in self._known_hard_bad:
                    hit_hard_bad = True
                    self._stats["short_circuit_callee_stops"] += 1
                    cfn = self.functions.get(c)
                    if cfn is not None and cfn.issues:
                        hard_witness_issue = next((i for i in cfn.issues if i.code not in _DYNAMIC_CODES), cfn.issues[0])
                    else:
                        hard_witness_issue = bo.Issue("callee_hard_blocked", c, "memoized non-dynamic callee blocker")
                    pnode = parent.get(c)
                    if pnode is not None and pnode != start:
                        self._mark_bad_path(pnode, parent)
                    break
                if c in self._known_clean:
                    visited.add(c)
                    continue
                visited.add(c)
                if len(visited) > max_fns:
                    hit_limit = True
                    self._stats["closure_limit_stops"] += 1
                    hard_witness_issue = bo.Issue("closure_limit", c, "exceeds MAX_FUNCTIONS")
                    break
                cfn = self.function(c)
                if c in self._known_hard_bad:
                    hit_hard_bad = True
                    self._stats["short_circuit_callee_stops"] += 1
                    hard_witness_issue = next((i for i in cfn.issues if i.code not in _DYNAMIC_CODES), cfn.issues[0])
                    pnode = parent.get(c)
                    if pnode is not None and pnode != start:
                        self._mark_bad_path(pnode, parent)
                    break
                if cfn.issues:
                    saw_dynamic = True
                for nxt in cfn.targets:
                    if nxt not in visited:
                        if nxt not in parent:
                            parent[nxt] = c
                        stack.append(nxt)

            if hit_hard_bad or hit_limit:
                callee_issues = [hard_witness_issue] if hard_witness_issue is not None else []
            elif saw_dynamic and len(visited) > max_closed:
                self._stats["dynamic_over_128_rejected"] += 1
                callee_issues = [bo.Issue("indirect_branch", start, "dynamic callees exceed MAX_CLOSED_FUNCTIONS")]
            else:
                self._stats["exact_closure_calls"] += 1
                try:
                    closure_fns = self.closure([start])
                    root_in_cl = next((f for f in closure_fns if f.rva == start), None)
                    callee_issues = [i for f in closure_fns if f is not fn and f is not root_in_cl for i in f.issues]
                    if not own and not callee_issues:
                        self._known_clean.add(start)
                except bo.LiftError as exc:
                    callee_issues = list(exc.issues)

            _le, insn_cnt, counts = self._fn_meta[start]
            return bo.RangeReport(
                start, end, not own and not callee_issues, not own,
                tuple(own), tuple(callee_issues),
                tuple(fn.targets), tuple(sorted(fn.data)), insn_cnt, dict(sorted(counts.items())),
            ), closure_fns

        def check_range(self, start: int, end: int):
            rep, _cl = self.check_range_fast(start, end)
            return rep

    return _FastStrictAnalyzer


def _verify_parity(bo, image, cache, sample_ranges: Sequence[Tuple[int, int]], k: int) -> Dict[str, object]:
    """Verify exact parity vs unmodified bo.check_ranges(). Clearly reports not_requested when k<=0."""
    if k <= 0 or not sample_ranges:
        return {
            "status": "not_requested",
            "subset_size": 0,
            "mismatches": None,
            "exact_match": None,
        }
    small = [(a, b) for a, b in sample_ranges if (b - a) <= 64]
    wide = [(a, b) for a, b in sample_ranges if 64 < (b - a) <= 512]
    k_small = min(len(small), max(1, (k * 2) // 3))
    k_wide = min(len(wide), k - k_small)
    subset = (
        [small[i] for i in _deterministic_sample(len(small), k_small)]
        + [wide[i] for i in _deterministic_sample(len(wide), k_wide)]
    )

    ref_reps = bo.check_ranges(image, subset)

    stats: Dict[str, int] = collections.Counter()
    fast_cls = _make_fast_analyzer_cls(bo)
    with _ro_data_problem_cache(bo, image, cache):
        fast_an = fast_cls(image, stats)
        fast_reps = [fast_an.check_range(a, b) for a, b in subset]

    mismatches = 0
    for r, f in zip(ref_reps, fast_reps):
        if (
            r.self_compatible != f.self_compatible
            or r.compatible != f.compatible
            or r.instruction_count != f.instruction_count
            or r.callees != f.callees
            or r.data_refs != f.data_refs
            or _dedup_codes(r.issues) != _dedup_codes(f.issues)
        ):
            mismatches += 1
    del ref_reps, fast_reps, fast_an
    gc.collect()
    if mismatches:
        raise RuntimeError(f"fast-coverage parity mismatch on {mismatches}/{len(subset)} ranges")
    return {
        "status": "verified_match",
        "subset_size": len(subset),
        "small_le_64b": k_small,
        "wide_65_512b": k_wide,
        "mismatches": 0,
        "exact_match": True,
    }


def _closure_has_any_mnem(an, cl_fns, mnems: frozenset[str]) -> bool:
    if not mnems:
        return False
    for f in cl_fns:
        meta = an._fn_meta.get(f.rva)
        if meta is not None and any(m in mnems for m in meta[2]):
            return True
    return False


def _closure_family_info(
    an,
    root_rva: int,
    cl_fns,
    families: Dict[str, frozenset[str]],
) -> Dict[str, object]:
    """Classify full closure (self + callees) across declared mnemonic families."""
    atomic_set = families.get("atomic", frozenset())
    vector_set = families.get("vector", frozenset())
    extra_set = families.get("extra", frozenset())

    self_atomic = self_vector = self_extra = False
    callee_atomic = callee_vector = callee_extra = False
    atomic_ops: collections.Counter[str] = collections.Counter()
    vector_ops: collections.Counter[str] = collections.Counter()
    extra_ops: collections.Counter[str] = collections.Counter()

    seen_rvas: Set[int] = set()
    for f in cl_fns:
        if f.rva in seen_rvas:
            continue
        seen_rvas.add(f.rva)
        meta = an._fn_meta.get(f.rva)
        if meta is None:
            continue
        counts = meta[2]
        is_self = (f.rva == root_rva)
        for m, cnt in counts.items():
            if m in atomic_set:
                atomic_ops[m] += cnt
                if is_self:
                    self_atomic = True
                else:
                    callee_atomic = True
            if m in vector_set:
                vector_ops[m] += cnt
                if is_self:
                    self_vector = True
                else:
                    callee_vector = True
            if m in extra_set:
                extra_ops[m] += cnt
                if is_self:
                    self_extra = True
                else:
                    callee_extra = True

    any_atomic = self_atomic or callee_atomic
    any_vector = self_vector or callee_vector
    any_extra = self_extra or callee_extra
    if any_atomic and any_vector:
        family = "both"
    elif any_atomic:
        family = "atomic_only"
    elif any_vector:
        family = "vector_only"
    elif any_extra:
        family = "extra_only"
    else:
        family = "neither_or_other"

    def _loc(s: bool, c: bool) -> str:
        if s and c:
            return "self_and_callee"
        if s:
            return "self_only"
        if c:
            return "callee_only"
        return "none"

    return {
        "family": family,
        "has_new": any_atomic or any_vector or any_extra,
        "atomic_location": _loc(self_atomic, callee_atomic),
        "vector_location": _loc(self_vector, callee_vector),
        "atomic_ops": dict(atomic_ops),
        "vector_ops": dict(vector_ops),
        "extra_ops": dict(extra_ops),
        "closure_fn_count": len(seen_rvas),
    }


def _run_fast_scan_in_memory(bo, exe_path: pathlib.Path, sample_ranges: Sequence[Tuple[int, int]]):
    """Run one complete fast strict scan in memory, returning (summary, per_root_records)."""
    image = bo.PEImage(exe_path)
    cache = _build_ro_cache(bo, image)
    stats: Dict[str, int] = collections.Counter()
    fast_cls = _make_fast_analyzer_cls(bo)
    families = _detect_adapter_mnem_families(bo)
    new_attr, new_mnems = _detect_adapter_new_mnems(bo)

    per_root: Dict[int, Tuple[bool, bool, int, Tuple[int, ...], Tuple[int, ...], Tuple[str, ...], Tuple[str, ...]]] = {}
    full_ok_info: Dict[int, Tuple[int, int, bool, Dict[str, object]]] = {}  # rva -> (size, insns, has_new_mnem, fam_info)
    self_issue_any: collections.Counter[str] = collections.Counter()
    callee_witness_any: collections.Counter[str] = collections.Counter()
    sampled_bytes = sampled_insns = 0
    self_r = self_b = self_i = 0
    full_r = full_b = full_i = 0
    self_only_r = self_only_b = 0

    t0 = time.monotonic()
    with _ro_data_problem_cache(bo, image, cache):
        an = fast_cls(image, stats)
        for a, b in sample_ranges:
            rep, cl_fns = an.check_range_fast(a, b)
            sz = b - a
            sampled_bytes += sz
            sampled_insns += rep.instruction_count
            issue_codes = tuple(sorted(_dedup_codes(rep.issues)))
            callee_codes = tuple(sorted(_dedup_codes(rep.callee_issues)))
            per_root[a] = (
                bool(rep.self_compatible),
                bool(rep.compatible),
                int(rep.instruction_count),
                tuple(rep.callees),
                tuple(rep.data_refs),
                issue_codes,
                callee_codes,
            )
            if rep.self_compatible:
                self_r += 1
                self_b += sz
                self_i += rep.instruction_count
            else:
                for c in issue_codes:
                    self_issue_any[c] += 1
            if rep.compatible:
                full_r += 1
                full_b += sz
                full_i += rep.instruction_count
                fam_info = _closure_family_info(an, a, cl_fns, families) if families else {
                    "family": "neither_or_other",
                    "has_new": False,
                    "atomic_location": "none",
                    "vector_location": "none",
                    "atomic_ops": {},
                    "vector_ops": {},
                    "extra_ops": {},
                    "closure_fn_count": len(cl_fns),
                }
                full_ok_info[a] = (sz, int(rep.instruction_count), bool(fam_info["has_new"]), fam_info)
            elif rep.self_compatible:
                self_only_r += 1
                self_only_b += sz
                for c in callee_codes:
                    callee_witness_any[c] += 1
        cached_fns = len(an.functions)
        hard_bad_fns = len(an._known_hard_bad)
        clean_fns = len(an._known_clean)
    elapsed = round(time.monotonic() - t0, 3)

    # Restore bo.cb.mv helpers cleanly
    bo.cb.mv.mutable_regions = cache["orig_mut_reg"]
    bo.cb.mv._carve_reloc_holes = cache["orig_carve"]
    del an
    gc.collect()

    return {
        "image": image,
        "elapsed": elapsed,
        "sampled_bytes": sampled_bytes,
        "sampled_insns": sampled_insns,
        "self_r": self_r, "self_b": self_b, "self_i": self_i,
        "full_r": full_r, "full_b": full_b, "full_i": full_i,
        "self_only_r": self_only_r, "self_only_b": self_only_b,
        "self_issue_any": self_issue_any,
        "callee_witness_any": callee_witness_any,
        "cached_fns": cached_fns,
        "hard_bad_fns": hard_bad_fns,
        "clean_fns": clean_fns,
        "stats": stats,
        "per_root": per_root,
        "full_ok_info": full_ok_info,
        "new_mnem_attr": new_attr,
        "new_mnem_count": len(new_mnems),
        "mnem_families": {k: sorted(v) for k, v in families.items()},
    }


def _summarize_family_bucket(
    rvas: Sequence[int],
    full_ok_info: Dict[int, Tuple[int, int, bool, Dict[str, object]]],
) -> Dict[str, object]:
    """Aggregate atomic/vector/both/other breakdown and mnemonic sums for a set of RVAs."""
    fam_ranges: collections.Counter[str] = collections.Counter()
    fam_bytes: collections.Counter[int] = collections.Counter()
    fam_insns: collections.Counter[int] = collections.Counter()
    atomic_loc: collections.Counter[str] = collections.Counter()
    vector_loc: collections.Counter[str] = collections.Counter()
    atomic_ops_total: collections.Counter[str] = collections.Counter()
    vector_ops_total: collections.Counter[str] = collections.Counter()
    atomic_ops_ranges: collections.Counter[str] = collections.Counter()
    vector_ops_ranges: collections.Counter[str] = collections.Counter()

    for r in rvas:
        sz, ic, _hn, fi = full_ok_info[r]
        fam = str(fi["family"])
        fam_ranges[fam] += 1
        fam_bytes[fam] += sz
        fam_insns[fam] += ic
        if fi["atomic_location"] != "none":
            atomic_loc[str(fi["atomic_location"])] += 1
        if fi["vector_location"] != "none":
            vector_loc[str(fi["vector_location"])] += 1
        for m, cnt in fi["atomic_ops"].items():
            atomic_ops_total[m] += cnt
            atomic_ops_ranges[m] += 1
        for m, cnt in fi["vector_ops"].items():
            vector_ops_total[m] += cnt
            vector_ops_ranges[m] += 1

    return {
        "total_ranges": len(rvas),
        "by_family": {
            fam: {
                "ranges": fam_ranges[fam],
                "bytes": fam_bytes[fam],
                "instructions": fam_insns[fam],
            }
            for fam in ("atomic_only", "vector_only", "both", "extra_only", "neither_or_other")
            if fam_ranges[fam] > 0
        },
        "atomic_closure_location_ranges": dict(atomic_loc.most_common()),
        "vector_closure_location_ranges": dict(vector_loc.most_common()),
        "atomic_mnemonic_sum_across_closures": dict(atomic_ops_total.most_common()),
        "atomic_mnemonic_ranges_containing": dict(atomic_ops_ranges.most_common()),
        "vector_mnemonic_sum_across_closures": dict(vector_ops_total.most_common()),
        "vector_mnemonic_ranges_containing": dict(vector_ops_ranges.most_common()),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--adapter", type=pathlib.Path, default=DEFAULT_ADAPTER,
                    help="Path to dispatch-compatible adapter (e.g., dispatch/dispatch.py or vector-extra/vector_extra.py).")
    ap.add_argument("--compare-adapter", type=pathlib.Path, default=None,
                    help="Reference adapter for exact range-by-range gain/loss comparison (required with --compile-changed for non-baseline adapters).")
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--parity-samples", type=int, default=30)
    ap.add_argument("--baseline-report", type=pathlib.Path, default=DEFAULT_BASELINE_REPORT)
    ap.add_argument("--compile-changed", action="store_true",
                    help="Fail-closed temp clang -arch arm64 -c check on changed strict candidates.")
    ap.add_argument("--max-compiles", type=int, default=500)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report_fast_dispatch_v2.json")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()
    is_baseline_adapter = (args.adapter.resolve() == DEFAULT_ADAPTER.resolve())
    if args.compile_changed and not is_baseline_adapter and args.compare_adapter is None:
        raise RuntimeError(
            "refusing --compile-changed for non-baseline adapter without --compare-adapter: "
            "exact range-by-range membership diff is required instead of inferring carry from counts"
        )

    bo = _load_adapter(args.adapter, mod_name="_fast_cov_target")
    adapter_label = str(args.adapter.name)
    adapter_api = str(getattr(bo, "API_VERSION", "unknown"))

    t_pe = time.monotonic()
    image = bo.PEImage(exe_path)
    pe_elapsed = round(time.monotonic() - t_pe, 3)

    t_cache = time.monotonic()
    cache = _build_ro_cache(bo, image)
    cache_elapsed = round(time.monotonic() - t_cache, 3)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = _deterministic_sample(len(all_rfs), args.samples)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)
    rva_to_end = {a: b for a, b in sample_ranges}

    # Fail-closed baseline report validation
    baseline_rep = _validate_baseline_report(
        args.baseline_report, actual_sha, n_sampled, require_valid=bool(args.compile_changed)
    )

    # Parity check against unmodified bo.check_ranges()
    t_par = time.monotonic()
    parity = _verify_parity(bo, image, cache, sample_ranges, args.parity_samples)
    par_elapsed = round(time.monotonic() - t_par, 3)

    # Restore before _run_fast_scan_in_memory builds its own clean cache
    bo.cb.mv.mutable_regions = cache["orig_mut_reg"]
    bo.cb.mv._carve_reloc_holes = cache["orig_carve"]
    del image, cache
    gc.collect()

    scan = _run_fast_scan_in_memory(bo, exe_path, sample_ranges)
    target_image = scan["image"]

    # Optional exact range-by-range comparison against --compare-adapter (prevents hiding lost ranges!)
    range_cmp: Dict[str, object] = {"status": "not_requested"}
    changed_candidates: List[Tuple[int, int, int, str]] = []
    unchanged_full_r = unchanged_full_b = 0
    lost_full_r = lost_full_b = 0
    ref_matches_baseline_exact = False
    gained_rvas: List[int] = []
    lost_rvas: List[int] = []
    all_full_rvas: List[int] = sorted(scan["full_ok_info"].keys())
    all_family_breakdown = _summarize_family_bucket(all_full_rvas, scan["full_ok_info"])
    gained_family_breakdown: Dict[str, object] = {"status": "not_requested"}

    if args.compare_adapter is not None:
        ref_bo = _load_adapter(args.compare_adapter, mod_name="_fast_cov_ref")
        ref_scan = _run_fast_scan_in_memory(ref_bo, exe_path, sample_ranges)
        ref_full = set(ref_scan["full_ok_info"].keys())
        tgt_full = set(scan["full_ok_info"].keys())
        both = ref_full & tgt_full
        lost = ref_full - tgt_full
        gained = tgt_full - ref_full
        lost_rvas = sorted(lost)
        gained_rvas = sorted(gained)
        unchanged_full_r = len(both)
        unchanged_full_b = sum(scan["full_ok_info"][r][0] for r in both)
        lost_full_r = len(lost)
        lost_full_b = sum(ref_scan["full_ok_info"][r][0] for r in lost)
        gained_b = sum(scan["full_ok_info"][r][0] for r in gained)
        gained_i = sum(scan["full_ok_info"][r][1] for r in gained)
        for r in gained_rvas:
            sz, ic, _hn, fi = scan["full_ok_info"][r]
            changed_candidates.append((r, rva_to_end[r], ic, str(fi["family"])))

        # Self-compatible range-by-range diff
        ref_self_set = {r for r, rec in ref_scan["per_root"].items() if rec[0]}
        tgt_self_set = {r for r, rec in scan["per_root"].items() if rec[0]}
        self_both = ref_self_set & tgt_self_set
        self_lost = ref_self_set - tgt_self_set
        self_gained = tgt_self_set - ref_self_set

        # Aggregate regression details (strictly zero RVAs)
        lost_self_codes: collections.Counter[str] = collections.Counter()
        lost_callee_codes: collections.Counter[str] = collections.Counter()
        lost_self_failed = 0
        lost_callee_only_failed = 0
        lost_full_i = 0
        for r in lost_rvas:
            lost_full_i += ref_scan["full_ok_info"][r][1]
            t_self, _t_full, _t_ic, _t_cal, _t_data, t_icodes, t_ccodes = scan["per_root"][r]
            if not t_self:
                lost_self_failed += 1
                for c in t_icodes:
                    lost_self_codes[c] += 1
            else:
                lost_callee_only_failed += 1
                for c in t_ccodes:
                    lost_callee_codes[c] += 1

        # Self issue code deltas (target - ref)
        all_codes = sorted(set(ref_scan["self_issue_any"].keys()) | set(scan["self_issue_any"].keys()))
        self_issue_delta = {
            c: scan["self_issue_any"][c] - ref_scan["self_issue_any"][c]
            for c in all_codes
            if scan["self_issue_any"][c] != ref_scan["self_issue_any"][c]
        }

        ref_full_b = ref_scan["full_b"]
        ref_self_r = ref_scan["self_r"]
        ref_self_b = ref_scan["self_b"]
        ref_insns = ref_scan["sampled_insns"]
        ref_elapsed = ref_scan["elapsed"]
        gained_family_breakdown = _summarize_family_bucket(gained_rvas, scan["full_ok_info"])
        range_cmp = {
            "status": "exact_range_by_range_in_memory",
            "compare_adapter": args.compare_adapter.name,
            "ref_elapsed_seconds": ref_elapsed,
            "ref_sampled_instructions": ref_insns,
            "tgt_sampled_instructions": scan["sampled_insns"],
            "sampled_instructions_delta": scan["sampled_insns"] - ref_insns,
            "ref_self_ranges": ref_self_r,
            "ref_self_bytes": ref_self_b,
            "tgt_self_ranges": scan["self_r"],
            "tgt_self_bytes": scan["self_b"],
            "self_both_ranges": len(self_both),
            "self_lost_ranges": len(self_lost),
            "self_gained_ranges": len(self_gained),
            "self_issue_code_delta_tgt_minus_ref": self_issue_delta,
            "ref_full_ranges": len(ref_full),
            "ref_full_bytes": ref_full_b,
            "ref_matches_dispatch_baseline_exact": False,  # updated after baseline_rep check
            "both_ranges": len(both),
            "both_bytes": unchanged_full_b,
            "lost_ranges": lost_full_r,
            "lost_bytes": lost_full_b,
            "lost_instructions": lost_full_i,
            "lost_details": {
                "lost_self_failed_ranges": lost_self_failed,
                "lost_self_issue_codes": dict(lost_self_codes.most_common()),
                "lost_callee_only_failed_ranges": lost_callee_only_failed,
                "lost_callee_witness_codes": dict(lost_callee_codes.most_common()),
            },
            "gained_ranges": len(gained),
            "gained_bytes": gained_b,
            "gained_instructions": gained_i,
            "gained_family_breakdown": gained_family_breakdown,
        }
        del ref_scan, ref_bo
        gc.collect()
    else:
        for r in all_full_rvas:
            sz, ic, has_new, fi = scan["full_ok_info"][r]
            if has_new:
                changed_candidates.append((r, rva_to_end[r], ic, str(fi["family"])))
            else:
                unchanged_full_r += 1
                unchanged_full_b += sz

    # Baseline check vs validated baseline report
    base_check: Dict[str, object] = {"status": "no_baseline_report"}
    if baseline_rep is not None:
        ds = baseline_rep.get("dispatch_strict_static_compatibility") or baseline_rep.get("strict_static_compatibility")
        ct = baseline_rep.get("combined_strict_total_vs_663", {})
        b_self = int(ds.get("self_compatible_ranges", -1))
        b_full = int(ds.get("full_closure_ranges", -1))
        b_full_b = int(ds.get("full_closure_bytes", -1))
        b_comp = int(ct.get("compiled_arm64_obj_ok_ranges", -1))
        b_comp_b = int(ct.get("compiled_arm64_obj_ok_bytes", -1))
        exact_totals_match = (
            scan["self_r"] == b_self and scan["full_r"] == b_full and scan["full_b"] == b_full_b
        )
        # Never treat ranges as carried solely on totals: non-baseline adapters MUST use --compare-adapter!
        if args.compare_adapter is not None:
            ref_matches_baseline_exact = (
                range_cmp["ref_full_ranges"] == b_full
                and range_cmp["ref_full_bytes"] == b_full_b
                and range_cmp["ref_self_ranges"] == b_self
                and range_cmp["ref_sampled_instructions"] == PRIOR_SAMPLED_INSNS
            )
            range_cmp["ref_matches_dispatch_baseline_exact"] = ref_matches_baseline_exact
            if ref_matches_baseline_exact and lost_full_r == 0:
                carry_safe = True
                carry_note = "verified_by_compare_adapter_set_diff_zero_regressions"
            elif ref_matches_baseline_exact and lost_full_r > 0:
                carry_safe = False
                carry_note = "compare_adapter_matched_baseline_but_regressions_present_cannot_blindly_carry_all_668"
            else:
                carry_safe = False
                carry_note = "compare_adapter_mismatch_against_baseline"
        elif is_baseline_adapter:
            carry_safe = (unchanged_full_r == b_full and unchanged_full_b == b_full_b)
            carry_note = (
                "baseline_adapter_unchanged_set_matches_baseline"
                if carry_safe
                else "NOT_SAFE_TO_CARRY_WITHOUT_COMPARE_ADAPTER"
            )
        else:
            carry_safe = False
            carry_note = "NON_BASELINE_ADAPTER_REQUIRES_COMPARE_ADAPTER"
        base_check = {
            "baseline_report": args.baseline_report.name,
            "baseline_self_ranges": b_self,
            "baseline_full_ranges": b_full,
            "baseline_full_bytes": b_full_b,
            "baseline_compiled_carried_ranges": b_comp,
            "baseline_compiled_carried_bytes": b_comp_b,
            "delta_self_ranges": scan["self_r"] - b_self,
            "delta_full_ranges": scan["full_r"] - b_full,
            "delta_full_bytes": scan["full_b"] - b_full_b,
            "unchanged_static_ranges": unchanged_full_r,
            "unchanged_static_bytes": unchanged_full_b,
            "lost_ranges_vs_compare_adapter": lost_full_r if args.compare_adapter else None,
            "carry_forward_safe": carry_safe,
            "carry_forward_note": carry_note,
            "carried_compiled_lower_bound": max(0, b_comp - lost_full_r) if (args.compare_adapter and ref_matches_baseline_exact) else None,
            "carried_compiled_upper_bound": b_comp if (args.compare_adapter and ref_matches_baseline_exact) else None,
            "exact_match_to_dispatch_baseline": exact_totals_match and scan["sampled_insns"] == PRIOR_SAMPLED_INSNS,
        }

    # Optional changed-only temp clang -arch arm64 -c verification (fails closed!)
    compile_summary: Dict[str, object] = {"status": "skipped_use_--compile-changed"}
    if args.compile_changed:
        if baseline_rep is None:
            raise RuntimeError("refusing --compile-changed: baseline report is required")
        if not is_baseline_adapter and args.compare_adapter is None:
            raise RuntimeError("refusing --compile-changed: non-baseline adapter requires --compare-adapter")
        if not base_check.get("carry_forward_safe", False):
            # Allow compiling gained candidates when compare_adapter matched baseline but had regressions,
            # while clearly marking carry_forward_safe=False in the report!
            if not (args.compare_adapter is not None and ref_matches_baseline_exact):
                raise RuntimeError(
                    "refusing --compile-changed: baseline is invalid or compare-adapter does not match baseline "
                    "(pass --compare-adapter static-recomp/dispatch/dispatch.py for exact range-by-range diff)"
                )
        total_ch = len(changed_candidates)
        is_sub = total_ch > args.max_compiles
        sel = (
            [changed_candidates[i] for i in _deterministic_sample(total_ch, args.max_compiles)]
            if is_sub
            else list(changed_candidates)
        )
        c_att_r = len(sel)
        c_att_b = sum(b - a for a, b, _ic, _fm in sel)
        c_lift_ok = c_lift_fail = c_lift_fail_b = 0
        c_lift_codes: collections.Counter[str] = collections.Counter()
        c_ok = c_ok_b = c_ok_i = 0
        c_arch_ok = c_arch_mismatch = c_comp_fail = 0
        c_zero_embed = c_zero_ro_array = c_sha_ok = c_non_cond = c_budgets_ok = 0
        c_atomic_insns_sum = c_fence_insns_sum = c_ve_insns_sum = 0
        c_translators: collections.Counter[str] = collections.Counter()
        c_api_versions: collections.Counter[str] = collections.Counter()
        fam_comp: Dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        fam_lift_fail_codes: Dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        cflags_c = [*bo.CFLAGS, "-c"]
        with tempfile.TemporaryDirectory(prefix="fast_cov_c_") as td:
            td_path = pathlib.Path(td)
            for i, (a, b, ic, fam) in enumerate(sel):
                sz = b - a
                fam_comp[fam]["attempted_ranges"] += 1
                fam_comp[fam]["attempted_bytes"] += sz
                try:
                    res = bo.translate(target_image, ranges=[(a, b)], prefix=f"fc_{i}_", header_name=f"fc_{i}.h")
                    c_lift_ok += 1
                    fam_comp[fam]["lifted_ok"] += 1
                except bo.LiftError as exc:
                    c_lift_fail += 1
                    c_lift_fail_b += sz
                    fam_comp[fam]["lift_failed"] += 1
                    fam_comp[fam]["lift_failed_bytes"] += sz
                    for c in sorted(_dedup_codes(exc.issues)):
                        c_lift_codes[c] += 1
                        fam_lift_fail_codes[fam][c] += 1
                    continue
                except RuntimeError:
                    c_lift_fail += 1
                    c_lift_fail_b += sz
                    fam_comp[fam]["lift_failed"] += 1
                    fam_comp[fam]["lift_failed_bytes"] += sz
                    c_lift_codes["runtime_error_codegen"] += 1
                    fam_lift_fail_codes[fam]["runtime_error_codegen"] += 1
                    continue
                mf = res.manifest
                c_translators[str(mf.get("translator", "unknown"))] += 1
                c_api_versions[str(mf.get("api_version", "unknown"))] += 1
                c_atomic_insns_sum += int(mf.get("atomic_instructions", 0) or 0)
                c_fence_insns_sum += int(mf.get("fence_instructions", 0) or 0)
                c_ve_insns_sum += int(mf.get("vector_extra_instructions", 0) or 0)
                if mf.get("embedded_data_bytes") == 0:
                    c_zero_embed += 1
                if "static const _Alignas(16) uint8_t x64_ro_" not in res.c_source:
                    c_zero_ro_array += 1
                if mf.get("pe_sha256") == actual_sha:
                    c_sha_ok += 1
                if mf.get("conditional", False) is False:
                    c_non_cond += 1
                m_raw = int(mf.get("mutable_raw_bytes_total", -1))
                m_virt = int(mf.get("mutable_virtual_bytes_total", -1))
                if 0 <= m_raw <= bo.cb.MAX_MUTABLE_BYTES and 0 <= m_virt <= bo.cb.MAX_MUTABLE_VIRTUAL_BYTES:
                    c_budgets_ok += 1
                cp = td_path / f"fc_{i}.c"
                op = td_path / f"fc_{i}.o"
                cp.write_text(res.c_source, encoding="utf-8")
                proc = subprocess.run(["clang", *cflags_c, str(cp), "-o", str(op)], capture_output=True, check=False)
                try:
                    cp.unlink()
                except OSError:
                    pass
                if proc.returncode == 0 and op.exists():
                    if _is_arm64_macho_object(op):
                        c_ok += 1
                        c_ok_b += sz
                        c_ok_i += ic
                        c_arch_ok += 1
                        fam_comp[fam]["compiled_ok"] += 1
                        fam_comp[fam]["compiled_ok_bytes"] += sz
                        fam_comp[fam]["compiled_ok_instructions"] += ic
                    else:
                        c_arch_mismatch += 1
                        fam_comp[fam]["arch_mismatch"] += 1
                else:
                    c_comp_fail += 1
                    fam_comp[fam]["compile_failed"] += 1
                try:
                    op.unlink()
                except OSError:
                    pass
        compile_summary = {
            "status": "completed",
            "compile_flags": cflags_c,
            "change_detection": "compare_adapter_set_diff" if args.compare_adapter else f"mnemonic_set:{scan['new_mnem_attr']}",
            "carry_forward_safe": bool(base_check.get("carry_forward_safe", False)),
            "total_changed_candidates": total_ch,
            "is_tested_subset": is_sub,
            "attempted_ranges": c_att_r,
            "attempted_bytes": c_att_b,
            "lifted_ok": c_lift_ok,
            "lift_failed": c_lift_fail,
            "lift_failed_bytes": c_lift_fail_b,
            "lift_fail_codes": dict(c_lift_codes.most_common()),
            "compiled_arm64_obj_ok": c_ok,
            "compiled_arm64_obj_ok_bytes": c_ok_b,
            "compiled_arm64_obj_ok_instructions": c_ok_i,
            "arch_verified_arm64_mh_object": c_arch_ok,
            "arch_mismatch": c_arch_mismatch,
            "compile_failed": c_comp_fail,
            "by_family": {
                fam: {
                    **dict(fam_comp[fam]),
                    "lift_fail_codes": dict(fam_lift_fail_codes[fam].most_common()),
                }
                for fam in ("atomic_only", "vector_only", "both", "extra_only", "neither_or_other")
                if fam in fam_comp
            },
            "manifest_checks": {
                "conditional_false_ok": c_non_cond,
                "zero_embedded_ok": c_zero_embed,
                "zero_embedded_ro_array_ok": c_zero_ro_array,
                "pe_sha256_match_ok": c_sha_ok,
                "within_both_budgets_ok": c_budgets_ok,
                "translators": dict(c_translators),
                "api_versions": dict(c_api_versions),
                "atomic_instructions_sum": c_atomic_insns_sum,
                "fence_instructions_sum": c_fence_insns_sum,
                "vector_extra_instructions_sum": c_ve_insns_sum,
            },
        }

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    max_rss_mib = round(max_rss_bytes / (1024 * 1024), 2)
    total_elapsed = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 2,
        "report_kind": "fast_coverage_strict_exact_provers",
        "prover_skip_enabled": False,
        "adapter": {
            "filename": adapter_label,
            "api_version": adapter_api,
            "detected_new_mnems_attr": scan["new_mnem_attr"] or None,
            "detected_new_mnems_count": scan["new_mnem_count"],
            "detected_mnem_families": scan["mnem_families"],
            "mode": "strict_only_no_conditional_rules",
        },
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "benchmark": {
            "pe_load_seconds": pe_elapsed,
            "ro_cache_build_seconds": cache_elapsed,
            "parity_check_seconds": par_elapsed,
            "strict_pass_elapsed_seconds": scan["elapsed"],
            "total_elapsed_seconds": total_elapsed,
            "prior_dispatch_strict_seconds": PRIOR_STRICT_SECONDS,
            "strict_speedup_vs_prior_dispatch": round(PRIOR_STRICT_SECONDS / scan["elapsed"], 2) if scan["elapsed"] else None,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": max_rss_mib,
            "prior_dispatch_rss_mib": PRIOR_STRICT_RSS_MIB,
            "threads": 1,
            "parity_vs_unmodified_check_ranges": parity,
        },
        "optimization_counters": {
            "memoized_functions_analyzed": scan["cached_fns"],
            "known_hard_bad_functions": scan["hard_bad_fns"],
            "known_clean_roots": scan["clean_fns"],
            "blocked_roots_skipped_closure": scan["stats"]["blocked_roots_skipped_closure"],
            "short_circuit_callee_stops": scan["stats"]["short_circuit_callee_stops"],
            "closure_limit_stops": scan["stats"]["closure_limit_stops"],
            "dynamic_over_128_rejected": scan["stats"]["dynamic_over_128_rejected"],
            "exact_closure_calls": scan["stats"]["exact_closure_calls"],
            "clean_roots_fast_hit": scan["stats"]["clean_roots_fast_hit"],
        },
        "sampling": {
            "method": EXPECTED_SAMPLING_METHOD,
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": scan["sampled_bytes"],
            "sampled_instructions": scan["sampled_insns"],
            "prior_dispatch_sampled_instructions": PRIOR_SAMPLED_INSNS,
            "sampled_instructions_match_prior": (scan["sampled_insns"] == PRIOR_SAMPLED_INSNS),
        },
        "strict_static_compatibility": {
            "self_compatible_ranges": scan["self_r"],
            "self_compatible_pct": _pct(scan["self_r"], n_sampled),
            "self_compatible_bytes": scan["self_b"],
            "self_compatible_bytes_pct": _pct(scan["self_b"], scan["sampled_bytes"]),
            "full_closure_ranges": scan["full_r"],
            "full_closure_pct": _pct(scan["full_r"], n_sampled),
            "full_closure_bytes": scan["full_b"],
            "full_closure_bytes_pct": _pct(scan["full_b"], scan["sampled_bytes"]),
            "full_closure_instructions": scan["full_i"],
            "self_ok_but_callee_blocked_ranges": scan["self_only_r"],
            "self_ok_but_callee_blocked_bytes": scan["self_only_b"],
            "all_full_closure_family_breakdown": all_family_breakdown,
        },
        "range_by_range_adapter_comparison": range_cmp,
        "baseline_comparison": base_check,
        "changed_only_compile_check": compile_summary,
        "remaining_blockers_witness_summary": {
            "self_ranges_any_dedup": dict(scan["self_issue_any"].most_common()),
            "callee_first_witness_on_self_ok_ranges": dict(scan["callee_witness_any"].most_common()),
            "note": "With prover skipping disabled, self_ranges_any_dedup and sampled_instructions match dispatch exactly. Only callee_first_witness reflects DFS short-circuiting.",
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "linked_or_executed": False,
            "retained_title_code_or_bytes_or_addresses": False,
            "retained_translated_units_or_objects": False,
        },
        "limitations": [
            "Prover skipping is disabled so decoded reachability, sampled_instructions, and self issue sets match unmodified dispatch.",
            "Short-circuit DFS records only the first non-_DYNAMIC callee blocker witness rather than exhaustive transitive callee issue histograms.",
            "When --parity-samples 0 is used, parity status is explicitly 'not_requested' (not verified).",
            "Compile-only arm64 -c verification with Mach-O MH_OBJECT checks does not verify runtime execution, linking, or Win64 OS/API behavior.",
        ],
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    p_desc = parity["status"] if parity["status"] != "verified_match" else f"verified_match(0/{parity['subset_size']})"
    print(
        f"Wrote {args.output} ({len(text)} bytes); "
        f"self={scan['self_r']}, full={scan['full_r']} ({scan['full_b']} B), "
        f"insns={scan['sampled_insns']} (match_405211={scan['sampled_insns'] == PRIOR_SAMPLED_INSNS}), "
        f"strict={scan['elapsed']}s ({report['benchmark']['strict_speedup_vs_prior_dispatch']}x), "
        f"rss={max_rss_mib} MiB, parity={p_desc}, hygiene={hyg['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
