#!/usr/bin/env python3
"""Aggregate dependency-graph completeness check (static-recomp/unit-coverage/).

Evaluates the identical deterministic 5,000-range FDS `.pdata` sample through
`imports.Program` + frozen `vector-extra/vector_extra.py` v1.0 (`rules=None`,
NO Unproven proxy shim — uses the source-fixed top-level `Unproven` export).

Follows out-of-sample dependencies transitively with bounded traversal and
memoized read-only metadata, failing closed on missing, impossible, refused,
unsupported, or over-limit nodes.

Distinguishes strictly (NEVER sums with strict full-closure coverage):
  1. Verified independent object units (separate prior report reference only).
  2. Static complete dependency graphs (all reachable nodes accepted as Unit
     or supported ImportUnit, zero impossible/refused/over-limit nodes).
  3. Entry-signature linkability (`tail_reach <= linked.ARG_LIMIT` vs `>`).
  4. Unresolved / refused / impossible / over-limit graphs.
  5. Single-blocker upper-bound opportunities for future compiler/import work.

Aggregate counts ONLY: zero title bytes, code, addresses, RVAs, symbols,
DLL/import names, diagnostics, translated C, or per-root details retained.
"""

from __future__ import annotations

import bisect
import collections
import contextlib
import dataclasses
import gc
import hashlib
import importlib.util
import json
import pathlib
import re
import resource
import statistics
import sys
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
VECTOR_EXTRA_PATH = RECOMP_DIR / "vector-extra" / "vector_extra.py"
IMPORTS_PATH = RECOMP_DIR / "imports" / "imports.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"
PRIOR_UNIT_REPORT_PATH = HERE / "aggregate_report_unit_coverage.json"
STRICT_VE_REPORT_PATH = RECOMP_DIR / "fast-coverage" / "aggregate_report_vector_extra.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"
SAMPLE_COUNT = 5000

MAX_GRAPH_NODES = 4096          # matches linked.MAX_FUNCTIONS
MAX_TOTAL_UNIQUE_NODES = 120000 # hard safety cap on unique analyzed functions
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


def _load_private_module(path: pathlib.Path, mod_name: str):
    resolved = path.resolve()
    if not resolved.is_file():
        raise RuntimeError(f"module not found: {resolved}")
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
    return mod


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


def _build_ro_region_cache(ve, image) -> Dict[str, object]:
    mv = ve.cb.mv
    imm_map: Dict[int, List[Tuple[int, int]]] = {}
    imm_starts: Dict[int, List[int]] = {}
    mut_map: Dict[int, List[Tuple[int, int]]] = {}
    mut_starts: Dict[int, List[int]] = {}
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
    return {
        "imm_map": imm_map,
        "imm_starts": imm_starts,
        "mut_map": mut_map,
        "mut_starts": mut_starts,
        "prot_sorted": prot_sorted,
        "prot_starts": prot_starts,
    }


@contextlib.contextmanager
def _install_ro_region_lookup_cache(ve, image, cache: Dict[str, object]):
    mv = ve.cb.mv
    orig_mut_reg = mv.mutable_regions
    orig_imm_reg = image.immutable_regions

    def cached_mut_reg(img, sect):
        if img is image and sect.rva in cache["mut_map"]:
            return cache["mut_map"][sect.rva]
        return orig_mut_reg(img, sect)

    def cached_imm_reg(sect):
        if sect.rva in cache["imm_map"]:
            return cache["imm_map"][sect.rva]
        return orig_imm_reg(sect)

    mv.mutable_regions = cached_mut_reg
    image.immutable_regions = cached_imm_reg
    try:
        yield
    finally:
        mv.mutable_regions = orig_mut_reg
        image.immutable_regions = orig_imm_reg


def _make_cached_data_analyzer_cls(ve, image, cache: Dict[str, object]):
    base_cls = ve.cb.CombinedAnalyzer
    mv = ve.cb.mv
    orig_dp = base_cls._data_problem

    class _CachedDataProblemAnalyzer(base_cls):
        def _data_problem(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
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
            if mv.is_mutable_data_section(sect):
                if _overlaps_any(cache["prot_sorted"], cache["prot_starts"], rva, size):
                    return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
                if self.image.has_base_reloc(rva, rva + size):
                    return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
                if not _contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size):
                    return "loader_data", f"0x{rva:x} crosses section end or loader-patched slot in {sect.name}"
                return None
            return "unsupported_section", f"0x{rva:x} is in unsupported section {sect.name} (flags=0x{sect.flags:08x})"

    return _CachedDataProblemAnalyzer


def _dedup_codes_from_issues(issues) -> Tuple[str, ...]:
    codes = {i.code for i in issues}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return tuple(sorted(codes))


def _hygiene_check(text: str, allowed_sha256: str) -> Dict[str, object]:
    scrubbed = text.replace(allowed_sha256, "<SHA256>")
    hex_tokens = re.findall(r"\b0x[0-9a-fA-F]{4,}\b", scrubbed)
    imagebase_hit = "140000000" in scrubbed
    local_path_hit = ("GTA6" in scrubbed) or ("CYBERLEEK" in scrubbed) or ("/Users/" in scrubbed)
    dll_hit = bool(re.search(r"\.dll\b", scrubbed, re.IGNORECASE))
    return {
        "hex_tokens_found": len(hex_tokens),
        "image_base_present": imagebase_hit,
        "local_path_present": local_path_hit,
        "dll_name_present": dll_hit,
        "passed": (len(hex_tokens) == 0 and not imagebase_hit and not local_path_hit and not dll_hit),
    }


@dataclasses.dataclass(frozen=True)
class _NodeInfo:
    kind: str                       # "unit" | "import_ok" | "refused" | "impossible" | "over_total_cap"
    requires: Tuple[int, ...]       # code targets + import slots
    tails: Tuple[int, ...]          # tail-jump code targets
    reach: int                      # stack bytes read/written above return addr
    impossible: Tuple[int, ...]     # non-import targets failing modules.py possible(t)
    issue_codes: Tuple[str, ...]    # deduped issue codes (empty for unit/import_ok)
    conditional: bool = False


def _size_bucket(n: int) -> str:
    if n <= 1:
        return "1"
    if n <= 4:
        return "2-4"
    if n <= 16:
        return "5-16"
    if n <= 64:
        return "17-64"
    if n <= 256:
        return "65-256"
    return "257+"


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    ve = _load_private_module(VECTOR_EXTRA_PATH, "_dg_vector_extra")
    imp = _load_private_module(IMPORTS_PATH, "_dg_imports")

    # NO SHIM: verify source-fixed top-level Unproven export directly!
    if not hasattr(ve, "Unproven"):
        raise RuntimeError("vector_extra.py missing top-level Unproven export")
    if not (ve.Unproven is ve.dp.Unproven is ve.ct.Unproven is ve.jump_tables.Unproven):
        raise RuntimeError("vector_extra.Unproven does not match dp/ct/jump_tables.Unproven")

    t_pe = time.monotonic()
    image = ve.PEImage(exe_path)
    pe_load_s = round(time.monotonic() - t_pe, 3)

    t_cache = time.monotonic()
    ro_cache = _build_ro_region_cache(ve, image)
    cache_s = round(time.monotonic() - t_cache, 3)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = _deterministic_sample(len(all_rfs), SAMPLE_COUNT)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)
    sampled_bytes = sum(b - a for a, b in sample_ranges)

    cached_an_cls = _make_cached_data_analyzer_cls(ve, image, ro_cache)
    node_cache: Dict[int, _NodeInfo] = {}
    import_table = None
    arg_limit = ve.linked.ARG_LIMIT
    wrapper_args = ve.linked.WRAPPER_ARGS

    def _possible_code_target(t: int) -> bool:
        rf = image.runtime_function(t)
        sect = image.section_at(t)
        return sect is not None and sect.is_code and (rf is None or rf.begin == t)

    def _analyze_node(prog, rva: int) -> _NodeInfo:
        info = node_cache.get(rva)
        if info is not None:
            return info
        imp_entry = import_table.get(rva)
        if imp_entry is not None:
            if imp_entry.supported:
                info = _NodeInfo("import_ok", (), (), 0, (), ())
            else:
                info = _NodeInfo("refused", (), (), 0, (), ("unknown_import",))
            node_cache[rva] = info
            return info
        if not _possible_code_target(rva):
            info = _NodeInfo("impossible", (), (), 0, (rva,), ("impossible_target",))
            node_cache[rva] = info
            return info
        if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
            return _NodeInfo("over_total_cap", (), (), 0, (), ("total_node_cap_exceeded",))

        an = prog._an
        fn = an.function(rva)
        if fn.issues:
            codes = _dedup_codes_from_issues(fn.issues)
            info = _NodeInfo("refused", (), (), 0, (), codes)
        else:
            targets = tuple(fn.targets)
            imposs = tuple(t for t in targets if t not in import_table and not _possible_code_target(t))
            tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
            tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
            pointers = [*getattr(fn, "pointer_calls", {}).values(), *getattr(fn, "pointer_tails", {}).values()]
            cond = any(p.kind == "conditional" for p in pointers)
            info = _NodeInfo("unit", targets, tails, int(fn.reach), imposs, (), cond)
        # Immediately release heavy per-function state (zero retention!)
        fn.insns.clear()
        fn.stmts.clear()
        fn.states.clear()
        an.functions.pop(rva, None)
        node_cache[rva] = info
        return info

    def _analyze_root(prog, start: int, end: int) -> _NodeInfo:
        # Match modules.py Program._make(start, end): check range bounds/padding first!
        an = prog._an
        rep = an.check_range(start, end)
        # Keep the node_cache synchronized for this start
        if rep.issues:
            an.functions.pop(start, None)
            return _NodeInfo("refused", (), (), 0, (), _dedup_codes_from_issues(rep.issues))
        an.functions.pop(start, None)
        return _analyze_node(prog, start)

    # Counters
    static_complete_r = static_complete_b = 0
    static_complete_linkable_r = static_complete_linkable_b = 0
    static_complete_nonlinkable_arg_r = static_complete_nonlinkable_arg_b = 0
    static_complete_with_imports_r = static_complete_with_imports_b = 0
    static_complete_no_imports_r = static_complete_no_imports_b = 0
    static_complete_with_cycles_r = 0
    static_complete_conditional_r = 0
    static_complete_graph_sizes: List[int] = []
    static_complete_size_buckets: collections.Counter[str] = collections.Counter()
    complete_graph_code_nodes: Set[int] = set()
    complete_graph_import_slots: Set[int] = set()

    self_refused_r = self_refused_b = 0
    dep_refused_r = dep_refused_b = 0
    over_limit_r = over_limit_b = 0
    over_total_cap_r = over_total_cap_b = 0
    roots_with_impossible_dep_r = 0
    roots_with_any_unknown_import_r = 0
    roots_with_supported_import_in_graph_r = 0

    # Blocker opportunity counters (strictly over non-complete, non-over-limit graphs!)
    blocker_code_any_roots: collections.Counter[str] = collections.Counter()
    single_blocker_code_roots: collections.Counter[str] = collections.Counter()
    single_blocker_code_bytes: collections.Counter[int] = collections.Counter()
    single_blocker_pair_roots: collections.Counter[str] = collections.Counter()
    single_blocker_pair_bytes: collections.Counter[int] = collections.Counter()
    multi_blocker_3plus_r = 0
    single_bad_node_roots = 0
    single_bad_node_by_code: collections.Counter[str] = collections.Counter()
    single_bad_node_by_code_bytes: collections.Counter[int] = collections.Counter()
    single_unknown_import_roots = 0
    top_blocking_node_counts: collections.Counter[int] = collections.Counter()
    root_bad_node_cache_hits_total = 0

    # Emission verification counters for all unique code nodes inside static complete graphs
    emit_ok_nodes = 0
    emit_fail_nodes = 0
    emit_fail_codes: collections.Counter[str] = collections.Counter()
    complete_roots_emit_verified_r = 0
    complete_roots_emit_verified_b = 0
    complete_roots_emit_failed_r = 0
    complete_roots_emit_failed_b = 0
    complete_roots_list: List[Tuple[int, int, bool, Set[int]]] = []  # (start, sz, linkable_sig, code_nodes)

    t_init = time.monotonic()
    with _install_ro_region_lookup_cache(ve, image, ro_cache):
        prog = imp.Program(
            image,
            backend=ve,
            optimize=True,
            rules=None,
            analyzer_class=cached_an_cls,
        )
        import_table = prog.imports
        init_s = round(time.monotonic() - t_init, 3)

        t_walk = time.monotonic()
        for a, b in sample_ranges:
            sz = b - a
            root_info = _analyze_root(prog, a, b)
            if root_info.kind != "unit":
                self_refused_r += 1
                self_refused_b += sz
                codes = root_info.issue_codes or ("unknown_refusal",)
                for c in codes:
                    blocker_code_any_roots[c] += 1
                if "unknown_import" in codes:
                    roots_with_any_unknown_import_r += 1
                if len(codes) == 1:
                    single_blocker_code_roots[codes[0]] += 1
                    single_blocker_code_bytes[codes[0]] += sz
                    single_bad_node_roots += 1
                    single_bad_node_by_code[codes[0]] += 1
                    single_bad_node_by_code_bytes[codes[0]] += sz
                    if codes[0] == "unknown_import":
                        single_unknown_import_roots += 1
                elif len(codes) == 2:
                    pk = f"{codes[0]} + {codes[1]}"
                    single_blocker_pair_roots[pk] += 1
                    single_blocker_pair_bytes[pk] += sz
                    single_bad_node_roots += 1
                else:
                    multi_blocker_3plus_r += 1
                continue

            # Bounded DFS over full transitive dependency graph (NO short-circuit so single-blocker sets are exact over observed nodes!)
            visited_code: Set[int] = {a}
            visited_imp_ok: Set[int] = set()
            bad_nodes: Dict[int, Tuple[str, ...]] = {}
            node_infos: Dict[int, _NodeInfo] = {a: root_info}
            on_stack: Set[int] = set()
            saw_cycle = False
            saw_impossible = bool(root_info.impossible)
            saw_cond = root_info.conditional
            over_limit = False
            over_cap = False

            # Iterative DFS with cycle detection
            stack: List[Tuple[int, int]] = [(a, 0)]
            on_stack.add(a)
            while stack:
                cur, idx = stack[-1]
                cinfo = node_infos[cur]
                if idx >= len(cinfo.requires):
                    stack.pop()
                    on_stack.discard(cur)
                    continue
                stack[-1] = (cur, idx + 1)
                tgt = cinfo.requires[idx]

                if tgt in on_stack:
                    saw_cycle = True
                    continue
                if tgt in visited_code or tgt in visited_imp_ok or tgt in bad_nodes:
                    continue

                if len(visited_code) + len(visited_imp_ok) + len(bad_nodes) >= MAX_GRAPH_NODES:
                    over_limit = True
                    break

                tinfo = _analyze_node(prog, tgt)
                if tinfo.kind == "over_total_cap":
                    over_cap = True
                    break
                if tinfo.kind == "import_ok":
                    visited_imp_ok.add(tgt)
                elif tinfo.kind == "unit":
                    visited_code.add(tgt)
                    node_infos[tgt] = tinfo
                    if tinfo.impossible:
                        saw_impossible = True
                    if tinfo.conditional:
                        saw_cond = True
                    stack.append((tgt, 0))
                    on_stack.add(tgt)
                else:
                    # refused or impossible
                    bad_nodes[tgt] = tinfo.issue_codes or ("unknown_refusal",)
                    if tinfo.kind == "impossible":
                        saw_impossible = True

            if over_cap:
                over_total_cap_r += 1
                over_total_cap_b += sz
                continue
            if over_limit:
                over_limit_r += 1
                over_limit_b += sz
                continue

            if visited_imp_ok:
                roots_with_supported_import_in_graph_r += 1
            if saw_impossible:
                roots_with_impossible_dep_r += 1

            if not bad_nodes and not saw_impossible:
                # Static complete dependency graph!
                static_complete_r += 1
                static_complete_b += sz
                g_size = len(visited_code) + len(visited_imp_ok)
                static_complete_graph_sizes.append(g_size)
                static_complete_size_buckets[_size_bucket(g_size)] += 1
                if saw_cycle:
                    static_complete_with_cycles_r += 1
                if saw_cond:
                    static_complete_conditional_r += 1
                if visited_imp_ok:
                    static_complete_with_imports_r += 1
                    static_complete_with_imports_b += sz
                else:
                    static_complete_no_imports_r += 1
                    static_complete_no_imports_b += sz

                # Entry-signature linkability check (matches modules.py requirements())
                seen_t: Set[int] = set()
                todo_t: List[int] = [a]
                sig_ok = True
                while todo_t:
                    tn = todo_t.pop()
                    if tn in seen_t or tn not in node_infos:
                        continue
                    seen_t.add(tn)
                    ti = node_infos[tn]
                    if ti.reach > arg_limit:
                        sig_ok = False
                        break
                    todo_t.extend(ti.tails)
                if sig_ok:
                    static_complete_linkable_r += 1
                    static_complete_linkable_b += sz
                else:
                    static_complete_nonlinkable_arg_r += 1
                    static_complete_nonlinkable_arg_b += sz

                complete_graph_code_nodes.update(visited_code)
                complete_graph_import_slots.update(visited_imp_ok)
                complete_roots_list.append((a, sz, sig_ok, visited_code))
            else:
                dep_refused_r += 1
                dep_refused_b += sz
                union_codes: Set[str] = set()
                for n_rva, n_codes in bad_nodes.items():
                    union_codes.update(n_codes)
                    top_blocking_node_counts[n_rva] += 1
                if saw_impossible:
                    union_codes.add("impossible_target")
                uc = tuple(sorted(union_codes))
                for c in uc:
                    blocker_code_any_roots[c] += 1
                if "unknown_import" in union_codes:
                    roots_with_any_unknown_import_r += 1
                if len(bad_nodes) == 1 and not saw_impossible:
                    single_bad_node_roots += 1
                    only_codes = next(iter(bad_nodes.values()))
                    if len(only_codes) == 1:
                        single_bad_node_by_code[only_codes[0]] += 1
                        single_bad_node_by_code_bytes[only_codes[0]] += sz
                        if only_codes[0] == "unknown_import":
                            single_unknown_import_roots += 1
                if len(uc) == 1:
                    single_blocker_code_roots[uc[0]] += 1
                    single_blocker_code_bytes[uc[0]] += sz
                elif len(uc) == 2:
                    pk = f"{uc[0]} + {uc[1]}"
                    single_blocker_pair_roots[pk] += 1
                    single_blocker_pair_bytes[pk] += sz
                else:
                    multi_blocker_3plus_r += 1

        walk_s = round(time.monotonic() - t_walk, 3)

        # Verify actual C emission (prog._make) on every unique code node in static complete graphs!
        t_emit = time.monotonic()
        bad_emit_nodes: Set[int] = set()
        for rva in sorted(complete_graph_code_nodes):
            try:
                got = prog._make(rva)
                if not isinstance(got, imp.md.Unit):
                    emit_fail_nodes += 1
                    bad_emit_nodes.add(rva)
                    for c in _dedup_codes_from_issues(got):
                        emit_fail_codes[c] += 1
                else:
                    emit_ok_nodes += 1
            except prog.LiftError as exc:
                emit_fail_nodes += 1
                bad_emit_nodes.add(rva)
                for c in _dedup_codes_from_issues(exc.issues):
                    emit_fail_codes[c] += 1
            except RuntimeError:
                emit_fail_nodes += 1
                bad_emit_nodes.add(rva)
                emit_fail_codes["runtime_error_emit"] += 1
        emit_s = round(time.monotonic() - t_emit, 3)

    for a, sz, sig_ok, cnodes in complete_roots_list:
        if cnodes & bad_emit_nodes:
            complete_roots_emit_failed_r += 1
            complete_roots_emit_failed_b += sz
        else:
            complete_roots_emit_verified_r += 1
            complete_roots_emit_verified_b += sz

    # Separate prior references (NEVER summed!)
    prior_unit_ref: Dict[str, object] = {"status": "not_found"}
    if PRIOR_UNIT_REPORT_PATH.is_file():
        pu = json.loads(PRIOR_UNIT_REPORT_PATH.read_text(encoding="utf-8"))
        ur = pu.get("unit_compilation_results", {})
        prior_unit_ref = {
            "source_report": PRIOR_UNIT_REPORT_PATH.name,
            "verified_independent_compiled_units": int(ur.get("compiled_unit_ranges", 0)),
            "verified_independent_compiled_bytes": int(ur.get("compiled_unit_bytes", 0)),
            "compile_failed": int(ur.get("compile_failed_ranges", 0)),
            "note": "SEPARATE METRIC — independent compiled object units with unresolved dependencies remaining.",
        }
    strict_ref: Dict[str, object] = {"status": "not_found"}
    if STRICT_VE_REPORT_PATH.is_file():
        sv = json.loads(STRICT_VE_REPORT_PATH.read_text(encoding="utf-8"))
        ss = sv.get("strict_static_compatibility", {})
        sc = sv.get("changed_only_compile_check", {})
        bc = sv.get("baseline_comparison", {})
        strict_ref = {
            "source_report": STRICT_VE_REPORT_PATH.name,
            "strict_full_closure_static_ranges": int(ss.get("full_closure_ranges", 0)),
            "strict_full_closure_static_bytes": int(ss.get("full_closure_bytes", 0)),
            "strict_compiled_total_ranges": int(bc.get("baseline_compiled_carried_ranges", 0)) + int(sc.get("compiled_arm64_obj_ok", 0)),
            "strict_compiled_total_bytes": int(bc.get("baseline_compiled_carried_bytes", 0)) + int(sc.get("compiled_arm64_obj_ok_bytes", 0)),
            "note": "SEPARATE METRIC — NEVER sum with unit-coverage or depgraph-coverage counts.",
        }

    total_check = static_complete_r + self_refused_r + dep_refused_r + over_limit_r + over_total_cap_r
    if total_check != n_sampled:
        raise RuntimeError(f"partition mismatch: {total_check} != {n_sampled}")

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    max_rss_mib = round(max_rss_bytes / (1024 * 1024), 2)
    total_s = round(time.monotonic() - t0, 3)

    # Top blocking-node concentration (aggregate counts ONLY — zero RVAs!)
    top_node_fanin = [cnt for _r, cnt in top_blocking_node_counts.most_common(10)]

    report = {
        "schema_version": 1,
        "report_kind": "imports_program_dependency_graph_coverage",
        "metric_separation_warning": "SEPARATE from strict full-closure coverage and independent unit compilation. NEVER sum these figures with strict coverage.",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "stack": {
            "imports_api_version": imp.API_VERSION,
            "modules_api_version": imp.md.API_VERSION,
            "modules_abi_version": imp.md.ABI_VERSION,
            "backend_filename": VECTOR_EXTRA_PATH.name,
            "backend_api_version": str(getattr(ve, "API_VERSION", "unknown")),
            "atomics_api_version": str(getattr(ve.at, "API_VERSION", "unknown")),
            "unproven_proxy_shim_used": False,
            "unproven_matches_dp_ct_jump_tables": True,
            "conditional_rules_used": False,
            "max_graph_nodes_per_root": MAX_GRAPH_NODES,
            "max_total_unique_nodes": MAX_TOTAL_UNIQUE_NODES,
            "arg_limit_bytes": arg_limit,
            "wrapper_args_max": wrapper_args,
        },
        "sampling": {
            "method": EXPECTED_SAMPLING_METHOD,
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
        },
        "dependency_graph_partition": {
            "static_complete_depgraph_ranges": static_complete_r,
            "static_complete_depgraph_pct": _pct(static_complete_r, n_sampled),
            "static_complete_depgraph_bytes": static_complete_b,
            "static_complete_depgraph_bytes_pct": _pct(static_complete_b, sampled_bytes),
            "self_refused_ranges": self_refused_r,
            "self_refused_bytes": self_refused_b,
            "dep_refused_ranges": dep_refused_r,
            "dep_refused_bytes": dep_refused_b,
            "over_graph_node_limit_ranges": over_limit_r,
            "over_graph_node_limit_bytes": over_limit_b,
            "over_total_node_cap_ranges": over_total_cap_r,
            "over_total_node_cap_bytes": over_total_cap_b,
        },
        "static_complete_graph_details": {
            "linkable_entry_signature_ranges": static_complete_linkable_r,
            "linkable_entry_signature_bytes": static_complete_linkable_b,
            "non_linkable_entry_signature_gt_8_args_ranges": static_complete_nonlinkable_arg_r,
            "non_linkable_entry_signature_gt_8_args_bytes": static_complete_nonlinkable_arg_b,
            "with_supported_imports_ranges": static_complete_with_imports_r,
            "with_supported_imports_bytes": static_complete_with_imports_b,
            "without_imports_ranges": static_complete_no_imports_r,
            "without_imports_bytes": static_complete_no_imports_b,
            "with_cycles_ranges": static_complete_with_cycles_r,
            "conditional_ranges": static_complete_conditional_r,
            "unique_code_nodes_in_complete_graphs": len(complete_graph_code_nodes),
            "unique_supported_import_slots_in_complete_graphs": len(complete_graph_import_slots),
            "graph_size_median_nodes": statistics.median(static_complete_graph_sizes) if static_complete_graph_sizes else 0,
            "graph_size_max_nodes": max(static_complete_graph_sizes) if static_complete_graph_sizes else 0,
            "graph_size_buckets": {
                k: static_complete_size_buckets[k] for k in ("1", "2-4", "5-16", "17-64", "65-256", "257+") if static_complete_size_buckets[k]
            },
            "emission_check_on_complete_graph_nodes": {
                "emit_ok_unique_nodes": emit_ok_nodes,
                "emit_fail_unique_nodes": emit_fail_nodes,
                "emit_fail_codes": dict(emit_fail_codes.most_common()),
                "roots_all_nodes_emit_ok": complete_roots_emit_verified_r,
                "roots_all_nodes_emit_ok_bytes": complete_roots_emit_verified_b,
                "roots_with_emit_failure": complete_roots_emit_failed_r,
                "roots_with_emit_failure_bytes": complete_roots_emit_failed_b,
            },
        },
        "unresolved_and_import_reachability": {
            "total_unique_nodes_analyzed": len(node_cache),
            "roots_with_any_supported_import_in_graph": roots_with_supported_import_in_graph_r,
            "roots_with_any_unknown_import_in_graph": roots_with_any_unknown_import_r,
            "roots_with_impossible_target_in_graph": roots_with_impossible_dep_r,
            "unique_blocked_nodes_referenced_by_dep_refused": len(top_blocking_node_counts),
            "top_10_blocking_node_fanin_counts_no_ids": top_node_fanin,
        },
        "blocker_opportunities_upper_bounds": {
            "note": "Upper bounds over observed refused nodes inside non-over-limit graphs; fixing a refused node may reveal hidden unanalyzed callees behind it.",
            "roots_by_any_observed_blocker_code": dict(blocker_code_any_roots.most_common()),
            "single_blocker_code_only_roots": dict(single_blocker_code_roots.most_common()),
            "single_blocker_code_only_bytes": {k: single_blocker_code_bytes[k] for k, _ in single_blocker_code_roots.most_common()},
            "single_blocker_pair_only_roots_top12": dict(single_blocker_pair_roots.most_common(12)),
            "single_blocker_pair_only_bytes_top12": {k: single_blocker_pair_bytes[k] for k, _ in single_blocker_pair_roots.most_common(12)},
            "multi_blocker_3plus_roots": multi_blocker_3plus_r,
            "single_refused_node_in_entire_graph_roots": single_bad_node_roots,
            "single_refused_node_single_code_roots": dict(single_bad_node_by_code.most_common()),
            "single_refused_node_single_code_bytes": {k: single_bad_node_by_code_bytes[k] for k, _ in single_bad_node_by_code.most_common()},
            "single_refused_node_unknown_import_only_roots": single_unknown_import_roots,
        },
        "separate_reference_reports_never_summed": {
            "independent_unit_coverage": prior_unit_ref,
            "strict_full_closure_coverage": strict_ref,
        },
        "execution_metadata": {
            "pe_load_seconds": pe_load_s,
            "ro_cache_build_seconds": cache_s,
            "program_init_seconds": init_s,
            "graph_walk_seconds": walk_s,
            "complete_nodes_emit_seconds": emit_s,
            "total_elapsed_seconds": total_s,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": max_rss_mib,
            "threads": 1,
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "linked_or_executed": False,
            "retained_title_code_or_bytes_or_addresses": False,
            "retained_symbols_or_import_names_or_per_root_details": False,
        },
        "limitations": [
            "Static complete dependency graphs are NOT linked or executed ARM64 binaries and are NOT summed with strict full-closure coverage.",
            "C emission (prog._make) is verified on unique code nodes inside static complete graphs; ARM64 clang -c compilation was NOT re-run for all out-of-sample nodes (prior unit-coverage verified 3,429/3,429 sampled units compiled with 0 errors).",
            "Single-blocker opportunity counts are upper bounds because refused nodes abort decoding of their own transitive callees.",
            "No conditional rules supplied (rules=None); cross-caller argument-kind proofs remain refused under single-unit analysis.",
            "Over-limit graphs (> 4,096 nodes) are counted separately and fail closed rather than approximated.",
            "Non-linkable entry signatures (> 8 host arguments via tail-jump reach) are separated from linkable entry signatures.",
        ],
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    out_path = HERE / "aggregate_report_depgraph_coverage.json"
    out_path.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out_path} ({len(text)} bytes); "
        f"complete={static_complete_r}/{n_sampled} ({static_complete_b} B; "
        f"linkable_sig={static_complete_linkable_r}, gt8_args={static_complete_nonlinkable_arg_r}, "
        f"with_imports={static_complete_with_imports_r}), "
        f"self_refused={self_refused_r}, dep_refused={dep_refused_r}, over_limit={over_limit_r}, "
        f"unique_nodes={len(node_cache)}, emit_fail={emit_fail_nodes}, "
        f"elapsed={total_s}s, rss={max_rss_mib} MiB, hygiene={hyg['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
