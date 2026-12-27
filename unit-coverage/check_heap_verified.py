#!/usr/bin/env python3
"""Verified complete-graph compilation check using heap.Program + vector-extra.

Runs strictly inside static-recomp/unit-coverage/ (read-only on target PE, zero
edits to translators or sibling folders, preserves all prior reports):
  - Stack: static-recomp/heap/heap.py v1.0 (adds 4 CRT heap allocators on top
    of imports.py v1.0 / modules.py v1.0 ABI 1) + vector_extra.py v1.0 (on
    atomics.py v1.1), rules=None, NO Unproven proxy shim.
  - Identical deterministic 5,000-range FDS `.pdata` sample.
  - Pass 1: Bounded full transitive dependency graph analysis per root
    (MAX_GRAPH_NODES=4096, MAX_TOTAL_UNIQUE_NODES=120000, cycle-safe, fail-closed).
    Records anonymous aggregate categories for top high-fan-in blocking nodes.
  - Pass 2: ACTUALLY translates and compiles ALL unique code + import units
    belonging to ALL static complete graphs (including out-of-sample callees
    and supported import units) into TEMPORARY ARM64 Mach-O MH_OBJECT batches
    with guest.pch, verifying Mach-O headers, defined symbols, zero foreign
    symbols, and intra-batch/cross-batch undefined-symbol satisfaction.
    NO linking, NO execution, NO retained objects/C/title bytes/addresses/names.

DOES NOT claim linkability or runtime executability. NEVER sums with strict
full-closure coverage.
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
import math
import pathlib
import re
import resource
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
VECTOR_EXTRA_PATH = RECOMP_DIR / "vector-extra" / "vector_extra.py"
HEAP_PATH = RECOMP_DIR / "heap" / "heap.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"
PRIOR_DEPGRAPH_REPORT_PATH = HERE / "aggregate_report_depgraph_coverage.json"
PRIOR_UNIT_REPORT_PATH = HERE / "aggregate_report_unit_coverage.json"
STRICT_VE_REPORT_PATH = RECOMP_DIR / "fast-coverage" / "aggregate_report_vector_extra.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"
SAMPLE_COUNT = 5000
BATCH_SIZE = 64

MAX_GRAPH_NODES = 4096
MAX_TOTAL_UNIQUE_NODES = 120000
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


def _coarse_unsupported_category(fn, iss) -> str:
    """Classify an `unsupported` issue into a broad category with zero names/RVAs."""
    insn = fn.insns.get(iss.rva)
    if insn is None:
        return "other_unsupported"
    m = insn.mnemonic.lower()
    b0 = insn.bytes[0] if insn.bytes else 0
    if b0 == 0x62:
        return "avx512_or_evex"
    if m.startswith("rep"):
        return "rep_string"
    if m.startswith(("f", "fi")) and not m.startswith(("fx",)):
        # coarse heuristic for x87
        if any(m.startswith(p) for p in ("fadd", "fsub", "fmul", "fdiv", "fld", "fst", "fxch", "fcom", "fucom", "fnst", "fldcw")):
            return "x87_fpu"
    if m.startswith(("lock ",)):
        return "atomic_unsupported_form"
    if "gs:" in insn.op_str.lower() or "fs:" in insn.op_str.lower():
        return "segment_or_tls_access"
    if m in ("cpuid", "rdtsc", "rdtscp", "syscall", "int", "int3", "ud2", "xgetbv", "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta"):
        return "system_or_hint"
    if m.startswith(("v", "p", "movd", "movq", "movap", "movup", "movss", "movsd", "movlh", "movhl", "shuf", "unpck", "cmp", "comi", "ucomi", "cvt", "rcp", "rsqrt", "sqrt")):
        if m.startswith(("v", "p", "movd", "movap", "movup", "shuf", "unpck", "cvt", "rcp", "rsqrt")):
            return "simd_vector"
    if insn.prefix[3] == 0x67:
        return "addr_size_32"
    return "integer_or_other_unsupported"


def _size_bucket(n: int) -> str:
    if n <= 64:
        return "1-64"
    if n <= 256:
        return "65-256"
    if n <= 1024:
        return "257-1024"
    return "1025+"


def _insn_bucket(n: int) -> str:
    if n <= 16:
        return "1-16"
    if n <= 64:
        return "17-64"
    if n <= 256:
        return "65-256"
    return "257+"


def _graph_size_bucket(n: int) -> str:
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


def _categorize_compile_error(msg: str) -> str:
    low = msg.lower()
    if "mach-o" in low or "arch_mismatch" in low:
        return "macho_arch_mismatch"
    if "no symbol in the object" in low:
        return "missing_defined_symbol"
    if "error:" in low:
        if "undeclared" in low:
            return "clang_undeclared_identifier"
        if "incompatible" in low or "type" in low:
            return "clang_type_error"
        if "unused" in low or "werror" in low:
            return "clang_warning_as_error"
        return "clang_compile_error"
    return "other_compile_error"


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
    kind: str                               # "unit" | "import_ok" | "refused" | "impossible" | "over_total_cap"
    requires: Tuple[int, ...]
    tails: Tuple[int, ...]
    reach: int
    impossible: Tuple[int, ...]
    issue_codes: Tuple[str, ...]
    conditional: bool = False
    is_heap_import: bool = False
    insn_count: int = 0
    byte_span: int = 0
    unsup_cats: Tuple[str, ...] = ()        # coarse categories only (empty unless refused with unsupported)


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    ve = _load_private_module(VECTOR_EXTRA_PATH, "_hv_vector_extra")
    hp = _load_private_module(HEAP_PATH, "_hv_heap")

    # NO SHIM: verify source-fixed top-level Unproven export directly!
    if not hasattr(ve, "Unproven") or not (ve.Unproven is ve.dp.Unproven is ve.ct.Unproven is ve.jump_tables.Unproven):
        raise RuntimeError("vector_extra.py Unproven export check failed")

    heap_fn_names = set(hp.HEAP_FUNCTIONS.keys())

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
    arg_limit = ve.linked.ARG_LIMIT
    wrapper_args = ve.linked.WRAPPER_ARGS

    batch_stats: Dict[str, object] = {
        "batch_objects_compiled": 0,
        "batch_objects_arm64_mh_object_ok": 0,
        "batch_objects_arch_mismatch": 0,
        "batch_object_bytes_sum": 0,
        "batch_defined_symbols_sum": 0,
        "batch_undefined_symbols_sum": 0,
        "batch_foreign_symbols_count": 0,
    }
    all_batch_def_syms: Set[str] = set()
    all_batch_undef_fn_syms: Set[str] = set()

    class _VerifiedHeapProgram(hp.Program):
        def symbols(self, obj):
            p = pathlib.Path(obj)
            arch_ok = _is_arm64_macho_object(p)
            batch_stats["batch_objects_compiled"] += 1
            try:
                batch_stats["batch_object_bytes_sum"] += p.stat().st_size
            except OSError:
                pass
            if arch_ok:
                batch_stats["batch_objects_arm64_mh_object_ok"] += 1
            else:
                batch_stats["batch_objects_arch_mismatch"] += 1
                return set(), set()
            defined, undefined = super().symbols(obj)
            prefix = f"x64m_{self.tag}_"
            fn_prefix = f"x64m_{self.tag}_fn_"
            batch_stats["batch_defined_symbols_sum"] += len(defined)
            batch_stats["batch_undefined_symbols_sum"] += len(undefined)
            foreign = [s for s in (defined | undefined) if not s.startswith(prefix)]
            batch_stats["batch_foreign_symbols_count"] += len(foreign)
            all_batch_def_syms.update(defined)
            for s in undefined:
                if s.startswith(fn_prefix):
                    all_batch_undef_fn_syms.add(s)
            return defined, undefined

    def _possible_code_target(t: int) -> bool:
        rf = image.runtime_function(t)
        sect = image.section_at(t)
        return sect is not None and sect.is_code and (rf is None or rf.begin == t)

    t_init = time.monotonic()
    with _install_ro_region_lookup_cache(ve, image, ro_cache):
        prog = _VerifiedHeapProgram(
            image,
            backend=ve,
            optimize=True,
            rules=None,
            analyzer_class=cached_an_cls,
        )
        import_table = prog.imports
        init_s = round(time.monotonic() - t_init, 3)

        # Import table aggregates (zero names/DLLs retained)
        total_imp = len(import_table)
        supp_imp = sum(1 for i in import_table.values() if i.supported)
        heap_imp_slots = {s for s, i in import_table.items() if i.supported and i.name in heap_fn_names}
        supp_non_heap_slots = {s for s, i in import_table.items() if i.supported and s not in heap_imp_slots}

        def _analyze_node(rva: int) -> _NodeInfo:
            info = node_cache.get(rva)
            if info is not None:
                return info
            imp_entry = import_table.get(rva)
            if imp_entry is not None:
                if imp_entry.supported:
                    info = _NodeInfo("import_ok", (), (), 0, (), (), False, (rva in heap_imp_slots), 0, 8, ())
                else:
                    info = _NodeInfo("refused", (), (), 0, (), ("unknown_import",), False, False, 0, 8, ())
                node_cache[rva] = info
                return info
            if not _possible_code_target(rva):
                info = _NodeInfo("impossible", (), (), 0, (rva,), ("impossible_target",), False, False, 0, 0, ())
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
                return _NodeInfo("over_total_cap", (), (), 0, (), ("total_node_cap_exceeded",))

            an = prog._an
            fn = an.function(rva)
            n_insns = len(fn.insns)
            rf = image.runtime_function(rva)
            bspan = (rf.end - rf.begin) if rf else (max((r + i.size for r, i in fn.insns.items()), default=rva) - rva)
            if fn.issues:
                codes = _dedup_codes_from_issues(fn.issues)
                ucats: Set[str] = set()
                for iss in fn.issues:
                    if iss.code == "unsupported":
                        ucats.add(_coarse_unsupported_category(fn, iss))
                info = _NodeInfo("refused", (), (), 0, (), codes, False, False, n_insns, bspan, tuple(sorted(ucats)))
            else:
                targets = tuple(fn.targets)
                imposs = tuple(t for t in targets if t not in import_table and not _possible_code_target(t))
                tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
                tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
                pointers = [*getattr(fn, "pointer_calls", {}).values(), *getattr(fn, "pointer_tails", {}).values()]
                cond = any(p.kind == "conditional" for p in pointers)
                info = _NodeInfo("unit", targets, tails, int(fn.reach), imposs, (), cond, False, n_insns, bspan, ())
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            an.functions.pop(rva, None)
            node_cache[rva] = info
            return info

        def _analyze_root(start: int, end: int) -> _NodeInfo:
            an = prog._an
            rep = an.check_range(start, end)
            if rep.issues:
                an.functions.pop(start, None)
                return _NodeInfo("refused", (), (), 0, (), _dedup_codes_from_issues(rep.issues), False, False, int(rep.instruction_count), end - start, ())
            an.functions.pop(start, None)
            return _analyze_node(start)

        # ---- Pass 1: Bounded full dependency-graph traversal ----
        self_ok_r = self_ok_b = 0
        self_refused_r = self_refused_b = 0
        static_complete_r = static_complete_b = 0
        static_complete_sig_ok_r = static_complete_sig_ok_b = 0
        static_complete_sig_gt8_r = static_complete_sig_gt8_b = 0
        static_complete_with_heap_r = static_complete_with_heap_b = 0
        static_complete_with_nonheap_imp_only_r = static_complete_with_nonheap_imp_only_b = 0
        static_complete_no_imp_r = static_complete_no_imp_b = 0
        static_complete_cycles_r = 0
        static_complete_cond_r = 0
        static_complete_sizes: List[int] = []
        static_complete_size_buckets: collections.Counter[str] = collections.Counter()

        dep_refused_r = dep_refused_b = 0
        over_limit_r = over_limit_b = 0
        over_cap_r = over_cap_b = 0
        roots_with_impossible = 0
        roots_with_any_heap_imp = 0
        roots_with_any_supp_imp = 0
        roots_with_any_unknown_imp = 0

        blocker_any_roots: collections.Counter[str] = collections.Counter()
        single_blocker_roots: collections.Counter[str] = collections.Counter()
        single_blocker_bytes: collections.Counter[int] = collections.Counter()
        single_pair_roots: collections.Counter[str] = collections.Counter()
        single_pair_bytes: collections.Counter[int] = collections.Counter()
        multi_blocker_3plus_r = 0
        single_bad_node_roots = 0
        single_bad_node_code_roots: collections.Counter[str] = collections.Counter()
        blocking_node_fanin: collections.Counter[int] = collections.Counter()

        all_complete_code_nodes: Set[int] = set()
        all_complete_import_nodes: Set[int] = set()
        complete_root_records: List[Tuple[int, int, bool, Set[int]]] = []  # (start, sz, sig_ok, all_nodes)

        t_walk = time.monotonic()
        for a, b in sample_ranges:
            sz = b - a
            rinfo = _analyze_root(a, b)
            if rinfo.kind != "unit":
                self_refused_r += 1
                self_refused_b += sz
                codes = rinfo.issue_codes or ("unknown_refusal",)
                for c in codes:
                    blocker_any_roots[c] += 1
                if "unknown_import" in codes:
                    roots_with_any_unknown_imp += 1
                if len(codes) == 1:
                    single_blocker_roots[codes[0]] += 1
                    single_blocker_bytes[codes[0]] += sz
                    single_bad_node_roots += 1
                    single_bad_node_code_roots[codes[0]] += 1
                elif len(codes) == 2:
                    pk = f"{codes[0]} + {codes[1]}"
                    single_pair_roots[pk] += 1
                    single_pair_bytes[pk] += sz
                    single_bad_node_roots += 1
                else:
                    multi_blocker_3plus_r += 1
                continue

            self_ok_r += 1
            self_ok_b += sz

            visited_code: Set[int] = {a}
            visited_imp_ok: Set[int] = set()
            bad_nodes: Dict[int, Tuple[str, ...]] = {}
            node_infos: Dict[int, _NodeInfo] = {a: rinfo}
            on_stack: Set[int] = {a}
            saw_cycle = False
            saw_impossible = bool(rinfo.impossible)
            saw_cond = rinfo.conditional
            over_limit = False
            over_cap = False

            stack: List[Tuple[int, int]] = [(a, 0)]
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
                tinfo = _analyze_node(tgt)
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
                    bad_nodes[tgt] = tinfo.issue_codes or ("unknown_refusal",)
                    if tinfo.kind == "impossible":
                        saw_impossible = True

            if over_cap:
                over_cap_r += 1
                over_cap_b += sz
                continue
            if over_limit:
                over_limit_r += 1
                over_limit_b += sz
                continue

            has_heap_in_g = bool(visited_imp_ok & heap_imp_slots)
            if visited_imp_ok:
                roots_with_any_supp_imp += 1
            if has_heap_in_g:
                roots_with_any_heap_imp += 1
            if saw_impossible:
                roots_with_impossible += 1

            if not bad_nodes and not saw_impossible:
                static_complete_r += 1
                static_complete_b += sz
                g_size = len(visited_code) + len(visited_imp_ok)
                static_complete_sizes.append(g_size)
                static_complete_size_buckets[_graph_size_bucket(g_size)] += 1
                if saw_cycle:
                    static_complete_cycles_r += 1
                if saw_cond:
                    static_complete_cond_r += 1
                if has_heap_in_g:
                    static_complete_with_heap_r += 1
                    static_complete_with_heap_b += sz
                elif visited_imp_ok:
                    static_complete_with_nonheap_imp_only_r += 1
                    static_complete_with_nonheap_imp_only_b += sz
                else:
                    static_complete_no_imp_r += 1
                    static_complete_no_imp_b += sz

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
                    static_complete_sig_ok_r += 1
                    static_complete_sig_ok_b += sz
                else:
                    static_complete_sig_gt8_r += 1
                    static_complete_sig_gt8_b += sz

                all_complete_code_nodes.update(visited_code)
                all_complete_import_nodes.update(visited_imp_ok)
                complete_root_records.append((a, sz, sig_ok, visited_code | visited_imp_ok))
            else:
                dep_refused_r += 1
                dep_refused_b += sz
                union_codes: Set[str] = set()
                for n_rva, n_codes in bad_nodes.items():
                    union_codes.update(n_codes)
                    blocking_node_fanin[n_rva] += 1
                if saw_impossible:
                    union_codes.add("impossible_target")
                uc = tuple(sorted(union_codes))
                for c in uc:
                    blocker_any_roots[c] += 1
                if "unknown_import" in union_codes:
                    roots_with_any_unknown_imp += 1
                if len(bad_nodes) == 1 and not saw_impossible:
                    single_bad_node_roots += 1
                    only_codes = next(iter(bad_nodes.values()))
                    if len(only_codes) == 1:
                        single_bad_node_code_roots[only_codes[0]] += 1
                if len(uc) == 1:
                    single_blocker_roots[uc[0]] += 1
                    single_blocker_bytes[uc[0]] += sz
                elif len(uc) == 2:
                    pk = f"{uc[0]} + {uc[1]}"
                    single_pair_roots[pk] += 1
                    single_pair_bytes[pk] += sz
                else:
                    multi_blocker_3plus_r += 1

        walk_s = round(time.monotonic() - t_walk, 3)

        # ---- Aggregate anonymous categories of top 10 high-fan-in blocking nodes ----
        top_shared_blockers: List[Dict[str, object]] = []
        for rank, (n_rva, fanin) in enumerate(blocking_node_fanin.most_common(10), 1):
            ninfo = node_cache.get(n_rva)
            if ninfo is None:
                continue
            top_shared_blockers.append({
                "rank": rank,
                "fanin_dep_refused_roots": fanin,
                "node_kind": "import_slot" if n_rva in import_table else ("impossible_target" if ninfo.kind == "impossible" else "code_function"),
                "dedup_issue_codes": list(ninfo.issue_codes),
                "size_bytes_bucket": _size_bucket(ninfo.byte_span) if n_rva not in import_table else "import_slot",
                "insn_count_bucket": _insn_bucket(ninfo.insn_count) if n_rva not in import_table else "import_slot",
                "coarse_unsupported_categories": list(ninfo.unsup_cats),
            })

        # ---- Pass 2: ACTUALLY COMPILE ALL unique code + import units of complete graphs ----
        all_nodes_to_compile = sorted(all_complete_code_nodes | all_complete_import_nodes)
        t_comp = time.monotonic()
        unit_make_fail: Set[int] = set()
        unit_make_fail_codes: collections.Counter[str] = collections.Counter()
        unit_compile_fail: Set[int] = set()
        unit_compile_fail_cats: collections.Counter[str] = collections.Counter()
        compiled_code_ok = 0
        compiled_imp_ok = 0
        compiled_heap_imp_ok = 0
        compiled_cond_units = 0
        expected_all_def_syms: Set[str] = set()
        units_ready = []

        for rva in all_nodes_to_compile:
            try:
                got = prog._make(rva)
            except prog.LiftError as exc:
                unit_make_fail.add(rva)
                for c in _dedup_codes_from_issues(exc.issues):
                    unit_make_fail_codes[c] += 1
                continue
            except RuntimeError:
                unit_make_fail.add(rva)
                unit_make_fail_codes["runtime_error_emit"] += 1
                continue
            if not isinstance(got, hp.md.Unit):
                unit_make_fail.add(rva)
                for c in _dedup_codes_from_issues(got):
                    unit_make_fail_codes[c] += 1
                continue
            if got.conditional:
                compiled_cond_units += 1
            units_ready.append(got)
            expected_all_def_syms.add(got.symbol)

        # Batch compile with guest.pch, verifying Mach-O arm64 MH_OBJECT + symbols, halving on failure
        halving_count = 0
        with tempfile.TemporaryDirectory(prefix="x64hv_") as td:
            folder = pathlib.Path(td)
            prog._write_header(folder)
            prog._clang(["-x", "c-header", prog.header_name, "-o", "guest.pch"], folder)
            seq = iter(range(1 << 30))

            def _compile_batch(batch_units) -> Dict[int, str]:
                nonlocal halving_count
                name = f"hb{next(seq)}"
                cpath = folder / f"{name}.c"
                opath = folder / f"{name}.o"
                cpath.write_text(prog._source(batch_units), encoding="utf-8")
                proc = subprocess.run(
                    ["clang", *prog.CFLAGS, "-include-pch", "guest.pch", "-c", cpath.name, "-o", opath.name],
                    cwd=folder,
                    capture_output=True,
                    text=True,
                )
                bad: Dict[int, str] = {}
                if proc.returncode == 0 and opath.exists():
                    defined, _undef = prog.symbols(opath)
                    bad = {u.rva: "no symbol in the object" for u in batch_units if u.symbol not in defined}
                cpath.unlink(missing_ok=True)
                opath.unlink(missing_ok=True)
                if proc.returncode == 0 and not bad:
                    return {}
                if len(batch_units) == 1:
                    return {batch_units[0].rva: bad.get(batch_units[0].rva, proc.stderr[-300:])}
                halving_count += 1
                half = len(batch_units) // 2
                return {**_compile_batch(batch_units[:half]), **_compile_batch(batch_units[half:])}

            for i in range(0, len(units_ready), BATCH_SIZE):
                chunk = units_ready[i:i + BATCH_SIZE]
                bad_map = _compile_batch(chunk)
                for rva, err_msg in bad_map.items():
                    unit_compile_fail.add(rva)
                    unit_compile_fail_cats[_categorize_compile_error(err_msg)] += 1

        # Count verified compiled units by kind
        all_bad_compile = unit_make_fail | unit_compile_fail
        for u in units_ready:
            if u.rva in unit_compile_fail:
                continue
            if u.rva in all_complete_import_nodes:
                compiled_imp_ok += 1
                if u.rva in heap_imp_slots:
                    compiled_heap_imp_ok += 1
            else:
                compiled_code_ok += 1

        comp_s = round(time.monotonic() - t_comp, 3)

        # Free heavy C strings immediately
        units_ready.clear()
        del units_ready
        gc.collect()

    # Verify symbol closure across ALL compiled complete-graph batches (no linking!)
    missing_expected_defs = len(expected_all_def_syms - all_batch_def_syms)
    unsatisfied_undef_fn_syms = len(all_batch_undef_fn_syms - all_batch_def_syms)

    # Per-root verified compile outcome
    comp_ver_r = comp_ver_b = 0
    comp_ver_sig_ok_r = comp_ver_sig_ok_b = 0
    comp_ver_sig_gt8_r = comp_ver_sig_gt8_b = 0
    comp_ver_fail_r = comp_ver_fail_b = 0
    for a, sz, sig_ok, nodes in complete_root_records:
        if nodes & all_bad_compile:
            comp_ver_fail_r += 1
            comp_ver_fail_b += sz
        else:
            comp_ver_r += 1
            comp_ver_b += sz
            if sig_ok:
                comp_ver_sig_ok_r += 1
                comp_ver_sig_ok_b += sz
            else:
                comp_ver_sig_gt8_r += 1
                comp_ver_sig_gt8_b += sz

    # Separate prior references (preserved untouched; NEVER summed with strict!)
    prior_dg: Dict[str, object] = {"status": "not_found"}
    delta_vs_843: Dict[str, object] = {}
    if PRIOR_DEPGRAPH_REPORT_PATH.is_file():
        pd = json.loads(PRIOR_DEPGRAPH_REPORT_PATH.read_text(encoding="utf-8"))
        pdp = pd.get("dependency_graph_partition", {})
        pcd = pd.get("static_complete_graph_details", {})
        p_comp = int(pdp.get("static_complete_depgraph_ranges", 0))
        p_bytes = int(pdp.get("static_complete_depgraph_bytes", 0))
        p_sig_ok = int(pcd.get("linkable_entry_signature_ranges", 0))
        p_sig_gt8 = int(pcd.get("non_linkable_entry_signature_gt_8_args_ranges", 0))
        p_with_imp = int(pcd.get("with_supported_imports_ranges", 0))
        p_self_ok = SAMPLE_COUNT - int(pdp.get("self_refused_ranges", 0))
        prior_dg = {
            "source_report": PRIOR_DEPGRAPH_REPORT_PATH.name,
            "imports_static_complete_ranges": p_comp,
            "imports_static_complete_bytes": p_bytes,
            "imports_eligible_sig_le_8_args": p_sig_ok,
            "imports_gt_8_args": p_sig_gt8,
            "imports_with_supported_imports": p_with_imp,
            "imports_self_compatible_ranges": p_self_ok,
        }
        delta_vs_843 = {
            "delta_self_compatible_ranges": self_ok_r - p_self_ok,
            "delta_static_complete_ranges": static_complete_r - p_comp,
            "delta_static_complete_bytes": static_complete_b - p_bytes,
            "delta_eligible_sig_le_8_args": static_complete_sig_ok_r - p_sig_ok,
            "delta_gt_8_args": static_complete_sig_gt8_r - p_sig_gt8,
            "delta_with_supported_imports": (static_complete_with_heap_r + static_complete_with_nonheap_imp_only_r) - p_with_imp,
            "delta_supported_import_slots": supp_imp - 33,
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
            "note": "SEPARATE METRIC — NEVER sum with heap/imports/unit counts.",
        }

    if self_ok_r + self_refused_r != n_sampled:
        raise RuntimeError("self partition mismatch")
    if static_complete_r + self_refused_r + dep_refused_r + over_limit_r + over_cap_r != n_sampled:
        raise RuntimeError("depgraph partition mismatch")

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    max_rss_mib = round(max_rss_bytes / (1024 * 1024), 2)
    total_s = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "heap_program_verified_complete_graph_compilation",
        "metric_separation_warning": "NOT linkability, NOT runtime executability, and NOT strict full-closure coverage. NEVER sum these figures with strict coverage.",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "stack": {
            "heap_api_version": hp.API_VERSION,
            "imports_api_version": hp.im.API_VERSION,
            "modules_api_version": hp.md.API_VERSION,
            "modules_abi_version": hp.md.ABI_VERSION,
            "backend_filename": VECTOR_EXTRA_PATH.name,
            "backend_api_version": str(getattr(ve, "API_VERSION", "unknown")),
            "atomics_api_version": str(getattr(ve.at, "API_VERSION", "unknown")),
            "unproven_proxy_shim_used": False,
            "conditional_rules_used": False,
            "batch_size": BATCH_SIZE,
            "jobs": 1,
            "compile_flags": [*prog.CFLAGS, "-include-pch", "guest.pch", "-c"],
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
        "import_table_summary": {
            "total_import_slots": total_imp,
            "supported_import_slots": supp_imp,
            "unsupported_import_slots": total_imp - supp_imp,
            "supported_heap_allocator_slots": len(heap_imp_slots),
            "supported_other_crt_slots": len(supp_non_heap_slots),
            "matches_expected_37_of_587": (total_imp == 587 and supp_imp == 37),
        },
        "tracked_metrics_separate": {
            "self_compatible_ranges": self_ok_r,
            "self_compatible_pct": _pct(self_ok_r, n_sampled),
            "self_compatible_bytes": self_ok_b,
            "self_refused_ranges": self_refused_r,
            "self_refused_bytes": self_refused_b,
            "complete_static_graph_ranges": static_complete_r,
            "complete_static_graph_pct": _pct(static_complete_r, n_sampled),
            "complete_static_graph_bytes": static_complete_b,
            "complete_static_graph_bytes_pct": _pct(static_complete_b, sampled_bytes),
            "complete_static_with_heap_imports_ranges": static_complete_with_heap_r,
            "complete_static_with_heap_imports_bytes": static_complete_with_heap_b,
            "complete_static_with_nonheap_imports_only_ranges": static_complete_with_nonheap_imp_only_r,
            "complete_static_with_nonheap_imports_only_bytes": static_complete_with_nonheap_imp_only_b,
            "complete_static_without_imports_ranges": static_complete_no_imp_r,
            "complete_static_without_imports_bytes": static_complete_no_imp_b,
            "complete_static_with_cycles_ranges": static_complete_cycles_r,
            "complete_static_conditional_ranges": static_complete_cond_r,
            "complete_graph_verified_compiled_ranges": comp_ver_r,
            "complete_graph_verified_compiled_pct": _pct(comp_ver_r, n_sampled),
            "complete_graph_verified_compiled_bytes": comp_ver_b,
            "complete_graph_verified_compiled_bytes_pct": _pct(comp_ver_b, sampled_bytes),
            "complete_graph_verified_compiled_and_eligible_sig_le_8_args_ranges": comp_ver_sig_ok_r,
            "complete_graph_verified_compiled_and_eligible_sig_le_8_args_bytes": comp_ver_sig_ok_b,
            "complete_graph_verified_compiled_gt_8_args_ranges": comp_ver_sig_gt8_r,
            "complete_graph_verified_compiled_gt_8_args_bytes": comp_ver_sig_gt8_b,
            "complete_graph_with_compile_failure_ranges": comp_ver_fail_r,
            "complete_graph_with_compile_failure_bytes": comp_ver_fail_b,
            "dep_refused_ranges": dep_refused_r,
            "dep_refused_bytes": dep_refused_b,
            "over_graph_node_limit_ranges": over_limit_r,
            "over_total_node_cap_ranges": over_cap_r,
            "roots_with_impossible_dependencies": roots_with_impossible,
        },
        "complete_graph_batch_compilation_verification": {
            "unique_code_nodes_in_complete_graphs": len(all_complete_code_nodes),
            "unique_import_nodes_in_complete_graphs": len(all_complete_import_nodes),
            "unique_heap_import_nodes_in_complete_graphs": len(all_complete_import_nodes & heap_imp_slots),
            "total_unique_nodes_attempted": len(all_nodes_to_compile),
            "emit_failed_nodes": len(unit_make_fail),
            "emit_failed_codes": dict(unit_make_fail_codes.most_common()),
            "compile_failed_nodes": len(unit_compile_fail),
            "compile_failed_categories": dict(unit_compile_fail_cats.most_common()),
            "compiled_code_units_ok": compiled_code_ok,
            "compiled_import_units_ok": compiled_imp_ok,
            "compiled_heap_import_units_ok": compiled_heap_imp_ok,
            "compiled_conditional_units": compiled_cond_units,
            "halving_events": halving_count,
            "graph_size_median_nodes": statistics.median(static_complete_sizes) if static_complete_sizes else 0,
            "graph_size_max_nodes": max(static_complete_sizes) if static_complete_sizes else 0,
            "graph_size_buckets": {
                k: static_complete_size_buckets[k] for k in ("1", "2-4", "5-16", "17-64", "65-256", "257+") if static_complete_size_buckets[k]
            },
            **batch_stats,
            "missing_expected_defined_symbols": missing_expected_defs,
            "unsatisfied_undefined_fn_symbols_across_batches": unsatisfied_undef_fn_syms,
            "all_closure_symbols_defined_and_satisfied_without_linking": (
                missing_expected_defs == 0 and unsatisfied_undef_fn_syms == 0 and batch_stats["batch_foreign_symbols_count"] == 0
            ),
        },
        "comparison_vs_prior_imports_843": {
            "prior_imports_depgraph": prior_dg,
            "deltas_heap_minus_imports": delta_vs_843,
            "roots_with_any_heap_import_in_graph": roots_with_any_heap_imp,
            "roots_with_any_supported_import_in_graph": roots_with_any_supp_imp,
            "roots_with_any_unknown_import_in_graph": roots_with_any_unknown_imp,
        },
        "shared_blocker_patterns_anonymous": {
            "note": "Upper bounds over observed refused nodes inside non-over-limit graphs; zero identities, RVAs, or symbol names retained.",
            "total_unique_nodes_analyzed": len(node_cache),
            "unique_blocked_nodes_referenced_by_dep_refused": len(blocking_node_fanin),
            "top_10_high_fanin_blocking_nodes": top_shared_blockers,
            "roots_by_any_observed_blocker_code": dict(blocker_any_roots.most_common()),
            "single_blocker_code_only_roots": dict(single_blocker_roots.most_common()),
            "single_blocker_code_only_bytes": {k: single_blocker_bytes[k] for k, _ in single_blocker_roots.most_common()},
            "single_blocker_pair_only_roots_top12": dict(single_pair_roots.most_common(12)),
            "single_blocker_pair_only_bytes_top12": {k: single_pair_bytes[k] for k, _ in single_pair_roots.most_common(12)},
            "multi_blocker_3plus_roots": multi_blocker_3plus_r,
            "single_refused_node_in_entire_graph_roots": single_bad_node_roots,
            "single_refused_node_single_code_roots": dict(single_bad_node_code_roots.most_common()),
        },
        "separate_strict_reference_never_summed": strict_ref,
        "execution_metadata": {
            "pe_load_seconds": pe_load_s,
            "ro_cache_build_seconds": cache_s,
            "program_init_seconds": init_s,
            "graph_walk_seconds": walk_s,
            "batch_compile_seconds": comp_s,
            "total_elapsed_seconds": total_s,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": max_rss_mib,
            "threads": 1,
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "linked_or_executed": False,
            "host_executable_generated": False,
            "retained_title_code_or_bytes_or_addresses": False,
            "retained_symbols_or_import_names_or_per_range_info": False,
            "retained_object_files_or_raw_diagnostics": False,
        },
        "limitations": [
            "Verified compilation of all unique code + import units in complete graphs to temp ARM64 MH_OBJECT batches does NOT constitute linkability, runtime support, or executable correctness.",
            "No runtime.o, entries.o, host executable, or game linking/execution was performed.",
            "Batch compilation verifies Mach-O headers and symbols per 64-unit PCH batch (not 1-file-per-unit .o files); all temporary files are deleted immediately.",
            "Shared blocker pattern counts are upper bounds because refused nodes halt decoding of their own transitive callees.",
            "rules=None leaves cross-caller argument-kind proofs refused under single-unit analysis.",
            "NEVER sum these figures with strict full-closure coverage.",
        ],
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    out_path = HERE / "aggregate_report_heap_verified.json"
    out_path.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out_path} ({len(text)} bytes); "
        f"self={self_ok_r}, static_complete={static_complete_r} ({static_complete_b} B), "
        f"compiled_verified={comp_ver_r} ({comp_ver_b} B; sig_le8={comp_ver_sig_ok_r}, gt8={comp_ver_sig_gt8_r}, fail={comp_ver_fail_r}), "
        f"units_compiled={compiled_code_ok} code + {compiled_imp_ok} imp ({compiled_heap_imp_ok} heap), "
        f"supp_imp={supp_imp}/{total_imp}, undef_unsat={unsatisfied_undef_fn_syms}, "
        f"elapsed={total_s}s, rss={max_rss_mib} MiB, hygiene={hyg['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
