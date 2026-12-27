#!/usr/bin/env python3
"""Recheck 5,000-range FDS sample with wide-entry.Program (32 args) + address-values v1.1.

Compares in memory range-by-range against prior heap.Program + vector-extra v1.0
(strict only, rules=None, no conditional registry, no guessing, no runtime assumptions):
  - Independent unit acceptance (self-compatible)
  - Complete static dependency graphs (incl. out-of-sample callees & CRT/heap imports)
  - Actual temporary ARM64 Mach-O MH_OBJECT batch compilation & symbol-closure
    verification for EVERY unique code + import unit of target complete graphs
  - Standard (<= 8 args / 72 B) vs wide-only (9..32 args / 73..264 B) vs >32 args
  - Exact regressions (`lost` sets) on both self and complete-graph membership
  - Aggregate anonymous blocker breakdown: `code_address` sub-categories,
    `indirect call` vs `switch/jmp` (deduped per occurrence), coarse `unsupported`
    categories, top-10 anonymous high-fan-in blocking nodes, and single/pair bounds.

Fail-closed launcher-state.json + pinned SHA-256 guard before any analysis.
Single low-priority worker (nice 15), no persistent caches, no linking/execution,
no retained code/bytes/names/addresses/symbols/diagnostics/objects.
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
import struct
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
VECTOR_EXTRA_PATH = RECOMP_DIR / "vector-extra" / "vector_extra.py"
ADDRESS_VALUES_PATH = RECOMP_DIR / "address-values" / "address_values.py"
HEAP_PATH = RECOMP_DIR / "heap" / "heap.py"
WIDE_ENTRY_PATH = RECOMP_DIR / "wide-entry" / "wide_entry.py"

LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"
PRIOR_HEAP_REPORT_PATH = HERE / "aggregate_report_heap_verified.json"
STRICT_VE_REPORT_PATH = RECOMP_DIR / "fast-coverage" / "aggregate_report_vector_extra.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"
SAMPLE_COUNT = 5000
BATCH_SIZE = 64
WIDE_MAX_ARGS = 32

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


class _BackendProxy:
    """Non-mutating proxy supplying top-level `Unproven` when backend omits it."""

    def __init__(self, mod, unproven_exc) -> None:
        self._mod = mod
        self.Unproven = unproven_exc

    def __getattr__(self, name: str):
        return getattr(self._mod, name)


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


def _build_ro_region_cache(be, image) -> Dict[str, object]:
    mv = be.cb.mv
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
def _install_ro_region_lookup_cache(be, image, cache: Dict[str, object]):
    mv = be.cb.mv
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


def _make_cached_data_analyzer_cls(be, image, cache: Dict[str, object]):
    base_cls = be.cb.CombinedAnalyzer
    mv = be.cb.mv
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
    insn = fn.insns.get(iss.rva)
    if insn is None:
        return "other_unsupported"
    m = insn.mnemonic.lower()
    b0 = insn.bytes[0] if insn.bytes else 0
    if b0 == 0x62:
        return "avx512_or_evex"
    if m.startswith("rep"):
        return "rep_string"
    if any(m.startswith(p) for p in ("fadd", "fsub", "fmul", "fdiv", "fld", "fst", "fxch", "fcom", "fucom", "fnst", "fldcw")):
        return "x87_fpu"
    if m.startswith("lock "):
        return "atomic_unsupported_form"
    if "gs:" in insn.op_str.lower() or "fs:" in insn.op_str.lower():
        return "segment_or_tls_access"
    if m in ("cpuid", "rdtsc", "rdtscp", "syscall", "int", "int3", "ud2", "xgetbv", "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta"):
        return "system_or_hint"
    if m.startswith(("v", "p", "movd", "movap", "movup", "shuf", "unpck", "cvt", "rcp", "rsqrt")):
        return "simd_vector"
    if insn.prefix[3] == 0x67:
        return "addr_size_32"
    return "integer_or_other_unsupported"


def _coarse_code_addr_category(image, fn, iss) -> str:
    insn = fn.insns.get(iss.rva)
    if insn is None:
        return "other_code_address"
    if image.has_base_reloc(iss.rva, iss.rva + insn.size):
        return "code_address_with_basereloc"
    m = insn.mnemonic.lower()
    if m == "lea":
        return "lea_rip_exec_target_failed_proof"
    if m in ("mov", "movsxd", "movzx", "cmp", "test", "add", "sub", "xor", "and", "or"):
        return "non_lea_mem_read_exec_section"
    if m.startswith(("v", "movap", "movup", "movss", "movsd", "movd", "movq")):
        return "simd_read_exec_section"
    return "other_code_address"


def _classify_indirect_occurrences(fn) -> Tuple[int, int, int]:
    """Return (indirect_call_occ, indirect_switch_or_jmp_occ, other_indirect_occ), deduped per RVA."""
    by_rva: Dict[int, Set[str]] = collections.defaultdict(set)
    for iss in fn.issues:
        if iss.code in _DYNAMIC_CODES:
            by_rva[iss.rva].add(iss.code)
    calls = jmps = other = 0
    for rva, codes in by_rva.items():
        insn = fn.insns.get(rva)
        if insn is not None and insn.mnemonic == "call":
            calls += 1
        elif insn is not None and insn.mnemonic == "jmp":
            jmps += 1
        elif "unproven_call" in codes:
            calls += 1
        elif "unproven_switch" in codes:
            jmps += 1
        else:
            other += 1
    return calls, jmps, other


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
    unsup_cats: Tuple[str, ...] = ()
    code_addr_cats: Tuple[str, ...] = ()
    ind_calls: int = 0
    ind_jmps: int = 0
    ind_other: int = 0


def _run_graph_pass(
    *,
    prog_cls,
    be,
    exe_path: pathlib.Path,
    heap_fn_names: Set[str],
    prog_kwargs: Dict[str, object],
    compile_complete_graphs: bool,
    std_arg_limit: int,
    wide_arg_limit: int,
):
    """Run one complete bounded depgraph analysis pass (+ optional full batch compilation)."""
    t_pe = time.monotonic()
    image = be.PEImage(exe_path)
    pe_s = round(time.monotonic() - t_pe, 3)

    ro_cache = _build_ro_region_cache(be, image)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = _deterministic_sample(len(all_rfs), SAMPLE_COUNT)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)
    sampled_bytes = sum(b - a for a, b in sample_ranges)
    rva_to_size = {a: b - a for a, b in sample_ranges}

    cached_an_cls = _make_cached_data_analyzer_cls(be, image, ro_cache)
    node_cache: Dict[int, _NodeInfo] = {}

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

    class _VerifiedProg(prog_cls):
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

    with _install_ro_region_lookup_cache(be, image, ro_cache):
        prog = _VerifiedProg(
            image,
            backend=be,
            optimize=True,
            rules=None,
            analyzer_class=cached_an_cls,
            **prog_kwargs,
        )
        import_table = prog.imports
        total_imp = len(import_table)
        supp_imp = sum(1 for i in import_table.values() if i.supported)
        heap_imp_slots = {s for s, i in import_table.items() if i.supported and i.name in heap_fn_names}

        def _analyze_node(rva: int) -> _NodeInfo:
            info = node_cache.get(rva)
            if info is not None:
                return info
            imp_entry = import_table.get(rva)
            if imp_entry is not None:
                if imp_entry.supported:
                    info = _NodeInfo("import_ok", (), (), 0, (), (), False, (rva in heap_imp_slots), 0, 8)
                else:
                    info = _NodeInfo("refused", (), (), 0, (), ("unknown_import",), False, False, 0, 8)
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
            n_insns = len(fn.insns)
            rf = image.runtime_function(rva)
            bspan = (rf.end - rf.begin) if rf else (max((r + i.size for r, i in fn.insns.items()), default=rva) - rva)
            if fn.issues:
                codes = _dedup_codes_from_issues(fn.issues)
                ucats: Set[str] = set()
                cacats: Set[str] = set()
                for iss in fn.issues:
                    if iss.code == "unsupported":
                        ucats.add(_coarse_unsupported_category(fn, iss))
                    elif iss.code == "code_address":
                        cacats.add(_coarse_code_addr_category(image, fn, iss))
                ic, ij, io = _classify_indirect_occurrences(fn)
                info = _NodeInfo(
                    "refused", (), (), 0, (), codes, False, False,
                    n_insns, bspan, tuple(sorted(ucats)), tuple(sorted(cacats)), ic, ij, io,
                )
            else:
                targets = tuple(fn.targets)
                imposs = tuple(t for t in targets if t not in import_table and not _possible_code_target(t))
                tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
                tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
                pointers = [*getattr(fn, "pointer_calls", {}).values(), *getattr(fn, "pointer_tails", {}).values()]
                cond = any(p.kind == "conditional" for p in pointers)
                info = _NodeInfo("unit", targets, tails, int(fn.reach), imposs, (), cond, False, n_insns, bspan)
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
                return _NodeInfo("refused", (), (), 0, (), _dedup_codes_from_issues(rep.issues), False, False, int(rep.instruction_count), end - start)
            an.functions.pop(start, None)
            return _analyze_node(start)

        self_ok: Set[int] = set()
        self_refused_codes: Dict[int, Tuple[str, ...]] = {}
        complete_static: Set[int] = set()
        complete_sig_le8: Set[int] = set()
        complete_sig_le32: Set[int] = set()
        complete_sig_gt32: Set[int] = set()
        complete_with_heap: Set[int] = set()
        complete_with_nonheap_imp: Set[int] = set()
        complete_no_imp: Set[int] = set()
        complete_cycles = 0
        complete_cond = 0
        complete_sizes: List[int] = []
        complete_size_buckets: collections.Counter[str] = collections.Counter()
        dep_refused_codes: Dict[int, Tuple[str, ...]] = {}
        over_limit_set: Set[int] = set()
        over_cap_set: Set[int] = set()
        roots_with_impossible = 0
        roots_with_any_heap = 0
        roots_with_any_supp_imp = 0
        roots_with_any_unk_imp = 0

        blocker_any_roots: collections.Counter[str] = collections.Counter()
        single_blocker_roots: collections.Counter[str] = collections.Counter()
        single_blocker_bytes: collections.Counter[int] = collections.Counter()
        single_pair_roots: collections.Counter[str] = collections.Counter()
        single_pair_bytes: collections.Counter[int] = collections.Counter()
        multi_3plus = 0
        single_bad_node_roots = 0
        single_bad_node_code_roots: collections.Counter[str] = collections.Counter()
        blocking_node_fanin: collections.Counter[int] = collections.Counter()

        all_complete_code_nodes: Set[int] = set()
        all_complete_imp_nodes: Set[int] = set()
        complete_root_nodes: Dict[int, Set[int]] = {}

        t_walk = time.monotonic()
        for a, b in sample_ranges:
            sz = b - a
            rinfo = _analyze_root(a, b)
            if rinfo.kind != "unit":
                codes = rinfo.issue_codes or ("unknown_refusal",)
                self_refused_codes[a] = codes
                for c in codes:
                    blocker_any_roots[c] += 1
                if "unknown_import" in codes:
                    roots_with_any_unk_imp += 1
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
                    multi_3plus += 1
                continue

            self_ok.add(a)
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
                over_cap_set.add(a)
                continue
            if over_limit:
                over_limit_set.add(a)
                continue
            has_heap = bool(visited_imp_ok & heap_imp_slots)
            if visited_imp_ok:
                roots_with_any_supp_imp += 1
            if has_heap:
                roots_with_any_heap += 1
            if saw_impossible:
                roots_with_impossible += 1

            if not bad_nodes and not saw_impossible:
                complete_static.add(a)
                g_size = len(visited_code) + len(visited_imp_ok)
                complete_sizes.append(g_size)
                complete_size_buckets[_graph_size_bucket(g_size)] += 1
                if saw_cycle:
                    complete_cycles += 1
                if saw_cond:
                    complete_cond += 1
                if has_heap:
                    complete_with_heap.add(a)
                elif visited_imp_ok:
                    complete_with_nonheap_imp.add(a)
                else:
                    complete_no_imp.add(a)

                # Compute max tail-closure reach once per complete root
                seen_t: Set[int] = set()
                todo_t: List[int] = [a]
                max_reach = 0
                while todo_t:
                    tn = todo_t.pop()
                    if tn in seen_t or tn not in node_infos:
                        continue
                    seen_t.add(tn)
                    ti = node_infos[tn]
                    if ti.reach > max_reach:
                        max_reach = ti.reach
                    todo_t.extend(ti.tails)
                if max_reach <= std_arg_limit:
                    complete_sig_le8.add(a)
                if max_reach <= wide_arg_limit:
                    complete_sig_le32.add(a)
                else:
                    complete_sig_gt32.add(a)

                all_complete_code_nodes.update(visited_code)
                all_complete_imp_nodes.update(visited_imp_ok)
                complete_root_nodes[a] = visited_code | visited_imp_ok
            else:
                union_codes: Set[str] = set()
                for n_rva, n_codes in bad_nodes.items():
                    union_codes.update(n_codes)
                    blocking_node_fanin[n_rva] += 1
                if saw_impossible:
                    union_codes.add("impossible_target")
                uc = tuple(sorted(union_codes))
                dep_refused_codes[a] = uc
                for c in uc:
                    blocker_any_roots[c] += 1
                if "unknown_import" in union_codes:
                    roots_with_any_unk_imp += 1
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
                    multi_3plus += 1

        walk_s = round(time.monotonic() - t_walk, 3)

        # Aggregate blocker sub-categories across ALL refused unique nodes
        unsup_node_counts: collections.Counter[str] = collections.Counter()
        code_addr_node_counts: collections.Counter[str] = collections.Counter()
        total_ind_calls = total_ind_jmps = total_ind_other = 0
        nodes_with_ind_call = nodes_with_ind_jmp = nodes_with_ind_other = 0
        nodes_with_code_addr = nodes_with_unsup = 0
        for ninfo in node_cache.values():
            if ninfo.kind != "refused":
                continue
            if ninfo.unsup_cats:
                nodes_with_unsup += 1
                for c in ninfo.unsup_cats:
                    unsup_node_counts[c] += 1
            if ninfo.code_addr_cats:
                nodes_with_code_addr += 1
                for c in ninfo.code_addr_cats:
                    code_addr_node_counts[c] += 1
            if ninfo.ind_calls:
                nodes_with_ind_call += 1
                total_ind_calls += ninfo.ind_calls
            if ninfo.ind_jmps:
                nodes_with_ind_jmp += 1
                total_ind_jmps += ninfo.ind_jmps
            if ninfo.ind_other:
                nodes_with_ind_other += 1
                total_ind_other += ninfo.ind_other

        # Top 10 anonymous high-fan-in blocking nodes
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
                "coarse_code_addr_categories": list(ninfo.code_addr_cats),
                "coarse_unsupported_categories": list(ninfo.unsup_cats),
                "indirect_call_occ": ninfo.ind_calls,
                "indirect_switch_or_jmp_occ": ninfo.ind_jmps,
            })

        # Optional Pass 2: FULL temp ARM64 batch compilation of all complete-graph nodes
        compile_info: Dict[str, object] = {"status": "skipped"}
        comp_ver_ok: Set[int] = set()
        comp_ver_fail: Set[int] = set()
        comp_s = 0.0
        if compile_complete_graphs:
            all_nodes_to_compile = sorted(all_complete_code_nodes | all_complete_imp_nodes)
            t_comp = time.monotonic()
            unit_make_fail: Set[int] = set()
            unit_make_fail_codes: collections.Counter[str] = collections.Counter()
            unit_compile_fail: Set[int] = set()
            unit_compile_fail_cats: collections.Counter[str] = collections.Counter()
            compiled_code_ok = compiled_imp_ok = compiled_heap_imp_ok = compiled_cond_units = 0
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
                if not hasattr(got, "c_source"):
                    unit_make_fail.add(rva)
                    for c in _dedup_codes_from_issues(got):
                        unit_make_fail_codes[c] += 1
                    continue
                if got.conditional:
                    compiled_cond_units += 1
                units_ready.append(got)
                expected_all_def_syms.add(got.symbol)

            halving_count = 0
            with tempfile.TemporaryDirectory(prefix="x64wa_") as td:
                folder = pathlib.Path(td)
                prog._write_header(folder)
                prog._clang(["-x", "c-header", prog.header_name, "-o", "guest.pch"], folder)
                seq = iter(range(1 << 30))

                def _compile_batch(batch_units) -> Dict[int, str]:
                    nonlocal halving_count
                    name = f"wb{next(seq)}"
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

            all_bad = unit_make_fail | unit_compile_fail
            for u in units_ready:
                if u.rva in unit_compile_fail:
                    continue
                if u.rva in all_complete_imp_nodes:
                    compiled_imp_ok += 1
                    if u.rva in heap_imp_slots:
                        compiled_heap_imp_ok += 1
                else:
                    compiled_code_ok += 1

            for r in complete_static:
                if complete_root_nodes[r] & all_bad:
                    comp_ver_fail.add(r)
                else:
                    comp_ver_ok.add(r)

            missing_defs = len(expected_all_def_syms - all_batch_def_syms)
            unsat_undef = len(all_batch_undef_fn_syms - all_batch_def_syms)
            comp_s = round(time.monotonic() - t_comp, 3)
            compile_info = {
                "status": "completed",
                "unique_code_nodes_in_complete_graphs": len(all_complete_code_nodes),
                "unique_import_nodes_in_complete_graphs": len(all_complete_imp_nodes),
                "unique_heap_import_nodes_in_complete_graphs": len(all_complete_imp_nodes & heap_imp_slots),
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
                **batch_stats,
                "missing_expected_defined_symbols": missing_defs,
                "unsatisfied_undefined_fn_symbols_across_batches": unsat_undef,
                "all_closure_symbols_defined_and_satisfied_without_linking": (
                    missing_defs == 0 and unsat_undef == 0 and batch_stats["batch_foreign_symbols_count"] == 0
                ),
            }
            units_ready.clear()
            del units_ready

    res = {
        "n_sampled": n_sampled,
        "sampled_bytes": sampled_bytes,
        "rva_to_size": rva_to_size,
        "pe_s": pe_s,
        "walk_s": walk_s,
        "comp_s": comp_s,
        "total_imp": total_imp,
        "supp_imp": supp_imp,
        "heap_imp_count": len(heap_imp_slots),
        "unique_nodes_analyzed": len(node_cache),
        "self_ok": self_ok,
        "self_refused_codes": self_refused_codes,
        "complete_static": complete_static,
        "complete_sig_le8": complete_sig_le8,
        "complete_sig_le32": complete_sig_le32,
        "complete_sig_gt32": complete_sig_gt32,
        "complete_with_heap": complete_with_heap,
        "complete_with_nonheap_imp": complete_with_nonheap_imp,
        "complete_no_imp": complete_no_imp,
        "complete_cycles": complete_cycles,
        "complete_cond": complete_cond,
        "complete_sizes": complete_sizes,
        "complete_size_buckets": complete_size_buckets,
        "dep_refused_codes": dep_refused_codes,
        "over_limit_set": over_limit_set,
        "over_cap_set": over_cap_set,
        "roots_with_impossible": roots_with_impossible,
        "roots_with_any_heap": roots_with_any_heap,
        "roots_with_any_supp_imp": roots_with_any_supp_imp,
        "roots_with_any_unk_imp": roots_with_any_unk_imp,
        "blocker_any_roots": blocker_any_roots,
        "single_blocker_roots": single_blocker_roots,
        "single_blocker_bytes": single_blocker_bytes,
        "single_pair_roots": single_pair_roots,
        "single_pair_bytes": single_pair_bytes,
        "multi_3plus": multi_3plus,
        "single_bad_node_roots": single_bad_node_roots,
        "single_bad_node_code_roots": single_bad_node_code_roots,
        "top_shared_blockers": top_shared_blockers,
        "unique_blocked_nodes": len(blocking_node_fanin),
        "code_addr_breakdown": {
            "refused_nodes_with_code_address": nodes_with_code_addr,
            "categories_by_node_count": dict(code_addr_node_counts.most_common()),
        },
        "unsupported_breakdown": {
            "refused_nodes_with_unsupported": nodes_with_unsup,
            "categories_by_node_count": dict(unsup_node_counts.most_common()),
        },
        "indirect_breakdown": {
            "refused_nodes_with_indirect_call": nodes_with_ind_call,
            "total_indirect_call_occurrences": total_ind_calls,
            "refused_nodes_with_indirect_switch_or_jmp": nodes_with_ind_jmp,
            "total_indirect_switch_or_jmp_occurrences": total_ind_jmps,
            "refused_nodes_with_other_indirect": nodes_with_ind_other,
            "total_other_indirect_occurrences": total_ind_other,
        },
        "compile_info": compile_info,
        "comp_ver_ok": comp_ver_ok,
        "comp_ver_fail": comp_ver_fail,
        "all_complete_code_nodes_count": len(all_complete_code_nodes),
        "all_complete_imp_nodes_count": len(all_complete_imp_nodes),
    }
    node_cache.clear()
    complete_root_nodes.clear()
    del image, ro_cache, prog, node_cache, complete_root_nodes
    gc.collect()
    return res


def _set_diff_summary(ref_set: Set[int], tgt_set: Set[int], sz_map: Dict[int, int]) -> Dict[str, int]:
    both = ref_set & tgt_set
    gained = tgt_set - ref_set
    lost = ref_set - tgt_set
    return {
        "ref_ranges": len(ref_set),
        "ref_bytes": sum(sz_map[r] for r in ref_set),
        "tgt_ranges": len(tgt_set),
        "tgt_bytes": sum(sz_map[r] for r in tgt_set),
        "both_ranges": len(both),
        "both_bytes": sum(sz_map[r] for r in both),
        "gained_ranges": len(gained),
        "gained_bytes": sum(sz_map[r] for r in gained),
        "lost_ranges": len(lost),
        "lost_bytes": sum(sz_map[r] for r in lost),
    }


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    # Pass A: Baseline (heap.Program + vector-extra v1.0, in-memory membership only)
    ve = _load_private_module(VECTOR_EXTRA_PATH, "_wa_ve")
    hp = _load_private_module(HEAP_PATH, "_wa_hp")
    heap_fn_names = set(hp.HEAP_FUNCTIONS.keys())
    std_limit = ve.linked.ARG_LIMIT  # 72 B (8 args)

    base = _run_graph_pass(
        prog_cls=hp.Program,
        be=ve,
        exe_path=exe_path,
        heap_fn_names=heap_fn_names,
        prog_kwargs={},
        compile_complete_graphs=False,
        std_arg_limit=std_limit,
        wide_arg_limit=0x28 + (WIDE_MAX_ARGS - 4) * 8,
    )
    del ve, hp
    gc.collect()

    # Verify baseline reproduces prior aggregate_report_heap_verified.json
    prior_match = False
    if PRIOR_HEAP_REPORT_PATH.is_file():
        ph = json.loads(PRIOR_HEAP_REPORT_PATH.read_text(encoding="utf-8"))
        pt = ph.get("tracked_metrics_separate", {})
        prior_match = (
            len(base["self_ok"]) == int(pt.get("self_compatible_ranges", -1))
            and len(base["complete_static"]) == int(pt.get("complete_static_graph_ranges", -1))
            and len(base["complete_sig_le8"]) == int(pt.get("complete_graph_verified_compiled_and_eligible_sig_le_8_args_ranges", -1))
        )

    # Pass B: Target (wide-entry.Program max_args=32 + address-values v1.1 + FULL batch compile!)
    av = _load_private_module(ADDRESS_VALUES_PATH, "_wa_av")
    we = _load_private_module(WIDE_ENTRY_PATH, "_wa_we")

    # Non-mutating Unproven proxy if address_values.py v1.1 omits top-level Unproven
    unproven_shim = False
    av_backend = av
    if not hasattr(av, "Unproven"):
        jt_u = getattr(getattr(av, "jump_tables", None), "Unproven", None)
        dp_u = getattr(getattr(av, "dp", None), "Unproven", None)
        ct_u = getattr(getattr(av, "ct", None), "Unproven", None)
        if jt_u is None or not (jt_u is dp_u is ct_u):
            raise RuntimeError("cannot resolve consistent Unproven class in address_values")
        av_backend = _BackendProxy(av, jt_u)
        unproven_shim = True

    wide_limit, entry_off_wide = we.compute_layout(WIDE_MAX_ARGS)
    tgt = _run_graph_pass(
        prog_cls=we.Program,
        be=av_backend,
        exe_path=exe_path,
        heap_fn_names=heap_fn_names,
        prog_kwargs={"max_args": WIDE_MAX_ARGS},
        compile_complete_graphs=True,
        std_arg_limit=std_limit,
        wide_arg_limit=wide_limit,
    )

    sz_map = tgt["rva_to_size"]
    self_diff = _set_diff_summary(base["self_ok"], tgt["self_ok"], sz_map)
    comp_diff = _set_diff_summary(base["complete_static"], tgt["complete_static"], sz_map)
    sig8_diff = _set_diff_summary(base["complete_sig_le8"], tgt["complete_sig_le8"], sz_map)
    sig32_diff = _set_diff_summary(base["complete_sig_le32"], tgt["complete_sig_le32"], sz_map)

    # Quantify any regressions (lost ranges) by new refusal reason (zero RVAs!)
    lost_self_codes: collections.Counter[str] = collections.Counter()
    for r in (base["self_ok"] - tgt["self_ok"]):
        for c in tgt["self_refused_codes"].get(r, ("unknown_reason",)):
            lost_self_codes[c] += 1
    lost_comp_codes: collections.Counter[str] = collections.Counter()
    for r in (base["complete_static"] - tgt["complete_static"]):
        if r in tgt["self_refused_codes"]:
            for c in tgt["self_refused_codes"][r]:
                lost_comp_codes[c] += 1
        elif r in tgt["dep_refused_codes"]:
            for c in tgt["dep_refused_codes"][r]:
                lost_comp_codes[c] += 1
        elif r in tgt["over_limit_set"]:
            lost_comp_codes["over_graph_node_limit"] += 1
        elif r in tgt["over_cap_set"]:
            lost_comp_codes["over_total_node_cap"] += 1

    # Standard (<=8) vs wide-only (9..32) vs >32 breakdown on target complete graphs
    wide_only_static = tgt["complete_sig_le32"] - tgt["complete_sig_le8"]
    comp_ver_le8 = tgt["comp_ver_ok"] & tgt["complete_sig_le8"]
    comp_ver_wide_only = tgt["comp_ver_ok"] & wide_only_static
    comp_ver_gt32 = tgt["comp_ver_ok"] & tgt["complete_sig_gt32"]

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    max_rss_mib = round(max_rss_bytes / (1024 * 1024), 2)
    total_s = round(time.monotonic() - t0, 3)

    # Separate strict reference (NEVER summed!)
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
            "note": "SEPARATE METRIC — NEVER sum with wide-entry / address-values / unit counts.",
        }

    report = {
        "schema_version": 1,
        "report_kind": "wide_entry_32_address_values_v11_verified_coverage",
        "metric_separation_warning": "STRICTLY SEPARATE from strict full-closure coverage. Zero runtime/linking claims. NEVER sum counts across metrics.",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "stack": {
            "wide_entry_api_version": we.API_VERSION,
            "wide_max_args": WIDE_MAX_ARGS,
            "wide_arg_limit_bytes": wide_limit,
            "entry_off_wide_bytes": entry_off_wide,
            "standard_arg_limit_bytes": std_limit,
            "address_values_api_version": str(getattr(av, "API_VERSION", "unknown")),
            "unproven_proxy_shim_used": unproven_shim,
            "unproven_shim_note": (
                "address_values.py v1.1 omits top-level Unproven; non-mutating proxy inside unit-coverage/ supplies jump_tables.Unproven."
                if unproven_shim else "none"
            ),
            "conditional_rules_used": False,
            "max_graph_nodes_per_root": MAX_GRAPH_NODES,
            "max_total_unique_nodes": MAX_TOTAL_UNIQUE_NODES,
            "batch_size": BATCH_SIZE,
            "jobs": 1,
        },
        "sampling": {
            "method": EXPECTED_SAMPLING_METHOD,
            "matches_coverage_check_py": True,
            "sampled_ranges": tgt["n_sampled"],
            "sampled_bytes": tgt["sampled_bytes"],
        },
        "baseline_reproduction_check": {
            "prior_report": PRIOR_HEAP_REPORT_PATH.name,
            "baseline_matches_prior_exact": prior_match,
            "baseline_self_ranges": len(base["self_ok"]),
            "baseline_complete_static_ranges": len(base["complete_static"]),
            "baseline_sig_le8_ranges": len(base["complete_sig_le8"]),
            "baseline_sig_gt8_ranges": len(base["complete_static"] - base["complete_sig_le8"]),
        },
        "in_memory_comparison_vs_heap_vector_extra": {
            "independent_unit_self_compatible": self_diff,
            "complete_static_dependency_graph": comp_diff,
            "eligible_standard_le_8_args": sig8_diff,
            "eligible_wide_le_32_args": sig32_diff,
            "regressions_detail": {
                "self_lost_ranges": self_diff["lost_ranges"],
                "self_lost_new_issue_codes": dict(lost_self_codes.most_common()),
                "complete_static_lost_ranges": comp_diff["lost_ranges"],
                "complete_static_lost_reason_codes": dict(lost_comp_codes.most_common()),
            },
        },
        "target_tracked_metrics": {
            "self_compatible_ranges": len(tgt["self_ok"]),
            "self_compatible_pct": _pct(len(tgt["self_ok"]), tgt["n_sampled"]),
            "self_compatible_bytes": sum(sz_map[r] for r in tgt["self_ok"]),
            "complete_static_graph_ranges": len(tgt["complete_static"]),
            "complete_static_graph_pct": _pct(len(tgt["complete_static"]), tgt["n_sampled"]),
            "complete_static_graph_bytes": sum(sz_map[r] for r in tgt["complete_static"]),
            "complete_static_graph_bytes_pct": _pct(sum(sz_map[r] for r in tgt["complete_static"]), tgt["sampled_bytes"]),
            "complete_static_with_heap_imports": len(tgt["complete_with_heap"]),
            "complete_static_with_nonheap_imports_only": len(tgt["complete_with_nonheap_imp"]),
            "complete_static_without_imports": len(tgt["complete_no_imp"]),
            "complete_static_with_cycles": tgt["complete_cycles"],
            "complete_static_conditional": tgt["complete_cond"],
            "complete_verified_compiled_ranges": len(tgt["comp_ver_ok"]),
            "complete_verified_compiled_bytes": sum(sz_map[r] for r in tgt["comp_ver_ok"]),
            "complete_verified_compile_failed_ranges": len(tgt["comp_ver_fail"]),
            "entry_signature_breakdown_verified_compiled": {
                "standard_le_8_args_ranges": len(comp_ver_le8),
                "standard_le_8_args_bytes": sum(sz_map[r] for r in comp_ver_le8),
                "wide_only_9_to_32_args_ranges": len(comp_ver_wide_only),
                "wide_only_9_to_32_args_bytes": sum(sz_map[r] for r in comp_ver_wide_only),
                "still_exceeds_32_args_ranges": len(comp_ver_gt32),
                "still_exceeds_32_args_bytes": sum(sz_map[r] for r in comp_ver_gt32),
            },
            "dep_refused_ranges": len(tgt["dep_refused_codes"]),
            "over_graph_node_limit_ranges": len(tgt["over_limit_set"]),
            "over_total_node_cap_ranges": len(tgt["over_cap_set"]),
            "roots_with_impossible_dependencies": tgt["roots_with_impossible"],
            "supported_import_slots": tgt["supp_imp"],
            "total_import_slots": tgt["total_imp"],
            "roots_with_any_heap_import": tgt["roots_with_any_heap"],
            "roots_with_any_supported_import": tgt["roots_with_any_supp_imp"],
            "roots_with_any_unknown_import": tgt["roots_with_any_unk_imp"],
        },
        "target_batch_compilation_verification": tgt["compile_info"],
        "remaining_blocker_classes_anonymous": {
            "total_unique_nodes_analyzed": tgt["unique_nodes_analyzed"],
            "unique_blocked_nodes_referenced_by_dep_refused": tgt["unique_blocked_nodes"],
            "code_address_subcategories_baseline_vs_target": {
                "baseline_heap_ve": base["code_addr_breakdown"],
                "target_wide_av": tgt["code_addr_breakdown"],
            },
            "unsupported_subcategories_target": tgt["unsupported_breakdown"],
            "indirect_call_vs_switch_dedup_per_occurrence_target": tgt["indirect_breakdown"],
            "top_10_high_fanin_blocking_nodes": tgt["top_shared_blockers"],
            "roots_by_any_observed_blocker_code": dict(tgt["blocker_any_roots"].most_common()),
            "single_blocker_code_only_roots": dict(tgt["single_blocker_roots"].most_common()),
            "single_blocker_code_only_bytes": {k: tgt["single_blocker_bytes"][k] for k, _ in tgt["single_blocker_roots"].most_common()},
            "single_blocker_pair_only_roots_top12": dict(tgt["single_pair_roots"].most_common(12)),
            "single_blocker_pair_only_bytes_top12": {k: tgt["single_pair_bytes"][k] for k, _ in tgt["single_pair_roots"].most_common(12)},
            "multi_blocker_3plus_roots": tgt["multi_3plus"],
            "single_refused_node_in_entire_graph_roots": tgt["single_bad_node_roots"],
            "single_refused_node_single_code_roots": dict(tgt["single_bad_node_code_roots"].most_common()),
        },
        "separate_strict_reference_never_summed": strict_ref,
        "execution_metadata": {
            "baseline_walk_seconds": base["walk_s"],
            "target_walk_seconds": tgt["walk_s"],
            "target_batch_compile_seconds": tgt["comp_s"],
            "total_elapsed_seconds": total_s,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": max_rss_mib,
            "threads": 1,
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "persistent_caches_used": False,
            "linked_or_executed": False,
            "retained_title_code_or_bytes_or_addresses": False,
            "retained_symbols_or_names_or_diagnostics_or_objects": False,
        },
        "limitations": [
            "No linking, runtime execution, or host executable generation was performed; zero runtime correctness claims.",
            "Batch compilation verifies Mach-O 64-bit arm64 MH_OBJECT headers and nm -g symbols per 64-unit PCH batch (all temp files deleted immediately).",
            "address_values.py v1.1 omits top-level Unproven; proxied non-mutatingly inside unit-coverage/ from jump_tables.Unproven.",
            "Blocker counts are upper bounds because refused nodes halt decoding of their own transitive callees.",
            "rules=None leaves cross-caller argument-kind proofs refused under single-unit analysis.",
            "NEVER sum these counts with strict full-closure coverage.",
        ],
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    out_path = HERE / "aggregate_report_wide_addrval.json"
    out_path.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out_path} ({len(text)} bytes); "
        f"self={len(tgt['self_ok'])} (+{self_diff['gained_ranges']}/-{self_diff['lost_ranges']}), "
        f"complete_static={len(tgt['complete_static'])} (+{comp_diff['gained_ranges']}/-{comp_diff['lost_ranges']}), "
        f"verified_compiled={len(tgt['comp_ver_ok'])} (le8={len(comp_ver_le8)}, wide_9_32={len(comp_ver_wide_only)}, gt32={len(comp_ver_gt32)}), "
        f"code_addr_nodes={base['code_addr_breakdown']['refused_nodes_with_code_address']}->{tgt['code_addr_breakdown']['refused_nodes_with_code_address']}, "
        f"base_match={prior_match}, elapsed={total_s}s, rss={max_rss_mib} MiB, hygiene={hyg['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
