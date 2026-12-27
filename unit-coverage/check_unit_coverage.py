#!/usr/bin/env python3
"""Independent unit-compilation coverage measurement (static-recomp/unit-coverage/).

Measures how many of the identical deterministic 5,000-range FDS `.pdata` sample
functions translate and compile as independent ARM64 Mach-O object units with
unresolved call/import dependencies remaining, using:
  - static-recomp/imports/imports.py  (v1.0, on modules/modules.py v1.0 ABI 1)
  - static-recomp/vector-extra/vector_extra.py  (v1.0, on atomics/atomics.py v1.1)

STRICTLY SEPARATE METRIC FROM STRICT FULL-CLOSURE COVERAGE:
  - A compiled unit says nothing about transitive callees or linkability.
  - NEVER add unit counts to strict full-closure counts.
  - Uses STRICT mode (rules=None): zero conditional rules, zero synthetic targets.
  - No linking or execution of game code.
  - Aggregate counts ONLY: zero title bytes, code, RVAs, addresses, DLL/import
    names, raw diagnostics, translated C source, or object files retained.

Upstream integration note:
  - `vector_extra.py` v1.0 (and `atomics.py` v1.1) do not re-export `Unproven`
    at module top level, whereas `imports.py` catches `backend.Unproven` when
    proving indirect register calls loaded from import slots. This script wraps
    the loaded backend in a non-mutating proxy exposing `Unproven` from
    `vector_extra.jump_tables.Unproven` without modifying any sibling file.
"""

from __future__ import annotations

import bisect
import collections
import contextlib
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
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
VECTOR_EXTRA_PATH = RECOMP_DIR / "vector-extra" / "vector_extra.py"
IMPORTS_PATH = RECOMP_DIR / "imports" / "imports.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"
STRICT_VE_REPORT_PATH = RECOMP_DIR / "fast-coverage" / "aggregate_report_vector_extra.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"
SAMPLE_COUNT = 5000
BATCH_SIZE = 64

_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})
_MATH_NAMES = frozenset(
    "sqrt sin cos tan asin acos atan exp log log10 sinh cosh tanh floor ceil round trunc pow atan2 fmod".split()
    + [n + "f" for n in "sqrt sin cos tan asin acos atan exp log log10 sinh cosh tanh floor ceil round trunc pow atan2 fmod".split()]
    + ["fabs", "ldexp", "frexp", "modf", "modff"]
)
_MEM_NAMES = frozenset({"memcpy", "memmove", "memcmp", "memchr", "memset"})
_STR_NAMES = frozenset({"strlen"})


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
    """Non-mutating proxy exposing `Unproven` for imports.py compatibility."""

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
    """Read-only O(1) cache for immutable_regions / mutable_regions during Program.__init__ & measure."""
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
    """Subclass of CombinedAnalyzer accepting ONLY (self, image), overriding ONLY _data_problem.
    Never clears insns/stmts/states (required by modules.py before emitting C)."""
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


def _dedup_issue_codes(issues_list: Sequence[Mapping[str, object]]) -> Set[str]:
    codes = {str(i.get("code", "unknown")) for i in issues_list}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return codes


def _categorize_compile_error(msg: str) -> str:
    low = msg.lower()
    if "no symbol in the object" in low:
        return "missing_defined_symbol"
    if "mach-o" in low or "arch_mismatch" in low:
        return "macho_arch_mismatch"
    if "error:" in low:
        if "undeclared" in low:
            return "clang_undeclared_identifier"
        if "incompatible" in low or "type" in low:
            return "clang_type_error"
        if "unused" in low or "werror" in low:
            return "clang_warning_as_error"
        return "clang_compile_error"
    return "other_compile_error"


def _req_bucket(n: int) -> str:
    if n == 0:
        return "0"
    if n == 1:
        return "1"
    if n <= 3:
        return "2-3"
    if n <= 7:
        return "4-7"
    if n <= 15:
        return "8-15"
    return "16+"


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


def _import_table_aggregates(imp_table) -> Dict[str, object]:
    total = len(imp_table)
    supported = sum(1 for i in imp_table.values() if i.supported)
    ordinal = sum(1 for i in imp_table.values() if i.name is None)
    named = total - ordinal
    unique_dlls = len({i.dll for i in imp_table.values()})
    unique_supported_dlls = len({i.dll for i in imp_table.values() if i.supported})
    cat_counts: collections.Counter[str] = collections.Counter()
    for i in imp_table.values():
        if not i.supported or i.name is None:
            continue
        if i.name in _MATH_NAMES:
            cat_counts["crt_math"] += 1
        elif i.name in _MEM_NAMES:
            cat_counts["crt_memory"] += 1
        elif i.name in _STR_NAMES:
            cat_counts["crt_string"] += 1
        else:
            cat_counts["crt_other"] += 1
    return {
        "total_import_slots": total,
        "supported_import_slots": supported,
        "unsupported_import_slots": total - supported,
        "named_import_slots": named,
        "ordinal_import_slots": ordinal,
        "unique_dll_count": unique_dlls,
        "unique_supported_dll_count": unique_supported_dlls,
        "supported_by_generic_category": dict(cat_counts.most_common()),
        "matches_expected_587_total": (total == 587),
        "matches_parent_33_supported": (supported == 33),
    }


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    ve = _load_private_module(VECTOR_EXTRA_PATH, "_uc_vector_extra")
    imp = _load_private_module(IMPORTS_PATH, "_uc_imports")

    # Verify Unproven location without mutating vector_extra or atomics
    unproven_exc = getattr(ve, "Unproven", None)
    shim_applied = False
    if unproven_exc is None:
        jt_u = getattr(getattr(ve, "jump_tables", None), "Unproven", None)
        dp_u = getattr(getattr(ve, "dp", None), "Unproven", None)
        ct_u = getattr(getattr(ve, "ct", None), "Unproven", None)
        if jt_u is None or not (jt_u is dp_u is ct_u):
            raise RuntimeError("cannot resolve consistent Unproven exception class in vector_extra")
        unproven_exc = jt_u
        shim_applied = True
    backend_proxy = _BackendProxy(ve, unproven_exc) if shim_applied else ve

    t_pe = time.monotonic()
    image = ve.PEImage(exe_path)
    pe_load_s = round(time.monotonic() - t_pe, 3)

    t_cache = time.monotonic()
    ro_cache = _build_ro_region_cache(ve, image)
    cache_s = round(time.monotonic() - t_cache, 3)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = _deterministic_sample(len(all_rfs), SAMPLE_COUNT)
    sample_ranges = [all_rfs[i] for i in idxs]
    sample_starts_set = {a for a, _ in sample_ranges}
    n_sampled = len(sample_ranges)
    sampled_bytes = sum(b - a for a, b in sample_ranges)

    # Batch/Mach-O/symbol verification stats recorded by non-mutating Program subclass
    batch_stats: Dict[str, object] = {
        "batch_objects_checked": 0,
        "batch_objects_arm64_mh_object_ok": 0,
        "batch_objects_arch_mismatch": 0,
        "batch_object_bytes_sum": 0,
        "batch_defined_symbols_sum": 0,
        "batch_undefined_symbols_sum": 0,
        "batch_foreign_symbols_count": 0,
    }
    undef_fn_syms: Set[str] = set()
    undef_import_syms: Set[str] = set()
    undef_non_import_syms: Set[str] = set()
    all_def_syms: Set[str] = set()

    class _VerifiedUnitProgram(imp.Program):
        def symbols(self, obj):
            p = pathlib.Path(obj)
            arch_ok = _is_arm64_macho_object(p)
            batch_stats["batch_objects_checked"] += 1
            try:
                batch_stats["batch_object_bytes_sum"] += p.stat().st_size
            except OSError:
                pass
            if arch_ok:
                batch_stats["batch_objects_arm64_mh_object_ok"] += 1
            else:
                batch_stats["batch_objects_arch_mismatch"] += 1
                # Return empty defined set so modules.measure marks every unit in this batch failed
                return set(), set()
            defined, undefined = super().symbols(obj)
            prefix = f"x64m_{self.tag}_"
            fn_prefix = f"x64m_{self.tag}_fn_"
            batch_stats["batch_defined_symbols_sum"] += len(defined)
            batch_stats["batch_undefined_symbols_sum"] += len(undefined)
            foreign = [s for s in (defined | undefined) if not s.startswith(prefix)]
            batch_stats["batch_foreign_symbols_count"] += len(foreign)
            all_def_syms.update(defined)
            for s in undefined:
                if s.startswith(fn_prefix):
                    undef_fn_syms.add(s)
                    try:
                        r = int(s[len(fn_prefix):], 16)
                    except ValueError:
                        continue
                    if r in self.imports:
                        undef_import_syms.add(s)
                    else:
                        undef_non_import_syms.add(s)
            return defined, undefined

    # Verify _data_problem cache parity on 20 sample checks (non-mutating)
    orig_an = ve.cb.CombinedAnalyzer(image)
    cached_an_cls = _make_cached_data_analyzer_cls(ve, image, ro_cache)
    cached_an = cached_an_cls(image)
    dp_mismatches = 0
    for s in image.sections[:8]:
        for off in (0, 8, min(64, max(0, s.vsize - 8))):
            if off < s.vsize:
                a_res = orig_an._data_problem(s.rva + off, 8)
                c_res = cached_an._data_problem(s.rva + off, 8)
                if (a_res is None) != (c_res is None) or (a_res and c_res and a_res[0] != c_res[0]):
                    dp_mismatches += 1
    del orig_an, cached_an
    if dp_mismatches:
        raise RuntimeError(f"_data_problem cache parity mismatch: {dp_mismatches}")

    # Instantiate Program and run measure() with read-only region cache
    t_init = time.monotonic()
    with _install_ro_region_lookup_cache(ve, image, ro_cache):
        prog = _VerifiedUnitProgram(
            image,
            backend=backend_proxy,
            optimize=True,
            rules=None,
            analyzer_class=cached_an_cls,
        )
        init_s = round(time.monotonic() - t_init, 3)

        # Counters (strictly aggregate; zero RVAs/names/diagnostics retained)
        unit_r = unit_b = unit_i = 0
        refused_r = refused_b = 0
        comp_fail_r = comp_fail_b = 0
        conditional_units = 0
        units_zero_req = units_nonzero_req = 0
        units_with_impossible = 0
        units_with_any_supported_import = 0
        units_only_supported_imports_no_fn = 0
        total_req_edges = total_imp_edges = total_impossible_edges = 0
        uniq_req_all: Set[int] = set()
        uniq_req_imp: Set[int] = set()
        uniq_req_non_imp: Set[int] = set()
        uniq_impossible: Set[int] = set()
        req_counts_per_unit: List[int] = []
        req_buckets: collections.Counter[str] = collections.Counter()
        refused_issue_any_dedup: collections.Counter[str] = collections.Counter()
        refused_issue_raw: collections.Counter[str] = collections.Counter()
        refused_with_unknown_import = 0
        unknown_import_raw = 0
        comp_fail_cats: collections.Counter[str] = collections.Counter()
        unit_rvas: Set[int] = set()
        refused_rvas: Set[int] = set()
        comp_fail_rvas: Set[int] = set()
        expected_def_syms_for_units: Set[str] = set()
        import_set = set(prog.imports.keys())
        supported_import_set = {s for s, info in prog.imports.items() if info.supported}

        t_meas = time.monotonic()
        gen = prog.measure(sample_ranges, compile=True, batch=BATCH_SIZE, jobs=1)
        for (a, b), rec in zip(sample_ranges, gen):
            sz = b - a
            cls = rec["class"]
            if cls == "unit":
                unit_r += 1
                unit_b += sz
                unit_i += int(rec["instructions"])
                unit_rvas.add(a)
                expected_def_syms_for_units.add(prog.symbol(a))
                if rec.get("conditional", False):
                    conditional_units += 1
                req_int = [int(t, 16) for t in rec["requires"]]
                imp_req_int = [t for t in req_int if t in import_set]
                non_imp_req_int = [t for t in req_int if t not in import_set]
                imposs_int = [int(t, 16) for t in rec["impossible"]]
                n_req = len(req_int)
                req_counts_per_unit.append(n_req)
                req_buckets[_req_bucket(n_req)] += 1
                if n_req == 0:
                    units_zero_req += 1
                else:
                    units_nonzero_req += 1
                if imp_req_int:
                    units_with_any_supported_import += 1
                    if not non_imp_req_int:
                        units_only_supported_imports_no_fn += 1
                if imposs_int:
                    units_with_impossible += 1
                total_req_edges += n_req
                total_imp_edges += len(imp_req_int)
                total_impossible_edges += len(imposs_int)
                uniq_req_all.update(req_int)
                uniq_req_imp.update(imp_req_int)
                uniq_req_non_imp.update(non_imp_req_int)
                uniq_impossible.update(imposs_int)
            elif cls == "refused":
                refused_r += 1
                refused_b += sz
                refused_rvas.add(a)
                issues = rec.get("issues", [])
                dedup = _dedup_issue_codes(issues)
                for c in dedup:
                    refused_issue_any_dedup[c] += 1
                for iss in issues:
                    code = str(iss.get("code", "unknown"))
                    refused_issue_raw[code] += 1
                    if code == "unknown_import":
                        unknown_import_raw += 1
                if "unknown_import" in dedup:
                    refused_with_unknown_import += 1
            elif cls == "compile_failed":
                comp_fail_r += 1
                comp_fail_b += sz
                comp_fail_rvas.add(a)
                comp_fail_cats[_categorize_compile_error(str(rec.get("error", "")))] += 1
            else:
                raise RuntimeError(f"unexpected record class: {cls!r}")
        meas_s = round(time.monotonic() - t_meas, 3)

    # Double-check all counts sum to sample size
    if unit_r + refused_r + comp_fail_r != n_sampled:
        raise RuntimeError("record count mismatch against sampled_ranges")

    # Classify unique non-import requirements relative to the 5,000-range sample
    req_in_sample_unit = len(uniq_req_non_imp & unit_rvas)
    req_in_sample_refused = len(uniq_req_non_imp & refused_rvas)
    req_in_sample_comp_fail = len(uniq_req_non_imp & comp_fail_rvas)
    req_outside_sample = len(uniq_req_non_imp - sample_starts_set)
    undef_resolved_by_another_sample_unit = len(undef_fn_syms & all_def_syms)
    all_expected_defined_verified = len(expected_def_syms_for_units - all_def_syms) == 0

    import_agg = _import_table_aggregates(prog.imports)
    import_agg.update({
        "unique_supported_slots_referenced_by_units": len(uniq_req_imp & supported_import_set),
        "unique_supported_slots_unreferenced_by_units": len(supported_import_set - uniq_req_imp),
        "total_supported_import_edges_from_units": total_imp_edges,
        "units_referencing_any_supported_import": units_with_any_supported_import,
        "units_referencing_only_supported_imports_no_fn_deps": units_only_supported_imports_no_fn,
        "refused_ranges_with_unknown_import": refused_with_unknown_import,
        "unknown_import_raw_occurrences_in_refused": unknown_import_raw,
    })

    # Optional read-only comparison numbers from strict vector-extra report (NEVER combined!)
    strict_ref: Dict[str, object] = {"status": "not_found"}
    if STRICT_VE_REPORT_PATH.is_file():
        sv = json.loads(STRICT_VE_REPORT_PATH.read_text(encoding="utf-8"))
        ss = sv.get("strict_static_compatibility", {})
        sc = sv.get("changed_only_compile_check", {})
        bc = sv.get("baseline_comparison", {})
        strict_ref = {
            "source_report": STRICT_VE_REPORT_PATH.name,
            "strict_self_compatible_ranges": int(ss.get("self_compatible_ranges", 0)),
            "strict_self_compatible_bytes": int(ss.get("self_compatible_bytes", 0)),
            "strict_full_closure_ranges": int(ss.get("full_closure_ranges", 0)),
            "strict_full_closure_bytes": int(ss.get("full_closure_bytes", 0)),
            "strict_compiled_total_ranges": int(bc.get("baseline_compiled_carried_ranges", 0)) + int(sc.get("compiled_arm64_obj_ok", 0)),
            "strict_compiled_total_bytes": int(bc.get("baseline_compiled_carried_bytes", 0)) + int(sc.get("compiled_arm64_obj_ok_bytes", 0)),
            "delta_unit_compiled_minus_strict_self_static": unit_r - int(ss.get("self_compatible_ranges", 0)),
            "note": "SEPARATE METRICS — NEVER ADD unit counts to strict full-closure counts.",
        }

    # modules.py submits one batch per 64 input records (skipping all-refused windows)
    max_batches_without_halving = math.ceil(n_sampled / BATCH_SIZE) if n_sampled else 0
    min_batches_without_halving = math.ceil(unit_r / BATCH_SIZE) if unit_r else 0
    intra_batch_resolved = len(uniq_req_non_imp) - len(undef_non_import_syms)
    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    max_rss_mib = round(max_rss_bytes / (1024 * 1024), 2)
    total_s = round(time.monotonic() - t0, 3)

    report = {
        "schema_version": 1,
        "report_kind": "independent_arm64_unit_compilation_coverage",
        "metric_separation_warning": "NOT strict full-closure coverage and NOT linkability. NEVER combine or add these counts with strict coverage counts.",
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
            "optimize": True,
            "conditional_rules_used": False,
            "batch_size": BATCH_SIZE,
            "jobs": 1,
            "compile_flags": [*prog.CFLAGS, "-include-pch", "guest.pch", "-c"],
            "upstream_integration_shim": {
                "unproven_reexport_proxy_applied": shim_applied,
                "reason": (
                    "vector_extra.py v1.0 (and atomics.py v1.1) do not re-export Unproven at module top level; "
                    "non-mutating proxy inside unit-coverage/ supplies jump_tables.Unproven for imports.py."
                    if shim_applied else "none"
                ),
            },
            "data_problem_cache_parity_mismatches": dp_mismatches,
        },
        "sampling": {
            "method": EXPECTED_SAMPLING_METHOD,
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
        },
        "unit_compilation_results": {
            "compiled_unit_ranges": unit_r,
            "compiled_unit_pct": _pct(unit_r, n_sampled),
            "compiled_unit_bytes": unit_b,
            "compiled_unit_bytes_pct": _pct(unit_b, sampled_bytes),
            "compiled_unit_instructions": unit_i,
            "conditional_units_count": conditional_units,
            "refused_ranges": refused_r,
            "refused_pct": _pct(refused_r, n_sampled),
            "refused_bytes": refused_b,
            "compile_failed_ranges": comp_fail_r,
            "compile_failed_bytes": comp_fail_b,
            "compile_failed_categories": dict(comp_fail_cats.most_common()),
        },
        "macho_and_symbol_verification": {
            "compilation_mode": "batched_with_pch_temp_only",
            "expected_batches_per_64_input_records": max_batches_without_halving,
            "min_batches_if_units_only": min_batches_without_halving,
            "halving_occurred": (comp_fail_r > 0 or batch_stats["batch_objects_checked"] > max_batches_without_halving),
            **batch_stats,
            "all_accepted_unit_symbols_defined_in_macho": all_expected_defined_verified,
            "unique_undefined_fn_symbols_in_batches": len(undef_fn_syms),
            "unique_undefined_import_symbols_in_batches": len(undef_import_syms),
            "unique_undefined_non_import_fn_symbols_in_batches": len(undef_non_import_syms),
            "intra_batch_resolved_non_import_targets": intra_batch_resolved,
            "unique_undefined_symbols_also_defined_by_another_sample_unit": undef_resolved_by_another_sample_unit,
        },
        "unresolved_dependency_summary": {
            "units_with_zero_requires": units_zero_req,
            "units_with_nonzero_requires": units_nonzero_req,
            "units_with_impossible_targets": units_with_impossible,
            "total_requires_edges": total_req_edges,
            "total_impossible_edges": total_impossible_edges,
            "unique_requires_all": len(uniq_req_all),
            "unique_requires_supported_imports": len(uniq_req_imp),
            "unique_requires_non_import_functions": len(uniq_req_non_imp),
            "unique_non_import_in_sample_and_unit": req_in_sample_unit,
            "unique_non_import_in_sample_and_refused": req_in_sample_refused,
            "unique_non_import_in_sample_and_compile_failed": req_in_sample_comp_fail,
            "unique_non_import_outside_sample": req_outside_sample,
            "unique_impossible_targets": len(uniq_impossible),
            "requires_per_unit_median": statistics.median(req_counts_per_unit) if req_counts_per_unit else 0,
            "requires_per_unit_max": max(req_counts_per_unit) if req_counts_per_unit else 0,
            "requires_per_unit_buckets": {
                k: req_buckets[k] for k in ("0", "1", "2-3", "4-7", "8-15", "16+") if req_buckets[k]
            },
        },
        "import_table_summary": import_agg,
        "refused_issue_counts": {
            "ranges_any_dedup": dict(refused_issue_any_dedup.most_common()),
            "raw_issue_occurrences": dict(refused_issue_raw.most_common()),
        },
        "separate_strict_comparison_reference": strict_ref,
        "execution_metadata": {
            "pe_load_seconds": pe_load_s,
            "ro_cache_build_seconds": cache_s,
            "program_init_seconds": init_s,
            "measure_elapsed_seconds": meas_s,
            "total_elapsed_seconds": total_s,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": max_rss_mib,
            "threads": 1,
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "linked_or_executed": False,
            "retained_title_code_or_bytes_or_addresses": False,
            "retained_import_or_dll_names": False,
            "retained_diagnostics_or_translated_units": False,
        },
        "limitations": [
            "Independent unit compilation is NOT strict full-closure coverage and does NOT establish linkability or runtime executability.",
            "Batch compilation verifies Mach-O 64-bit arm64 MH_OBJECT headers and nm -g symbols per 64-unit batch (not 1-file-per-unit individual .o files).",
            "Unresolved dependencies (both non-import functions and unmapped imports) are NOT analyzed or linked; impossible targets point inside another function and can never be linked.",
            "No conditional rules were supplied, so argument-kind indirect proofs that dispatch proves across callers are refused here as single units.",
            f"Only {import_agg['supported_import_slots']} of {import_agg['total_import_slots']} import slots have native mappings; delay-loaded imports, ordinals, and all other Windows/runtime APIs remain unsupported.",
            "Non-mutating proxy inside unit-coverage/ supplies Unproven from jump_tables.Unproven because vector_extra.py v1.0 / atomics.py v1.1 omit it at top level.",
        ],
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    out_path = HERE / "aggregate_report_unit_coverage.json"
    out_path.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out_path} ({len(text)} bytes); "
        f"units={unit_r}/{n_sampled} ({unit_b} B, {unit_i} insns), "
        f"refused={refused_r}, compile_failed={comp_fail_r}, "
        f"imports_supported={import_agg['supported_import_slots']}/{import_agg['total_import_slots']}, "
        f"batches={batch_stats['batch_objects_checked']} (arch_ok={batch_stats['batch_objects_arm64_mh_object_ok']}), "
        f"elapsed={total_s}s, rss={max_rss_mib} MiB, hygiene={hyg['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
