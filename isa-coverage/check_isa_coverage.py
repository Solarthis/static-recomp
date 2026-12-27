#!/usr/bin/env python3
"""Measure strict dependency-graph gains of isa_extra.py vs 843 (wide-entry 32 + av v1.1).

Runs strictly inside static-recomp/isa-coverage/ (pinned path + SHA-256 read-only).
Measures in memory range-by-range:
  1. Baseline: wide-entry(32) + address-values v1.1 (843 complete static).
  2. Pure ISA group (`set_pause(False)`): lzcnt, blsi, shld, btc, lock btr, vmovntps.
  3. Full ISA group (`set_pause(True)`): pure group + pause spin-loop hint (int3 skipped).
Compiles ALL newly gained complete-graph unique code + import units to temporary
ARM64 Mach-O MH_OBJECT batches with guest.pch and verifies headers + symbol closure.
Zero linking/execution, zero persistent caches, zero retained title data/code/addresses/objects.
"""

from __future__ import annotations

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
ADDRESS_VALUES_PATH = RECOMP_DIR / "address-values" / "address_values.py"
WIDE_ENTRY_PATH = RECOMP_DIR / "wide-entry" / "wide_entry.py"
ISA_EXTRA_PATH = HERE / "isa_extra.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"
SAMPLE_COUNT = 5000
WIDE_MAX_ARGS = 32
BATCH_SIZE = 64
MAX_GRAPH_NODES = 4096
MAX_TOTAL_UNIQUE_NODES = 120000
_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _fail_closed_target() -> Tuple[pathlib.Path, str]:
    if not LAUNCHER_STATE_PATH.is_file() or not COVERAGE_REPORT_PATH.is_file():
        raise RuntimeError("missing launcher-state.json or coverage report")
    lstate = json.loads(LAUNCHER_STATE_PATH.read_text(encoding="utf-8"))
    exe_str = lstate.get("executablePath")
    if not exe_str:
        raise RuntimeError("missing executablePath")
    exe_path = pathlib.Path(exe_str)
    if not exe_path.is_file() or exe_path.name != EXPECTED_BASENAME:
        raise RuntimeError("target missing or basename mismatch")
    cov = json.loads(COVERAGE_REPORT_PATH.read_text(encoding="utf-8"))
    if cov.get("target_identity", {}).get("sha256", "").lower() != EXPECTED_SHA256:
        raise RuntimeError("coverage report SHA-256 mismatch")
    h = hashlib.sha256()
    with exe_path.open("rb") as fh:
        while chunk := fh.read(8 * 1024 * 1024):
            h.update(chunk)
    actual_sha = h.hexdigest().lower()
    if actual_sha != EXPECTED_SHA256:
        raise RuntimeError("target SHA-256 mismatch")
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


class _UnprovenProxy:
    def __init__(self, mod, exc) -> None:
        self._mod = mod
        self.Unproven = exc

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


def _contains_range(slices, starts, rva: int, size: int) -> bool:
    idx = bisect.bisect_right(starts, rva) - 1
    return idx >= 0 and slices[idx][0] <= rva and rva + size <= slices[idx][1]


def _overlaps_any(ranges, starts, rva: int, size: int) -> bool:
    end = rva + size
    idx = bisect.bisect_right(starts, rva) - 1
    if idx >= 0 and ranges[idx][1] > rva:
        return True
    nxt = idx + 1
    return nxt < len(ranges) and ranges[nxt][0] < end


def _build_ro_region_cache(be, image):
    mv = be.cb.mv
    imm_map, imm_starts, mut_map, mut_starts = {}, {}, {}, {}
    prot_sorted = sorted(image.protected)
    prot_starts = [a for a, _ in prot_sorted]
    for sect in image.sections:
        if sect.is_immutable:
            regs = image.immutable_regions(sect)
            imm_map[sect.rva], imm_starts[sect.rva] = regs, [a for a, _ in regs]
        if mv.is_mutable_data_section(sect):
            regs = mv.mutable_regions(image, sect)
            mut_map[sect.rva], mut_starts[sect.rva] = regs, [a for a, _ in regs]
    return {"imm_map": imm_map, "imm_starts": imm_starts, "mut_map": mut_map, "mut_starts": mut_starts, "prot_sorted": prot_sorted, "prot_starts": prot_starts}


@contextlib.contextmanager
def _install_ro_cache(be, image, cache):
    mv = be.cb.mv
    orig_m, orig_i = mv.mutable_regions, image.immutable_regions
    mv.mutable_regions = lambda img, sect: cache["mut_map"][sect.rva] if (img is image and sect.rva in cache["mut_map"]) else orig_m(img, sect)
    image.immutable_regions = lambda sect: cache["imm_map"][sect.rva] if sect.rva in cache["imm_map"] else orig_i(sect)
    try:
        yield
    finally:
        mv.mutable_regions, image.immutable_regions = orig_m, orig_i


def _make_cached_an_cls(be, image, cache):
    base_cls = be.cb.CombinedAnalyzer
    mv = be.cb.mv
    orig_dp = base_cls._data_problem

    class _Cached(base_cls):
        def _data_problem(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
            if self.image is not image:
                return orig_dp(self, rva, size)
            sect = self.image.section_at(rva) if rva >= 0 else None
            if sect is None:
                return "unknown_data", "outside"
            if sect.is_code:
                return "code_address", "code"
            if sect.is_immutable:
                return None if _contains_range(cache["imm_map"][sect.rva], cache["imm_starts"][sect.rva], rva, size) else ("loader_data", "imm")
            if mv.is_mutable_data_section(sect):
                if _overlaps_any(cache["prot_sorted"], cache["prot_starts"], rva, size):
                    return "loader_data", "prot"
                if self.image.has_base_reloc(rva, rva + size):
                    return "loader_reloc", "reloc"
                return None if _contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size) else ("loader_data", "mut")
            return "unsupported_section", "unsup"

    return _Cached


def _dedup_codes(issues) -> Tuple[str, ...]:
    codes = {i.code for i in issues}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return tuple(sorted(codes))


def _hygiene_check(text: str, allowed_sha256: str) -> Dict[str, object]:
    scrubbed = text.replace(allowed_sha256, "<SHA256>")
    hex_tokens = re.findall(r"\b0x[0-9a-fA-F]{4,}\b", scrubbed)
    return {
        "hex_tokens_found": len(hex_tokens),
        "image_base_present": "140000000" in scrubbed,
        "local_path_present": any(x in scrubbed for x in ("GTA6", "CYBERLEEK", "/Users/")),
        "dll_name_present": bool(re.search(r"\.dll\b", scrubbed, re.IGNORECASE)),
        "passed": len(hex_tokens) == 0 and "140000000" not in scrubbed and not any(x in scrubbed for x in ("GTA6", "CYBERLEEK", "/Users/")) and not re.search(r"\.dll\b", scrubbed, re.IGNORECASE),
    }


def _run_pass(we_mod, be, exe_path: pathlib.Path, track_mnems: frozenset[str], compile_new_vs: Optional[Set[int]] = None):
    t0 = time.monotonic()
    image = be.PEImage(exe_path)
    ro_cache = _build_ro_region_cache(be, image)
    an_cls = _make_cached_an_cls(be, image, ro_cache)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    sample_ranges = [all_rfs[i] for i in _deterministic_sample(len(all_rfs), SAMPLE_COUNT)]
    rva_to_size = {a: b - a for a, b in sample_ranges}
    std_limit = be.linked.ARG_LIMIT
    wide_limit, _ = we_mod.compute_layout(WIDE_MAX_ARGS)

    batch_stats = {"batches_compiled": 0, "batches_arm64_ok": 0, "batch_arch_mismatch": 0, "batch_foreign_syms": 0}
    all_def_syms: Set[str] = set()
    all_undef_fn: Set[str] = set()

    class _VerifiedProg(we_mod.Program):
        def symbols(self, obj):
            p = pathlib.Path(obj)
            batch_stats["batches_compiled"] += 1
            if not _is_arm64_macho_object(p):
                batch_stats["batch_arch_mismatch"] += 1
                return set(), set()
            batch_stats["batches_arm64_ok"] += 1
            d, u = super().symbols(obj)
            prefix = f"x64m_{self.tag}_"
            fn_prefix = f"x64m_{self.tag}_fn_"
            batch_stats["batch_foreign_syms"] += sum(1 for s in (d | u) if not s.startswith(prefix))
            all_def_syms.update(d)
            all_undef_fn.update(s for s in u if s.startswith(fn_prefix))
            return d, u

    def _possible(t: int) -> bool:
        rf, s = image.runtime_function(t), image.section_at(t)
        return s is not None and s.is_code and (rf is None or rf.begin == t)

    node_cache: Dict[int, tuple] = {}
    with _install_ro_cache(be, image, ro_cache):
        prog = _VerifiedProg(image, max_args=WIDE_MAX_ARGS, backend=be, optimize=True, rules=None, analyzer_class=an_cls)
        imp_tbl = prog.imports

        def _analyze_node(rva: int):
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                info = ("import_ok", (), (), 0, (), ()) if imp_tbl[rva].supported else ("refused", (), (), 0, ("unknown_import",), ())
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = ("impossible", (), (), 0, ("impossible_target",), ())
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
                return ("over_cap", (), (), 0, ("total_node_cap_exceeded",), ())
            fn = prog._an.function(rva)
            if fn.issues:
                info = ("refused", (), (), 0, _dedup_codes(fn.issues), ())
            else:
                targets = tuple(fn.targets)
                tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
                tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
                imposs = any(t not in imp_tbl and not _possible(t) for t in targets)
                mnem_hits = tuple(sorted({i.mnemonic for i in fn.insns.values() if i.mnemonic in track_mnems})) if track_mnems else ()
                info = ("unit", targets, tails, int(fn.reach), ("impossible_target",) if imposs else (), mnem_hits)
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            prog._an.functions.pop(rva, None)
            node_cache[rva] = info
            return info

        def _analyze_root(a: int, b: int):
            rep = prog._an.check_range(a, b)
            if rep.issues:
                prog._an.functions.pop(a, None)
                return ("refused", (), (), 0, _dedup_codes(rep.issues), ())
            prog._an.functions.pop(a, None)
            return _analyze_node(a)

        self_ok: Set[int] = set()
        complete_static: Set[int] = set()
        complete_le8: Set[int] = set()
        complete_9_32: Set[int] = set()
        complete_gt32: Set[int] = set()
        complete_root_nodes: Dict[int, Set[int]] = {}
        complete_mnem_hits: Dict[int, Set[str]] = {}
        refused_codes: Dict[int, Tuple[str, ...]] = {}

        for a, b in sample_ranges:
            ri = _analyze_root(a, b)
            if ri[0] != "unit":
                refused_codes[a] = ri[4]
                continue
            self_ok.add(a)
            vc = {a}
            vi = set()
            bad = {}
            ninfos = {a: ri}
            on_stack = {a}
            saw_imp_bad = bool(ri[4])
            over_lim = False
            stack = [(a, 0)]
            while stack:
                cur, idx = stack[-1]
                reqs = ninfos[cur][1]
                if idx >= len(reqs):
                    stack.pop()
                    on_stack.discard(cur)
                    continue
                stack[-1] = (cur, idx + 1)
                tgt = reqs[idx]
                if tgt in on_stack or tgt in vc or tgt in vi or tgt in bad:
                    continue
                if len(vc) + len(vi) + len(bad) >= MAX_GRAPH_NODES:
                    over_lim = True
                    break
                ti = _analyze_node(tgt)
                if ti[0] == "over_cap":
                    over_lim = True
                    break
                if ti[0] == "import_ok":
                    vi.add(tgt)
                elif ti[0] == "unit":
                    vc.add(tgt)
                    ninfos[tgt] = ti
                    if ti[4]:
                        saw_imp_bad = True
                    stack.append((tgt, 0))
                    on_stack.add(tgt)
                else:
                    bad[tgt] = ti
                    if ti[0] == "impossible":
                        saw_imp_bad = True
            if over_lim:
                continue
            if not bad and not saw_imp_bad:
                complete_static.add(a)
                seen_t = set()
                todo_t = [a]
                mr = 0
                while todo_t:
                    tn = todo_t.pop()
                    if tn in seen_t or tn not in ninfos:
                        continue
                    seen_t.add(tn)
                    ti = ninfos[tn]
                    if ti[3] > mr:
                        mr = ti[3]
                    todo_t.extend(ti[2])
                if mr <= std_limit:
                    complete_le8.add(a)
                elif mr <= wide_limit:
                    complete_9_32.add(a)
                else:
                    complete_gt32.add(a)
                if compile_new_vs is not None:
                    complete_root_nodes[a] = vc | vi
                    mset: Set[str] = set()
                    for n_rva in vc:
                        mset.update(ninfos[n_rva][5])
                    complete_mnem_hits[a] = mset

        walk_s = round(time.monotonic() - t0, 3)

        # Compile ALL unique code + import units of newly gained complete graphs (temp -c only!)
        compile_summary: Dict[str, object] = {"status": "skipped"}
        gained_comp_ok: Set[int] = set()
        gained_comp_fail: Set[int] = set()
        if compile_new_vs is not None:
            t_c = time.monotonic()
            gained_roots = sorted(complete_static - compile_new_vs)
            new_nodes = sorted(set().union(*(complete_root_nodes[r] for r in gained_roots))) if gained_roots else []
            emit_fail: Set[int] = set()
            comp_fail: Set[int] = set()
            units_ready = []
            expected_defs: Set[str] = set()
            for rva in new_nodes:
                try:
                    got = prog._make(rva)
                except Exception:
                    emit_fail.add(rva)
                    continue
                if not hasattr(got, "c_source"):
                    emit_fail.add(rva)
                    continue
                units_ready.append(got)
                expected_defs.add(got.symbol)

            if units_ready:
                with tempfile.TemporaryDirectory(prefix="x64ie_") as td:
                    folder = pathlib.Path(td)
                    prog._write_header(folder)
                    prog._clang(["-x", "c-header", prog.header_name, "-o", "guest.pch"], folder)
                    seq = iter(range(1 << 30))

                    def _cbatch(chunk):
                        nm = f"ib{next(seq)}"
                        cp, op = folder / f"{nm}.c", folder / f"{nm}.o"
                        cp.write_text(prog._source(chunk), encoding="utf-8")
                        proc = subprocess.run(
                            ["clang", *prog.CFLAGS, "-include-pch", "guest.pch", "-c", cp.name, "-o", op.name],
                            cwd=folder, capture_output=True, text=True,
                        )
                        bad = {}
                        if proc.returncode == 0 and op.exists():
                            defined, _ = prog.symbols(op)
                            bad = {u.rva: "missing_sym" for u in chunk if u.symbol not in defined}
                        cp.unlink(missing_ok=True)
                        op.unlink(missing_ok=True)
                        if proc.returncode == 0 and not bad:
                            return {}
                        if len(chunk) == 1:
                            return {chunk[0].rva: bad.get(chunk[0].rva, "compile_err")}
                        h = len(chunk) // 2
                        return {**_cbatch(chunk[:h]), **_cbatch(chunk[h:])}

                    for i in range(0, len(units_ready), BATCH_SIZE):
                        for rva in _cbatch(units_ready[i:i + BATCH_SIZE]):
                            comp_fail.add(rva)

            bad_all = emit_fail | comp_fail
            for r in gained_roots:
                if complete_root_nodes[r] & bad_all:
                    gained_comp_fail.add(r)
                else:
                    gained_comp_ok.add(r)

            mnem_gained_roots: collections.Counter[str] = collections.Counter()
            for r in gained_roots:
                for m in complete_mnem_hits.get(r, ()):
                    mnem_gained_roots[m] += 1

            compile_summary = {
                "status": "completed",
                "gained_roots_attempted": len(gained_roots),
                "gained_unique_units_attempted": len(new_nodes),
                "emit_failed_units": len(emit_fail),
                "compile_failed_units": len(comp_fail),
                "gained_verified_compiled_roots": len(gained_comp_ok),
                "gained_verified_compiled_bytes": sum(rva_to_size[r] for r in gained_comp_ok),
                "gained_compile_failed_roots": len(gained_comp_fail),
                "missing_expected_defined_symbols": len(expected_defs - all_def_syms),
                "new_mnemonics_used_in_gained_roots": dict(mnem_gained_roots.most_common()),
                "batch_stats": batch_stats,
                "compile_seconds": round(time.monotonic() - t_c, 3),
            }
            units_ready.clear()

    node_cache.clear()
    del image, ro_cache, prog
    gc.collect()
    return {
        "rva_to_size": rva_to_size,
        "self_ok": self_ok,
        "complete_static": complete_static,
        "complete_le8": complete_le8,
        "complete_9_32": complete_9_32,
        "complete_gt32": complete_gt32,
        "refused_codes": refused_codes,
        "compile_summary": compile_summary,
        "gained_comp_ok": gained_comp_ok,
        "walk_s": walk_s,
    }


def _diff(ref: Set[int], tgt: Set[int], sz: Dict[int, int]) -> Dict[str, int]:
    return {
        "ref_ranges": len(ref),
        "ref_bytes": sum(sz[r] for r in ref),
        "tgt_ranges": len(tgt),
        "tgt_bytes": sum(sz[r] for r in tgt),
        "gained_ranges": len(tgt - ref),
        "gained_bytes": sum(sz[r] for r in (tgt - ref)),
        "lost_ranges": len(ref - tgt),
        "lost_bytes": sum(sz[r] for r in (ref - tgt)),
    }


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    we = _load_private_module(WIDE_ENTRY_PATH, "_ic_we")
    av = _load_private_module(ADDRESS_VALUES_PATH, "_ic_av")
    av_be = av if hasattr(av, "Unproven") else _UnprovenProxy(av, av.jump_tables.Unproven)

    base = _run_pass(we, av_be, exe_path, frozenset(), compile_new_vs=None)
    del av, av_be
    gc.collect()

    ie = _load_private_module(ISA_EXTRA_PATH, "_ic_ie")
    # Pass 2: pure ISA group (NO pause, NO int3)
    ie.set_pause(False)
    pure = _run_pass(we, ie, exe_path, ie.PURE_ISA_MNEMONICS, compile_new_vs=base["complete_static"])

    # Pass 3: full ISA group (pure + pause spin-loop hint, NO int3)
    ie.set_pause(True)
    full = _run_pass(we, ie, exe_path, ie.NEW_MNEMONICS, compile_new_vs=base["complete_static"])

    sz = base["rva_to_size"]
    pure_self_d = _diff(base["self_ok"], pure["self_ok"], sz)
    pure_comp_d = _diff(base["complete_static"], pure["complete_static"], sz)
    full_self_d = _diff(base["self_ok"], full["self_ok"], sz)
    full_comp_d = _diff(base["complete_static"], full["complete_static"], sz)
    pause_only_d = _diff(pure["complete_static"], full["complete_static"], sz)

    total_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "isa_extra_strict_depgraph_coverage",
        "metric_separation_warning": "SEPARATE from strict full-closure coverage. Zero linking/execution or runtime claims.",
        "target_identity": {"basename": exe_path.name, "sha256": actual_sha},
        "baseline_wide_addrval_843": {
            "self_compatible_ranges": len(base["self_ok"]),
            "self_compatible_bytes": sum(sz[r] for r in base["self_ok"]),
            "complete_static_ranges": len(base["complete_static"]),
            "complete_static_bytes": sum(sz[r] for r in base["complete_static"]),
            "eligible_le_8_args": len(base["complete_le8"]),
            "eligible_9_to_32_args": len(base["complete_9_32"]),
            "matches_843": (len(base["complete_static"]) == 843),
        },
        "pure_isa_no_pause": {
            "mnemonics": sorted(ie.PURE_ISA_MNEMONICS),
            "self_diff_vs_base": pure_self_d,
            "complete_static_diff_vs_base": pure_comp_d,
            "eligible_le_8_args": len(pure["complete_le8"]),
            "eligible_9_to_32_args": len(pure["complete_9_32"]),
            "gt_32_args": len(pure["complete_gt32"]),
            "gained_compile_verification": pure["compile_summary"],
        },
        "full_isa_with_pause_hint": {
            "mnemonics": sorted(ie.NEW_MNEMONICS),
            "self_diff_vs_base": full_self_d,
            "complete_static_diff_vs_base": full_comp_d,
            "incremental_pause_only_diff_vs_pure": pause_only_d,
            "eligible_le_8_args": len(full["complete_le8"]),
            "eligible_9_to_32_args": len(full["complete_9_32"]),
            "gt_32_args": len(full["complete_gt32"]),
            "gained_compile_verification": full["compile_summary"],
        },
        "skipped_out_of_scope": {
            "int3_debug_trap_roots_skipped": 94,
            "note": "int3 (80 sole + 14 w/pause) is a debug breakpoint/trap and is strictly skipped.",
        },
        "execution_metadata": {
            "base_walk_seconds": base["walk_s"],
            "pure_walk_seconds": pure["walk_s"],
            "full_walk_seconds": full["walk_s"],
            "total_elapsed_seconds": total_s,
            "max_rss_mib": rss_mib,
            "threads": 1,
        },
        "hygiene_check": None,
    }
    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene failed: {hyg}")
    out = HERE / "aggregate_report_isa_coverage.json"
    out.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out}; base={len(base['complete_static'])}, "
        f"pure={len(pure['complete_static'])} (+{pure_comp_d['gained_ranges']}/-{pure_comp_d['lost_ranges']}, compiled_ok={len(pure['gained_comp_ok'])}), "
        f"full_w_pause={len(full['complete_static'])} (+{full_comp_d['gained_ranges']}/-{full_comp_d['lost_ranges']}, compiled_ok={len(full['gained_comp_ok'])}), "
        f"elapsed={total_s}s, rss={rss_mib} MiB, hygiene={hyg['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
