#!/usr/bin/env python3
"""Anonymous mnemonic census over the 171 sole-`unsupported` ranges.

Strictly inside static-recomp/isa-coverage/ (read-only, pinned path + SHA-256).
Records ONLY mnemonic strings and aggregate range/byte counts — zero addresses,
RVAs, operands, bytes, names, diagnostics, or game-specific extracts.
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
import sys
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
ADDRESS_VALUES_PATH = RECOMP_DIR / "address-values" / "address_values.py"
WIDE_ENTRY_PATH = RECOMP_DIR / "wide-entry" / "wide_entry.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"
SAMPLE_COUNT = 5000
MAX_GRAPH_NODES = 4096
MAX_TOTAL_UNIQUE_NODES = 120000
_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})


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


def _mnem_tag(insn) -> str:
    """Pure anonymous mnemonic label (distinguishes EVEX/seg/addr32 generically)."""
    if insn is None:
        return "<missing_insn>"
    m = insn.mnemonic.lower()
    if insn.bytes and insn.bytes[0] == 0x62:
        return f"evex:{m}"
    if any(op.type == 3 and op.mem.segment for op in insn.operands):
        return f"seg:{m}"
    if insn.prefix[3] == 0x67:
        return f"a32:{m}"
    # Distinguish VEX-128/256 width generically without leaking operands
    if m.startswith("v") and insn.operands:
        w = max((op.size for op in insn.operands if op.type in (1, 3)), default=0)
        if w in (16, 32):
            return f"{m}_{w * 8}"
    return m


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


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    av = _load_private_module(ADDRESS_VALUES_PATH, "_ic_av")
    we = _load_private_module(WIDE_ENTRY_PATH, "_ic_we")
    be = av if hasattr(av, "Unproven") else _UnprovenProxy(av, av.jump_tables.Unproven)

    image = be.PEImage(exe_path)
    ro_cache = _build_ro_region_cache(be, image)
    an_cls = _make_cached_an_cls(be, image, ro_cache)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    sample_ranges = [all_rfs[i] for i in _deterministic_sample(len(all_rfs), SAMPLE_COUNT)]

    def _possible(t: int) -> bool:
        rf, s = image.runtime_function(t), image.section_at(t)
        return s is not None and s.is_code and (rf is None or rf.begin == t)

    node_cache: Dict[int, tuple] = {}
    with _install_ro_cache(be, image, ro_cache):
        prog = we.Program(image, max_args=32, backend=be, optimize=True, rules=None, analyzer_class=an_cls)
        imp_tbl = prog.imports

        def _analyze_node(rva: int):
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                info = ("import_ok", (), ()) if imp_tbl[rva].supported else ("refused", (), ("unknown_import",), ())
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = ("impossible", (), ("impossible_target",), ())
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
                return ("over_cap", (), ("total_node_cap_exceeded",), ())
            fn = prog._an.function(rva)
            if fn.issues:
                codes = _dedup_codes(fn.issues)
                mtags = tuple(sorted({_mnem_tag(fn.insns.get(i.rva)) for i in fn.issues if i.code == "unsupported"}))
                info = ("refused", (), codes, mtags)
            else:
                info = ("unit", tuple(fn.targets), (), ())
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            prog._an.functions.pop(rva, None)
            node_cache[rva] = info
            return info

        def _analyze_root(a: int, b: int):
            rep = prog._an.check_range(a, b)
            if rep.issues:
                fn = prog._an.functions.get(a)
                codes = _dedup_codes(rep.issues)
                mtags = tuple(sorted({_mnem_tag(fn.insns.get(i.rva)) for i in rep.issues if i.code == "unsupported"})) if fn else ()
                if fn:
                    fn.insns.clear()
                    fn.stmts.clear()
                    fn.states.clear()
                prog._an.functions.pop(a, None)
                return ("refused", (), codes, mtags)
            prog._an.functions.pop(a, None)
            return _analyze_node(a)

        sole_unsup_roots = 0
        sole_unsup_bytes = 0
        sole_unsup_at_root = 0
        sole_unsup_at_deps = 0
        mnem_any_roots: collections.Counter[str] = collections.Counter()
        mnem_sole_roots: collections.Counter[str] = collections.Counter()
        mnem_sole_bytes: collections.Counter[int] = collections.Counter()
        mnem_set_roots: collections.Counter[str] = collections.Counter()
        mnem_set_bytes: collections.Counter[int] = collections.Counter()
        base_mnem_sole_roots: collections.Counter[str] = collections.Counter()
        base_mnem_sole_bytes: collections.Counter[int] = collections.Counter()
        base_mnem_any_roots: collections.Counter[str] = collections.Counter()
        base_complete = 0

        def _base_mnem(tag: str) -> str:
            t = re.sub(r"_(128|256)$", "", tag)
            return t

        for a, b in sample_ranges:
            sz = b - a
            ri = _analyze_root(a, b)
            if ri[0] != "unit":
                if ri[2] == ("unsupported",):
                    sole_unsup_roots += 1
                    sole_unsup_bytes += sz
                    sole_unsup_at_root += 1
                    mset = set(ri[3])
                    bset = {_base_mnem(m) for m in mset}
                    for m in mset:
                        mnem_any_roots[m] += 1
                    for bm in bset:
                        base_mnem_any_roots[bm] += 1
                    if len(mset) == 1:
                        only = next(iter(mset))
                        mnem_sole_roots[only] += 1
                        mnem_sole_bytes[only] += sz
                    if len(bset) == 1:
                        bonly = next(iter(bset))
                        base_mnem_sole_roots[bonly] += 1
                        base_mnem_sole_bytes[bonly] += sz
                    key = " + ".join(sorted(mset))
                    mnem_set_roots[key] += 1
                    mnem_set_bytes[key] += sz
                continue

            visited_code = {a}
            visited_imp = set()
            bad: Dict[int, tuple] = {}
            node_infos = {a: ri}
            on_stack = {a}
            over_lim = False
            stack = [(a, 0)]
            while stack:
                cur, idx = stack[-1]
                reqs = node_infos[cur][1]
                if idx >= len(reqs):
                    stack.pop()
                    on_stack.discard(cur)
                    continue
                stack[-1] = (cur, idx + 1)
                tgt = reqs[idx]
                if tgt in on_stack or tgt in visited_code or tgt in visited_imp or tgt in bad:
                    continue
                if len(visited_code) + len(visited_imp) + len(bad) >= MAX_GRAPH_NODES:
                    over_lim = True
                    break
                ti = _analyze_node(tgt)
                if ti[0] == "over_cap":
                    over_lim = True
                    break
                if ti[0] == "import_ok":
                    visited_imp.add(tgt)
                elif ti[0] == "unit":
                    visited_code.add(tgt)
                    node_infos[tgt] = ti
                    stack.append((tgt, 0))
                    on_stack.add(tgt)
                else:
                    bad[tgt] = ti

            if over_lim:
                continue
            if not bad:
                base_complete += 1
                continue
            uc = set()
            mset: Set[str] = set()
            for bi in bad.values():
                uc.update(bi[2])
                if len(bi) > 3:
                    mset.update(bi[3])
            if uc == {"unsupported"}:
                sole_unsup_roots += 1
                sole_unsup_bytes += sz
                sole_unsup_at_deps += 1
                bset = {_base_mnem(m) for m in mset}
                for m in mset:
                    mnem_any_roots[m] += 1
                for bm in bset:
                    base_mnem_any_roots[bm] += 1
                if len(mset) == 1:
                    only = next(iter(mset))
                    mnem_sole_roots[only] += 1
                    mnem_sole_bytes[only] += sz
                if len(bset) == 1:
                    bonly = next(iter(bset))
                    base_mnem_sole_roots[bonly] += 1
                    base_mnem_sole_bytes[bonly] += sz
                key = " + ".join(sorted(mset))
                mnem_set_roots[key] += 1
                mnem_set_bytes[key] += sz

    elapsed = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "sole_unsupported_anonymous_mnemonic_census",
        "target_identity": {"basename": exe_path.name, "sha256": actual_sha},
        "baseline_complete_static_ranges": base_complete,
        "sole_unsupported_summary": {
            "total_roots": sole_unsup_roots,
            "total_bytes": sole_unsup_bytes,
            "at_externally_callable_root": sole_unsup_at_root,
            "at_internal_dependencies_only": sole_unsup_at_deps,
        },
        "base_mnemonic_any_roots_top30": dict(base_mnem_any_roots.most_common(30)),
        "base_mnemonic_sole_blocker_roots_top30": dict(base_mnem_sole_roots.most_common(30)),
        "base_mnemonic_sole_blocker_bytes_top30": {k: base_mnem_sole_bytes[k] for k, _ in base_mnem_sole_roots.most_common(30)},
        "width_tagged_mnemonic_sole_roots_top30": dict(mnem_sole_roots.most_common(30)),
        "mnemonic_set_combinations_top25": [
            {"set": k, "roots": v, "bytes": mnem_set_bytes[k]}
            for k, v in mnem_set_roots.most_common(25)
        ],
        "execution_metadata": {"elapsed_seconds": elapsed, "max_rss_mib": rss_mib, "threads": 1},
        "hygiene_check": None,
    }
    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene failed: {hyg}")
    out = HERE / "aggregate_report_unsupported_census.json"
    out.write_text(text, encoding="utf-8")
    print(f"Wrote {out}; base_complete={base_complete}, sole_unsup={sole_unsup_roots} ({sole_unsup_bytes} B; root={sole_unsup_at_root}, deps={sole_unsup_at_deps}), elapsed={elapsed}s, rss={rss_mib} MiB, hygiene={hyg['passed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
