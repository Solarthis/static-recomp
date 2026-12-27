#!/usr/bin/env python3
"""Efficient, reproducible 5,000-range coverage measurement driver for registry-v3.

Compares registry-v3 modes against the prior registry-v2 aggregate report (strict 870 baseline)
with STRICT METRIC SEPARATION — never sum counts across modes:

  - strict:                  dynamic_calls=False, enable_tls=False, trap=False, nonthrowing=False, noop=False
  - deferred_tls:            dynamic_calls=False, enable_tls=True,  allow_callbacks_deferred=True (analysis-only)
  - trap:                    dynamic_calls=False, enable_tls=False, trap_insns=True
  - nonthrowing:             dynamic_calls=False, enable_tls=False, allow_eh_no_unwind=True
  - trap+nonthrowing:        dynamic_calls=False, enable_tls=False, trap_insns=True, allow_eh_no_unwind=True
  - dynamic:                 dynamic_calls=True,  enable_tls=False (conditional; no registry formed/linked)
  - dynamic+trap+nonthrowing: dynamic_calls=True, enable_tls=False, trap_insns=True, allow_eh_no_unwind=True

Optional ISA layers (e.g. --with-crypto) and --noop-hints are kept explicitly labeled and
isolated via registry_v3.instance(...).

Anonymous callback status reports ONLY counts/booleans (never callback RVAs, addresses, or names).
Incomplete graphs fail closed: missing, refused, impossible, over-graph-limit, or over-total-cap
nodes are never treated as complete.

STRICT HYGIENE (zero-retention):
  - Never executes or links the target executable.
  - Never retains target bytes, code, disassembly, translated units, objects, RVAs, addresses,
    DLL names, symbol names, local paths, or raw diagnostics.
  - Temporary -c PCH batch verification (when enabled) runs inside tempfile.TemporaryDirectory()
    with immediate per-batch unlink and guaranteed cleanup.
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
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
REGISTRY_V3_PATH = RECOMP_DIR / "registry-v3" / "registry_v3.py"
DEFAULT_V2_REPORT_PATH = RECOMP_DIR / "registry-v2" / "aggregate_report_registry_v2_coverage.json"
DEFAULT_OUTPUT_PATH = HERE / "aggregate_report_v3_coverage.json"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
DEFAULT_SAMPLE_COUNT = 5000
WIDE_MAX_ARGS = 32
BATCH_SIZE = 64
DEFAULT_MAX_GRAPH_NODES = 4096
DEFAULT_MAX_TOTAL_UNIQUE_NODES = 120000
DEFAULT_COMPILE_BUDGET_S = 180.0
DEFAULT_MAX_COMPILE_ROOTS = 200
REGISTRY = 0

_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})
_TLS_5_MAP = {
    0x58: "gs_tls_slot_array_58",
    0x10: "gs_teb_stack_limit_10",
    0x08: "gs_teb_stack_base_08",
    0x30: "gs_teb_self_30",
    0x48: "gs_teb_tid_48",
}
_SYSTEM_OR_HINT_MNEMS = frozenset({
    "cpuid", "rdtsc", "rdtscp", "syscall", "sysret", "int", "int1", "int3", "into",
    "ud2", "ud1", "ud0", "xgetbv", "xsetbv", "pause", "hlt", "cli", "sti", "iret",
    "iretd", "iretq", "lgdt", "sgdt", "lidt", "sidt", "lldt", "sldt", "ltr", "str",
    "lmsw", "smsw", "invlpg", "invpcid", "wbinvd", "invd", "clflush", "clflushopt",
    "clwb", "mfence", "sfence", "lfence", "stmxcsr", "ldmxcsr", "xsave", "xrstor",
    "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw",
    "endbr64", "endbr32", "enclu", "vmcall", "rsm", "swapgs", "monitor", "mwait",
})
_ALLOWED_EXT_UNDEF_PREFIXES = (
    "___stack_chk_", "___bzero", "___memset", "___memcpy", "___memmove",
    "_memcpy", "_memmove", "_memset", "_snprintf", "_strtod", "_strtof",
    "_cbrt", "_log2", "_exp2", "_expm1", "_log1p", "_acosh", "_asinh", "_atanh",
    "_rint", "_nearbyint", "_fma", "_hypot", "_nextafter", "_scalbn", "_ldexp",
    "_frexp", "_floor", "_ceil", "_trunc", "_fabs", "_sqrt", "_sin", "_cos",
    "_tan", "_asin", "_acos", "_atan", "_exp", "_log", "_pow", "_fmod", "_modf",
)

# Canonical mode specifications. Counts from different modes overlap and MUST NEVER be summed.
MODE_SPECS: Dict[str, Dict[str, object]] = {
    "strict": {
        "rv3_mode": "strict",
        "enable_tls": False,
        "allow_callbacks_deferred": False,
        "dynamic_calls": False,
        "trap_insns": False,
        "allow_eh_no_unwind": False,
        "v2_ref_key": "strict_tier1c",
    },
    "deferred_tls": {
        "rv3_mode": "strict",
        "enable_tls": True,
        "allow_callbacks_deferred": True,
        "dynamic_calls": False,
        "trap_insns": False,
        "allow_eh_no_unwind": False,
        "v2_ref_key": "deferred_tls_tier2b",
    },
    "trap": {
        "rv3_mode": "trap",
        "enable_tls": False,
        "allow_callbacks_deferred": False,
        "dynamic_calls": False,
        "trap_insns": True,
        "allow_eh_no_unwind": False,
        "v2_ref_key": "strict_tier1c",
    },
    "nonthrowing": {
        "rv3_mode": "nonthrowing",
        "enable_tls": False,
        "allow_callbacks_deferred": False,
        "dynamic_calls": False,
        "trap_insns": False,
        "allow_eh_no_unwind": True,
        "v2_ref_key": "strict_tier1c",
    },
    "trap+nonthrowing": {
        "rv3_mode": "trap+nonthrowing",
        "enable_tls": False,
        "allow_callbacks_deferred": False,
        "dynamic_calls": False,
        "trap_insns": True,
        "allow_eh_no_unwind": True,
        "v2_ref_key": "strict_tier1c",
    },
    "dynamic": {
        "rv3_mode": "dynamic",
        "enable_tls": False,
        "allow_callbacks_deferred": False,
        "dynamic_calls": True,
        "trap_insns": False,
        "allow_eh_no_unwind": False,
        "v2_ref_key": "cond_dyn_notls",
    },
    "dynamic+trap+nonthrowing": {
        "rv3_mode": "dynamic+trap+nonthrowing",
        "enable_tls": False,
        "allow_callbacks_deferred": False,
        "dynamic_calls": True,
        "trap_insns": True,
        "allow_eh_no_unwind": True,
        "v2_ref_key": "cond_dyn_notls",
    },
    "dynamic+deferred_tls": {
        "rv3_mode": "dynamic",
        "enable_tls": True,
        "allow_callbacks_deferred": True,
        "dynamic_calls": True,
        "trap_insns": False,
        "allow_eh_no_unwind": False,
        "v2_ref_key": "cond_dyn_tls_def",
    },
}

MODE_PRESETS: Dict[str, Tuple[str, ...]] = {
    "all": (
        "strict",
        "deferred_tls",
        "trap",
        "nonthrowing",
        "trap+nonthrowing",
        "dynamic",
        "dynamic+trap+nonthrowing",
    ),
    "strict_only": ("strict",),
    "non_dynamic": ("strict", "deferred_tls", "trap", "nonthrowing", "trap+nonthrowing"),
    "dynamic_only": ("dynamic", "dynamic+trap+nonthrowing", "dynamic+deferred_tls"),
}

FEATURE_KEYS = ("trap", "nonthrowing_eh", "noop_hints", "dynamic", "split_functions", "isa_layers")
SPECIAL_MODE_KEYS = ("trap", "nonthrowing_eh", "noop_hints", "dynamic")


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _deterministic_sample(n_total: int, k: int) -> List[int]:
    if n_total == 0 or k <= 0:
        return []
    if k >= n_total:
        return list(range(n_total))
    if k == 1:
        return [n_total // 2]
    return [((i * (n_total - 1)) // (k - 1)) for i in range(k)]


def _fail_closed_target(
    launcher_state_path: pathlib.Path = LAUNCHER_STATE_PATH,
    coverage_report_path: pathlib.Path = COVERAGE_REPORT_PATH,
    expected_basename: str = EXPECTED_BASENAME,
    expected_sha256: str = EXPECTED_SHA256,
) -> Tuple[pathlib.Path, str]:
    if not launcher_state_path.is_file() or not coverage_report_path.is_file():
        raise RuntimeError("missing launcher-state.json or coverage aggregate report")
    lstate = json.loads(launcher_state_path.read_text(encoding="utf-8"))
    exe_str = lstate.get("executablePath")
    if not exe_str:
        raise RuntimeError("missing executablePath in launcher-state.json")
    exe_path = pathlib.Path(exe_str)
    if not exe_path.is_file() or exe_path.name != expected_basename:
        raise RuntimeError("target executable missing or basename mismatch")
    cov = json.loads(coverage_report_path.read_text(encoding="utf-8"))
    cov_sha = cov.get("target_identity", {}).get("sha256", "").lower()
    if cov_sha != expected_sha256.lower():
        raise RuntimeError("coverage report SHA-256 mismatch")
    h = hashlib.sha256()
    with exe_path.open("rb") as fh:
        while chunk := fh.read(8 * 1024 * 1024):
            h.update(chunk)
    actual_sha = h.hexdigest().lower()
    if actual_sha != expected_sha256.lower():
        raise RuntimeError("target SHA-256 mismatch")
    return exe_path, actual_sha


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


def _load_registry_v3(*, with_crypto: bool = False):
    rv3 = _load_private_module(REGISTRY_V3_PATH, "_mv3_registry_v3")
    if with_crypto:
        rv3 = rv3.instance(isa=[rv3.crypto_isa_layer()])
    return rv3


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
    scrubbed = text.replace(allowed_sha256, "<SHA256>") if allowed_sha256 else text
    hex_tokens = re.findall(r"\b0x[0-9a-fA-F]+\b", scrubbed)
    local_hit = any(x in scrubbed for x in ("GTA6", "CYBERLEEK", "/Users/", "/home/", "Florida Driving Sim"))
    dll_hit = bool(re.search(r"\.dll\b", scrubbed, re.IGNORECASE))
    base_hit = "140000000" in scrubbed
    return {
        "hex_tokens_found": len(hex_tokens),
        "image_base_present": base_hit,
        "local_path_present": local_hit,
        "dll_name_present": dll_hit,
        "passed": (len(hex_tokens) == 0 and not base_hit and not local_hit and not dll_hit),
    }


def _anonymous_callback_status(
    tls_info,
    *,
    enable_tls: bool,
    allow_callbacks_deferred: bool,
    dynamic_calls: bool,
    noop_hints: bool = False,
) -> Dict[str, object]:
    """Return strictly anonymous TLS/callback status (counts and booleans only; zero RVAs/names)."""
    parse_error = isinstance(tls_info, Exception)
    has_dir = (tls_info is not None) and not parse_error
    cb_count = len(tls_info.callbacks) if has_dir else 0
    raw_size = int(tls_info.raw_size) if has_dir else 0
    zero_fill = int(tls_info.zero_fill) if has_dir else 0
    total_size = int(tls_info.total_size) if has_dir else 0
    # Matches registry_v3._no_deferred_output(): callbacks that would not run (deferred or TLS disabled)
    # make the image analysis-only (never a linkable program).
    callbacks_skipped = bool(cb_count > 0 and (allow_callbacks_deferred or not enable_tls))
    tls_linkable = (not parse_error) and (not callbacks_skipped)
    linkable = tls_linkable and (not dynamic_calls)
    return {
        "has_tls_directory": has_dir,
        "tls_parse_error": parse_error,
        "tls_raw_size_bytes": raw_size,
        "tls_zero_fill_bytes": zero_fill,
        "tls_total_size_bytes": total_size,
        "tls_callback_count": cb_count,
        "enable_tls": bool(enable_tls),
        "allow_callbacks_deferred": bool(allow_callbacks_deferred),
        "callbacks_deferred": callbacks_skipped,
        "deferred_callback_count": cb_count if callbacks_skipped else 0,
        "tls_linkable": tls_linkable,
        "noop_hints_enabled": bool(noop_hints),
        "linkable": linkable,
        "analysis_only": not tls_linkable,
    }


def _load_v2_baseline(
    path: pathlib.Path = DEFAULT_V2_REPORT_PATH,
    *,
    expected_sha256: str = EXPECTED_SHA256,
    expected_samples: int = DEFAULT_SAMPLE_COUNT,
) -> Dict[str, object]:
    """Load read-only aggregate reference counts from registry-v2 (never touches game files)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    sha = data.get("target_identity", {}).get("sha256", "").lower()
    if sha != expected_sha256.lower():
        raise RuntimeError("registry-v2 baseline SHA-256 mismatch")
    sampling = data.get("sampling", {})
    if sampling.get("sampled_ranges") != expected_samples:
        raise RuntimeError("registry-v2 baseline sample count mismatch")
    t1c = data["strict_tier1c_non_tls"]
    t2b = data["deferred_tls_tier2b_analysis_only"]
    dyn_root = data["conditional_dynamic_dispatch_NEVER_SUM_WITH_STRICT"]
    c_notls = dyn_root["non_tls_dynamic"]
    c_tls = dyn_root["deferred_tls_dynamic_analysis_only"]
    return {
        "sha256": sha,
        "sampled_ranges": int(sampling["sampled_ranges"]),
        "sampled_bytes": int(sampling["sampled_bytes"]),
        "tls_summary": dict(data.get("target_tls_directory_summary", {})),
        "refs": {
            "strict_tier1c": {
                "self_ranges": int(t1c["tier1c_self_compatible_ranges"]),
                "self_bytes": int(t1c["tier1c_self_compatible_bytes"]),
                "complete_ranges": int(t1c["tier1c_complete_static_ranges"]),
                "complete_bytes": int(t1c["tier1c_complete_static_bytes"]),
                "complete_pct": float(t1c["tier1c_complete_static_pct_of_sample"]),
            },
            "deferred_tls_tier2b": {
                "self_ranges": int(t2b["tier2b_self_compatible_ranges"]),
                "self_bytes": int(t2b["tier2b_self_compatible_bytes"]),
                "complete_ranges": int(t2b["tier2b_complete_static_ranges_analysis_only"]),
                "complete_bytes": int(t2b["tier2b_complete_static_bytes_analysis_only"]),
                "complete_pct": float(t2b["tier2b_complete_static_pct_of_sample_analysis_only"]),
            },
            "cond_dyn_notls": {
                "self_ranges": int(c_notls["self_compatible_ranges"]),
                "self_bytes": int(c_notls["self_compatible_bytes"]),
                "complete_ranges": int(c_notls["complete_conditional_graph_ranges"]),
                "complete_bytes": int(c_notls["complete_conditional_graph_bytes"]),
                "complete_pct": float(c_notls["complete_conditional_graph_pct_of_sample"]),
            },
            "cond_dyn_tls_def": {
                "self_ranges": int(c_tls["self_compatible_ranges"]),
                "self_bytes": int(c_tls["self_compatible_bytes"]),
                "complete_ranges": int(c_tls["complete_conditional_graph_ranges"]),
                "complete_bytes": int(c_tls["complete_conditional_graph_bytes"]),
                "complete_pct": float(c_tls["complete_conditional_graph_pct_of_sample"]),
            },
        },
    }


def _evaluate_graph(
    sample_ranges: Sequence[Tuple[int, int]],
    analyze_root: Callable[[int, int], tuple],
    analyze_node: Callable[[int], tuple],
    *,
    dynamic_calls: bool,
    max_graph_nodes: int = DEFAULT_MAX_GRAPH_NODES,
    collect_nodes: bool = False,
    collect_census: bool = False,
    progress: Optional[Callable[[int, int, int, int], None]] = None,
) -> Dict[str, object]:
    """Conservative, cycle-safe dependency-graph evaluator (pure logic, unit-testable).

    Each analyzer callback returns a 9-tuple:
      (status, targets, codes, features, uses_registry, dyn_calls, dyn_jumps, isa_hits, noop_count)
    where status is one of:
      "unit", "import_ok", "refused", "impossible", "over_cap".
    Missing, refused, impossible, over-graph-limit, or over-total-cap nodes FAIL CLOSED
    (root is NEVER counted as complete).
    """
    rva_to_size = {a: b - a for a, b in sample_ranges}
    self_ok: Set[int] = set()
    self_ok_dispatching: Set[int] = set()
    complete: Set[int] = set()
    complete_strictly: Set[int] = set()
    complete_using: Dict[str, Set[int]] = {k: set() for k in FEATURE_KEYS}
    complete_root_nodes: Dict[int, Set[int]] = {}
    refused_root_bad: Dict[int, Dict[int, Tuple[str, ...]]] = {}
    incomplete_reasons: collections.Counter[str] = collections.Counter()

    over_graph_limit_roots = 0
    over_total_cap_roots = 0
    impossible_target_roots = 0
    refused_self_roots = 0
    refused_dep_roots = 0
    cycle_complete_graphs = 0
    self_dyn_call_sites = 0
    self_dyn_jump_sites = 0
    complete_isa_counts: collections.Counter[str] = collections.Counter()
    complete_noop_instrs = 0

    for idx_s, (a, b) in enumerate(sample_ranges, 1):
        if progress and idx_s % 1000 == 0:
            progress(idx_s, len(sample_ranges), len(self_ok), len(complete))
        ri = analyze_root(a, b)
        status = ri[0]
        if status != "unit":
            if status == "over_cap":
                over_total_cap_roots += 1
                incomplete_reasons["over_total_node_cap"] += 1
            elif status == "impossible":
                impossible_target_roots += 1
                incomplete_reasons["impossible_target"] += 1
            else:
                refused_self_roots += 1
                incomplete_reasons["self_refused"] += 1
            if collect_census:
                refused_root_bad[a] = {a: ri[2]}
            continue

        self_ok.add(a)
        if ri[4]:
            self_ok_dispatching.add(a)
        self_dyn_call_sites += ri[5]
        self_dyn_jump_sites += ri[6]

        vc: Set[int] = {a}
        vi: Set[int] = set()
        bad: Dict[int, tuple] = {}
        ninfos: Dict[int, tuple] = {a: ri}
        on_stack: Set[int] = {a}
        saw_imp_bad = ("impossible_target" in ri[2])
        saw_cycle = False
        over_graph = False
        over_total = False
        stack: List[Tuple[int, int]] = [(a, 0)]

        while stack:
            cur, idx = stack[-1]
            reqs = ninfos[cur][1]
            if idx >= len(reqs):
                stack.pop()
                on_stack.discard(cur)
                continue
            stack[-1] = (cur, idx + 1)
            tgt = reqs[idx]
            if dynamic_calls and tgt == REGISTRY:
                continue
            if tgt in on_stack:
                saw_cycle = True
                continue
            if tgt in vc or tgt in vi or tgt in bad:
                continue
            if len(vc) + len(vi) + len(bad) >= max_graph_nodes:
                over_graph = True
                break
            ti = analyze_node(tgt)
            tstatus = ti[0]
            if tstatus == "over_cap":
                over_total = True
                break
            if tstatus == "import_ok":
                vi.add(tgt)
            elif tstatus == "unit":
                vc.add(tgt)
                ninfos[tgt] = ti
                if "impossible_target" in ti[2]:
                    saw_imp_bad = True
                stack.append((tgt, 0))
                on_stack.add(tgt)
            else:
                bad[tgt] = ti
                if tstatus == "impossible":
                    saw_imp_bad = True

        if over_graph:
            over_graph_limit_roots += 1
            incomplete_reasons["over_graph_node_limit"] += 1
            if collect_census:
                refused_root_bad[a] = {a: ("over_graph_node_limit",)}
            continue
        if over_total:
            over_total_cap_roots += 1
            incomplete_reasons["over_total_node_cap"] += 1
            if collect_census:
                refused_root_bad[a] = {a: ("over_total_node_cap",)}
            continue
        if bad or saw_imp_bad:
            if saw_imp_bad:
                impossible_target_roots += 1
                incomplete_reasons["impossible_target"] += 1
            else:
                refused_dep_roots += 1
                incomplete_reasons["dep_refused"] += 1
            if collect_census:
                bmap = {tgt: ti[2] for tgt, ti in bad.items()}
                if saw_imp_bad and not bmap:
                    bmap[a] = ("impossible_target",)
                refused_root_bad[a] = bmap
            continue

        complete.add(a)
        if saw_cycle:
            cycle_complete_graphs += 1
        used_feats: Set[str] = set()
        for n_rva in vc:
            ni = ninfos[n_rva]
            used_feats.update(ni[3])
            if ni[4]:
                used_feats.add("dynamic")
            for lname, cnt in ni[7]:
                complete_isa_counts[lname] += cnt
            complete_noop_instrs += ni[8]
        for fk in FEATURE_KEYS:
            if fk in used_feats:
                complete_using[fk].add(a)
        if not any(fk in used_feats for fk in SPECIAL_MODE_KEYS):
            complete_strictly.add(a)
        if collect_nodes:
            complete_root_nodes[a] = vc | vi

    return {
        "rva_to_size": rva_to_size,
        "self_ok": self_ok,
        "self_ok_dispatching": self_ok_dispatching,
        "self_dyn_call_sites": self_dyn_call_sites,
        "self_dyn_jump_sites": self_dyn_jump_sites,
        "complete": complete,
        "complete_strictly": complete_strictly,
        "complete_using": {k: len(v) for k, v in complete_using.items()},
        "complete_using_bytes": {k: sum(rva_to_size[r] for r in v) for k, v in complete_using.items()},
        "complete_isa_counts": dict(sorted(complete_isa_counts.items())),
        "complete_noop_instrs": complete_noop_instrs,
        "complete_root_nodes": complete_root_nodes,
        "refused_root_bad": refused_root_bad,
        "incomplete_graph": {
            "over_graph_node_limit_roots": over_graph_limit_roots,
            "over_total_node_cap_roots": over_total_cap_roots,
            "impossible_target_roots": impossible_target_roots,
            "refused_self_roots": refused_self_roots,
            "refused_dep_roots": refused_dep_roots,
            "cycle_complete_graphs": cycle_complete_graphs,
            "incomplete_roots_total": len(sample_ranges) - len(complete),
            "reasons": dict(incomplete_reasons.most_common()),
        },
    }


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


def _build_ro_region_cache(rv3, image):
    mv = rv3.cb.mv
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
    return {
        "imm_map": imm_map, "imm_starts": imm_starts,
        "mut_map": mut_map, "mut_starts": mut_starts,
        "prot_sorted": prot_sorted, "prot_starts": prot_starts,
    }


@contextlib.contextmanager
def _install_ro_cache(rv3, image, cache):
    mv = rv3.cb.mv
    orig_m, orig_i = mv.mutable_regions, image.immutable_regions
    mv.mutable_regions = lambda img, sect: cache["mut_map"][sect.rva] if (img is image and sect.rva in cache["mut_map"]) else orig_m(img, sect)
    image.immutable_regions = lambda sect: cache["imm_map"][sect.rva] if sect.rva in cache["imm_map"] else orig_i(sect)
    try:
        yield
    finally:
        mv.mutable_regions, image.immutable_regions = orig_m, orig_i


def _make_cached_dp(base_cls, image, cache, mv, *, allow_mutable_reloc: bool = False):
    orig_dp = base_cls._data_problem

    def _cached_dp(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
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
                if allow_mutable_reloc and _contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size):
                    return None
                return "loader_reloc", "reloc"
            return None if _contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size) else ("loader_data", "mut")
        return "unsupported_section", "unsup"

    return _cached_dp


@contextlib.contextmanager
def _cache_gpr_writes(rv3):
    prover_cls = rv3.rv2.jump_tables._Prover
    orig_gpr = prover_cls.gpr_writes
    gpr_cache: Dict[bytes, frozenset] = {}

    def fast_gpr(self, insn):
        k = bytes(insn.bytes)
        r = gpr_cache.get(k)
        if r is None:
            r = frozenset(orig_gpr(self, insn))
            if len(gpr_cache) < 200000:
                gpr_cache[k] = r
        return r

    prover_cls.gpr_writes = fast_gpr
    try:
        yield
    finally:
        prover_cls.gpr_writes = orig_gpr
        gpr_cache.clear()


def _dedup_codes(issues) -> Tuple[str, ...]:
    codes = {i.code for i in issues}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return tuple(sorted(codes))


def _classify_non_seg_mnem(mnem: str) -> str:
    base = mnem.split(":", 1)[1] if ":" in mnem else mnem
    if base.startswith(("lock ", "xacquire ", "xrelease ")):
        return "atomic"
    if base in _SYSTEM_OR_HINT_MNEMS:
        return "system_or_hint"
    if base.startswith((
        "v", "p", "movd", "movap", "movup", "movhp", "movlp", "shuf", "unpck", "cvt",
        "rcp", "rsqrt", "round", "blend", "insertps", "extractps", "dpps", "dppd",
        "mpsadbw", "ph", "pmov", "pblend", "psad",
    )):
        return "simd_vector"
    return "integer_or_other"


def _seg_tls_label(insn) -> Optional[str]:
    if insn is None:
        return None
    for op in insn.operands:
        if op.type == 3 and op.mem.segment:
            seg = insn.reg_name(op.mem.segment)
            if seg == "gs":
                if not op.mem.base and not op.mem.index:
                    return _TLS_5_MAP.get(op.mem.disp, "gs_other")
                return "gs_other"
            if seg == "fs":
                return "fs_other"
            return "other_seg"
    low = insn.op_str.lower()
    if "gs:" in low:
        return "gs_other"
    if "fs:" in low:
        return "fs_other"
    return None


def _mnem_tag_non_seg(insn) -> str:
    if insn is None:
        return "<missing_insn>"
    m = insn.mnemonic.lower()
    if insn.bytes and insn.bytes[0] == 0x62:
        return f"evex:{m}"
    if insn.prefix[3] == 0x67:
        return f"a32:{m}"
    return m


def _extract_node_census(fn, issues, *, is_unknown_import: bool = False) -> dict:
    if is_unknown_import:
        return {"unknown_import": True}
    non_seg_mnems: Set[str] = set()
    seg_labels: Set[str] = set()
    insns = fn.insns if fn is not None else {}
    has_sw = has_call = has_ind = False
    for iss in issues:
        if iss.code == "unsupported":
            insn = insns.get(iss.rva)
            sl = _seg_tls_label(insn)
            if sl is not None:
                seg_labels.add(sl)
            else:
                non_seg_mnems.add(_mnem_tag_non_seg(insn))
        elif iss.code == "unproven_switch":
            has_sw = True
        elif iss.code == "unproven_call":
            has_call = True
        elif iss.code == "indirect_branch":
            has_ind = True
    return {
        "non_seg_mnems": frozenset(non_seg_mnems),
        "seg_labels": frozenset(seg_labels),
        "has_unproven_switch": has_sw,
        "has_unproven_call": has_call,
        "has_indirect_branch": has_ind,
    }


def _build_anonymous_census(refused_root_bad, node_census) -> dict:
    node_fanin: collections.Counter[int] = collections.Counter()
    root_union_codes: Dict[int, Set[str]] = {}
    for r, bmap in refused_root_bad.items():
        uc: Set[str] = set()
        for n_rva, codes in bmap.items():
            node_fanin[n_rva] += 1
            uc.update(codes)
        root_union_codes[r] = uc

    single_code_roots: collections.Counter[str] = collections.Counter()
    pair_code_roots: collections.Counter[str] = collections.Counter()
    mnem_unique_nodes: collections.Counter[str] = collections.Counter()
    mnem_fanin: collections.Counter[str] = collections.Counter()
    mnem_sole_roots: collections.Counter[str] = collections.Counter()
    seg_unique_nodes: collections.Counter[str] = collections.Counter()
    sw_nodes = call_nodes = ind_nodes = ui_nodes = 0

    for n_rva, fi in node_fanin.items():
        nc = node_census.get(n_rva)
        if not nc:
            continue
        if nc.get("unknown_import"):
            ui_nodes += 1
            continue
        for m in nc["non_seg_mnems"]:
            mnem_unique_nodes[m] += 1
            mnem_fanin[m] += fi
        for sl in nc["seg_labels"]:
            seg_unique_nodes[sl] += 1
        sw_nodes += int(nc["has_unproven_switch"])
        call_nodes += int(nc["has_unproven_call"])
        ind_nodes += int(nc["has_indirect_branch"])

    for r, bmap in refused_root_bad.items():
        uc = root_union_codes[r]
        if len(uc) == 1:
            single_code_roots[next(iter(uc))] += 1
        elif len(uc) == 2:
            pair_code_roots[" + ".join(sorted(uc))] += 1
        if uc == {"unsupported"}:
            m_u: Set[str] = set()
            s_u: Set[str] = set()
            for n_rva in bmap:
                nc = node_census.get(n_rva)
                if nc and not nc.get("unknown_import"):
                    m_u.update(nc["non_seg_mnems"])
                    s_u.update(nc["seg_labels"])
            if len(m_u) == 1 and not s_u:
                mnem_sole_roots[next(iter(m_u))] += 1

    return {
        "total_refused_roots": len(refused_root_bad),
        "total_unique_refused_nodes": len(node_fanin),
        "single_blocker_code_only_roots": dict(single_code_roots.most_common()),
        "pair_blocker_codes_only_roots_top12": dict(pair_code_roots.most_common(12)),
        "segment_or_tls_unsupported_unique_nodes": dict(seg_unique_nodes.most_common()),
        "non_segment_unsupported_top20_by_fanin": [
            {
                "mnemonic": m,
                "category": _classify_non_seg_mnem(m),
                "unique_refused_nodes": mnem_unique_nodes[m],
                "blocked_root_fanin": mnem_fanin[m],
                "sole_blocker_roots": mnem_sole_roots[m],
            }
            for m, _ in mnem_fanin.most_common(20)
        ],
        "dynamic_control_flow_unique_nodes": {
            "unproven_switch": sw_nodes,
            "unproven_call": call_nodes,
            "indirect_branch": ind_nodes,
        },
        "unknown_import_unique_slots": ui_nodes,
    }


def _compile_verify_units(
    *,
    units: Sequence,
    write_header: Callable[[pathlib.Path], None],
    compile_pch: Callable[[pathlib.Path], None],
    source_fn: Callable[[Sequence], str],
    symbols_fn: Callable[[pathlib.Path], Tuple[Set[str], Set[str]]],
    cflags: Sequence[str],
    symbol_prefix: str,
    batch_size: int = BATCH_SIZE,
    compile_budget_s: Optional[float] = DEFAULT_COMPILE_BUDGET_S,
    t_start: Optional[float] = None,
) -> Dict[str, object]:
    """Compile units to temporary ARM64 MH_OBJECT batches with guaranteed cleanup.

    Verifies Mach-O 64-bit arm64 MH_OBJECT header + defined/foreign symbols per batch.
    Halves failing batches to isolate bad units. Retains zero .c/.o/.pch/raw diagnostics.
    """
    t0 = t_start if t_start is not None else time.monotonic()
    stats = {
        "batches_compiled": 0,
        "batches_arm64_ok": 0,
        "batch_arch_mismatch": 0,
        "batch_foreign_defined_syms": 0,
        "batch_foreign_undef_syms": 0,
        "batch_allowed_ext_undef_syms": 0,
        "batch_foreign_syms": 0,
    }
    compiled_ok: Set[int] = set()
    failed: Dict[int, str] = {}
    all_defs: Set[str] = set()
    budget_truncated = False

    if units:
        with tempfile.TemporaryDirectory(prefix="x64rv3cov_") as td:
            folder = pathlib.Path(td)
            write_header(folder)
            compile_pch(folder)
            seq = iter(range(1 << 30))

            def _cbatch(chunk):
                nm = f"cb{next(seq)}"
                cp, op = folder / f"{nm}.c", folder / f"{nm}.o"
                try:
                    cp.write_text(source_fn(chunk), encoding="utf-8")
                    proc = subprocess.run(
                        ["clang", *cflags, "-include-pch", "guest.pch", "-c", cp.name, "-o", op.name],
                        cwd=folder, capture_output=True, text=True,
                    )
                    bad_map: Dict[int, str] = {}
                    batch_ok = False
                    if proc.returncode == 0 and op.exists():
                        stats["batches_compiled"] += 1
                        if not _is_arm64_macho_object(op):
                            stats["batch_arch_mismatch"] += 1
                            bad_map = {u.rva: "arch_mismatch" for u in chunk}
                        else:
                            stats["batches_arm64_ok"] += 1
                            defined, undef = symbols_fn(op)
                            fd = sum(1 for s in defined if not s.startswith(symbol_prefix))
                            fu = allowed_ext = 0
                            for s in undef:
                                if s.startswith(symbol_prefix):
                                    continue
                                if s.startswith(_ALLOWED_EXT_UNDEF_PREFIXES):
                                    allowed_ext += 1
                                else:
                                    fu += 1
                            stats["batch_foreign_defined_syms"] += fd
                            stats["batch_foreign_undef_syms"] += fu
                            stats["batch_allowed_ext_undef_syms"] += allowed_ext
                            stats["batch_foreign_syms"] += (fd + fu)
                            all_defs.update(defined)
                            missing = {u.rva: "missing_sym" for u in chunk if u.symbol not in defined}
                            if missing:
                                bad_map = missing
                            elif fd or fu:
                                bad_map = {u.rva: "foreign_sym" for u in chunk}
                            else:
                                batch_ok = True
                    if proc.returncode == 0 and batch_ok:
                        for u in chunk:
                            compiled_ok.add(u.rva)
                        return {}
                    if len(chunk) == 1:
                        return {chunk[0].rva: bad_map.get(chunk[0].rva, "compile_err")}
                    h = len(chunk) // 2
                    return {**_cbatch(chunk[:h]), **_cbatch(chunk[h:])}
                finally:
                    cp.unlink(missing_ok=True)
                    op.unlink(missing_ok=True)

            for i in range(0, len(units), max(1, batch_size)):
                if compile_budget_s is not None and (time.monotonic() - t0) > compile_budget_s:
                    budget_truncated = True
                    break
                failed.update(_cbatch(units[i:i + max(1, batch_size)]))

    return {
        "compiled_ok": compiled_ok,
        "failed": failed,
        "all_defs": all_defs,
        "budget_truncated": budget_truncated,
        "batch_stats": stats,
    }


def _extract_fn_features(rv3, fn, *, dynamic_calls: bool, raw_targets: Sequence[int], trap_insns: bool, noop_hints: bool):
    feats: Set[str] = set()
    trap_bytes = rv3.ut.TRAPS
    noop_set = rv3.NOOP_MNEMONICS
    isa_layers = rv3.ISA_LAYERS
    isa_counts: Dict[str, int] = {}
    noop_cnt = 0

    for insn in fn.insns.values():
        if trap_insns and bytes(insn.bytes) in trap_bytes:
            feats.add("trap")
        if noop_hints and insn.mnemonic in noop_set:
            feats.add("noop_hints")
            noop_cnt += 1
        for layer in isa_layers:
            if insn.mnemonic in (layer.mnemonics - layer.noop):
                feats.add("isa_layers")
                isa_counts[layer.name] = isa_counts.get(layer.name, 0) + 1

    if getattr(fn, "ut_handler", None) is not None:
        feats.add("nonthrowing_eh")
    if getattr(fn, "ut_fragments", None):
        feats.add("split_functions")

    uses_reg = dynamic_calls and (REGISTRY in raw_targets)
    dyn_calls = sum(1 for p in getattr(fn, "pointer_calls", {}).values() if getattr(p, "kind", "") == "dynamic")
    dyn_jumps = sum(1 for p in getattr(fn, "pointer_tails", {}).values() if getattr(p, "kind", "") == "dynamic")
    if uses_reg or dyn_calls or dyn_jumps:
        feats.add("dynamic")

    return tuple(sorted(feats)), uses_reg, dyn_calls, dyn_jumps, tuple(sorted(isa_counts.items())), noop_cnt


def _run_mode_pass(
    *,
    rv3,
    exe_path: pathlib.Path,
    mode_name: str,
    spec: Dict[str, object],
    samples: int,
    noop_hints: bool,
    chained_unwind: bool,
    max_graph_nodes: int,
    max_total_nodes: int,
    compile_check: bool,
    compile_scope: str,
    max_compile_roots: int,
    compile_budget_s: float,
    collect_census: bool,
    tls_info,
) -> Dict[str, object]:
    t0 = time.monotonic()
    enable_tls = bool(spec["enable_tls"])
    allow_callbacks_deferred = bool(spec["allow_callbacks_deferred"])
    dynamic_calls = bool(spec["dynamic_calls"])
    trap_insns = bool(spec["trap_insns"])
    allow_eh_no_unwind = bool(spec["allow_eh_no_unwind"])
    opts = rv3.Options(
        trap_insns=trap_insns,
        allow_eh_no_unwind=allow_eh_no_unwind,
        chained_unwind=chained_unwind,
        noop_hints=noop_hints,
    )
    is_strict_semantics = (
        not dynamic_calls
        and not enable_tls
        and not trap_insns
        and not allow_eh_no_unwind
        and not noop_hints
        and len(rv3.ISA_LAYERS) == 0
    )

    image = rv3.PEImage(exe_path)
    ro_cache = _build_ro_region_cache(rv3, image)
    mv = rv3.cb.mv
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    sample_ranges = [all_rfs[i] for i in _deterministic_sample(len(all_rfs), samples)]
    pdata_starts_set = {rf.begin for rf in image.runtime_functions}

    cb_status = _anonymous_callback_status(
        tls_info,
        enable_tls=enable_tls,
        allow_callbacks_deferred=allow_callbacks_deferred,
        dynamic_calls=dynamic_calls,
        noop_hints=noop_hints,
    )

    with rv3._mode(opts), rv3.rv2._tls_mode(enable_tls, allow_callbacks_deferred):
        base_an_cls = rv3._analyzer_class(
            enable_tls=enable_tls,
            enable_leaves=True,
            allow_callbacks_deferred=allow_callbacks_deferred,
        )
        strict_fast_dp = _make_cached_dp(base_an_cls, image, ro_cache, mv, allow_mutable_reloc=False)
        dyn_fast_dp = _make_cached_dp(base_an_cls, image, ro_cache, mv, allow_mutable_reloc=dynamic_calls)
        image._rv2_fast_dp = strict_fast_dp
        cached_an_cls = type(
            f"CachedRV3_{mode_name.replace('+', '_')}_{base_an_cls.__name__}",
            (base_an_cls,),
            {"_data_problem": dyn_fast_dp, "rv3_options": opts},
        )

        prog = rv3.Program(
            image,
            analyzer_class=cached_an_cls,
            dynamic_calls=dynamic_calls,
            enable_tls=enable_tls,
            enable_leaves=True,
            allow_callbacks_deferred=allow_callbacks_deferred,
            trap_insns=trap_insns,
            allow_eh_no_unwind=allow_eh_no_unwind,
            chained_unwind=chained_unwind,
            noop_hints=noop_hints,
            max_args=WIDE_MAX_ARGS,
            optimize=True,
            rules=None,
        )
        imp_tbl = prog.imports
        node_cache: Dict[int, tuple] = {}
        node_census: Dict[int, dict] = {}

        def _possible(t: int) -> bool:
            s = image.section_at(t)
            if s is None or not s.is_code:
                return False
            rf = image.runtime_function(t)
            return True if rf is None else (rf.begin == t)

        def _fn_info(fn):
            raw_targets = tuple(fn.targets)
            targets = tuple(t for t in raw_targets if not (dynamic_calls and t == REGISTRY))
            imposs = any(t not in imp_tbl and not _possible(t) for t in targets)
            feats, uses_reg, dyn_calls, dyn_jumps, isa_hits, noop_cnt = _extract_fn_features(
                rv3, fn,
                dynamic_calls=dynamic_calls,
                raw_targets=raw_targets,
                trap_insns=trap_insns,
                noop_hints=noop_hints,
            )
            return (
                "unit",
                targets,
                ("impossible_target",) if imposs else (),
                feats,
                uses_reg,
                dyn_calls,
                dyn_jumps,
                isa_hits,
                noop_cnt,
            )

        def _analyze_node(rva: int):
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                if imp_tbl[rva].supported:
                    info = ("import_ok", (), (), (), False, 0, 0, (), 0)
                else:
                    info = ("refused", (), ("unknown_import",), (), False, 0, 0, (), 0)
                    if collect_census:
                        node_census[rva] = _extract_node_census(None, (), is_unknown_import=True)
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = ("impossible", (), ("impossible_target",), (), False, 0, 0, (), 0)
                node_cache[rva] = info
                return info
            if len(node_cache) >= max_total_nodes:
                return ("over_cap", (), ("over_total_node_cap",), (), False, 0, 0, (), 0)
            fn = prog._an.function(rva)
            if fn.issues:
                if collect_census:
                    node_census[rva] = _extract_node_census(fn, fn.issues)
                info = ("refused", (), _dedup_codes(fn.issues), (), False, 0, 0, (), 0)
            else:
                info = _fn_info(fn)
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            prog._an.functions.pop(rva, None)
            if dynamic_calls:
                prog._taken.pop(rva, None)
            node_cache[rva] = info
            return info

        def _analyze_root(a: int, b: int):
            rep = prog._an.check_range(a, b)
            if rep.issues:
                if collect_census:
                    fn = prog._an.functions.get(a)
                    node_census[a] = _extract_node_census(fn, rep.issues)
                    if fn is not None:
                        fn.insns.clear()
                        fn.stmts.clear()
                        fn.states.clear()
                prog._an.functions.pop(a, None)
                if dynamic_calls:
                    prog._taken.pop(a, None)
                return ("refused", (), _dedup_codes(rep.issues), (), False, 0, 0, (), 0)
            if a in prog._an.functions and a not in node_cache:
                fn = prog._an.functions[a]
                if not fn.issues:
                    info = _fn_info(fn)
                    fn.insns.clear()
                    fn.stmts.clear()
                    fn.states.clear()
                    prog._an.functions.pop(a, None)
                    if dynamic_calls:
                        prog._taken.pop(a, None)
                    node_cache[a] = info
                    return info
            prog._an.functions.pop(a, None)
            if dynamic_calls:
                prog._taken.pop(a, None)
            return _analyze_node(a)

        with _install_ro_cache(rv3, image, ro_cache), _cache_gpr_writes(rv3):
            eval_res = _evaluate_graph(
                sample_ranges,
                _analyze_root,
                _analyze_node,
                dynamic_calls=dynamic_calls,
                max_graph_nodes=max_graph_nodes,
                collect_nodes=(compile_check and compile_scope != "none"),
                collect_census=collect_census,
                progress=lambda i, n, s, c: print(
                    f"  [{mode_name}] {i}/{n} self={s} complete={c} elapsed={round(time.monotonic() - t0, 1)}s",
                    flush=True,
                ),
            )
            walk_s = round(time.monotonic() - t0, 3)

            compile_summary: Dict[str, object] = {"status": "skipped"}
            if compile_check and compile_scope != "none":
                t_c = time.monotonic()
                all_cand = sorted(eval_res["complete"])
                budget_truncated = False
                selected = all_cand
                if len(selected) > max_compile_roots:
                    idxs = _deterministic_sample(len(selected), max_compile_roots)
                    selected = [selected[i] for i in idxs]
                    budget_truncated = True

                sel_nodes = sorted(
                    set().union(*(eval_res["complete_root_nodes"][r] for r in selected))
                ) if selected else []
                sel_nodes = [r for r in sel_nodes if not (dynamic_calls and r == REGISTRY)]
                leaf_nodes = sum(1 for r in sel_nodes if r not in pdata_starts_set and r not in imp_tbl)

                emit_fail: Set[int] = set()
                units_ready = []
                expected_defs: Set[str] = set()
                for rva in sel_nodes:
                    if (time.monotonic() - t_c) > compile_budget_s * 0.4:
                        budget_truncated = True
                        break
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

                cv = _compile_verify_units(
                    units=units_ready,
                    write_header=prog._write_header,
                    compile_pch=lambda folder: prog._clang(["-x", "c-header", prog.header_name, "-o", "guest.pch"], folder),
                    source_fn=prog._source,
                    symbols_fn=prog.symbols,
                    cflags=prog.CFLAGS,
                    symbol_prefix=f"x64m_{prog.tag}_",
                    compile_budget_s=compile_budget_s,
                    t_start=t_c,
                )
                budget_truncated = budget_truncated or cv["budget_truncated"]
                bad_all = emit_fail | set(cv["failed"].keys())
                ok_set = cv["compiled_ok"]
                verified_roots = failed_roots = unattempted_roots = 0
                for r in selected:
                    rn = {x for x in eval_res["complete_root_nodes"][r] if not (dynamic_calls and x == REGISTRY)}
                    if rn & bad_all:
                        failed_roots += 1
                    elif rn <= ok_set:
                        verified_roots += 1
                    else:
                        unattempted_roots += 1

                compile_summary = {
                    "status": "completed_subsample" if budget_truncated else "completed_all",
                    "scope": compile_scope,
                    "candidate_roots_total": len(all_cand),
                    "roots_attempted": len(selected),
                    "unique_units_attempted": len(units_ready),
                    "non_pdata_leaf_units_in_selection": leaf_nodes,
                    "emit_failed_units": len(emit_fail),
                    "compile_failed_units": len(cv["failed"]),
                    "verified_compiled_roots": verified_roots,
                    "compile_failed_roots": failed_roots,
                    "unattempted_roots": unattempted_roots,
                    "budget_truncated": budget_truncated,
                    "missing_expected_defined_symbols": len(expected_defs - cv["all_defs"]),
                    "batch_stats": cv["batch_stats"],
                    "compile_seconds": round(time.monotonic() - t_c, 3),
                }
                units_ready.clear()

    sz = eval_res["rva_to_size"]
    census = _build_anonymous_census(eval_res["refused_root_bad"], node_census) if collect_census else None
    result = {
        "mode": mode_name,
        "rv3_mode": spec["rv3_mode"],
        "options": opts._asdict(),
        "isa_layers": [i.name for i in rv3.ISA_LAYERS],
        "never_sum_across_modes": True,
        "strict_semantics": is_strict_semantics,
        "dynamic_calls": dynamic_calls,
        "conditional_dynamic_calls": dynamic_calls,
        "registry_formed": False,
        "callback_status": cb_status,
        "v2_ref_key": spec["v2_ref_key"],
        "sampled_ranges": len(sample_ranges),
        "sampled_bytes": sum(sz.values()),
        "self_compatible_ranges": len(eval_res["self_ok"]),
        "self_compatible_bytes": sum(sz[r] for r in eval_res["self_ok"]),
        "self_compatible_pct": _pct(len(eval_res["self_ok"]), len(sample_ranges)),
        "self_dispatching_units": len(eval_res["self_ok_dispatching"]),
        "self_dynamic_call_sites": eval_res["self_dyn_call_sites"],
        "self_dynamic_jump_sites": eval_res["self_dyn_jump_sites"],
        "complete_ranges": len(eval_res["complete"]),
        "complete_bytes": sum(sz[r] for r in eval_res["complete"]),
        "complete_pct": _pct(len(eval_res["complete"]), len(sample_ranges)),
        "complete_strictly_ranges": len(eval_res["complete_strictly"]),
        "complete_strictly_bytes": sum(sz[r] for r in eval_res["complete_strictly"]),
        "complete_using_ranges": eval_res["complete_using"],
        "complete_using_bytes": eval_res["complete_using_bytes"],
        "complete_isa_instruction_counts": eval_res["complete_isa_counts"],
        "complete_noop_instruction_count": eval_res["complete_noop_instrs"],
        "incomplete_graph": eval_res["incomplete_graph"],
        "functions_seen": len(node_cache),
        "compile_verification": compile_summary,
        "remaining_blocker_census": census,
        "walk_seconds": walk_s,
    }

    if hasattr(image, "_rv2_fast_dp"):
        delattr(image, "_rv2_fast_dp")
    node_cache.clear()
    node_census.clear()
    del image, ro_cache, prog
    gc.collect()
    return result


def _build_report(
    *,
    mode_results: Dict[str, Dict[str, object]],
    v2_baseline: Dict[str, object],
    target_sha256: str,
    target_basename: str,
    tls_summary: Dict[str, object],
    isa_layers: Sequence[str],
    noop_hints: bool,
    chained_unwind: bool,
    total_elapsed_s: float,
    max_rss_mib: float,
) -> Dict[str, object]:
    strict_870 = v2_baseline["refs"]["strict_tier1c"]
    comparison_rows = []
    annotated_modes: Dict[str, Dict[str, object]] = {}

    for mname, res in mode_results.items():
        ref_key = str(res["v2_ref_key"])
        ref = v2_baseline["refs"][ref_key]
        delta_strict_870 = int(res["complete_ranges"]) - strict_870["complete_ranges"]
        delta_strict_bytes = int(res["complete_bytes"]) - strict_870["complete_bytes"]
        delta_ref = int(res["complete_ranges"]) - ref["complete_ranges"]
        delta_ref_bytes = int(res["complete_bytes"]) - ref["complete_bytes"]
        entry = {
            **res,
            "comparison_vs_v2_strict_870": {
                "ref_complete_ranges": strict_870["complete_ranges"],
                "ref_complete_bytes": strict_870["complete_bytes"],
                "ref_self_ranges": strict_870["self_ranges"],
                "ref_self_bytes": strict_870["self_bytes"],
                "delta_complete_ranges": delta_strict_870,
                "delta_complete_bytes": delta_strict_bytes,
                "delta_self_ranges": int(res["self_compatible_ranges"]) - strict_870["self_ranges"],
                "delta_self_bytes": int(res["self_compatible_bytes"]) - strict_870["self_bytes"],
                "matches_strict_870": (
                    bool(res["strict_semantics"]) and int(res["complete_ranges"]) == strict_870["complete_ranges"]
                ),
            },
            "comparison_vs_v2_counterpart": {
                "v2_counterpart_key": ref_key,
                "ref_complete_ranges": ref["complete_ranges"],
                "ref_complete_bytes": ref["complete_bytes"],
                "delta_complete_ranges": delta_ref,
                "delta_complete_bytes": delta_ref_bytes,
            },
        }
        annotated_modes[mname] = entry
        cb = res["callback_status"]
        comparison_rows.append({
            "mode": mname,
            "strict_semantics": res["strict_semantics"],
            "analysis_only": cb["analysis_only"],
            "linkable": cb["linkable"],
            "conditional_dynamic_calls": res["conditional_dynamic_calls"],
            "self_ranges": res["self_compatible_ranges"],
            "complete_ranges": res["complete_ranges"],
            "complete_bytes": res["complete_bytes"],
            "complete_pct": res["complete_pct"],
            "complete_strictly_ranges": res["complete_strictly_ranges"],
            "delta_vs_v2_strict_870": delta_strict_870,
            "v2_counterpart_key": ref_key,
            "delta_vs_v2_counterpart": delta_ref,
            "incomplete_roots": res["incomplete_graph"]["incomplete_roots_total"],
        })

    return {
        "schema_version": 1,
        "report_kind": "registry_v3_mode_separated_coverage",
        "metric_separation_warning": (
            "NEVER sum counts across modes. Strict non-TLS, deferred TLS (analysis-only, non-linkable), "
            "trap terminators, nonthrowing EH, noop hints, and conditional dynamic dispatch "
            "(no registry formed/linked) are strictly separate overlapping metrics."
        ),
        "never_sum_across_modes": True,
        "target_identity": {
            "basename": target_basename,
            "sha256": target_sha256,
        },
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "sampled_ranges": v2_baseline["sampled_ranges"],
            "sampled_bytes": v2_baseline["sampled_bytes"],
        },
        "target_tls_directory_summary": tls_summary,
        "configuration": {
            "isa_layers": list(isa_layers),
            "noop_hints": bool(noop_hints),
            "chained_unwind": bool(chained_unwind),
        },
        "v2_baseline_reference": v2_baseline["refs"],
        "mode_comparison_table": comparison_rows,
        "results_by_mode": annotated_modes,
        "execution_metadata": {
            "total_elapsed_seconds": total_elapsed_s,
            "max_rss_mib": max_rss_mib,
            "threads": 1,
        },
        "hygiene_check": None,
    }


def _parse_modes(raw: str) -> List[str]:
    if raw in MODE_PRESETS:
        return list(MODE_PRESETS[raw])
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError("empty --modes")
    unknown = [p for p in parts if p not in MODE_SPECS]
    if unknown:
        raise ValueError(f"unknown mode(s): {', '.join(unknown)}; valid: {', '.join(sorted(MODE_SPECS))} or preset {', '.join(sorted(MODE_PRESETS))}")
    return parts


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Read-only reproducible coverage measurement driver for registry-v3 (strictly separated modes)."
    )
    ap.add_argument(
        "--modes",
        default="all",
        help=f"Preset ({', '.join(MODE_PRESETS)}) or comma-separated modes ({', '.join(MODE_SPECS)}).",
    )
    ap.add_argument("--with-crypto", action="store_true", help="Load isolated crypto-isa layer via registry_v3.instance().")
    ap.add_argument("--noop-hints", action="store_true", help="Enable noop_hints (non-strict; kept explicitly separated).")
    ap.add_argument("--no-chained-unwind", action="store_true", help="Disable chained_unwind (default True matches registry-v3).")
    ap.add_argument("--samples", type=int, default=DEFAULT_SAMPLE_COUNT, help="Deterministic .pdata sample count (default 5000).")
    ap.add_argument("--max-graph-nodes", type=int, default=DEFAULT_MAX_GRAPH_NODES, help="Per-root graph node cap (fail closed).")
    ap.add_argument("--max-total-nodes", type=int, default=DEFAULT_MAX_TOTAL_UNIQUE_NODES, help="Global unique node cache cap (fail closed).")
    ap.add_argument("--compile-check", action="store_true", help="Verify complete units with temp clang -arch arm64 -c PCH batches.")
    ap.add_argument("--compile-scope", choices=("all_complete", "none"), default="all_complete")
    ap.add_argument("--max-compile-roots", type=int, default=DEFAULT_MAX_COMPILE_ROOTS)
    ap.add_argument("--compile-budget-s", type=float, default=DEFAULT_COMPILE_BUDGET_S)
    ap.add_argument("--no-census", action="store_true", help="Skip anonymous blocker census.")
    ap.add_argument("--compare-v2", type=pathlib.Path, default=DEFAULT_V2_REPORT_PATH)
    ap.add_argument("--output", type=pathlib.Path, default=DEFAULT_OUTPUT_PATH)
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    modes = _parse_modes(args.modes)
    chained_unwind = not args.no_chained_unwind

    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()
    v2_baseline = _load_v2_baseline(
        args.compare_v2,
        expected_sha256=actual_sha,
        expected_samples=args.samples,
    )
    rv3 = _load_registry_v3(with_crypto=args.with_crypto)
    rv3.set_pause(True)

    tls_info = rv3.get_tls_info(exe_path)
    tls_summary = _anonymous_callback_status(
        tls_info,
        enable_tls=False,
        allow_callbacks_deferred=False,
        dynamic_calls=False,
        noop_hints=args.noop_hints,
    )
    tls_dir_only = {
        "has_tls_directory": tls_summary["has_tls_directory"],
        "tls_parse_error": tls_summary["tls_parse_error"],
        "tls_raw_size_bytes": tls_summary["tls_raw_size_bytes"],
        "tls_zero_fill_bytes": tls_summary["tls_zero_fill_bytes"],
        "tls_total_size_bytes": tls_summary["tls_total_size_bytes"],
        "tls_callback_count": tls_summary["tls_callback_count"],
    }

    print(
        f"Verified pinned PE target; running registry-v3 coverage modes={modes} "
        f"crypto={args.with_crypto} noop_hints={args.noop_hints} chained={chained_unwind} "
        f"compile_check={args.compile_check} (nice -n 15, 1 worker)...",
        flush=True,
    )
    mode_results: Dict[str, Dict[str, object]] = {}
    for mname in modes:
        res = _run_mode_pass(
            rv3=rv3,
            exe_path=exe_path,
            mode_name=mname,
            spec=MODE_SPECS[mname],
            samples=args.samples,
            noop_hints=args.noop_hints,
            chained_unwind=chained_unwind,
            max_graph_nodes=args.max_graph_nodes,
            max_total_nodes=args.max_total_nodes,
            compile_check=args.compile_check,
            compile_scope=args.compile_scope,
            max_compile_roots=args.max_compile_roots,
            compile_budget_s=args.compile_budget_s,
            collect_census=not args.no_census,
            tls_info=tls_info,
        )
        mode_results[mname] = res
        print(
            f"PASS {mname}: self={res['self_compatible_ranges']} complete={res['complete_ranges']} "
            f"strictly={res['complete_strictly_ranges']} incomplete={res['incomplete_graph']['incomplete_roots_total']} "
            f"walk={res['walk_seconds']}s",
            flush=True,
        )

    total_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)
    report = _build_report(
        mode_results=mode_results,
        v2_baseline=v2_baseline,
        target_sha256=actual_sha,
        target_basename=exe_path.name,
        tls_summary=tls_dir_only,
        isa_layers=[i.name for i in rv3.ISA_LAYERS],
        noop_hints=args.noop_hints,
        chained_unwind=chained_unwind,
        total_elapsed_s=total_s,
        max_rss_mib=rss_mib,
    )
    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check FAILED: {hyg}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    print(f"Wrote {args.output}; elapsed={total_s}s, rss={rss_mib} MiB, hygiene={hyg['passed']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
