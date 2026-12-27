#!/usr/bin/env python3
"""Read-only 5,000-range coverage measurement for registry_v2.py (strictly separated metrics!):

  1. Strict Tier 1c (dynamic_calls=False, enable_tls=False, enable_leaves=True, pause=True):
       win32-imports + isa-extended(pause=True) + leaf-entries
       vs baseline 843 and vs unified-coverage Tier 1b (870).
       Fresh temp clang -arch arm64 -c MH_OBJECT verification of EVERY newly gained root vs 870.

  2. Separate Analysis-Only Deferred-TLS Tier 2b
     (dynamic_calls=False, enable_tls=True, allow_callbacks_deferred=True, enable_leaves=True, pause=True):
       adds tls-runtime(deferred) vs unified-coverage Tier 2 (879).
       NON-LINKABLE until the 2 PE TLS callbacks are resolved. NEVER summed with Tier 1!
       Fresh temp clang -arch arm64 -c MH_OBJECT verification of EVERY newly gained root vs 879.

  3. Separate Conditional Dynamic-Dispatch (dynamic_calls=True):
       (3a) enable_tls=False (non-TLS conditional dynamic dispatch)
       (3b) enable_tls=True, allow_callbacks_deferred=True (TLS-deferred conditional dynamic dispatch)
       Explicitly marked conditional_dynamic_calls=True, registry_formed=False, linkable=False,
       NEVER_SUM_WITH_STRICT.
       Measures:
         (a) conditional self-compatible units among the 5,000 sampled ranges,
         (b) complete conditional dependency graph (all non-dynamic callees resolved; REGISTRY=0
             treated as conditional dispatch target), plus fresh temp clang -arch arm64 -c
             MH_OBJECT verification of gained conditional units (<= 180s compile budget each),
         (c) anonymous breakdown of what STILL blocks remaining refused roots after all layers!

Runs strictly inside static-recomp/registry-v2/ (`nice -n 15`, 1 worker, zero sibling changes).
STRICT HYGIENE (zero-retention): Saved JSON contains ONLY anonymous aggregate counts, mnemonic
names, and coarse blocker categories — ZERO hex tokens/addresses/RVAs, ZERO local paths, ZERO DLL
or symbol names, ZERO image base, ZERO code bytes or diagnostics from the target PE.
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
from typing import Dict, List, Optional, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
UNIFIED_STRICT_PATH = RECOMP_DIR / "unified-coverage" / "unified_strict.py"
REGISTRY_V2_PATH = HERE / "registry_v2.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
SAMPLE_COUNT = 5000
WIDE_MAX_ARGS = 32
BATCH_SIZE = 64
MAX_GRAPH_NODES = 4096
MAX_TOTAL_UNIQUE_NODES = 120000
CONDITIONAL_COMPILE_BUDGET_S = 180.0
REGISTRY = 0

_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})
_TLS_5_MAP = {
    0x58: "gs_tls_slot_array_58",
    0x10: "gs_teb_stack_limit_10",
    0x08: "gs_teb_stack_base_08",
    0x30: "gs_teb_self_30",
    0x48: "gs_teb_tid_48",
}
_TLS_5_LABELS = frozenset(_TLS_5_MAP.values())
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
    return {
        "imm_map": imm_map, "imm_starts": imm_starts,
        "mut_map": mut_map, "mut_starts": mut_starts,
        "prot_sorted": prot_sorted, "prot_starts": prot_starts,
    }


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


def _dedup_codes(issues) -> Tuple[str, ...]:
    codes = {i.code for i in issues}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return tuple(sorted(codes))


def _hygiene_check(text: str, allowed_sha256: str) -> Dict[str, object]:
    scrubbed = text.replace(allowed_sha256, "<SHA256>")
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


def _bucket_code_addr_reason(detail: str) -> str:
    d = detail.lower()
    if "no leaf entry:" in d:
        if "starts with padding" in d:
            return "leaf_rejected_starts_with_padding"
        if "not 16-byte aligned" in d:
            return "leaf_rejected_not_16b_aligned"
        if "no padding in front" in d:
            return "leaf_rejected_no_leading_padding"
        if "not a win64 leaf" in d or "writes a nonvolatile" in d:
            return "leaf_rejected_non_leaf_unwind"
        if "label of the code" in d or "label inside" in d:
            return "leaf_rejected_enclosing_label"
        if "never returns" in d:
            return "leaf_rejected_never_returns"
        if "cycle" in d or "refers to itself" in d:
            return "leaf_rejected_cycle"
        if "depends on more than" in d:
            return "leaf_rejected_closure_limit"
        if "unsupported" in d or "indirect_branch" in d or "unproven_" in d:
            return "leaf_rejected_body_issue"
        return "leaf_rejected_other"
    if "stores code value to memory" in d or "escape" in d:
        return "escape_store_to_memory"
    if "live at ret" in d or "returns code value" in d or ("rax" in d and "ret" in d):
        return "live_out_at_ret"
    if "live at call" in d or "passed to call" in d or ("call" in d and "live" in d):
        return "live_into_call"
    if "tail" in d:
        return "live_into_tail_jmp"
    if "external" in d and "jcc" in d:
        return "live_into_external_jcc"
    if "partial" in d or "setcc" in d:
        return "partial_write_or_setcc"
    return "other_code_address_reason"


def _bucket_no_dyn_reason(detail: str) -> str:
    d = detail.lower()
    if "may be a switch" in d:
        return "tail_jmp_uncovered_bytes"
    if "segment" in d:
        return "segment_override"
    if "32-bit" in d or "address size" in d:
        return "a32_address_size"
    if "stack" in d or "align" in d or "depth" in d:
        return "stack_depth_or_align"
    if "reloc" in d or "absolute" in d:
        return "reloc_or_absolute"
    return "site_problem_other"


def _bucket_switch_reason(detail: str) -> str:
    d = detail.lower()
    if "bound" in d or "range" in d or "index" in d:
        return "unbounded_index_range"
    if "object" in d or "pointer" in d or "dynamic" in d:
        return "object_proof_failed_dynamic_target"
    if "limit" in d or "too many" in d or "max" in d:
        return "table_or_analysis_limit_exceeded"
    return "switch_unproven_other"


def _bucket_stack_reason(code: str, detail: str) -> str:
    d = detail.lower()
    if code == "stack_mismatch":
        if "join" in d or "conflict" in d:
            return "conflicting_stack_depth_at_join"
        if "ret" in d:
            return "nonzero_stack_depth_at_ret"
        return "other_stack_mismatch"
    if "align" in d or "misalign" in d:
        return "call_stack_misaligned"
    return "other_stack_abi"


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
def _cache_gpr_writes(be):
    prover_cls = be.jump_tables._Prover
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


def _build_anonymous_census(refused_root_bad, node_census, rva_to_size) -> dict:
    node_fanin: collections.Counter[int] = collections.Counter()
    root_union_codes: Dict[int, Set[str]] = {}
    for r, bmap in refused_root_bad.items():
        uc: Set[str] = set()
        for n_rva, codes in bmap.items():
            node_fanin[n_rva] += 1
            uc.update(codes)
        root_union_codes[r] = uc

    all_ref_nodes = set(node_fanin.keys())
    single_code_roots: collections.Counter[str] = collections.Counter()
    pair_code_roots: collections.Counter[str] = collections.Counter()
    mnem_unique_nodes: collections.Counter[str] = collections.Counter()
    mnem_fanin: collections.Counter[str] = collections.Counter()
    mnem_sole_roots: collections.Counter[str] = collections.Counter()
    seg_unique_nodes: collections.Counter[str] = collections.Counter()
    seg_fanin: collections.Counter[str] = collections.Counter()
    ca_reason_nodes: collections.Counter[str] = collections.Counter()
    ca_reason_fanin: collections.Counter[str] = collections.Counter()
    no_dyn_reason_nodes: collections.Counter[str] = collections.Counter()
    no_dyn_reason_fanin: collections.Counter[str] = collections.Counter()
    sw_reason_nodes: collections.Counter[str] = collections.Counter()
    sm_reason_nodes: collections.Counter[str] = collections.Counter()
    sa_reason_nodes: collections.Counter[str] = collections.Counter()
    ca_nodes = ca_fanin = sw_nodes = sw_fanin = call_nodes = call_fanin = ind_nodes = ind_fanin = 0
    nd_nodes = nd_fanin = 0
    sm_nodes = sm_fanin = sa_nodes = sa_fanin = ui_nodes = ui_fanin = 0

    for n_rva in all_ref_nodes:
        nc = node_census.get(n_rva)
        if not nc:
            continue
        fi = node_fanin[n_rva]
        if nc.get("unknown_import"):
            ui_nodes += 1
            ui_fanin += fi
            continue
        for m in nc["non_seg_mnems"]:
            mnem_unique_nodes[m] += 1
            mnem_fanin[m] += fi
        for sl in nc["seg_labels"]:
            seg_unique_nodes[sl] += 1
            seg_fanin[sl] += fi
        if nc["code_addr_reasons"]:
            ca_nodes += 1
            ca_fanin += fi
            for rt in nc["code_addr_reasons"]:
                ca_reason_nodes[rt] += 1
                ca_reason_fanin[rt] += fi
        if nc["no_dyn_reasons"]:
            nd_nodes += 1
            nd_fanin += fi
            for rt in nc["no_dyn_reasons"]:
                no_dyn_reason_nodes[rt] += 1
                no_dyn_reason_fanin[rt] += fi
        if nc["has_unproven_switch"]:
            sw_nodes += 1
            sw_fanin += fi
            for rt in nc["switch_reasons"]:
                sw_reason_nodes[rt] += 1
        if nc["has_unproven_call"]:
            call_nodes += 1
            call_fanin += fi
        if nc["has_indirect_branch"]:
            ind_nodes += 1
            ind_fanin += fi
        if nc["stack_mismatch_reasons"]:
            sm_nodes += 1
            sm_fanin += fi
            for rt in nc["stack_mismatch_reasons"]:
                sm_reason_nodes[rt] += 1
        if nc["stack_abi_reasons"]:
            sa_nodes += 1
            sa_fanin += fi
            for rt in nc["stack_abi_reasons"]:
                sa_reason_nodes[rt] += 1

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

    top_mnems = [
        {
            "mnemonic": m,
            "category": _classify_non_seg_mnem(m),
            "unique_refused_nodes": mnem_unique_nodes[m],
            "blocked_root_fanin": mnem_fanin[m],
            "sole_blocker_roots": mnem_sole_roots[m],
        }
        for m, _ in mnem_fanin.most_common(20)
    ]

    return {
        "total_refused_roots": len(refused_root_bad),
        "total_unique_refused_nodes": len(all_ref_nodes),
        "single_blocker_code_only_roots": dict(single_code_roots.most_common()),
        "pair_blocker_codes_only_roots_top12": dict(pair_code_roots.most_common(12)),
        "segment_or_tls_unsupported_unique_nodes": dict(seg_unique_nodes.most_common()),
        "non_segment_unsupported_top20_by_fanin": top_mnems,
        "code_address_breakdown": {
            "unique_refused_nodes": ca_nodes,
            "blocked_root_fanin": ca_fanin,
            "sole_blocker_roots": single_code_roots["code_address"],
            "reasons_by_unique_nodes": dict(ca_reason_nodes.most_common()),
            "reasons_by_fanin": dict(ca_reason_fanin.most_common()),
        },
        "no_dynamic_call_breakdown": {
            "unique_refused_nodes": nd_nodes,
            "blocked_root_fanin": nd_fanin,
            "sole_blocker_roots": single_code_roots["no_dynamic_call"],
            "reasons_by_unique_nodes": dict(no_dyn_reason_nodes.most_common()),
            "reasons_by_fanin": dict(no_dyn_reason_fanin.most_common()),
        },
        "dynamic_control_flow_breakdown": {
            "unproven_switch_unique_nodes": sw_nodes,
            "unproven_switch_fanin": sw_fanin,
            "unproven_call_unique_nodes": call_nodes,
            "unproven_call_fanin": call_fanin,
            "indirect_branch_unique_nodes": ind_nodes,
            "indirect_branch_fanin": ind_fanin,
            "dynamic_sole_blocker_roots": single_code_roots["indirect_or_unproven_call_or_switch"],
            "unproven_switch_reasons_by_unique_nodes": dict(sw_reason_nodes.most_common()),
        },
        "stack_and_import_breakdown": {
            "stack_mismatch_unique_nodes": sm_nodes,
            "stack_mismatch_fanin": sm_fanin,
            "stack_mismatch_sole_blocker_roots": single_code_roots["stack_mismatch"],
            "stack_mismatch_reasons_by_unique_nodes": dict(sm_reason_nodes.most_common()),
            "stack_abi_unique_nodes": sa_nodes,
            "stack_abi_fanin": sa_fanin,
            "stack_abi_sole_blocker_roots": single_code_roots["stack_abi"],
            "stack_abi_reasons_by_unique_nodes": dict(sa_reason_nodes.most_common()),
            "unknown_import_unique_slots": ui_nodes,
            "unknown_import_fanin": ui_fanin,
            "unknown_import_sole_blocker_roots": single_code_roots["unknown_import"],
        },
    }


def _run_pass(
    *,
    be,
    exe_path: pathlib.Path,
    pass_label: str,
    kind: str,  # "unified_strict" or "registry_v2"
    dynamic_calls: bool,
    enable_tls: bool,
    enable_leaves: bool,
    allow_callbacks_deferred: bool,
    track_mnems: frozenset[str],
    compile_new_vs: Optional[Set[int]] = None,
    compile_budget_s: Optional[float] = None,
    collect_census: bool = False,
):
    t0 = time.monotonic()
    image = be.PEImage(exe_path)
    ro_cache = _build_ro_region_cache(be, image)
    mv = be.cb.mv
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    sample_ranges = [all_rfs[i] for i in _deterministic_sample(len(all_rfs), SAMPLE_COUNT)]
    rva_to_size = {a: b - a for a, b in sample_ranges}
    pdata_starts_set = {rf.begin for rf in image.runtime_functions}

    batch_stats = {
        "batches_compiled": 0,
        "batches_arm64_ok": 0,
        "batch_arch_mismatch": 0,
        "batch_foreign_defined_syms": 0,
        "batch_foreign_undef_syms": 0,
        "batch_allowed_ext_undef_syms": 0,
        "batch_foreign_syms": 0,
    }
    all_def_syms: Set[str] = set()

    base_an_cls = be._analyzer_class(
        enable_tls=enable_tls,
        enable_leaves=enable_leaves,
        allow_callbacks_deferred=allow_callbacks_deferred,
    )
    strict_fast_dp = _make_cached_dp(base_an_cls, image, ro_cache, mv, allow_mutable_reloc=False)
    dyn_fast_dp = _make_cached_dp(base_an_cls, image, ro_cache, mv, allow_mutable_reloc=dynamic_calls)

    if kind == "unified_strict":
        image._unified_fast_dp = strict_fast_dp
        cached_an_cls = type(f"Cached_{base_an_cls.__name__}", (base_an_cls,), {"_data_problem": strict_fast_dp})
        raw_prog_cls = be._program_class()
    else:
        image._rv2_fast_dp = strict_fast_dp
        cached_an_cls = type(
            f"CachedRV2_{base_an_cls.__name__}_d{int(dynamic_calls)}",
            (base_an_cls,),
            {"_data_problem": dyn_fast_dp},
        )
        raw_prog_cls = be.Program

    class _VerifiedProg(raw_prog_cls):
        def symbols(self, obj):
            p = pathlib.Path(obj)
            batch_stats["batches_compiled"] += 1
            if not _is_arm64_macho_object(p):
                batch_stats["batch_arch_mismatch"] += 1
                return set(), set()
            batch_stats["batches_arm64_ok"] += 1
            d, u = super().symbols(obj)
            prefix = f"x64m_{self.tag}_"
            fd = sum(1 for s in d if not s.startswith(prefix))
            fu = 0
            allowed_ext = 0
            for s in u:
                if s.startswith(prefix):
                    continue
                if s.startswith(_ALLOWED_EXT_UNDEF_PREFIXES):
                    allowed_ext += 1
                else:
                    fu += 1
            batch_stats["batch_foreign_defined_syms"] += fd
            batch_stats["batch_foreign_undef_syms"] += fu
            batch_stats["batch_allowed_ext_undef_syms"] += allowed_ext
            batch_stats["batch_foreign_syms"] += (fd + fu)
            all_def_syms.update(d)
            return d, u

    node_cache: Dict[int, tuple] = {}
    node_census: Dict[int, dict] = {}

    def _extract_node_census(fn, issues, is_unknown_import: bool = False) -> dict:
        if is_unknown_import:
            return {"unknown_import": True}
        non_seg_mnems: Set[str] = set()
        seg_labels: Set[str] = set()
        code_addr_reasons: Set[str] = set()
        no_dyn_reasons: Set[str] = set()
        switch_reasons: Set[str] = set()
        has_unproven_switch = has_unproven_call = has_indirect_branch = False
        stack_mismatch_reasons: Set[str] = set()
        stack_abi_reasons: Set[str] = set()
        insns = fn.insns if fn is not None else {}

        for iss in issues:
            c = iss.code
            if c == "unsupported":
                insn = insns.get(iss.rva)
                sl = _seg_tls_label(insn)
                if sl is not None:
                    seg_labels.add(sl)
                else:
                    non_seg_mnems.add(_mnem_tag_non_seg(insn))
            elif c == "code_address":
                code_addr_reasons.add(_bucket_code_addr_reason(iss.detail))
            elif c == "no_dynamic_call":
                no_dyn_reasons.add(_bucket_no_dyn_reason(iss.detail))
            elif c == "unproven_switch":
                has_unproven_switch = True
                switch_reasons.add(_bucket_switch_reason(iss.detail))
            elif c == "unproven_call":
                has_unproven_call = True
            elif c == "indirect_branch":
                has_indirect_branch = True
            elif c == "stack_mismatch":
                stack_mismatch_reasons.add(_bucket_stack_reason(c, iss.detail))
            elif c == "stack_abi":
                stack_abi_reasons.add(_bucket_stack_reason(c, iss.detail))

        return {
            "non_seg_mnems": frozenset(non_seg_mnems),
            "seg_labels": frozenset(seg_labels),
            "code_addr_reasons": frozenset(code_addr_reasons),
            "no_dyn_reasons": frozenset(no_dyn_reasons),
            "has_unproven_switch": has_unproven_switch,
            "has_unproven_call": has_unproven_call,
            "has_indirect_branch": has_indirect_branch,
            "switch_reasons": frozenset(switch_reasons),
            "stack_mismatch_reasons": frozenset(stack_mismatch_reasons),
            "stack_abi_reasons": frozenset(stack_abi_reasons),
        }

    with _install_ro_cache(be, image, ro_cache), _cache_gpr_writes(be), be._tls_mode(enable_tls, allow_callbacks_deferred):
        if kind == "unified_strict":
            prog = _VerifiedProg(
                image,
                enable_tls=enable_tls,
                enable_leaves=enable_leaves,
                allow_callbacks_deferred=allow_callbacks_deferred,
                max_args=WIDE_MAX_ARGS,
                optimize=True,
                rules=None,
                analyzer_class=cached_an_cls,
            )
        else:
            prog = _VerifiedProg(
                image,
                dynamic_calls=dynamic_calls,
                enable_tls=enable_tls,
                enable_leaves=enable_leaves,
                allow_callbacks_deferred=allow_callbacks_deferred,
                max_args=WIDE_MAX_ARGS,
                optimize=True,
                rules=None,
                analyzer_class=cached_an_cls,
            )

        imp_tbl = prog.imports

        def _possible(t: int) -> bool:
            s = image.section_at(t)
            if s is None or not s.is_code:
                return False
            rf = image.runtime_function(t)
            return True if rf is None else (rf.begin == t)

        def _fn_info(fn):
            raw_targets = tuple(fn.targets)
            uses_reg = dynamic_calls and (REGISTRY in raw_targets)
            targets = tuple(t for t in raw_targets if not (dynamic_calls and t == REGISTRY))
            imposs = any(t not in imp_tbl and not _possible(t) for t in targets)
            mnem_hits = tuple(sorted({i.mnemonic for i in fn.insns.values() if i.mnemonic in track_mnems})) if track_mnems else ()
            dyn_calls = sum(1 for p in getattr(fn, "pointer_calls", {}).values() if getattr(p, "kind", "") == "dynamic")
            dyn_jumps = sum(1 for p in getattr(fn, "pointer_tails", {}).values() if getattr(p, "kind", "") == "dynamic")
            return ("unit", targets, ("impossible_target",) if imposs else (), mnem_hits, uses_reg, dyn_calls, dyn_jumps)

        def _analyze_node(rva: int):
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                if imp_tbl[rva].supported:
                    info = ("import_ok", (), (), (), False, 0, 0)
                else:
                    info = ("refused", (), ("unknown_import",), (), False, 0, 0)
                    if collect_census:
                        node_census[rva] = _extract_node_census(None, (), is_unknown_import=True)
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = ("impossible", (), ("impossible_target",), (), False, 0, 0)
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
                return ("over_cap", (), ("total_node_cap_exceeded",), (), False, 0, 0)
            fn = prog._an.function(rva)
            if fn.issues:
                if collect_census:
                    node_census[rva] = _extract_node_census(fn, fn.issues)
                info = ("refused", (), _dedup_codes(fn.issues), (), False, 0, 0)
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
                return ("refused", (), _dedup_codes(rep.issues), (), False, 0, 0)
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

        self_ok: Set[int] = set()
        self_ok_dispatching: Set[int] = set()
        complete: Set[int] = set()
        complete_dispatching: Set[int] = set()
        complete_root_nodes: Dict[int, Set[int]] = {}
        complete_mnem_hits: Dict[int, Set[str]] = {}
        refused_root_bad: Dict[int, Dict[int, Tuple[str, ...]]] = {}
        over_cap_roots = 0
        self_dyn_call_sites = 0
        self_dyn_jump_sites = 0

        for idx_s, (a, b) in enumerate(sample_ranges, 1):
            if idx_s % 1000 == 0:
                print(
                    f"  [{pass_label}] {idx_s}/{len(sample_ranges)} self={len(self_ok)} "
                    f"complete={len(complete)} elapsed={round(time.monotonic() - t0, 1)}s",
                    flush=True,
                )
            ri = _analyze_root(a, b)
            if ri[0] != "unit":
                if collect_census:
                    refused_root_bad[a] = {a: ri[2]}
                continue
            self_ok.add(a)
            if ri[4]:
                self_ok_dispatching.add(a)
                self_dyn_call_sites += ri[5]
                self_dyn_jump_sites += ri[6]

            vc = {a}
            vi = set()
            bad = {}
            ninfos = {a: ri}
            on_stack = {a}
            saw_imp_bad = bool(ri[2])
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
                    if ti[2]:
                        saw_imp_bad = True
                    stack.append((tgt, 0))
                    on_stack.add(tgt)
                else:
                    bad[tgt] = ti
                    if ti[0] == "impossible":
                        saw_imp_bad = True
            if over_lim:
                over_cap_roots += 1
                continue
            if not bad and not saw_imp_bad:
                complete.add(a)
                if any(ninfos[n][4] for n in vc):
                    complete_dispatching.add(a)
                if compile_new_vs is not None:
                    complete_root_nodes[a] = vc | vi
                    mset: Set[str] = set()
                    for n_rva in vc:
                        mset.update(ninfos[n_rva][3])
                    complete_mnem_hits[a] = mset
            elif collect_census:
                refused_root_bad[a] = {tgt: ti[2] for tgt, ti in bad.items()}

        walk_s = round(time.monotonic() - t0, 3)
        census_report = _build_anonymous_census(refused_root_bad, node_census, rva_to_size) if collect_census else None

        compile_summary: Dict[str, object] = {"status": "skipped"}
        if compile_new_vs is not None:
            t_c = time.monotonic()
            all_gained = sorted(complete - compile_new_vs)
            budget_truncated = False
            gained_roots = all_gained
            if compile_budget_s is not None and len(all_gained) > 200:
                # Start with a deterministic stride sample if very large so compilation always finishes cleanly within budget.
                idxs = _deterministic_sample(len(all_gained), 200)
                gained_roots = [all_gained[i] for i in idxs]
                budget_truncated = True

            new_nodes = sorted(set().union(*(complete_root_nodes[r] for r in gained_roots))) if gained_roots else []
            new_leaf_nodes = sum(1 for r in new_nodes if r not in pdata_starts_set and r not in imp_tbl)
            emit_fail: Set[int] = set()
            comp_fail: Set[int] = set()
            units_ready = []
            expected_defs: Set[str] = set()
            for rva in new_nodes:
                if compile_budget_s is not None and (time.monotonic() - t_c) > compile_budget_s * 0.4:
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

            compiled_nodes_ok: Set[int] = set()
            if units_ready:
                with tempfile.TemporaryDirectory(prefix="x64rv2_") as td:
                    folder = pathlib.Path(td)
                    prog._write_header(folder)
                    prog._clang(["-x", "c-header", prog.header_name, "-o", "guest.pch"], folder)
                    seq = iter(range(1 << 30))

                    def _cbatch(chunk):
                        nm = f"cb{next(seq)}"
                        cp, op = folder / f"{nm}.c", folder / f"{nm}.o"
                        cp.write_text(prog._source(chunk), encoding="utf-8")
                        proc = subprocess.run(
                            ["clang", *prog.CFLAGS, "-include-pch", "guest.pch", "-c", cp.name, "-o", op.name],
                            cwd=folder, capture_output=True, text=True,
                        )
                        bad_map = {}
                        if proc.returncode == 0 and op.exists():
                            defined, _ = prog.symbols(op)
                            bad_map = {u.rva: "missing_sym" for u in chunk if u.symbol not in defined}
                        cp.unlink(missing_ok=True)
                        op.unlink(missing_ok=True)
                        if proc.returncode == 0 and not bad_map:
                            for u in chunk:
                                compiled_nodes_ok.add(u.rva)
                            return {}
                        if len(chunk) == 1:
                            return {chunk[0].rva: bad_map.get(chunk[0].rva, "compile_err")}
                        h = len(chunk) // 2
                        return {**_cbatch(chunk[:h]), **_cbatch(chunk[h:])}

                    for i in range(0, len(units_ready), BATCH_SIZE):
                        if compile_budget_s is not None and (time.monotonic() - t_c) > compile_budget_s:
                            budget_truncated = True
                            break
                        for rva in _cbatch(units_ready[i:i + BATCH_SIZE]):
                            comp_fail.add(rva)

            bad_all = emit_fail | comp_fail
            verified_roots = 0
            failed_roots = 0
            unattempted_roots = 0
            for r in gained_roots:
                rn = complete_root_nodes[r]
                if rn & bad_all:
                    failed_roots += 1
                elif rn <= compiled_nodes_ok:
                    verified_roots += 1
                else:
                    unattempted_roots += 1

            mnem_gained: collections.Counter[str] = collections.Counter()
            for r in all_gained:
                for m in complete_mnem_hits.get(r, ()):
                    mnem_gained[m] += 1

            compile_summary = {
                "status": "completed_subsample" if budget_truncated else "completed_all",
                "total_gained_roots": len(all_gained),
                "gained_roots_attempted": len(gained_roots),
                "gained_unique_units_attempted": len(units_ready),
                "gained_non_pdata_leaf_units_in_selection": new_leaf_nodes,
                "emit_failed_units": len(emit_fail),
                "compile_failed_units": len(comp_fail),
                "gained_verified_compiled_roots": verified_roots,
                "gained_compile_failed_roots": failed_roots,
                "gained_unattempted_roots": unattempted_roots,
                "budget_truncated": budget_truncated,
                "missing_expected_defined_symbols": len(expected_defs - all_def_syms),
                "new_mnemonics_in_gained_roots": dict(mnem_gained.most_common()),
                "batch_stats": batch_stats,
                "compile_seconds": round(time.monotonic() - t_c, 3),
            }
            units_ready.clear()

    for attr in ("_unified_fast_dp", "_rv2_fast_dp"):
        if hasattr(image, attr):
            delattr(image, attr)
    node_cache.clear()
    node_census.clear()
    del image, ro_cache, prog
    gc.collect()
    return {
        "rva_to_size": rva_to_size,
        "self_ok": self_ok,
        "self_ok_dispatching": self_ok_dispatching,
        "self_dyn_call_sites": self_dyn_call_sites,
        "self_dyn_jump_sites": self_dyn_jump_sites,
        "complete": complete,
        "complete_dispatching": complete_dispatching,
        "over_cap_roots": over_cap_roots,
        "compile_summary": compile_summary,
        "census": census_report,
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
    print("Verified pinned PE target; starting registry-v2 coverage walks (nice -n 15, 1 worker)...", flush=True)

    us = _load_private_module(UNIFIED_STRICT_PATH, "_mrv2_us")
    us.set_pause(True)
    rv2 = _load_private_module(REGISTRY_V2_PATH, "_mrv2_rv2")
    rv2.set_pause(True)

    tls_info = rv2.get_tls_info(exe_path)
    tls_summary = {
        "has_tls_directory": tls_info is not None,
        "tls_raw_size_bytes": tls_info.raw_size if tls_info else 0,
        "tls_zero_fill_bytes": tls_info.zero_fill if tls_info else 0,
        "tls_total_size_bytes": tls_info.total_size if tls_info else 0,
        "tls_callback_count": len(tls_info.callbacks) if tls_info else 0,
    }

    # Reference 1b (unified_strict strict non-TLS: must match 870)
    t1b = _run_pass(
        be=us, exe_path=exe_path, pass_label="ref_tier1b_870",
        kind="unified_strict", dynamic_calls=False, enable_tls=False, enable_leaves=True,
        allow_callbacks_deferred=False, track_mnems=frozenset(),
    )
    print(f"PASS ref_tier1b: self={len(t1b['self_ok'])} complete={len(t1b['complete'])} walk={t1b['walk_s']}s", flush=True)

    # STRICT Tier 1c (registry_v2: dynamic_calls=False, enable_tls=False, isa-extended + leaves + win32-imports)
    t1c = _run_pass(
        be=rv2, exe_path=exe_path, pass_label="strict_tier1c",
        kind="registry_v2", dynamic_calls=False, enable_tls=False, enable_leaves=True,
        allow_callbacks_deferred=False, track_mnems=rv2.EXTENDED_MNEMONICS,
        compile_new_vs=t1b["complete"], collect_census=True,
    )
    print(
        f"PASS strict_tier1c: self={len(t1c['self_ok'])} complete={len(t1c['complete'])} "
        f"(+{len(t1c['complete'] - t1b['complete'])}/-{len(t1b['complete'] - t1c['complete'])} vs 870) "
        f"walk={t1c['walk_s']}s",
        flush=True,
    )

    # Reference 2 (unified_strict deferred-TLS: must match 879)
    t2 = _run_pass(
        be=us, exe_path=exe_path, pass_label="ref_tier2_879",
        kind="unified_strict", dynamic_calls=False, enable_tls=True, enable_leaves=True,
        allow_callbacks_deferred=True, track_mnems=frozenset(),
    )
    print(f"PASS ref_tier2: self={len(t2['self_ok'])} complete={len(t2['complete'])} walk={t2['walk_s']}s", flush=True)

    # SEPARATE ANALYSIS-ONLY DEFERRED-TLS Tier 2b (registry_v2: dynamic_calls=False, enable_tls=True, deferred)
    t2b = _run_pass(
        be=rv2, exe_path=exe_path, pass_label="deferred_tls_tier2b",
        kind="registry_v2", dynamic_calls=False, enable_tls=True, enable_leaves=True,
        allow_callbacks_deferred=True, track_mnems=rv2.EXTENDED_MNEMONICS,
        compile_new_vs=t2["complete"], collect_census=True,
    )
    print(
        f"PASS deferred_tls_tier2b: self={len(t2b['self_ok'])} complete={len(t2b['complete'])} "
        f"(+{len(t2b['complete'] - t2['complete'])}/-{len(t2['complete'] - t2b['complete'])} vs 879) "
        f"walk={t2b['walk_s']}s",
        flush=True,
    )

    # SEPARATE CONDITIONAL DYNAMIC-DISPATCH (3a: dynamic_calls=True, enable_tls=False)
    c_notls = _run_pass(
        be=rv2, exe_path=exe_path, pass_label="cond_dyn_notls",
        kind="registry_v2", dynamic_calls=True, enable_tls=False, enable_leaves=True,
        allow_callbacks_deferred=False, track_mnems=rv2.EXTENDED_MNEMONICS,
        compile_new_vs=t1c["complete"], compile_budget_s=CONDITIONAL_COMPILE_BUDGET_S,
        collect_census=True,
    )
    print(
        f"PASS cond_dyn_notls: self={len(c_notls['self_ok'])} (disp={len(c_notls['self_ok_dispatching'])}) "
        f"complete_graph={len(c_notls['complete'])} (disp={len(c_notls['complete_dispatching'])}) "
        f"walk={c_notls['walk_s']}s",
        flush=True,
    )

    # SEPARATE CONDITIONAL DYNAMIC-DISPATCH + DEFERRED-TLS (3b: dynamic_calls=True, enable_tls=True, deferred)
    c_tls = _run_pass(
        be=rv2, exe_path=exe_path, pass_label="cond_dyn_tls_def",
        kind="registry_v2", dynamic_calls=True, enable_tls=True, enable_leaves=True,
        allow_callbacks_deferred=True, track_mnems=rv2.EXTENDED_MNEMONICS,
        compile_new_vs=t2b["complete"], compile_budget_s=CONDITIONAL_COMPILE_BUDGET_S,
        collect_census=True,
    )
    print(
        f"PASS cond_dyn_tls_def: self={len(c_tls['self_ok'])} (disp={len(c_tls['self_ok_dispatching'])}) "
        f"complete_graph={len(c_tls['complete'])} (disp={len(c_tls['complete_dispatching'])}) "
        f"walk={c_tls['walk_s']}s",
        flush=True,
    )

    sz = t1b["rva_to_size"]
    total_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "registry_v2_strict_deferred_and_conditional_coverage",
        "metric_separation_warning": (
            "Three STRICTLY SEPARATE metrics — NEVER sum across categories: "
            "(1) Strict Tier 1c (dynamic_calls=False, enable_tls=False, linkable), "
            "(2) Analysis-Only Deferred-TLS Tier 2b (dynamic_calls=False, enable_tls=True, allow_callbacks_deferred=True, non-linkable), "
            "(3) Conditional Dynamic-Dispatch (dynamic_calls=True, NEVER_SUM_WITH_STRICT, no registry formed/linked)."
        ),
        "target_identity": {"basename": exe_path.name, "sha256": actual_sha},
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "sampled_ranges": SAMPLE_COUNT,
            "sampled_bytes": sum(sz.values()),
        },
        "target_tls_directory_summary": tls_summary,
        "strict_tier1c_non_tls": {
            "dynamic_calls": False,
            "enable_tls": False,
            "deferred_callbacks": 0,
            "linkable_strict_semantics": True,
            "ref_tier1b_complete": len(t1b["complete"]),
            "matches_870": (len(t1b["complete"]) == 870),
            "tier1c_self_compatible_ranges": len(t1c["self_ok"]),
            "tier1c_self_compatible_bytes": sum(sz[r] for r in t1c["self_ok"]),
            "tier1c_complete_static_ranges": len(t1c["complete"]),
            "tier1c_complete_static_bytes": sum(sz[r] for r in t1c["complete"]),
            "tier1c_complete_static_pct_of_sample": _pct(len(t1c["complete"]), SAMPLE_COUNT),
            "delta_vs_baseline_843": len(t1c["complete"]) - 843,
            "self_diff_vs_tier1b_870": _diff(t1b["self_ok"], t1c["self_ok"], sz),
            "complete_diff_vs_tier1b_870": _diff(t1b["complete"], t1c["complete"], sz),
            "gained_compile_verification_vs_870": t1c["compile_summary"],
            "remaining_blocker_census": t1c["census"],
        },
        "deferred_tls_tier2b_analysis_only": {
            "dynamic_calls": False,
            "enable_tls": True,
            "allow_callbacks_deferred": True,
            "analysis_only": True,
            "linkable": False,
            "deferred_callback_count": tls_summary["tls_callback_count"],
            "ref_tier2_complete": len(t2["complete"]),
            "matches_879": (len(t2["complete"]) == 879),
            "tier2b_self_compatible_ranges": len(t2b["self_ok"]),
            "tier2b_self_compatible_bytes": sum(sz[r] for r in t2b["self_ok"]),
            "tier2b_complete_static_ranges_analysis_only": len(t2b["complete"]),
            "tier2b_complete_static_bytes_analysis_only": sum(sz[r] for r in t2b["complete"]),
            "tier2b_complete_static_pct_of_sample_analysis_only": _pct(len(t2b["complete"]), SAMPLE_COUNT),
            "self_diff_vs_tier2_879": _diff(t2["self_ok"], t2b["self_ok"], sz),
            "complete_diff_vs_tier2_879": _diff(t2["complete"], t2b["complete"], sz),
            "gained_compile_verification_vs_879": t2b["compile_summary"],
            "remaining_blocker_census": t2b["census"],
        },
        "conditional_dynamic_dispatch_NEVER_SUM_WITH_STRICT": {
            "conditional_dynamic_calls": True,
            "registry_formed": False,
            "linkable": False,
            "note": (
                "Single-unit and dependency-graph analysis with dynamic_calls=True (registry dispatch treated "
                "as settled conditional target). Forms NO registry and makes NO linking or execution claims."
            ),
            "non_tls_dynamic": {
                "enable_tls": False,
                "self_compatible_ranges": len(c_notls["self_ok"]),
                "self_compatible_bytes": sum(sz[r] for r in c_notls["self_ok"]),
                "self_compatible_pct_of_sample": _pct(len(c_notls["self_ok"]), SAMPLE_COUNT),
                "self_dispatching_units": len(c_notls["self_ok_dispatching"]),
                "self_dynamic_call_sites": c_notls["self_dyn_call_sites"],
                "self_dynamic_jump_sites": c_notls["self_dyn_jump_sites"],
                "complete_conditional_graph_ranges": len(c_notls["complete"]),
                "complete_conditional_graph_bytes": sum(sz[r] for r in c_notls["complete"]),
                "complete_conditional_graph_pct_of_sample": _pct(len(c_notls["complete"]), SAMPLE_COUNT),
                "complete_dispatching_roots": len(c_notls["complete_dispatching"]),
                "over_cap_roots": c_notls["over_cap_roots"],
                "diff_vs_strict_tier1c": _diff(t1c["complete"], c_notls["complete"], sz),
                "gained_compile_verification_vs_tier1c": c_notls["compile_summary"],
                "remaining_blocker_census": c_notls["census"],
            },
            "deferred_tls_dynamic_analysis_only": {
                "enable_tls": True,
                "allow_callbacks_deferred": True,
                "analysis_only": True,
                "self_compatible_ranges": len(c_tls["self_ok"]),
                "self_compatible_bytes": sum(sz[r] for r in c_tls["self_ok"]),
                "self_compatible_pct_of_sample": _pct(len(c_tls["self_ok"]), SAMPLE_COUNT),
                "self_dispatching_units": len(c_tls["self_ok_dispatching"]),
                "self_dynamic_call_sites": c_tls["self_dyn_call_sites"],
                "self_dynamic_jump_sites": c_tls["self_dyn_jump_sites"],
                "complete_conditional_graph_ranges": len(c_tls["complete"]),
                "complete_conditional_graph_bytes": sum(sz[r] for r in c_tls["complete"]),
                "complete_conditional_graph_pct_of_sample": _pct(len(c_tls["complete"]), SAMPLE_COUNT),
                "complete_dispatching_roots": len(c_tls["complete_dispatching"]),
                "over_cap_roots": c_tls["over_cap_roots"],
                "diff_vs_deferred_tier2b": _diff(t2b["complete"], c_tls["complete"], sz),
                "gained_compile_verification_vs_tier2b": c_tls["compile_summary"],
                "remaining_blocker_census": c_tls["census"],
            },
        },
        "execution_metadata": {
            "ref_tier1b_walk_seconds": t1b["walk_s"],
            "strict_tier1c_walk_seconds": t1c["walk_s"],
            "ref_tier2_walk_seconds": t2["walk_s"],
            "deferred_tls_tier2b_walk_seconds": t2b["walk_s"],
            "cond_dyn_notls_walk_seconds": c_notls["walk_s"],
            "cond_dyn_tls_def_walk_seconds": c_tls["walk_s"],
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
        raise RuntimeError(f"hygiene check FAILED: {hyg}")

    out = HERE / "aggregate_report_registry_v2_coverage.json"
    out.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out}; strict_1c={len(t1c['complete'])}, "
        f"deferred_2b={len(t2b['complete'])}, "
        f"cond_notls={len(c_notls['complete'])}, "
        f"cond_tls_def={len(c_tls['complete'])}, "
        f"elapsed={total_s}s, rss={rss_mib} MiB, hygiene={hyg['passed']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
