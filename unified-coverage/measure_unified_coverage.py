#!/usr/bin/env python3
"""Read-only 5,000-range coverage measurement for unified_strict.py:
  - Baseline: wide-entry 32 + address-values v1.1 (must match 843)
  - Tier 1 (100% STRICT, zero deferred callbacks — enable_tls=False):
      (1a) win32-imports + isa-coverage(pause=True) alone
      (1b) win32-imports + isa-coverage(pause=True) + leaf-entries (FULL STRICT NON-TLS STACK)
      + fresh temporary clang -arch arm64 -c MH_OBJECT + nm -g verification of ALL newly gained roots vs 843
  - Tier 2 (EXPLICITLY SEPARATE ANALYSIS-ONLY METRIC — enable_tls=True, allow_callbacks_deferred=True;
            non-linkable until the 2 PE TLS callbacks are resolved; NEVER summed with Tier 1):
      win32-imports + isa-coverage(pause=True) + leaf-entries + tls-runtime(deferred)
      + fresh temporary clang -arch arm64 -c MH_OBJECT + nm -g verification of ALL newly gained roots vs Tier 1b

Runs strictly inside static-recomp/unified-coverage/ (`nice -n 15`, 1 worker, zero sibling changes,
zero linking/execution of target code, zero persistent caches).
STRICT HYGIENE: Output JSON contains ONLY anonymous aggregate counts, mnemonic names, and coarse
blocker categories — ZERO hex tokens/addresses/RVAs, ZERO local paths, ZERO DLL or symbol names,
ZERO image base, ZERO code bytes or diagnostics from the target PE.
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
ADDRESS_VALUES_PATH = RECOMP_DIR / "address-values" / "address_values.py"
WIDE_ENTRY_PATH = RECOMP_DIR / "wide-entry" / "wide_entry.py"
UNIFIED_STRICT_PATH = HERE / "unified_strict.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
SAMPLE_COUNT = 5000
WIDE_MAX_ARGS = 32
BATCH_SIZE = 64
MAX_GRAPH_NODES = 4096
MAX_TOTAL_UNIQUE_NODES = 120000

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


def _make_cached_dp(base_cls, image, cache, mv):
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
    seg_sole_roots: collections.Counter[str] = collections.Counter()
    ca_reason_nodes: collections.Counter[str] = collections.Counter()
    ca_reason_fanin: collections.Counter[str] = collections.Counter()
    sw_reason_nodes: collections.Counter[str] = collections.Counter()
    sm_reason_nodes: collections.Counter[str] = collections.Counter()
    sa_reason_nodes: collections.Counter[str] = collections.Counter()
    ca_nodes = ca_fanin = sw_nodes = sw_fanin = call_nodes = call_fanin = ind_nodes = ind_fanin = 0
    sm_nodes = sm_fanin = sa_nodes = sa_fanin = ui_nodes = ui_fanin = 0
    tls_5_only_roots = tls_5_only_bytes = 0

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
            if len(s_u) == 1 and not m_u:
                seg_sole_roots[next(iter(s_u))] += 1

        if uc in ({"absolute_address", "unsupported"}, {"unsupported"}):
            all_5 = True
            labels: Set[str] = set()
            for n_rva in bmap:
                nc = node_census.get(n_rva)
                if not nc or nc.get("unknown_import") or not (nc["all_unsup_are_tls_5"] and nc["all_abs_are_same_gs"]):
                    all_5 = False
                    break
                labels.update(nc["seg_labels"])
            if all_5 and labels:
                tls_5_only_roots += 1
                tls_5_only_bytes += rva_to_size[r]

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
        "tls_teb_5_only_blocked_roots": tls_5_only_roots,
        "tls_teb_5_only_blocked_bytes": tls_5_only_bytes,
        "segment_or_tls_unsupported_unique_nodes": dict(seg_unique_nodes.most_common()),
        "segment_or_tls_unsupported_sole_roots": dict(seg_sole_roots.most_common()),
        "non_segment_unsupported_top20_by_fanin": top_mnems,
        "code_address_breakdown": {
            "unique_refused_nodes": ca_nodes,
            "blocked_root_fanin": ca_fanin,
            "sole_blocker_roots": single_code_roots["code_address"],
            "reasons_by_unique_nodes": dict(ca_reason_nodes.most_common()),
            "reasons_by_fanin": dict(ca_reason_fanin.most_common()),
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
    prog_factory,
    be,
    exe_path: pathlib.Path,
    pass_label: str,
    track_mnems: frozenset[str],
    wide_limit: int,
    std_limit: int,
    is_unified: bool,
    enable_tls: bool = False,
    enable_leaves: bool = False,
    allow_callbacks_deferred: bool = False,
    compile_new_vs: Optional[Set[int]] = None,
    collect_census: bool = False,
    base_imp_supported: Optional[Set[int]] = None,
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

    if is_unified:
        base_an_cls = be._analyzer_class(
            enable_tls=enable_tls,
            enable_leaves=enable_leaves,
            allow_callbacks_deferred=allow_callbacks_deferred,
        )
        fast_dp = _make_cached_dp(base_an_cls, image, ro_cache, mv)
        image._unified_fast_dp = fast_dp
        cached_an_cls = type(f"Cached_{base_an_cls.__name__}", (base_an_cls,), {"_data_problem": fast_dp})
        raw_prog_cls = be._program_class()
    else:
        base_an_cls = be.cb.CombinedAnalyzer
        fast_dp = _make_cached_dp(base_an_cls, image, ro_cache, mv)
        cached_an_cls = type("Cached_AV", (base_an_cls,), {"_data_problem": fast_dp})
        raw_prog_cls = prog_factory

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
        unsup_rvas: Set[int] = set()
        seg_rvas: Set[int] = set()
        abs_rvas: Set[int] = set()
        code_addr_reasons: Set[str] = set()
        switch_reasons: Set[str] = set()
        has_unproven_switch = has_unproven_call = has_indirect_branch = False
        stack_mismatch_reasons: Set[str] = set()
        stack_abi_reasons: Set[str] = set()
        insns = fn.insns if fn is not None else {}

        for iss in issues:
            c = iss.code
            if c == "unsupported":
                unsup_rvas.add(iss.rva)
                insn = insns.get(iss.rva)
                sl = _seg_tls_label(insn)
                if sl is not None:
                    seg_labels.add(sl)
                    seg_rvas.add(iss.rva)
                else:
                    non_seg_mnems.add(_mnem_tag_non_seg(insn))
            elif c == "absolute_address":
                abs_rvas.add(iss.rva)
            elif c == "code_address":
                code_addr_reasons.add(_bucket_code_addr_reason(iss.detail))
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

        all_unsup_are_tls_5 = bool(unsup_rvas) and unsup_rvas == seg_rvas and bool(seg_labels) and seg_labels <= _TLS_5_LABELS
        all_abs_are_same_gs = (not abs_rvas) or (abs_rvas <= seg_rvas)
        return {
            "non_seg_mnems": frozenset(non_seg_mnems),
            "seg_labels": frozenset(seg_labels),
            "all_unsup_are_tls_5": all_unsup_are_tls_5,
            "all_abs_are_same_gs": all_abs_are_same_gs,
            "code_addr_reasons": frozenset(code_addr_reasons),
            "has_unproven_switch": has_unproven_switch,
            "has_unproven_call": has_unproven_call,
            "has_indirect_branch": has_indirect_branch,
            "switch_reasons": frozenset(switch_reasons),
            "stack_mismatch_reasons": frozenset(stack_mismatch_reasons),
            "stack_abi_reasons": frozenset(stack_abi_reasons),
        }

    ctx_mgr = be._tls_mode(enable_tls, allow_callbacks_deferred) if is_unified else contextlib.nullcontext()
    with _install_ro_cache(be, image, ro_cache), _cache_gpr_writes(be), ctx_mgr:
        if is_unified:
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
                max_args=WIDE_MAX_ARGS,
                backend=be,
                optimize=True,
                rules=None,
                analyzer_class=cached_an_cls,
            )

        imp_tbl = prog.imports
        supported_imp_slots = {rva for rva, imp in imp_tbl.items() if imp.supported}

        def _possible(t: int) -> bool:
            s = image.section_at(t)
            if s is None or not s.is_code:
                return False
            rf = image.runtime_function(t)
            if rf is None:
                if enable_leaves and is_unified:
                    return True  # verified leaf entries have no .pdata; strict proof already checked by _Entries
                return True
            return rf.begin == t

        def _fn_info(fn):
            targets = tuple(fn.targets)
            tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
            tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
            imposs = any(t not in imp_tbl and not _possible(t) for t in targets)
            mnem_hits = tuple(sorted({i.mnemonic for i in fn.insns.values() if i.mnemonic in track_mnems})) if track_mnems else ()
            uses_gs = any((i.mnemonic == "mov" and _seg_tls_label(i) in _TLS_5_LABELS) for i in fn.insns.values()) if enable_tls else False
            return ("unit", targets, tails, int(fn.reach), ("impossible_target",) if imposs else (), mnem_hits, uses_gs)

        def _analyze_node(rva: int):
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                if imp_tbl[rva].supported:
                    info = ("import_ok", (), (), 0, (), (), False)
                else:
                    info = ("refused", (), (), 0, ("unknown_import",), (), False)
                    if collect_census:
                        node_census[rva] = _extract_node_census(None, (), is_unknown_import=True)
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = ("impossible", (), (), 0, ("impossible_target",), (), False)
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
                return ("over_cap", (), (), 0, ("total_node_cap_exceeded",), (), False)
            fn = prog._an.function(rva)
            if fn.issues:
                if collect_census:
                    node_census[rva] = _extract_node_census(fn, fn.issues)
                info = ("refused", (), (), 0, _dedup_codes(fn.issues), (), False)
            else:
                info = _fn_info(fn)
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            prog._an.functions.pop(rva, None)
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
                return ("refused", (), (), 0, _dedup_codes(rep.issues), (), False)
            if a in prog._an.functions and a not in node_cache:
                fn = prog._an.functions[a]
                if not fn.issues:
                    info = _fn_info(fn)
                    fn.insns.clear()
                    fn.stmts.clear()
                    fn.states.clear()
                    prog._an.functions.pop(a, None)
                    node_cache[a] = info
                    return info
            prog._an.functions.pop(a, None)
            return _analyze_node(a)

        self_ok: Set[int] = set()
        complete_static: Set[int] = set()
        complete_le8: Set[int] = set()
        complete_9_32: Set[int] = set()
        complete_gt32: Set[int] = set()
        complete_root_nodes: Dict[int, Set[int]] = {}
        complete_mnem_hits: Dict[int, Set[str]] = {}
        complete_uses_leaf: Set[int] = set()
        complete_uses_new_imp: Set[int] = set()
        complete_uses_gs: Set[int] = set()
        refused_root_bad: Dict[int, Dict[int, Tuple[str, ...]]] = {}

        new_imp_slots = (supported_imp_slots - base_imp_supported) if base_imp_supported is not None else set()

        for idx_s, (a, b) in enumerate(sample_ranges, 1):
            if idx_s % 1000 == 0:
                print(
                    f"  [{pass_label}] {idx_s}/{len(sample_ranges)} self={len(self_ok)} "
                    f"complete={len(complete_static)} elapsed={round(time.monotonic() - t0, 1)}s",
                    flush=True,
                )
            ri = _analyze_root(a, b)
            if ri[0] != "unit":
                if collect_census:
                    refused_root_bad[a] = {a: ri[4]}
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
                    uses_gs = False
                    for n_rva in vc:
                        mset.update(ninfos[n_rva][5])
                        if ninfos[n_rva][6]:
                            uses_gs = True
                    complete_mnem_hits[a] = mset
                    if any(n_rva not in pdata_starts_set for n_rva in vc):
                        complete_uses_leaf.add(a)
                    if vi & new_imp_slots:
                        complete_uses_new_imp.add(a)
                    if uses_gs:
                        complete_uses_gs.add(a)
            elif collect_census:
                refused_root_bad[a] = {tgt: ti[4] for tgt, ti in bad.items()}

        walk_s = round(time.monotonic() - t0, 3)

        census_report = _build_anonymous_census(refused_root_bad, node_census, rva_to_size) if collect_census else None

        compile_summary: Dict[str, object] = {"status": "skipped"}
        gained_comp_ok: Set[int] = set()
        gained_comp_fail: Set[int] = set()
        if compile_new_vs is not None:
            t_c = time.monotonic()
            gained_roots = sorted(complete_static - compile_new_vs)
            new_nodes = sorted(set().union(*(complete_root_nodes[r] for r in gained_roots))) if gained_roots else []
            new_leaf_nodes = sum(1 for r in new_nodes if r not in pdata_starts_set and r not in imp_tbl)
            new_win32_nodes = sum(1 for r in new_nodes if r in new_imp_slots)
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
                with tempfile.TemporaryDirectory(prefix="x64us_") as td:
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
                            return {}
                        if len(chunk) == 1:
                            return {chunk[0].rva: bad_map.get(chunk[0].rva, "compile_err")}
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
                "gained_non_pdata_leaf_units": new_leaf_nodes,
                "gained_new_win32_import_units": new_win32_nodes,
                "emit_failed_units": len(emit_fail),
                "compile_failed_units": len(comp_fail),
                "gained_verified_compiled_roots": len(gained_comp_ok),
                "gained_verified_compiled_bytes": sum(rva_to_size[r] for r in gained_comp_ok),
                "gained_compile_failed_roots": len(gained_comp_fail),
                "missing_expected_defined_symbols": len(expected_defs - all_def_syms),
                "gained_roots_touching_non_pdata_leaf": len(set(gained_roots) & complete_uses_leaf),
                "gained_roots_touching_new_win32_import": len(set(gained_roots) & complete_uses_new_imp),
                "gained_roots_touching_gs_tls_teb": len(set(gained_roots) & complete_uses_gs),
                "isa_extra_mnemonics_in_gained_roots": dict(mnem_gained_roots.most_common()),
                "batch_stats": batch_stats,
                "compile_seconds": round(time.monotonic() - t_c, 3),
            }
            units_ready.clear()

    if is_unified and hasattr(image, "_unified_fast_dp"):
        del image._unified_fast_dp
    node_cache.clear()
    node_census.clear()
    del image, ro_cache, prog
    gc.collect()
    return {
        "rva_to_size": rva_to_size,
        "self_ok": self_ok,
        "complete_static": complete_static,
        "complete_le8": complete_le8,
        "complete_9_32": complete_9_32,
        "complete_gt32": complete_gt32,
        "supported_imp_slots": supported_imp_slots,
        "total_imp_slots": len(imp_tbl),
        "compile_summary": compile_summary,
        "gained_comp_ok": gained_comp_ok,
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
    print("Verified pinned PE target; starting unified coverage walks (nice -n 15, 1 worker)...", flush=True)

    we = _load_private_module(WIDE_ENTRY_PATH, "_mu_we")
    wide_limit, _ = we.compute_layout(WIDE_MAX_ARGS)

    # Pass 0: Baseline 843 (wide-entry 32 + address-values v1.1)
    av = _load_private_module(ADDRESS_VALUES_PATH, "_mu_av")
    av_be = av if hasattr(av, "Unproven") else _UnprovenProxy(av, av.jump_tables.Unproven)
    std_limit = av.linked.ARG_LIMIT
    base = _run_pass(
        prog_factory=we.Program,
        be=av_be,
        exe_path=exe_path,
        pass_label="base_av",
        track_mnems=frozenset(),
        wide_limit=wide_limit,
        std_limit=std_limit,
        is_unified=False,
    )
    print(
        f"PASS base done: self={len(base['self_ok'])} complete={len(base['complete_static'])} "
        f"imports={len(base['supported_imp_slots'])}/{base['total_imp_slots']} walk={base['walk_s']}s",
        flush=True,
    )
    base_imp_supported = base["supported_imp_slots"]
    del av, av_be
    gc.collect()

    # Load unified_strict once (NO object_calls.Interpreter!).
    us = _load_private_module(UNIFIED_STRICT_PATH, "_mu_us")
    us.set_pause(True)
    # Record anonymous TLS metadata (counts only; ZERO RVAs/addresses/hex!).
    tls_info = us.get_tls_info(exe_path)
    tls_summary = {
        "has_tls_directory": tls_info is not None,
        "tls_raw_size_bytes": tls_info.raw_size if tls_info else 0,
        "tls_zero_fill_bytes": tls_info.zero_fill if tls_info else 0,
        "tls_total_size_bytes": tls_info.total_size if tls_info else 0,
        "tls_callback_count": len(tls_info.callbacks) if tls_info else 0,
    }

    # Tier 1a: win32-imports + isa-coverage(pause=True) alone (enable_tls=False, enable_leaves=False)
    t1a = _run_pass(
        prog_factory=None,
        be=us,
        exe_path=exe_path,
        pass_label="tier1a_wi_isa",
        track_mnems=us.NEW_MNEMONICS,
        wide_limit=wide_limit,
        std_limit=std_limit,
        is_unified=True,
        enable_tls=False,
        enable_leaves=False,
        allow_callbacks_deferred=False,
        compile_new_vs=None,
        collect_census=False,
        base_imp_supported=base_imp_supported,
    )
    print(
        f"PASS tier1a done: self={len(t1a['self_ok'])} complete={len(t1a['complete_static'])} "
        f"(+{len(t1a['complete_static'] - base['complete_static'])}/-{len(base['complete_static'] - t1a['complete_static'])} vs base, "
        f"imports={len(t1a['supported_imp_slots'])}/{t1a['total_imp_slots']}) walk={t1a['walk_s']}s",
        flush=True,
    )

    # Tier 1b: FULL STRICT NON-TLS STACK: win32-imports + isa-coverage(pause=True) + leaf-entries
    t1b = _run_pass(
        prog_factory=None,
        be=us,
        exe_path=exe_path,
        pass_label="tier1b_strict_full",
        track_mnems=us.NEW_MNEMONICS,
        wide_limit=wide_limit,
        std_limit=std_limit,
        is_unified=True,
        enable_tls=False,
        enable_leaves=True,
        allow_callbacks_deferred=False,
        compile_new_vs=base["complete_static"],
        collect_census=True,
        base_imp_supported=base_imp_supported,
    )
    print(
        f"PASS tier1b done: self={len(t1b['self_ok'])} complete={len(t1b['complete_static'])} "
        f"(+{len(t1b['complete_static'] - base['complete_static'])}/-{len(base['complete_static'] - t1b['complete_static'])} vs base, "
        f"compiled_ok={len(t1b['gained_comp_ok'])}, "
        f"compile_failed={t1b['compile_summary']['compile_failed_units']}) walk={t1b['walk_s']}s",
        flush=True,
    )

    # Tier 2 (SEPARATE ANALYSIS-ONLY METRIC — NEVER SUMMED WITH TIER 1):
    # win32-imports + isa-coverage(pause=True) + leaf-entries + tls-runtime(deferred)
    t2 = _run_pass(
        prog_factory=None,
        be=us,
        exe_path=exe_path,
        pass_label="tier2_tls_deferred",
        track_mnems=us.NEW_MNEMONICS,
        wide_limit=wide_limit,
        std_limit=std_limit,
        is_unified=True,
        enable_tls=True,
        enable_leaves=True,
        allow_callbacks_deferred=True,
        compile_new_vs=t1b["complete_static"],
        collect_census=True,
        base_imp_supported=base_imp_supported,
    )
    print(
        f"PASS tier2 done: self={len(t2['self_ok'])} complete={len(t2['complete_static'])} "
        f"(+{len(t2['complete_static'] - t1b['complete_static'])}/-{len(t1b['complete_static'] - t2['complete_static'])} vs tier1b, "
        f"compiled_ok={len(t2['gained_comp_ok'])}, "
        f"compile_failed={t2['compile_summary']['compile_failed_units']}) walk={t2['walk_s']}s",
        flush=True,
    )

    sz = base["rva_to_size"]
    total_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "unified_strict_coverage_tier1_and_tier2_analysis",
        "metric_separation_warning": (
            "Tier 1 (enable_tls=False, zero deferred callbacks) and Tier 2 (enable_tls=True, "
            "allow_callbacks_deferred=True, analysis-only, non-linkable until the 2 PE TLS callbacks "
            "are resolved) are STRICTLY SEPARATE metrics. NEVER sum them together."
        ),
        "target_identity": {"basename": exe_path.name, "sha256": actual_sha},
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "sampled_ranges": SAMPLE_COUNT,
            "sampled_bytes": sum(sz.values()),
        },
        "target_tls_directory_summary": tls_summary,
        "target_import_slot_summary": {
            "total_import_slots": base["total_imp_slots"],
            "base_supported_slots": len(base["supported_imp_slots"]),
            "win32_imports_supported_slots": len(t1b["supported_imp_slots"]),
            "newly_supported_slots": len(t1b["supported_imp_slots"] - base["supported_imp_slots"]),
        },
        "baseline_wide_addrval_843": {
            "self_compatible_ranges": len(base["self_ok"]),
            "self_compatible_bytes": sum(sz[r] for r in base["self_ok"]),
            "complete_static_ranges": len(base["complete_static"]),
            "complete_static_bytes": sum(sz[r] for r in base["complete_static"]),
            "complete_static_pct_of_sample": _pct(len(base["complete_static"]), SAMPLE_COUNT),
            "eligible_le_8_args": len(base["complete_le8"]),
            "eligible_9_to_32_args": len(base["complete_9_32"]),
            "gt_32_args": len(base["complete_gt32"]),
            "matches_843": (len(base["complete_static"]) == 843),
        },
        "tier1_strict_non_tls": {
            "deferred_callbacks": 0,
            "linkable_strict_semantics": True,
            "tier1a_win32_imports_plus_isa_pause": {
                "self_diff_vs_843": _diff(base["self_ok"], t1a["self_ok"], sz),
                "complete_static_diff_vs_843": _diff(base["complete_static"], t1a["complete_static"], sz),
                "delta_vs_isa_coverage_853": len(t1a["complete_static"]) - 853,
                "complete_static_pct_of_sample": _pct(len(t1a["complete_static"]), SAMPLE_COUNT),
                "eligible_le_8_args": len(t1a["complete_le8"]),
                "eligible_9_to_32_args": len(t1a["complete_9_32"]),
                "gt_32_args": len(t1a["complete_gt32"]),
            },
            "tier1b_full_strict_win32_isa_leaves": {
                "self_diff_vs_843": _diff(base["self_ok"], t1b["self_ok"], sz),
                "complete_static_diff_vs_843": _diff(base["complete_static"], t1b["complete_static"], sz),
                "complete_static_diff_vs_tier1a": _diff(t1a["complete_static"], t1b["complete_static"], sz),
                "delta_vs_isa_coverage_853": len(t1b["complete_static"]) - 853,
                "complete_static_pct_of_sample": _pct(len(t1b["complete_static"]), SAMPLE_COUNT),
                "eligible_le_8_args": len(t1b["complete_le8"]),
                "eligible_9_to_32_args": len(t1b["complete_9_32"]),
                "gt_32_args": len(t1b["complete_gt32"]),
                "gained_compile_verification_vs_843": t1b["compile_summary"],
            },
            "remaining_blocker_census_after_tier1": t1b["census"],
        },
        "tier2_analysis_only_tls_callbacks_deferred": {
            "analysis_only": True,
            "linkable": False,
            "deferred_callback_count": tls_summary["tls_callback_count"],
            "note": "SEPARATE analysis-only metric with allow_callbacks_deferred=True. Non-linkable until the 2 PE TLS callbacks are resolved.",
            "self_diff_vs_tier1b": _diff(t1b["self_ok"], t2["self_ok"], sz),
            "complete_static_diff_vs_tier1b": _diff(t1b["complete_static"], t2["complete_static"], sz),
            "complete_static_total_analysis_only": len(t2["complete_static"]),
            "complete_static_bytes_analysis_only": sum(sz[r] for r in t2["complete_static"]),
            "complete_static_pct_of_sample_analysis_only": _pct(len(t2["complete_static"]), SAMPLE_COUNT),
            "eligible_le_8_args": len(t2["complete_le8"]),
            "eligible_9_to_32_args": len(t2["complete_9_32"]),
            "gt_32_args": len(t2["complete_gt32"]),
            "gained_compile_verification_vs_tier1b": t2["compile_summary"],
            "remaining_blocker_census_after_tier2": t2["census"],
        },
        "execution_metadata": {
            "base_walk_seconds": base["walk_s"],
            "tier1a_walk_seconds": t1a["walk_s"],
            "tier1b_walk_seconds": t1b["walk_s"],
            "tier2_walk_seconds": t2["walk_s"],
            "total_elapsed_seconds": total_s,
            "max_rss_mib": rss_mib,
            "threads": 1,
            "object_calls_enabled": False,
        },
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check FAILED: {hyg}")

    out = HERE / "aggregate_report_unified_coverage.json"
    out.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out}; base={len(base['complete_static'])}, "
        f"tier1a={len(t1a['complete_static'])}, "
        f"tier1b={len(t1b['complete_static'])}, "
        f"tier2(analysis-only)={len(t2['complete_static'])}, "
        f"elapsed={total_s}s, rss={rss_mib} MiB, hygiene={hyg['passed']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
