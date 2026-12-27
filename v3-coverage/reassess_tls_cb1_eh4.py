#!/usr/bin/env python3
"""Focused read-only reassessment of the FIRST mandatory PE TLS callback with eh4-model.

Checks:
  1. Strict default (eh4_model=False): confirms default behavior is unchanged (refuses FH4).
  2. Opt-in eh4-model metadata parser (eh4_model=True, eh_model=True, trap_insns=True,
     enable_tls=True, allow_callbacks_deferred=False, dynamic_calls=False, allow_eh_no_unwind=False,
     noop_hints=False, rules=None):
       - Parses ONLY callback 1's FH4 metadata strictly (zero skipping or weakening).
       - Reports anonymous FuncInfoHeader bit flags and refusal category if rejected.
       - If metadata is accepted, runs bounded strict static analysis of callback 1 and its
         downstream closure (including cleanup/dtor funclets) WITHOUT code generation, linking,
         or execution.
  3. Explicitly distinguishes:
       - metadata acceptance vs direct function compatibility vs full closure compatibility
       - synthetic-only model validation (authentic_msvc_tested=False) vs validated runtime behavior

Preserves all previous reports untouched. Writes strictly anonymous counts and categories to
aggregate_report_v3_tls_cb1_eh4.json. Zero RVAs, addresses, names, bytes, code, objects, or raw
diagnostics retained.
"""

from __future__ import annotations

import collections
import gc
import importlib.util
import json
import pathlib
import resource
import sys
import time
from typing import Dict, List, Optional, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
EH4_MODEL_PATH = RECOMP_DIR / "eh4-model" / "eh4_model.py"
OUTPUT_PATH = HERE / "aggregate_report_v3_tls_cb1_eh4.json"

sys.path.insert(0, str(HERE))
import measure_v3_coverage as mv3  # noqa: E402

MAX_GRAPH_NODES = 2048
MAX_TOTAL_NODES = 10000
CALLBACK_REACH_LIMIT = 0x28


def _load_isolated(path: pathlib.Path, mod_name: str):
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


def _true_targets(fn) -> List[int]:
    for base in type(fn).__mro__[1:]:
        prop = base.__dict__.get("targets")
        if isinstance(prop, property) and prop.fget is not None:
            return list(prop.fget(fn))
    cb_edges = set(getattr(fn, "tls_callbacks", ()))
    return [t for t in fn.targets if t not in cb_edges]


def _bucket_eh4_reason(detail: str) -> str:
    d = (detail or "").lower()
    if "reserved bit" in d:
        return "fh4_reserved_bit_set"
    if "iscatch=1" in d:
        return "fh4_is_catch"
    if "isseparated=1" in d:
        return "fh4_is_separated"
    if "tryblockmap=1" in d:
        return "fh4_has_try_blocks"
    if "noexcept=1" in d:
        return "fh4_noexcept_flag"
    if "ehs=0" in d:
        return "fh4_non_synchronous_eha"
    if "bbt flags" in d:
        return "fh4_nonzero_bbt_flags"
    if "unwindmap=0" in d:
        return "fh4_no_unwind_map"
    if "walkback nextoffset" in d or "leads to invalid state" in d:
        return "fh4_bad_unwind_walkback"
    if "dtorwithobj offset" in d or "dtorwithptrtoobj offset" in d:
        return "fh4_obj_offset_out_of_frame"
    if "iptostatemap4" in d:
        if "not strictly ascending" in d:
            return "fh4_ip_map_not_ascending"
        if "out-of-range state" in d:
            return "fh4_ip_map_bad_state"
        if "outside function" in d:
            return "fh4_ip_map_outside_func"
        return "fh4_bad_ip_map"
    if "cleanup" in d and "handler or is split" in d:
        return "fh4_cleanup_has_handler_or_split"
    if "cleanup" in d and "not a function of its own" in d:
        return "fh4_cleanup_not_standalone"
    if "writable section" in d:
        return "fh4_metadata_in_writable_section"
    if "base relocation" in d:
        return "fh4_metadata_relocated"
    if "loader-patched" in d or "non-immutable" in d:
        return "fh4_metadata_non_immutable"
    if "readunsigned" in d or "readint" in d:
        return "fh4_varint_decode_error"
    if "stack still moves after the frame register" in d:
        return "fh4_frame_moves_after_set"
    if "rsp depth is" in d:
        return "fh4_rsp_depth_mismatch"
    if "not proven to be the frame register" in d:
        return "fh4_frame_reg_mismatch"
    if "split function with cleanups" in d:
        return "fh4_split_function_with_cleanups"
    if "only __cxxframehandler3 is modeled" in d:
        return "unsupported_handler_kind"
    if "has try blocks" in d:
        return "eh3_has_try_blocks"
    if "exception specification or flags" in d:
        return "eh3_exception_spec_or_flags"
    if "function data of kind" in d:
        return "eh3_unsupported_funcinfo_magic"
    if "no exception handler" in d:
        return "no_exception_handler"
    return "other_eh4_refusal"


def _bucket_handler(name: Optional[Tuple[str, Optional[str]]]) -> str:
    if name is None:
        return "internal_image_handler"
    _dll, sym = name
    s = (sym or "").lower()
    if s == "__cxxframehandler4":
        return "cxx_frame_handler4"
    if s == "__cxxframehandler3":
        return "cxx_frame_handler3"
    if s == "__c_specific_handler":
        return "seh_c_specific_handler"
    return "other_import_handler"


def _peek_fh4_header_flags_anon(eh4_mod, image, unwind, rf) -> Dict[str, object]:
    """Read-only anonymous inspection of FH4 FuncInfoHeader bits (zero addresses/hex/bytes)."""
    out: Dict[str, object] = {}
    try:
        count = unwind._bytes(rf.unwind, 4)[2]
        fi_rva, = struct_unpack_i1(unwind, rf.unwind + 4 + 2 * (count + 1 & ~1) + 4)
        blob, max_len = eh4_mod._check_imm_slice(image, unwind, fi_rva, 1, "FuncInfo4")
        hdr = blob[0]
        pos = 1
        out.update({
            "header_readable": True,
            "is_catch": bool(hdr & eh4_mod.FH4_IS_CATCH),
            "is_separated": bool(hdr & eh4_mod.FH4_IS_SEPARATED),
            "has_bbt": bool(hdr & eh4_mod.FH4_BBT),
            "has_unwind_map": bool(hdr & eh4_mod.FH4_UNWIND_MAP),
            "has_try_block_map": bool(hdr & eh4_mod.FH4_TRY_BLOCK_MAP),
            "is_ehs": bool(hdr & eh4_mod.FH4_EHS),
            "is_noexcept": bool(hdr & eh4_mod.FH4_NO_EXCEPT),
            "has_reserved_bit": bool(hdr & eh4_mod.FH4_RESERVED),
        })
        if hdr & eh4_mod.FH4_BBT:
            bbt_flags, pos = eh4_mod.read_unsigned(blob, pos, max_len)
            out["bbt_flags_nonzero"] = bool(bbt_flags != 0)
        # If unwind map is present, also try counting states & action kinds anonymously.
        if (hdr & eh4_mod.FH4_UNWIND_MAP) and not (hdr & eh4_mod.FH4_RESERVED):
            try:
                uw_rva, pos = eh4_mod.read_int(blob, pos, max_len)
                uw_blob, uw_max = eh4_mod._check_imm_slice(image, unwind, uw_rva, 1, "UWMap4")
                num_states, upos = eh4_mod.read_unsigned(uw_blob, 0, uw_max)
                out["raw_uw_state_count"] = int(num_states)
                if 0 < num_states <= eh4_mod.MAX_STATES:
                    kind_counts: collections.Counter[str] = collections.Counter()
                    knames = {0: "no_uw", 1: "dtor_with_obj", 2: "dtor_with_ptr_to_obj", 3: "rva"}
                    for _ in range(num_states):
                        raw_hdr, upos = eh4_mod.read_unsigned(uw_blob, upos, uw_max)
                        et = raw_hdr & 3
                        kind_counts[knames[et]] += 1
                        if et in (1, 2):
                            _, upos = eh4_mod.read_int(uw_blob, upos, uw_max)
                            _, upos = eh4_mod.read_unsigned(uw_blob, upos, uw_max)
                        elif et == 3:
                            _, upos = eh4_mod.read_int(uw_blob, upos, uw_max)
                    out["raw_uw_action_kind_counts"] = dict(sorted(kind_counts.items()))
            except Exception:
                out["raw_uw_peek_ok"] = False
    except Exception:
        out["header_readable"] = False
    return out


def struct_unpack_i1(unwind, rva: int):
    import struct
    if rva & 3 or not rva:
        raise ValueError("unaligned")
    return struct.unpack("<i", unwind._bytes(rva, 4))


def _uw4_kind_counts(eh_fn) -> Dict[str, int]:
    knames = {0: "no_uw", 1: "dtor_with_obj", 2: "dtor_with_ptr_to_obj", 3: "rva"}
    c: collections.Counter[str] = collections.Counter()
    for u in eh_fn.unwind4:
        c[knames[u.kind]] += 1
    return dict(sorted(c.items()))


def _extract_issue_summary(fn, issues) -> Dict[str, object]:
    raw_codes: collections.Counter[str] = collections.Counter()
    unique_codes: Set[str] = set()
    eh_reasons: collections.Counter[str] = collections.Counter()
    non_seg_mnems: collections.Counter[str] = collections.Counter()
    seg_labels: collections.Counter[str] = collections.Counter()
    insns = fn.insns if fn is not None else {}

    for iss in issues:
        raw_codes[iss.code] += 1
        unique_codes.add(iss.code)
        if iss.code in ("eh_unsupported", "bad_unwind", "exception_handler"):
            eh_reasons[_bucket_eh4_reason(iss.detail)] += 1
        elif iss.code == "unsupported":
            insn = insns.get(iss.rva)
            sl = mv3._seg_tls_label(insn)
            if sl is not None:
                seg_labels[sl] += 1
            else:
                non_seg_mnems[mv3._mnem_tag_non_seg(insn)] += 1

    return {
        "raw_codes": raw_codes,
        "unique_codes": frozenset(unique_codes),
        "eh_reasons": eh_reasons,
        "non_seg_mnems": non_seg_mnems,
        "seg_labels": seg_labels,
    }


def _run_cb1_analysis(
    *,
    label: str,
    eh4_mod,
    exe_path: pathlib.Path,
    an_cls: type,
    eh4_enabled: bool,
) -> Dict[str, object]:
    t0 = time.monotonic()
    v3_mod = eh4_mod.v3
    opts = v3_mod.Options(
        trap_insns=True,
        allow_eh_no_unwind=False,
        chained_unwind=True,
        noop_hints=False,
    )
    image = v3_mod.PEImage(exe_path)
    tls_info = v3_mod.get_tls_info(image, allow_callbacks_deferred=False)
    if tls_info is None or isinstance(tls_info, Exception) or not tls_info.callbacks:
        raise RuntimeError("TLS callbacks missing or invalid")
    cb1_rva = tls_info.callbacks[0]
    pdata_starts = {rf.begin for rf in image.runtime_functions}
    ro_cache = mv3._build_ro_region_cache(v3_mod, image)
    mv = v3_mod.cb.mv

    # Direct read-only metadata check for callback 1.
    rf = image.runtime_function(cb1_rva)
    idx_cls = eh4_mod.Eh4Index if eh4_enabled else eh4_mod.eh.EhIndex
    eh_idx = idx_cls(image)
    meta: Dict[str, object] = {
        "in_pdata": cb1_rva in pdata_starts,
        "aligned_16": (cb1_rva % 16 == 0),
    }
    if rf is not None:
        info = eh_idx.unwind.info(rf)
        meta["unwind_flags"] = int(info.flags)
        meta["has_handler"] = (info.handler is not None)
        meta["handler_kind"] = _bucket_handler(eh_idx.handler_name(info.handler)) if info.handler else "none"
        if eh4_enabled and meta["handler_kind"] == "cxx_frame_handler4":
            meta["fh4_header_flags_anon"] = _peek_fh4_header_flags_anon(eh4_mod, image, eh_idx.unwind, rf)
        try:
            parsed = eh_idx.function(rf)
            meta["metadata_accepted"] = True
            meta["metadata_refusal_kind"] = None
            meta["metadata_refusal_category"] = None
            meta["format"] = getattr(parsed, "format", "fh3")
            meta["frame_depth_bytes"] = int(parsed.depth)
            meta["has_frame_register"] = (parsed.frame is not None)
            meta["unwind_state_count"] = len(parsed.unwind)
            meta["ip_map_count"] = len(parsed.ips)
            meta["cleanup_funclet_count"] = len(parsed.funclets)
            if hasattr(parsed, "unwind4"):
                meta["uw4_action_kind_counts"] = _uw4_kind_counts(parsed)
        except eh4_mod.Unsupported as exc:
            meta["metadata_accepted"] = False
            meta["metadata_refusal_kind"] = "eh_unsupported"
            meta["metadata_refusal_category"] = _bucket_eh4_reason(str(exc))
        except eh4_mod.BadUnwind as exc:
            meta["metadata_accepted"] = False
            meta["metadata_refusal_kind"] = "bad_unwind"
            meta["metadata_refusal_category"] = _bucket_eh4_reason(str(exc))
    else:
        meta["metadata_accepted"] = False

    with v3_mod._mode(opts), v3_mod.rv2._tls_mode(True, False):
        strict_fast_dp = mv3._make_cached_dp(an_cls, image, ro_cache, mv, allow_mutable_reloc=False)
        image._rv2_fast_dp = strict_fast_dp
        cached_an_cls = type(f"CachedEH4_{label}", (an_cls,), {"_data_problem": strict_fast_dp, "rv3_options": opts})
        # Program used ONLY for imports & analyzer (NO codegen, NO linking, NO execution).
        prog = v3_mod.Program(
            image,
            analyzer_class=cached_an_cls,
            dynamic_calls=False,
            enable_tls=True,
            enable_leaves=True,
            allow_callbacks_deferred=False,
            trap_insns=True,
            allow_eh_no_unwind=False,
            chained_unwind=True,
            noop_hints=False,
            max_args=mv3.WIDE_MAX_ARGS,
            optimize=True,
            rules=None,
        )
        imp_tbl = prog.imports
        an = prog._an
        assert an.tls_enabled is True
        assert an.tls_deferred is False

        def _possible(t: int) -> bool:
            s = image.section_at(t)
            if s is None or not s.is_code:
                return False
            r = image.runtime_function(t)
            return True if r is None else (r.begin == t)

        node_cache: Dict[int, dict] = {}

        def _analyze_node(rva: int) -> dict:
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                if imp_tbl[rva].supported:
                    res = {"status": "import_ok", "targets": (), "summary": None}
                else:
                    res = {
                        "status": "import_unsupported",
                        "targets": (),
                        "summary": {
                            "raw_codes": collections.Counter({"unknown_import": 1}),
                            "unique_codes": frozenset({"unknown_import"}),
                            "eh_reasons": collections.Counter(),
                            "non_seg_mnems": collections.Counter(),
                            "seg_labels": collections.Counter(),
                        },
                    }
                node_cache[rva] = res
                return res
            if not _possible(rva):
                res = {
                    "status": "impossible",
                    "targets": (),
                    "summary": {
                        "raw_codes": collections.Counter({"impossible_target": 1}),
                        "unique_codes": frozenset({"impossible_target"}),
                        "eh_reasons": collections.Counter(),
                        "non_seg_mnems": collections.Counter(),
                        "seg_labels": collections.Counter(),
                    },
                }
                node_cache[rva] = res
                return res
            if len(node_cache) >= MAX_TOTAL_NODES:
                return {"status": "over_total_cap", "targets": (), "summary": None}

            fn = an.function(rva)
            tgts = set(_true_targets(fn))
            eh_fn = an.eh_functions.get(rva) if hasattr(an, "eh_functions") else None
            funclets = tuple(eh_fn.funclets) if eh_fn is not None else ()
            tgts.update(funclets)
            has_issues = bool(fn.issues)
            summary = _extract_issue_summary(fn, fn.issues)
            reach = int(getattr(fn, "reach", 0))
            insn_count = len(getattr(fn, "insns", ()))
            ptr_calls = len(getattr(fn, "pointer_calls", ()))
            ptr_tails = len(getattr(fn, "pointer_tails", ()))
            switches = len(getattr(fn, "switches", ()))
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            an.functions.pop(rva, None)

            res = {
                "status": "refused" if has_issues else "unit_ok",
                "targets": tuple(sorted(tgts)),
                "summary": summary,
                "reach": reach,
                "insn_count": insn_count,
                "ptr_calls": ptr_calls,
                "ptr_tails": ptr_tails,
                "switches": switches,
                "funclet_count": len(funclets),
                "eh_format": getattr(eh_fn, "format", None) if eh_fn is not None else None,
            }
            node_cache[rva] = res
            return res

        with mv3._install_ro_cache(v3_mod, image, ro_cache), mv3._cache_gpr_writes(v3_mod):
            ri = _analyze_node(cb1_rva)
            rs = ri["summary"]
            visited: Set[int] = {cb1_rva}
            queue: collections.deque[Tuple[int, int]] = collections.deque((t, 1) for t in ri["targets"])
            ds_ok = ds_refused = ds_imp_ok = ds_imp_bad = ds_imposs = 0
            ds_fh4 = ds_fh3 = ds_funclets = 0
            max_depth = cycles = 0
            over_graph = over_total = False
            ds_issue_nodes: collections.Counter[str] = collections.Counter()
            ds_issue_occ: collections.Counter[str] = collections.Counter()
            ds_eh_reasons: collections.Counter[str] = collections.Counter()
            ds_non_seg_mnems: collections.Counter[str] = collections.Counter()
            ds_seg_labels: collections.Counter[str] = collections.Counter()

            while queue:
                cur, depth = queue.popleft()
                if cur in visited:
                    cycles += 1
                    continue
                if len(visited) >= MAX_GRAPH_NODES:
                    over_graph = True
                    break
                visited.add(cur)
                max_depth = max(max_depth, depth)
                ni = _analyze_node(cur)
                st = ni["status"]
                if st == "over_total_cap":
                    over_total = True
                    break
                if st == "unit_ok":
                    ds_ok += 1
                elif st == "import_ok":
                    ds_imp_ok += 1
                elif st == "import_unsupported":
                    ds_imp_bad += 1
                elif st == "impossible":
                    ds_imposs += 1
                else:
                    ds_refused += 1
                if ni.get("eh_format") == "fh4":
                    ds_fh4 += 1
                elif ni.get("eh_format") == "fh3":
                    ds_fh3 += 1
                ds_funclets += ni.get("funclet_count", 0)
                ns = ni["summary"]
                if ns is not None:
                    for c in ns["unique_codes"]:
                        ds_issue_nodes[c] += 1
                    ds_issue_occ.update(ns["raw_codes"])
                    ds_eh_reasons.update(ns["eh_reasons"])
                    ds_non_seg_mnems.update(ns["non_seg_mnems"])
                    ds_seg_labels.update(ns["seg_labels"])
                for nxt in ni["targets"]:
                    if nxt not in visited:
                        queue.append((nxt, depth + 1))

    if hasattr(image, "_rv2_fast_dp"):
        delattr(image, "_rv2_fast_dp")
    del image, ro_cache, prog
    gc.collect()

    direct_ok = (ri["status"] == "unit_ok")
    closure_ok = (
        direct_ok
        and ds_refused == 0
        and ds_imp_bad == 0
        and ds_imposs == 0
        and not over_graph
        and not over_total
    )
    return {
        "configuration": label,
        "options": {
            "enable_tls": True,
            "allow_callbacks_deferred": False,
            "dynamic_calls": False,
            "trap_insns": True,
            "allow_eh_no_unwind": False,
            "chained_unwind": True,
            "noop_hints": False,
            "eh_model": True,
            "eh4_model": eh4_enabled,
            "rules": None,
        },
        "metadata": meta,
        "direct": {
            "status": ri["status"],
            "compatible_alone": direct_ok,
            "instruction_count": ri.get("insn_count", 0),
            "stack_reach_bytes": ri.get("reach", 0),
            "callback_reach_limit_bytes": CALLBACK_REACH_LIMIT,
            "exceeds_callback_reach_limit": (ri.get("reach", 0) > CALLBACK_REACH_LIMIT),
            "direct_target_count": len(ri["targets"]),
            "cleanup_funclet_count": ri.get("funclet_count", 0),
            "indirect_call_sites": ri.get("ptr_calls", 0),
            "indirect_tail_sites": ri.get("ptr_tails", 0),
            "switch_sites": ri.get("switches", 0),
            "issue_counts_by_code": dict(sorted(rs["raw_codes"].items())) if rs else {},
            "eh_refusal_categories": dict(rs["eh_reasons"].most_common()) if rs else {},
            "unsupported_non_seg_mnemonics": dict(rs["non_seg_mnems"].most_common()) if rs else {},
            "unsupported_seg_labels": dict(rs["seg_labels"].most_common()) if rs else {},
        },
        "downstream": {
            "bounded_max_graph_nodes": MAX_GRAPH_NODES,
            "over_graph_node_limit": over_graph,
            "over_total_node_cap": over_total,
            "nodes_visited_excluding_self": max(0, len(visited) - 1),
            "max_depth_reached": max_depth,
            "cycles_encountered": cycles,
            "unit_ok_count": ds_ok,
            "refused_unit_count": ds_refused,
            "supported_import_count": ds_imp_ok,
            "unsupported_import_count": ds_imp_bad,
            "impossible_target_count": ds_imposs,
            "fh4_functions_seen": ds_fh4,
            "fh3_functions_seen": ds_fh3,
            "cleanup_funclets_encountered": ds_funclets,
            "refused_unique_nodes_by_issue_code": dict(ds_issue_nodes.most_common()),
            "issue_occurrences_by_code": dict(ds_issue_occ.most_common()),
            "eh_refusal_categories": dict(ds_eh_reasons.most_common()),
            "unsupported_non_seg_mnemonics_top20": dict(ds_non_seg_mnems.most_common(20)),
            "unsupported_seg_labels": dict(ds_seg_labels.most_common()),
        },
        "strict_closure_compatible": closure_ok,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
    }


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = mv3._fail_closed_target()
    eh4_mod = _load_isolated(EH4_MODEL_PATH, "_reassess_eh4_model")
    eh4_mod.v3.set_pause(True)

    # 1. Confirm strict default (eh4_model=False) stays unchanged.
    default_res = _run_cb1_analysis(
        label="default_eh4_off",
        eh4_mod=eh4_mod,
        exe_path=exe_path,
        an_cls=eh4_mod.eh.Analyzer,
        eh4_enabled=False,
    )

    # 2. Assess callback 1 with opt-in eh4-model metadata parser & strict bounded static analysis.
    eh4_res = _run_cb1_analysis(
        label="opt_in_eh4_model_on",
        eh4_mod=eh4_mod,
        exe_path=exe_path,
        an_cls=eh4_mod.Analyzer,
        eh4_enabled=True,
    )

    elapsed_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "registry_v3_tls_callback1_eh4_reassessment",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
        },
        "guarantees": {
            "scope": "first_required_tls_callback_only",
            "strict_defaults_preserved": True,
            "handlers_skipped_or_weakened": False,
            "code_generation_performed": False,
            "linking_performed": False,
            "execution_performed": False,
            "previous_reports_preserved": [
                "aggregate_report_v3_tls_callbacks.json",
                "aggregate_report_v3_tls_reassess.json",
            ],
        },
        "validation_scope": {
            "eh4_model_api_version": eh4_mod.API_VERSION,
            "authentic_msvc_tested": False,
            "model_validation_status": "synthetic_only_original_fixture",
            "note": (
                "eh4-model was verified strictly against original synthetic FH4 metadata on macOS ARM64; "
                "no authentic MSVC-emitted FH4 binary runtime behavior has been validated."
            ),
        },
        "verdict_distinction": {
            "default_eh4_off_metadata_accepted": bool(default_res["metadata"].get("metadata_accepted", False)),
            "default_eh4_off_direct_compatible": default_res["direct"]["compatible_alone"],
            "eh4_on_metadata_accepted": bool(eh4_res["metadata"].get("metadata_accepted", False)),
            "eh4_on_direct_compatible": eh4_res["direct"]["compatible_alone"],
            "eh4_on_full_closure_compatible": eh4_res["strict_closure_compatible"],
            "validated_authentic_msvc_behavior": False,
        },
        "configurations": {
            "default_eh4_off": default_res,
            "opt_in_eh4_model_on": eh4_res,
        },
        "execution_metadata": {
            "total_elapsed_seconds": elapsed_s,
            "max_rss_mib": rss_mib,
            "threads": 1,
        },
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = mv3._hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check FAILED: {hyg}")

    OUTPUT_PATH.write_text(text, encoding="utf-8")
    print(
        f"Wrote {OUTPUT_PATH}; "
        f"default_meta={report['verdict_distinction']['default_eh4_off_metadata_accepted']} "
        f"eh4_meta={report['verdict_distinction']['eh4_on_metadata_accepted']} "
        f"eh4_direct={report['verdict_distinction']['eh4_on_direct_compatible']} "
        f"eh4_closure={report['verdict_distinction']['eh4_on_full_closure_compatible']} "
        f"elapsed={elapsed_s}s rss={rss_mib} MiB hygiene={hyg['passed']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
