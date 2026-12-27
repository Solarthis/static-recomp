#!/usr/bin/env python3
"""Strict offline reassessment of the two mandatory PE TLS callbacks against init-tables and eh-model.

Strictly read-only metadata and static analysis ONLY:
  - Same verified launcher-state.json path and SHA-256 pin before any target access.
  - NO code generation (_make/translate/compile/support/link NEVER called).
  - NO execution, NO full census, NO conditional rules, NO dynamic dispatch, NO deferred callbacks,
    NO ignored exceptions (allow_eh_no_unwind=False), NO noop_hints, NO weakened checks or bypasses.
  - Preserves aggregate_report_v3_tls_callbacks.json untouched.
  - Writes strictly anonymous counts and categories to aggregate_report_v3_tls_reassess.json.

Evaluates separately:
  1. baseline_v3_strict: registry-v3 strict non-deferred TLS (trap_insns=False)
  2. init_tables_only:   init-tables strict non-deferred TLS (dynamic_calls=False, trap_insns=False)
  3. eh_model_only:      eh-model metadata + strict non-deferred TLS (note: eh-model requires trap_insns=True!)
  4. combined_analysis:  in-memory composition of eh-model + init-tables (strict non-deferred TLS,
                         dynamic_calls=False, trap_insns=True; analysis-only feasibility check,
                         not a supported eh_model.Program configuration)
"""

from __future__ import annotations

import collections
import gc
import importlib.util
import json
import pathlib
import resource
import struct
import sys
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
INIT_TABLES_PATH = RECOMP_DIR / "init-tables" / "init_tables.py"
EH_MODEL_PATH = RECOMP_DIR / "eh-model" / "eh_model.py"
OUTPUT_PATH = HERE / "aggregate_report_v3_tls_reassess.json"

sys.path.insert(0, str(HERE))
import measure_v3_coverage as mv3  # noqa: E402

MAX_GRAPH_NODES = 2048
MAX_TOTAL_NODES = 10000
CALLBACK_REACH_LIMIT = 0x28


def _load_isolated(path: pathlib.Path, mod_name: str):
    """Load a sibling module privately without mutating global sys.modules/sys.path."""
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
    """Return true code/import targets excluding synthetic tls_callbacks self/peer edges."""
    for base in type(fn).__mro__[1:]:
        prop = base.__dict__.get("targets")
        if isinstance(prop, property) and prop.fget is not None:
            return list(prop.fget(fn))
    cb_edges = set(getattr(fn, "tls_callbacks", ()))
    return [t for t in fn.targets if t not in cb_edges]


def _bucket_init_table_reason(reason: str) -> str:
    r = (reason or "").lower()
    if "writable section" in r:
        return "writable_table"
    if "loader-patched" in r or "non-immutable" in r:
        return "non_immutable_region"
    if "null slot" in r or "null check" in r:
        return "unchecked_null_slot"
    if "not a relocated pointer" in r or "unexpected relocation" in r:
        return "unrelocated_or_bad_reloc_entry"
    if "below image base" in r:
        return "below_image_base_entry"
    if "non-code address" in r:
        return "non_code_target"
    if "mid-function" in r:
        return "mid_function_target"
    if "unknown function entry" in r:
        return "unknown_function_target"
    if "no non-null target" in r:
        return "all_null_table"
    if "not 8-byte aligned" in r:
        return "misaligned_table"
    if "slot count" in r or "out of allowed bounds" in r:
        return "table_size_out_of_bounds"
    if "step limit" in r:
        return "loop_step_limit"
    if "not reached" in r:
        return "call_site_not_reached"
    if "not loaded from a proven bounded immutable table" in r:
        return "not_from_bounded_immutable_table"
    if "invalid table range" in r or "crosses end of section" in r or "not inside a mapped section" in r:
        return "invalid_table_range"
    return "other_unproven_init_table"


def _bucket_eh_handler(name: Optional[Tuple[str, Optional[str]]]) -> str:
    if name is None:
        return "internal_image_handler"
    _dll, sym = name
    s = (sym or "").lower()
    if s == "__cxxframehandler3":
        return "cxx_frame_handler3"
    if s == "__cxxframehandler4":
        return "cxx_frame_handler4"
    if s == "__c_specific_handler":
        return "seh_c_specific_handler"
    return "other_import_handler"


def _bucket_eh_reason(detail: str) -> str:
    d = (detail or "").lower()
    if "no exception handler" in d:
        return "no_exception_handler"
    if "only __cxxframehandler3 is modeled" in d:
        return "unsupported_handler_kind"
    if "function data of kind" in d:
        return "unsupported_funcinfo_magic"
    if "has try blocks" in d:
        return "has_try_blocks"
    if "exception specification or flags" in d:
        return "exception_spec_or_flags"
    if "stack still moves after the frame register" in d:
        return "frame_moves_after_set"
    if "cleanup" in d and "has a handler or is split" in d:
        return "cleanup_has_handler_or_split"
    if "cleanup" in d and "not a function of its own" in d:
        return "cleanup_not_own_function"
    if "split function with cleanups" in d:
        return "split_function_with_cleanups"
    if "rsp depth is" in d:
        return "rsp_depth_mismatch"
    if "not proven to be the frame register" in d:
        return "frame_reg_mismatch"
    if "unwind help slot" in d:
        return "bad_unwind_help_slot"
    if "leads to state" in d:
        return "bad_unwind_state_edge"
    if "address map" in d:
        return "bad_ip_map"
    if "frame register is named" in d or "frame register is set twice" in d:
        return "bad_frame_register_unwind"
    if "missing or not aligned" in d:
        return "misaligned_or_missing_table"
    return "other_eh_refusal"


def _bucket_funcinfo_magic(magic_u32: int) -> str:
    if magic_u32 == 0x19930522:
        return "funcinfo_v3_19930522"
    if magic_u32 == 0x19930521:
        return "funcinfo_v2_19930521"
    if magic_u32 == 0x19930520:
        return "funcinfo_v1_19930520"
    return "other_funcinfo_magic"


def _inspect_eh_metadata_anonymous(eh_mod, image, rva: int) -> Dict[str, object]:
    """Read-only anonymous EH metadata inspection for one function RVA (zero addresses/names)."""
    rf = image.runtime_function(rva)
    if rf is None:
        return {"in_pdata": False, "has_handler": False}
    eh_idx = eh_mod.EhIndex(image)
    out: Dict[str, object] = {"in_pdata": True, "is_pdata_start": (rf.begin == rva)}
    try:
        info = eh_idx.unwind.info(rf)
    except Exception as exc:
        out["unwind_parse_ok"] = False
        out["unwind_error_category"] = _bucket_eh_reason(str(exc))
        return out
    out["unwind_parse_ok"] = True
    out["unwind_flags"] = int(info.flags)
    out["has_handler"] = (info.handler is not None)
    if info.handler is None:
        return out

    hname = eh_idx.handler_name(info.handler)
    hkind = _bucket_eh_handler(hname)
    out["handler_kind"] = hkind

    try:
        eh_fn = eh_idx.function(rf)
        out["eh_model_table_accepted"] = True
        out["eh_model_refusal_category"] = None
        out["cleanup_state_count"] = len(eh_fn.unwind)
        out["cleanup_funclet_count"] = len(eh_fn.funclets)
        out["ip_map_count"] = len(eh_fn.ips)
        out["has_frame_register"] = (eh_fn.frame is not None)
        out["frame_depth_bytes"] = int(eh_fn.depth)
    except eh_mod.Unsupported as exc:
        out["eh_model_table_accepted"] = False
        out["eh_model_refusal_category"] = _bucket_eh_reason(str(exc))
        out["eh_model_refusal_kind"] = "eh_unsupported"
    except eh_mod.BadUnwind as exc:
        out["eh_model_table_accepted"] = False
        out["eh_model_refusal_category"] = _bucket_eh_reason(str(exc))
        out["eh_model_refusal_kind"] = "bad_unwind"

    # For __CxxFrameHandler3 specifically, extract anonymous FuncInfo counts if readable.
    if hkind == "cxx_frame_handler3":
        try:
            count = eh_idx.unwind._bytes(rf.unwind, 4)[2]
            at, = eh_idx._words(rf.unwind + 4 + 2 * (count + 1 & ~1) + 4, 1, "funcinfo ptr")
            magic, states, _umap, tries, tmap, nips, _ipmap, _help, specs, flags = eh_idx._words(at, 10, "funcinfo")
            out["funcinfo_magic_kind"] = _bucket_funcinfo_magic(magic & 0xFFFFFFFF)
            out["funcinfo_state_count"] = int(states)
            out["funcinfo_try_block_count"] = int(tries)
            out["funcinfo_has_try_map"] = bool(tmap)
            out["funcinfo_ip_map_count"] = int(nips)
            out["funcinfo_has_exception_specs"] = bool(specs)
            out["funcinfo_flags"] = int(flags & 0xFFFFFFFF)
        except Exception:
            out["funcinfo_parse_ok"] = False

    # For SEH (__C_specific_handler), count scope table entries anonymously if readable.
    if hkind == "seh_c_specific_handler":
        try:
            count = eh_idx.unwind._bytes(rf.unwind, 4)[2]
            scope_off = rf.unwind + 4 + 2 * (count + 1 & ~1) + 4
            scope_cnt, = eh_idx._words(scope_off, 1, "seh scope count")
            if 0 <= scope_cnt <= 4096:
                out["seh_scope_entry_count"] = int(scope_cnt)
        except Exception:
            out["seh_scope_parse_ok"] = False

    return out


def _extract_issue_summary(fn, issues, *, init_table_refusals: Optional[Dict[int, str]] = None) -> Dict[str, object]:
    raw_codes: collections.Counter[str] = collections.Counter()
    unique_codes: Set[str] = set()
    non_seg_mnems: collections.Counter[str] = collections.Counter()
    seg_labels: collections.Counter[str] = collections.Counter()
    eh_refusals: collections.Counter[str] = collections.Counter()
    it_refusals: collections.Counter[str] = collections.Counter()
    insns = fn.insns if fn is not None else {}

    for iss in issues:
        raw_codes[iss.code] += 1
        unique_codes.add(iss.code)
        if iss.code == "unsupported":
            insn = insns.get(iss.rva)
            sl = mv3._seg_tls_label(insn)
            if sl is not None:
                seg_labels[sl] += 1
            else:
                non_seg_mnems[mv3._mnem_tag_non_seg(insn)] += 1
        elif iss.code in ("eh_unsupported", "bad_unwind", "exception_handler"):
            eh_refusals[_bucket_eh_reason(iss.detail)] += 1
    if init_table_refusals:
        for _r, reason in init_table_refusals.items():
            it_refusals[_bucket_init_table_reason(reason)] += 1

    return {
        "raw_codes": raw_codes,
        "unique_codes": frozenset(unique_codes),
        "non_seg_mnems": non_seg_mnems,
        "seg_labels": seg_labels,
        "eh_refusals": eh_refusals,
        "it_refusals": it_refusals,
    }


def _run_config(
    *,
    label: str,
    exe_path: pathlib.Path,
    v3_mod,
    an_cls: type,
    trap_insns: bool,
    eh_model_active: bool,
    init_tables_active: bool,
    it_refusal_sink: Optional[Dict[int, Dict[int, str]]] = None,
    eh_index_for_funclets=None,
    eh_meta_fn=None,
    note: str = "",
) -> Dict[str, object]:
    """Run strict non-deferred TLS analysis on ONLY the two TLS callbacks (no codegen, no census)."""
    t0 = time.monotonic()
    opts = v3_mod.Options(
        trap_insns=trap_insns,
        allow_eh_no_unwind=False,
        chained_unwind=True,
        noop_hints=False,
    )
    image = v3_mod.PEImage(exe_path)
    tls_info = v3_mod.get_tls_info(image, allow_callbacks_deferred=False)
    if tls_info is None or isinstance(tls_info, Exception):
        raise RuntimeError(f"{label}: TLS directory missing or invalid")
    cb_rvas = list(tls_info.callbacks)
    cb_set = set(cb_rvas)
    pdata_starts = {rf.begin for rf in image.runtime_functions}
    ro_cache = mv3._build_ro_region_cache(v3_mod, image)
    mv = v3_mod.cb.mv

    with v3_mod._mode(opts), v3_mod.rv2._tls_mode(True, False):
        strict_fast_dp = mv3._make_cached_dp(an_cls, image, ro_cache, mv, allow_mutable_reloc=False)
        image._rv2_fast_dp = strict_fast_dp
        cached_an_cls = type(
            f"CachedTLSReassess_{label}",
            (an_cls,),
            {"_data_problem": strict_fast_dp, "rv3_options": opts},
        )
        # Instantiate Program solely for imports and analyzer (NO _make/translate/compile/support/link!).
        prog = v3_mod.Program(
            image,
            analyzer_class=cached_an_cls,
            dynamic_calls=False,
            enable_tls=True,
            enable_leaves=True,
            allow_callbacks_deferred=False,
            trap_insns=trap_insns,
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
            rf = image.runtime_function(t)
            return True if rf is None else (rf.begin == t)

        node_cache: Dict[int, dict] = {}

        def _analyze_node(rva: int) -> dict:
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                if imp_tbl[rva].supported:
                    info = {"status": "import_ok", "targets": (), "funclets": (), "summary": None, "init_tables_proven": 0}
                else:
                    info = {
                        "status": "import_unsupported",
                        "targets": (),
                        "funclets": (),
                        "init_tables_proven": 0,
                        "summary": {
                            "raw_codes": collections.Counter({"unknown_import": 1}),
                            "unique_codes": frozenset({"unknown_import"}),
                            "non_seg_mnems": collections.Counter(),
                            "seg_labels": collections.Counter(),
                            "eh_refusals": collections.Counter(),
                            "it_refusals": collections.Counter(),
                        },
                    }
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = {
                    "status": "impossible",
                    "targets": (),
                    "funclets": (),
                    "init_tables_proven": 0,
                    "summary": {
                        "raw_codes": collections.Counter({"impossible_target": 1}),
                        "unique_codes": frozenset({"impossible_target"}),
                        "non_seg_mnems": collections.Counter(),
                        "seg_labels": collections.Counter(),
                        "eh_refusals": collections.Counter(),
                        "it_refusals": collections.Counter(),
                    },
                }
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_NODES:
                return {"status": "over_total_cap", "targets": (), "funclets": (), "summary": None, "init_tables_proven": 0}

            fn = an.function(rva)
            true_tgts = set(_true_targets(fn))
            eh_funclets: Tuple[int, ...] = ()
            if eh_index_for_funclets is not None and hasattr(an, "eh_functions"):
                ef = an.eh_functions.get(rva)
                if ef is not None:
                    eh_funclets = tuple(ef.funclets)
                    true_tgts.update(eh_funclets)
            sorted_tgts = tuple(sorted(true_tgts))

            it_proofs = getattr(fn, "init_tables", None) or {}
            it_summary_list = [
                {
                    "slot_count": int(p.slot_count),
                    "null_slot_count": len(p.null_slots),
                    "unique_target_count": len(p.targets),
                    "null_checked": bool(p.null_checked),
                    "bound_kind": str(p.bound_kind),
                }
                for p in it_proofs.values()
            ]
            it_refs = it_refusal_sink.pop(rva, None) if it_refusal_sink is not None else None
            has_issues = bool(fn.issues)
            summary = _extract_issue_summary(fn, fn.issues, init_table_refusals=it_refs)
            reach = int(getattr(fn, "reach", 0))
            insn_count = len(getattr(fn, "insns", ()))
            eh_fn_obj = an.eh_functions.get(rva) if hasattr(an, "eh_functions") else None
            eh_accepted = (eh_fn_obj is not None)
            eh_meta = eh_meta_fn(image, rva) if (eh_meta_fn is not None and rva in cb_set) else None

            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            an.functions.pop(rva, None)

            info = {
                "status": "refused" if has_issues else "unit_ok",
                "targets": sorted_tgts,
                "funclets": eh_funclets,
                "summary": summary,
                "reach": reach,
                "insn_count": insn_count,
                "init_tables_proven": len(it_proofs),
                "init_table_proofs_anon": it_summary_list,
                "eh_model_accepted": eh_accepted,
                "eh_meta_anon": eh_meta,
            }
            node_cache[rva] = info
            return info

        with mv3._install_ro_cache(v3_mod, image, ro_cache), mv3._cache_gpr_writes(v3_mod):
            cb_reports = []
            combined_seen: Set[int] = set()
            combined_refused: Set[int] = set()
            combined_over_graph = False
            combined_over_total = False

            for idx, cb_rva in enumerate(cb_rvas, 1):
                ri = _analyze_node(cb_rva)
                rs = ri["summary"]
                visited: Set[int] = {cb_rva}
                queue: collections.deque[Tuple[int, int]] = collections.deque((t, 1) for t in ri["targets"])
                ds_ok = ds_refused = ds_imp_ok = ds_imp_bad = ds_imposs = 0
                ds_it_proven = 0
                ds_eh_accepted = 0
                ds_funclets = len(ri["funclets"])
                max_depth = cycles = 0
                over_graph = over_total = False
                ds_issue_nodes: collections.Counter[str] = collections.Counter()
                ds_issue_occ: collections.Counter[str] = collections.Counter()
                ds_non_seg_mnems: collections.Counter[str] = collections.Counter()
                ds_seg_labels: collections.Counter[str] = collections.Counter()
                ds_eh_refusals: collections.Counter[str] = collections.Counter()
                ds_it_refusals: collections.Counter[str] = collections.Counter()
                ds_it_proofs_anon: List[Dict[str, object]] = []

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
                        combined_refused.add(cur)
                    elif st == "impossible":
                        ds_imposs += 1
                        combined_refused.add(cur)
                    else:
                        ds_refused += 1
                        combined_refused.add(cur)
                    ds_it_proven += ni.get("init_tables_proven", 0)
                    ds_it_proofs_anon.extend(ni.get("init_table_proofs_anon", ()))
                    if ni.get("eh_model_accepted"):
                        ds_eh_accepted += 1
                    ds_funclets += len(ni.get("funclets", ()))

                    ns = ni["summary"]
                    if ns is not None:
                        for c in ns["unique_codes"]:
                            ds_issue_nodes[c] += 1
                        ds_issue_occ.update(ns["raw_codes"])
                        ds_non_seg_mnems.update(ns["non_seg_mnems"])
                        ds_seg_labels.update(ns["seg_labels"])
                        ds_eh_refusals.update(ns["eh_refusals"])
                        ds_it_refusals.update(ns["it_refusals"])

                    for nxt in ni["targets"]:
                        if nxt not in visited:
                            queue.append((nxt, depth + 1))

                combined_seen.update(visited)
                if ri["status"] != "unit_ok":
                    combined_refused.add(cb_rva)
                combined_over_graph = combined_over_graph or over_graph
                combined_over_total = combined_over_total or over_total

                closure_ok = (
                    ri["status"] == "unit_ok"
                    and ds_refused == 0
                    and ds_imp_bad == 0
                    and ds_imposs == 0
                    and not over_graph
                    and not over_total
                )
                cb_reports.append({
                    "callback_index": idx,
                    "direct": {
                        "in_pdata": cb_rva in pdata_starts,
                        "aligned_16": (cb_rva % 16 == 0),
                        "status": ri["status"],
                        "compatible_alone": (ri["status"] == "unit_ok"),
                        "instruction_count": ri.get("insn_count", 0),
                        "stack_reach_bytes": ri.get("reach", 0),
                        "exceeds_callback_reach_limit": (ri.get("reach", 0) > CALLBACK_REACH_LIMIT),
                        "init_tables_proven": ri.get("init_tables_proven", 0),
                        "init_table_proofs_anon": ri.get("init_table_proofs_anon", []),
                        "init_table_refusal_categories": dict(rs["it_refusals"].most_common()) if rs else {},
                        "eh_model_accepted": ri.get("eh_model_accepted", False),
                        "eh_metadata_anon": ri.get("eh_meta_anon"),
                        "eh_refusal_categories": dict(rs["eh_refusals"].most_common()) if rs else {},
                        "direct_target_count": len(ri["targets"]),
                        "cleanup_funclet_count": len(ri["funclets"]),
                        "issue_counts_by_code": dict(sorted(rs["raw_codes"].items())) if rs else {},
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
                        "init_tables_proven_count": ds_it_proven,
                        "init_table_proofs_anon_sample": ds_it_proofs_anon[:20],
                        "eh_model_accepted_count": ds_eh_accepted,
                        "cleanup_funclets_encountered": ds_funclets,
                        "refused_unique_nodes_by_issue_code": dict(ds_issue_nodes.most_common()),
                        "issue_occurrences_by_code": dict(ds_issue_occ.most_common()),
                        "eh_refusal_categories": dict(ds_eh_refusals.most_common()),
                        "init_table_refusal_categories": dict(ds_it_refusals.most_common()),
                        "unsupported_non_seg_mnemonics_top20": dict(ds_non_seg_mnems.most_common(20)),
                        "unsupported_seg_labels": dict(ds_seg_labels.most_common()),
                    },
                    "strict_closure_compatible": closure_ok,
                })

    if hasattr(image, "_rv2_fast_dp"):
        delattr(image, "_rv2_fast_dp")
    del image, ro_cache, prog
    gc.collect()

    all_ok = all(r["strict_closure_compatible"] for r in cb_reports)
    return {
        "configuration": label,
        "note": note,
        "options": {
            "enable_tls": True,
            "allow_callbacks_deferred": False,
            "dynamic_calls": False,
            "trap_insns": trap_insns,
            "allow_eh_no_unwind": False,
            "chained_unwind": True,
            "noop_hints": False,
            "eh_model": eh_model_active,
            "init_tables": init_tables_active,
            "rules": None,
        },
        "both_callbacks_closure_compatible": all_ok,
        "callbacks_compatible_alone_count": sum(1 for r in cb_reports if r["direct"]["compatible_alone"]),
        "callbacks_closure_compatible_count": sum(1 for r in cb_reports if r["strict_closure_compatible"]),
        "combined_unique_nodes_visited": len(combined_seen),
        "combined_unique_refused_or_bad_nodes": len(combined_refused),
        "combined_over_graph_node_limit": combined_over_graph,
        "combined_over_total_node_cap": combined_over_total,
        "callbacks": cb_reports,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
    }


def _wrap_init_table_with_reason_sink(it_mod, base_cls: type, sink: Dict[int, Dict[int, str]]) -> type:
    """Wrap init-tables analyzer strictly unmodified in proof logic while recording refusal reasons."""
    wrapped = it_mod._make_init_table_analyzer(base_cls)

    class _ObservedInitTableAnalyzer(wrapped):
        def _decode(self, fn) -> None:
            super()._decode(fn)
            sites = [
                r for r, i in fn.insns.items()
                if i.mnemonic == "call" and i.operands and i.operands[0].type != it_mod.cs.X86_OP_IMM
            ]
            if not sites:
                return
            proven = set((getattr(fn, "init_tables", None) or {}).keys())
            unproven = [r for r in sites if r not in proven]
            if not unproven:
                return
            prover = it_mod._InitTableProver(self.image, fn, self._entries())
            _proofs, reasons = prover.analyze(unproven)
            if reasons:
                sink[fn.rva] = reasons

    return _ObservedInitTableAnalyzer


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = mv3._fail_closed_target()

    # Load isolated sibling modules read-only (zero sibling edits).
    it_mod = _load_isolated(INIT_TABLES_PATH, "_reassess_init_tables")
    eh_mod = _load_isolated(EH_MODEL_PATH, "_reassess_eh_model")
    it_mod.v3.set_pause(True)
    eh_mod.v3.set_pause(True)

    # 1. Baseline: registry-v3 strict non-deferred TLS (trap_insns=False).
    base_res = _run_config(
        label="baseline_v3_strict",
        exe_path=exe_path,
        v3_mod=it_mod.v3,
        an_cls=it_mod.v3.Analyzer,
        trap_insns=False,
        eh_model_active=False,
        init_tables_active=False,
        note="Prior baseline configuration: registry-v3 strict non-deferred TLS (trap_insns=False).",
    )

    # 2. init-tables ONLY (strict non-deferred TLS, trap_insns=False, dynamic_calls=False).
    it_sink: Dict[int, Dict[int, str]] = {}
    it_an_cls = _wrap_init_table_with_reason_sink(it_mod, it_mod.v3.Analyzer, it_sink)
    it_res = _run_config(
        label="init_tables_only",
        exe_path=exe_path,
        v3_mod=it_mod.v3,
        an_cls=it_an_cls,
        trap_insns=False,
        eh_model_active=False,
        init_tables_active=True,
        it_refusal_sink=it_sink,
        note="Individual init-tables assessment on strict non-deferred TLS (no eh-model, trap_insns=False).",
    )

    # 3. eh-model ONLY (strict non-deferred TLS, trap_insns=True required by eh-model, no init-tables).
    eh_meta_fn = lambda img, rva: _inspect_eh_metadata_anonymous(eh_mod, img, rva)  # noqa: E731
    eh_res = _run_config(
        label="eh_model_only",
        exe_path=exe_path,
        v3_mod=eh_mod.v3,
        an_cls=eh_mod.Analyzer,
        trap_insns=True,
        eh_model_active=True,
        init_tables_active=False,
        eh_index_for_funclets=True,
        eh_meta_fn=eh_meta_fn,
        note="Individual eh-model assessment (requires trap_insns=True; no init-tables, allow_eh_no_unwind=False).",
    )

    # 4. Combined analysis-only composition: eh-model + init-tables (trap_insns=True, dynamic_calls=False).
    comb_sink: Dict[int, Dict[int, str]] = {}
    comb_an_cls = _wrap_init_table_with_reason_sink(it_mod, eh_mod.Analyzer, comb_sink)
    comb_res = _run_config(
        label="combined_eh_model_plus_init_tables_analysis_only",
        exe_path=exe_path,
        v3_mod=eh_mod.v3,
        an_cls=comb_an_cls,
        trap_insns=True,
        eh_model_active=True,
        init_tables_active=True,
        it_refusal_sink=comb_sink,
        eh_index_for_funclets=True,
        eh_meta_fn=eh_meta_fn,
        note="Analysis-only in-memory composition of eh-model + init-tables (trap_insns=True required by eh-model; eh_model.Program does not expose pluggable analyzer_class).",
    )

    elapsed_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "registry_v3_tls_callbacks_init_tables_eh_model_reassessment",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
        },
        "guarantees": {
            "code_generation_performed": False,
            "linking_performed": False,
            "execution_performed": False,
            "full_census_performed": False,
            "conditional_rules_used": False,
            "dynamic_dispatch_used": False,
            "deferred_callbacks_used": False,
            "ignored_exceptions_used": False,
            "noop_hints_used": False,
            "previous_report_preserved": "aggregate_report_v3_tls_callbacks.json",
        },
        "module_versions": {
            "registry_v3": eh_mod.v3.API_VERSION,
            "init_tables": it_mod.API_VERSION,
            "eh_model": eh_mod.API_VERSION,
        },
        "summary": {
            "baseline_v3_strict_compatible": base_res["both_callbacks_closure_compatible"],
            "init_tables_only_compatible": it_res["both_callbacks_closure_compatible"],
            "init_tables_only_alone_count": it_res["callbacks_compatible_alone_count"],
            "eh_model_only_compatible": eh_res["both_callbacks_closure_compatible"],
            "eh_model_only_alone_count": eh_res["callbacks_compatible_alone_count"],
            "combined_analysis_only_compatible": comb_res["both_callbacks_closure_compatible"],
            "combined_analysis_only_alone_count": comb_res["callbacks_compatible_alone_count"],
            "combined_analysis_only_closure_count": comb_res["callbacks_closure_compatible_count"],
            "note_eh_model_requires_trap_insns": True,
        },
        "configurations": {
            "baseline_v3_strict": base_res,
            "init_tables_only": it_res,
            "eh_model_only": eh_res,
            "combined_eh_model_plus_init_tables_analysis_only": comb_res,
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
        f"base={base_res['callbacks_closure_compatible_count']}/2 "
        f"it={it_res['callbacks_closure_compatible_count']}/2 "
        f"eh={eh_res['callbacks_closure_compatible_count']}/2 "
        f"combined={comb_res['callbacks_closure_compatible_count']}/2 "
        f"elapsed={elapsed_s}s rss={rss_mib} MiB hygiene={hyg['passed']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
