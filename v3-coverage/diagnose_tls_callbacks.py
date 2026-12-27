#!/usr/bin/env python3
"""Focused strict offline diagnostic for the mandatory PE TLS startup callbacks.

Uses registry-v3 with enable_tls=True and allow_callbacks_deferred=False (strict mode:
dynamic_calls=False, trap_insns=False, allow_eh_no_unwind=False, noop_hints=False,
chained_unwind=True). NO conditional rules, skipping, bypass, weakening, code generation,
linking, execution, or full census.

Outputs strictly anonymous counts and issue classes only, separating direct (callback root)
from downstream (transitive callees/imports). Zero RVAs, addresses, names, bytes, code,
or raw diagnostic strings are retained.
"""

from __future__ import annotations

import collections
import gc
import json
import pathlib
import resource
import sys
import time
from typing import Dict, List, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure_v3_coverage as mv3  # noqa: E402

OUTPUT_PATH = HERE / "aggregate_report_v3_tls_callbacks.json"
MAX_GRAPH_NODES = 2048
MAX_TOTAL_NODES = 10000
CALLBACK_REACH_LIMIT = 0x28


def _true_targets(fn) -> List[int]:
    """Return true code/import targets without synthetic tls_callbacks self/peer edges."""
    for base in type(fn).__mro__[1:]:
        prop = base.__dict__.get("targets")
        if isinstance(prop, property) and prop.fget is not None:
            return list(prop.fget(fn))
    cb_edges = set(getattr(fn, "tls_callbacks", ()))
    return [t for t in fn.targets if t not in cb_edges]


def _extract_issue_summary(fn, issues) -> Dict[str, object]:
    raw_codes: collections.Counter[str] = collections.Counter()
    unique_codes: Set[str] = set()
    non_seg_mnems: collections.Counter[str] = collections.Counter()
    seg_labels: collections.Counter[str] = collections.Counter()
    code_addr_kinds: collections.Counter[str] = collections.Counter()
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
        elif iss.code == "code_address":
            d = (iss.detail or "").lower()
            if "no leaf entry:" in d:
                code_addr_kinds["no_leaf_entry"] += 1
            elif "store" in d or "escape" in d:
                code_addr_kinds["escape_store"] += 1
            elif "live at call" in d or "passed to call" in d:
                code_addr_kinds["live_into_call"] += 1
            elif "live at ret" in d or "returns code value" in d:
                code_addr_kinds["live_out_at_ret"] += 1
            else:
                code_addr_kinds["other"] += 1

    return {
        "raw_codes": raw_codes,
        "unique_codes": frozenset(unique_codes),
        "non_seg_mnems": non_seg_mnems,
        "seg_labels": seg_labels,
        "code_addr_kinds": code_addr_kinds,
    }


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = mv3._fail_closed_target()
    rv3 = mv3._load_registry_v3(with_crypto=False)
    rv3.set_pause(True)

    opts = rv3.Options(
        trap_insns=False,
        allow_eh_no_unwind=False,
        chained_unwind=True,
        noop_hints=False,
    )

    image = rv3.PEImage(exe_path)
    tls_info = rv3.get_tls_info(image, allow_callbacks_deferred=False)
    tls_error = isinstance(tls_info, Exception)
    if tls_error or tls_info is None:
        raise RuntimeError("TLS directory missing or invalid in strict mode")

    cb_rvas = list(tls_info.callbacks)
    cb_set = set(cb_rvas)
    pdata_starts = {rf.begin for rf in image.runtime_functions}
    ro_cache = mv3._build_ro_region_cache(rv3, image)
    mv = rv3.cb.mv

    with mv3._mode(opts) if hasattr(mv3, "_mode") else rv3._mode(opts), rv3.rv2._tls_mode(True, False):
        base_an_cls = rv3._analyzer_class(
            enable_tls=True,
            enable_leaves=True,
            allow_callbacks_deferred=False,
        )
        strict_fast_dp = mv3._make_cached_dp(base_an_cls, image, ro_cache, mv, allow_mutable_reloc=False)
        image._rv2_fast_dp = strict_fast_dp
        cached_an_cls = type(
            "CachedStrictTLSDiag",
            (base_an_cls,),
            {"_data_problem": strict_fast_dp, "rv3_options": opts},
        )
        # Instantiate Program solely to access prog.imports and prog._an (NO _make/translate/compile/link!).
        prog = rv3.Program(
            image,
            analyzer_class=cached_an_cls,
            dynamic_calls=False,
            enable_tls=True,
            enable_leaves=True,
            allow_callbacks_deferred=False,
            trap_insns=False,
            allow_eh_no_unwind=False,
            chained_unwind=True,
            noop_hints=False,
            max_args=mv3.WIDE_MAX_ARGS,
            optimize=True,
            rules=None,
        )
        imp_tbl = prog.imports
        an = prog._an
        assert an.tls_enabled is True, "tls_enabled must be True"
        assert an.tls_deferred is False, "tls_deferred must be False (strict non-deferred)"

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
                    info = {"status": "import_ok", "targets": (), "summary": None}
                else:
                    info = {
                        "status": "import_unsupported",
                        "targets": (),
                        "summary": {
                            "raw_codes": collections.Counter({"unknown_import": 1}),
                            "unique_codes": frozenset({"unknown_import"}),
                            "non_seg_mnems": collections.Counter(),
                            "seg_labels": collections.Counter(),
                            "code_addr_kinds": collections.Counter(),
                        },
                    }
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = {
                    "status": "impossible",
                    "targets": (),
                    "summary": {
                        "raw_codes": collections.Counter({"impossible_target": 1}),
                        "unique_codes": frozenset({"impossible_target"}),
                        "non_seg_mnems": collections.Counter(),
                        "seg_labels": collections.Counter(),
                        "code_addr_kinds": collections.Counter(),
                    },
                }
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_NODES:
                return {"status": "over_total_cap", "targets": (), "summary": None}

            fn = an.function(rva)
            true_tgts = tuple(sorted(set(_true_targets(fn))))
            reach = int(getattr(fn, "reach", 0))
            in_count = len(getattr(fn, "insns", ()))
            call_count = len(getattr(fn, "calls", ()))
            ptr_call_count = len(getattr(fn, "pointer_calls", ()))
            tail_count = len(getattr(fn, "tails", ()))
            ptr_tail_count = len(getattr(fn, "pointer_tails", ()))
            switch_count = len(getattr(fn, "switches", ()))
            ut_handler = getattr(fn, "ut_handler", None) is not None
            ut_frags = len(getattr(fn, "ut_fragments", {}) or {})
            has_issues = bool(fn.issues)
            summary = _extract_issue_summary(fn, fn.issues)
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            an.functions.pop(rva, None)

            info = {
                "status": "refused" if has_issues else "unit_ok",
                "targets": true_tgts,
                "summary": summary,
                "reach": reach,
                "insn_count": in_count,
                "call_count": call_count,
                "ptr_call_count": ptr_call_count,
                "tail_count": tail_count,
                "ptr_tail_count": ptr_tail_count,
                "switch_count": switch_count,
                "has_eh_handler": ut_handler,
                "split_fragment_count": ut_frags,
                "dedup_codes": mv3._dedup_codes(
                    [type("_I", (), {"code": c})() for c in summary["unique_codes"]]
                ) if has_issues else (),
            }
            node_cache[rva] = info
            return info

        with mv3._install_ro_cache(rv3, image, ro_cache), mv3._cache_gpr_writes(rv3):
            per_callback_reports = []
            combined_seen: Set[int] = set()
            combined_refused_nodes: Set[int] = set()
            combined_over_graph = False
            combined_over_total = False

            for idx, cb_rva in enumerate(cb_rvas, 1):
                root_info = _analyze_node(cb_rva)
                rs = root_info["summary"]
                direct_tgts = root_info["targets"]
                direct_code = sum(1 for t in direct_tgts if t not in imp_tbl and _possible(t))
                direct_imp_ok = sum(1 for t in direct_tgts if t in imp_tbl and imp_tbl[t].supported)
                direct_imp_bad = sum(1 for t in direct_tgts if t in imp_tbl and not imp_tbl[t].supported)
                direct_imp_imposs = sum(1 for t in direct_tgts if t not in imp_tbl and not _possible(t))
                direct_calls_peer = any(t in cb_set and t != cb_rva for t in direct_tgts)

                # Bounded BFS over true downstream targets (explicitly continuing through refused nodes
                # up to MAX_GRAPH_NODES so we diagnose ALL downstream blockers, not just the first!).
                visited: Set[int] = {cb_rva}
                queue: collections.deque[Tuple[int, int]] = collections.deque((t, 1) for t in direct_tgts)
                downstream_ok = 0
                downstream_refused = 0
                downstream_imp_ok = 0
                downstream_imp_bad = 0
                downstream_impossible = 0
                downstream_calls_peer = direct_calls_peer
                max_depth = 0
                cycles = 0
                over_graph = False
                over_total = False
                ds_issue_nodes: collections.Counter[str] = collections.Counter()
                ds_issue_occ: collections.Counter[str] = collections.Counter()
                ds_dedup_nodes: collections.Counter[str] = collections.Counter()
                ds_non_seg_mnems: collections.Counter[str] = collections.Counter()
                ds_seg_labels: collections.Counter[str] = collections.Counter()
                ds_code_addr_kinds: collections.Counter[str] = collections.Counter()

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
                    if cur in cb_set and cur != cb_rva:
                        downstream_calls_peer = True

                    ni = _analyze_node(cur)
                    st = ni["status"]
                    if st == "over_total_cap":
                        over_total = True
                        break
                    if st == "unit_ok":
                        downstream_ok += 1
                    elif st == "import_ok":
                        downstream_imp_ok += 1
                    elif st == "import_unsupported":
                        downstream_imp_bad += 1
                        combined_refused_nodes.add(cur)
                    elif st == "impossible":
                        downstream_impossible += 1
                        combined_refused_nodes.add(cur)
                    else:
                        downstream_refused += 1
                        combined_refused_nodes.add(cur)

                    ns = ni["summary"]
                    if ns is not None and ns["unique_codes"]:
                        for c in ns["unique_codes"]:
                            ds_issue_nodes[c] += 1
                        ds_issue_occ.update(ns["raw_codes"])
                        for c in ni.get("dedup_codes", ns["unique_codes"]):
                            ds_dedup_nodes[c] += 1
                        ds_non_seg_mnems.update(ns["non_seg_mnems"])
                        ds_seg_labels.update(ns["seg_labels"])
                        ds_code_addr_kinds.update(ns["code_addr_kinds"])

                    for nxt in ni["targets"]:
                        if nxt not in visited:
                            queue.append((nxt, depth + 1))

                combined_seen.update(visited)
                if root_info["status"] != "unit_ok":
                    combined_refused_nodes.add(cb_rva)
                combined_over_graph = combined_over_graph or over_graph
                combined_over_total = combined_over_total or over_total

                # Also note a strict closure verdict: compatible iff root ok, zero downstream refused/bad/impossible,
                # and not truncated by any node cap.
                closure_ok = (
                    root_info["status"] == "unit_ok"
                    and downstream_refused == 0
                    and downstream_imp_bad == 0
                    and downstream_impossible == 0
                    and not over_graph
                    and not over_total
                )

                per_callback_reports.append({
                    "callback_index": idx,
                    "direct": {
                        "in_pdata": cb_rva in pdata_starts,
                        "aligned_16": (cb_rva % 16 == 0),
                        "status": root_info["status"],
                        "compatible_alone": (root_info["status"] == "unit_ok"),
                        "instruction_count": root_info.get("insn_count", 0),
                        "stack_reach_bytes": root_info.get("reach", 0),
                        "callback_reach_limit_bytes": CALLBACK_REACH_LIMIT,
                        "exceeds_callback_reach_limit": (root_info.get("reach", 0) > CALLBACK_REACH_LIMIT),
                        "direct_call_sites": root_info.get("call_count", 0),
                        "indirect_call_sites": root_info.get("ptr_call_count", 0),
                        "direct_tail_sites": root_info.get("tail_count", 0),
                        "indirect_tail_sites": root_info.get("ptr_tail_count", 0),
                        "switch_sites": root_info.get("switch_count", 0),
                        "has_eh_handler": root_info.get("has_eh_handler", False),
                        "split_fragment_count": root_info.get("split_fragment_count", 0),
                        "direct_target_counts": {
                            "total": len(direct_tgts),
                            "code_callees": direct_code,
                            "supported_imports": direct_imp_ok,
                            "unsupported_imports": direct_imp_bad,
                            "impossible_targets": direct_imp_imposs,
                            "calls_other_callback": direct_calls_peer,
                        },
                        "issue_counts_by_code": dict(sorted(rs["raw_codes"].items())) if rs else {},
                        "dedup_issue_classes": list(root_info.get("dedup_codes", ())),
                        "unsupported_non_seg_mnemonics": dict(rs["non_seg_mnems"].most_common()) if rs else {},
                        "unsupported_seg_labels": dict(rs["seg_labels"].most_common()) if rs else {},
                        "code_address_kinds": dict(rs["code_addr_kinds"].most_common()) if rs else {},
                    },
                    "downstream": {
                        "bounded_max_graph_nodes": MAX_GRAPH_NODES,
                        "over_graph_node_limit": over_graph,
                        "over_total_node_cap": over_total,
                        "nodes_visited_excluding_self": max(0, len(visited) - 1),
                        "max_depth_reached": max_depth,
                        "cycles_encountered": cycles,
                        "reaches_other_callback": downstream_calls_peer,
                        "unit_ok_count": downstream_ok,
                        "refused_unit_count": downstream_refused,
                        "supported_import_count": downstream_imp_ok,
                        "unsupported_import_count": downstream_imp_bad,
                        "impossible_target_count": downstream_impossible,
                        "refused_unique_nodes_by_issue_code": dict(ds_issue_nodes.most_common()),
                        "issue_occurrences_by_code": dict(ds_issue_occ.most_common()),
                        "refused_unique_nodes_by_dedup_class": dict(ds_dedup_nodes.most_common()),
                        "unsupported_non_seg_mnemonics_top20": dict(ds_non_seg_mnems.most_common(20)),
                        "unsupported_seg_labels": dict(ds_seg_labels.most_common()),
                        "code_address_kinds": dict(ds_code_addr_kinds.most_common()),
                    },
                    "strict_closure_compatible": closure_ok,
                })

    # Clean up hooks and memory.
    if hasattr(image, "_rv2_fast_dp"):
        delattr(image, "_rv2_fast_dp")
    del image, ro_cache, prog
    gc.collect()

    elapsed_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    all_ok = all(r["strict_closure_compatible"] for r in per_callback_reports)
    report = {
        "schema_version": 1,
        "report_kind": "registry_v3_strict_tls_callbacks_diagnostic",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
        },
        "analysis_mode": {
            "translator": "registry_v3",
            "api_version": rv3.API_VERSION,
            "enable_tls": True,
            "allow_callbacks_deferred": False,
            "enable_leaves": True,
            "dynamic_calls": False,
            "trap_insns": False,
            "allow_eh_no_unwind": False,
            "chained_unwind": True,
            "noop_hints": False,
            "rules": None,
            "code_generation_performed": False,
            "linking_performed": False,
            "execution_performed": False,
        },
        "tls_directory_anonymous_summary": {
            "has_tls_directory": True,
            "tls_parse_error": False,
            "tls_callback_status": str(tls_info.callback_status),
            "tls_raw_size_bytes": int(tls_info.raw_size),
            "tls_zero_fill_bytes": int(tls_info.zero_fill),
            "tls_total_size_bytes": int(tls_info.total_size),
            "tls_index_raw_nonzero": bool(tls_info.index_raw_nonzero),
            "tls_callback_count": len(cb_rvas),
            "tls_callbacks_distinct_count": len(cb_set),
            "tls_callbacks_in_pdata_count": sum(1 for r in cb_rvas if r in pdata_starts),
            "tls_callbacks_aligned_16_count": sum(1 for r in cb_rvas if r % 16 == 0),
        },
        "verdict": {
            "both_callbacks_statically_compatible_strict_non_deferred": all_ok,
            "callbacks_compatible_alone_count": sum(1 for r in per_callback_reports if r["direct"]["compatible_alone"]),
            "callbacks_closure_compatible_count": sum(1 for r in per_callback_reports if r["strict_closure_compatible"]),
            "combined_unique_nodes_visited": len(combined_seen),
            "combined_unique_refused_or_bad_nodes": len(combined_refused_nodes),
            "combined_over_graph_node_limit": combined_over_graph,
            "combined_over_total_node_cap": combined_over_total,
            "bounds": {
                "max_graph_nodes_per_callback": MAX_GRAPH_NODES,
                "max_total_unique_nodes": MAX_TOTAL_NODES,
            },
        },
        "callbacks": per_callback_reports,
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
        f"Wrote {OUTPUT_PATH}; compatible={all_ok} "
        f"alone={report['verdict']['callbacks_compatible_alone_count']}/{len(cb_rvas)} "
        f"closure={report['verdict']['callbacks_closure_compatible_count']}/{len(cb_rvas)} "
        f"nodes={len(combined_seen)} refused={len(combined_refused_nodes)} "
        f"elapsed={elapsed_s}s rss={rss_mib} MiB hygiene={hyg['passed']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
