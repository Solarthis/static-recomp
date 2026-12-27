#!/usr/bin/env python3
"""Lightweight metadata-only recheck of the first mandatory PE TLS callback with eh4-model simple noexcept.

Metadata-only:
  - Verifies launcher-state.json path and pinned SHA-256 before read-only access.
  - Parses ONLY callback 1's unwind/FH4 metadata with Eh4Index(allow_noexcept=False) and
    Eh4Index(allow_noexcept=True).
  - Does NOT instantiate Program, decode instructions, traverse callees, run a full scan,
    generate code, compile, link, or execute anything.
  - Explicitly distinguishes metadata acceptance from actual direct/closure compatibility
    and synthetic-only validation from authentic MSVC validation.
  - Preserves all previous reports untouched. Zero RVAs, addresses, names, bytes, hex, or
    raw diagnostic strings retained.
"""

from __future__ import annotations

import gc
import importlib.util
import json
import pathlib
import resource
import struct
import sys
import time
from typing import Dict, Optional, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
EH4_MODEL_PATH = RECOMP_DIR / "eh4-model" / "eh4_model.py"
OUTPUT_PATH = HERE / "aggregate_report_v3_tls_cb1_noexcept_meta.json"

sys.path.insert(0, str(HERE))
import measure_v3_coverage as mv3  # noqa: E402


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


def _bucket_reason(detail: str) -> str:
    d = (detail or "").lower()
    if "reserved bit" in d:
        return "fh4_reserved_bit_set"
    if "iscatch=1" in d:
        return "fh4_is_catch"
    if "isseparated=1" in d:
        return "fh4_is_separated"
    if "tryblockmap=1" in d:
        return "fh4_has_try_blocks"
    if "noexcept flag set" in d:
        return "fh4_noexcept_flag"
    if "noexcept function with unwind map" in d:
        return "fh4_noexcept_with_unwind_map"
    if "non-empty state" in d:
        return "fh4_noexcept_nonempty_state"
    if "ehs=0" in d:
        return "fh4_non_synchronous_eha"
    if "bbt flags" in d:
        return "fh4_nonzero_bbt_flags"
    if "unwindmap=0" in d:
        return "fh4_no_unwind_map"
    if "iptostatemap4" in d:
        if "not strictly ascending" in d:
            return "fh4_ip_map_not_ascending"
        if "outside function" in d:
            return "fh4_ip_map_outside_func"
        return "fh4_bad_ip_map"
    if "writable section" in d:
        return "fh4_metadata_in_writable_section"
    if "base relocation" in d:
        return "fh4_metadata_relocated"
    if "non-immutable" in d or "loader-patched" in d:
        return "fh4_metadata_non_immutable"
    if "readunsigned" in d or "readint" in d:
        return "fh4_varint_decode_error"
    if "stack still moves after the frame register" in d:
        return "fh4_frame_moves_after_set"
    if "frame register" in d:
        return "fh4_bad_frame_register_unwind"
    if "missing or not aligned" in d:
        return "misaligned_or_missing_table"
    return "other_eh4_refusal"


def _peek_ip_map_presence(eh4_mod, image, unwind, rf) -> Dict[str, object]:
    """Check anonymously whether dispIPtoStateMap is zero on a simple noexcept FuncInfo4."""
    try:
        count = unwind._bytes(rf.unwind, 4)[2]
        ptr_rva = rf.unwind + 4 + 2 * (count + 1 & ~1) + 4
        if ptr_rva & 3 or not ptr_rva:
            return {"readable": False}
        fi_rva, = struct.unpack("<i", unwind._bytes(ptr_rva, 4))
        blob, max_len = eh4_mod._check_imm_slice(image, unwind, fi_rva, 1, "FuncInfo4")
        hdr = blob[0]
        pos = 1
        if hdr & eh4_mod.FH4_BBT:
            _, pos = eh4_mod.read_unsigned(blob, pos, max_len)
        if (hdr & eh4_mod.FH4_NO_EXCEPT) and not (hdr & eh4_mod.FH4_UNWIND_MAP):
            ip_rva, _pos = eh4_mod.read_int(blob, pos, max_len)
            return {
                "readable": True,
                "ip_map_disp_is_zero": (ip_rva == 0),
                "is_catch": bool(hdr & eh4_mod.FH4_IS_CATCH),
                "is_separated": bool(hdr & eh4_mod.FH4_IS_SEPARATED),
                "has_bbt": bool(hdr & eh4_mod.FH4_BBT),
                "has_unwind_map": bool(hdr & eh4_mod.FH4_UNWIND_MAP),
                "has_try_block_map": bool(hdr & eh4_mod.FH4_TRY_BLOCK_MAP),
                "is_ehs": bool(hdr & eh4_mod.FH4_EHS),
                "is_noexcept": bool(hdr & eh4_mod.FH4_NO_EXCEPT),
                "has_reserved_bit": bool(hdr & eh4_mod.FH4_RESERVED),
            }
        return {"readable": True, "is_simple_noexcept_header": False}
    except Exception:
        return {"readable": False}


def _check_mode(eh4_mod, image, cb1_rva: int, pdata_starts, *, allow_noexcept: bool) -> Dict[str, object]:
    idx = eh4_mod.Eh4Index(image, allow_noexcept=allow_noexcept)
    rf = image.runtime_function(cb1_rva)
    out: Dict[str, object] = {
        "eh4_model": True,
        "eh4_noexcept": allow_noexcept,
        "in_pdata": cb1_rva in pdata_starts,
        "aligned_16": (cb1_rva % 16 == 0),
    }
    if rf is None:
        out.update(metadata_accepted=False, metadata_refusal_kind="missing_pdata", metadata_refusal_category="not_in_pdata")
        return out
    info = idx.unwind.info(rf)
    out["unwind_flags"] = int(info.flags)
    out["has_handler"] = (info.handler is not None)
    out["handler_kind"] = _bucket_handler(idx.handler_name(info.handler)) if info.handler else "none"
    if allow_noexcept and out["handler_kind"] == "cxx_frame_handler4":
        out["header_anon"] = _peek_ip_map_presence(eh4_mod, image, idx.unwind, rf)
    try:
        parsed = idx.function(rf)
        out.update({
            "metadata_accepted": True,
            "metadata_refusal_kind": None,
            "metadata_refusal_category": None,
            "format": getattr(parsed, "format", "fh3"),
            "is_noexcept": bool(getattr(parsed, "is_noexcept", False)),
            "frame_depth_bytes": int(parsed.depth),
            "has_frame_register": (parsed.frame is not None),
            "unwind_state_count": len(parsed.unwind),
            "cleanup_funclet_count": len(parsed.funclets),
            "ip_map_entry_count": len(parsed.ips),
            "ip_map_all_states_minus_one": all(s == -1 for _, s in parsed.ips),
        })
    except eh4_mod.Unsupported as exc:
        out.update({
            "metadata_accepted": False,
            "metadata_refusal_kind": "eh_unsupported",
            "metadata_refusal_category": _bucket_reason(str(exc)),
        })
    except eh4_mod.BadUnwind as exc:
        out.update({
            "metadata_accepted": False,
            "metadata_refusal_kind": "bad_unwind",
            "metadata_refusal_category": _bucket_reason(str(exc)),
        })
    return out


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = mv3._fail_closed_target()
    eh4_mod = _load_isolated(EH4_MODEL_PATH, "_recheck_eh4_noexcept")

    image = eh4_mod.PEImage(exe_path)
    tls_info = eh4_mod.v3.get_tls_info(image, allow_callbacks_deferred=False)
    if tls_info is None or isinstance(tls_info, Exception) or not tls_info.callbacks:
        raise RuntimeError("TLS callbacks missing or invalid")
    cb1_rva = tls_info.callbacks[0]
    pdata_starts = {rf.begin for rf in image.runtime_functions}

    off_res = _check_mode(eh4_mod, image, cb1_rva, pdata_starts, allow_noexcept=False)
    on_res = _check_mode(eh4_mod, image, cb1_rva, pdata_starts, allow_noexcept=True)

    del image
    gc.collect()

    elapsed_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "registry_v3_tls_callback1_eh4_noexcept_metadata_recheck",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
        },
        "guarantees": {
            "scope": "first_required_tls_callback_metadata_only",
            "metadata_only": True,
            "program_instantiated": False,
            "instruction_decoding_performed": False,
            "downstream_closure_analyzed": False,
            "full_scan_performed": False,
            "code_generation_performed": False,
            "compilation_performed": False,
            "linking_performed": False,
            "execution_performed": False,
            "bypass_or_relaxed_assumptions": False,
            "previous_reports_preserved": [
                "aggregate_report_v3_tls_callbacks.json",
                "aggregate_report_v3_tls_reassess.json",
                "aggregate_report_v3_tls_cb1_eh4.json",
            ],
        },
        "validation_scope": {
            "eh4_model_api_version": eh4_mod.API_VERSION,
            "authentic_msvc_tested": False,
            "model_validation_status": "synthetic_only_original_fixture",
        },
        "verdict_distinction": {
            "default_noexcept_off_metadata_accepted": off_res["metadata_accepted"],
            "opt_in_noexcept_on_metadata_accepted": on_res["metadata_accepted"],
            "actual_direct_compatibility_checked": False,
            "actual_closure_compatibility_checked": False,
            "validated_authentic_msvc_behavior": False,
        },
        "results": {
            "default_eh4_noexcept_off": off_res,
            "opt_in_eh4_noexcept_on": on_res,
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
        f"Wrote {OUTPUT_PATH}; off_meta={off_res['metadata_accepted']} "
        f"on_meta={on_res['metadata_accepted']} "
        f"elapsed={elapsed_s}s rss={rss_mib} MiB hygiene={hyg['passed']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
