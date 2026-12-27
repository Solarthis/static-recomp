#!/usr/bin/env python3
"""Reproducible full-range read-only census driver for static-recomp/census/.

Extends static-recomp/coverage (read-only) and static-recomp/inventory
(read-only) across all validated PE32+ .pdata ranges of the one verified local
Florida Driving Sim executable (`game_scarlett_master.exe`).

Safety & hygiene guarantees:
- Verifies target path against Florida Driving Sim launcher-state.json and
  SHA-256 against static-recomp/coverage/aggregate_report.json.
- Never executes, links, or modifies the game executable or launcher.
- Streams validated .pdata descriptors in-memory over an anonymous stdin pipe
  to `build/census_scan` (never writes RVAs/offsets/bytes to disk).
- Cross-checks a deterministic sample against static-recomp/pilot's
  `probe_bytes` API in-memory only.
- Emits strictly aggregate-only JSON (`aggregate_report.json`) with zero game
  bytes, addresses, RVAs, file offsets, operands, disassembly, or lifted code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
INVENTORY_DIR = RECOMP_DIR / "inventory"
COVERAGE_DIR = RECOMP_DIR / "coverage"
PILOT_DIR = RECOMP_DIR / "pilot"
WIN64_DIR = RECOMP_DIR / "win64"

sys.path.insert(0, str(INVENTORY_DIR))
sys.path.insert(0, str(PILOT_DIR))

import inventory  # noqa: E402
import lift_x86_64 as pilot  # noqa: E402

LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = COVERAGE_DIR / "aggregate_report.json"
CENSUS_BIN = HERE / "build" / "census_scan"
CENSUS_MAGIC = 0x43454E31

# Must match enum SectionKind in census_scan.c
SEC_KIND_MAP = {
    ".text": 1,
    ".rdata": 2,
    ".data": 3,
    ".pdata": 4,
    ".tls": 5,
    ".reloc": 6,
    ".voltbl": 7,
    ".xbld": 8,
}

IMAGE_DIRECTORY_ENTRY_IAT = 12


def _read_expected_identity() -> Tuple[pathlib.Path, str]:
    if not LAUNCHER_STATE_PATH.is_file():
        raise RuntimeError(f"missing launcher-state.json: {LAUNCHER_STATE_PATH}")
    if not COVERAGE_REPORT_PATH.is_file():
        raise RuntimeError(f"missing coverage aggregate_report.json: {COVERAGE_REPORT_PATH}")
    lstate = json.loads(LAUNCHER_STATE_PATH.read_text(encoding="utf-8"))
    exe_str = lstate.get("executablePath")
    if not exe_str:
        raise RuntimeError("launcher-state.json missing executablePath")
    exe_path = pathlib.Path(exe_str)
    if not exe_path.is_file():
        raise RuntimeError(f"target executable not found: {exe_path}")

    cov = json.loads(COVERAGE_REPORT_PATH.read_text(encoding="utf-8"))
    expected_sha = cov.get("target_identity", {}).get("sha256", "").lower()
    expected_base = cov.get("target_identity", {}).get("basename", "")
    if not expected_sha or len(expected_sha) != 64:
        raise RuntimeError("coverage aggregate_report.json missing valid sha256")
    if exe_path.name != expected_base:
        raise RuntimeError(f"basename mismatch: {exe_path.name} != {expected_base}")
    return exe_path, expected_sha


def _verify_sha256(exe_path: pathlib.Path, expected_sha: str) -> str:
    h = hashlib.sha256()
    with exe_path.open("rb") as fh:
        while True:
            chunk = fh.read(8 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch: got {actual}, expected {expected_sha}")
    return actual


def _read_pe_sections_and_iat(exe_path: pathlib.Path) -> Tuple[int, List[Tuple[int, int, int, int, int, int]], int, int]:
    """Return (size_of_image, sections[(va, vsize, raw_ptr, raw_size, is_exec, kind)], iat_rva, iat_size)."""
    with exe_path.open("rb") as fh:
        dos = fh.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            raise RuntimeError("invalid MZ header")
        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        fh.seek(e_lfanew)
        pe_sig = fh.read(4)
        if pe_sig != b"PE\x00\x00":
            raise RuntimeError("missing PE signature")
        coff = fh.read(20)
        machine, num_sections, _ts, _sp, _ns, opt_size, _chars = struct.unpack("<HHIIIHH", coff)
        if machine != 0x8664:
            raise RuntimeError(f"unexpected PE machine 0x{machine:04x}")
        opt = fh.read(opt_size)
        opt_magic = struct.unpack_from("<H", opt, 0)[0]
        if opt_magic != 0x020B:
            raise RuntimeError(f"unexpected PE optional magic 0x{opt_magic:04x}")
        size_of_image = struct.unpack_from("<I", opt, 56)[0]
        num_dd = struct.unpack_from("<I", opt, 108)[0]
        iat_rva = iat_size = 0
        if num_dd > IMAGE_DIRECTORY_ENTRY_IAT and len(opt) >= 112 + (IMAGE_DIRECTORY_ENTRY_IAT + 1) * 8:
            iat_rva, iat_size = struct.unpack_from("<II", opt, 112 + IMAGE_DIRECTORY_ENTRY_IAT * 8)

        secs: List[Tuple[int, int, int, int, int, int]] = []
        for _ in range(num_sections):
            sh = fh.read(40)
            name = sh[:8].split(b"\x00", 1)[0].decode("ascii", errors="replace").lower()
            vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", sh, 8)
            chars = struct.unpack_from("<I", sh, 36)[0]
            is_exec = 1 if (chars & 0x20000000) else 0
            kind = SEC_KIND_MAP.get(name, 0)
            secs.append((va, vsize, raw_ptr, raw_size, is_exec, kind))
    return size_of_image, secs, iat_rva, iat_size


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _mask_label(mask: int, names: Sequence[str]) -> str:
    if mask == 0:
        return "<none (accepted)>"
    return " + ".join(names[i] for i in range(len(names)) if (mask >> i) & 1)


def _compute_combo_analytics(
    combos_sparse: List[List[int]],
    names: Sequence[str],
    totals: Dict[str, int],
    *,
    top_n: int = 25,
) -> Dict[str, object]:
    total_r = totals["ranges_scanned"]
    total_b = totals["bytes_scanned"]
    total_i = totals["instructions_decoded"]

    # Sort exact combos by range count descending
    by_ranges = sorted(combos_sparse, key=lambda c: (-c[1], -c[2], c[0]))
    top_by_ranges = [
        {
            "combo": _mask_label(m, names),
            "bit_count": bin(m).count("1"),
            "ranges": r,
            "ranges_pct": _pct(r, total_r),
            "bytes": b,
            "bytes_pct": _pct(b, total_b),
            "instructions": ins,
            "instructions_pct": _pct(ins, total_i),
        }
        for m, r, b, ins in by_ranges[:top_n]
    ]

    by_bytes = sorted(combos_sparse, key=lambda c: (-c[2], -c[1], c[0]))
    top_by_bytes = [
        {
            "combo": _mask_label(m, names),
            "bit_count": bin(m).count("1"),
            "ranges": r,
            "ranges_pct": _pct(r, total_r),
            "bytes": b,
            "bytes_pct": _pct(b, total_b),
            "instructions": ins,
            "instructions_pct": _pct(ins, total_i),
        }
        for m, r, b, ins in by_bytes[:15]
    ]

    # Single-blocker-only ranges (exactly 1 bit set -> immediate marginal unlock!)
    single_only: Dict[str, Dict[str, object]] = {}
    for bit_idx, name in enumerate(names):
        bit_mask = 1 << bit_idx
        r_sum = b_sum = i_sum = 0
        for m, r, b, ins in combos_sparse:
            if m == bit_mask:
                r_sum += r
                b_sum += b
                i_sum += ins
        single_only[name] = {
            "ranges_blocked_solely_by_this": r_sum,
            "ranges_pct": _pct(r_sum, total_r),
            "bytes_blocked_solely_by_this": b_sum,
            "bytes_pct": _pct(b_sum, total_b),
            "instructions_blocked_solely_by_this": i_sum,
            "instructions_pct": _pct(i_sum, total_i),
        }

    # Distribution by number of simultaneous blocker categories per range
    popcount_dist: Dict[str, Dict[str, object]] = {}
    for k in range(len(names) + 1):
        r_sum = b_sum = i_sum = 0
        for m, r, b, ins in combos_sparse:
            if bin(m).count("1") == k:
                r_sum += r
                b_sum += b
                i_sum += ins
        if r_sum > 0:
            popcount_dist[str(k)] = {
                "ranges": r_sum,
                "ranges_pct": _pct(r_sum, total_r),
                "bytes": b_sum,
                "bytes_pct": _pct(b_sum, total_b),
                "instructions": i_sum,
                "instructions_pct": _pct(i_sum, total_i),
            }

    # Pairwise overlap (ranges where both bit i and bit j occur)
    pairwise_overlaps: List[Dict[str, object]] = []
    n_bits = len(names)
    bit_r = [0] * n_bits
    for m, r, _b, _ins in combos_sparse:
        for i in range(n_bits):
            if (m >> i) & 1:
                bit_r[i] += r
    for i in range(n_bits):
        for j in range(i + 1, n_bits):
            r_both = b_both = i_both = 0
            pair = (1 << i) | (1 << j)
            for m, r, b, ins in combos_sparse:
                if (m & pair) == pair:
                    r_both += r
                    b_both += b
                    i_both += ins
            if r_both > 0:
                denom = min(bit_r[i], bit_r[j])
                pairwise_overlaps.append(
                    {
                        "a": names[i],
                        "b": names[j],
                        "ranges": r_both,
                        "ranges_pct": _pct(r_both, total_r),
                        "bytes": b_both,
                        "instructions": i_both,
                        "overlap_coeff_pct": round(100.0 * r_both / denom, 2) if denom else 0.0,
                    }
                )
    pairwise_overlaps.sort(key=lambda d: (-int(d["ranges"]), d["a"], d["b"]))

    return {
        "distinct_nonempty_combos": len(combos_sparse),
        "blocker_count_per_range_distribution": popcount_dist,
        "sole_blocker_unlocks": single_only,
        "top_exact_combos_by_ranges": top_by_ranges,
        "top_exact_combos_by_bytes": top_by_bytes,
        "top_pairwise_overlaps": pairwise_overlaps[:25],
    }


def _compute_unlock_ladder(
    combos_sparse: List[List[int]],
    names: Sequence[str],
    steps: List[Tuple[str, List[str]]],
    totals: Dict[str, int],
) -> List[Dict[str, object]]:
    name_to_bit = {n: i for i, n in enumerate(names)}
    total_r = totals["ranges_scanned"]
    total_b = totals["bytes_scanned"]
    total_i = totals["instructions_decoded"]

    allowed_mask = 0
    prev_r = prev_b = prev_i = 0
    out: List[Dict[str, object]] = []
    for label, add_names in steps:
        for nm in add_names:
            allowed_mask |= 1 << name_to_bit[nm]
        inv = ~allowed_mask
        r_sum = b_sum = i_sum = 0
        for m, r, b, ins in combos_sparse:
            if (m & inv) == 0:
                r_sum += r
                b_sum += b
                i_sum += ins
        out.append(
            {
                "stage": label,
                "newly_assumed_features": add_names,
                "cumulative_ranges": r_sum,
                "cumulative_ranges_pct": _pct(r_sum, total_r),
                "delta_ranges": r_sum - prev_r,
                "cumulative_bytes": b_sum,
                "cumulative_bytes_pct": _pct(b_sum, total_b),
                "delta_bytes": b_sum - prev_b,
                "cumulative_instructions": i_sum,
                "cumulative_instructions_pct": _pct(i_sum, total_i),
                "delta_instructions": i_sum - prev_i,
            }
        )
        prev_r, prev_b, prev_i = r_sum, b_sum, i_sum
    return out


def _cross_validate_with_pilot(
    exe_path: pathlib.Path,
    sample_status_lines: List[str],
    sample_k: int,
) -> Dict[str, object]:
    """Compare C scanner acceptance against pilot.probe_bytes on the deterministic sample."""
    ranges = list(inventory.iter_validated_pdata_ranges(exe_path, require_exec=True, exclude_chained=False))
    n = len(ranges)
    if n == 0 or sample_k <= 0 or not sample_status_lines:
        return {"sample_size": 0, "status": "skipped"}

    c_rows: Dict[int, Tuple[int, int, int]] = {}
    for line in sample_status_lines:
        parts = line.strip().split()
        if len(parts) == 4:
            slot, acc, insns, mask = map(int, parts)
            c_rows[slot] = (acc, insns, mask)

    compared = 0
    accept_agree = 0
    insn_agree = 0
    c_acc_py_rej = 0
    c_rej_py_acc = 0
    disagree_reason_counts: Dict[str, int] = {}

    with exe_path.open("rb") as fh:
        for slot in range(sample_k):
            if slot not in c_rows:
                continue
            idx = ((slot * (n - 1)) // (sample_k - 1)) if sample_k > 1 else (n // 2)
            rng = ranges[idx]
            fh.seek(rng.file_offset)
            buf = fh.read(rng.size)
            rep = pilot.probe_bytes(buf, f"xval_{slot}", base_address=0)
            del buf
            c_acc, c_insns, _c_mask = c_rows[slot]
            py_acc = 1 if rep.supported else 0
            compared += 1
            if c_acc == py_acc:
                accept_agree += 1
            elif c_acc == 1 and py_acc == 0:
                c_acc_py_rej += 1
                reason = rep.errors[0]["mnemonic"] if rep.errors else "<unknown>"
                disagree_reason_counts[f"c_acc_py_rej:{reason}"] = (
                    disagree_reason_counts.get(f"c_acc_py_rej:{reason}", 0) + 1
                )
            else:
                c_rej_py_acc += 1
                disagree_reason_counts["c_rej_py_acc"] = disagree_reason_counts.get("c_rej_py_acc", 0) + 1
            if rep.instruction_count == c_insns or (rep.instruction_count == 0 and c_insns == 0):
                insn_agree += 1

    return {
        "sample_size": compared,
        "acceptance_agreements": accept_agree,
        "acceptance_agreement_pct": _pct(accept_agree, compared),
        "c_accepted_pilot_rejected": c_acc_py_rej,
        "c_rejected_pilot_accepted": c_rej_py_acc,
        "instruction_count_agreements": insn_agree,
        "instruction_count_agreement_pct": _pct(insn_agree, compared),
        "mismatch_categories": disagree_reason_counts,
    }


def _hygiene_check(text: str, allowed_sha256: str) -> Dict[str, object]:
    """Ensure no suspicious target addresses, hex dumps, or raw pointers leaked."""
    scrubbed = text.replace(allowed_sha256, "<SHA256>")
    hex_tokens = re.findall(r"\b0x[0-9a-fA-F]{4,}\b", scrubbed)
    imagebase_hit = "140000000" in scrubbed
    # Ensure no absolute paths to game directory leaked in report
    game_dir_hit = "GTA6" in scrubbed or "CYBERLEEK" in scrubbed or "/Users/" in scrubbed
    return {
        "hex_tokens_found": len(hex_tokens),
        "image_base_present": imagebase_hit,
        "local_path_present": game_dir_hit,
        "passed": (len(hex_tokens) == 0 and not imagebase_hit and not game_dir_hit),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=pathlib.Path, default=HERE / "aggregate_report.json")
    ap.add_argument("--max-range-bytes", type=int, default=4 * 1024 * 1024)
    ap.add_argument("--max-seconds", type=int, default=300)
    ap.add_argument("--xval-samples", type=int, default=1000)
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    exe_path, expected_sha = _read_expected_identity()
    actual_sha = _verify_sha256(exe_path, expected_sha)

    if not args.skip_build and not CENSUS_BIN.is_file():
        subprocess.run([str(HERE / "build.sh")], check=True)

    # Read PE headers + validated .pdata metadata strictly via inventory API (read-only)
    pdata_summary = inventory.summarize_pdata_ranges(exe_path, require_exec=True, exclude_chained=False)
    size_of_image, secs, iat_rva, iat_size = _read_pe_sections_and_iat(exe_path)
    ranges = list(inventory.iter_validated_pdata_ranges(exe_path, require_exec=True, exclude_chained=False))

    # Build binary stdin stream in memory (header + sections + sorted ranges)
    payload = bytearray()
    payload.extend(struct.pack("<IIIIIIII", CENSUS_MAGIC, len(secs), len(ranges), size_of_image, iat_rva, iat_size, 0, 0))
    for va, vsize, raw_ptr, raw_size, is_exec, kind in secs:
        payload.extend(struct.pack("<IIIIII", va, vsize, raw_ptr, raw_size, is_exec, kind))
    for r in ranges:
        flags = (
            (1 if r.has_ehandler else 0)
            | (2 if r.has_uhandler else 0)
            | (4 if r.has_chaininfo else 0)
            | (8 if r.chained_lsb else 0)
        )
        payload.extend(struct.pack("<III", r.begin_rva, r.end_rva, flags))
    del ranges  # free Python objects immediately

    # Run nice single-core bounded C scanner
    with tempfile.NamedTemporaryFile(mode="r+", prefix="census_xval_", suffix=".txt", delete=True) as xtf:
        cmd = [
            "nice", "-n", "15",
            str(CENSUS_BIN),
            "--pe", str(exe_path),
            "--max-range-bytes", str(args.max_range_bytes),
            "--max-seconds", str(args.max_seconds),
        ]
        if args.xval_samples > 0:
            cmd.extend(["--sample-status-k", str(args.xval_samples), "--sample-status-fd", xtf.name])
        proc = subprocess.run(cmd, input=bytes(payload), capture_output=True, check=False)
        del payload
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
            raise RuntimeError(f"census_scan failed with exit code {proc.returncode}")
        xtf.seek(0)
        xval_lines = xtf.readlines() if args.xval_samples > 0 else []

    raw = json.loads(proc.stdout.decode("utf-8"))
    if raw.get("timed_out"):
        raise RuntimeError("census_scan hit max-seconds timeout; incomplete census rejected")

    xval = _cross_validate_with_pilot(exe_path, xval_lines, args.xval_samples)

    totals = raw["totals"]
    pilot_names = raw["pilot_bit_names"]
    planner_names = raw["planner_bit_names"]
    pilot_combos = raw["pilot_combos_sparse"]
    planner_combos = raw["planner_combos_sparse"]

    pilot_analytics = _compute_combo_analytics(pilot_combos, pilot_names, totals, top_n=25)
    planner_analytics = _compute_combo_analytics(planner_combos, planner_names, totals, top_n=30)

    # Opportunity-bound cumulative unlock ladder (Pilot baseline -> full x86-64 syntactic coverage)
    pilot_ladder = _compute_unlock_ladder(
        pilot_combos,
        pilot_names,
        [
            ("0_pilot_baseline_exact", []),
            ("1_plus_direct_call_internal_pdata_start", ["direct_call_internal_start"]),
            ("2_plus_rip_rel_rdata", ["rip_rel_rdata"]),
            ("3_plus_rip_rel_other_data_bss_etc", ["rip_rel_other"]),
            ("4_plus_direct_call_unresolved", ["direct_call_unresolved"]),
            ("5_plus_indirect_call", ["indirect_call"]),
            ("6_plus_branch_oor_and_indirect_jmp", ["branch_out_of_range_or_mid_insn", "indirect_jmp"]),
            ("7_plus_simd_scalar_fp", ["simd_scalar_fp"]),
            ("8_plus_simd_vec_128", ["simd_vec_128"]),
            ("9_plus_simd_vec_256_fma_512", ["simd_vec_256_fma_512"]),
            ("10_plus_unsupported_gpr_misc", ["unsupported_gpr_or_misc"]),
            ("11_plus_lock_rep_and_segment_override", ["lock_or_rep_prefix", "segment_override"]),
            ("12_plus_system_fence_trap_and_decode_gap", ["system_or_fence_or_trap", "decode_invalid_or_gap"]),
        ],
        totals,
    )

    # Planner ladder explicitly separating non-stack pointer memory!
    planner_ladder = _compute_unlock_ladder(
        planner_combos,
        planner_names,
        [
            ("0_stack_reg_imm_only_no_calls", []),
            ("1_plus_non_stack_ptr_memory", ["non_stack_ptr_memory"]),
            ("2_plus_direct_call_internal_pdata_start", ["direct_call_internal_start"]),
            ("3_plus_rip_rel_rdata", ["rip_rel_rdata"]),
            ("4_plus_rip_rel_rw_other", ["rip_rel_rw_other"]),
            ("5_plus_direct_call_unresolved", ["direct_call_unresolved"]),
            ("6_plus_indirect_call", ["indirect_call"]),
            ("7_plus_simd_scalar_fp", ["simd_scalar_fp"]),
            ("8_plus_simd_vec_128", ["simd_vec_128"]),
            ("9_plus_simd_vec_256_fma_512", ["simd_vec_256_fma_512"]),
            ("10_plus_ctrl_oor_or_indirect_jmp", ["ctrl_oor_or_indirect_jmp"]),
            ("11_plus_other_isa_prefix_seg_sys", ["other_isa_or_prefix_or_seg_or_sys"]),
        ],
        totals,
    )

    # Also compute a "without SIMD" and "integer-only with full memory & calls" opportunity snapshot
    total_r = totals["ranges_scanned"]
    total_b = totals["bytes_scanned"]
    total_i = totals["instructions_decoded"]

    def _subset_totals(combos: List[List[int]], names: Sequence[str], allowed: List[str]) -> Dict[str, object]:
        am = 0
        for nm in allowed:
            am |= 1 << names.index(nm)
        inv = ~am
        rs = bs = ins = 0
        for m, r, b, iv in combos:
            if (m & inv) == 0:
                rs += r
                bs += b
                ins += iv
        return {
            "assumed_features": allowed,
            "ranges": rs, "ranges_pct": _pct(rs, total_r),
            "bytes": bs, "bytes_pct": _pct(bs, total_b),
            "instructions": ins, "instructions_pct": _pct(ins, total_i),
        }

    # Explicit actual translator support vs opportunity bounds
    actual_vs_opportunity = {
        "actual_translator_support_today": {
            "pilot_lift_x86_64": {
                "api_version": pilot.API_VERSION,
                "supported_mnemonics": len(pilot.SUPPORTED_MNEMONICS),
                "target_abi": "SysV AMD64 Mach-O .o -> C11 (NOT Win64)",
                "memory_model": "64 KiB bounds-checked stack buffer only (no heap/ptr/RIP-rel/TLS)",
                "calls": "Intra-object relocated direct calls only (no PE direct/indirect/IAT calls)",
                "simd_fp": "None",
                "game_exe_syntactic_probe_accepted": {
                    "ranges": totals["pilot_accepted_ranges"],
                    "ranges_pct": _pct(totals["pilot_accepted_ranges"], total_r),
                    "bytes": totals["pilot_accepted_bytes"],
                    "bytes_pct": _pct(totals["pilot_accepted_bytes"], total_b),
                    "instructions": totals["pilot_accepted_insns"],
                    "instructions_pct": _pct(totals["pilot_accepted_insns"], total_i),
                },
                "game_exe_stack_only_memory_bound": {
                    "ranges": totals["pilot_accepted_stack_only_ranges"],
                    "ranges_pct": _pct(totals["pilot_accepted_stack_only_ranges"], total_r),
                    "bytes": totals["pilot_accepted_stack_only_bytes"],
                    "bytes_pct": _pct(totals["pilot_accepted_stack_only_bytes"], total_b),
                    "instructions": totals["pilot_accepted_stack_only_insns"],
                    "instructions_pct": _pct(totals["pilot_accepted_stack_only_insns"], total_i),
                },
                "note": "Syntactic acceptance still does not supply Win64 ABI (rcx/rdx/r8/r9/shadow space) or runtime semantics.",
            },
            "win64_lift_win64": {
                "api_version": "1.0",
                "scope": "COFF .obj integer-only Win64 ABI wrapper layered on pilot; strict internal-only REL32 calls; no PE loader, no RIP-rel, no heap/global mem, no SIMD, no indirect calls, no TLS/SEH.",
                "game_exe_linked_pe_supported_ranges": 0,
            },
            "readonly_data_resolver": {
                "scope": "COFF .obj read-only IMAGE_REL_AMD64_REL32 data resolver -> ARM64 asm on small integer subset; no writable/BSS, no linked PE, no calls, no SIMD.",
                "game_exe_linked_pe_supported_ranges": 0,
            },
            "mod_test_translate": {
                "scope": "Single manually sliced pure function demo (cooler.asi want_of); not a general PE translator.",
                "game_exe_linked_pe_supported_ranges": 0,
            },
        },
        "opportunity_bounds_NOT_implemented": {
            "pure_int_with_heap_and_internal_calls": _subset_totals(
                planner_combos, planner_names,
                ["non_stack_ptr_memory", "direct_call_internal_start"],
            ),
            "pure_int_with_heap_calls_and_rip_rdata": _subset_totals(
                planner_combos, planner_names,
                ["non_stack_ptr_memory", "direct_call_internal_start", "rip_rel_rdata"],
            ),
            "int_with_all_rip_and_all_direct_indirect_calls": _subset_totals(
                planner_combos, planner_names,
                ["non_stack_ptr_memory", "direct_call_internal_start", "direct_call_unresolved",
                 "rip_rel_rdata", "rip_rel_rw_other", "indirect_call"],
            ),
            "int_full_cf_plus_scalar_fp_no_vec": _subset_totals(
                planner_combos, planner_names,
                ["non_stack_ptr_memory", "direct_call_internal_start", "direct_call_unresolved",
                 "rip_rel_rdata", "rip_rel_rw_other", "indirect_call",
                 "ctrl_oor_or_indirect_jmp", "simd_scalar_fp"],
            ),
            "all_except_256_fma_512": _subset_totals(
                planner_combos, planner_names,
                ["non_stack_ptr_memory", "direct_call_internal_start", "direct_call_unresolved",
                 "rip_rel_rdata", "rip_rel_rw_other", "indirect_call",
                 "ctrl_oor_or_indirect_jmp", "simd_scalar_fp", "simd_vec_128",
                 "other_isa_or_prefix_or_seg_or_sys"],
            ),
            "pilot_without_simd_only_assuming_everything_else": _subset_totals(
                pilot_combos, pilot_names,
                [n for n in pilot_names if not n.startswith("simd_")],
            ),
            "warning": "Opportunity bounds are syntactic instruction-class upper bounds ONLY. Reaching any stage requires implementing Win64 ABI, memory model, globals/BSS, IAT/HLE/COM, TLS, SEH/unwind, D3D12.X/Metal, RDNA2 shaders, etc.",
        },
    }

    report = {
        "schema_version": 1,
        "census_type": "full_pdata_offline_readonly_aggregate_census",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
        },
        "execution_metadata": {
            "scanner_elapsed_seconds": raw["elapsed_seconds"],
            "total_driver_elapsed_seconds": round(time.monotonic() - t0, 3),
            "scanner_max_rss_bytes": raw["max_rss_bytes"],
            "scanner_max_rss_mib": round(raw["max_rss_bytes"] / (1024 * 1024), 2),
            "nice_priority": 15,
            "threads": 1,
            "capstone_version": raw["capstone_version"],
            "max_range_bytes_cap": raw["max_range_bytes_cap"],
            "timed_out": raw["timed_out"],
        },
        "pdata_validation_and_overlaps": {
            "inventory_api_version": pdata_summary["api_version"],
            "validation_counts": pdata_summary["validation"],
            "stdin_range_overlaps": raw["stdin_range_overlaps"],
            "valid_exec_ranges": pdata_summary["valid_range_count"],
            "total_covered_bytes": pdata_summary["total_covered_bytes"],
            "ehandler_ranges": pdata_summary["ehandler_count"],
            "uhandler_ranges": pdata_summary["uhandler_count"],
            "chaininfo_ranges": pdata_summary["chaininfo_count"],
            "chained_lsb_ranges": pdata_summary["chained_lsb_count"],
        },
        "totals": {
            **totals,
            "pilot_accepted_ranges_pct": _pct(totals["pilot_accepted_ranges"], total_r),
            "pilot_accepted_bytes_pct": _pct(totals["pilot_accepted_bytes"], total_b),
            "pilot_accepted_insns_pct": _pct(totals["pilot_accepted_insns"], total_i),
            "pilot_accepted_stack_only_ranges_pct": _pct(totals["pilot_accepted_stack_only_ranges"], total_r),
            "pilot_accepted_stack_only_bytes_pct": _pct(totals["pilot_accepted_stack_only_bytes"], total_b),
            "pilot_accepted_stack_only_insns_pct": _pct(totals["pilot_accepted_stack_only_insns"], total_i),
            "mean_bytes_per_insn": round(total_b / total_i, 3) if total_i else 0.0,
        },
        "pilot_cross_validation": xval,
        "actual_vs_opportunity_bounds": actual_vs_opportunity,
        "pilot_blocker_totals": raw["pilot_bit_range_totals"],
        "planner_axis_totals": raw["planner_bit_range_totals"],
        "pilot_blocker_combinations": pilot_analytics,
        "planner_axis_combinations": planner_analytics,
        "pilot_unlock_ladder_opportunity_bounds": pilot_ladder,
        "planner_unlock_ladder_opportunity_bounds": planner_ladder,
        "direct_calls_and_branches": raw["direct_calls_and_branches"],
        "rip_relative_data": raw["rip_relative"],
        "memory_profile_non_rip": raw["memory_profile_non_rip"],
        "simd_taxonomy": raw["simd_taxonomy"],
        "segments_and_prefixes": raw["segments_and_prefixes"],
        "gpr_misc_subcategories": raw["gpr_misc_subcategories"],
        "size_buckets": raw["size_buckets"],
        "top_mnemonics": raw["top_mnemonics"],
        "limitations": [
            "Read-only census of PE32+ .pdata valid executable ranges (299,257 entries, 92.47% of .text virtual size). Leaves without unwind info, padding, embedded jump tables, and 7,521,981 B outside .pdata are not covered.",
            "Direct call/branch classification uses exact .pdata begin_rva membership only; calls targeting executable bytes outside .pdata (leaf functions, thunks, cold chunks) are counted separately as exec_outside_pdata rather than proven external.",
            "IAT slot classification checks RIP-relative target RVAs against PE IMAGE_DIRECTORY_ENTRY_IAT only; dynamic GetProcAddress/COM vtable calls appear as indirect register/memory calls.",
            "Unlock ladders and combo counts are syntactic instruction-class opportunity bounds, NOT implemented translator support and NOT runtime semantic equivalence.",
            "Non-stack pointer memory (non-rsp/rbp base or indexed dereference) is counted separately in planner_axis_combinations because pilot/lift_x86_64.py accepts those syntactically yet provides only a 64 KiB stack buffer.",
            "Zero game bytes, addresses, RVAs, file offsets, operands, disassembly lines, or translated code were retained or executed.",
        ],
    }

    text = json.dumps(report, indent=2) + "\n"
    hygiene = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hygiene
    text = json.dumps(report, indent=2) + "\n"
    if not hygiene["passed"]:
        raise RuntimeError(f"hygiene check failed: {hygiene}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    print(f"Wrote {args.output} ({len(text)} bytes); elapsed={report['execution_metadata']['scanner_elapsed_seconds']}s, rss={report['execution_metadata']['scanner_max_rss_mib']} MiB, xval_agree={xval.get('acceptance_agreement_pct')}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
