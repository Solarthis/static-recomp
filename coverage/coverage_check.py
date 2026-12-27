#!/usr/bin/env python3
"""Read-only offline PE32+ .pdata coverage checker for static-recomp/pilot.

Measures how well static-recomp/pilot/lift_x86_64.py's probe_bytes API accepts
deterministically sampled x86-64 function ranges from a local Windows PE32+
executable strictly for architecture compatibility evaluation.

Safety & hygiene guarantees:
- Opens the target PE file strictly read-only (mmap ACCESS_READ).
- Never executes or links target code, never launches any game or launcher.
- Never writes, prints, or retains any target bytes, addresses, RVAs,
  disassembly lines, operand strings, or translated code.
- Compiler smoke test writes temporary C/object files strictly inside a
  TemporaryDirectory that is removed immediately after `clang -arch arm64 -c`.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import mmap
import pathlib
import struct
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Tuple

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"

HERE = pathlib.Path(__file__).resolve().parent
PILOT_DIR = HERE.parent / "pilot"
sys.path.insert(0, str(PILOT_DIR))

import lift_x86_64 as lifter  # noqa: E402

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
PE32PLUS_MAGIC = 0x020B
IMAGE_FILE_MACHINE_AMD64 = 0x8664

_SYSTEM_MNEMS = {
    "syscall", "sysenter", "sysexit", "sysret", "int", "int1", "int3", "into",
    "ud0", "ud1", "ud2", "cpuid", "rdtsc", "rdtscp", "rdmsr", "wrmsr",
    "xgetbv", "hlt", "cli", "sti", "nop", "pause", "lfence", "mfence", "sfence",
    "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta",
    "in", "out", "ins", "outs", "invd", "wbinvd", "lgdt", "lidt", "sldt", "str",
    "sgdt", "sidt", "swapgs", "iret", "iretq", "iretd",
}

_X87_PREFIXES = ("fadd", "fsub", "fmul", "fdiv", "fld", "fst", "fcom", "fxch", "fnst", "fstp", "fldz", "fld1", "fchs", "fabs", "fsqrt", "finit", "fninit", "fclex", "fwait", "wait", "fild", "fist", "fiadd", "fisub", "fimul", "fidiv", "fucom", "fcmov", "fprem", "frndint", "fscale", "fxam", "ftst", "fdecstp", "fincstp", "ffree", "emms", "fldcw", "fnstcw")


def _classify_error(err: Dict[str, object]) -> Tuple[str, str]:
    mnem = str(err.get("mnemonic", ""))
    reason = str(err.get("reason", ""))
    rlow = reason.lower()

    if mnem in ("<invalid>", "<empty>") or "decode" in rlow or "undecoded" in rlow:
        return "decode_invalid_or_gap", "<decode>"
    if "rip-relative" in rlow:
        return "rip_relative_memory", mnem
    if "segment override" in rlow:
        return "segment_override", mnem
    if "indirect" in rlow:
        return "indirect_branch_or_call", mnem
    if mnem == "call" and "no symbol relocation" in rlow:
        return "direct_call_external", "call"
    if "outside function" in rlow or "not an instruction boundary" in rlow:
        return "branch_out_of_range_or_mid_insn", mnem
    if "prefix 0x" in rlow:
        return "lock_or_rep_prefix", mnem
    if "ret with immediate" in rlow:
        return "ret_imm16", "ret"
    if "unsupported register" in rlow:
        if any(tok in rlow for tok in ("xmm", "ymm", "zmm", "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7")):
            return "simd_sse_avx", mnem
        if any(tok in rlow for tok in ("st(", "mm")):
            return "x87_or_mmx", mnem
        return "unsupported_register", mnem
    if "not in the supported integer subset" in rlow:
        if mnem in _SYSTEM_MNEMS or mnem.startswith("prefetch"):
            return "system_or_fence_or_trap", mnem
        if mnem.startswith(_X87_PREFIXES):
            return "x87_or_mmx", mnem
        if (
            mnem.startswith(("v", "movap", "movup", "movdq", "movss", "movsd", "movlh", "movhl",
                             "movhp", "movlp", "movnt", "movmsk", "pmov", "pxor", "por", "pand",
                             "padd", "psub", "pmul", "pcmp", "pshu", "psll", "psrl", "psra",
                             "pmin", "pmax", "pabs", "pack", "punpck", "pblend", "pext", "pins",
                             "ptest", "pavg", "psad", "addps", "addpd", "addss", "addsd", "subps",
                             "subpd", "subss", "subsd", "mulps", "mulpd", "mulss", "mulsd",
                             "divps", "divpd", "divss", "divsd", "sqrtps", "sqrtpd", "sqrtss",
                             "sqrtsd", "minps", "minpd", "minss", "minsd", "maxps", "maxpd",
                             "maxss", "maxsd", "xorps", "xorpd", "andps", "andpd", "andnps",
                             "andnpd", "orps", "orpd", "cmpps", "cmppd", "cmpss", "cmpsd",
                             "comiss", "comisd", "ucomiss", "ucomisd", "cvts", "cvtt", "cvtp",
                             "cvtd", "shuf", "unpck", "blend", "round", "dpps", "dppd", "hadd",
                             "hsub", "extractps", "insertps", "ldmxcsr", "stmxcsr", "mxcsr",
                             "crc32", "aes", "sha", "pclmul", "rcpss", "rcpps", "rsqrt"))
        ):
            return "simd_sse_avx", mnem
        return "unsupported_gpr_or_misc_insn", mnem
    if "unsupported operand byte size" in rlow or "only 64-bit" in rlow or "unsupported" in rlow:
        return "unsupported_operand_form", mnem
    return "other", mnem


def _parse_pe32plus_sections_and_pdata(
    mm: mmap.mmap,
) -> Tuple[Dict[str, object], List[Tuple[int, int, int, int, bool]], List[Tuple[int, int]]]:
    """Return (summary, sections, pdata_ranges).

    sections: list of (va, vsize, raw_ptr, raw_size, is_exec)
    pdata_ranges: list of (begin_rva, end_rva) sorted by begin_rva (never persisted).
    """
    if len(mm) < 0x40 or mm[0:2] != b"MZ":
        raise ValueError("not a valid PE/MZ file")
    e_lfanew = struct.unpack_from("<I", mm, 0x3C)[0]
    if e_lfanew + 24 > len(mm) or mm[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _symptr, _nsyms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", mm, coff_off
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise ValueError(f"unsupported PE machine 0x{machine:04x} (expected x86-64 0x8664)")

    opt_off = coff_off + 20
    if opt_off + opt_size > len(mm) or opt_size < 112:
        raise ValueError("invalid PE optional header size")
    opt_magic = struct.unpack_from("<H", mm, opt_off)[0]
    if opt_magic != PE32PLUS_MAGIC:
        raise ValueError(f"unsupported PE optional header magic 0x{opt_magic:04x} (expected PE32+ 0x020b)")

    num_rva_sizes = struct.unpack_from("<I", mm, opt_off + 108)[0]
    if num_rva_sizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION or opt_size < 112 + (IMAGE_DIRECTORY_ENTRY_EXCEPTION + 1) * 8:
        raise ValueError("PE has no exception (.pdata) data directory")

    dd_off = opt_off + 112 + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8
    pdata_rva, pdata_size = struct.unpack_from("<II", mm, dd_off)
    if pdata_rva == 0 or pdata_size < 12:
        raise ValueError("PE .pdata directory is empty")

    sect_off = opt_off + opt_size
    sections: List[Tuple[int, int, int, int, bool]] = []
    exec_section_count = 0
    for i in range(num_sections):
        so = sect_off + i * 40
        if so + 40 > len(mm):
            raise ValueError("truncated PE section header")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", mm, so + 8)
        chars = struct.unpack_from("<I", mm, so + 36)[0]
        is_exec = bool(chars & IMAGE_SCN_MEM_EXECUTE)
        if is_exec:
            exec_section_count += 1
        sections.append((va, vsize, raw_ptr, raw_size, is_exec))

    def rva_to_file_off(rva: int, length: int) -> Optional[int]:
        for va, vsize, raw_ptr, raw_size, _is_exec in sections:
            span = max(vsize, raw_size)
            if va <= rva and rva + length <= va + raw_size and rva < va + span:
                foff = raw_ptr + (rva - va)
                if foff + length <= len(mm):
                    return foff
        return None

    pdata_foff = rva_to_file_off(pdata_rva, pdata_size)
    if pdata_foff is None:
        raise ValueError(".pdata directory does not map cleanly into raw file bytes")

    n_entries = pdata_size // 12
    raw_ranges: List[Tuple[int, int]] = []
    invalid_order = 0
    unmapped_or_nonexec = 0
    for i in range(n_entries):
        begin_rva, end_rva, _unwind_rva = struct.unpack_from("<III", mm, pdata_foff + i * 12)
        if begin_rva == 0 and end_rva == 0:
            invalid_order += 1
            continue
        if end_rva <= begin_rva:
            invalid_order += 1
            continue
        length = end_rva - begin_rva
        found_exec = False
        for va, vsize, raw_ptr, raw_size, is_exec in sections:
            if is_exec and va <= begin_rva and end_rva <= va + raw_size:
                if raw_ptr + (end_rva - va) <= len(mm):
                    found_exec = True
                    break
        if not found_exec:
            unmapped_or_nonexec += 1
            continue
        raw_ranges.append((begin_rva, end_rva))

    # Deduplicate/keep sorted for deterministic strided sampling across the file.
    raw_ranges.sort()
    summary: Dict[str, object] = {
        "pe_file_size_bytes": len(mm),
        "pe_section_count": num_sections,
        "pe_exec_section_count": exec_section_count,
        "pdata_directory_size_bytes": pdata_size,
        "pdata_total_entries": n_entries,
        "pdata_invalid_or_empty_entries": invalid_order,
        "pdata_unmapped_or_nonexec_entries": unmapped_or_nonexec,
        "pdata_valid_exec_ranges": len(raw_ranges),
    }
    return summary, sections, raw_ranges


def _rva_to_slice(
    mm: mmap.mmap,
    sections: List[Tuple[int, int, int, int, bool]],
    begin_rva: int,
    end_rva: int,
) -> bytes:
    for va, _vsize, raw_ptr, raw_size, is_exec in sections:
        if is_exec and va <= begin_rva and end_rva <= va + raw_size:
            foff = raw_ptr + (begin_rva - va)
            return bytes(mm[foff : foff + (end_rva - begin_rva)])
    raise RuntimeError("range unmapped")


def _deterministic_sample(n_total: int, k: int) -> List[int]:
    """Deterministic evenly-strided indices covering [0, n_total - 1]."""
    if n_total == 0 or k <= 0:
        return []
    if k >= n_total:
        return list(range(n_total))
    if k == 1:
        return [n_total // 2]
    return [((i * (n_total - 1)) // (k - 1)) for i in range(k)]


def _percentile(sorted_vals: List[int], p: float) -> int:
    if not sorted_vals:
        return 0
    idx = min(len(sorted_vals) - 1, max(0, int(round(p * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def verify_target_identity(
    pe_path: pathlib.Path,
    *,
    expected_basename: str = EXPECTED_BASENAME,
    expected_sha256: str = EXPECTED_SHA256,
) -> Dict[str, object]:
    if pe_path.name != expected_basename:
        raise ValueError(
            f"target basename mismatch: got '{pe_path.name}', expected '{expected_basename}'"
        )
    h = hashlib.sha256()
    with pe_path.open("rb") as fh:
        while True:
            chunk = fh.read(8 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    digest = h.hexdigest()
    if digest != expected_sha256.lower():
        raise ValueError(
            f"target SHA-256 mismatch: got {digest}, expected {expected_sha256.lower()}"
        )
    return {
        "basename": pe_path.name,
        "sha256": digest,
        "identity_verified": True,
    }


def run_coverage(
    pe_path: pathlib.Path,
    *,
    sample_count: int = 5000,
    max_range_bytes: int = 65536,
    smoke_limit: int = 16,
) -> Dict[str, object]:
    identity = verify_target_identity(pe_path)
    with pe_path.open("rb") as fh:
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            summary, sections, ranges = _parse_pe32plus_sections_and_pdata(mm)
            indices = _deterministic_sample(len(ranges), sample_count)

            accepted = 0
            rejected = 0
            skipped_oversized = 0
            total_insns_sampled = 0
            accepted_insns_total = 0
            accepted_bytes_total = 0
            sampled_bytes_total = 0

            range_sizes: List[int] = []
            accepted_sizes: List[int] = []

            # Aggregate blocker counts
            range_blocker_counts: collections.Counter[str] = collections.Counter()
            first_blocker_counts: collections.Counter[str] = collections.Counter()
            error_blocker_counts: collections.Counter[str] = collections.Counter()
            error_mnem_counts: collections.Counter[str] = collections.Counter()
            accepted_opcode_counts: collections.Counter[str] = collections.Counter()
            # Keep only anonymous accepted buffers in memory transiently for temp-only compile test
            smoke_candidates: List[bytes] = []

            for slot, idx in enumerate(indices):
                begin_rva, end_rva = ranges[idx]
                size = end_rva - begin_rva
                range_sizes.append(size)
                sampled_bytes_total += size
                if size > max_range_bytes:
                    skipped_oversized += 1
                    rejected += 1
                    range_blocker_counts["skipped_oversized_range"] += 1
                    first_blocker_counts["skipped_oversized_range"] += 1
                    continue

                code = _rva_to_slice(mm, sections, begin_rva, end_rva)
                # Always pass generic name and base_address=0 (no target address retention).
                rep = lifter.probe_bytes(code, f"sample_{slot}", base_address=0)
                total_insns_sampled += rep.instruction_count

                if rep.supported:
                    accepted += 1
                    accepted_insns_total += rep.instruction_count
                    accepted_bytes_total += size
                    accepted_sizes.append(size)
                    for op, cnt in rep.opcode_counts.items():
                        accepted_opcode_counts[op] += cnt
                    if len(smoke_candidates) < smoke_limit:
                        smoke_candidates.append(code)
                else:
                    rejected += 1
                    cats_in_range = set()
                    first_cat = None
                    for err in rep.errors:
                        cat, mnem = _classify_error(err)
                        error_blocker_counts[cat] += 1
                        error_mnem_counts[f"{cat}:{mnem}"] += 1
                        cats_in_range.add(cat)
                        if first_cat is None:
                            first_cat = cat
                    for cat in cats_in_range:
                        range_blocker_counts[cat] += 1
                    if first_cat is not None:
                        first_blocker_counts[first_cat] += 1

    # Temp-only offline compiler smoke test on accepted subset (compile-only `-c`, never link or execute).
    smoke_lifted_ok = 0
    smoke_lift_failed = 0
    smoke_compiled_ok = 0
    smoke_compile_failed = 0
    if smoke_candidates:
        with tempfile.TemporaryDirectory(prefix="recomp_smoke_") as td:
            td_path = pathlib.Path(td)
            for i, code in enumerate(smoke_candidates):
                try:
                    fn_res = lifter.lift_bytes(code, f"smoke_{i}", base_address=0, prefix="smoke_")
                    tu = lifter.assemble_translation_unit(
                        [fn_res], source="<ephemeral>", prefix="smoke_", header_name="smoke.h"
                    )
                    smoke_lifted_ok += 1
                except lifter.LiftError:
                    smoke_lift_failed += 1
                    continue
                c_path = td_path / f"smoke_{i}.c"
                o_path = td_path / f"smoke_{i}.o"
                c_path.write_text(tu.c_source, encoding="utf-8")
                proc = subprocess.run(
                    ["clang", "-arch", "arm64", "-O2", "-std=c11", "-c", str(c_path), "-o", str(o_path)],
                    capture_output=True,
                    check=False,
                )
                if proc.returncode == 0 and o_path.exists():
                    smoke_compiled_ok += 1
                else:
                    smoke_compile_failed += 1
            # Ensure cleared immediately upon context exit.
        smoke_candidates.clear()

    n_sampled = len(indices)
    range_sizes.sort()
    accepted_sizes.sort()

    return {
        "target_identity": identity,
        "pilot_api_version": lifter.API_VERSION,
        "supported_mnemonics_count": len(lifter.SUPPORTED_MNEMONICS),
        "sampling_method": "deterministic_even_stride_over_sorted_pdata",
        "max_range_bytes_cap": max_range_bytes,
        "pe_pdata_summary": summary,
        "sample_summary": {
            "sampled_ranges": n_sampled,
            "accepted_ranges": accepted,
            "accepted_pct": round((100.0 * accepted / n_sampled), 4) if n_sampled else 0.0,
            "rejected_ranges": rejected,
            "rejected_pct": round((100.0 * rejected / n_sampled), 4) if n_sampled else 0.0,
            "skipped_oversized_ranges": skipped_oversized,
            "sampled_bytes_total": sampled_bytes_total,
            "accepted_bytes_total": accepted_bytes_total,
            "sampled_instructions_decoded": total_insns_sampled,
            "accepted_instructions_total": accepted_insns_total,
            "range_size_bytes_p50_p90_p99_max": {
                "p50": _percentile(range_sizes, 0.50),
                "p90": _percentile(range_sizes, 0.90),
                "p99": _percentile(range_sizes, 0.99),
                "max": range_sizes[-1] if range_sizes else 0,
            },
            "accepted_size_bytes_p50_p90_max": {
                "p50": _percentile(accepted_sizes, 0.50),
                "p90": _percentile(accepted_sizes, 0.90),
                "max": accepted_sizes[-1] if accepted_sizes else 0,
            },
        },
        "blocker_ranges_any_occurrence": dict(range_blocker_counts.most_common()),
        "blocker_ranges_first_encountered": dict(first_blocker_counts.most_common()),
        "blocker_error_instances": dict(error_blocker_counts.most_common()),
        "top_blocker_category_mnemonics": dict(error_mnem_counts.most_common(25)),
        "accepted_opcode_counts": dict(accepted_opcode_counts.most_common()),
        "temp_arm64_compile_smoke": {
            "attempted": smoke_lifted_ok + smoke_lift_failed,
            "lifted_ok": smoke_lifted_ok,
            "lift_failed": smoke_lift_failed,
            "compiled_arm64_obj_ok": smoke_compiled_ok,
            "compile_failed": smoke_compile_failed,
            "retained_artifacts": False,
        },
        "limitations": [
            "Win64 ABI (rcx, rdx, r8, r9, XMM0-3, 32-byte shadow space, callee-saved rdi/rsi/xmm6-15) differs from the pilot's SysV AMD64 wrapper ABI (rdi, rsi, rdx, rcx, r8, r9).",
            "No global/heap/RIP-relative memory, import thunks, TLS (gs:), SEH/unwind execution, or pointer arguments are modeled; only a 64 KiB bounds-checked stack buffer exists.",
            "PE .pdata entries can be incomplete: leaf functions without unwind info, cold/split chunks, runtime-generated code, jump-table data, or alignment padding can be absent or split across ranges.",
            "Offline probe_bytes acceptance and compile-only arm64 .o smoke tests do not verify runtime semantics, calling conventions, linking, or Windows OS/API behavior.",
            "No target code, addresses, RVAs, bytes, or instructions were retained or executed.",
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only PE32+ .pdata offline coverage checker (aggregate output only)."
    )
    parser.add_argument("--pe", required=True, help="Path to local x86-64 PE32+ executable (read-only).")
    parser.add_argument("--samples", type=int, default=5000, help="Number of evenly strided .pdata ranges to sample.")
    parser.add_argument("--max-range-bytes", type=int, default=65536, help="Skip oversized ranges above this byte cap.")
    parser.add_argument("--smoke-limit", type=int, default=16, help="Max accepted ranges for temp-only arm64 -c smoke test.")
    parser.add_argument("--output", help="Optional path to write aggregate JSON report.")
    args = parser.parse_args(argv)

    try:
        result = run_coverage(
            pathlib.Path(args.pe),
            sample_count=args.samples,
            max_range_bytes=args.max_range_bytes,
            smoke_limit=args.smoke_limit,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(result, indent=2) + "\n"
    if args.output:
        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
