#!/usr/bin/env python3
"""Negative and API-surface tests for lift_x86_64.py."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import lift_x86_64 as lifter  # noqa: E402

CLI = [sys.executable, str(HERE / "lift_x86_64.py")]

# (case_name, raw_hex, expected_substring)
UNSUPPORTED_CASES = [
    ("sse_addps", "0f 58 c1 c3", "addps"),
    ("avx_vaddps", "c5 f4 58 c2 c3", "vaddps"),
    ("syscall", "0f 05 c3", "syscall"),
    ("cpuid", "0f a2 c3", "cpuid"),
    ("int3", "cc c3", "int3"),
    ("rdtsc", "0f 31 c3", "rdtsc"),
    ("x87_fadd", "d8 c0 c3", "fadd"),
    ("indirect_jmp", "ff e0", "indirect"),
    ("indirect_call", "ff d0 c3", "indirect"),
    ("rip_relative_load", "48 8b 05 00 00 00 00 c3", "RIP-relative"),
    ("segment_override_fs", "64 48 8b 04 25 00 00 00 00 c3", "segment override"),
    ("branch_out_of_range", "e9 00 01 00 00", "outside function"),
    ("branch_mid_instruction", "eb 01 48 31 c0 c3", "not an instruction boundary"),
    ("invalid_truncated", "0f", "decode"),
    ("trailing_invalid_byte", "c3 0f", "undecoded trailing"),
    ("ret_imm16", "c2 08 00", "ret with immediate"),
    ("lock_prefix", "f0 01 07 c3", "prefix 0xf0"),
    ("empty_buffer", "", "empty code buffer"),
]


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def compile_temp_obj(c_src: str, target: str, out_path: pathlib.Path, extra_flags: list[str] = ()) -> None:
    src_path = out_path.with_suffix(".c")
    src_path.write_text(c_src, encoding="utf-8")
    subprocess.run(
        ["clang", "-target", target, "-O2", "-c", *extra_flags, str(src_path), "-o", str(out_path)],
        check=True,
    )


def main() -> int:
    passed = 0

    # 1. Importable API rejects every unsupported byte sequence cleanly.
    for case_name, raw_hex, expected in UNSUPPORTED_CASES:
        raw = bytes.fromhex(raw_hex)
        try:
            lifter.lift_bytes(raw, case_name)
        except lifter.UnsupportedInstructionError as err:
            d = err.to_dict()
            assert_true(expected.lower() in str(err).lower(), f"{case_name}: expected '{expected}' in '{err}'")
            assert_true(d["function"] == case_name and "address" in d and "reason" in d, f"{case_name}: bad error dict")
            passed += 1
            print(f"  [REJECT OK] {case_name:<24} -> {err}")
        else:
            raise AssertionError(f"{case_name}: unexpectedly succeeded!")

    # 2. Positive raw-hex CLI test + negative raw-hex CLI test (no output file left behind).
    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)

        # Positive standalone function: mov eax, edi; add eax, esi; ret
        pos_c = td_path / "pos.c"
        pos_h = td_path / "pos.h"
        pos_m = td_path / "pos.json"
        r_pos = subprocess.run(
            [*CLI, "--raw-hex", "89 f8 01 f0 c3", "--name", "raw_add32",
             "--output", str(pos_c), "--header", str(pos_h), "--manifest", str(pos_m)],
            capture_output=True, text=True, check=False,
        )
        assert_true(r_pos.returncode == 0, f"raw-hex positive failed: {r_pos.stderr}")
        assert_true(pos_c.exists() and pos_h.exists() and pos_m.exists(), "missing raw-hex output files")
        manifest = json.loads(pos_m.read_text(encoding="utf-8"))
        assert_true(manifest["total_instructions"] == 3, f"expected 3 insns, got {manifest}")
        passed += 1
        print("  [CLI POS OK] raw_add32 (3 insns)")

        # Negative CLI must exit non-zero, emit valid JSON error, and NOT write output file.
        neg_c = td_path / "should_not_exist.c"
        r_neg = subprocess.run(
            [*CLI, "--raw-hex", "0f 05 c3", "--name", "bad_sys", "--output", str(neg_c), "--json"],
            capture_output=True, text=True, check=False,
        )
        assert_true(r_neg.returncode == 1, f"expected rc=1, got {r_neg.returncode}")
        assert_true(not neg_c.exists(), "unsupported input must not write output file")
        err_obj = json.loads(r_neg.stderr)
        assert_true(err_obj["error"] == "UnsupportedInstructionError", f"unexpected err JSON: {err_obj}")
        passed += 1
        print("  [CLI NEG OK] syscall rejected cleanly with JSON error & no output written")

        # 3. Unresolved external call in a compiled x86-64 Mach-O object.
        ext_obj = td_path / "ext_call.o"
        compile_temp_obj(
            "extern int ext_unknown(int x);\n"
            "int ok_leaf(int x) { return x + 42; }\n"
            "int calls_ext(int x) { return ext_unknown(x); }\n",
            "x86_64-apple-darwin",
            ext_obj,
            ["-march=x86-64", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-mno-red-zone"],
        )
        try:
            lifter.lift_macho(ext_obj)
        except lifter.UnsupportedInstructionError as err:
            assert_true("ext_unknown" in str(err), f"expected ext_unknown in '{err}'")
            passed += 1
            print(f"  [REJECT OK] {'unresolved_ext_call':<24} -> {err}")
        else:
            raise AssertionError("unresolved_ext_call unexpectedly succeeded!")

        # Probe mode must report ok_leaf as OK and calls_ext as UNSUPPORTED without aborting.
        reports = lifter.probe_macho(ext_obj)
        by_fn = {rep.function: rep for rep in reports}
        assert_true(by_fn["_ok_leaf"].supported is True, "expected _ok_leaf supported")
        assert_true(by_fn["_calls_ext"].supported is False, "expected _calls_ext unsupported")
        passed += 1
        print("  [PROBE OK]   mixed object: _ok_leaf=OK, _calls_ext=UNSUPPORTED")

        # --probe CLI returns exit code 1 when any function is unsupported and emits JSON.
        r_probe = subprocess.run(
            [*CLI, "--probe", "--input", str(ext_obj), "--json"],
            capture_output=True, text=True, check=False,
        )
        assert_true(r_probe.returncode == 1, f"expected probe rc=1, got {r_probe.returncode}")
        probe_data = json.loads(r_probe.stdout)
        assert_true(len(probe_data) == 2, f"expected 2 probe reports, got {probe_data}")
        passed += 1
        print("  [CLI PROBE]  mixed object JSON report verified")

        # 4. Wrong-architecture Mach-O (arm64 object) cleanly raises MachOParseError.
        arm_obj = td_path / "wrong_arch.o"
        compile_temp_obj("int f(int x) { return x + 1; }\n", "arm64-apple-darwin", arm_obj)
        try:
            lifter.lift_macho(arm_obj)
        except lifter.MachOParseError as err:
            assert_true("CPU type" in str(err), f"unexpected error: {err}")
            passed += 1
            print(f"  [REJECT OK] {'wrong_arch_arm64_obj':<24} -> {err}")
        else:
            raise AssertionError("wrong_arch_arm64_obj unexpectedly succeeded!")

        # 5. Non-Mach-O garbage bytes cleanly raise MachOParseError.
        try:
            lifter.parse_macho64_x86_64(b"NOT_A_MACHO_FILE" * 4)
        except lifter.MachOParseError as err:
            passed += 1
            print(f"  [REJECT OK] {'non_macho_input':<24} -> {err}")
        else:
            raise AssertionError("non_macho_input unexpectedly succeeded!")

        # 6. --list-supported CLI + Python constant check.
        r_list = subprocess.run([*CLI, "--list-supported", "--json"], capture_output=True, text=True, check=False)
        assert_true(r_list.returncode == 0, "list-supported failed")
        list_data = json.loads(r_list.stdout)
        assert_true(set(list_data["supported_mnemonics"]) == set(lifter.SUPPORTED_MNEMONICS), "mismatch")
        passed += 1
        print(f"  [API OK]     list-supported ({len(lifter.SUPPORTED_MNEMONICS)} mnemonics)")

        # 7. --functions filter lifts a single function cleanly from build/test_funcs_x86_64.o.
        main_obj = HERE / "build" / "test_funcs_x86_64.o"
        if main_obj.exists():
            sub_res = lifter.lift_macho(main_obj, functions=["nested_eval"])
            names = [f.name for f in sub_res.functions]
            assert_true(names == ["_nested_eval", "_helper_step"], f"unexpected closure: {names}")
            passed += 1
            print(f"  [API OK]     lift_macho callee closure: {names}")

    print(f"NEGATIVE/API TOTAL: {passed} passed, 0 failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
