#!/usr/bin/env python3
"""Negative tests for static-recomp/win64/lift_win64.py."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import lift_win64 as w64  # noqa: E402
import lift_x86_64 as pilot  # noqa: E402


def compile_coff(c_src: str, out_obj: pathlib.Path, target: str = "x86_64-pc-windows-msvc") -> None:
    src = out_obj.with_suffix(".c")
    src.write_text(c_src, encoding="utf-8")
    subprocess.run(
        ["clang", "-target", target, "-march=x86-64", "-O2",
         "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-ffreestanding",
         "-c", str(src), "-o", str(out_obj)],
        check=True,
    )


def main() -> int:
    passed = 0
    with tempfile.TemporaryDirectory() as td:
        tp = pathlib.Path(td)

        # 1. Unresolved external direct call (no tail-call) -> rejected cleanly.
        obj1 = tp / "ext_call.obj"
        compile_coff(
            "extern unsigned long long missing_ext(unsigned long long x);\n"
            "unsigned long long caller(unsigned long long x) { return missing_ext(x) + 1ULL; }\n",
            obj1,
        )
        try:
            w64.lift_coff_win64(obj1)
        except pilot.UnsupportedInstructionError as exc:
            assert "missing_ext" in str(exc) and "stubs disabled" in str(exc), str(exc)
            passed += 1
            print(f"  [REJECT OK] unresolved_ext_call -> {exc}")
        else:
            raise AssertionError("unresolved_ext_call succeeded")

        # 2. Unresolved external tail-call jmp -> rejected cleanly.
        obj2 = tp / "ext_tail.obj"
        compile_coff(
            "extern unsigned long long missing_tail(unsigned long long x);\n"
            "unsigned long long tcaller(unsigned long long x) { return missing_tail(x); }\n",
            obj2,
        )
        try:
            w64.lift_coff_win64(obj2)
        except pilot.UnsupportedInstructionError as exc:
            assert "missing_tail" in str(exc) and "stubs disabled" in str(exc), str(exc)
            passed += 1
            print(f"  [REJECT OK] unresolved_ext_tail -> {exc}")
        else:
            raise AssertionError("unresolved_ext_tail succeeded")

        # 3. Indirect function-pointer call -> rejected cleanly.
        obj3 = tp / "indirect.obj"
        compile_coff(
            "typedef unsigned long long (*fn_t)(unsigned long long);\n"
            "unsigned long long icall(fn_t f, unsigned long long x) { return f(x) + 1ULL; }\n",
            obj3,
        )
        try:
            w64.lift_coff_win64(obj3)
        except pilot.UnsupportedInstructionError as exc:
            assert "indirect" in str(exc).lower(), str(exc)
            passed += 1
            print(f"  [REJECT OK] indirect_call       -> {exc}")
        else:
            raise AssertionError("indirect_call succeeded")

        # 4. Unsupported SIMD/FP instruction -> rejected cleanly.
        obj4 = tp / "fp.obj"
        compile_coff(
            "float fadd(float a, float b) { return a + b; }\n",
            obj4,
        )
        try:
            w64.lift_coff_win64(obj4)
        except pilot.UnsupportedInstructionError as exc:
            passed += 1
            print(f"  [REJECT OK] unsupported_fp_simd -> {exc}")
        else:
            raise AssertionError("unsupported_fp_simd succeeded")

        # 5. RIP-relative global access -> rejected cleanly.
        obj5 = tp / "rip_rel.obj"
        compile_coff(
            "extern unsigned long long g_val;\n"
            "unsigned long long read_g(void) { return g_val + 1ULL; }\n",
            obj5,
        )
        try:
            w64.lift_coff_win64(obj5)
        except pilot.UnsupportedInstructionError as exc:
            passed += 1
            print(f"  [REJECT OK] rip_relative_global -> {exc}")
        else:
            raise AssertionError("rip_relative_global succeeded")

        # 6. Non-COFF garbage bytes -> rejected cleanly.
        try:
            w64.parse_coff_x86_64(b"NOT_A_COFF_OBJECT" * 4)
        except w64.CoffParseError as exc:
            passed += 1
            print(f"  [REJECT OK] non_coff_bytes      -> {exc}")
        else:
            raise AssertionError("non_coff_bytes succeeded")

        # 7. CLI must exit non-zero and NOT write output on unsupported object.
        out_c = tp / "must_not_exist.c"
        r = subprocess.run(
            [sys.executable, str(HERE / "lift_win64.py"), "--input", str(obj1), "--output", str(out_c)],
            capture_output=True, text=True, check=False,
        )
        assert r.returncode == 1 and not out_c.exists(), (r.returncode, r.stderr)
        passed += 1
        print("  [CLI NEG OK] unresolved COFF exited rc=1 with no output written")

        # 8. Transitive closure test on build/win64_funcs.obj starting from w64_pipeline.
        main_obj = HERE / "build" / "win64_funcs.obj"
        if main_obj.exists():
            res = w64.lift_coff_win64(main_obj, functions=["w64_pipeline"])
            got = {f.name for f in res.functions}
            exp = {"w64_pipeline", "w64_sum6", "w64_combine4", "w64_clamp_i64", "w64_gcd_u64", "w64_leaf_mix"}
            assert got == exp, f"closure mismatch: {got} != {exp}"
            passed += 1
            print(f"  [API OK]    transitive closure from w64_pipeline: {len(got)} functions")

    print(f"WIN64 NEGATIVE/API TOTAL: {passed} passed, 0 failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
