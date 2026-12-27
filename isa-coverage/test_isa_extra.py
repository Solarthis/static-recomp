#!/usr/bin/env python3
"""Differential native tests for static-recomp/isa-coverage/isa_extra.py."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
BUILD = HERE / "build"
sys.path.insert(0, str(HERE))
import isa_extra as ie  # noqa: E402

POS_EXPORTS = [
    "t_lzcnt64", "t_lzcnt32", "t_lzcnt16",
    "t_blsi64", "t_blsi32",
    "t_shld64_cl", "t_shld64_imm1", "t_shld32_cl",
    "t_btc64_reg", "t_btc64_mem_reg",
    "t_lock_btr64_imm", "t_lock_btr32_reg", "t_lock_btr16_imm",
    "t_vmovntps256", "t_vmovntps128",
    "t_pause_spin",
]
SAN_FLAGS = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
passed = failed = 0


def expect(name: str, ok: bool, detail: object = "") -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {name}")
    else:
        failed += 1
        print(f"  FAIL {name}: {str(detail)[:400]}")


def build_fixture() -> pathlib.Path:
    def_path = BUILD / "fixture_isa.def"
    all_syms = POS_EXPORTS + ["bad_int3", "bad_shld16_oob"]
    def_path.write_text("EXPORTS\n" + "\n".join(all_syms) + "\n", encoding="utf-8")
    exe = BUILD / "fixture_isa.exe"
    subprocess.run(
        [
            "x86_64-w64-mingw32-gcc",
            "-nostdlib", "-Wl,-e,t_lzcnt64,--no-insert-timestamp",
            str(HERE / "fixture_isa.s"),
            str(def_path),
            "-o", str(exe),
        ],
        check=True,
    )
    return exe


def build_and_run(tag: str, exe: pathlib.Path, flags=()) -> pathlib.Path:
    ie.set_pause(True)
    res = ie.translate(exe, exports=POS_EXPORTS, prefix="ie_", header_name=f"{tag}.h")
    c_path = res.write(BUILD / f"{tag}.c")
    out_bin = BUILD / f"{tag}_app"
    subprocess.run(
        ["clang", *ie.CFLAGS, *flags, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"',
         str(HERE / "harness.c"), str(c_path), "-lm", "-o", str(out_bin)],
        check=True,
    )
    r = subprocess.run([str(out_bin), str(exe), "all"], capture_output=True, text=True)
    expect(f"{tag}: native differential ({r.stdout.strip()})", r.returncode == 0, r.stderr)
    return out_bin


def main() -> int:
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    exe = build_fixture()

    # 1. Check Unproven export parity
    expect("Unproven exported & matches jump_tables", ie.Unproven is ie.jump_tables.Unproven)

    # 2. Positive -O2 and ASan+UBSan
    app = build_and_run("isa_O2", exe)
    build_and_run("isa_san", exe, flags=SAN_FLAGS)

    # 3. Runtime alignment traps on vmovntps 256/128
    for mode in ("trap_unaligned_vmovntps256", "trap_unaligned_vmovntps128"):
        r = subprocess.run([str(app), str(exe), mode], capture_output=True, text=True)
        expect(f"runtime trap: {mode}", r.returncode != 0, (r.returncode, r.stderr))

    # 4. Static rejections (fail closed)
    issues_int3 = ie.check(exe, exports=["bad_int3"])
    expect("bad_int3 strictly refused", any(i.code == "unsupported" for i in issues_int3), issues_int3)
    issues_sh16 = ie.check(exe, exports=["bad_shld16_oob"])
    expect("bad_shld16_oob (count=17) strictly refused", any(i.code == "unsupported" for i in issues_sh16), issues_sh16)

    # 5. set_pause(False) disables pause cleanly
    ie.set_pause(False)
    issues_np = ie.check(exe, exports=["t_pause_spin"])
    expect("set_pause(False) refuses pause", any(i.code == "unsupported" for i in issues_np), issues_np)
    ie.set_pause(True)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
