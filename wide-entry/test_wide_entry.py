#!/usr/bin/env python3
"""Tests for static-recomp/wide-entry/wide_entry.py.

Uses ONLY original source-built Win64 fixtures compiled with
x86_64-w64-mingw32-gcc (zero game/title/launcher access).
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
BUILD = HERE / "build"
sys.path.insert(0, str(HERE))
import wide_entry as we  # noqa: E402

STD_ENTRIES = ["std_sum8"]
WIDE_ENTRIES = [
    "std_sum8",
    "wide_sum16",
    "wide_sum32",
    "wide_mix16",
    "wide_shadow_align",
    "wide_recurse",
    "wide_buffer_mix",
    "wide_tail_20",
    "wide_oob_buf",
    "wide_read_slot15",
]
ALL_PLAN = WIDE_ENTRIES + ["wide_over33"]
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


def build_win64_fixture(opt_flag: str, name: str) -> pathlib.Path:
    exe = BUILD / f"{name}.exe"
    subprocess.run(
        [
            "x86_64-w64-mingw32-gcc",
            opt_flag,
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-fno-stack-protector",
            "-s",
            "-Wl,-e,std_sum8,--no-insert-timestamp",
            str(HERE / "fixture_wide.c"),
            "-o",
            str(exe),
        ],
        check=True,
    )
    return exe


def build_native_ref_obj(out_o: pathlib.Path, flags=()) -> pathlib.Path:
    subprocess.run(
        [
            "clang",
            "-arch",
            "arm64",
            "-O2",
            "-D__declspec(x)=",
            *flags,
            "-c",
            str(HERE / "fixture_wide.c"),
            "-o",
            str(out_o),
        ],
        check=True,
    )
    return out_o


def test_layout_validation() -> None:
    for bad in (0, 4, 7, 65, 128, True, "16"):
        try:
            we.compute_layout(bad)  # type: ignore[arg-type]
            expect(f"reject max_args={bad!r}", False)
        except ValueError:
            expect(f"reject max_args={bad!r}", True)
    for n in (8, 16, 24, 32, 64):
        lim, off = we.compute_layout(n)
        expect(
            f"layout max_args={n} aligned & canary gap",
            lim == 0x28 + (n - 4) * 8 and (off % 16 == 8) and (off + lim <= we.BUFFER_OFF - we.CANARY_GAP),
            (lim, hex(off)),
        )


def test_build_and_run(tag: str, exe: pathlib.Path, ref_o: pathlib.Path, *, flags=(), rounds=200) -> pathlib.Path:
    prog = we.Program(exe, max_args=32)
    plan = prog.plan(WIDE_ENTRIES)
    expect(f"{tag}: plan complete & non-conditional", plan.complete and not any(u.conditional for u in plan.units.values()), plan.refused)
    objs = prog.compile_each(plan.units.values(), BUILD / f"{tag}.units", jobs=1, flags=flags)
    out_bin = BUILD / f"{tag}_app"
    prog.link(
        objs,
        out_bin,
        entries=STD_ENTRIES,
        wide_entries=WIDE_ENTRIES,
        c_files=[HERE / "harness.c", ref_o],
        prefix="we_",
        flags=flags,
    )
    r = subprocess.run([str(out_bin), str(exe), "all", str(rounds)], capture_output=True, text=True)
    expect(f"{tag}: native ARM64 comparison ({r.stdout.strip()})", r.returncode == 0, r.stderr)
    return out_bin


def test_refusals(exe: pathlib.Path) -> None:
    prog32 = we.Program(exe, max_args=32)
    plan = prog32.plan(ALL_PLAN)
    expect("refusals: full plan incl wide_over33 complete as units", plan.complete, plan.refused)
    objs32 = prog32.compile_each(plan.units.values(), BUILD / "refuse32.units", jobs=1)

    # 1. Standard 8-arg wrapper MUST refuse every real wide entry (>8 args) and tail-20!
    for w in ("wide_sum16", "wide_sum32", "wide_mix16", "wide_shadow_align", "wide_recurse", "wide_buffer_mix", "wide_tail_20", "wide_over33"):
        try:
            prog32.link(objs32, BUILD / "must_not_exist", entries=[w], prefix="we_")
            expect(f"std 8-arg refuses {w}", False)
        except we.LinkError as exc:
            expect(f"std 8-arg refuses {w}", "reads more than 8 arguments" in str(exc), exc)
    expect("std 8-arg refusal wrote nothing", not list(BUILD.glob("must_not_exist*")))

    # 2. max_args=32 wide wrapper MUST refuse 33-arg function!
    try:
        prog32.link(objs32, BUILD / "must_not_exist33", wide_entries=["wide_over33"], prefix="we_")
        expect("wide 32-arg refuses wide_over33", False)
    except we.LinkError as exc:
        expect("wide 32-arg refuses wide_over33", "reads more than 32 arguments" in str(exc), exc)

    # 3. max_args=16 wide wrapper MUST refuse 20-arg tail wrapper and 32-arg function!
    prog16 = we.Program(exe, max_args=16)
    plan16 = prog16.plan(ALL_PLAN)
    objs16 = prog16.compile_each(plan16.units.values(), BUILD / "refuse16.units", jobs=1)
    for w in ("wide_tail_20", "wide_buffer_mix", "wide_sum32", "wide_over33"):
        try:
            prog16.link(objs16, BUILD / "must_not_exist16", wide_entries=[w], prefix="we_")
            expect(f"wide 16-arg refuses {w}", False)
        except we.LinkError as exc:
            expect(f"wide 16-arg refuses {w}", "reads more than 16 arguments" in str(exc), exc)

    # 4. max_args=16 objects MUST NOT link against max_args=32 program (tag mismatch)!
    expect("tag differs between max_args=16 and max_args=32", prog16.tag != prog32.tag)
    req_mix = prog32.requirements(objs16, wide_entries=["wide_sum16"])
    expect("mixing max_args=16 objects into max_args=32 fails", bool(req_mix.problems), req_mix)

    # 5. Standard heap.Program compatibility remains green for std_sum8!
    hprog = we.hp.Program(exe, backend=we.DEFAULT_BACKEND)
    hplan = hprog.plan(["std_sum8"])
    hobjs = hprog.compile_each(hplan.units.values(), BUILD / "heap_std.units", jobs=1)
    hreq = hprog.requirements(hobjs, ["std_sum8"])
    expect("standard heap.Program std_sum8 intact", not hreq.missing and not hreq.problems, hreq)


def test_runtime_traps(app_bin: pathlib.Path, exe: pathlib.Path) -> None:
    for mode in (
        "trap_arg_count",
        "trap_arg_count_neg",
        "trap_buf_too_big",
        "trap_buf_null",
        "trap_call_null",
        "trap_inst_null",
        "trap_inst_freed",
        "trap_oob_canary",
        "trap_oob_before_buf",
    ):
        r = subprocess.run([str(app_bin), str(exe), mode], capture_output=True, text=True)
        expect(f"runtime trap: {mode}", r.returncode != 0, (r.returncode, r.stdout, r.stderr))


def main() -> int:
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    test_layout_validation()

    ref_o = build_native_ref_obj(BUILD / "ref.o")
    ref_san_o = build_native_ref_obj(BUILD / "ref_san.o", SAN_FLAGS)

    exe_o2 = build_win64_fixture("-O2", "fixture_O2")
    exe_o1 = build_win64_fixture("-O1", "fixture_O1")
    exe_o0 = build_win64_fixture("-O0", "fixture_O0")

    app_o2 = test_build_and_run("gcc_O2", exe_o2, ref_o, rounds=250)
    test_build_and_run("gcc_O1", exe_o1, ref_o, rounds=100)
    test_build_and_run("gcc_O0", exe_o0, ref_o, rounds=100)
    test_build_and_run("gcc_O2_san", exe_o2, ref_san_o, flags=SAN_FLAGS, rounds=100)

    test_refusals(exe_o2)
    test_runtime_traps(app_o2, exe_o2)

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
