#!/usr/bin/env python3
"""Tests for static-recomp/closed-calls/closed_calls.py.

Exercises ONLY original self-authored Win64 fixtures and existing source-built
fixtures under ../dispatch/build/ (NO game/title access or measurements).
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
BUILD = HERE / "build"
DISPATCH_BUILD = HERE.parent / "dispatch" / "build"
sys.path.insert(0, str(HERE))
import closed_calls as cc  # noqa: E402

POS_STD = [
    "cc_direct_arg",
    "cc_two_roots_a",
    "cc_two_roots_b",
    "cc_tail_arg",
    "cc_recurse_arg",
    "cc_with_import",
]
POS_WIDE = ["cc_wide_12"]
POS_ALL = POS_STD + POS_WIDE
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


def build_fixture(opt_flag: str, name: str) -> pathlib.Path:
    def_path = BUILD / "ucrt.def"
    lib_path = BUILD / "libucrt.a"
    if not lib_path.exists():
        def_path.write_text("LIBRARY ucrtbase.dll\nEXPORTS\nsin\ntoupper\n", encoding="utf-8")
        subprocess.run(
            ["x86_64-w64-mingw32-dlltool", "-d", str(def_path), "-l", str(lib_path), "-m", "i386:x86-64"],
            check=True,
        )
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
            "-Wl,-e,cc_direct_arg,--no-insert-timestamp",
            str(HERE / "fixture_closed.c"),
            str(lib_path),
            "-o",
            str(exe),
        ],
        check=True,
    )
    return exe


def build_native_ref(out_o: pathlib.Path, flags=()) -> pathlib.Path:
    subprocess.run(
        ["clang", "-arch", "arm64", "-O2", "-ffp-contract=off", *flags, "-c", str(HERE / "fixture_closed.c"), "-o", str(out_o)],
        check=True,
    )
    return out_o


def test_end_to_end(tag: str, exe: pathlib.Path, ref_o: pathlib.Path, *, flags=(), rounds=200):
    prog = cc.Program(exe, max_args=32)
    plan = prog.plan_closed(POS_ALL)
    expect(f"{tag}: closed plan complete", plan.complete, plan.refused)
    proof_kinds = {p.kind for p in plan.proofs}
    expect(f"{tag}: has strict argument & import proofs", {"argument", "import"} <= proof_kinds, proof_kinds)
    expect(f"{tag}: zero conditional/probe proofs", not (proof_kinds & {"conditional", "probe"}), proof_kinds)
    ctx = prog.context(plan)
    objs = ctx.compile_each(plan.units.values(), BUILD / f"{tag}.units", flags=flags)
    out_bin = BUILD / f"{tag}_app"
    m = ctx.link(
        objs, out_bin,
        entries=POS_STD,
        wide_entries=POS_WIDE,
        c_files=[HERE / "harness.c", ref_o],
        prefix="cc_",
        flags=flags,
    )
    expect(f"{tag}: manifest non-conditional", m["conditional"] is False)
    r = subprocess.run([str(out_bin), str(exe), str(rounds)], capture_output=True, text=True)
    expect(f"{tag}: native ARM64 comparison ({r.stdout.strip()})", r.returncode == 0, r.stderr)
    return prog, plan, ctx, objs


def test_negatives(exe: pathlib.Path, prog, plan, ctx, objs) -> None:
    # 1. External root calling its own parameter directly -> refused!
    p_param = prog.plan_closed(["neg_root_param"])
    expect("unknown root param refused", not p_param.complete, p_param.proofs)

    # 2. Mixed caller (constant + external unknown) -> refused!
    p_mix = prog.plan_closed(["neg_mixed_caller"])
    expect("uncertain/mixed caller refused", not p_mix.complete, p_mix.proofs)

    # 3. Unknown CRT import (toupper) -> refused with unknown_import!
    p_imp = prog.plan_closed(["neg_unknown_import"])
    codes_imp = {i.code for v in p_imp.refused.values() for i in v}
    expect("unknown import refused", not p_imp.complete and "unknown_import" in codes_imp, codes_imp)

    # 4. Widened roots exposing apply_op alias -> refused!
    p_wide_root = prog.plan_closed(["cc_direct_arg", "exposed_apply_alias"])
    expect("widened root exposing helper refused", not p_wide_root.complete, p_wide_root.proofs)

    # 5. Widened roots including internal helper RVA (with an argument proof) directly -> refused!
    helper_rva = next(p.fn_rva for p in plan.proofs if p.kind == "argument")
    p_direct_helper = prog.plan_closed(["cc_direct_arg", helper_rva])
    expect("internal helper promoted to root refused", not p_direct_helper.complete, p_direct_helper.proofs)

    # 6. Extra entry point outside proven roots rejected at link time!
    try:
        ctx.link(objs, BUILD / "must_not_exist_extra", entries=POS_STD + ["neg_root_param"], wide_entries=POS_WIDE)
        expect("extra entry point rejected", False)
    except cc.LinkError as exc:
        expect("extra entry point rejected", "not in the proven closed roots" in str(exc), exc)

    # 7. Standard 8-arg wrapper rejects cc_wide_12!
    try:
        ctx.link(objs, BUILD / "must_not_exist_w8", entries=POS_STD + ["cc_wide_12"])
        expect("std 8-arg wrapper rejects cc_wide_12", False)
    except cc.LinkError as exc:
        expect("std 8-arg wrapper rejects cc_wide_12", "reads more than 8 arguments" in str(exc), exc)

    # 8. Mixed contexts: objects from {cc_direct_arg} MUST NOT link in {POS_ALL}!
    plan_sub = prog.plan_closed(["cc_direct_arg"])
    expect("sub-plan complete", plan_sub.complete, plan_sub.refused)
    expect("distinct closure_tag for different roots", plan_sub.closure_tag != plan.closure_tag)
    ctx_sub = prog.context(plan_sub)
    objs_sub = ctx_sub.compile_each(plan_sub.units.values(), BUILD / "sub.units")
    req_mix = ctx.requirements(objs_sub, entries=["cc_direct_arg"])
    expect("mixed context objects rejected", bool(req_mix.problems), req_mix)

    # 9. Missing object -> LinkError!
    req_miss = ctx.requirements(objs[:-1], entries=POS_STD, wide_entries=POS_WIDE)
    expect("missing object rejected", bool(req_miss.missing), req_miss)

    # 10. Tampered/stale .json metadata (proofs_digest / sha256) -> rejected!
    tamper_dir = BUILD / "tamper.units"
    shutil.rmtree(tamper_dir, ignore_errors=True)
    shutil.copytree(BUILD / "gcc_O2.units", tamper_dir)
    t_objs = sorted(tamper_dir.glob("fn_*.o"))
    meta_path = t_objs[0].with_suffix(".json")
    meta = json.loads(meta_path.read_text())
    meta["closure_context"]["proofs_digest"] = "0" * 16
    meta_path.write_text(json.dumps(meta))
    req_tamper = ctx.requirements(t_objs, entries=POS_STD, wide_entries=POS_WIDE)
    expect("tampered proofs_digest rejected", any("proofs_digest" in p for p in req_tamper.problems), req_tamper)

    # 11. Stale/tampered .o bytes -> SHA-256 mismatch rejected!
    raw = bytearray(t_objs[1].read_bytes())
    raw[-1] ^= 0xFF
    t_objs[1].write_bytes(bytes(raw))
    req_stale = ctx.requirements(t_objs, entries=POS_STD, wide_entries=POS_WIDE)
    expect("stale/corrupted .o rejected", any("SHA-256" in p for p in req_stale.problems), req_stale)

    # 12. Budget limits (max_closed_functions=1, max_arg_values=1) fail closed!
    prog_tiny_fn = cc.Program(exe, max_closed_functions=1)
    p_bf = prog_tiny_fn.plan_closed(["cc_direct_arg"])
    codes_bf = {i.code for v in p_bf.refused.values() for i in v}
    expect("max_closed_functions=1 fails closed", not p_bf.complete and "closed_budget_exceeded" in codes_bf, codes_bf)

    prog_tiny_val = cc.Program(exe, max_arg_values=1)
    p_bv = prog_tiny_val.plan_closed(["cc_direct_arg"])
    expect("max_arg_values=1 fails closed on 2 targets", not p_bv.complete, p_bv.proofs)

    # 13. Plain wide_entry objects rejected inside closed-calls context!
    plain_we = cc.we.Program(exe, max_args=32, backend=cc.load_address_values())
    plain_plan = plain_we.plan(["cc_two_roots_a"])
    if plain_plan.complete:
        plain_objs = plain_we.compile_each(plain_plan.units.values(), BUILD / "plain.units")
        req_plain = ctx.requirements(plain_objs, entries=["cc_two_roots_a"])
        expect("plain wide_entry objects rejected in closed context", bool(req_plain.problems), req_plain)
    else:
        expect("plain wide_entry cannot even translate cc_two_roots_a without closed-calls", True)

    # 14. Recursive proof widened to BOTH targets ({op_add, op_xor})!
    #     Under gcc_O2 GCC lowers tail-recursion to a loop (intraprocedural kind='constant', 2 targets);
    #     under gcc_O1 real recursion stays and fixed-point argument propagation proves kind='argument' (2 targets)!
    p_rec = prog.plan_closed(["cc_recurse_arg"])
    expect("gcc_O2 recursive closed plan complete (2 targets)", p_rec.complete and any(len(p.targets) == 2 for p in p_rec.proofs), p_rec.proofs)
    prog_o1 = cc.Program(BUILD / "gcc_O1.exe", max_args=32)
    p_rec1 = prog_o1.plan_closed(["cc_recurse_arg"])
    expect(
        "gcc_O1 real recursive fixed-point widens to kind='argument' (2 targets)",
        p_rec1.complete and any(p.kind == "argument" and len(p.targets) == 2 for p in p_rec1.proofs),
        p_rec1.proofs,
    )

    # ---- Review regression tests ----
    # 15. Cross-image plan rejected (gcc_O2 plan passed to gcc_O1 Program.context)
    try:
        prog_o1.context(plan)
        expect("gcc_O2 plan rejected by gcc_O1 Program.context", False)
    except ValueError:
        expect("gcc_O2 plan rejected by gcc_O1 Program.context", True)

    # 16. Cross-settings plans rejected (max_args, max_closed_functions, max_arg_values, optimize, heap_size)
    for lbl, kw in (
        ("max_args=16", {"max_args": 16}),
        ("max_closed_functions=64", {"max_closed_functions": 64}),
        ("max_arg_values=32", {"max_arg_values": 32}),
        ("optimize=False", {"optimize": False}),
        ("heap_size=32MiB", {"heap_size": 32 << 20}),
    ):
        other = cc.Program(exe, **kw)
        try:
            other.context(plan)
            expect(f"context rejects plan with different {lbl}", False)
        except ValueError:
            expect(f"context rejects plan with different {lbl}", True)

    # 17. Empty entries / empty plan roots rejected
    try:
        prog.plan_closed([])
        expect("plan_closed([]) rejected", False)
    except ValueError:
        expect("plan_closed([]) rejected", True)

    # 18. plan.units and plan.entries are immutable (MappingProxyType)
    try:
        plan.units[0xDEADBEEF] = None  # type: ignore[index]
        expect("plan.units immutable", False)
    except TypeError:
        expect("plan.units immutable", True)
    try:
        plan.entries["injected"] = 0  # type: ignore[index]
        expect("plan.entries immutable", False)
    except TypeError:
        expect("plan.entries immutable", True)

    # 19. Setting units[].reach = 0 in copied .json STILL rejects cc_wide_12 as STANDARD AND flags altered metadata!
    reach_dir = BUILD / "reach_tamper.units"
    shutil.rmtree(reach_dir, ignore_errors=True)
    shutil.copytree(BUILD / "gcc_O2.units", reach_dir)
    r_objs = sorted(reach_dir.glob("fn_*.o"))
    for op in r_objs:
        mp = op.with_suffix(".json")
        m = json.loads(mp.read_text())
        for u in m["units"]:
            u["reach"] = 0
        mp.write_text(json.dumps(m))
    req_r0 = ctx.requirements(r_objs, entries=POS_STD + ["cc_wide_12"])
    expect("reach=0 tamper still refuses cc_wide_12 as standard entry", any("reads more than 8 arguments" in p for p in req_r0.problems), req_r0)
    expect("reach=0 tamper flags altered metadata", any("altered metadata" in p for p in req_r0.problems), req_r0)

    # 20. Altered tails, missing unit record, duplicate unit record, unexpected/malformed unit record in .json rejected
    def _copy_objs(tag):
        d = BUILD / f"{tag}.units"
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(BUILD / "gcc_O2.units", d)
        return sorted(d.glob("fn_*.o"))

    t_objs = _copy_objs("tails_tamper")
    mp = t_objs[0].with_suffix(".json")
    m = json.loads(mp.read_text())
    m["units"][0]["tails"] = ["0x1234"]
    mp.write_text(json.dumps(m))
    req_t = ctx.requirements(t_objs, entries=POS_STD, wide_entries=POS_WIDE)
    expect("altered tails in .json rejected", any("altered metadata" in p for p in req_t.problems), req_t)

    d_objs = _copy_objs("dup_tamper")
    mp = d_objs[0].with_suffix(".json")
    m = json.loads(mp.read_text())
    m["units"].append(dict(m["units"][0]))
    mp.write_text(json.dumps(m))
    req_d = ctx.requirements(d_objs, entries=POS_STD, wide_entries=POS_WIDE)
    expect("duplicate unit record in .json rejected", any("duplicate unit record" in p for p in req_d.problems), req_d)

    ms_objs = _copy_objs("missing_meta_tamper")
    mp = ms_objs[0].with_suffix(".json")
    m = json.loads(mp.read_text())
    m["units"] = []
    mp.write_text(json.dumps(m))
    req_ms = ctx.requirements(ms_objs, entries=POS_STD, wide_entries=POS_WIDE)
    expect("missing unit description in .json rejected", any("missing description" in p for p in req_ms.problems), req_ms)

    mal_objs = _copy_objs("malformed_meta_tamper")
    mp = mal_objs[0].with_suffix(".json")
    m = json.loads(mp.read_text())
    m["units"].append({"bad": 1})
    mp.write_text(json.dumps(m))
    req_mal = ctx.requirements(mal_objs, entries=POS_STD, wide_entries=POS_WIDE)
    expect("malformed unit record in .json rejected", any("malformed unit record" in p for p in req_mal.problems), req_mal)

    unx_objs = _copy_objs("unexpected_meta_tamper")
    mp = unx_objs[0].with_suffix(".json")
    m = json.loads(mp.read_text())
    fake_u = dict(m["units"][0])
    fake_u["rva"] = "0xdeadbeef"
    m["units"].append(fake_u)
    mp.write_text(json.dumps(m))
    req_unx = ctx.requirements(unx_objs, entries=POS_STD, wide_entries=POS_WIDE)
    expect("unexpected unit record in .json rejected", any("unexpected unit" in p for p in req_unx.problems), req_unx)

    # 21. Modified / foreign unit rejected at compile time (writes zero files)
    first_u = next(iter(plan.units.values()))
    import dataclasses as _dc
    forged_u = _dc.replace(first_u, c_source=first_u.c_source + "\n/* tampered */\n")
    try:
        ctx.compile(forged_u, BUILD / "must_not_compile.o")
        expect("modified unit rejected at compile time", False)
    except ValueError:
        expect("modified unit rejected at compile time", not list(BUILD.glob("must_not_compile*")))

    foreign_u = next(iter(plan_sub.units.values()))
    try:
        ctx.compile(foreign_u, BUILD / "must_not_compile_foreign.o")
        expect("foreign unit rejected at compile time", False)
    except ValueError:
        expect("foreign unit rejected at compile time", not list(BUILD.glob("must_not_compile_foreign*")))

    # 22. Public support() enforces root & authoritative reach guards BEFORE writing any file
    sup_bad_dir = BUILD / "sup_must_not_exist"
    shutil.rmtree(sup_bad_dir, ignore_errors=True)
    for lbl, kw in (
        ("extra entry outside roots", {"entries": ["neg_root_param"]}),
        ("cc_wide_12 as standard entry", {"entries": ["cc_wide_12"]}),
    ):
        try:
            ctx.support(sup_bad_dir, **kw)
            expect(f"support() rejects {lbl}", False)
        except cc.LinkError:
            expect(f"support() rejects {lbl} (no files written)", not sup_bad_dir.exists())
    try:
        ctx.support(sup_bad_dir)
        expect("support() rejects empty entries", False)
    except ValueError:
        expect("support() rejects empty entries (no files written)", not sup_bad_dir.exists())


def test_dispatch_existing_fixtures() -> None:
    """Exercise existing source-built Win64 .exe fixtures from ../dispatch/build/ (read-only)."""
    cases = (
        ("gcc_O2.exe", ["st_fold", "st_methods", "st_checked"]),
        ("gcc_tail.exe", ["st_fold", "st_methods", "st_checked"]),
        # dispatch.py itself refuses clang_O2.exe's st_checked; verify parity on st_fold/st_methods + refusal on st_checked
        ("clang_O2.exe", ["st_fold", "st_methods"]),
    )
    for name, entries in cases:
        exe = DISPATCH_BUILD / name
        if not exe.is_file():
            continue
        prog = cc.Program(exe, max_args=32)
        plan = prog.plan_closed(entries)
        expect(f"dispatch/{name}: {entries} closed plan complete", plan.complete, plan.refused)
        kinds = {p.kind for p in plan.proofs}
        expect(f"dispatch/{name}: strict proof kinds only", not (kinds & {"conditional", "probe"}), kinds)
        expect(f"dispatch/{name}: contains argument proof", "argument" in kinds, kinds)
        ctx = prog.context(plan)
        objs = ctx.compile_each(plan.units.values(), BUILD / f"dp_{exe.stem}.units")
        req = ctx.requirements(objs, entries=entries)
        expect(f"dispatch/{name}: specialized objects verified", not req.missing and not req.problems, req)
        # Negative: dp_apply (external callback) MUST be refused!
        p_bad = prog.plan_closed(["dp_apply"])
        expect(f"dispatch/{name}: dp_apply refused without rules", not p_bad.complete, p_bad.proofs)
    # Confirm clang_O2.exe st_checked is refused identically to dispatch.py
    c_exe = DISPATCH_BUILD / "clang_O2.exe"
    if c_exe.is_file():
        c_prog = cc.Program(c_exe, max_args=32)
        c_chk = c_prog.plan_closed(["st_checked"])
        expect("dispatch/clang_O2.exe: st_checked refused identically to dispatch.py", not c_chk.complete, c_chk.proofs)


def main() -> int:
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True, exist_ok=True)

    ref_o = build_native_ref(BUILD / "ref.o")
    ref_san_o = build_native_ref(BUILD / "ref_san.o", SAN_FLAGS)

    exe_o2 = build_fixture("-O2", "gcc_O2")
    exe_o1 = build_fixture("-O1", "gcc_O1")

    prog, plan, ctx, objs = test_end_to_end("gcc_O2", exe_o2, ref_o, rounds=200)
    test_end_to_end("gcc_O1", exe_o1, ref_o, rounds=100)
    test_end_to_end("gcc_O2_san", exe_o2, ref_san_o, flags=SAN_FLAGS, rounds=100)

    test_negatives(exe_o2, prog, plan, ctx, objs)
    test_dispatch_existing_fixtures()

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
