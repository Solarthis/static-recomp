#!/usr/bin/env python3
"""Regression + composition + soundness tests for combined_strict.py.

Runs strictly inside static-recomp/object-isa-coverage/ without mutating any sibling folder.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import types

HERE = pathlib.Path(__file__).resolve().parent
RECOMP = HERE.parent
BUILD = HERE / "build"
OC_DIR = RECOMP / "object-calls"
IE_DIR = RECOMP / "isa-coverage"

sys.path.insert(0, str(HERE))
import combined_strict as cs_be  # noqa: E402

SAN_FLAGS = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
OC_EXES = ["gcc_O0", "gcc_O1", "gcc_O2", "gcc_plain", "clang_O1", "clang_O2"]
OC_CASES = ["oc_pick", "oc_either", "oc_factory", "oc_loop", "oc_copy", "oc_job", "oc_table", "oc_renew"]
OC_OPEN = {
    ("gcc_O0", "oc_pick"), ("gcc_O0", "oc_loop"), ("gcc_O0", "oc_copy"), ("gcc_O0", "oc_either"),
    ("clang_O1", "oc_either"), ("clang_O2", "oc_either"),
}
IE_POS_EXPORTS = [
    "t_lzcnt64", "t_lzcnt32", "t_lzcnt16",
    "t_blsi64", "t_blsi32",
    "t_shld64_cl", "t_shld64_imm1", "t_shld32_cl",
    "t_btc64_reg", "t_btc64_mem_reg",
    "t_lock_btr64_imm", "t_lock_btr32_reg", "t_lock_btr16_imm",
    "t_vmovntps256", "t_vmovntps128",
    "t_pause_spin",
]
COMBO_POS = ["cs_combo_vtable", "cs_combo_pause"]
COMBO_NEG = [
    "bad_vmovntps256_clobber",
    "bad_vmovntps128_clobber",
    "bad_shld_mem_clobber",
    "bad_btc_mem_imm_clobber",
    "bad_btc_mem_reg_neg_clobber",
    "bad_lock_btr_mem_reg_neg_clobber",
    "bad_lock_btr_mem_imm_clobber",
    "bad_btc_mem_reg_known_neg",
    "bad_int3_combo",
    "bad_callee_vmovntps_clobber",
]
DYNAMIC = {"unproven_call", "unproven_switch", "indirect_branch"}

passed = failed = 0


def expect(name: str, ok: bool, detail: object = "") -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {name}", flush=True)
    else:
        failed += 1
        print(f"  FAIL {name}: {str(detail)[:600]}", flush=True)


def run(*args):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def plan_issues(plan):
    return [i for v in plan.refused.values() for i in v]


def test_api_and_disagreement() -> None:
    print("api_and_disagreement", flush=True)
    expect("API_VERSION == 1.0", cs_be.API_VERSION == "1.0", cs_be.API_VERSION)
    expect("Unproven is jump_tables.Unproven", cs_be.Unproven is cs_be.jump_tables.Unproven)
    expect("set_pause callable", callable(cs_be.set_pause))
    expect("program/closed_program/check/check_ranges/translate exported",
           all(callable(getattr(cs_be, n, None)) for n in ("program", "closed_program", "check", "check_ranges", "translate")))
    expect("jump_tables._Prover.gpr_writes synced", cs_be.jump_tables._Prover.gpr_writes is cs_be.dp._Prover.gpr_writes)

    # Direct unit test of disagreement() on isa_extra helpers
    class _Op:
        def __init__(self, op_type):
            self.type = op_type

    class _Insn:
        def __init__(self, mnemonic, operands):
            self.mnemonic = mnemonic
            self.operands = operands

    def _fn(rva, mnem, ops, stmts):
        return types.SimpleNamespace(insns={rva: _Insn(mnem, ops)}, stmts={rva: stmts})

    mem, reg = cs_be.cs.X86_OP_MEM, cs_be.cs.X86_OP_REG
    for mnem, ops, stmt in (
        ("vmovntps", [_Op(mem), _Op(reg)], "x64ie_vmovntps256(st, addr, st->ymm[0]);"),
        ("vmovntps", [_Op(mem), _Op(reg)], "x64ie_vmovntps128(st, addr, st->ymm[0].lo);"),
        ("btc", [_Op(mem), _Op(reg)], "x64ie_btc_mem_reg(st, addr, sbit, 64);"),
        ("btc", [_Op(mem), _Op(cs_be.cs.X86_OP_IMM)], "x64ie_btc_mem_imm(st, addr, 3ULL, 64);"),
        ("lock btr", [_Op(mem), _Op(reg)], "x64ie_lock_btr_reg(st, addr, sbit, 64);"),
        ("lock btr", [_Op(mem), _Op(cs_be.cs.X86_OP_IMM)], "x64ie_lock_btr_imm(st, addr, 5ULL, 64);"),
        ("shld", [_Op(mem), _Op(reg), _Op(cs_be.cs.X86_OP_IMM)], "x64_store_n(st, _sh_a, val, 8);"),
    ):
        expect(f"disagreement accepts valid {mnem}", cs_be.disagreement(_fn(0x100, mnem, ops, [stmt])) is None)

    expect("disagreement rejects reg-only stmt calling x64ie_vmovntps256",
           cs_be.disagreement(_fn(0x100, "vmovntps", [_Op(reg), _Op(reg)], ["x64ie_vmovntps256(st, a, v);"])) is not None)
    expect("disagreement rejects vmovntps missing store helper",
           cs_be.disagreement(_fn(0x100, "vmovntps", [_Op(mem), _Op(reg)], ["/* noop */"])) is not None)
    expect("disagreement rejects lock btr missing store helper",
           cs_be.disagreement(_fn(0x100, "lock btr", [_Op(mem), _Op(reg)], ["/* noop */"])) is not None)
    expect("disagreement rejects btc mem missing store helper",
           cs_be.disagreement(_fn(0x100, "btc", [_Op(mem), _Op(reg)], ["/* noop */"])) is not None)
    expect("disagreement rejects shld mem missing store helper",
           cs_be.disagreement(_fn(0x100, "shld", [_Op(mem), _Op(reg), _Op(cs_be.cs.X86_OP_IMM)], ["/* noop */"])) is not None)


def test_object_calls_regression() -> None:
    print("object_calls_regression", flush=True)
    cs_be.set_pause(False)
    for exe in OC_EXES:
        path = OC_DIR / "build" / f"{exe}.exe"
        prog = cs_be.program(path)
        unsound = [n for n in prog.image.exports if n.startswith("no_")]
        expect(f"oc/{exe}: all 15 unsound refused",
               len(unsound) == 15 and not any(prog.plan([n]).complete for n in unsound),
               [n for n in unsound if prog.plan([n]).complete])
        accepted = [n for n in OC_CASES if prog.plan([n]).complete]
        want = {n for n in OC_CASES if (exe, n) not in OC_OPEN}
        expect(f"oc/{exe}: accepted {len(accepted)}/{len(OC_CASES)} matching object-calls", set(accepted) == want, accepted)
        if exe in ("gcc_O2", "clang_O2"):
            entries = accepted + ["oc_log", "oc_reset"]
            have = [f"-DHAVE_{n}" for n in accepted]
            for san in ([], SAN_FLAGS):
                tag = f"oc_{exe}{'_san' if san else ''}"
                ref = BUILD / f"{tag}_ref.o"
                subprocess.run(
                    ["clang++", "-arch", "arm64", "-O2", "-std=c++17", "-fno-exceptions", "-fno-rtti",
                     *san, "-c", str(OC_DIR / "fixture.cpp"), "-o", str(ref)],
                    check=True,
                )
                units = prog.plan(entries).units
                objs = prog.compile_each(units.values(), BUILD / f"{tag}.units", jobs=1, flags=san)
                out_bin = BUILD / tag
                prog.link(objs, out_bin, entries=entries, prefix="oc_",
                          c_files=[OC_DIR / "harness.c", ref], flags=[*san, *have])
                rc, text = run(out_bin, path, *(["short"] if san else []))
                expect(f"oc/{tag}: native arm64 diff ({text})", rc == 0 and text.startswith("OK"), text)

    # Edge cases from object-calls
    edge_path = OC_DIR / "build" / "edge.exe"
    ep = cs_be.program(edge_path)
    bad_edges = []
    for n in sorted(n for n in ep.image.exports if n[:3] in ("ok_", "no_")):
        pl = ep.plan([n])
        good = pl.complete if n.startswith("ok_") else (not pl.complete and {i.code for i in plan_issues(pl)} <= DYNAMIC)
        if not good:
            bad_edges.append((n, plan_issues(pl)))
    expect("oc/edge.exe: all ok_* proven and no_* refused", not bad_edges, bad_edges)

    # closed_program + modules.Program smoke
    cp = cs_be.closed_program(OC_DIR / "build" / "gcc_O2.exe")
    cpl = cp.plan_closed(["oc_pick", "oc_factory", "oc_job", "oc_table"])
    expect("oc/closed_program proves object calls", cpl.complete and any(p.kind == "object" for p in cpl.proofs), plan_issues(cpl))
    md = cs_be._load_private("_cs_test_modules", RECOMP / "modules" / "modules.py")
    expect("modules.Program accepts combined_strict.py", md.Program(edge_path, backend=HERE / "combined_strict.py").plan(["ok_either"]).complete)


def test_isa_coverage_regression() -> None:
    print("isa_coverage_regression", flush=True)
    exe = IE_DIR / "build" / "fixture_isa.exe"
    cs_be.set_pause(True)
    for tag, flags in (("ie_O2", ()), ("ie_san", SAN_FLAGS)):
        res = cs_be.translate(exe, exports=IE_POS_EXPORTS, prefix="ie_", header_name=f"{tag}.h")
        c_path = res.write(BUILD / f"{tag}.c")
        out_bin = BUILD / f"{tag}_app"
        subprocess.run(
            ["clang", *cs_be.CFLAGS, *flags, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"',
             str(IE_DIR / "harness.c"), str(c_path), "-lm", "-o", str(out_bin)],
            check=True,
        )
        rc, text = run(out_bin, exe, "all")
        expect(f"ie/{tag}: native differential ({text})", rc == 0 and "3200 checks" in text, text)
        if tag == "ie_O2":
            for mode in ("trap_unaligned_vmovntps256", "trap_unaligned_vmovntps128"):
                trc, _ = run(out_bin, exe, mode)
                expect(f"ie/runtime trap {mode}", trc != 0, trc)

    expect("ie/bad_int3 refused", any(i.code == "unsupported" for i in cs_be.check(exe, exports=["bad_int3"])))
    expect("ie/bad_shld16_oob refused", any(i.code == "unsupported" for i in cs_be.check(exe, exports=["bad_shld16_oob"])))
    cs_be.set_pause(False)
    expect("ie/set_pause(False) refuses pause", any(i.code == "unsupported" for i in cs_be.check(exe, exports=["t_pause_spin"])))
    cs_be.set_pause(True)


def build_combined_fixture() -> pathlib.Path:
    def_path = BUILD / "fixture_combined.def"
    def_path.write_text("EXPORTS\n" + "\n".join(COMBO_POS + COMBO_NEG) + "\n", encoding="utf-8")
    exe = BUILD / "fixture_combined.exe"
    subprocess.run(
        [
            "x86_64-w64-mingw32-gcc",
            "-nostdlib", "-Wl,-e,cs_combo_vtable,--no-insert-timestamp",
            str(HERE / "fixture_combined.s"),
            str(def_path),
            "-o", str(exe),
        ],
        check=True,
    )
    return exe


def test_combined_fixture() -> None:
    print("combined_fixture", flush=True)
    exe = build_combined_fixture()

    # Check set_pause gating on cs_combo_pause
    cs_be.set_pause(False)
    prog_np = cs_be.program(exe)
    expect("combo/set_pause(False) accepts cs_combo_vtable", prog_np.plan(["cs_combo_vtable"]).complete, plan_issues(prog_np.plan(["cs_combo_vtable"])))
    expect("combo/set_pause(False) refuses cs_combo_pause", not prog_np.plan(["cs_combo_pause"]).complete)

    # Full mode (pause=True)
    cs_be.set_pause(True)
    prog = cs_be.program(exe)
    for name in COMBO_POS:
        pl = prog.plan([name])
        expect(f"combo/positive {name} accepted", pl.complete, plan_issues(pl))
        fn = prog._an.function(prog.image.exports[name])
        kinds = {p.kind for p in [*fn.pointer_calls.values(), *fn.pointer_tails.values()]}
        if name == "cs_combo_vtable":
            expect(f"combo/{name} uses object proof", "object" in kinds, kinds)
        else:
            # cs_combo_pause loads relocated .rdata function pointers (proven as 'table' or 'object')
            expect(f"combo/{name} uses strict proof", bool(kinds) and kinds <= {"object", "table"}, kinds)

    # Check all negative tests fail closed FOR THE RIGHT REASON (memory write invalidated proof / int3 unsupported)
    for name in COMBO_NEG:
        pl = prog.plan([name])
        iss = plan_issues(pl)
        codes = {i.code for i in iss}
        details = " | ".join(i.detail for i in iss)
        if name == "bad_int3_combo":
            ok = not pl.complete and "unsupported" in codes
        else:
            ok = (not pl.complete and codes <= DYNAMIC
                  and "not a known internal function entry" not in details
                  and "not known" in details)
        expect(f"combo/negative {name} refused (fail closed)", ok, iss)

    # Differential native ARM64 execution (-O2 and ASan/UBSan)
    for tag, flags in (("combo_O2", ()), ("combo_san", SAN_FLAGS)):
        res = cs_be.translate(exe, exports=COMBO_POS, prefix="cs_", header_name=f"{tag}.h")
        c_path = res.write(BUILD / f"{tag}.c")
        out_bin = BUILD / f"{tag}_app"
        subprocess.run(
            ["clang", *cs_be.CFLAGS, *flags, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"',
             str(HERE / "harness_combined.c"), str(c_path), "-lm", "-o", str(out_bin)],
            check=True,
        )
        rc, text = run(out_bin, exe)
        expect(f"combo/{tag}: native differential ({text})", rc == 0 and text.startswith("OK 2000 checks"), text)


def main() -> int:
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    test_api_and_disagreement()
    test_object_calls_regression()
    test_isa_coverage_regression()
    test_combined_fixture()
    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
