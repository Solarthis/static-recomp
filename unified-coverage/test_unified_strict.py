#!/usr/bin/env python3
"""Tests for unified_strict.py:
  1. All 21 address-values/build/bad_addr.dll negative cases stay refused (code_address).
  2. Combined Win64 fixture exercising ALL FOUR layers in ONE native ARM64 executable:
     isa_extra + non-.pdata leaf_entries + tls_runtime (__declspec(thread) + callback) + win32_imports
     verified differentially under BOTH -O2 -Wall -Wextra -Werror -pthread AND ASan+UBSan,
     plus runtime trap verification before x64tls_attach_process().
  3. Negative / fail-closed tests (deferred callbacks refused at link/translate/runtime_source/support,
     bad_int3 refused, invalid gs: refused, unknown import refused, leaf starting with padding refused,
     enable_tls=False refuses gs: and skips DIR_TLS callback requirement, set_pause(False) refuses pause).
  4. Regression compatibility on existing sibling fixtures (read-only):
     isa-coverage, leaf-entries, tls-runtime, win32-imports.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
RECOMP = HERE.parent
BUILD = HERE / "build"

sys.path.insert(0, str(HERE))
import unified_strict as us  # noqa: E402

REF_FLAGS = ["-O2", "-Wall", "-Wextra", "-Werror", "-pthread"]
SAN_FLAGS = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]

passed = failed = 0


def expect(name: str, ok: bool, detail: object = "") -> bool:
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {name}", flush=True)
        return True
    failed += 1
    print(f"  FAIL {name}: {str(detail)[:600]}", flush=True)
    return False


def run(*args):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()


def must(*args):
    rc, out = run(*args)
    if rc != 0:
        raise RuntimeError(f"command failed ({rc}): {args[0]}: {out[-1500:]}")
    return out


def plan_issues(plan):
    return [i for v in plan.refused.values() for i in v]


def _make_import_lib(dll_name: str, funcs: list[str], folder: pathlib.Path) -> pathlib.Path:
    def_path = folder / f"{dll_name}.def"
    lib_path = folder / f"{dll_name}.lib"
    def_path.write_text(f"LIBRARY {dll_name}\nEXPORTS\n" + "\n".join(funcs) + "\n", encoding="utf-8")
    must("lld-link", "/lib", "/nologo", f"/def:{def_path}", "/machine:x64", f"/out:{lib_path}")
    return lib_path


def _parse_map_rvas(map_path: pathlib.Path, base: int) -> dict[str, int]:
    out = {}
    for name, addr in re.findall(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})", map_path.read_text(), re.M):
        out[name] = int(addr, 16) - base
    return out


def build_unified_fixture() -> tuple[pathlib.Path, dict[str, int]]:
    lib_dir = BUILD / "libs"
    lib_dir.mkdir(parents=True, exist_ok=True)
    k32 = _make_import_lib("kernel32.dll", [
        "GetProcessHeap", "HeapAlloc", "HeapFree",
        "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue",
        "GetCurrentThreadId",
        "InitializeCriticalSectionEx", "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
        "mystery_unknown_import",
    ], lib_dir)
    ucrt = _make_import_lib("ucrtbase.dll", ["strtod", "fma"], lib_dir)

    win_cc = ["nice", "-n", "15", "clang", "-target", "x86_64-pc-windows-msvc", "-mavx2", "-mbmi", "-mbmi2"]
    must(*win_cc, "-O2", "-fno-builtin", "-fno-stack-protector", "-c", HERE / "fixture_unified.c", "-o", BUILD / "fixture_unified.obj")
    must(*win_cc, "-c", HERE / "fixture_unified_ops.S", "-o", BUILD / "fixture_unified_ops.obj")
    must(*win_cc, "-c", HERE / "fixture_unified_tls.S", "-o", BUILD / "fixture_unified_tls.obj")

    dll = BUILD / "fixture_unified.dll"
    map_path = BUILD / "fixture_unified.map"
    must(
        "nice", "-n", "15", "lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib",
        "/dynamicbase", "/timestamp:0", "/base:0x180000000", "/opt:noicf",
        f"/map:{map_path}",
        "/export:uf_run", "/export:bad_unknown_imp",
        "/export:bad_int3", "/export:bad_gs_peb", "/export:uf_gs_only",
        f"/out:{dll}",
        BUILD / "fixture_unified.obj",
        BUILD / "fixture_unified_ops.obj",
        BUILD / "fixture_unified_tls.obj",
        k32, ucrt,
    )
    img = us.PEImage(dll)
    return dll, _parse_map_rvas(map_path, img.image_base)


def test_api_and_bad_addr() -> None:
    print("api_and_bad_addr", flush=True)
    expect("API_VERSION == 1.0", us.API_VERSION == "1.0", us.API_VERSION)
    expect("Unproven is jump_tables.Unproven", us.Unproven is us.jump_tables.Unproven)
    expect("all 4 capability APIs present",
           all(callable(getattr(us, n, None)) for n in ("set_pause", "is_verified_leaf", "get_tls_info", "imports", "program")))

    bad_dll = RECOMP / "address-values" / "build" / "bad_addr.dll"
    img = us.PEImage(bad_dll)
    names = sorted(n for n in img.exports if n.startswith("bad_"))
    expect("bad_addr.dll has 21 negative cases", len(names) == 21, len(names))
    us.set_pause(True)
    bad_failures = []
    for n in names:
        iss = us.check(img, exports=[n], enable_tls=True, enable_leaves=True)
        codes = {i.code for i in iss}
        if "code_address" not in codes:
            bad_failures.append((n, sorted(codes)))
    expect("all 21 bad_addr.dll negative cases refused with code_address (tls=True, leaves=True)",
           not bad_failures, bad_failures)

    bad_failures_off = []
    for n in names:
        iss = us.check(img, exports=[n], enable_tls=False, enable_leaves=True)
        codes = {i.code for i in iss}
        if "code_address" not in codes:
            bad_failures_off.append((n, sorted(codes)))
    expect("all 21 bad_addr.dll negative cases refused with code_address (tls=False, leaves=True)",
           not bad_failures_off, bad_failures_off)


def test_combined_unified_fixture() -> None:
    print("combined_unified_fixture", flush=True)
    dll, syms = build_unified_fixture()
    img = us.PEImage(dll)

    # Confirm uf_leaf_mix has NO .pdata entry and IS a verified leaf entry
    leaf_rva = syms["uf_leaf_mix"]
    leaf_alt_rva = syms["uf_leaf_alt"]
    pad_rva = syms["uf_pad_start"]
    expect("uf_leaf_mix and uf_leaf_alt have no .pdata entry",
           img.runtime_function(leaf_rva) is None and img.runtime_function(leaf_alt_rva) is None,
           (hex(leaf_rva), hex(leaf_alt_rva)))
    expect("uf_leaf_mix and uf_leaf_alt NOT in exports",
           leaf_rva not in img.exports.values() and leaf_alt_rva not in img.exports.values())
    expect("uf_leaf_mix is verified leaf (tls=True)", us.is_verified_leaf(img, leaf_rva, enable_tls=True),
           us.why_not_leaf(img, leaf_rva, enable_tls=True))
    expect("uf_leaf_alt is verified leaf (tls=True)", us.is_verified_leaf(img, leaf_alt_rva, enable_tls=True),
           us.why_not_leaf(img, leaf_alt_rva, enable_tls=True))
    expect("uf_leaf_mix is verified leaf (tls=False)", us.is_verified_leaf(img, leaf_rva, enable_tls=False),
           us.why_not_leaf(img, leaf_rva, enable_tls=False))

    # Leaf starting with padding must be refused
    why_pad = us.why_not_leaf(img, pad_rva, enable_tls=True)
    expect("uf_pad_start refused as 'starts with padding'",
           why_pad is not None and "padding" in why_pad, why_pad)
    why_cc = us.why_not_leaf(img, leaf_rva - 1, enable_tls=True)
    expect("0xCC byte before leaf refused as 'starts with padding'",
           why_cc is not None and "padding" in why_cc, why_cc)

    # Strict default plan includes uf_run + cb_unified + uf_leaf_mix + uf_leaf_alt + win32 imports
    us.set_pause(True)
    prog = us.program(dll, enable_tls=True, enable_leaves=True, allow_callbacks_deferred=False)
    pl = prog.plan(["uf_run"])
    expect("unified strict plan complete", pl.complete, plan_issues(pl))
    cb_rvas = prog.tls_info.callbacks if prog.tls_info else ()
    expect("TLS callback included in strict plan", bool(cb_rvas) and all(r in pl.units for r in cb_rvas), cb_rvas)
    expect("both non-.pdata leaves included in strict plan",
           leaf_rva in pl.units and leaf_alt_rva in pl.units, sorted(map(hex, pl.units)))

    # Native ARM64 differential execution under BOTH -O2 and ASan+UBSan
    for tag, flags in (("unified_O2", REF_FLAGS), ("unified_san", SAN_FLAGS)):
        udir = BUILD / f"{tag}.units"
        objs = prog.compile_each(pl.units.values(), udir, jobs=2, flags=flags)
        out_bin = BUILD / tag
        prog.link(objs, out_bin, entries=["uf_run"], c_files=[HERE / "harness_unified.c"], prefix="uf_", flags=flags)
        rc, text = run(out_bin, dll)
        expect(f"{tag}: native ARM64 differential ({text})", rc == 0 and text == "OK 200 checks", text)
        if tag == "unified_O2":
            trc, tout = run(out_bin, dll, "expect_trap_before_attach")
            expect(f"{tag}: runtime traps before x64tls_attach_process()", trc != 0 and "TLS callbacks" in tout, (trc, tout))

    # Fail-closed negative tests
    expect("bad_int3 refused (unsupported)",
           any(i.code == "unsupported" for i in plan_issues(prog.plan(["bad_int3"]))))
    expect("bad_gs_peb (gs:[0x60]) refused (unsupported)",
           any(i.code == "unsupported" for i in plan_issues(prog.plan(["bad_gs_peb"]))))
    expect("bad_unknown_imp refused (unknown_import)",
           any(i.code == "unknown_import" for i in plan_issues(prog.plan(["bad_unknown_imp"]))))

    # enable_tls=False refuses gs:[0x48] and does NOT require DIR_TLS callbacks
    prog_notls = us.program(dll, enable_tls=False, enable_leaves=True)
    expect("enable_tls=False refuses uf_gs_only",
           any(i.code == "unsupported" for i in plan_issues(prog_notls.plan(["uf_gs_only"]))))
    expect("enable_tls=False does not attach callbacks",
           prog_notls.tls_info is None and not prog_notls.callbacks_deferred)

    # enable_leaves=False refuses uf_run (leaf pointer target)
    prog_noleaf = us.program(dll, enable_tls=True, enable_leaves=False)
    expect("enable_leaves=False refuses uf_run", not prog_noleaf.plan(["uf_run"]).complete)

    # set_pause(False) refuses pause inside uf_run
    us.set_pause(False)
    prog_nopause = us.program(dll, enable_tls=True, enable_leaves=True)
    expect("set_pause(False) refuses pause in uf_run",
           any(i.code == "unsupported" for i in plan_issues(prog_nopause.plan(["uf_run"]))))
    us.set_pause(True)

    # allow_callbacks_deferred=True allows planning/compiling units, strictly refuses runtime/support/link/translate
    prog_def = us.program(dll, enable_tls=True, enable_leaves=True, allow_callbacks_deferred=True)
    pl_def = prog_def.plan(["uf_run"])
    expect("deferred plan succeeds without requiring callback", pl_def.complete and all(r not in pl_def.units for r in cb_rvas), plan_issues(pl_def))
    for label, fn in (
        ("runtime_source()", lambda: prog_def.runtime_source()),
        ("support()", lambda: prog_def.support(BUILD / "def_support")),
        ("link()", lambda: prog_def.link([], BUILD / "def_app", entries=["uf_run"])),
        ("translate()", lambda: us.translate(dll, exports=["uf_run"], allow_callbacks_deferred=True)),
    ):
        refused = False
        try:
            fn()
        except us.LiftError as exc:
            refused = any(i.code == us.DEFERRED_ISSUE for i in exc.issues)
        expect(f"deferred callbacks refused at {label}", refused)

    # Tag isolation: deferred program tag differs from strict program tag and enable_tls=False tag
    expect("distinct tags across strict / deferred / no-tls / no-leaf",
           len({prog.tag, prog_def.tag, prog_notls.tag, prog_noleaf.tag}) == 4,
           (prog.tag, prog_def.tag, prog_notls.tag, prog_noleaf.tag))


def test_sibling_regressions() -> None:
    print("sibling_regressions", flush=True)
    us.set_pause(True)

    # 1. isa-coverage fixture
    ie_exe = RECOMP / "isa-coverage" / "build" / "fixture_isa.exe"
    ie_pos = [
        "t_lzcnt64", "t_lzcnt32", "t_lzcnt16", "t_blsi64", "t_blsi32",
        "t_shld64_cl", "t_shld64_imm1", "t_shld32_cl", "t_btc64_reg", "t_btc64_mem_reg",
        "t_lock_btr64_imm", "t_lock_btr32_reg", "t_lock_btr16_imm",
        "t_vmovntps256", "t_vmovntps128", "t_pause_spin",
    ]
    res = us.translate(ie_exe, exports=ie_pos, prefix="ie_", header_name="reg_ie.h", enable_tls=False, enable_leaves=True)
    cp = res.write(BUILD / "reg_ie.c")
    out_ie = BUILD / "reg_ie_app"
    must("clang", *us.CFLAGS, f'-DTRANSLATED_H="{cp.with_suffix(".h").resolve()}"',
         RECOMP / "isa-coverage" / "harness.c", cp, "-lm", "-o", out_ie)
    rc, text = run(out_ie, ie_exe, "all")
    expect(f"regress/isa-coverage ({text})", rc == 0 and "3200 checks" in text, text)
    expect("regress/isa-coverage bad_int3 refused",
           any(i.code == "unsupported" for i in us.check(ie_exe, exports=["bad_int3"], enable_tls=False)))

    # 2. leaf-entries edge.exe (non-object leaf cases) + clang_O2.exe (table/const leaves)
    le_edge = RECOMP / "leaf-entries" / "build" / "edge.exe"
    lep = us.program(le_edge, enable_tls=False, enable_leaves=True)
    expect("regress/leaf-entries edge ok_store", lep.plan(["ok_store"]).complete)
    bad_no = [n for n in sorted(lep.image.exports) if n.startswith("no_") and lep.plan([n]).complete]
    expect("regress/leaf-entries edge refuses all no_*", not bad_no, bad_no)
    le_c = RECOMP / "leaf-entries" / "build" / "clang_O2.exe"
    lecp = us.program(le_c, enable_tls=False, enable_leaves=True)
    expect("regress/leaf-entries clang_O2 le_table/le_const/le_float",
           all(lecp.plan([n]).complete for n in ("le_table", "le_const", "le_float")))

    # 3. tls-runtime callbacks_O2.dll & bad_ops.dll
    tr_cb = RECOMP / "tls-runtime" / "build" / "callbacks_O2.dll"
    trp = us.program(tr_cb, enable_tls=True, enable_leaves=True)
    cb_rep = us.callback_report(tr_cb)
    expect("regress/tls-runtime callbacks_O2 compatible",
           len(cb_rep) == 2 and all(c["compatible"] for c in cb_rep), cb_rep)
    expect("regress/tls-runtime callbacks_O2 plan complete", trp.plan(["cx_work"]).complete)
    tr_bad = RECOMP / "tls-runtime" / "build" / "bad_ops.dll"
    bad_ops_ok = [n for n in sorted(us.PEImage(tr_bad).exports) if not us.check(tr_bad, exports=[n], enable_tls=True)]
    expect("regress/tls-runtime bad_ops.dll refuses all exports", not bad_ops_ok, bad_ops_ok)

    # 4. win32-imports clang_apiset.exe
    wi_exe = RECOMP / "win32-imports" / "build" / "clang_apiset.exe"
    wip = us.program(wi_exe, enable_tls=False, enable_leaves=True)
    wi_entries = ["wi_d1", "wi_str", "wi_int", "wi_win"]
    wi_pl = wip.plan(wi_entries)
    expect("regress/win32-imports clang_apiset plan complete", wi_pl.complete, plan_issues(wi_pl))
    wi_imps = us.imports(wi_exe)
    expect("regress/win32-imports all imports supported on clang_apiset",
           bool(wi_imps) and all(i["supported"] for i in wi_imps), [i for i in wi_imps if not i["supported"]])


def main() -> int:
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    test_api_and_bad_addr()
    test_combined_unified_fixture()
    test_sibling_regressions()
    print(f"\nSUMMARY: {passed} passed, {failed} failed", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
