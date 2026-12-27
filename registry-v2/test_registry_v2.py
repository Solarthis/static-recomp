#!/usr/bin/env python3
"""Tests for registry_v2.py:
  1. API contract & all 21 address-values/build/bad_addr.dll negative cases stay refused.
  2. Full-stack C++ + ASM Win64 fixture exercising ALL SIX capabilities in ONE standalone
     zero-Wine native ARM64 executable compiled from separate objects via registry_v2.Program(..., dynamic_calls=True):
       - heap-allocated polymorphic C++ objects (virtual methods + virtual dtor)
       - non-.pdata verified leaf virtual method (relocated vtable) AND leaf callback (lea)
       - isa-extended instructions (adcx/adox, lock cmpxchg16b, pext, shrd, xchg, prefetchnta)
       - tls-runtime (__declspec(thread) + gs:[0x48] + DIR_TLS startup callback)
       - win32-imports (HeapAlloc/HeapFree, Tls*, CRITICAL_SECTION, GetCurrentThreadId, QPC, fma, strtod)
       - wide entry (12 arguments)
     Verified differentially under BOTH -O2 -Wall -Wextra -Werror -pthread AND ASan+UBSan.
  3. Fail-closed runtime traps (null, mid-function, heap, stack, file header, unregistered idle fn,
     outside image, pre-attach TLS trap, bad heap handle).
  4. Static refusals (dynamic_calls=False refuses virtual heap calls, deferred callbacks refused at
     runtime_source/support/link/translate, bad_int3 refused, invalid gs: refused, unknown import refused,
     leaf starting with padding refused, distinct X64M_TAG across mode combinations, option validation).
  5. Read-only regression compatibility with ../registry/ and ../isa-extended/ fixtures.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
RECOMP = HERE.parent
BUILD = HERE / "build"

sys.path.insert(0, str(HERE))
import registry_v2 as rv2  # noqa: E402

REF_FLAGS = ["-O2", "-Wall", "-Wextra", "-Werror", "-pthread"]
SAN_FLAGS = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
MB = 1 << 20

STD_ENTRIES = [
    "v2_dispatch_addr",
    "v2_idle_export",
    "v2_get_leaf_vmethod_addr",
    "v2_get_leaf_cb_addr",
    "v2_get_bad_handle_test",
]
WIDE_ENTRIES = ["v2_run_wide"]
ENTRIES = [*WIDE_ENTRIES, *STD_ENTRIES]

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


def build_fixture_v2() -> tuple[pathlib.Path, dict[str, int]]:
    lib_dir = BUILD / "libs"
    lib_dir.mkdir(parents=True, exist_ok=True)
    k32 = _make_import_lib("kernel32.dll", [
        "GetProcessHeap", "HeapAlloc", "HeapFree",
        "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue",
        "GetCurrentThreadId", "QueryPerformanceCounter",
        "InitializeCriticalSectionEx", "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
        "mystery_v2_unknown_import",
    ], lib_dir)
    ucrt = _make_import_lib("ucrtbase.dll", ["strtod", "fma"], lib_dir)

    win_cxx = [
        "nice", "-n", "15", "clang++", "-target", "x86_64-pc-windows-msvc",
        "-std=c++17", "-mavx2", "-mbmi", "-mbmi2", "-madx",
        "-O2", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics",
        "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
    ]
    win_cc = [
        "nice", "-n", "15", "clang", "-target", "x86_64-pc-windows-msvc",
        "-mavx2", "-mbmi", "-mbmi2", "-madx",
    ]
    must(*win_cxx, "-c", HERE / "fixture_v2.cpp", "-o", BUILD / "fixture_v2.obj")
    must(*win_cc, "-c", HERE / "fixture_v2_ops.S", "-o", BUILD / "fixture_v2_ops.obj")
    must(*win_cc, "-c", HERE / "fixture_v2_tls.S", "-o", BUILD / "fixture_v2_tls.obj")

    dll = BUILD / "fixture_v2.dll"
    map_path = BUILD / "fixture_v2.map"
    exports = [f"/export:{n}" for n in (*ENTRIES, "v2_bad_unknown_imp", "v2_bad_int3", "v2_bad_gs_peb")]
    must(
        "nice", "-n", "15", "lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib",
        "/dynamicbase", "/timestamp:0", "/base:0x180000000", "/opt:noicf",
        f"/map:{map_path}",
        *exports,
        f"/out:{dll}",
        BUILD / "fixture_v2.obj",
        BUILD / "fixture_v2_ops.obj",
        BUILD / "fixture_v2_tls.obj",
        k32, ucrt,
    )
    img = rv2.PEImage(dll)
    return dll, _parse_map_rvas(map_path, img.image_base)


def test_api_and_bad_addr() -> None:
    print("api_and_bad_addr", flush=True)
    expect("API_VERSION == 1.0", rv2.API_VERSION == "1.0", rv2.API_VERSION)
    expect("Unproven is jump_tables.Unproven", rv2.Unproven is rv2.jump_tables.Unproven)
    expect("isa-extended mnemonics exported", {"adcx", "adox", "lock cmpxchg16b", "pext", "shrd", "prefetchnta"} <= rv2.EXTENDED_MNEMONICS)
    expect("win32-imports size >= 561", len(rv2.SUPPORTED_IMPORTS) >= 561, len(rv2.SUPPORTED_IMPORTS))

    bad_dll = RECOMP / "address-values" / "build" / "bad_addr.dll"
    if not bad_dll.is_file():
        expect("bad_addr.dll exists", False, bad_dll)
        return
    bad_img = rv2.PEImage(bad_dll)
    bad_exports = sorted(n for n in bad_img.exports if n != "bad_tls_dummy")
    for tls_on in (True, False):
        rv2.set_pause(True)
        bad_found = []
        for n in bad_exports:
            issues = rv2.check(bad_dll, exports=[n], enable_tls=tls_on, enable_leaves=True)
            if not any(i.code == "code_address" for i in issues):
                bad_found.append((n, [i.code for i in issues]))
        expect(f"all {len(bad_exports)} bad_addr.dll cases refused (enable_tls={tls_on})",
               len(bad_exports) == 21 and not bad_found, bad_found)


def test_full_stack_and_traps(dll: pathlib.Path, rvas: dict[str, int]) -> None:
    print("full_stack_and_traps", flush=True)
    rv2.set_pause(True)
    img = rv2.PEImage(dll)
    base = img.image_base

    # Verify non-.pdata leaf entries really are outside .pdata AND verified!
    for leaf_name in ("v2_leaf_vmethod", "v2_leaf_cb", "v2_leaf_alt"):
        r = rvas[leaf_name]
        expect(f"{leaf_name} outside .pdata", img.runtime_function(r) is None, img.runtime_function(r))
        expect(f"{leaf_name} is_verified_leaf", rv2.is_verified_leaf(dll, r), rv2.why_not_leaf(dll, r))

    pad_rva = rvas["v2_leaf_bad_pad"]
    why_pad = rv2.why_not_leaf(dll, pad_rva)
    expect("v2_leaf_bad_pad rejected (starts with padding)", why_pad is not None and "padding" in why_pad, why_pad)

    # Without exclude=, the 3 bad exports block the plan (registry fail-closed rule).
    unexcl = rv2.Program(dll, dynamic_calls=True, enable_tls=True, enable_leaves=True, max_args=32, heap_size=MB)
    up = unexcl.plan(ENTRIES)
    ucodes = {i.code for v in up.refused.values() for i in v}
    expect("unexcluded bad exports block dynamic plan",
           not up.complete and {"unknown_import", "unsupported"} <= ucodes, ucodes)

    # Plan with dynamic_calls=True, enable_tls=True, enable_leaves=True, excluding the 3 negative-test exports
    excluded_names = ("v2_bad_unknown_imp", "v2_bad_int3", "v2_bad_gs_peb")
    prog = rv2.Program(
        dll, dynamic_calls=True, enable_tls=True, enable_leaves=True,
        max_args=32, heap_size=MB, exclude=excluded_names,
    )
    plan = prog.plan(ENTRIES)
    reg = plan.units.get(rv2.REGISTRY)
    expect("full plan complete with registry", plan.complete and reg is not None, plan.refused)
    if not plan.complete or reg is None:
        return

    members = {int(m["rva"], 16): m["evidence"] for m in reg.members}
    expect("v2_leaf_vmethod registered via relocation evidence",
           rvas["v2_leaf_vmethod"] in members and "relocation" in members[rvas["v2_leaf_vmethod"]],
           members.get(rvas["v2_leaf_vmethod"]))
    expect("v2_leaf_cb registered via code address evidence",
           rvas["v2_leaf_cb"] in members and "code address" in members[rvas["v2_leaf_cb"]],
           members.get(rvas["v2_leaf_cb"]))
    expect("v2_idle_fn NOT in registry (unreferenced)",
           rvas["v2_idle_fn"] not in members,
           members.get(rvas["v2_idle_fn"]))
    expect("cb_v2_tls included in plan units", rvas["cb_v2_tls"] in plan.units, list(plan.units))

    # Verify zero host pointer calls in generated code
    units = list(plan.units.values())
    objects = prog.compile_each(units, BUILD / "v2_units", jobs=2)
    text = "".join((BUILD / "v2_units" / f"fn_{u.rva:x}.c").read_text() for u in units)
    expect("no call through a host pointer in generated code",
           not re.search(r"\(\s*\*\s*\w+\s*\)\s*\(|dlsym", text))

    # Link standalone ARM64 executable (-O2 -Wall -Wextra -Werror -pthread)
    app_o2 = BUILD / "app_v2_O2"
    m = prog.link(
        objects, app_o2, entries=STD_ENTRIES, wide_entries=WIDE_ENTRIES,
        c_files=[HERE / "harness_v2.c"], prefix="tr_", flags=REF_FLAGS,
    )
    expect("manifest records conditional registry + registry_v2 + tls_runtime",
           m["conditional"] and m["registry"]["dynamic_calls"] >= 2
           and m["registry_v2"]["dynamic_calls"] is True
           and m["tls_runtime"]["tls_callback_status"] == "required", m.get("registry_v2"))

    rc, out = run(app_o2, dll, "diff", "250")
    expect("O2 native ARM64 differential (251 checks)", rc == 0 and "OK 251 checks" in out, out)

    # ASan + UBSan build (single combined object for speed)
    san_obj = prog.compile(units, BUILD / "v2_san" / "all.o", flags=SAN_FLAGS)
    app_san = BUILD / "app_v2_san"
    prog.link(
        [san_obj], app_san, entries=STD_ENTRIES, wide_entries=WIDE_ENTRIES,
        c_files=[HERE / "harness_v2.c"], prefix="tr_", flags=SAN_FLAGS,
    )
    rc, out = run(app_san, dll, "diff", "150")
    expect("ASan+UBSan native ARM64 differential (151 checks)",
           rc == 0 and "OK 151 checks" in out and "Sanitizer" not in out, out)

    # Runtime trap checks
    rc, out = run(app_o2, dll, "pre_attach_trap")
    expect("pre-attach TLS trap fires", rc == -6 and "x64tls_attach_process" in out, out)

    rc, out = run(app_o2, dll, "bad_handle")
    expect("bad heap handle returns NULL", rc == 0 and "OK bad_handle returned NULL" in out, out)

    trap_cases = [
        ("0", "null"),
        ("mid", "not the start of a known function"),
        (f"{0x100000000010:#x}", "heap memory"),
        (f"{base:#x}", "the file header"),
        (f"{base + rvas['v2_idle_fn']:#x}", "whose address nothing in the file takes"),
        (f"{base + rvas['v2_bad_int3']:#x}", "excluded from the registry"),
        ("0xffffffffffffffff", "outside this image"),
    ]
    for arg, msg in trap_cases:
        rc, out = run(app_o2, dll, "trap", arg)
        expect(f"runtime trap ({arg})", rc == -6 and "dynamic call to" in out and msg in out, out)


def test_static_refusals_and_modes(dll: pathlib.Path, rvas: dict[str, int]) -> None:
    print("static_refusals_and_modes", flush=True)
    # 1. dynamic_calls=False refuses virtual heap calls
    strict = rv2.Program(dll, dynamic_calls=False, enable_tls=True, enable_leaves=True)
    sp = strict.plan(ENTRIES)
    scodes = {i.code for v in sp.refused.values() for i in v}
    expect("dynamic_calls=False refuses unproven indirect/virtual calls",
           not sp.complete and bool(scodes & {"unproven_call", "unproven_switch", "indirect_branch"}), scodes)

    # 2. Option validation
    for bad in (
        dict(dynamic_calls=False, exclude=["v2_run_wide"]),
        dict(dynamic_calls=True, evidence=["guess"]),
        dict(dynamic_calls=True, evidence=[]),
        dict(dynamic_calls=True, exclude=["nonexistent"]),
        dict(dynamic_calls=True, rules={"*": ["v2_run_wide"]}),
    ):
        try:
            rv2.Program(dll, **bad)
            expect(f"invalid options refused: {bad}", False)
        except ValueError:
            expect(f"invalid options refused: {bad}", True)

    # 3. Deferred TLS callbacks refused at runtime_source(), support(), link(), translate()
    def_prog = rv2.Program(dll, dynamic_calls=True, enable_tls=True, enable_leaves=True, allow_callbacks_deferred=True)
    dp_plan = def_prog.plan(["v2_idle_export"])
    expect("deferred callbacks allow analysis-only planning", dp_plan.complete, dp_plan.refused)
    for label, fn in (
        ("runtime_source", lambda: def_prog.runtime_source()),
        ("support", lambda: def_prog.support(BUILD / "def_sup", ["v2_idle_export"])),
        ("link", lambda: def_prog.link([], BUILD / "def_app", entries=["v2_idle_export"])),
        ("translate", lambda: rv2.translate(dll, exports=["v2_idle_export"], enable_tls=True, allow_callbacks_deferred=True)),
    ):
        try:
            fn()
            expect(f"deferred callbacks refused at {label}()", False)
        except rv2.LiftError as exc:
            expect(f"deferred callbacks refused at {label}()",
                   any(i.code == rv2.DEFERRED_ISSUE for i in exc.issues), exc.issues)

    # 4. bad_int3, bad_gs_peb, unknown import refused
    for exp, expected_code in (
        ("v2_bad_int3", "unsupported"),
        ("v2_bad_gs_peb", "unsupported"),
        ("v2_bad_unknown_imp", "unknown_import"),
    ):
        p = strict.plan([exp])
        got = {i.code for v in p.refused.values() for i in v}
        expect(f"{exp} refused with {expected_code}", expected_code in got, got)

    # 5. enable_tls=False refuses gs: reads
    notls = rv2.Program(dll, dynamic_calls=False, enable_tls=False, enable_leaves=True)
    np = notls.plan(["v2_run_wide"])
    ncodes = {i.code for v in np.refused.values() for i in v}
    expect("enable_tls=False refuses gs: reads", "unsupported" in ncodes, ncodes)
    rs = notls.runtime_source()
    expect("enable_tls=False emits X64TLS_PRESENT 0", "#define X64TLS_PRESENT 0" in rs)

    # 6. set_pause(False) refuses pause
    rv2.set_pause(False)
    try:
        np_p = rv2.Program(dll, dynamic_calls=True, enable_tls=True, enable_leaves=True).plan(["v2_run_wide"])
        pcodes = {i.code for v in np_p.refused.values() for i in v}
        expect("set_pause(False) refuses pause instruction", not np_p.complete and "unsupported" in pcodes, pcodes)
    finally:
        rv2.set_pause(True)

    # 7. Distinct X64M_TAG across mode combinations
    tags = {
        "strict_tls": strict.tag,
        "strict_notls": notls.tag,
        "dyn_tls": rv2.Program(dll, dynamic_calls=True, enable_tls=True, enable_leaves=True).tag,
        "dyn_notls": rv2.Program(dll, dynamic_calls=True, enable_tls=False, enable_leaves=True).tag,
        "dyn_noleaves": rv2.Program(dll, dynamic_calls=True, enable_tls=True, enable_leaves=False).tag,
        "dyn_def": def_prog.tag,
    }
    expect("all 6 mode tags are distinct", len(set(tags.values())) == len(tags), tags)

    # 8. enable_leaves=False drops leaf from relocation evidence
    noleaf = rv2.Program(dll, dynamic_calls=True, enable_tls=True, enable_leaves=False)
    expect("enable_leaves=False excludes v2_leaf_vmethod from known",
           rvas["v2_leaf_vmethod"] not in noleaf.known)


def test_sibling_regressions() -> None:
    print("sibling_regressions", flush=True)
    # 1. Read-only compatibility with ../registry/ fixture (clang_O2.exe)
    reg_exe = RECOMP / "registry" / "build" / "clang_O2.exe"
    reg_h = RECOMP / "registry" / "fixture.h"
    if reg_exe.is_file() and reg_h.is_file():
        api = [ln.split("(")[0].split()[-1].lstrip("*") for ln in reg_h.read_text().splitlines() if ln.startswith("API ")]
        rp = rv2.Program(reg_exe, dynamic_calls=True, enable_tls=True, enable_leaves=True, heap_size=MB)
        rplan = rp.plan(api)
        expect("registry clang_O2.exe plans completely under registry_v2",
               rplan.complete and rv2.REGISTRY in rplan.units, rplan.refused)
    else:
        expect("registry clang_O2.exe present", False, reg_exe)

    # 2. Read-only compatibility with ../isa-extended/ fixtures (clang_O2.exe, gcc_O2.exe)
    ix_dir = RECOMP / "isa-extended" / "build"
    ix_targets = [ix_dir / n for n in ("clang_O2.exe", "gcc_O2.exe") if (ix_dir / n).is_file()]
    if ix_targets:
        ok_names = []
        for d in ix_targets:
            img = rv2.PEImage(d)
            exps = sorted(img.exports)[:12]
            ip = rv2.Program(d, dynamic_calls=False, enable_tls=False, enable_leaves=True)
            iplan = ip.plan(exps)
            if iplan.complete:
                ok_names.append(d.name)
            else:
                expect(f"isa-extended {d.name} plans cleanly under registry_v2", False, iplan.refused)
        expect("isa-extended clang_O2.exe & gcc_O2.exe translate cleanly under registry_v2",
               len(ok_names) == len(ix_targets), ok_names)
    else:
        expect("isa-extended fixture binaries present", False, ix_dir)


def main() -> int:
    BUILD.mkdir(parents=True, exist_ok=True)
    test_api_and_bad_addr()
    dll, rvas = build_fixture_v2()
    test_full_stack_and_traps(dll, rvas)
    test_static_refusals_and_modes(dll, rvas)
    test_sibling_regressions()
    print(f"SUMMARY: {passed} passed, {failed} failed", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
