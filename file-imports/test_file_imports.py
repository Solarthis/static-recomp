#!/usr/bin/env python3
"""Tests for static-recomp/file-imports/ (self-contained, automatic temp dir cleanup, no sibling builds).

Usage:
  python3 test_file_imports.py static     # light static/API/mapping checks only (no compiler invoked)
  python3 test_file_imports.py build_run  # full Win64 fixture build + O2 + ASan/UBSan + trap + API-set tests
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import file_imports as fi  # noqa: E402

SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
EXPORTS = ["vf_open", "vf_read", "vf_size", "vf_seek", "vf_close", "vf_last_error", "vf_workflow"]

passed = failed = 0


def expect(name: str, ok: bool, info: object = "") -> bool:
    global passed, failed
    passed += bool(ok)
    failed += not bool(ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}", flush=True)
    return bool(ok)


def run(*cmd, check: bool = True):
    return subprocess.run(list(map(str, cmd)), check=check, capture_output=True, text=True)


def check_static() -> None:
    """Light static checks only: API version, explicit DLL table (no wildcards), patch anchors, no host FS/net calls."""
    expect("api_version_1_0", fi.API_VERSION == "1.0")
    expect("no_wildcard_in_file_dlls", all("*" not in d and "?" not in d for d in fi.FILE_DLLS))
    expect("no_wildcard_in_handle_dlls", all("*" not in d and "?" not in d for d in fi.HANDLE_DLLS))

    expected_file_fns = ("CreateFileW", "ReadFile", "GetFileSizeEx", "SetFilePointerEx")
    for dll in fi.FILE_DLLS:
        for fn in expected_file_fns:
            expect(f"mapped_{dll}_{fn}", (dll, fn) in fi.ADDED and (dll, fn) in fi.SUPPORTED)
    for dll in fi.HANDLE_DLLS:
        expect(f"mapped_{dll}_CloseHandle", (dll, "CloseHandle") in fi.ADDED and (dll, "CloseHandle") in fi.SUPPORTED)

    # Confirm exact count: 4 file funcs * 4 DLLs + 1 CloseHandle * 2 DLLs = 18 explicit entries
    expect("added_count_18", len(fi.ADDED) == 18, len(fi.ADDED))

    # Fail-closed: no wildcard match, no write/delete/device/network imports mapped
    for bad_dll, bad_fn in (
        ("api-ms-win-core-file-l9-9-9.dll", "CreateFileW"),
        ("api-ms-win-core-file-l1-1-0.dll", "WriteFile"),
        ("api-ms-win-core-file-l1-1-0.dll", "DeleteFileW"),
        ("api-ms-win-core-file-l1-1-0.dll", "CreateFileA"),
        ("api-ms-win-core-file-l1-1-0.dll", "DeviceIoControl"),
        ("kernel32.dll", "WriteFile"),
        ("kernel32.dll", "DeleteFileW"),
        ("kernel32.dll", "MoveFileW"),
        ("kernel32.dll", "CreateDirectoryW"),
        ("ws2_32.dll", "socket"),
    ):
        expect(f"not_mapped_{bad_dll}_{bad_fn}", (bad_dll, bad_fn) not in fi.SUPPORTED)

    # Confirm VFS runtime C source never invokes host filesystem/device/network APIs
    c_blob = fi._VFS_RUNTIME + fi._FILE_HELPERS
    for forbidden in ("fopen", "open(", "openat(", "read(", "write(", "pread(", "pwrite(",
                      "mmap(", "socket(", "connect(", "dlopen(", "system(", "popen("):
        expect(f"no_host_call_{forbidden}", forbidden not in c_blob, forbidden)

    # Verify every patch anchor matches win32_imports._PATCHES output exactly once (pure string check, zero compile)
    for old, _new in fi._PATCHES:
        hits = sum(1 for _, wn in fi.wi._PATCHES if old in wn)
        expect(f"patch_anchor_unique_{old.strip()[:24]}", hits == 1, f"hits={hits} old={old!r}")
    expect("patch_count_3", len(fi._PATCHES) == 3)
    expect("fields_anchor_clean", "} X64MutInstance;" in fi._FIELDS)
    expect("file_helpers_guarded", "X64M_FILE_HELPERS" in fi._FILE_HELPERS)

    # Ensure host source files exist and are self-contained
    for name in ("file_imports.py", "fixture_file.c", "harness_file.c", "run.sh", "README.md"):
        expect(f"exists_{name}", (HERE / name).exists())

    print(f"  static: verified {len(fi.ADDED)} explicit mappings, 0 wildcards, 0 host FS/net calls, 3 patch anchors")


def _build_fixture_dll(tmp: pathlib.Path, file_dll: str = "kernel32.dll", handle_dll: str = "kernel32.dll") -> pathlib.Path:
    """Compile fixture_file.c into a DLL importing from the exact specified DLL names via import libs."""
    c_obj = tmp / "fixture_file.o"
    if not c_obj.exists():
        run("x86_64-w64-mingw32-gcc", "-c", "-O2", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-ffp-contract=off", HERE / "fixture_file.c", "-o", c_obj)
    if file_dll == "kernel32.dll" and handle_dll == "kernel32.dll":
        dll = tmp / "fixture_k32.dll"
        run("x86_64-w64-mingw32-gcc", "-shared", "-nostdlib", "-Wl,--export-all-symbols",
            "-Wl,-e,0", c_obj, "-lkernel32", "-o", dll)
        return dll
    # Generate minimal import libs for the explicit api-ms-win-core-* DLL names
    f_def = tmp / f"{file_dll}.def"
    f_lib = tmp / f"lib_{file_dll}.a"
    h_def = tmp / f"{handle_dll}.def"
    h_lib = tmp / f"lib_{handle_dll}.a"
    f_def.write_text(
        f"LIBRARY {file_dll}\nEXPORTS\nCreateFileW\nReadFile\nGetFileSizeEx\nSetFilePointerEx\n"
    )
    h_def.write_text(
        f"LIBRARY {handle_dll}\nEXPORTS\nCloseHandle\n"
    )
    e_def = tmp / "k32_err.def"
    e_lib = tmp / "lib_k32_err.a"
    e_def.write_text("LIBRARY kernel32.dll\nEXPORTS\nGetLastError\nSetLastError\n")
    run("x86_64-w64-mingw32-dlltool", "-d", f_def, "-l", f_lib)
    run("x86_64-w64-mingw32-dlltool", "-d", h_def, "-l", h_lib)
    run("x86_64-w64-mingw32-dlltool", "-d", e_def, "-l", e_lib)
    dll = tmp / f"fixture_{file_dll}_{handle_dll}.dll"
    run("x86_64-w64-mingw32-gcc", "-shared", "-nostdlib", "-Wl,--export-all-symbols",
        "-Wl,-e,0", c_obj, f_lib, h_lib, e_lib, "-o", dll)
    return dll


def _compile_and_test(tmp: pathlib.Path, dll: pathlib.Path, tag: str, extra_flags=()) -> None:
    imps = fi.imports(dll)
    unsupported = [i for i in imps if not i["supported"]]
    if not expect(f"{tag}_all_imports_supported", not unsupported, unsupported):
        return
    prog = fi.Program(dll)
    plan = prog.plan(EXPORTS)
    units_dir = tmp / f"units_{tag}"
    objs = prog.compile_each(plan.units.values(), units_dir)
    exe = tmp / f"app_{tag}"
    manifest = prog.link(objs, exe, wide_entries=EXPORTS, c_files=[HERE / "harness_file.c"],
                         prefix="", wide_prefix="", flags=list(extra_flags))
    expect(f"{tag}_manifest_file_imports", "file_imports" in manifest)
    p = run(exe, dll, check=False)
    m = re.search(r"RESULT: (\d+) passed, (\d+) failed", p.stdout)
    expect(f"{tag}_harness_ok", p.returncode == 0 and m is not None and int(m.group(2)) == 0,
           p.stdout + p.stderr)
    if m:
        print(f"  {tag}: {m.group(1)} passed, {m.group(2)} failed (in-harness checks)")
    # Runtime traps for invalid non-NULL guest pointers and non-writable buffer
    for mode, label in (("trap_bad_ptr", "bad_ptr_traps"), ("trap_rdata_buf", "unmapped_buf_traps")):
        tp = run(exe, dll, mode, check=False)
        expect(f"{tag}_{label}", tp.returncode != 0, f"rc={tp.returncode} out={tp.stdout!r} err={tp.stderr!r}")


def check_build_run() -> None:
    """Full compile and execution suite inside an automatically cleaned temp directory."""
    with tempfile.TemporaryDirectory(prefix="file_imports_test_") as td:
        tmp = pathlib.Path(td)
        k32_dll = _build_fixture_dll(tmp, "kernel32.dll", "kernel32.dll")
        _compile_and_test(tmp, k32_dll, "k32_o2", [])
        _compile_and_test(tmp, k32_dll, "k32_san", SAN)

        # Explicit api-ms-win-core-file-* and api-ms-win-core-handle-l1-1-0.dll fixtures
        for file_dll in ("api-ms-win-core-file-l1-1-0.dll",
                         "api-ms-win-core-file-l1-2-0.dll",
                         "api-ms-win-core-file-l1-2-1.dll"):
            tag = file_dll.replace("api-ms-win-core-file-", "apiset_").replace(".dll", "").replace("-", "_")
            api_dll = _build_fixture_dll(tmp, file_dll, "api-ms-win-core-handle-l1-1-0.dll")
            _compile_and_test(tmp, api_dll, tag, [])

        # Confirm unmapped wildcard DLL is refused by imports() / plan()
        bad_dll = _build_fixture_dll(tmp, "api-ms-win-core-file-l9-9-9.dll", "api-ms-win-core-handle-l1-1-0.dll")
        bad_imps = fi.imports(bad_dll)
        expect("wildcard_dll_rejected", any(not i["supported"] for i in bad_imps), bad_imps)
        bad_plan = fi.Program(bad_dll).plan(EXPORTS)
        expect("bad_dll_plan_refused",
               not bad_plan.complete and any(
                   iss.code == fi.IMPORT_ISSUE for iss_list in bad_plan.refused.values() for iss in iss_list
               ),
               bad_plan.refused)
    print(f"  cleanup: temp dir removed automatically")


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("static", "build_run"):
        print(f"usage: {sys.argv[0]} {{static|build_run}}", file=sys.stderr)
        return 2
    if sys.argv[1] == "static":
        check_static()
    else:
        check_build_run()
    print(f"[{sys.argv[1]}] {passed} passed, {failed} failed")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
