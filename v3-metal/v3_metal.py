#!/usr/bin/env python3
"""Self-contained integration runner: original frame-runtime C++ fixture ->
registry-v3.Program (conditional dynamic calls) -> offscreen Metal verification.

Reads sibling SOURCES ONLY (never depends on preexisting build/ outputs):
  - ../frame-runtime/{fixture.h,fixture.cpp,host.m,shaders.hlsl}
  - ../call-targets/loadcfg.s (built into temp dir by run.sh)
  - ../registry-v3/registry_v3.py
  - ../shader-bridge/hlsl_pipeline.py

All generated artifacts live inside V3_METAL_BUILD (a unique mktemp -d created
and cleaned up on exit by run.sh). Compilers run strictly sequentially (jobs=1)
at nice 15.

Classification: CONDITIONAL (dynamic_calls=True). Never counted as strict
coverage; strict refusal (dynamic_calls=False) is explicitly verified.

Usage:
  ./run.sh                            # full serialized build + Metal verification
  python3 v3_metal.py --static-check  # lightweight source/API check only (no compile, no Metal)
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Tuple

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
FR_DIR = ROOT / "frame-runtime"
CT_DIR = ROOT / "call-targets"
RV3_DIR = ROOT / "registry-v3"
SB_DIR = ROOT / "shader-bridge"

REQUIRED_SOURCES: Tuple[pathlib.Path, ...] = (
    FR_DIR / "fixture.h",
    FR_DIR / "fixture.cpp",
    FR_DIR / "host.m",
    FR_DIR / "shaders.hlsl",
    CT_DIR / "loadcfg.s",
    RV3_DIR / "registry_v3.py",
    SB_DIR / "hlsl_pipeline.py",
)

EXPECTED_RV3_API = "1.0"
EXPECTED_DEFAULT_OPTIONS = {
    "trap_insns": False,
    "allow_eh_no_unwind": False,
    "chained_unwind": True,
    "noop_hints": False,
}

# Sandbox for the compiled ARM64 host: forbids forks, network, and Wine/D3DMetal paths.
SANDBOX = (
    '(version 1)(allow default)(deny process-fork)(deny network*)'
    '(deny file-read* (regex #"(?i)(wine|crossover|gameporting|d3dmetal)"))'
)
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
BUILDS: Tuple[Tuple[str, str, List[str]], ...] = (
    ("gcc_O2", "", []),
    ("clang_O2", "", []),
    ("vector", "", []),
    ("gcc_O2", "_san", SAN),
    ("clang_O2", "_san", SAN),
)
SHADER_SPECS = (
    ("vert", "vs_main"),
    ("frag", "ps_back"),
    ("frag", "ps_solid"),
    ("frag", "ps_glow"),
)
HOST_REQUIRED_SYMBOLS = (
    "tr_instance_init_file",
    "tr_instance_reset",
    "tr_instance_free",
    "tr_instance_heap_blocks",
    "tr_instance_heap_check",
    "tr_addr_fr_update",
    "INTEGRATED_BUFFER",
    "INTEGRATED_BUFFER_SIZE",
)

passed = 0
failed = 0


def _parse_api() -> List[str]:
    return [
        ln.split("(")[0].split()[-1]
        for ln in (FR_DIR / "fixture.h").read_text(encoding="utf-8").splitlines()
        if ln.startswith("API ")
    ]


def _expect(name: str, ok: bool, info: object = "") -> bool:
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print(f"  FAIL {name}: {str(info)[:1500]}", flush=True)
    return bool(ok)


def _load_siblings():
    """Load registry_v3 and hlsl_pipeline from sibling sources without polluting sys.path."""
    saved = list(sys.path)
    try:
        sys.path[:0] = [str(RV3_DIR), str(SB_DIR)]
        import hlsl_pipeline as hlsl  # noqa: E402
        import registry_v3 as rv3  # noqa: E402
    finally:
        sys.path[:] = saved
    return rv3, hlsl


def _sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def static_check() -> int:
    """Lightweight static checks only: NO compilation, NO Metal, NO temp artifacts written."""
    global passed, failed
    passed = failed = 0
    print("=== v3-metal static check (no compile, no Metal execution) ===")

    # 1. All sibling source inputs exist (and no sibling build/ path is referenced).
    for p in REQUIRED_SOURCES:
        _expect(f"source_exists:{p.parent.name}/{p.name}", p.is_file(), str(p))
    if failed:
        print(f"  {passed}/{passed + failed} static checks passed")
        return 1

    # 2. Verify fixture.h API exports match host expectations.
    api = _parse_api()
    expected_api = [
        "fr_create", "fr_update", "fr_draw", "fr_read",
        "fr_state", "fr_destroy", "fr_break", "start",
    ]
    _expect("fixture_api_exports", api == expected_api, api)

    # 3. Verify host.m references expected symbols and shaders match shaders.hlsl.
    host_src = (FR_DIR / "host.m").read_text(encoding="utf-8")
    hlsl_src = (FR_DIR / "shaders.hlsl").read_text(encoding="utf-8")
    for sym in (*HOST_REQUIRED_SYMBOLS, *(f"tr_{fn}" for fn in api)):
        _expect(f"host_uses:{sym}", sym in host_src, sym)
    for _, entry in SHADER_SPECS:
        _expect(f"shader_entry:{entry}", entry in hlsl_src, entry)

    # 4. Verify registry_v3.py loads cleanly, exposes expected API/options, and keeps strict default.
    rv3, hlsl = _load_siblings()
    _expect("rv3_api_version", rv3.API_VERSION == EXPECTED_RV3_API, rv3.API_VERSION)
    _expect("rv3_default_options", rv3.options()._asdict() == EXPECTED_DEFAULT_OPTIONS, rv3.options()._asdict())
    _expect("rv3_program_callable", callable(getattr(rv3, "Program", None)))
    _expect("hlsl_build_all_callable", callable(getattr(hlsl, "build_all", None)))

    # 5. Verify required offline toolchain binaries exist in PATH (presence check only; nothing executed).
    for tool in ("clang", "clang++", "x86_64-w64-mingw32-g++", "lld-link", "otool", "lipo", "sandbox-exec",
                 "glslangValidator", "spirv-val", "MoltenVKShaderConverter"):
        found = shutil.which(tool)
        _expect(f"tool_in_path:{tool}", bool(found), f"{tool} not found in PATH")

    # 6. Verify runner does not reference preexisting sibling build/ directories or parallel compile jobs.
    import ast

    self_src = pathlib.Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(self_src)
    compile_each_jobs = [
        kw.value.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "compile_each"
        for kw in node.keywords
        if kw.arg == "jobs" and isinstance(kw.value, ast.Constant)
    ]
    popen_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "Popen"
    ]
    run_src = (HERE / "run.sh").read_text(encoding="utf-8")
    _expect("single_worker_compile_each", compile_each_jobs == [1], compile_each_jobs)
    _expect("no_popen_calls", len(popen_calls) == 0, len(popen_calls))
    _expect("run_sh_uses_mktemp", "mktemp -d" in run_src and "trap cleanup EXIT" in run_src)
    _expect("run_sh_sets_nice_15", "renice" in run_src and "15" in run_src)
    _expect("no_sibling_build_refs",
            all(f"/{d}/build" not in self_src and f"/{d}/build" not in run_src
                for d in ("frame-runtime", "registry", "registry-v2", "registry-v3",
                          "shader-bridge", "metal-bridge", "vector-extra", "call-targets")))

    # 7. Report pinned source digests for reproducibility.
    print("  Source digests (read-only):")
    for p in REQUIRED_SOURCES:
        print(f"    {_sha256_file(p)[:16]}  {p.parent.name}/{p.name}")
    print("  Classification: CONDITIONAL (dynamic_calls=True); NOT strict coverage.")
    print(f"  {passed}/{passed + failed} static checks passed")
    return 0 if failed == 0 else 1


def _run_host(build_dir: pathlib.Path, app: str, image: str, *args: object) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "sandbox-exec", "-p", SANDBOX,
            str(build_dir / app),
            str(build_dir / f"{image}.exe"),
            str(build_dir / "shaders.json"),
            *map(str, args),
        ],
        capture_output=True, text=True,
    )


def _check_strict_refuses(rv3, build_dir: pathlib.Path, exe_name: str, api: Sequence[str]) -> None:
    """Confirm dynamic_calls=False refuses fixture (proves conditional dynamic classification)."""
    prog = rv3.Program(build_dir / f"{exe_name}.exe", dynamic_calls=False, heap_size=1 << 20)
    plan = prog.plan(api)
    refused_codes = sorted({i.code for iss in plan.refused.values() for i in iss})
    _expect(f"{exe_name}: strict (dynamic_calls=False) refuses", not plan.complete and bool(refused_codes), refused_codes)
    print(f"  {exe_name}: strict (dynamic_calls=False) refused as expected ({', '.join(refused_codes)})")


def _build_host(rv3, build_dir: pathlib.Path, b: str, tag: str, flags: List[str], api: Sequence[str]) -> Optional[Dict[str, object]]:
    name = b + tag
    exe = build_dir / f"{b}.exe"
    prog = rv3.Program(exe, dynamic_calls=True, heap_size=1 << 20)

    # host.m does not call x64tls_attach_process(); fail closed if unexpected TLS callbacks exist.
    tls_cbs = list(prog.tls_info.callbacks) if prog.tls_info is not None else []
    if not _expect(f"{name}: no unexpected TLS callbacks", not tls_cbs, tls_cbs):
        return None

    plan = prog.plan(api)
    if not _expect(f"{name}: conditional dynamic plan complete", plan.complete, plan.refused):
        return None

    units = list(plan.units.values())
    # Strictly sequential: jobs=1 (single compiler process at a time).
    objects = prog.compile_each(units, build_dir / f"{name}.units", jobs=1, flags=flags)

    warn = ["-Wall", "-Wextra", "-Werror"]
    prog.support(build_dir / f"{name}.support", api, prefix="tr_", flags=flags)
    head = build_dir / f"{name}.support" / "entries.h"
    host_o = build_dir / f"{name}.host.o"
    native_o = build_dir / f"{name}.native.o"

    # Compile host.m and native ARM64 reference sequentially (one compiler at a time).
    subprocess.run(
        ["clang", "-O2", "-fobjc-arc", "-fmodules", *warn, *flags,
         f"-I{FR_DIR}", f'-DTRANSLATED_H="{head}"',
         "-c", str(FR_DIR / "host.m"), "-o", str(host_o)],
        check=True,
    )
    subprocess.run(
        ["clang++", "-std=c++17", "-ffreestanding", "-fno-builtin", "-fno-exceptions",
         "-fno-rtti", "-ffp-contract=off", "-O2", *warn, *flags,
         f"-I{FR_DIR}",
         "-c", str(FR_DIR / "fixture.cpp"), "-o", str(native_o)],
        check=True,
    )

    m = prog.link(
        objects, build_dir / name,
        entries=api, c_files=[host_o, native_o], prefix="tr_", flags=flags,
    )
    reg = m.get("registry", {})
    r3 = m.get("registry_v3", {})
    rep = r3.get("report", {})
    dyn = rep.get("dynamic", {})

    _expect(f"{name}: separate objects compiled", len(objects) == len(units) >= 40, (len(objects), len(units)))
    _expect(f"{name}: marked conditional", m.get("conditional") is True, m.get("conditional"))
    _expect(f"{name}: report strict=False", rep.get("strict") is False, rep)
    _expect(f"{name}: report dynamic enabled", dyn.get("enabled") is True, dyn)
    _expect(f"{name}: dynamic calls >= 8 and consistent",
            reg.get("dynamic_calls", 0) >= 8 and reg.get("dynamic_calls") == dyn.get("calls"),
            (reg.get("dynamic_calls"), dyn))
    _expect(f"{name}: default options only (no trap/eh/noop waivers)",
            r3.get("options") == EXPECTED_DEFAULT_OPTIONS
            and not rep.get("trap", {}).get("functions")
            and not rep.get("nonthrowing_eh", {}).get("functions")
            and not rep.get("noop_hints", {}).get("functions"),
            (r3.get("options"), rep))

    print(
        f"  {name} [CONDITIONAL dynamic_calls=True; NOT strict]: "
        f"{len(objects)} objects, {len(reg.get('members', ()))} registry entries, "
        f"{reg.get('dynamic_calls', 0)} dynamic calls, {reg.get('dynamic_jumps', 0)} dynamic tail calls"
    )
    return {
        "build": name,
        "classification": "conditional_dynamic",
        "strict": bool(rep.get("strict")),
        "conditional": bool(m.get("conditional")),
        "objects": len(objects),
        "units": len(units),
        "registry_members": len(reg.get("members", ())),
        "dynamic_calls": reg.get("dynamic_calls", 0),
        "dynamic_jumps": reg.get("dynamic_jumps", 0),
        "registry_v3_options": r3.get("options"),
        "isa_layers": r3.get("isa_layers"),
        "tls_callback_status": m.get("tls_runtime", {}).get("tls_callback_status"),
    }


def _native_only(build_dir: pathlib.Path, name: str) -> None:
    libs = [
        ln.split()[0]
        for ln in subprocess.run(["otool", "-L", str(build_dir / name)],
                                 capture_output=True, text=True, check=True).stdout.splitlines()[1:]
    ]
    arch = subprocess.run(["lipo", "-archs", str(build_dir / name)],
                          capture_output=True, text=True, check=True).stdout.split()
    ok = [x for x in libs if x.startswith(("/usr/lib/", "/System/")) or "libclang_rt." in x]
    _expect(f"{name}: arm64 with system libraries only", arch == ["arm64"] and ok == libs, (arch, libs))


def _damaged(rv3, build_dir: pathlib.Path, name: str, image: str) -> None:
    ex = rv3.PEImage((build_dir / f"{image}.exe").read_bytes())
    draw = ex.image_base + ex.exports["fr_draw"]
    data = ex.image_base + next(s.rva for s in ex.sections if s.name == ".rdata")
    cases = (
        (0, 0, "null"),
        (0, draw + 1, "not the start of a known function"),
        (0, "heap", "heap memory"),
        (0, data, ": data"),
        (0, "host", "outside this image"),
        *((1, v, "load outside guest stack, mutable data, and immutable data") for v in (0, 0x1234, "host")),
        (2, 0, "load outside a live heap block"),
        (3, 0, "store outside a live heap block"),
    )
    for kind, value, text in cases:
        r = _run_host(build_dir, name, image, "break", kind, value)
        _expect(
            f"{name}: damage {kind} {value} stops",
            r.returncode == -6 and "survived" not in r.stdout and "Sanitizer" not in r.stderr
            and text in r.stderr and (kind != 0 or "dynamic call to" in r.stderr),
            r,
        )


def _arguments(build_dir: pathlib.Path, name: str) -> None:
    """Bad arguments must fail with usage (rc=64) before image load or Metal init."""
    bad = [["verify", n] for n in ("0", "-1", "239", "100001", "4294967536", "18446744073709551856",
                                   "240x", "240 ", " 240", "+240", "", "2e3", "0x")]
    bad += [["time", n] for n in ("0", "-1", "-5", "99", "4097", "2147483648", "4294967396",
                                  "99999999999999999999", "2000junk", "0x1001")]
    bad += [["break"], ["break", "0"], ["break", "4", "0"], ["break", "-1", "0"], ["break", "1x", "0"],
            ["break", "0", ""], ["break", "0", "-1"], ["break", "0", "12z"],
            ["break", "0", "0x10000000000000000"], ["break", "0", "Host"], ["break", "0", "0", "0"],
            ["time", "2000", "x"], ["verify", "240", "x", "y"], ["verify", "240", ""], ["other"], []]
    for args in bad:
        r = _run_host(build_dir, name, "no_such_image", *args)
        _expect(f"{name}: arguments {args} are refused",
                r.returncode == 64 and "usage:" in r.stderr and not r.stdout and "Sanitizer" not in r.stderr, r)
    for args in (["verify", "240"], ["verify", "100000"], ["time", "100"], ["time", "4096"],
                 ["time"], ["break", "3", "0xffffffffffffffff"]):
        r = _run_host(build_dir, name, "no_such_image", *args)
        _expect(f"{name}: arguments {args} are accepted",
                r.returncode == 2 and "init:" in r.stdout and "usage" not in r.stderr, r)


def _run_integration(build_dir: pathlib.Path, frames: int, time_frames: int) -> int:
    rv3, hlsl = _load_siblings()
    api = _parse_api()
    hlsl.build_all([(FR_DIR / "shaders.hlsl", st, n, n) for st, n in SHADER_SPECS],
                   build_dir, build_dir / "shaders.json")

    print("=== 1. Verify strict mode (dynamic_calls=False) refuses virtual/fp calls ===")
    for exe_name in ("gcc_O2", "clang_O2", "vector"):
        _check_strict_refuses(rv3, build_dir, exe_name, api)

    print("=== 2. Build, verify & damage-test (CONDITIONAL dynamic_calls=True; sequential jobs=1) ===")
    pixels = set()
    summaries = []
    for b, tag, flags in BUILDS:
        name = b + tag
        info = _build_host(rv3, build_dir, b, tag, flags, api)
        if info is None:
            continue
        _native_only(build_dir, name)
        ppm_out = ([build_dir / "last_frame.ppm"] if name == "gcc_O2" else [])
        r = _run_host(build_dir, name, b, "verify", frames, *ppm_out)
        print(r.stdout.rstrip() + r.stderr[-1500:])
        _expect(f"{name}: verify", r.returncode == 0, r.returncode)
        phash = r.stdout.partition("pixel hash ")[2][:16]
        info["pixel_hash"] = phash
        pixels.add(phash)
        _damaged(rv3, build_dir, name, b)
        if b == "gcc_O2" and tag == "":
            _arguments(build_dir, name)
        summaries.append(info)

    _expect("all builds make the same pixels", len(pixels) == 1 and "" not in pixels, pixels)

    keep_ppm = os.environ.get("V3_METAL_KEEP_PPM")
    if keep_ppm and (build_dir / "last_frame.ppm").is_file():
        shutil.copy2(build_dir / "last_frame.ppm", keep_ppm)

    r = _run_host(build_dir, "gcc_O2", "clang_O2", "verify", frames)
    _expect("the image of another build is refused", r.returncode == 2 and "mismatch" in r.stdout, r)

    try:
        r = subprocess.run(["sandbox-exec", "-p", SANDBOX, "/bin/sh", "-c", "/usr/bin/true & wait"],
                           capture_output=True, text=True)
        _expect("the sandbox refuses new processes", "fork" in r.stderr, r)
    except OSError as exc:
        _expect("sandbox", False, exc)

    if time_frames > 0:
        print("=== 3. Sequential offscreen Metal timing (after all compilation finishes) ===")
        for name in ("gcc_O2", "clang_O2", "vector"):
            if not (build_dir / name).is_file():
                continue
            r = _run_host(build_dir, name, name, "time", time_frames)
            print(r.stdout.rstrip() + r.stderr[-1500:])
            _expect(f"{name}: time", r.returncode == 0, r.returncode)

    summary = {
        "classification": "conditional_dynamic",
        "strict": False,
        "dynamic_calls_enabled": True,
        "registry_v3_api_version": rv3.API_VERSION,
        "frames_verified": frames,
        "time_frames": time_frames,
        "builds": summaries,
        "passed": passed,
        "failed": failed,
    }
    summary_path = build_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    keep_json = os.environ.get("V3_METAL_KEEP_JSON")
    if keep_json:
        shutil.copy2(summary_path, keep_json)

    print(f"  {passed}/{passed + failed} checks passed (CONDITIONAL dynamic_calls=True; NOT strict)")
    return 0 if failed == 0 else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--static-check", action="store_true",
                    help="Run lightweight source/API checks only (no compile, no Metal)")
    ap.add_argument("--frames", type=int, default=240,
                    help="Frames to verify per build (240..100000)")
    ap.add_argument("--time-frames", type=int, default=2000,
                    help="Frames for timing pass (100..4096, or 0 to skip)")
    o = ap.parse_args(argv)
    if o.static_check:
        return static_check()
    if not (240 <= o.frames <= 100000):
        print("refused: --frames must be in 240..100000", file=sys.stderr)
        return 64
    if o.time_frames != 0 and not (100 <= o.time_frames <= 4096):
        print("refused: --time-frames must be 0 or in 100..4096", file=sys.stderr)
        return 64

    env_dir = os.environ.get("V3_METAL_BUILD")
    if env_dir:
        return _run_integration(pathlib.Path(env_dir).resolve(), o.frames, o.time_frames)
    print("refused: V3_METAL_BUILD not set; invoke via ./run.sh so fixtures build in a cleaned temp dir", file=sys.stderr)
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
