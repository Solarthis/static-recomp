"""Fixtures, builds and counting for test_registry_v3.py. One compiler or test program at a time."""
import importlib.util
import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT, B = HERE.parent, pathlib.Path(os.environ.get("RV3_BUILD") or HERE / "build").resolve()       # run.sh: a temporary folder
sys.path.insert(0, str(HERE))
import registry_v3 as v3  # noqa: E402

REF = ["-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-command-line-argument"]
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-Wno-unused-command-line-argument"]
HEAP = 1 << 20
STRICT = ["v3_frames", "v3_tls", "v3_strict", "v3_split"]
TRAP, EH, DYNAMIC = ["v3_assert"], ["v3_guarded", "v3_catch"], ["v3_object", "v3_split_all"]
CRYPTO, HINTS, DEMO = ["v3_aes"], ["v3_aes_flush"], ["v3_crc"]
BAD = {"v3_bad_import": "unknown_import", "v3_bad_throw": "unknown_import", "v3_bad_peb": "unsupported", "v3_bad_first": "unsupported",
       "v3_bad_prefix": "unsupported", "v3_bad_foreign": "chained_unwind", "v3_bad_unwind": "bad_unwind",
       "v3_bad_hidden": "no_dynamic_call"}
OTHER = ["v3_dispatch", "v3_tail_any", "v3_fragment_address"]
WIDE = "v3_wide"
DLLS = {"kernel32.dll": "GetProcessHeap HeapAlloc HeapFree TlsAlloc TlsFree TlsGetValue TlsSetValue GetCurrentThreadId QueryPerformanceCounter mystery_v3",
        "ucrtbase.dll": "fma", "vcruntime140.dll": "_CxxThrowException"}
CONFIGS = ("O2", "O0")
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:900]}", flush=True)
    return bool(ok)


def note(text):
    print(f"  {text}", flush=True)


def run(*cmd):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, errors="replace", timeout=600)


def must(*cmd):
    r = run(*cmd)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {r.stderr[-1500:]}")


def dll(o):
    return B / f"fixture_{o}.dll"


def symbols(o):
    """{name: RVA} from the map file of the linker."""
    text = (B / f"fixture_{o}.map").read_text()
    return {n: int(a, 16) - 0x180000000 for n, a in re.findall(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})", text, re.M)}


def win64(o):
    libs = []
    for name, funcs in DLLS.items():
        d = B / f"{name}.def"
        d.write_text(f"LIBRARY {name}\nEXPORTS\n" + "\n".join(funcs.split()) + "\n")
        must("lld-link", "/lib", "/nologo", f"/def:{d}", "/machine:x64", f"/out:{d.with_suffix('.lib')}")
        libs.append(d.with_suffix(".lib"))
    target = ["clang", "-target", "x86_64-pc-windows-msvc", "-c"]
    must(*target, "-std=c++17", f"-{o}", "-mavx2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fexceptions", "-fcxx-exceptions", "-fno-rtti",
         "-ffp-contract=off", "-fno-threadsafe-statics", "-fasynchronous-unwind-tables", "-Wall", "-Wextra", "-Werror", HERE / "fixture_v3.cpp", "-o", B / f"cpp_{o}.obj")
    must(*target, HERE / "fixture_v3_ops.S", "-o", B / "ops.obj")
    names = [*STRICT, *TRAP, *EH, *DYNAMIC, *CRYPTO, *HINTS, *DEMO, *BAD, *OTHER, WIDE]
    must("lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/dynamicbase", "/timestamp:0", "/base:0x180000000", "/opt:noicf",
         f"/map:{B / f'fixture_{o}.map'}", *(f"/export:{n}" for n in names), f"/out:{dll(o)}", B / f"cpp_{o}.obj", B / "ops.obj", *libs)


def reference(tag, *flags):
    for s in ("fixture_v3", "ref_v3"):
        must("clang++", "-std=c++17", *REF, "-fno-rtti", "-fno-builtin", "-ffp-contract=off", *flags, "-c", HERE / f"{s}.cpp", "-o", B / f"{s}_{tag}.o")


def load(folder, name):
    """A module of another folder, which is only read."""
    path = ROOT / folder / f"{name}.py"
    saved = list(sys.path)
    sys.path.insert(0, str(path.parent))
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        mod = sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.path[:] = saved
    return mod


def codes(issues):
    return {i.code for i in issues}


def why(plan):
    return codes(i for issues in plan.refused.values() for i in issues)


def table(names, *more):
    return [f"-DFUNCTIONS(X)={' '.join(f'X({n})' for n in names)}", *more]
