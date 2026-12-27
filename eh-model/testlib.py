"""Fixture, builds and counting for test_eh_model.py. One compiler or test program at a time."""
import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
B = pathlib.Path(os.environ["EH_BUILD"]).resolve()                 # made and removed by run.sh
sys.path.insert(0, str(HERE))
import eh_model as eh  # noqa: E402

REF = ["-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-command-line-argument"]
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-Wno-unused-command-line-argument"]
GOOD = ["eh_scopes", "eh_loop", "eh_nest", "eh_types", "eh_array", "eh_members", "eh_temps", "eh_tail"]
QUIET, DYNAMIC = "eh_none", "eh_virtual"
ENDS = ["eh_noexcept", "eh_dtor_throws", "eh_dtor_may", "eh_bad_object", "eh_bad_rethrow"]
BAD = ["eh_bad_try", "eh_bad_calls_try", "eh_bad_alloca", "eh_bad_seh"]
ALL = [*GOOD, QUIET, DYNAMIC, *ENDS, *BAD]
DLLS = {"vcruntime140.dll": "_CxxThrowException __CxxFrameHandler3 __C_specific_handler __std_terminate memcpy memset"}
CONFIGS = ("O2", "O1", "O0")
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
    """{name: RVA} from the map file of the linker, static functions included."""
    text = (B / f"fixture_{o}.map").read_text()
    return {n: int(a, 16) - 0x180000000 for n, a in re.findall(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})", text, re.M)}


def win64(o):
    libs = []
    for name, funcs in DLLS.items():
        d = B / f"{name}.def"
        d.write_text(f"LIBRARY {name}\nEXPORTS\n" + "\n".join(funcs.split()) + "\n")
        must("lld-link", "/lib", "/nologo", f"/def:{d}", "/machine:x64", f"/out:{d.with_suffix('.lib')}")
        libs.append(d.with_suffix(".lib"))
    asm = B / f"fixture_{o}.s"                                       # also read by the metadata test
    target = ["clang", "-target", "x86_64-pc-windows-msvc"]
    must(*target, "-S", "-std=c++17", f"-{o}", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fexceptions", "-fcxx-exceptions", "-fms-extensions",
         "-fno-rtti", "-ffp-contract=off", "-mno-stack-arg-probe", "-fasynchronous-unwind-tables", "-Wall", "-Wextra", "-Werror", "-Wno-exceptions", HERE / "fixture_eh.cpp", "-o", asm)
    must(*target, "-c", asm, "-o", B / f"cpp_{o}.obj")
    (B / "rtti.s").write_text('.data\n.globl "??_7type_info@@6B@"\n.p2align 3\n"??_7type_info@@6B@":\n.quad 0, 0\n.globl _fltused\n_fltused: .long 0\n')
    must(*target, "-c", B / "rtti.s", "-o", B / "rtti.obj")
    must("lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/dynamicbase", "/timestamp:0", "/base:0x180000000", "/opt:noicf",
         f"/map:{B / f'fixture_{o}.map'}", *(f"/export:{n}" for n in ALL), f"/out:{dll(o)}", B / f"cpp_{o}.obj", B / "rtti.obj", *libs)
