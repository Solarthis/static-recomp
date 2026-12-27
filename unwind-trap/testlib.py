"""Fixtures, builds and counting for test_unwind_trap.py."""
import importlib
import importlib.util
import pathlib
import re
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT, B = HERE.parent, HERE / "build"
sys.path.insert(0, str(HERE))
import unwind_trap as ut  # noqa: E402

BACKEND, ASM = HERE / "unwind_trap.py", B / "asm.exe"
REF = ["-O2", "-Wall", "-Wextra", "-Werror"]
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
COMMON = ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off", "-mavx2"]
LLVM = pathlib.Path("/opt/homebrew/opt/llvm/bin/clang")             # Apple's clang does not know -fwinx64-eh-unwindv2
ALL = dict(trap_insns=True, allow_eh_no_unwind=True)

TEXT = (HERE / "fixture_asm.S").read_text()
NAMES = sorted(set(re.findall(r"^(?:FUNC|HOT|BARE|COLD|BYTES|HANDLED) (\w+)", TEXT, re.M)
                   + re.findall(r"^ +\.globl ((?:eh|ch|no)_\w+)", TEXT, re.M)) - {"fr_d"} | {f"fr_d{n}" for n in range(1, 18)})
TR, EH, CH, CT, CE, NO, FR = ([n for n in NAMES if n.startswith(p) and n != "eh_handler"] for p in ("tr_", "eh_", "ch_", "ct_", "ce_", "no_", "fr_"))
UC = re.findall(r"^F\((\w+)\)", (HERE / "fixture_c.c").read_text(), re.M)
_CPP = (HERE / "fixture_cpp.cpp").read_text()
CX = re.findall(r"^F\((\w+)\)", _CPP[:_CPP.index("#ifdef HEAP")], re.M)
THROW = re.findall(r"^F\((\w+)\)", _CPP[_CPP.index("#ifdef THROW"):], re.M)
CC = ["cc_split", "cc_split_trap"]
CONFIGS = [f"{cc}_{o}" for cc in ("gcc", "gnu", "msvc") for o in ("O0", "O2")]      # gnu, msvc: Clang for the two Windows ABIs
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:900]}", flush=True)
    return bool(ok)


def note(text):
    print(f"  {text}", flush=True)


def run(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, errors="replace", timeout=900, **kw)


def must(*cmd):
    r = run(*cmd)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {r.stderr[-1500:]}")


def load(folder, name):
    sys.path.insert(0, str(ROOT / folder))
    return importlib.import_module(name)


def frozen():
    """frame-stack as it is, in an instance of its own."""
    return ut._private_frame_stack()


def codes(be, source, name):
    return {i.code for i in be.check(source, exports=[name])}


# ---------------------------------------------------------------- Win64 fixtures

def win64(name, cc, sources, *flags, libs=(), splitting=False):
    """GCC, or Clang for either Windows ABI. splitting: leave GCC's own cold partitions on."""
    exe, objects = B / f"{name}.exe", []
    for s in sources:
        obj, cpp = B / f"{name}_{s.stem}.obj", s.suffix == ".cpp"
        extra = [*COMMON, *(["-std=c++17", "-fexceptions", "-fno-rtti"] if cpp else []), *flags]
        if cc == "gcc":
            must("x86_64-w64-mingw32-g++" if cpp else "x86_64-w64-mingw32-gcc", *extra, *([] if splitting else ["-fno-reorder-blocks-and-partition"]), "-c", s, "-o", obj)
        else:
            target = {"gnu": "x86_64-w64-windows-gnu", "msvc": "x86_64-pc-windows-msvc"}[cc]
            must(LLVM if "-fwinx64-eh-unwindv2=best-effort" in flags else "clang", "-target", target, *extra,
                 *(["-fcxx-exceptions"] if cpp else []), "-fasynchronous-unwind-tables", "-c", s, "-o", obj)
        objects.append(obj)
    if cc == "msvc":
        must("lld-link", "/nologo", "/timestamp:0", "/nodefaultlib", "/dynamicbase", "/entry:start", "/subsystem:console", "/noimplib", f"/out:{exe}", *objects, *libs)
    else:
        must("x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", *objects, *libs, "-lgcc", "-o", exe)
    return exe


CPP = [HERE / "fixture_cpp.cpp", HERE / "fixture_cpp_callee.cpp"]
DLLS = {"ucrtbase.dll": "malloc free", "kernel32.dll": "GetProcessHeap HeapAlloc HeapFree RaiseException RtlUnwindEx",
        "vcruntime140.dll": "_CxxThrowException", "libstdc++-6.dll": "__cxa_allocate_exception __cxa_throw __cxa_begin_catch __cxa_end_catch"}


def import_libraries(tool):
    out = []
    for n, (dll, names) in enumerate(DLLS.items()):
        d = B / f"imp{n}_{tool}.def"
        d.write_text(f"LIBRARY {dll}\nEXPORTS\n" + "".join(f"{x}\n" for x in names.split()))
        lib = d.with_suffix(".lib" if tool == "msvc" else ".a")
        if tool == "msvc":
            must("lld-link", "/lib", "/nologo", f"/def:{d}", "/machine:x64", f"/out:{lib}")
        else:
            must("x86_64-w64-mingw32-dlltool", "-d", d, "-l", lib, "-m", "i386:x86-64")
        out.append(lib)
    return out


def reference(tag, *flags):
    """The native side: every fixture and the model of the assembly functions, with warnings as errors."""
    out = []
    for s in (HERE / "fixture_c.c", HERE / "fixture_chain.c", HERE / "model_asm.c", *CPP):
        o = B / f"ref_{tag}_{s.stem}.o"
        cpp = s.suffix == ".cpp"
        must("clang++" if cpp else "clang", "-std=c++17" if cpp else "-std=gnu11", *REF, "-fno-builtin", "-ffp-contract=off", *flags, "-c", s, "-o", o)
        out.append(o)
    return out


def table(names):
    return f"-DFUNCTIONS(X)={' '.join(f'X({n})' for n in names)}"


# ---------------------------------------------------------------- PE files

def unwind_flags(image):
    """{function start: UNWIND_INFO flags}, read here without the code under test."""
    return {f.begin: image.data[off] >> 3 for f in image.runtime_functions for off in [offset(image, f.unwind)]}


def offset(image, rva):
    s = image.section_at(rva)
    return s.raw_off + rva - s.rva


def patched(image, rva, data):
    raw = bytearray(image.data)
    raw[offset(image, rva):offset(image, rva) + len(data)] = data
    return bytes(raw)


def entry(image, name):
    """The .pdata entry of an export."""
    rf = image.runtime_function(image.exports[name])
    assert rf.begin == image.exports[name]
    return rf


def u32(value):
    return struct.pack("<I", value)
