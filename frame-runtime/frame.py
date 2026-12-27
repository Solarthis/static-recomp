"""Builds the frame loop from the .exe files and runs all tests. Run through run.sh."""
import hashlib
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
B, ROOT = HERE / "build", HERE.parent
sys.path[:0] = [str(ROOT / "registry"), str(ROOT / "shader-bridge")]
import hlsl_pipeline as hlsl  # noqa: E402
import registry as rg  # noqa: E402

API = [ln.split("(")[0].split()[-1] for ln in (HERE / "fixture.h").read_text().splitlines() if ln.startswith("API ")]
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
VECTOR = ROOT / "vector-extra" / "vector_extra.py"
# the host may start no other program, may not use the network, and may not read anything that belongs to Wine
SANDBOX = '(version 1)(allow default)(deny process-fork)(deny network*)(deny file-read* (regex #"(?i)(wine|crossover|gameporting|d3dmetal)"))'
BUILDS = (("gcc_O2", "", {}, []), ("clang_O2", "", {}, []), ("vector", "", {"backend": VECTOR}, []), ("gcc_O2", "_san", {}, SAN), ("clang_O2", "_san", {}, SAN))
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:1500]}")


def run(app, image, *args):
    return subprocess.run(["sandbox-exec", "-p", SANDBOX, str(B / app), str(B / f"{image}.exe"), str(B / "shaders.json"), *map(str, args)], capture_output=True, text=True)


def host(b, tag, options, flags):
    name = b + tag
    prog = rg.Program(B / f"{b}.exe", dynamic_calls=True, heap_size=1 << 20, **options)
    plan = prog.plan(API)
    expect(f"{name}: complete", plan.complete, plan.refused)
    if not plan.complete:
        return False
    units = list(plan.units.values())
    objects = prog.compile_each(units, B / f"{name}.units", jobs=2, flags=flags)
    warn = ["-Wall", "-Wextra", "-Werror"]
    prog.support(B / f"{name}.support", API, prefix="tr_", flags=flags)
    head = B / f"{name}.support" / "entries.h"
    jobs = [subprocess.Popen(["clang", "-O2", "-fobjc-arc", "-fmodules", *warn, *flags, f'-DTRANSLATED_H="{head}"', "-c", str(HERE / "host.m"), "-o", str(B / f"{name}.host.o")]),
            subprocess.Popen(["clang++", "-std=c++17", "-ffreestanding", "-fno-builtin", "-fno-exceptions", "-fno-rtti", "-ffp-contract=off", "-O2", *warn, *flags,
                              "-c", str(HERE / "fixture.cpp"), "-o", str(B / f"{name}.native.o")])]
    if any([j.wait() for j in jobs]):
        raise SystemExit("the host does not compile")
    m = prog.link(objects, B / name, entries=API, c_files=[B / f"{name}.host.o", B / f"{name}.native.o"], prefix="tr_", flags=flags)
    r = m["registry"]
    expect(f"{name}: separately compiled, with run-time dispatch", len(objects) == len(units) >= 40 and m["conditional"] and r["dynamic_calls"] >= 8, m["registry"])
    print(f"  {name}: {len(objects)} objects, {len(r['members'])} registry entries, {r['dynamic_calls']} dynamic calls, {r['dynamic_jumps']} dynamic tail calls")
    return True


def native_only(name):
    libs = [ln.split()[0] for ln in subprocess.run(["otool", "-L", str(B / name)], capture_output=True, text=True, check=True).stdout.splitlines()[1:]]
    arch = subprocess.run(["lipo", "-archs", str(B / name)], capture_output=True, text=True, check=True).stdout.split()
    ok = [x for x in libs if x.startswith(("/usr/lib/", "/System/")) or "libclang_rt." in x]
    expect(f"{name}: arm64 with system libraries only", arch == ["arm64"] and ok == libs, (arch, libs))


def damaged(name, image):
    ex = rg.Program(B / f"{image}.exe", dynamic_calls=True).image
    draw = ex.image_base + ex.exports["fr_draw"]
    data = ex.image_base + next(s.rva for s in ex.sections if s.name == ".rdata")
    for kind, value, text in ((0, 0, "null"), (0, draw + 1, "not the start of a known function"), (0, "heap", "heap memory"), (0, data, ": data"), (0, "host", "outside this image"),
                              *((1, v, "load outside guest stack, mutable data, and immutable data") for v in (0, 0x1234, "host")),
                              (2, 0, "load outside a live heap block"), (3, 0, "store outside a live heap block")):
        r = run(name, image, "break", kind, value)
        expect(f"{name}: damage {kind} {value} stops", r.returncode == -6 and "survived" not in r.stdout and "Sanitizer" not in r.stderr and text in r.stderr
               and (kind or "dynamic call to" in r.stderr), r)


def arguments(name):
    """Bad arguments end with the usage text before the image is loaded (it does not exist here) or Metal is touched."""
    bad = [["verify", n] for n in ("0", "-1", "239", "100001", "4294967536", "18446744073709551856", "240x", "240 ", " 240", "+240", "", "2e3", "0x")]
    bad += [["time", n] for n in ("0", "-1", "-5", "99", "4097", "2147483648", "4294967396", "99999999999999999999", "2000junk", "0x1001")]
    bad += [["break"], ["break", "0"], ["break", "4", "0"], ["break", "-1", "0"], ["break", "1x", "0"], ["break", "0", ""], ["break", "0", "-1"], ["break", "0", "12z"],
            ["break", "0", "0x10000000000000000"], ["break", "0", "Host"], ["break", "0", "0", "0"], ["time", "2000", "x"], ["verify", "240", "x", "y"], ["verify", "240", ""], ["other"], []]
    for args in bad:
        r = run(name, "no_such_image", *args)
        expect(f"{name}: arguments {args} are refused", r.returncode == 64 and "usage:" in r.stderr and not r.stdout and "Sanitizer" not in r.stderr, r)
    for args in (["verify", "240"], ["verify", "100000"], ["time", "100"], ["time", "4096"], ["time"], ["break", "3", "0xffffffffffffffff"]):
        r = run(name, "no_such_image", *args)
        expect(f"{name}: arguments {args} are accepted", r.returncode == 2 and "init:" in r.stdout and "usage" not in r.stderr, r)


def main():
    names = [("vert", "vs_main"), ("frag", "ps_back"), ("frag", "ps_solid"), ("frag", "ps_glow")]
    hlsl.build_all([(HERE / "shaders.hlsl", stage, n, n) for stage, n in names], B, B / "shaders.json")
    pixels = set()
    for b, tag, options, flags in BUILDS:
        name = b + tag
        if not host(b, tag, options, flags):
            continue
        native_only(name)
        r = run(name, b, "verify", 240, *([B / "last_frame.ppm"] if name == "gcc_O2" else []))
        print(r.stdout.rstrip() + r.stderr[-1500:])
        expect(f"{name}: verify", r.returncode == 0, r.returncode)
        pixels.add(r.stdout.partition("pixel hash ")[2][:16])
        damaged(name, b)
        if b == "gcc_O2":
            arguments(name)
    expect("all builds make the same pixels", len(pixels) == 1 and "" not in pixels, pixels)
    r = run("gcc_O2", "clang_O2", "verify", 240)
    expect("the image of another build is refused", r.returncode == 2 and "mismatch" in r.stdout, r)
    try:
        r = subprocess.run(["sandbox-exec", "-p", SANDBOX, "/bin/sh", "-c", "/usr/bin/true & wait"], capture_output=True, text=True)
        expect("the sandbox refuses new processes", "fork" in r.stderr, r)
    except OSError as exc:
        expect("sandbox", False, exc)
    for name in ("gcc_O2", "clang_O2", "vector"):                    # alone, after all compiling is done
        r = run(name, name, "time", 2000)
        print(r.stdout.rstrip() + r.stderr[-1500:])
        expect(f"{name}: time", r.returncode == 0, r.returncode)
    print(f"  {passed}/{passed + failed} checks passed")
    return failed != 0


if __name__ == "__main__":
    raise SystemExit(main())
