"""Tests for imports.py. Run through run.sh."""
import concurrent.futures
import hashlib
import json
import os
import pathlib
import random
import re
import shutil
import subprocess
import sys
import threading

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import imports as im  # noqa: E402

B, LIB = HERE / "build", pathlib.Path(os.environ["LIB"])
API = [ln.split("(")[0].split()[-1].lstrip("*") for ln in (HERE / "fixture.h").read_text().splitlines() if ln.startswith("API ")]
UNKNOWN = ["im_unknown", "im_unknown_mixed"]
OWN = [n for n in API if n not in UNKNOWN]
HARNESS = dict(c_files=[HERE / "harness.c", B / "native.o"], prefix="tr_")
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
ATOMICS = HERE.parent / "atomics" / "atomics.py"
passed = failed = 0
LOADING = threading.Lock()


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}")


def digest(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def grouped(prog, units, folder, flags=(), size=24):
    """Several units per object: the import helpers must also fit together in one file."""
    units = list(units)
    parts = [units[i:i + size] for i in range(0, len(units), size)]
    folder.mkdir(parents=True, exist_ok=True)
    prog._write_header(folder)
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        return list(pool.map(lambda p: prog.compile(p[1], folder / f"part{p[0]}.o", flags=flags), enumerate(parts)))


BUILDS = (
    ("gcc_O1", "", {}, [], 5000), ("gcc_O2", "", {}, [], 5000), ("clang_O2", "", {}, [], 5000), ("direct", "", {}, [], 5000),
    ("gcc_O2", "_san", {}, SAN, 500), ("clang_O2", "_san", {}, SAN, 500), ("direct", "_san", {}, SAN, 500),
    ("gcc_O1", "_base", {"optimize": False}, [], 1000), ("direct", "_base", {"optimize": False}, [], 1000),
    ("gcc_O2", "_atomics", {"backend": ATOMICS}, [], 2000), ("direct", "_atomics", {"backend": ATOMICS}, [], 2000))


def build_and_run(b, tag, options, flags, rounds):
    name = b + tag
    if options.get("backend") and not ATOMICS.exists():
        print("  (no atomics backend: skipped)")
        return
    with LOADING:                        # loading a backend changes sys.modules for a moment
        prog = im.Program(B / f"{b}.exe", **options)
    plan = prog.plan(OWN)
    found = [u for u in plan.units.values() if isinstance(u, im.ImportUnit)]
    expect(f"{name}: plan is complete", plan.complete and not any(u.impossible for u in plan.units.values()), plan.refused)
    expect(f"{name}: every mapped name is used", {u.imported.split("!")[1] for u in found} == {n for _, n in im.SUPPORTED},
           {n for _, n in im.SUPPORTED} - {u.imported.split("!")[1] for u in found})
    expect(f"{name}: nothing is conditional", not any(u.conditional for u in plan.units.values()))
    objects = prog.compile_each(plan.units.values(), B / f"{name}.units", jobs=1) if not tag else \
        grouped(prog, plan.units.values(), B / f"{name}.units", flags)
    m = prog.link(objects, B / name, entries=OWN, flags=flags, **HARNESS)
    expect(f"{name}: manifest lists the imports", sorted(u["imported"] for u in m["units"] if "imported" in u) == sorted(u.imported for u in found))
    r = subprocess.run([str(B / name), str(B / f"{b}.exe"), str(rounds)], capture_output=True, text=True)
    print((r.stdout + r.stderr[-300:]).replace(str(B) + "/", "").rstrip() + f" ({len(plan.units) - len(found)} functions, {len(found)} imports, {len(objects)} objects)")
    expect(f"{name}: native comparison", r.returncode == 0, r.returncode)


def deterministic():
    hashes = []
    for place in ("one", "two/deeper"):
        folder = B / "repeat" / place
        shutil.rmtree(folder, ignore_errors=True)
        p = im.Program(B / "direct.exe")
        objects = p.compile_each(p.plan(OWN).units.values(), folder, jobs=2)
        p.link(objects, folder / "app", entries=OWN, **HARNESS)
        hashes.append([digest(f) for f in [*objects, *(folder / "app.support" / n for n in ("runtime.o", "entries.o")), folder / "app"]])
    expect("same objects and program in another folder", hashes[0] == hashes[1])


def link_error(prog, objects, **kw):
    try:
        prog.link(objects, B / "must_not_exist", **kw)
    except im.md.LinkError as exc:
        expect("nothing is written on refusal", not list(B.glob("must_not_exist*")))
        return exc
    expect("link must fail", False)


def raw_link(objects, out):
    out.unlink(missing_ok=True)
    r = subprocess.run(["clang", "-arch", "arm64", *map(str, objects), "-lm", "-o", str(out)], capture_output=True, text=True)
    return r.returncode, r.stderr, out.exists()


def missing():
    prog = im.Program(B / "gcc_O2.exe")
    plan = prog.plan(OWN)
    objects = {r: B / "gcc_O2.units" / f"fn_{r:x}.o" for r in plan.units}
    slots = {r: u for r, u in plan.units.items() if isinstance(u, im.ImportUnit)}
    whole = prog.requirements(list(objects.values()), OWN)
    expect("the complete set has no requirements", not whole.missing and not whole.problems and not str(whole))
    for r, u in list(slots.items())[::6]:
        e = prog.requirements([o for s, o in objects.items() if s != r], OWN)
        expect(f"{u.imported} left out is reported by name", list(e.missing) == [r] and f"import {u.imported}" in str(e), e)
    r, u = next((r, u) for r, u in slots.items() if u.imported.endswith("!memcpy"))
    rest = [o for s, o in objects.items() if s != r]
    e = link_error(prog, rest, entries=OWN, **HARNESS)
    expect("LinkError names the import", e.imports == {r: u.imported} and "memcpy" in str(e), e)
    support = prog.support(B / "raw.support", OWN, prefix="tr_")
    main = B / "main.o"
    subprocess.run(["clang", "-arch", "arm64", "-x", "c", "-c", "-", "-o", str(main)], input="int main(void) { return 0; }", text=True, check=True)
    code, err, made = raw_link([main, *support, *objects.values()], B / "raw")
    expect("a complete set links by hand", code == 0 and made, err)
    code, err, made = raw_link([main, *support, *rest], B / "raw")
    expect("the linker refuses a missing import", code != 0 and not made and prog.symbol(r) in err, err)
    # what the native side may call: its own function, plain memory functions and the runtime's checked access
    for r, u in slots.items():
        text = subprocess.run(["nm", "-u", str(objects[r])], capture_output=True, text=True, check=True).stdout.split()
        extra = {s for s in text if not s.startswith(f"_x64m_{prog.tag}_")} - {"_memcpy", "_memmove", "_memset", "_bzero", "___memcpy_chk", "___stack_chk_fail", "___stack_chk_guard"}
        expect(f"{u.imported}: only its own native function", extra <= {"_" + u.imported.split("!")[1]}, extra)
    text = "".join((B / "gcc_O2.units" / f"fn_{r:x}.c").read_text() for r in plan.units)
    expect("no run-time lookup and no function pointers", not re.search(r"dlsym|dlopen|\(\s*\*\s*\w+\s*\)\s*\(", text))


def codes(plan):
    return {i.code for v in plan.refused.values() for i in v}


def unknown():
    for b in ("gcc_O2", "clang_O2", "direct"):
        prog = im.Program(B / f"{b}.exe")
        for e in UNKNOWN:
            plan = prog.plan([e])
            text = str(plan.refused)
            expect(f"{b}: {e} is refused", not plan.complete and im.IMPORT_ISSUE in codes(plan) and "toupper has no native mapping" in text, text)
            objs = grouped(prog, plan.units.values(), B / "unknown.units") if plan.units else []
            err = link_error(prog, objs, entries=[e], prefix="tr_")
            expect(f"{b}: {e} cannot be linked", set(err.missing) == set(plan.refused), err)
        slot = next(s for s, i in prog.imports.items() if i.name == "toupper")
        try:
            prog.unit(slot)
            expect("no unit for an unknown import", False)
        except prog.LiftError as exc:
            expect("no unit for an unknown import", im.IMPORT_ISSUE in str([i.code for i in exc.issues]))
    plain = im.md.Program(B / "gcc_O2.exe").plan(["im_length"])
    expect("modules.py alone still refuses imports", not plain.complete)
    listed = im.imports(B / "gcc_O2.exe")
    expect("the import list", [i["name"] for i in listed if not i["supported"]] == ["toupper"]
           and len(listed) == len({n for _, n in im.SUPPORTED}) + 1, len(listed))
    for path in ("switch/adapter.py", "precision/precision.py"):
        try:
            im.Program(B / "gcc_O2.exe", backend=HERE.parent / path)
            expect(f"{path} cannot be the backend", False)
        except ValueError:
            expect(path, True)


def tiny(name, code, libs):
    """A small .exe whose import libraries come from our own .def files: {library: [exports]}."""
    args = []
    for i, (dll, exports) in enumerate(libs):
        d = B / f"{name}_{i}.def"
        d.write_text(f"LIBRARY {dll}\nEXPORTS\n" + "\n".join(exports) + "\n")
        subprocess.run(["x86_64-w64-mingw32-dlltool", "-d", str(d), "-l", str(d.with_suffix(".a")), "-m", "i386:x86-64"], check=True)
        args.append(str(d.with_suffix(".a")))
    (B / f"{name}.c").write_text(code)
    exe = B / f"{name}.exe"
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O2", "-ffreestanding", "-fno-builtin", "-nostdlib", "-s", "-Wl,-e,f,--no-insert-timestamp",
                    str(B / f"{name}.c"), *args, "-o", str(exe)], check=True)
    return im.Program(exe)


def names_and_libraries():
    decl = "double sin(double); void *memcpy(void *, const void *, unsigned long long);\n#define API __declspec(dllexport)\n"
    both = decl + "API double f(double x) { return sin(x) + 1; }\nAPI void *g(void *p, void *q) { return memcpy(p, q, 8); }\n"
    for dll, dll2 in (("msvcrt.dll", "VCRUNTIME140.dll"), ("UCRTBASE.dll", "ucrtbase.dll")):
        p = tiny("known", both, [(dll, ["sin"]), (dll2, ["memcpy"])]).plan(["f", "g"])
        expect(f"{dll} and {dll2} are known", p.complete, p.refused)
    for what, libs in (("other DLL", [("mymath.dll", ["sin"]), ("vcruntime140.dll", ["memcpy"])]),
                       ("name without extension", [("ucrtbase.dll.dll", ["sin"]), ("vcruntime140.dll", ["memcpy"])]),
                       ("function of another DLL", [("vcruntime140.dll", ["sin", "memcpy"])]),
                       ("ordinal", [("ucrtbase.dll", ["sin @77 NONAME"]), ("vcruntime140.dll", ["memcpy"])])):
        prog = tiny("foreign", both, libs)
        p = prog.plan(["f"])
        expect(f"{what} is refused", not p.complete and im.IMPORT_ISSUE in codes(p), p.refused)
        expect(f"{what}: the other import is unaffected", prog.plan(["g"]).complete)
    leak = decl.replace("double sin", "__declspec(dllimport) double sin") + (
        "double (*volatile keep)(double);\nAPI void f(void) { keep = sin; }\nAPI void *g(void) { return (void *)sin; }\n"
        "API double h(double x) { return keep(x); }\nAPI double ok(double x) { double (*p)(double) = sin; return p(x) + p(x + 1) * p(x + 2); }\n"
        "API double mixed(double x, int k) { double (*p)(double) = k ? sin : h; return p(x) + p(x + 1); }\n")
    prog = tiny("leak", leak, [("ucrtbase.dll", ["sin"])])
    for e in "f", "g", "h", "mixed":
        p = prog.plan([e])
        expect(f"import used as a value ({e}) is refused", not p.complete, p.units)
    expect("an import kept in a register is proven", prog.plan(["ok"]).complete, prog.plan(["ok"]).refused)
    names = subprocess.run(["x86_64-w64-mingw32-nm", str(LIB / "libvcruntime140.a")], capture_output=True, text=True).stdout
    expect("vcruntime140 really exports its functions", all(f"__imp_{n}\n" in names for d, n in im.SUPPORTED if d == "vcruntime140.dll"))


def malformed():
    data = (B / "gcc_O2.exe").read_bytes()
    be = im.md.load_backend()
    img = be.PEImage(data)
    rva, size = img.dirs[1]
    s = img.section_at(rva)
    off = s.raw_off + rva - s.rva
    code = next(x for x in img.sections if x.is_code)

    def attempt(changes):
        d = bytearray(data)
        for at, value in changes:
            d[at:at + len(value)] = value
        try:
            image = be.PEImage(bytes(d))
            return im.read_imports(image)
        except be.PEError as exc:
            return exc

    word = lambda v: v.to_bytes(4, "little")  # noqa: E731
    for what, ch in (("DLL name outside the file", [(off + 12, word(0x7FFFFFFF))]), ("table in code", [(off + 16, word(code.rva))]),
                     ("table outside the image", [(off + 16, word(0x7FFFFFF8))]), ("odd table address", [(off + 16, word(rva + 3))]),
                     ("lookup outside the image", [(off, word(0x7FFFFFF8))]), ("same table twice", [(off + 20 + 16, data[off + 16:off + 20])]),
                     ("no DLL name", [(off + 12, word(0))])):
        got = attempt(ch)
        expect(f"{what} is refused", isinstance(got, be.PEError), got)
    rnd = random.Random(1)
    seen = {True: 0, False: 0}
    good = im.read_imports(img)
    for _ in range(3000):
        got = attempt([(off + rnd.randrange(size), bytes([rnd.randrange(256)])) for _ in range(rnd.randint(1, 3))])
        seen[isinstance(got, be.PEError)] += 1
        if not isinstance(got, be.PEError):      # whatever is left must still be decided by its exact name
            expect("fuzz", all(i.supported == ((i.dll, i.name) in im.SUPPORTED) for i in got.values()))
    expect("fuzzed directories", seen[True] > 500 and len(good) == len({n for _, n in im.SUPPORTED}) + 1, (seen, len(good)))
    print(f"  3000 damaged import directories: {seen[True]} refused as malformed, the rest decided by exact names")


def run_time():
    prog = im.Program(B / "gcc_O2.exe")
    img = prog.image
    base = img.image_base
    const = base + next(s for s in img.sections if s.name == ".rdata").rva
    code, slot, big = hex(base + img.exports["im_copy"]), hex(base + min(prog.imports)), hex(1 << 40)
    load, store, wrap, const_ = "load outside", "store outside", "wraps around", "read-only section"
    cases = [("copy from null", "c b0 0 16", load), ("copy to null", "c 0 b0 16", store), ("copy from code", f"c b0 {code} 8", load),
             ("copy to code", f"c {code} b0 8", store), ("read an import slot", f"c b0 {slot} 8", load), ("replace an import slot", f"c {slot} b0 8", store),
             ("copy to constants", f"c {const:#x} b0 8", const_), ("huge copy", f"c b0 b8 {big}", load), ("huge move", f"m b8 b0 {big}", ""),
             ("host-like address", "c b0 0x100000000 1", load), ("wrapping copy", "c b0 0xfffffffffffffff8 64", wrap), ("size -1", "c b8 b0 0xffffffffffffffff", wrap),
             ("fill null", "f 0 1 8", store), ("huge fill", f"f b0 1 {big}", store), ("fill constants", f"f {const:#x} 0 4", const_),
             ("compare null", "k b0 0 8", load), ("compare code", f"k {code} b0 1", load), ("search null", "h 0 1 8", load),
             ("length of null", "l 0 0 0", load), ("length without an end", "l b0 0 0", load), ("exponent to null", "s 0 0 0", store), ("exponent to code", f"s {code} {code} 0", store)]
    for app in ("gcc_O2", "gcc_O2_san"):
        for what, args, text in cases:
            r = subprocess.run([str(B / app), str(B / "gcc_O2.exe"), "0", *args.split()], capture_output=True, text=True)
            expect(f"{app}: {what} stops", r.returncode == -6 and text in r.stderr and "returned" not in r.stdout and "Sanitizer" not in r.stderr, (r.returncode, r.stdout, r.stderr))
        for what, args in (("copy of nothing", "c 0 0 0"), ("fill of nothing", "f 0 0 0"), ("compare nothing", "k 0 0 0"), ("search in nothing", "h 0 0 0")):
            r = subprocess.run([str(B / app), str(B / "gcc_O2.exe"), "0", *args.split()], capture_output=True, text=True)
            expect(f"{app}: {what} is allowed", r.returncode == 0 and "returned 0x" in r.stdout, r)


def measurement():
    prog = im.Program(B / "gcc_O2.exe")
    ranges = [(f.begin, f.end) for f in prog.image.runtime_functions]
    a = list(prog.measure(ranges, jobs=2))
    named = {n for r in a for n in r.get("imports", ())}
    expect("measure: imports by name", len(a) == len(ranges) and all(r["class"] == "unit" for r in a) and isinstance(named, set), [r for r in a if r["class"] != "unit"])
    r = subprocess.run([sys.executable, "-B", str(HERE / "imports.py"), str(B / "gcc_O2.exe"), "--plan", "--entry", "im_wave"], capture_output=True, text=True)
    expect("command line: plan", r.returncode == 0 and json.loads(r.stdout)["complete"], r)
    r = subprocess.run([sys.executable, "-B", str(HERE / "imports.py"), "--imports", str(B / "gcc_O2.exe")], capture_output=True, text=True)
    expect("command line: imports", r.returncode == 1 and '"toupper"' in r.stdout, r)


with concurrent.futures.ThreadPoolExecutor(2) as pool:           # each build uses one compiler at a time
    for job in [pool.submit(build_and_run, *b) for b in BUILDS]:
        job.result()
deterministic()
missing()
unknown()
names_and_libraries()
malformed()
run_time()
measurement()
print(f"  {passed}/{passed + failed} checks passed")
sys.exit(failed != 0)
