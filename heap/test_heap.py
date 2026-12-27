"""Tests for heap.py. Run through run.sh."""
import concurrent.futures
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import threading

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import heap as hp  # noqa: E402

B, ROOT = HERE / "build", HERE.parent
API = [ln.split("(")[0].split()[-1].lstrip("*") for ln in (HERE / "fixture.h").read_text().splitlines() if ln.startswith("API ")]
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
MB = 1 << 20
VECTOR, TLS = ROOT / "vector-extra" / "vector_extra.py", ROOT / "thread-local" / "thread_local.py"
LOADING, COUNT = threading.Lock(), threading.Lock()
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    with COUNT:
        passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}")


def digest(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def program(b, **options):
    with LOADING:                        # loading a backend changes sys.modules for a moment
        return hp.Program(B / f"{b}.exe", **options)


def entries(prog):
    return [n for n in API if n in prog.image.exports]


def link(prog, objects, out, flags=(), **options):
    extra = ["-DEXTRA"] if "hp_vector" in prog.image.exports else []
    return prog.link(objects, out, entries=entries(prog), c_files=[HERE / "harness.c", B / "native.o"], prefix="tr_", flags=[*flags, *extra], **options)


BUILDS = (       # .exe, name, options, extra compiler flags, one object per function, rounds
    ("gcc_O1", "", {}, [], True, 3000), ("gcc_O3", "", {}, [], True, 3000), ("clang_O2", "", {}, [], True, 3000),
    ("extra", "_vector_extra", {"backend": VECTOR}, [], True, 3000), ("gcc_O3", "_thread_local", {"backend": TLS}, [], False, 1500),
    ("gcc_O1", "_1M", {"heap_size": MB}, [], False, 4000), ("gcc_O1", "_base", {"optimize": False, "heap_size": MB}, [], False, 1500),
    ("gcc_O3", "_san", {"heap_size": MB}, SAN, False, 500), ("clang_O2", "_san", {"heap_size": 4 * MB}, SAN, False, 400),
    ("extra", "_san", {"heap_size": MB, "backend": VECTOR}, SAN, False, 500))


def build_and_run(b, tag, options, flags, single, rounds):
    name = b + tag
    if options.get("backend") and not options["backend"].exists():
        print(f"  {name}: skipped, no such backend")
        return
    prog = program(b, **options)
    plan = prog.plan(entries(prog))
    found = {u.imported.split("!")[1] for u in plan.units.values() if isinstance(u, hp.ImportUnit)}
    expect(f"{name}: plan is complete", plan.complete and {"malloc", "calloc", "realloc", "free"} <= found, plan.refused)
    expect(f"{name}: nothing is conditional", not any(u.conditional for u in plan.units.values()))
    units = list(plan.units.values())
    objects = prog.compile_each(units, B / f"{name}.units", flags=flags) if single else [prog.compile(units, B / f"{name}.units" / "all.o", flags=flags)]
    m = link(prog, objects, B / name, flags)
    expect(f"{name}: manifest", m["heap"]["size"] == prog.heap_size and json.loads((B / f"{name}.json").read_text()) == m)
    r = subprocess.run([str(B / name), str(B / f"{b}.exe"), str(rounds)], capture_output=True, text=True)
    print((r.stdout + r.stderr[-300:]).replace(str(B) + "/", "").rstrip() +
          f" ({len(units) - len(found)} functions, {len(found)} imports, {len(objects)} objects, heap {prog.heap_size // 1024} KiB)")
    expect(f"{name}: native comparison", r.returncode == 0, r)


def deterministic():
    hashes = []
    for place in ("one", "two/deeper"):
        folder = B / "repeat" / place
        shutil.rmtree(folder, ignore_errors=True)
        p = program("gcc_O3")
        objects = p.compile_each(p.plan(entries(p)).units.values(), folder)
        link(p, objects, folder / "app")
        hashes.append([digest(f) for f in [*objects, *(folder / "app.support" / n for n in ("runtime.o", "entries.o")), folder / "app"]])
    expect("same objects and program in another folder", hashes[0] == hashes[1])


HEAP, END = hp.HEAP_BASE, hp.HEAP_BASE + MB
LOAD, STORE, FREE, REALLOC = "load outside a live heap block", "store outside a live heap block", "free of an address", "realloc of an address"
MISTAKES = [
    ("peek 40 1", LOAD), ("peek 36 8", LOAD), ("peek 39 2", LOAD), ("peek 33 8", LOAD), ("peek -1 1", LOAD), ("peek -16 8", LOAD), ("peek -4 8", LOAD),
    ("peek 47 1", LOAD), ("peek 48 8", LOAD), ("peek 32 16", LOAD), ("peek 16 32", LOAD), ("peek 0x80000 1", LOAD), ("peek 0x100000 1", "load outside guest stack"),
    ("poke 40 1", STORE), ("poke 36 8", STORE), ("poke -16 8", STORE), ("poke -8 4", STORE), ("poke 38 4", STORE), ("poke 60 4", STORE),
    ("peek_empty", LOAD), ("peek_freed", LOAD), ("peek_moved", STORE), ("peek_shrunk", LOAD), ("peek_reset", LOAD), ("free_reset", FREE),
    (f"peek_at {HEAP} 1", LOAD), (f"peek_at {HEAP - 4} 8", "load outside"), (f"peek_at {END - 1} 1", LOAD), (f"peek_at {END - 4} 8", LOAD), (f"peek_at {END} 8", "load outside"),
    ("free_twice", FREE), ("free_merged", FREE), ("free_inside 16", FREE), ("free_inside 8", FREE), ("free_inside -16", FREE), ("free_inside 1", FREE),
    ("free_at 1", FREE), ("free_at 16", FREE), (f"free_at {HEAP}", FREE), (f"free_at {HEAP + 16}", FREE), (f"free_at {END}", FREE), (f"free_at {END - 16}", FREE), ("free_at -16", FREE),
    ("free_global", FREE), ("free_buffer", FREE), ("fake_head", FREE), ("realloc_at 16", REALLOC), (f"realloc_at {END - 16}", REALLOC), ("realloc_inside 16 8", REALLOC),
    ("realloc_inside 16 0", REALLOC), ("realloc_inside 16 -1", REALLOC), ("realloc_freed", REALLOC),
    ("fill 0 41", STORE), ("fill 0 0x200000", STORE), ("copy 0 41", LOAD), ("copy_out 0 48", LOAD), ("length", LOAD), ("other", LOAD), ("other_free", FREE)]
ATOMIC = [("atomic 40", "atomic access outside a live heap block"), ("atomic -16", "atomic access outside a live heap block"), ("atomic 4", "unaligned atomic access")]


def stops(app, image, cases):
    for args, text in cases:
        r = subprocess.run([str(B / app), str(B / image), "0", *args.split()], capture_output=True, text=True)
        expect(f"{app}: {args} stops", r.returncode == -6 and text in r.stderr and not r.stdout and "Sanitizer" not in r.stderr, r)


def run_time():
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        jobs = [pool.submit(stops, *j) for j in (("gcc_O1_1M", "gcc_O1.exe", MISTAKES), ("gcc_O3_san", "gcc_O3.exe", MISTAKES), ("gcc_O1_base", "gcc_O1.exe", MISTAKES),
                                                 *([("extra_san", "extra.exe", MISTAKES + ATOMIC)] if VECTOR.exists() else []))]
        for j in jobs:
            j.result()


def tiny(name, code, dll, exports, *flags):
    (B / f"{name}.def").write_text(f"LIBRARY {dll}\nEXPORTS\n" + "\n".join(exports) + "\n")
    subprocess.run(["x86_64-w64-mingw32-dlltool", "-d", str(B / f"{name}.def"), "-l", str(B / f"{name}.a"), "-m", "i386:x86-64"], check=True)
    (B / f"{name}.c").write_text(code)
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O2", "-ffreestanding", "-fno-builtin", "-nostdlib", "-s", "-Wl,-e,f,--no-insert-timestamp", *flags,
                    str(B / f"{name}.c"), str(B / f"{name}.a"), "-o", str(B / f"{name}.exe")], check=True)
    return B / f"{name}.exe"


def refused(prog, entry):
    p = prog.plan([entry])
    return {i.code for v in p.refused.values() for i in v}


def link_time():
    names = ["malloc", "_msize", "_aligned_malloc", "_expand"]
    code = "".join(f"void *{n}(unsigned long long);\n__declspec(dllexport) void *{'f' if n == 'malloc' else 'g' + n}(unsigned long long x) {{ return {n}(x + 1); }}\n" for n in names)
    prog = hp.Program(tiny("others", code, "UCRTBASE.dll", names))
    expect("ucrtbase.dll!malloc is known", not refused(prog, "f"))
    for n in names[1:]:
        expect(f"{n} is refused", refused(prog, "g" + n) == {hp.IMPORT_ISSUE})
    expect("malloc of another DLL is refused", refused(hp.Program(tiny("foreign", code, "myheap.dll", names)), "f") == {hp.IMPORT_ISSUE})
    try:
        hp.Program(tiny("overlap", code, "ucrtbase.dll", names, "-Wl,--image-base=0x100000000000"))
        expect("an image at the heap addresses is refused", False)
    except Exception as exc:
        expect("an image at the heap addresses is refused", type(exc).__name__.endswith("LiftError") and "overlaps the guest heap" in str(exc), repr(exc))
    for size in (0, 4096, 65536 + 16, 2 << 30, -65536, 1e6, True, "1M"):
        try:
            hp.Program(B / "gcc_O1.exe", heap_size=size)
            expect(f"heap size {size!r} is refused", False)
        except ValueError:
            expect("heap size", True)

    prog = program("gcc_O1")
    plan = prog.plan(entries(prog))
    objects = {r: B / "gcc_O1.units" / f"fn_{r:x}.o" for r in plan.units}
    for r, u in plan.units.items():
        if isinstance(u, hp.ImportUnit) and u.imported.split("!")[1] in hp.HEAP_FUNCTIONS:
            e = prog.requirements([o for s, o in objects.items() if s != r], entries(prog))
            expect(f"missing {u.imported} is named", e.imports == {r: u.imported} and u.imported in str(e), e)
    r = next(iter(plan.units))
    alien = program("gcc_O1", heap_size=MB)
    mixed = {**objects, r: alien.compile(alien.plan(entries(alien)).units[r], B / "alien" / "one.o")}
    try:
        link(prog, mixed.values(), B / "must_not_exist")
        expect("objects for another heap size are refused", False)
    except hp.LinkError as exc:
        expect("objects for another heap size are refused", "built for another image" in str(exc) and not list(B.glob("must_not_exist*")), exc)
    spec = hp.importlib.util.spec_from_file_location("plain_imports", ROOT / "imports" / "imports.py")
    plain = hp.importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = plain
    spec.loader.exec_module(plain)
    expect("imports.py alone still refuses malloc", refused(plain.Program(B / "gcc_O1.exe"), "hp_malloc") == {"unknown_import"} and ("ucrtbase.dll", "malloc") not in plain.SUPPORTED)
    r = subprocess.run([sys.executable, "-B", str(HERE / "heap.py"), str(B / "gcc_O1.exe"), "--plan", "--entry", "start", "--heap-size", str(MB)], capture_output=True, text=True)
    expect("command line", r.returncode == 0 and json.loads(r.stdout)["complete"], r)


with concurrent.futures.ThreadPoolExecutor(2) as pool:           # each job uses one compiler or test program at a time
    for job in [pool.submit(build_and_run, *b) for b in BUILDS] + [pool.submit(deterministic)]:
        job.result()
run_time()
link_time()
print(f"  {passed}/{passed + failed} checks passed")
sys.exit(failed != 0)
