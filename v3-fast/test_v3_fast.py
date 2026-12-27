#!/usr/bin/env python3
"""Tests of v3_fast.py, run by ./run.sh: static (no program is built or run), probe, weak, timing, metal."""
import sys
sys.dont_write_bytecode = True                          # nothing is written into other folders
import collections  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import pathlib  # noqa: E402
import re  # noqa: E402
import statistics  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402

import v3_fast as vf  # noqa: E402

HERE, ROOT, v3, MB = vf.HERE, vf.ROOT, vf.v3, 1 << 20
B = pathlib.Path(os.environ["V3_FAST_BUILD"]).resolve()     # made and removed by run.sh
FRAME, PAIR = ROOT / "frame-runtime", ROOT / "fast-runtime" / "pair.c"
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
WARN = ["-Wall", "-Wextra", "-Werror"]
TLS = ("x64tls_attach_process", "x64tls_attach_thread", "x64tls_detach_thread", "x64tls_detach_process")
FRAMES = ("gcc_O2", "clang_O2", "vector")
PROBE = ["pr_load", "pr_store", "pr_malloc", "pr_free", "pr_realloc", "pr_events", "pr_seen"]
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:1500]}", flush=True)
    return bool(ok)


def codes(f):
    try:
        f()
    except vf.LiftError as exc:
        return {i.code for i in exc.issues}
    except (ValueError, TypeError, RuntimeError) as exc:
        return type(exc).__name__
    return None


# ---------------------------------------------------------------- static

FUNCTIONS = {                                           # name: (code, unwind codes)
    "pr_load": ("48 8b 01 c3", ""), "pr_store": ("48 89 11 c3", ""), "pr_copy": ("0f 10 01 0f 11 02 c3", ""), "pr_tls": ("31 c0 c3", ""),
    "pr_call": ("48 83 ec 28 ff d1 48 83 c4 28 c3", "04 42"),
}


def tiny_pe(tls=True, callbacks=True):
    """A minimal Win64 image made here byte by byte: five functions, constants, variables, relocations and a TLS directory."""
    base, text, rdata, data = 0x140000000, bytearray(), bytearray(0x800), bytearray(b"\x5a" * 0x1600)
    at = {}
    for n, (code, _) in FUNCTIONS.items():
        at[n] = 0x1000 + len(text)
        text += bytes.fromhex(code)
        text += b"\xcc" * (-len(text) % 16)
    names = sorted(FUNCTIONS)
    struct.pack_into("<IIHHIIIIIII", rdata, 0, 0, 0, 0, 0, 0x20C0, 1, len(names), len(names), 0x2040, 0x2060, 0x2080)
    for k, n in enumerate(names):
        struct.pack_into("<I", rdata, 0x40 + 4 * k, at[n])
        struct.pack_into("<I", rdata, 0x60 + 4 * k, 0x20C0 + 16 * (k + 1))
        struct.pack_into("<H", rdata, 0x80 + 2 * k, k)
        rdata[0xC0 + 16 * (k + 1):0xC0 + 16 * (k + 1) + len(n)] = n.encode()
    rdata[0xC0:0xC5] = b"x.exe"
    for k, (n, (code, unwind)) in enumerate(FUNCTIONS.items()):
        u = 0x200 + 16 * k
        body = bytes.fromhex(unwind)
        rdata[u:u + 4 + len(body)] = bytes([1, 4 if body else 0, len(body) // 2, 0]) + body
        struct.pack_into("<III", rdata, 0x300 + 12 * k, at[n], at[n] + len(bytes.fromhex(code)), 0x2000 + u)
    slots = [0x2400, 0x2408, 0x2410]
    struct.pack_into("<QQQQII", rdata, 0x400, base + 0x2500, base + 0x252B, base + 0x3010, base + 0x2480 if callbacks else 0, 90, 0)
    if callbacks:
        struct.pack_into("<QQ", rdata, 0x480, base + at["pr_tls"], 0)
        slots += [0x2418, 0x2480]
    struct.pack_into("<I", data, 0x10, 0x11223344)       # _tls_index, not zero in the file
    reloc = struct.pack("<II", 0x2000, 8 + 2 * (len(slots) + len(slots) % 2)) + b"".join(struct.pack("<H", 0xA000 | s & 0xFFF) for s in slots)
    reloc += bytes(-len(reloc) % 4)
    parts = [(b".text", 0x1000, bytes(text), len(text), 0x60000020), (b".rdata", 0x2000, bytes(rdata), len(rdata), 0x40000040),
             (b".data", 0x3000, bytes(data), 0x2800, 0xC0000040), (b".reloc", 0x6000, reloc, len(reloc), 0x42000040)]
    dirs = [(0, 0)] * 16
    dirs[0], dirs[3], dirs[5] = (0x2000, 0x140), (0x2300, 12 * len(FUNCTIONS)), (0x6000, len(reloc))
    if tls:
        dirs[9] = (0x2400, 40)
    opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 0, 0, 0, 0x1000, 0x1000, base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x7000, 0x400, 0, 3, 0x8160,
                      MB, 4096, MB, 4096, 0, 16) + b"".join(struct.pack("<II", *d) for d in dirs)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, len(parts), 0, 0, 0, len(opt), 0x22) + opt
    raw, body = 0x400, b""
    for name, rva, blob, vsize, flags in parts:
        size = (len(blob) + 0x1FF) & ~0x1FF
        head += struct.pack("<8sIIIIIIHHI", name, vsize, rva, size, raw + len(body), 0, 0, 0, 0, flags)
        body += blob.ljust(size, b"\0")
    return head.ljust(raw, b"\0") + body


def plain(text, tag):
    return re.sub(r"\b" + tag + r"\b|(?<=_)" + tag + r"(?=[_.])", "TAG", text)


def static():
    expect("all reviewed sources are unchanged", not vf.changed_sources(), vf.changed_sources())
    for p in (PAIR, ROOT / "fast-runtime" / "probe_fixture.c", ROOT / "v3-metal" / "v3_metal.py", FRAME / "fixture.cpp", FRAME / "host.m", ROOT / "call-targets" / "loadcfg.s"):
        expect(f"{p.parent.name}/{p.name} is there", p.is_file())
    vm, _ = metal_modules(load=False)
    expect("v3-metal has what is used here", all(hasattr(vm, n) for n in ("_build_host", "_native_only", "_run_host", "_damaged", "_parse_api", "SHADER_SPECS")))

    images = {"callbacks": tiny_pe(), "tls": tiny_pe(callbacks=False), "plain": tiny_pe(tls=False, callbacks=False)}
    names = ["pr_load", "pr_store", "pr_copy"]
    made = {}
    for what, image in images.items():
        for dynamic in (False, True):
            label, want = f"{what}, dynamic_calls={dynamic}", names + (["pr_call"] if dynamic else [])
            opts = {"dynamic_calls": dynamic, "heap_size": MB}
            old, off, on = v3.Program(image, **opts), vf.Program(image, **opts), vf.Program(image, fast=True, **opts)
            a, b, c = (p.plan(want) for p in (old, off, on))
            expect(f"{label}: complete", a.complete and b.complete and c.complete, a.refused)
            expect(f"{label}: without fast=True everything equals registry-v3", old.tag == off.tag and old.header == off.header and old.runtime_source() == off.runtime_source()
                   and a.units == b.units and old._entry_files({"x": 0x1000}, "p_") == off._entry_files({"x": 0x1000}, "p_"))
            expect(f"{label}: another tag", on.tag != old.tag)
            expect(f"{label}: the same functions with the same code", list(a.units) == list(c.units)
                   and all(plain(u.c_source, old.tag) == plain(c.units[r].c_source, on.tag) for r, u in a.units.items()))
            rt, new = (plain(p.runtime_source(), p.tag) for p in (old, on))
            lost = collections.Counter(rt.splitlines()) - collections.Counter(new.splitlines())
            loop = collections.Counter(vf._LEAVE_LOOP.splitlines())
            expect(f"{label}: the runtime loses only the byte loop", lost == loop, lost - loop)
            lost = collections.Counter(plain(old.header, old.tag).splitlines()) - collections.Counter(plain(on.header, on.tag).splitlines())
            memory = collections.Counter(v3.md._UNIT_MEMORY[v3.md._UNIT_MEMORY.index("/* The guest stack inline"):].splitlines())
            expect(f"{label}: the header loses only the two access functions", not lost - memory, lost - memory)
            expect(f"{label}: the TLS index is masked as before", ("k_tls_index_masked = 1;" in new) == (what != "plain"))
            made[what, dynamic] = old, on, a, c
    callback = v3.get_tls_info(vf.PEImage(images["callbacks"])).callbacks[0]
    expect("the TLS callback is in the plan", callback in made["callbacks", False][3].units)

    for wrong in ({"trap_insns": True}, {"allow_eh_no_unwind": True}, {"noop_hints": True}, {"chained_unwind": False}, {"optimize": False}, {"enable_tls": False},
                  {"allow_callbacks_deferred": True}, {"backend": v3.instance()}, {"unknown": 1}, {"fast": 1}):
        got = codes(lambda: vf.Program(images["callbacks"], **{"fast": True, **wrong}))
        expect(f"fast=True refuses {wrong}", got in ("ValueError", "TypeError"), got)
    for more in ({"enable_tls": False}, {"allow_callbacks_deferred": True}):
        got = codes(vf.Program(images["callbacks"], **more).runtime_source)
        expect(f"{more} still gives no program", got == {v3.DEFERRED_ISSUE}, got)
    saved = vf.REVIEWED["heap/heap.py"]
    vf.REVIEWED["heap/heap.py"] = "0" * 64
    try:
        expect("a changed source stops fast=True", codes(lambda: vf.Program(images["plain"], fast=True)) == "RuntimeError")
        expect("but not the baseline", codes(lambda: vf.Program(images["plain"])) is None)
    finally:
        vf.REVIEWED["heap/heap.py"] = saved

    # syntax and types of everything generated and of the test programs; nothing is written but C text
    old, on, _, plan = made["callbacks", True]
    folder = B / "static"
    folder.mkdir()
    heads = {}
    exports = {n: {e: 0x1000 for e in api} for n, api in (("probe", PROBE), ("pair", metal_modules(load=False)[0]._parse_api()))}
    for prefix, p in (("base_", old), ("fast_", on)):
        p._write_header(folder)
        (folder / f"{prefix}runtime.c").write_text(p.runtime_source())
        for n, e in exports.items():
            heads[n, prefix] = folder / f"{prefix}{n}.h"
            heads[n, prefix].write_text(p._entry_files(e, prefix)[1])
    (folder / "units.c").write_text(on._source([u for u in plan.units.values()]))
    checks = {f: ["clang", *on.CFLAGS, "-fsyntax-only", f"-I{folder}", folder / f] for f in ("fast_runtime.c", "units.c")}
    for n, f in (("probe", HERE / "probe.c"), ("pair", PAIR)):
        checks[f.name] = ["clang", *WARN, "-fsyntax-only", *(f'-D{p.upper()}H="{heads[n, p]}"' for p in ("base_", "fast_")), f]
    checks["probe_tls.c"] = ["x86_64-w64-mingw32-gcc", *WARN, "-Wno-unused-parameter", "-mavx2", "-fno-builtin", "-fsyntax-only", HERE / "probe_tls.c"]
    for f, args in checks.items():
        r = subprocess.run([str(x) for x in args], capture_output=True, text=True)
        expect(f"{f} compiles (checked only)", r.returncode == 0, r.stderr)


# ---------------------------------------------------------------- single accesses, with TLS

def points(prog):
    """Guest addresses where a check could go wrong: both ends of every section, readable part, page and TLS object."""
    img, mv, tls, out = prog.image, prog.cb.mv, prog.tls_info, set()
    for s in img.sections:
        out |= {s.rva, s.rva + s.vsize, s.rva + s.raw_size} | set(range(s.rva, s.rva + s.vsize, 4096))
        parts = img.immutable_regions(s) if s.is_immutable else mv._carve_reloc_holes(img, mv.mutable_regions(img, s)) if mv.is_mutable_data_section(s) else ()
        out |= {x for part in parts for x in part}
    tr = v3.rv2._tr
    window = [tr.TLS_WINDOW_BASE, tr.TEB_BASE, tr.TEB_BASE + 0x30, tr.TEB_BASE + 0x58, tr.TLS_BLOCK_BASE, tr.TLS_BLOCK_BASE + tls.raw_size,
              tr.TLS_BLOCK_BASE + tls.total_size, tr.TLS_WINDOW_BASE + tr.TLS_WINDOW_SIZE]
    return [f"{x:x}" for x in [tls.index_va, *window, *sorted(img.image_base + x for x in out)]]


def index_page(prog):
    """(offset of the TLS index in its page, whether x64f_part() keeps the part that holds it): else the probe could not test its guard."""
    img, mv, index = prog.image, prog.cb.mv, prog.tls_info.index_va - prog.image.image_base
    page, found = index & ~4095, []
    for s in filter(mv.is_mutable_data_section, img.sections):
        regions = mv.mutable_regions(img, s)
        for a, b in regions if prog.dynamic_calls else mv._carve_reloc_holes(img, regions):
            for at in range(a, b, 4096):                        # the pages of a slice are counted from its start
                lo, hi = max(at, page), min(at + 4096, b, page + 4096)
                if lo < hi:
                    found.append((hi - lo, lo <= index < hi))
    return index - page, [holds for n, holds in found if n == max(found)[0]] == [True]


def side(image, inline, name, api, flags=(), **options):
    """The objects of one translation; its exports start with base_ or fast_, its TLS functions too, as both go into one program."""
    prefix = "fast_" if inline else "base_"
    prog = vf.Program(B / f"{image}.exe", fast=inline, **{"heap_size": MB, **options})
    plan = prog.plan(api)
    if not plan.complete:
        raise RuntimeError(f"{name}: {plan.refused}")
    objects = prog.compile_each(plan.units.values(), B / name / f"{prefix}units", jobs=1, flags=flags)
    objects += prog.support(B / name / f"{prefix}support", api, prefix=prefix, flags=[*flags, *(f"-D{n}={prefix}{n}" for n in TLS)])
    return prog, objects


def join(name, harness, base, fast, flags=(), folder=None):
    heads = {p: B / (folder or name if p == "base_" else name) / f"{p}support" / "entries.h" for p in ("base_", "fast_")}
    subprocess.run(["clang", "-O2", *WARN, *flags, f'-DBASE_H="{heads["base_"]}"', f'-DFAST_H="{heads["fast_"]}"', str(harness), *map(str, [*base, *fast]), "-lm",
                    "-o", str(B / name / "app")], check=True)
    return B / name / "app"


def run_probe(app, prog, rounds):
    return subprocess.run([str(app), str(B / "probe.exe"), str(rounds), *points(prog)], capture_output=True, text=True)


def probe():
    for dynamic, flags in ((True, ()), (False, ()), (False, SAN)):  # without dynamic calls the relocated pointers are holes in the data sections
        name = f"probe_{'dynamic' if dynamic else 'strict'}{'_san' if flags else ''}"
        prog, base = side("probe", False, name, PROBE, flags, dynamic_calls=dynamic)
        info = prog.tls_info
        expect(f"{name}: a TLS callback and an index that is not zero in the file", info and len(info.callbacks) == 1 and info.index_raw_nonzero and info.total_size == 133, info)
        at, direct = index_page(prog)
        expect(f"{name}: the page of the index is read directly, and the index is not at its start", direct and at > 32, (at, direct))
        fast = side("probe", True, name, PROBE, flags, dynamic_calls=dynamic)[1]
        r = run_probe(join(name, HERE / "probe.c", base, fast, flags), prog, 20000 if flags else 60000)
        print(f"  {name}: {r.stdout.strip()}{r.stderr[-800:]}")
        expect(name, r.returncode == 0 and "Sanitizer" not in r.stderr and "runtime error" not in r.stderr, r)
        text = subprocess.run(["otool", "-tV", str(B / name / "fast_support" / "runtime.o")], capture_output=True, text=True, check=True).stdout
        slow = [part.split("\n_", 1)[0] for part in text.split("_slow:")[1:]]
        lost = re.compile(r"\bst[pr]\b.*\b(x30|lr)\b.*\[sp, #-0x[0-9a-f]+\]$", re.M)          # see _DECLARATIONS in v3_fast.py
        expect(f"{name}: the slow functions keep their return address inside their frame", len(slow) == 2 and not any(lost.search(t) for t in slow), slow)


WEAK = (
    ("one byte too many in a block", "_UNIT", "last % 16 < usable", "last % 16 <= usable"),
    ("the granule before is not looked at", "_UNIT", " && (h / 16 == last / 16 || shadow[h / 16] == 16)", ""),
    ("free blocks are usable", "_UNIT", "usable <= 16 && ", ""),
    ("one byte too many in a section", "_UNIT", "o + n <= (writing", "o + n <= 1 + (writing"),
    ("the first byte of a part is not checked", "_UNIT", "o >= p->lo && ", ""),
    ("writing where only reading is allowed", "_UNIT", "(writing ? p->write : p->read)", "(writing ? p->read : p->read)"),
    ("the stack end", "_UNIT", "s <= X64_STACK_SIZE - n", "s <= X64_STACK_SIZE - 1"),
    ("the file's _tls_index is visible", "_RUNTIME", "if (!writable && k_tls_index_masked && ", "if (0 && "),
    ("the direct part ends after _tls_index", "_RUNTIME", "k_tls_index_va - va : 0;", "k_tls_index_va + 4 - va : 0;"),
    ("outdated page", "_RUNTIME_PATCHES", "if (inst->view) x64f_part(", "if (0) x64f_part("),
)


def weak():
    """The probe finds mistakes: each of these weakens one check."""
    prog, base = side("probe", False, "weak", PROBE)
    expect("weak: the page of the index is read directly", index_page(prog)[1])
    for n, (what, where, old, new) in enumerate(WEAK):
        saved = getattr(vf, where)
        if not expect(f"exists: {what}", str(saved).count(old) == 1):
            continue
        setattr(vf, where, saved.replace(old, new) if isinstance(saved, str) else tuple((a, b.replace(old, new)) for a, b in saved))
        try:
            fast = side("probe", True, f"weak{n}", PROBE)[1]
        finally:
            setattr(vf, where, saved)
        r = run_probe(join(f"weak{n}", HERE / "probe.c", base, fast, folder="weak"), prog, 20000)
        expect(f"noticed: {what}", r.returncode != 0 and ("FAIL" in r.stderr or r.returncode < 0), r)
        if "_tls_index" in what:                                # by its value, not by chance
            expect(f"noticed by name: {what}", "FAIL _tls_index is 0" in r.stderr and "FAIL the TLS callback has seen 0 in _tls_index" in r.stderr, r)


# ---------------------------------------------------------------- the frame loop

def timing(runs=5, frames=2000):
    """CPU time of the same frames in one process, in changing order: arm64 build, registry-v3, inline checks. All output is compared."""
    api = metal_modules(load=False)[0]._parse_api()
    native = B / "native.o"
    subprocess.run(["clang++", "-std=c++17", "-ffreestanding", "-fno-builtin", "-fno-exceptions", "-fno-rtti", "-ffp-contract=off", "-O2", *WARN, "-c", str(FRAME / "fixture.cpp"),
                    "-o", str(native)], check=True)
    apps, rows = {}, {b: [] for b in FRAMES}
    for b in FRAMES:
        base, fast = (side(b, inline, f"pair_{b}", api, dynamic_calls=True)[1] for inline in (False, True))
        apps[b] = join(f"pair_{b}", PAIR, [native, *base], fast)
    for _ in range(runs):                                   # the builds take turns, so a slow moment does not hit one alone
        for b in FRAMES:
            r = subprocess.run([str(apps[b]), str(B / f"{b}.exe"), str(frames)], capture_output=True, text=True)
            if expect(f"{b}: same state and draw data in {frames} frames", r.returncode == 0, r):
                rows[b].append(json.loads(r.stdout))
    print(f"  CPU time per frame in us: median of {runs} runs of {frames} frames (smallest to largest run)")
    for b, got in rows.items():
        def show(s):
            v = [x[s]["p50"] for x in got]
            return f"{statistics.median(v):.1f} ({min(v):.1f} to {max(v):.1f})"
        if expect(f"{b}: every run finished", len(got) == runs):
            gain = [x["paired"] for x in got]
            print(f"    {b:8} arm64 {show('native')}, registry-v3 {show('base')}, inline {show('fast')}, faster by {statistics.median(gain):.2f} ({min(gain):.2f} to {max(gain):.2f})")
            expect(f"{b}: faster in every run", min(gain) > 1.5, gain)


def metal_modules(load=True):
    """The checks of ../v3-metal and the shader pipeline, only read."""
    saved = list(sys.path)
    sys.path[:0] = [str(ROOT / "v3-metal"), str(ROOT / "shader-bridge")]
    try:
        import v3_metal
        if load:
            import hlsl_pipeline
        return v3_metal, hlsl_pipeline if load else None
    finally:
        sys.path[:] = saved


def metal(frames=240, time_frames=2000):
    """../v3-metal with inline checks: the unchanged host compares state, draw data and offscreen pixels with the arm64 build."""
    global passed, failed
    vm, hlsl = metal_modules()
    vm.passed = vm.failed = 0
    api, pixels = vm._parse_api(), {}
    hlsl.build_all([(FRAME / "shaders.hlsl", st, n, n) for st, n in vm.SHADER_SPECS], B, B / "shaders.json")

    def module(inline):
        return types.SimpleNamespace(PEImage=vf.PEImage, Program=lambda source, **kw: vf.Program(source, fast=inline, **kw))
    for b, tag, flags, inline in (("gcc_O2", "_base", [], False), ("gcc_O2", "", [], True), ("clang_O2", "", [], True), ("vector", "", [], True), ("gcc_O2", "_san", SAN, True)):
        name = b + tag
        if expect(f"{name}: builds", vm._build_host(module(inline), B, b, tag, flags, api)):
            m = json.loads((B / f"{name}.json").read_text())
            expect(f"{name}: manifest", ("v3_fast" in m) == inline)
            vm._native_only(B, name)
            r = vm._run_host(B, name, b, "verify", frames)
            print(r.stdout.rstrip() + r.stderr[-1500:])
            expect(f"{name}: {frames} frames", r.returncode == 0 and "Sanitizer" not in r.stderr, r)
            pixels[name] = r.stdout.partition("pixel hash ")[2][:16]
            vm._damaged(module(inline), B, name, b)
    expect("the same pixels as registry-v3, in every build", len(pixels) == 5 and len(set(pixels.values())) == 1 and "" not in pixels.values(), pixels)
    r = vm._run_host(B, "gcc_O2", "clang_O2", "verify", frames)
    expect("the image of another build is refused", r.returncode == 2 and "mismatch" in r.stdout, r)
    for name in ("gcc_O2_base", "gcc_O2"):                      # after all compilers have finished
        r = vm._run_host(B, name, "gcc_O2", "time", time_frames)
        print(r.stdout.rstrip() + r.stderr[-1500:])
        expect(f"{name}: time", r.returncode == 0, r)
    passed, failed = passed + vm.passed, failed + vm.failed


ORDER = [static, probe, weak, timing, metal]
if __name__ == "__main__":
    wanted = sys.argv[1:] or [f.__name__ for f in ORDER]
    if set(wanted) - {f.__name__ for f in ORDER}:
        sys.exit(f"parts: {' '.join(f.__name__ for f in ORDER)}")
    for part in ORDER:
        if part.__name__ in wanted:
            ok, bad, start = passed, failed, time.time()
            print(f"== {part.__name__}", flush=True)
            try:
                part()
            except Exception as exc:                            # a build that fails is a failed check, not a missing one
                import traceback
                expect(f"{part.__name__} ran to the end", False, f"{type(exc).__name__}: {str(exc)[:500]}\n{traceback.format_exc()[-900:]}")
            print(f"  {passed - ok} passed, {failed - bad} failed, {time.time() - start:.0f} s", flush=True)
    print(f"SUMMARY: {passed} passed, {failed} failed, parts: {' '.join(wanted)}")
    sys.exit(failed != 0)
