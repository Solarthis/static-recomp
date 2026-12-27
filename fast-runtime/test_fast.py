"""Tests for fast.py. Run through run.sh, which takes the parts to run: probe, fixtures, frame, timing."""
import concurrent.futures
import json
import pathlib
import re
import statistics
import subprocess
import sys

import common as c
import fast

B, ROOT = c.B, c.ROOT
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:1200]}")


# ---- single accesses
def points(prog):
    """Guest addresses where a check could go wrong: both ends of every section, of every readable part, and every page."""
    img, mv, out = prog.image, prog.cb.mv, set()
    for s in img.sections:
        out |= {s.rva, s.rva + s.vsize, s.rva + s.raw_size} | set(range(s.rva, s.rva + s.vsize, 4096))
        parts = img.immutable_regions(s) if s.is_immutable else mv._carve_reloc_holes(img, mv.mutable_regions(img, s)) if mv.is_mutable_data_section(s) else ()
        out |= {x for part in parts for x in part}
    return [f"{img.image_base + x:x}" for x in sorted(out)]


def probe(name, rounds=60000, **options):
    prog = c.both("probe", name, "probe.c", ["pr_load", "pr_store", "pr_malloc", "pr_free", "pr_realloc"], backend=c.VECTOR, **options)
    return subprocess.run([str(B / name), str(B / "probe.exe"), str(rounds), *points(prog)], capture_output=True, text=True)


def probes():
    for dynamic in (True, False):                          # without dynamic calls the relocated pointers are holes in the data sections
        for flags, tag in (([], ""), (c.SAN, "_san")):
            name = f"probe_{'dynamic' if dynamic else 'strict'}{tag}"
            r = probe(name, flags=flags, dynamic_calls=dynamic)
            print(r.stdout.rstrip() + r.stderr[-800:])
            expect(name, r.returncode == 0 and "Sanitizer" not in r.stderr, r)
            text = subprocess.run(["otool", "-tV", str(B / f"{name}.fast_support" / "runtime.o")], capture_output=True, text=True, check=True).stdout
            slow = [part.split("\n_", 1)[0] for part in text.split("_slow:")[1:]]
            lost = re.compile(r"\bst[pr]\b.*\b(x30|lr)\b.*\[sp, #-0x[0-9a-f]+\]$", re.M)      # see _DECLARATIONS in fast.py
            expect(f"{name}: the slow functions keep their return address inside their frame", len(slow) == 2 and not any(lost.search(t) for t in slow), slow)
    # the probe finds mistakes: each of these weakens one check
    for what, where, old, new in (("one byte too many in a block", "_UNIT", "last % 16 < usable", "last % 16 <= usable"),
                                  ("the granule before is not looked at", "_UNIT", " && (h / 16 == last / 16 || shadow[h / 16] == 16)", ""),
                                  ("free blocks are usable", "_UNIT", "usable <= 16 && ", ""),
                                  ("one byte too many in a section", "_UNIT", "o + n <= (writing", "o + n <= 1 + (writing"),
                                  ("the first byte of a part is not checked", "_UNIT", "o >= p->lo && ", ""),
                                  ("writing where only reading is allowed", "_UNIT", "(writing ? p->write : p->read)", "(writing ? p->read : p->read)"),
                                  ("the stack end", "_UNIT", "s <= X64_STACK_SIZE - n", "s <= X64_STACK_SIZE - 1")):
        text = getattr(fast, where)
        if text.count(old) != 1:
            raise SystemExit(f"the weakened check {what!r} does not fit fast.py any more")
        setattr(fast, where, text.replace(old, new))
        try:
            r = probe("probe_weak", rounds=20000, dynamic_calls=False)
        finally:
            setattr(fast, where, text)
        expect(f"noticed: {what}", r.returncode != 0 and ("FAIL" in r.stderr or r.returncode < 0), r)
    swap = fast.md._swap                                   # a page written for the first time must replace the file's bytes in the view
    fast.md._swap = lambda text, old, new, count=1: swap(text, old, new.replace("if (inst->view) x64f_part(", "if (0) x64f_part("), count)
    try:
        r = probe("probe_weak", rounds=20000, dynamic_calls=False)
    finally:
        fast.md._swap = swap
    expect("noticed: outdated page", r.returncode != 0 and "FAIL" in r.stderr, r)


# ---- the tests of heap/ and registry/, on programs made with inline checks
class Proxy:
    def __init__(self, module, make):
        self._module, self.Program = module, make

    def __getattr__(self, name):
        return getattr(self._module, name)


def borrowed(folder, test, alias, module, make):
    """The functions of another test file, without running it, working in our build folder."""
    path = ROOT / folder / test
    text, marker = path.read_text(), "\nwith concurrent.futures.ThreadPoolExecutor(2) as pool:           # each job"
    if text.count(marker) != 1:
        raise SystemExit(f"{path} has changed")
    ns = {"__file__": str(path), "__name__": f"borrowed_{folder}"}
    exec(compile(text[:text.index(marker)], str(path), "exec"), ns)
    ns.update({"B": B / folder, alias: Proxy(module, make)})
    return ns


def fixtures():
    global passed, failed
    heap = borrowed("heap", "test_heap.py", "hp", fast.rg.hp, lambda s, **o: fast.Program(s, **o))
    reg = borrowed("registry", "test_registry.py", "rg", fast.rg, lambda s, **o: fast.Program(s, **o))
    jobs = [(heap, x) for x in heap["BUILDS"]] + [(reg, x) for x in reg["BUILDS"]]
    with concurrent.futures.ThreadPoolExecutor(2) as pool:      # each job uses one compiler or test program at a time
        for job in [pool.submit(ns["build_and_run"], *x) for ns, x in jobs]:
            job.result()
    for ns in (heap, reg):
        ns["run_time"]()                                        # the misuse cases, which must stop with the same messages
        print(f"  tests of {ns['HERE'].name}/: {ns['passed']}/{ns['passed'] + ns['failed']} passed")
        passed, failed = passed + ns["passed"], failed + ns["failed"]


# ---- the frame loop with Metal
def frame():
    global passed, failed
    sys.path.insert(0, str(c.FRAME))
    import frame as fr
    fr.B, fr.rg = B / "frame", fast
    fr.BUILDS = (*fr.BUILDS, ("gcc_O2", "_calls", {"fast": False}, []))      # the pixels must also equal those of the old way
    if fr.main():
        failed += 1
    passed, failed = passed + fr.passed, failed + fr.failed


# ---- timing: alone, after everything is built
def timing(runs=7, frames=3000):
    for b in c.OPTIONS:
        c.pair(b)
    rows = {b: [] for b in c.OPTIONS}
    for _ in range(runs):                                       # the builds take turns, so a slow moment does not hit one alone
        for b in c.OPTIONS:
            r = subprocess.run([str(B / f"{b}_pair"), str(B / f"{b}.exe"), str(frames)], capture_output=True, text=True)
            expect(f"{b}: same state and draw data in {frames} frames", r.returncode == 0, r)
            if r.returncode == 0:
                rows[b].append(json.loads(r.stdout))
    print(f"  CPU time per frame in us, median of {runs} runs with {frames} frames each (smallest to largest run)")
    for b, got in rows.items():
        def show(side, q):
            v = [x[side][q] for x in got]
            return f"{statistics.median(v):.1f} ({min(v):.1f} to {max(v):.1f})"
        for side, label in (("native", "arm64 build"), ("base", "calls"), ("fast", "inline checks")):
            print(f"    {b:8} {label:13}  median {show(side, 'p50'):24} 95% {show(side, 'p95'):26} 99% {show(side, 'p99')}")
        gain = [x["paired"] for x in got]
        rest = [x["fast"]["p50"] / x["native"]["p50"] for x in got]
        print(f"    {b:8} {statistics.median(gain):.2f} times faster than with calls ({min(gain):.2f} to {max(gain):.2f}), still {statistics.median(rest):.1f} times slower than the arm64 build")
        expect(f"{b}: faster in every run", len(got) == runs and min(gain) > 2, gain)
    for args in ([], ["99"], ["4097"], ["-1"], ["1e3"], ["200x"], [""]):
        r = subprocess.run([str(B / "gcc_O2_pair"), "no_such_image", *args], capture_output=True, text=True)
        expect(f"pair: arguments {args}", r.returncode == 64, r)


def options():
    """fast=False is registry.Program to the last byte; the two kinds of objects do not mix."""
    a, b, new = c.program("gcc_O2", False), fast.rg.Program(B / "gcc_O2.exe", dynamic_calls=True, heap_size=1 << 20), c.program("gcc_O2", True)
    expect("without the option nothing changes", a.header == b.header and a.runtime_source() == b.runtime_source() and a.plan(c.API).units == b.plan(c.API).units)
    old, now = a.plan(c.API), new.plan(c.API)
    expect("the same functions with the same generated code", list(old.units) == list(now.units) and all(u.c_source.replace(a.tag, "") == now.units[r].c_source.replace(new.tag, "") for r, u in old.units.items()))
    r = next(iter(now.units))
    objects = [new.compile(u, B / "mixed" / f"fn_{u.rva:x}.o") if u.rva != r else a.compile(old.units[r], B / "mixed" / f"fn_{r:x}.o") for u in list(now.units.values())[:3]]
    expect("mixed objects are refused", any("built for another image" in p for p in new.requirements(objects, ()).problems))


PARTS = {"probe": probes, "fixtures": fixtures, "frame": frame, "timing": timing, "options": options}
for part in sys.argv[1:] or PARTS:
    PARTS[part]()
print(f"  {passed}/{passed + failed} checks passed")
sys.exit(failed != 0)
