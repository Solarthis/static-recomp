#!/usr/bin/env python3
"""Tests for object_calls.py on original fixtures only: ./run.sh, or name parts: fixtures closed compatible edges patched random broken"""
import json
import pathlib
import re
import struct
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fuzz  # noqa: E402
import object_calls as oc  # noqa: E402

BUILD = HERE / "build"
AV = HERE.parent / "address-values" / "address_values.py"
we = oc._load("_test_wide_entry", HERE.parent / "wide-entry" / "wide_entry.py")
cc = oc._load("_test_closed_calls", HERE.parent / "closed-calls" / "closed_calls.py")
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
EXES = ["gcc_O0", "gcc_O1", "gcc_O2", "gcc_plain", "clang_O1", "clang_O2"]
CASES = ["oc_pick", "oc_either", "oc_factory", "oc_loop", "oc_copy", "oc_job", "oc_table", "oc_renew"]
# every other case is accepted; these stay refused, for the reasons in README.md
OPEN = {("gcc_O0", "oc_pick"), ("gcc_O0", "oc_loop"), ("gcc_O0", "oc_copy"), ("gcc_O0", "oc_either"),
        ("clang_O1", "oc_either"), ("clang_O2", "oc_either")}
DYNAMIC = {"unproven_call", "unproven_switch", "indirect_branch"}
passed = failed = 0


def expect(name, ok, detail=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(f"  {'PASS' if ok else 'FAIL'} {name}{'' if ok else ': ' + str(detail)[:600]}", flush=True)


def issues(plan):
    return [i for v in plan.refused.values() for i in v]


def run(*args):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def fixtures():
    for exe in EXES:
        path = BUILD / f"{exe}.exe"
        new, old, closed = oc.program(path), we.Program(path, backend=AV), cc.Program(path)
        names = [n for n in new.image.exports if n.startswith("no_")]
        expect(f"{exe}: all {len(names)} unsound programs refused", len(names) == 15 and not any(new.plan([n]).complete for n in names),
               [n for n in names if new.plan([n]).complete])
        why = {n: {i.code for i in issues(new.plan([n]))} - DYNAMIC for n in names}
        expect(f"{exe}: refused for the call itself", all(not w for n, w in why.items() if n not in ("no_writable", "no_middle")), why)
        accepted = [n for n in CASES if new.plan([n]).complete]
        expect(f"{exe}: accepted {len(accepted)} of {len(CASES)} as documented", set(accepted) == {n for n in CASES if (exe, n) not in OPEN}, accepted)
        gained = [n for n in accepted if not old.plan([n]).complete and not closed.plan_closed([n]).complete]
        expect(f"{exe}: refused by the strict path and by closed-calls, now proven: {', '.join(gained)}", len(gained) >= 4 and "oc_factory" in gained)
        kinds = {p.kind for n in accepted for u in new.plan([n]).units for f in [new._an.function(u)]
                 for p in [*f.pointer_calls.values(), *f.pointer_tails.values()]}
        expect(f"{exe}: only proofs, nothing conditional", "object" in kinds and kinds <= {"object", "table", "constant"}
               and not any(u.conditional for n in accepted for u in new.plan([n]).units.values()), kinds)
        again = oc.program(path)
        expect(f"{exe}: same result in another order", all(
            again.plan([n]).units[r].c_source == u.c_source for n in reversed(accepted) for r, u in new.plan([n]).units.items()))

        entries = accepted + ["oc_log", "oc_reset"]
        have = [f"-DHAVE_{n}" for n in accepted]
        for san in ([], SAN) if exe in ("gcc_O0", "gcc_O2", "clang_O2") else ([],):
            tag = f"{exe}{'_san' if san else ''}"
            ref = BUILD / f"{tag}_ref.o"
            subprocess.run(["clang++", "-arch", "arm64", "-O2", "-std=c++17", "-fno-exceptions", "-fno-rtti", *san, "-c",
                            str(HERE / "fixture.cpp"), "-o", str(ref)], check=True)
            units = new.plan(entries).units
            objects = new.compile_each(units.values(), BUILD / f"{tag}.units", jobs=1, flags=san)
            new.link([*objects], BUILD / tag, entries=entries, prefix="oc_", c_files=[HERE / "harness.c", ref], flags=[*san, *have])
            code, text = run(BUILD / tag, path, *(["short"] if san else []))
            expect(f"{tag}: {len(objects)} separately compiled functions equal native arm64 ({text})", code == 0 and text.startswith("OK"), text)
            kind = run("file", "-b", BUILD / tag)[1]
            expect(f"{tag}: native arm64 program", "arm64" in kind and "x86" not in kind, kind)
        lost = next(o for o in objects if o.name != f"fn_{new.image.exports[accepted[0]]:x}.o")
        try:
            new.link([o for o in objects if o != lost], BUILD / "missing", entries=entries, prefix="oc_")
            expect(f"{exe}: missing method object", False)
        except oc.wide_entry().LinkError as exc:
            expect(f"{exe}: a missing object stops the link", lost.stem[3:] in str(exc), exc)


def closed():
    path = BUILD / "gcc_O2.exe"
    prog = oc.closed_program(path)
    names = ["oc_pick", "oc_factory", "oc_job", "oc_table"]
    plan = prog.plan_closed(names)
    expect("closed-calls accepts the backend", plan.complete, issues(plan))
    expect("closed-calls records the proofs", any(p.kind == "object" for p in plan.proofs), plan.proofs)
    ctx = prog.context(plan)
    objects = [ctx.compile(u, BUILD / "closed.units" / f"fn_{r:x}.o") for r, u in plan.units.items()]
    ref = BUILD / "gcc_O2_ref.o"
    try:
        ctx.link(objects, BUILD / "closed", entries=names + ["oc_log"], prefix="oc_", c_files=[HERE / "harness.c", ref])
        expect("closed-calls: root that is not in the plan", False)
    except oc.closed_calls().LinkError:
        expect("closed-calls: root that is not in the plan is refused", True)
    names += ["oc_log", "oc_reset"]
    plan = prog.plan_closed(names)
    ctx = prog.context(plan)
    objects = [ctx.compile(u, BUILD / "closed.units" / f"fn_{r:x}.o") for r, u in plan.units.items()]
    ctx.link(objects, BUILD / "closed", entries=names, prefix="oc_", c_files=[HERE / "harness.c", ref],
             flags=[f"-DHAVE_{n}" for n in names[:4]])
    code, text = run(BUILD / "closed", path)
    expect(f"closed-calls build equals native arm64 ({text})", code == 0 and text.startswith("OK"), text)
    for n in ("no_caller", "no_join", "no_callee", "no_nested"):
        expect(f"closed-calls: {n} refused", not prog.plan_closed([n]).complete)


def compatible():
    """Fixtures of the layers below: nothing they accept changes, not even one generated line apart from the image tag."""
    for path in [HERE.parent / "dispatch" / "build" / "gcc_O2.exe", HERE.parent / "dispatch" / "build" / "clang_O2.exe",
                 HERE.parent / "closed-calls" / "build" / "gcc_O2.exe", BUILD / "gcc_O2.exe"]:
        if not path.exists():
            print(f"  SKIP {path.parent.parent.name}/{path.name}: not built")
            continue
        new, old = oc.program(path), we.Program(path, backend=AV)
        starts = sorted({f.begin for f in new.image.runtime_functions} | set(new.image.exports.values()))
        same = more = refused = 0
        lost, slow = [], 0.0
        for r in starts:
            t = time.perf_counter()
            a = new._make(r)
            slow = max(slow, time.perf_counter() - t)
            b = old._make(r)
            if isinstance(b, tuple):
                more, refused = more + (not isinstance(a, tuple)), refused + isinstance(a, tuple)
            elif isinstance(a, tuple) or a.c_source.replace(new.tag, old.tag) != b.c_source:
                lost.append(hex(r))
            else:
                same += 1
        expect(f"{path.parent.parent.name}/{path.name}: {same} functions unchanged, {more} more accepted, {refused} refused; "
               f"slowest {slow:.2f} s", not lost and same and slow < 10, lost)


def edges():
    path = BUILD / "edge.exe"
    md = oc._load("_test_modules", HERE.parent / "modules" / "modules.py")
    expect("modules.Program takes the file as backend", md.Program(path, backend=HERE / "object_calls.py").plan(["ok_either"]).complete)
    expect("whole-image API: check()", not oc.check(path, exports=["ok_either"]) and oc.check(path, exports=["no_either"]))
    prog = oc.program(BUILD / "edge.exe")
    for n in sorted(n for n in prog.image.exports if n[:3] in ("ok_", "no_")):
        plan = prog.plan([n])
        good = plan.complete if n.startswith("ok_") else not plan.complete and {i.code for i in issues(plan)} <= DYNAMIC
        expect(f"edge {n}: {'proven' if n.startswith('ok_') else 'refused'}", good, issues(plan))


def patched():
    """The same program with one fact of the file changed."""
    data = (BUILD / "gcc_O2.exe").read_bytes()
    good = oc.program(data)
    img = good.image
    fn = good._an.function(img.exports["oc_factory"])
    slots = sorted({e for p in fn.pointer_calls.values() for e in p.entries})
    expect("proof names the method table slots", len(slots) == 4 and all(oc.ct._is_pointer_slot(img, s) for s in slots), slots)
    sect = img.section_at(slots[0])
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    head = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
    at = next(h for h in range(head, head + 40 * 16, 40) if struct.unpack_from("<I", data, h + 12)[0] == sect.rva)
    raw = slots[0] - sect.rva + struct.unpack_from("<I", data, at + 20)[0]
    value = struct.unpack_from("<Q", data, raw)[0]
    expect("found the slot in the file", value - img.image_base in good._an._entries(), hex(value))

    def refused(name, change):
        d = bytearray(data)
        change(d)
        plan = oc.program(bytes(d)).plan(["oc_factory"])
        expect(f"patched: {name} refused", not plan.complete, "accepted")
    refused("method inside a function", lambda d: struct.pack_into("<Q", d, raw, value + 4))
    refused("null method", lambda d: struct.pack_into("<Q", d, raw, 0))
    refused("method in data", lambda d: struct.pack_into("<Q", d, raw, img.image_base + slots[0]))
    refused("method outside the image", lambda d: struct.pack_into("<Q", d, raw, 0x1234567800))
    refused("writable method table", lambda d: struct.pack_into("<I", d, at + 36, struct.unpack_from("<I", d, at + 36)[0] | 0x80000000))
    page, block = slots[0] & ~0xFFF, None
    for s in img.sections:                                     # the slot's own base relocation
        d = img.read(s.rva, min(s.vsize, 4096)) if s.name.startswith(".reloc") else b""
        o = 0
        while o + 8 <= len(d) and struct.unpack_from("<I", d, o + 4)[0]:
            p, size = struct.unpack_from("<II", d, o)
            for k in range(o + 8, o + size, 2):
                if p == page and struct.unpack_from("<H", d, k)[0] == 0xA000 | slots[0] & 0xFFF:
                    h = next(h for h in range(head, head + 40 * 16, 40) if struct.unpack_from("<I", data, h + 12)[0] == s.rva)
                    block = struct.unpack_from("<I", data, h + 20)[0] + k
            o += size
    expect("found the relocation", block is not None)
    if block is not None:
        refused("number instead of a relocated pointer", lambda d: struct.pack_into("<H", d, block, 0))


def random_programs(broken=False):
    count, name = (150, "fuzz_broken") if broken else (400, "fuzz")
    src, exe = BUILD / f"{name}.s", BUILD / f"{name}.exe"
    src.write_text(fuzz.source(count, 20261227))
    subprocess.run(["x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,f0,--no-insert-timestamp", str(src), "-o", str(exe)], check=True)

    def trial(name, prog):
        names = [f"f{i}" for i in range(count) if prog.plan([f"f{i}"]).complete]
        (BUILD / f"{name}.c").write_text(fuzz.harness(names))
        obj = prog.compile(list(prog.plan(names).units.values()), BUILD / f"{name}.units" / "all.o", flags=["-O1"])
        prog.link([obj], BUILD / name, entries=names, prefix="fz_", c_files=[BUILD / f"{name}.c"])
        return names, *run(BUILD / name, exe)
    if broken:
        return broken_provers(lambda: trial(name, oc.program(exe)))
    prog = oc.program(exe)
    names, code, text = trial(name, prog)
    several = sum(len(p.targets) > 1 for n in names for p in prog._an.function(prog.image.exports[n]).pointer_calls.values())
    codes = {i.code for i in range(count) for i in issues(prog.plan([f"f{i}"]))}
    expect(f"{len(names)} of {count} random programs proven ({several} with several targets), none leaves its proof ({text})",
           code == 0 and text == f"OK {16 * len(names)}" and len(names) > 50 and several > 20, text)
    expect("the others are refused only for the call", codes <= DYNAMIC, codes)


def broken_provers(trial):
    """The random test must notice a prover that forgets one kind of write."""
    real = oc.Interpreter._store

    def forgets(skip):
        def store(self, a, size, v, st):
            keep = dict(st.mem)
            real(self, a, size, v, st)
            if skip(a, size, v):
                st.mem.clear(), st.mem.update(keep)
        return store
    for name, skip in (("one of several slots", lambda a, size, v: a.items is not None and len(a.items) > 1),
                       ("a partial overwrite", lambda a, size, v: size < 8),
                       ("an unknown value", lambda a, size, v: v.items is None)):
        oc.Interpreter._store = forgets(skip)
        try:
            broken = trial()
        finally:
            oc.Interpreter._store = real
        expect(f"a prover that ignores {name} is caught ({broken[2].split(chr(10))[0]})", broken[1] == 9 and broken[2].startswith("TRAP"), broken[1:])


def main():
    parts = {"fixtures": fixtures, "closed": closed, "compatible": compatible, "edges": edges, "patched": patched, "random": random_programs,
             "broken": lambda: random_programs(True)}
    for n in sys.argv[1:] or parts:
        print(n)
        parts[n]()
    print(f"{passed} passed, {failed} failed")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
