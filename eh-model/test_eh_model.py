"""Tests of eh_model.py, one after another. usage (from run.sh): test_eh_model.py [PART...]"""
import json
import pathlib
import random
import re
import struct
import sys
import time

import testlib as t
from testlib import B, HERE, eh, expect, must, note, run

ROUNDS = 20000


def build(prog, plan, tag, entries, flags=(), ref="ref"):
    objects = prog.compile_each(plan.units.values(), B / f"obj_{tag}", flags=flags)
    app = B / f"app_{tag}"
    table = "-DFUNCTIONS(X)=" + " ".join(f"X({n})" for n in entries)
    return app, prog.link(objects, app, entries=entries, c_files=[HERE / "harness_eh.c", B / f"{ref}.o", "-lc++"], prefix="eh_", flags=[table, *flags])


def reference(tag="ref", *flags):
    if not (B / f"{tag}.o").exists():
        must("clang++", "-std=c++17", *t.REF, "-Wno-exceptions", "-fno-builtin", "-ffp-contract=off", *flags, "-c", HERE / "ref_eh.cpp", "-o", B / f"{tag}.o")


def codes(plan):
    return {i.code for issues in plan.refused.values() for i in issues}


# ---------------------------------------------------------------- static

def part_metadata():
    """The tables read from the DLL against those that the compiler wrote into its assembly file."""
    for o in t.CONFIGS:
        at, text = t.symbols(o), (B / f"fixture_{o}.s").read_text().replace('"', "")
        img = eh.PEImage(t.dll(o))
        index, functions, states = eh.EhIndex(img), 0, 0
        for name, body in re.findall(r"^\$cppxdata\$(\S+):\n((?:[ \t]+\.long[^\n]*\n)+)", text, re.M):
            words = re.findall(r"\.long\s+(\S+)", body)
            rf = img.runtime_function(at[name])
            try:
                got = index.function(rf)
            except eh.Unsupported as exc:
                expect(f"{o} {name}: only try blocks are refused", words[3] != "0" and "try blocks" in str(exc), exc)
                continue
            umap = re.search(rf"^\$stateUnwindMap\${re.escape(name)}:\n((?:[ \t]+\.long[^\n]*\n)+)", text, re.M).group(1)
            want = re.findall(r"\.long\s+(-?\d+)[^\n]*\n\s+\.long\s+(\S+?)(?:@IMGREL)?\s", umap)
            expect(f"{o} {name}: unwind map", [(int(a), at[b] if b != "0" else 0) for a, b in want] == list(got.unwind) and len(want) == int(words[1]), (want, got))
            ipmap = re.search(rf"^\$ip2state\${re.escape(name)}:\n((?:[ \t]+\.long[^\n]*\n)+)", text, re.M).group(1)
            want = [int(s) for s in re.findall(r"\.long\s+[^\n]*IMGREL[^\n]*\n\s+\.long\s+(-?\d+)", ipmap)]
            expect(f"{o} {name}: address map", want == [s for _, s in got.ips] and got.ips[0][0] == rf.begin, (want, got.ips))
            functions, states = functions + 1, states + len(got.unwind)
        expect(f"{o}: enough functions", functions >= 15, functions)
        rep = eh.report(img)
        expect(f"{o}: report", sum(f["supported"] for f in rep["functions"]) == functions and rep["functions_without_handler"] > 20, rep["functions"][:1])
        note(f"{o}: tables of {functions} functions with {states} states match the compiler's")
    r = run(sys.executable, HERE / "eh_model.py", t.dll("O2"))
    expect("command line", r.returncode == 0 and json.loads(r.stdout)["functions"], r.stderr)


def part_refused():
    for o in t.CONFIGS:
        prog = eh.Program(t.dll(o), eh_model=True)
        plan = prog.plan([*t.GOOD, t.QUIET, *t.ENDS])
        expect(f"{o}: accepted", plan.complete, plan.refused)
        for n, code in {"eh_bad_try": eh.EH_ISSUE, "eh_bad_calls_try": eh.EH_ISSUE, "eh_bad_seh": eh.EH_ISSUE, "eh_bad_alloca": "dynamic_stack"}.items():
            p = prog.plan([n])
            expect(f"{o} {n}: refused", codes(p) == {code}, p.refused)
        text = plan.units[prog._entries(["eh_none"])["eh_none"]].c_source
        expect(f"{o}: a function without calls is unchanged", "EH_" not in text and "eh_" not in text)
        funclets = {a for u in plan.units if u in prog._an.eh_functions for a in prog._an.eh_functions[u].funclets}
        expect(f"{o}: all cleanups are planned", funclets and funclets <= plan.units.keys(), funclets - plan.units.keys())
    d = t.dll("O2")
    for name, bad in {"waiver": {"allow_eh_no_unwind": True}, "traps off": {"trap_insns": False}, "unoptimized": {"optimize": False}, "no TLS": {"enable_tls": False},
                      "rules": {"rules": {}}, "analyzer": {"analyzer_class": eh.v3.Analyzer}, "deferred": {"allow_callbacks_deferred": True}, "hints": {"noop_hints": True}}.items():
        try:
            eh.Program(d, eh_model=True, **bad)
            expect(f"option {name}", False, "accepted")
        except ValueError as exc:
            expect(f"option {name}", "cannot be combined" in str(exc), exc)
    try:
        eh.Program(d, eh_model=1)
        expect("eh_model=1", False)
    except TypeError:
        expect("eh_model=1", True)


def part_default():
    """Without the option nothing differs from registry-v3, also after programs with it."""
    before = set(eh.v3.im.SUPPORTED)
    eh.Program(t.dll("O2"), eh_model=True).plan(t.GOOD)
    expect("import table is put back", set(eh.v3.im.SUPPORTED) == before)
    original = eh._private_v3()
    for kw in ({}, {"trap_insns": True, "allow_eh_no_unwind": True}, {"dynamic_calls": True}):
        a, b = original.Program(t.dll("O2"), **kw), eh.Program(t.dll("O2"), **kw)
        pa, pb = a.plan([*t.GOOD, t.QUIET]), b.plan([*t.GOOD, t.QUIET])
        expect(f"{kw}: header, runtime and tag", (a.tag, a.header, a.runtime_source()) == (b.tag, b.header, b.runtime_source()))
        expect(f"{kw}: units", {r: u.c_source for r, u in pa.units.items()} == {r: u.c_source for r, u in pb.units.items()})
        expect(f"{kw}: refusals", {r: [tuple(i) if isinstance(i, tuple) else str(i) for i in v] for r, v in pa.refused.items()}
               == {r: [tuple(i) if isinstance(i, tuple) else str(i) for i in v] for r, v in pb.refused.items()})
    strict = eh.Program(t.dll("O2")).plan(["eh_scopes"])
    expect("strict registry-v3 refuses the fixture", codes(strict) >= {"exception_handler"}, codes(strict))
    prog = eh.Program(t.dll("O2"), eh_model=True)
    expect("own tag", prog.tag != b.tag and prog.tag != eh.Program(t.dll("O2"), trap_insns=True).tag)
    foreign = original.Program(t.dll("O2"), trap_insns=True)
    o = foreign.compile(foreign.plan(["eh_none"]).units.values(), B / "foreign.o")
    problems = prog.requirements([o], ["eh_none"]).problems
    expect("objects do not mix", any("another image" in p for p in problems), problems)


def part_damaged():
    """Every field of the tables, damaged one by one, and random damage."""
    data, at = bytes(t.dll("O2").read_bytes()), t.symbols("O2")
    img = eh.PEImage(t.dll("O2"))
    fn = at["eh_scopes"]
    rf, other = img.runtime_function(fn), at["eh_loop"]

    def offset(rva):
        s = img.section_at(rva)
        return data.index(img.read(s.rva, 512), 0x200) + rva - s.rva

    info, umap, ips = at["$cppxdata$eh_scopes"], at["$stateUnwindMap$eh_scopes"], at["$ip2state$eh_scopes"]
    count = img.read(rf.unwind, 4)[2]
    handler = rf.unwind + 4 + 2 * (count + 1 & ~1)
    first = struct.unpack("<i", img.read(umap + 4, 4))[0]
    ip = lambda n: struct.unpack("<i", img.read(ips + 8 * n, 4))[0]  # noqa: E731
    throw = next(s for s, i in eh.v3.im.read_imports(img).items() if i.name == "_CxxThrowException")
    code = img.read(img.section_at(fn).rva, img.section_at(fn).end - img.section_at(fn).rva)
    thunk = next(img.section_at(fn).rva + m.start() for m in re.finditer(rb"\xff\x25", code)
                 if img.section_at(fn).rva + m.start() + 6 + struct.unpack_from("<i", code, m.start() + 2)[0] == throw)
    BAD, NO = {"bad_unwind"}, {eh.EH_ISSUE}
    cases = {
        "kind of data": (info, 0x19930521, NO), "no states": (info + 4, 0, BAD), "many states": (info + 4, 1 << 20, BAD), "negative states": (info + 4, -1, BAD),
        "no unwind map": (info + 8, 0, BAD), "unwind map in code": (info + 8, fn, BAD), "unaligned unwind map": (info + 8, umap + 2, BAD), "unwind map outside": (info + 8, 0x7FFFFFF0, BAD),
        "try blocks": (info + 12, 1, NO), "try map": (info + 16, umap, NO), "no address map": (info + 20, 0, BAD), "address map outside": (info + 24, -4, BAD),
        "help slot": (info + 28, 1 << 16, BAD), "exception specification": (info + 32, umap, NO), "asynchronous": (info + 36, 0, NO), "noexcept flag": (info + 36, 5, NO),
        "state leads to itself": (umap + 8, 1, BAD), "state leads forward": (umap, 3, BAD), "state below -1": (umap, -2, BAD),
        "cleanup inside a function": (umap + 4, first + 4, BAD), "cleanup in data": (umap + 4, info, BAD), "cleanup is its owner": (umap + 4, fn, BAD),
        "cleanup with a handler": (umap + 4, other, NO), "cleanup outside": (umap + 4, -8, BAD),
        "addresses out of order": (ips + 8, ip(3), BAD), "address outside": (ips, other, BAD), "state of an address": (ips + 12, 99, BAD), "state -2 of an address": (ips + 12, -2, BAD),
        "no function data": (handler + 4, 0, BAD), "function data in writable memory": (handler + 4, at["??_7type_info@@6B@"], BAD), "other handler": (handler, thunk, NO), "handler in data": (handler, info, BAD),
    }
    file = B / "damaged.dll"
    for name, (rva, value, want) in cases.items():
        d = bytearray(data)
        struct.pack_into("<I", d, offset(rva), value & 0xFFFFFFFF)
        file.write_bytes(d)
        plan = eh.Program(file, eh_model=True).plan(["eh_scopes"])
        expect(f"damaged: {name}", fn in plan.refused and {i.code for i in plan.refused[fn]} == want, plan.refused)
    raw = bytearray(img.read(rf.unwind, 4 + 2 * count))             # unwind codes that do not fit the code
    alloc = next(k for k in range(4, len(raw), 2) if raw[k + 1] & 15 == 2)
    for name, at_, value in (("frame size", alloc + 1, raw[alloc + 1] ^ 0x10), ("frame register offset", 3, raw[3] ^ 0x10), ("frame register", 3, raw[3] ^ 3), ("no frame register", 3, 0)):
        d = bytearray(data)
        d[offset(rf.unwind) + at_] = value
        file.write_bytes(d)
        plan = eh.Program(file, eh_model=True).plan(["eh_scopes"])
        expect(f"damaged: {name}", fn in plan.refused and codes(plan) <= BAD | NO, plan.refused)
    rnd, seen = random.Random(1), {"read": 0, "refused": 0}
    lo, hi = offset(info), offset(ips) + 8 * len(prog_ips(img, rf))
    for n in range(1500):
        d = bytearray(data)
        for _ in range(rnd.randint(1, 3)):
            where = rnd.choice([rnd.randrange(lo, hi), offset(rf.unwind) + rnd.randrange(4 + 2 * count + 8)])
            d[where] = rnd.choice([0, 1, 0xFF, 0x80, rnd.randrange(256), d[where] ^ 1 << rnd.randrange(8)])
        try:
            image = eh.PEImage(bytes(d))
            got = eh.EhIndex(image).function(image.runtime_function(fn))
            order = [got.cleanups(s) for s in range(-1, len(got.unwind))]
            ok = all(len(c) <= len(got.unwind) and [s for s, _ in c] == sorted({s for s, _ in c}, reverse=True) for c in order)
            seen["read"] += 1
        except (eh.BadUnwind, eh.Unsupported, eh.PEError):
            ok = True
            seen["refused"] += 1
        expect(f"random damage {n}", ok)
    expect("random damage reaches both results", min(seen.values()) > 50, seen)
    note(f"{len(cases) + 4} kinds of damage refused; random damage: {seen}")


def prog_ips(img, rf):
    return eh.EhIndex(img).function(rf).ips


# ---------------------------------------------------------------- execution

def check_diff(name, app, dll, entries, rounds=ROUNDS):
    r = run(app, dll, "diff", rounds, " ".join(entries))
    if not expect(name, r.returncode == 0 and not r.stderr, (r.returncode, r.stderr[-700:])):
        return
    rows = {m[0]: tuple(map(int, m[1:])) for m in re.findall(r"^(\w+) calls (\d+) thrown (\d+) cleanups (\d+) most (\d+) types (\d+)$", r.stdout, re.M)}
    expect(f"{name}: all functions ran", rows.keys() == set(entries), rows)
    for n, (calls, thrown, cleanups, most, types) in rows.items():
        if n == t.QUIET:
            expect(f"{name} {n}: nothing thrown", not thrown and not cleanups)
        else:
            expect(f"{name} {n}: both ways out were taken", calls * 0.02 < thrown < calls * 0.98 and cleanups > 0, (calls, thrown, cleanups))
    if "eh_types" in rows:
        expect(f"{name}: four more thrown types besides int", rows["eh_types"][4] == 4, rows["eh_types"])
    if "eh_nest" in rows:
        expect(f"{name}: cleanups in several frames", rows["eh_nest"][3] >= 5, rows["eh_nest"])
    expect(f"{name}: enough cleanups", sum(v[2] for v in rows.values()) > rounds, rows)
    note(f"{name}: {sum(v[0] for v in rows.values())} calls equal, {sum(v[1] for v in rows.values())} left by an exception, "
         f"{sum(v[2] for v in rows.values())} cleanups run, up to {max(v[3] for v in rows.values())} per throw")


def part_diff():
    reference()
    names = [*t.GOOD, t.QUIET]
    for o in t.CONFIGS:
        prog = eh.Program(t.dll(o), eh_model=True)
        app, m = build(prog, prog.plan(names), o, names)
        expect(f"{o}: manifest", len(m["eh_model"]["functions"]) >= 9 and m["eh_model"]["cleanups_linked"], m["eh_model"])
        check_diff(o, app, t.dll(o), names)


def part_dynamic():
    reference()
    names = [*t.GOOD, t.QUIET, t.DYNAMIC, *t.ENDS]
    prog = eh.Program(t.dll("O2"), eh_model=True, dynamic_calls=True, exclude=t.BAD)
    plan = prog.plan(names)
    expect("dynamic: complete", plan.complete, plan.refused)
    app, m = build(prog, plan, "dynamic", names)
    check_diff("dynamic", app, t.dll("O2"), [t.DYNAMIC, "eh_nest", "eh_members"])

    # where the program ends, or where this model stops: native, guest with a catching host, guest without one
    def ends(name, a, b, c, who):
        r = run(app, t.dll("O2"), "ends", name, a, b, c, who)
        return ("stopped", r.stderr.strip().split("trap: ")[-1]) if r.returncode == -6 else (r.returncode, r.stdout)

    for name, args, why in (
            ("eh_noexcept", (1, 5, 6), "std::terminate called by the guest"), ("eh_dtor_throws", (3, 5, 6), "std::terminate called by the guest"),
            ("eh_dtor_may", (3, 1, 6), "exception thrown during a cleanup (std::terminate)"), ("eh_bad_rethrow", (1, 5, 6), "rethrow: outside the exception model"),
            ("eh_bad_object", (1, 5, 6), "exception object with a destructor: outside the exception model")):
        expect(f"{name}{args}: the native program ends", ends(name, *args, "native")[0] == "stopped")
        expect(f"{name}{args}: stops", ends(name, *args, "guest") == ("stopped", why), ends(name, *args, "guest"))
    for name, args in (("eh_noexcept", (2, 5, 6)), ("eh_dtor_throws", (1, 5, 6)), ("eh_dtor_may", (1, 0, 6)), ("eh_dtor_may", (1, 1, 6)), ("eh_dtor_may", (3, 0, 6)),
                       ("eh_bad_object", (2, 5, 6)), ("eh_bad_rethrow", (2, 5, 6)), ("eh_scopes", (7, 5, 6)), ("eh_scopes", (3, 5, 6))):
        native, guest, plain = (ends(name, *args, who) for who in ("native", "guest", "plain"))
        expect(f"{name}{args}: same end", native[0] == 0 and native == guest, (native, guest))
        if native[1].startswith("caught"):
            expect(f"{name}{args}: without a host that catches", plain == ("stopped", "unhandled guest exception, no cleanup has run"), plain)
        else:
            expect(f"{name}{args}: ordinary entry", plain == native, plain)


def part_sanitize():
    reference()
    names = [*t.GOOD, t.QUIET]
    prog = eh.Program(t.dll("O2"), eh_model=True)
    app, _ = build(prog, prog.plan(names), "san", names, flags=t.SAN)
    check_diff("sanitizers", app, t.dll("O2"), names, 2000)


# ---------------------------------------------------------------- does the comparison notice faults?

WEAK = {
    "cleanups in the wrong order": ('for s, a in todo) + ', 'for s, a in todo[::-1]) + '),
    "innermost cleanup skipped": ("            todo = eh.cleanups(state) if eh else []\n", "            todo = eh.cleanups(state)[1:] if eh else []\n"),
    "outermost cleanup skipped": ("            todo = eh.cleanups(state) if eh else []\n", "            todo = eh.cleanups(state)[:-1] if eh else []\n"),
    "only the innermost runs": ("            state = to\n", "            state = -1\n"),
    "state of the code behind the call": ("bisect.bisect_right([a for a, _ in self.ips], address)", "bisect.bisect_right([a for a, _ in self.ips], address + 1)"),
    "state of the code before the call": ("bisect.bisect_right([a for a, _ in self.ips], address)", "bisect.bisect_right([a for a, _ in self.ips], address) - 1"),
    "frames without cleanups do not pass it on": ("return m.group(0) + \"    if (X64_EH_LEFT(st)) return;\\n\"", "return m.group(0) + (\"    if (X64_EH_LEFT(st)) return;\\n\" if eh else \"\")"),
    "wrong frame": ("ctx->rdx = frame;", "ctx->rdx = frame + 8;"),
    "cleanup above the throw": ("const uint64_t rsp = inst->eh_rsp - 48;", "const uint64_t rsp = frame + 8;"),
    "cleanups run twice": ("    funclet(ctx, mem, rsp, X64_EH_RA);\n", "    funclet(ctx, mem, rsp, X64_EH_RA);\n    memset(ctx, 0xE7, sizeof *ctx);\n    ctx->inst = inst; ctx->mem = mem; ctx->rsp = rsp; ctx->rdx = frame;\n"
                           "    x64_store_n(ctx, rsp, X64_EH_RA, 8);\n    funclet(ctx, mem, rsp, X64_EH_RA);\n"),
    "metadata ignored": ("        eh, text = self._an.eh_functions.get(start), unit.c_source\n", "        eh, text = None, unit.c_source\n"),
}


def part_weak():
    reference()
    names, text = ["eh_scopes", "eh_loop", "eh_nest", "eh_array"], (HERE / "eh_model.py").read_text()
    for n, (what, (old, new)) in enumerate({"no fault": ("", ""), **WEAK}.items()):
        if old:
            expect(f"weak: {what} can be made", text.count(old) == 1, text.count(old))
        mod = type(sys)(f"weak_{n}")
        mod.__file__ = str(HERE / "eh_model.py")
        sys.modules[mod.__name__] = mod
        exec(compile(text.replace(old, new) if old else text, f"weak_{n}", "exec"), mod.__dict__)
        prog = mod.Program(t.dll("O2"), eh_model=True)
        app, _ = build(prog, prog.plan(names), f"weak{n}", names)
        r = run(app, t.dll("O2"), "diff", 2000)
        if old:
            expect(f"weak: {what} is noticed", r.returncode != 0, r.stdout)
            note(f"{what}: {(r.stderr.strip().splitlines() or ['?'])[-1][:150]}")
        else:
            expect("weak: no fault, no complaint", r.returncode == 0, r.stderr)


ORDER = ["metadata", "refused", "default", "damaged", "diff", "dynamic", "sanitize", "weak"]


def main():
    parts = sys.argv[1:] or ORDER
    if set(parts) - set(ORDER):
        sys.exit(f"parts: {' '.join(ORDER)}")
    began = time.time()
    for o in t.CONFIGS:
        t.win64(o)
    for p in ORDER:
        if p in parts:
            print(f"== {p}", flush=True)
            start, before = time.time(), t.passed
            globals()[f"part_{p}"]()
            note(f"{t.passed - before} passed, {time.time() - start:.0f} s")
    left = eh.changed_sources()
    expect("reviewed sources are unchanged", not left, left)
    print(f"SUMMARY: {t.passed} passed, {t.failed} failed, {time.time() - began:.0f} s, parts: {' '.join(parts)}")
    return int(t.failed > 0)


if __name__ == "__main__":
    sys.exit(main())
