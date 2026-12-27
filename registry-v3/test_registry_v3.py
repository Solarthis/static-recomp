#!/usr/bin/env python3
"""Tests of registry_v3.py. ./run.sh runs everything in a temporary folder; by hand: RV3_BUILD=DIR test_registry_v3.py PART…"""
import sys
sys.dont_write_bytecode = True                          # nothing is written into other folders
import json  # noqa: E402
import re  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402

import testlib  # noqa: E402
from testlib import *  # noqa: E402,F403

ALL = dict(trap_insns=True, allow_eh_no_unwind=True)
LATER = [*BAD, *CRYPTO, *HINTS, *DEMO, "v3_fragment_address"]             # exports that a registry would otherwise contain


def fixtures():
    for o in CONFIGS:
        win64(o)
    reference("o2")
    reference("san", *SAN)
    image, s = v3.PEImage(dll("O2")), symbols("O2")
    flags = {f.begin: image.read(f.unwind, 1)[0] >> 3 for f in image.runtime_functions}
    expect("Clang gave the guarded functions handlers", all(flags[s[n]] == 3 for n in (*EH, "v3_object")), {n: flags[s[n]] for n in EH})
    expect("three fragments and the hidden one", sorted(flags.values()).count(4) == 4)
    expect("leaves have no .pdata", all(image.runtime_function(s[n]) is None for n in ("v3_leaf_method", "v3_leaf_cb", "v3_leaf_cb2", "v3_leaf_check", "v3_leaf_tid")))
    expect("one TLS callback", len(v3.get_tls_info(image).callbacks) == 1)


# ---------------------------------------------------------------- the combined program, and one program for each mode

def program(tag, o, names, *, mod=v3, wide=False, san=False, separate=False, rounds=300, maker=None, **opts):
    """Plan, compile, link and compare with the native code. Returns (program, plan, manifest)."""
    prog = (maker or mod.Program)(dll(o), heap_size=HEAP, **opts)
    entries = [*names, *(["v3_dispatch"] if opts.get("dynamic_calls") else [])]
    far = [WIDE, *(["v3_tail_any"] if opts.get("dynamic_calls") else [])] if wide else []
    plan = prog.plan([*entries, *far])
    if not expect(f"{tag}: complete", plan.complete, {hex(r): [(i.code, i.detail) for i in x][:2] for r, x in plan.refused.items()}):
        return None
    units, extra = list(plan.units.values()), SAN if san else []
    objs = prog.compile_each(units, B / f"{tag}.units", flags=extra) if separate else [prog.compile(units, B / f"{tag}.units" / "all.o", flags=extra)]
    kind = "san" if san else "o2"
    m = prog.link(objs, B / tag, entries=entries, **({"wide_entries": far} if wide else {}), prefix="rv3_",
                  c_files=[HERE / "harness_v3.c", B / f"fixture_v3_{kind}.o", B / f"ref_v3_{kind}.o"],
                  flags=[*(SAN if san else REF), "-lc++", *table(names, *(["-DWIDE"] if wide else []), *(["-DDISPATCH"] if opts.get("dynamic_calls") else []))])
    r = run(B / tag, dll(o), "diff", rounds)
    expect(f"{tag}: same as native", r.returncode == 0 and "Sanitizer" not in r.stderr and "runtime error" not in r.stderr, r.stderr)
    note(f"{tag}: {len(objs)} objects, {len(units)} units, {r.stdout.strip()}")
    return prog, plan, m


def full():
    names, s, base = [*STRICT, *TRAP, *EH, *DYNAMIC], symbols("O2"), 0x180000000
    got = program("full_O2", "O2", names, wide=True, separate=True, rounds=1500, dynamic_calls=True, exclude=LATER, **ALL)
    if got:
        prog, plan, m = got
        rep = m["registry_v3"]["report"]
        expect("report: not strict", not rep["strict"] and rep["functions"] == len(plan.units), rep)
        expect("report: traps", rep["trap"]["enabled"] and {f"0x{s[n]:x}" for n in ("v3_assert", "v3_split_all", "v3_leaf_check")} <= set(rep["trap"]["functions"])
               and f"0x{s['v3_strict']:x}" not in rep["trap"]["functions"], rep["trap"])
        expect("report: handlers", rep["nonthrowing_eh"]["model"] == "trap_on_fault_no_unwind" and {f"0x{s[n]:x}" for n in (*EH, "v3_split_all", "v3_object")}
               <= set(rep["nonthrowing_eh"]["functions"]), rep["nonthrowing_eh"])
        expect("report: dynamic", rep["dynamic"]["enabled"] and rep["dynamic"]["calls"] >= 4 and rep["dynamic"]["jumps"] == 1, rep["dynamic"])
        expect("report: split", {f"0x{s[n]:x}" for n in ("v3_split", "v3_split_all")} == set(rep["split_functions"]["functions"]), rep["split_functions"])
        members = {int(x["rva"], 16): x["evidence"] for x in m["registry"]["members"]}
        expect("registry: leaf method by relocation, leaf callback by address", "relocation" in members.get(s["v3_leaf_method"], ()) and "code address" in members.get(s["v3_leaf_cb"], ()), members)
        expect("registry: no fragment, no unused function", not {s["v3_split_1"], s["v3_split_all_1"], s["v3_idle"]} & set(members))
        text = "".join(u.c_source for u in plan.units.values())
        expect("no host pointer is called", not re.search(r"\(\s*\*\s*\w+\s*\)\s*\(|dlsym", text))
        app = B / "full_O2"
        r = run(app, dll("O2"), "early")
        expect("before the TLS callbacks", r.returncode == -6 and "x64tls_attach_process" in r.stderr, r.stderr)
        for tail in ((), ("tail",)):
            r = run(app, dll("O2"), "dispatch", hex(base + s["v3_leaf_cb"]), *tail)
            expect(f"dispatch {tail} to a leaf", r.returncode == 0 and r.stdout == f"returned {(base + s['v3_leaf_cb'] + 4 * 1000 + 0x21) ^ 1000 if tail else (1000 + 4 * 7 + 0x21) ^ 7}\n", (r.stdout, r.stderr))
            for what, address, text in (("null", 0, "null"), ("the middle of a function", base + s["v3_strict"] + 1, "not the start of a known function"),
                                        ("a fragment", base + s["v3_split_1"], ""), ("an unused function", base + s["v3_idle"], "nothing in the file takes"),
                                        ("an excluded function", base + s["v3_bad_first"], "excluded from the registry"), ("the heap", 0x100000000010, "heap memory"),
                                        ("outside", (1 << 64) - 1, "outside this image")):
                r = run(app, dll("O2"), "dispatch", hex(address), *tail)
                expect(f"dispatch {tail} to {what} stops", r.returncode == -6 and "dynamic call to" in r.stderr and text in r.stderr, r.stderr)


def full_more():
    names = [*STRICT, *TRAP, *EH, *DYNAMIC]
    program("full_O0", "O0", names, wide=True, rounds=600, dynamic_calls=True, exclude=LATER, **ALL)
    program("full_O2_san", "O2", names, wide=True, san=True, rounds=120, dynamic_calls=True, exclude=LATER, **ALL)


def modes():
    """Each mode by itself: its own program, its own report, and nothing of the other modes."""
    for tag, names, opts, key, san in (("strict", STRICT, {}, None, False), ("strict_san", STRICT, {}, None, True), ("trap", STRICT + TRAP, {"trap_insns": True}, "trap", False),
                                       ("nonthrowing", STRICT + EH, {"allow_eh_no_unwind": True}, "nonthrowing_eh", False)):
        got = program(tag, "O2", names, san=san, rounds=120 if san else 500, **opts)
        if got:
            rep = got[2]["registry_v3"]["report"]
            expect(f"{tag}: strict={key is None}", rep["strict"] == (key is None), rep)
            for k in ("trap", "nonthrowing_eh"):
                expect(f"{tag}: {k} enabled and used only if asked for", rep[k]["enabled"] == bool(rep[k]["functions"]) == (k == key), rep[k])
            expect(f"{tag}: nothing dynamic", not rep["dynamic"]["enabled"] and "registry" not in got[2] and not rep["noop_hints"]["functions"])
            expect(f"{tag}: TLS callback is in the program", v3.get_tls_info(v3.PEImage(dll("O2"))).callbacks[0] in got[1].units)


# ---------------------------------------------------------------- refusals

def refusals():
    d, s = dll("O2"), symbols("O2")
    dyn = v3.Program(d, dynamic_calls=True, exclude=LATER, **ALL)
    sta = v3.Program(d, **ALL)
    for n, want in BAD.items():
        got = why(dyn.plan([n]))
        expect(f"{n}: {want} with every option", want in got, got)
        expect(f"{n}: refused without dynamic calls", not sta.plan([n]).complete)
    expect("the address of a fragment is a number", v3.Program(d).plan(["v3_fragment_address"]).complete)
    got = why(dyn.plan(["v3_fragment_address", "v3_dispatch"]))
    expect("but refused together with a dynamic call", "chained_unwind" in got, got)
    strict = v3.Program(d)
    for n, want in {"v3_assert": "unsupported", "v3_guarded": "exception_handler", "v3_catch": "exception_handler", "v3_object": "exception_handler", "v3_split_all": "exception_handler",
                    WIDE: "exception_handler", "v3_dispatch": "unproven_call", "v3_tail_any": "indirect_branch"}.items():
        got = why(strict.plan([n]))
        expect(f"strict: {n}: {want}", want in got, got)
        expect(f"check(): {n}", v3.check(d, exports=[n]))
    for opts, n, want in (({"trap_insns": True}, "v3_guarded", "exception_handler"), ({"allow_eh_no_unwind": True}, "v3_assert", "unsupported"),
                          ({"chained_unwind": False}, "v3_split", "bad_target"), ({**ALL, "chained_unwind": False}, "v3_split_all", "bad_target"),
                          (ALL, "v3_object", "unproven_call"), ({"dynamic_calls": True}, "v3_object", "exception_handler")):
        got = why(v3.Program(d, **opts).plan([n]))
        expect(f"{n} with {opts}: refused", bool(got) and (want in got or want == "bad_target"), got)
    expect("bad exports block a registry unless excluded", not v3.Program(d, dynamic_calls=True, **ALL).plan(["v3_object"]).complete)
    hidden = v3.Program(d, dynamic_calls=True, exclude=LATER, chained_unwind=False)
    expect("an unexplained fragment also counts without chained_unwind", "no_dynamic_call" in why(hidden.plan(["v3_bad_hidden"])))

    # a leaf proof depends on the options, in any order and on the same image
    image, leaf = v3.PEImage(d), s["v3_leaf_check"]
    answers = [v3.is_verified_leaf(image, leaf, trap_insns=t) for t in (False, True, False, True)]
    expect("v3_leaf_check is a leaf only with trap_insns", answers == [False, True, False, True], answers)
    for n in ("v3_split_1", "v3_split_all_2", "v3_handler", "v3_strict"):
        expect(f"{n} is not a leaf", not v3.is_verified_leaf(image, s[n], **ALL))
    for bad in ({"trap": True}, {"trap_insns": 1, "Allow": 1}):
        try:
            v3.Program(d, **bad)
            expect(f"unknown option {bad}", False)
        except TypeError:
            expect(f"unknown option {bad}", True)
    expect("defaults", tuple(v3.options()) == (False, False, True, False) and v3.ut.options() == (False, False, True))


def outputs(prog, translate):
    """The four ways to something that could run."""
    return {"runtime_source": prog.runtime_source, "support": lambda: prog.support(B / "never", ["v3_tls"]),
            "link": lambda: prog.link([], B / "never.app", entries=["v3_tls"]), "translate": translate}


def callbacks():
    """TLS callbacks that would not run never give a program."""
    d = dll("O2")
    obj = {}
    for what, opts in (("deferred", {"allow_callbacks_deferred": True}), ("enable_tls=False", {"enable_tls": False}),
                       ("both", {"enable_tls": False, "allow_callbacks_deferred": True})):
        prog = v3.Program(d, **opts)
        plan = prog.plan(["v3_split"])
        callback = v3.get_tls_info(prog.image).callbacks[0]
        expect(f"{what}: analysis works, without the callback", plan.complete and callback not in plan.units, plan.refused)
        for name, f in outputs(prog, lambda: v3.translate(d, exports=["v3_split"], **opts)).items():
            try:
                f()
                expect(f"{what}: {name} is refused", False)
            except v3.LiftError as exc:
                expect(f"{what}: {name} is refused", {i.code for i in exc.issues} == {v3.DEFERRED_ISSUE}, exc.issues)
        obj[what] = prog.compile(list(plan.units.values()), B / "deferred" / f"{len(obj)}.o")
    strict = v3.Program(d)
    for what, o in obj.items():
        expect(f"{what}: its objects do not fit a strict program", "was built for another" in str(strict.requirements([o], ["v3_split"])), strict.requirements([o], ["v3_split"]))
    plan = strict.plan(["v3_split"])
    callback = v3.get_tls_info(strict.image).callbacks[0]
    objs = {r: strict.compile(u, B / "nocb" / f"{r:x}.o") for r, u in plan.units.items()}
    need = strict.requirements([o for r, o in objs.items() if r != callback], ["v3_split"])
    expect("a program without its callback does not link", callback in need.missing, need)
    extra = strict.support(B / "nocb", ["v3_split"])        # and the plain linker agrees
    (B / "nocb" / "main.c").write_text("int main(void) { return 0; }\n")
    r = run("clang", B / "nocb" / "main.c", *(o for r, o in objs.items() if r != callback), *extra, "-o", B / "nocb" / "app")
    expect("nor with the plain linker", r.returncode != 0 and f"fn_{callback:x}" in r.stderr, r.stderr[-300:])


def tags():
    d, seen = dll("O2"), {}
    for t in (0, 1):
        for e in (0, 1):
            for c in (0, 1):
                for h in (0, 1):
                    seen[v3.Program(d, trap_insns=t, allow_eh_no_unwind=e, chained_unwind=c, noop_hints=h).tag] = (t, e, c, h)
    n = len(seen)
    expect("16 sets of options, 16 tags", n == 16, n)
    for opts in ({"dynamic_calls": True}, {"enable_leaves": False}, {"enable_tls": False}, {"allow_callbacks_deferred": True}):
        seen[v3.Program(d, **opts).tag] = opts
    seen[load("registry-v2", "registry_v2").Program(d).tag] = "registry-v2"
    expect("other modes and registry-v2 differ", len(seen) == n + 5, len(seen))
    expect("same options, same tag", v3.Program(d).tag == v3.Program(d, trap_insns=False).tag == v3.instance().Program(d).tag)
    a, b = v3.Program(d), v3.Program(d, trap_insns=True)
    u = a.unit(symbols("O2")["v3_split"])
    o = a.compile(u, B / "mixed.o")
    expect("objects of other options do not link", "was built for another" in str(b.requirements([o], ["v3_split"])))
    side = o.with_suffix(".json")
    side.write_text(json.dumps({k: v for k, v in json.loads(side.read_text()).items() if k != "registry_v3"}))
    expect("objects without a mode report do not link", "not described by registry-v3" in str(a.requirements([o], ["v3_split"])))


def backend():
    """An instance as backend= of a Program that knows nothing of this layer."""
    wi, be = load("win32-imports", "win32_imports"), v3.instance(trap_insns=True)
    got = program("backend", "O2", STRICT + TRAP, maker=lambda d, **kw: wi.Program(d, backend=be, **kw))
    expect("its options are in the tag", got and got[0].tag != wi.Program(dll("O2"), backend=v3.instance()).tag and "trap_insns=1" in got[0].header)
    outcome = []                                        # only Program knows imports, and this TLS callback has some
    for mod in (load("registry-v2", "registry_v2"), v3):
        try:
            outcome.append(mod.translate(dll("O2"), exports=["v3_tls"]))
        except mod.LiftError as exc:
            outcome.append({i.code for i in exc.issues})
    expect("translate() refuses imports, as in registry-v2", outcome[0] == outcome[1] and "indirect_branch" in outcome[0], outcome)


# ---------------------------------------------------------------- ISA layers

DEMO_LAYER = v3.IsaLayer(HERE / "demo_isa.py", "_private_unwind_trap", "DEMO_MNEMONICS")


def isa():
    d = dll("O2")
    for n in (*CRYPTO, *HINTS, *DEMO):
        expect(f"{n}: unsupported without a layer", "unsupported" in why(v3.Program(d, **ALL).plan([n])))
    layers, extra = [DEMO_LAYER], []
    crypto = (ROOT / "crypto-isa" / "crypto_isa.py").is_file()
    if crypto:
        layers, extra = [v3.crypto_isa_layer(), DEMO_LAYER], CRYPTO
    else:
        note("crypto-isa/ is not there: skipped")
    mod = v3.instance(isa=layers)
    names = [*STRICT, *TRAP, *EH, *DYNAMIC, *extra, *DEMO]
    got = program("isa", "O2", names, mod=mod, wide=True, dynamic_calls=True, exclude=[n for n in LATER if n not in names], **ALL)
    if got:
        rep = got[2]["registry_v3"]["report"]
        expect("report: instructions of each layer", rep["isa_layers"] == ({"crypto_isa": 3, "demo_isa": 2} if crypto else {"demo_isa": 2}), rep["isa_layers"])
        expect("report: no hint", not rep["noop_hints"]["enabled"] and not rep["noop_hints"]["functions"])
    if crypto:
        got = why(mod.Program(d, **ALL).plan(HINTS))
        expect("cache hints are off by default", got == {"unsupported"}, got)
        got = program("hints", "O2", [*CRYPTO, *HINTS], mod=mod, noop_hints=True)
        if got:
            rep = got[2]["registry_v3"]["report"]
            expect("report: hints apart from the real instructions", rep["noop_hints"]["instructions"] == 2 and rep["isa_layers"]["crypto_isa"] == 6 and not rep["strict"], rep)
        s = mod.Program(d).plan(CRYPTO)
        expect("the layer itself needs no option", s.complete)
    expect("the module without layers is unchanged", not v3.ISA_LAYERS and "crc32" not in v3.pilot.SUPPORTED_MNEMONICS)
    expect("layers are part of the tag", mod.Program(d).tag != v3.Program(d).tag)

    good, n = (HERE / "demo_isa.py").read_text(), 0
    for what, layer, edit in (
            ("wrong declaration", {"mnemonics": {"crc32", "xadd"}}, None), ("nothing declared", {"mnemonics": ()}, None), ("noop it does not add", {"noop": {"clwb"}}, None),
            ("other version", {"versions": ("2.0",)}, None), ("changed source", {"sha256": "0" * 64}, None), ("unknown loader", {"loader": "_nothing"}, None),
            ("adds a jump", {}, ('frozenset({"crc32"})', 'frozenset({"crc32", "int1"})')), ("removes instructions", {}, ("pilot.SUPPORTED_MNEMONICS | DEMO", "DEMO")),
            ("replaces the helpers below", {}, ("linked._RUNTIME_TAIL += _RUNTIME", "linked._RUNTIME_TAIL = _RUNTIME")),
            ("switches an option on", {}, ("    return DemoAnalyzer", "    ut.set_trap_insns(True)\n    return DemoAnalyzer")),
            ("has its own analyzer", {}, ("class DemoAnalyzer(parent)", "class DemoAnalyzer"))):
        n += 1
        path = B / f"layer{n}.py"
        path.write_text(good.replace(*edit) if edit else good)
        try:
            v3.instance(isa=[DEMO_LAYER._replace(path=path, **layer)])
            expect(f"layer refused: {what}", False)
        except RuntimeError:
            expect(f"layer refused: {what}", edit is None or good.count(edit[0]) == 1)


# ---------------------------------------------------------------- coverage interface

def coverage():
    d, image = dll("O2"), v3.PEImage(dll("O2"))
    index = v3.ut.UnwindIndex(image)
    ranges = [(f.begin, f.end) for f in image.runtime_functions if not index.is_chained(f)]
    got = {m: v3.coverage(d, ranges, mode=m) for m in v3.MODES}
    strict = got["strict"]
    expect("strict mode uses no option", not any(strict["complete_using"][k] for k in ("trap", "nonthrowing_eh", "dynamic", "noop_hints")) and strict["complete_strictly"] == strict["complete"] > 0, strict)
    for m, c in got.items():
        prog = v3.Program(d, **v3.MODES[m])
        want = sum(isinstance(prog._make(*r), v3.md.Unit) for r in ranges)
        expect(f"{m}: functions alone", c["alone"] == want, (c["alone"], want))
        if not prog.dynamic_calls:
            want = sum(prog.plan([a]).complete for a, _ in ranges)
            expect(f"{m}: complete, counted by plan()", c["complete"] == want, (c["complete"], want))
        expect(f"{m}: linkable, and at least as much as strict mode", c["linkable"] and c["complete"] >= strict["complete"] and c["complete_strictly"] == strict["complete"], c)
    expect("each mode adds its own functions", got["trap"]["complete_using"]["trap"] and got["nonthrowing"]["complete_using"]["nonthrowing_eh"] and got["dynamic"]["complete_using"]["dynamic"])
    for opts in ({"allow_callbacks_deferred": True}, {"enable_tls": False}):
        c = v3.coverage(d, ranges, **opts)
        expect(f"{opts}: analysis only", c["analysis_only"] and not c["linkable"], c)
    text = json.dumps(got)
    expect("only counts", not re.search(r"0x|v3_|/", text.replace("kernel", "")), re.findall(r".{20}(?:0x|v3_|/).{20}", text)[:3])
    expect("a wrong range is no function", v3.coverage(d, [(ranges[0][0], ranges[0][1] - 1)])["complete"] == 0)
    note("; ".join(f"{m}: {c['complete']}/{c['ranges']}" for m, c in got.items()))


# ---------------------------------------------------------------- the originals

def edited(folder, file, edits, **preset):
    """A test program of another folder as a module, with the layer under test put in. Its files are only read."""
    path = ROOT / folder / file
    text = path.read_text()
    for old, new in (("HERE = pathlib.Path(__file__).resolve().parent\n", f"HERE = pathlib.Path({str(path.parent)!r})\n"), *edits):
        if text.count(old) != 1:
            raise RuntimeError(f"{folder}/{file} changed near {old!r}")
        text = text.replace(old, new)
    space = types.ModuleType(f"rv3_{path.stem}")
    space.__dict__.update(preset, __file__=str(path))
    exec(compile(text, str(path), "exec"), space.__dict__)
    return space


def take(space):
    testlib.passed += space.passed
    testlib.failed += space.failed


class Layer(types.ModuleType):
    """An instance of registry_v3 under the name and with the default prefix of a layer it contains."""

    def __init__(self, be, below, prefix):
        super().__init__("layer")
        self.__dict__.update(_be=be, _below=below, _prefix=prefix)

    def __getattr__(self, name):
        if name == "instance":
            return lambda **kw: Layer(v3.instance(**kw), self._below, self._prefix)
        got = getattr(self._be, name) if hasattr(self._be, name) else getattr(getattr(self._be, self._below), name)
        if name in ("build", "translate"):
            return lambda *a, **kw: got(*a, **{"prefix": self._prefix, **kw})
        return got


def old_registry():
    """The tests of registry-v2, with the one intended difference."""
    work = B / "rv2"
    work.mkdir()
    must("x86_64-w64-mingw32-gcc", "-shared", "-nostdlib", "-e", "0", "-Wl,--image-base,0x180000000", "-Wl,--no-insert-timestamp", ROOT / "address-values" / "bad_addr.s", "-o", work / "bad_addr.dll")

    def tls_off(prog):
        try:
            prog.runtime_source()
            return False
        except v3.LiftError as exc:
            return {i.code for i in exc.issues} == {v3.DEFERRED_ISSUE}

    space = edited("registry-v2", "test_registry_v2.py", [
        ('BUILD = HERE / "build"\n', f"BUILD = pathlib.Path({str(work)!r})\n"), ("import registry_v2 as rv2  # noqa: E402\n", "rv2 = _layer\n"),
        ('RECOMP / "address-values" / "build" / "bad_addr.dll"', 'BUILD / "bad_addr.dll"'), ("jobs=2", "jobs=1"), ("        print(f\"  PASS {name}\", flush=True)\n", ""),
        ("    rs = notls.runtime_source()\n", ""), ('expect("enable_tls=False emits X64TLS_PRESENT 0", "#define X64TLS_PRESENT 0" in rs)', 'expect("enable_tls=False gives no runtime", _tls_off(notls))')],
        _layer=v3, _tls_off=tls_off)
    space.test_api_and_bad_addr()
    d, rvas = space.build_fixture_v2()
    space.test_full_stack_and_traps(d, rvas)
    space.test_static_refusals_and_modes(d, rvas)
    take(space)


def old_unwind():
    """The assembly tests of unwind-trap: comparison, refusals, damaged unwind data."""
    work = B / "ut"
    layer = Layer(v3, "ut", "ut_")
    lib = edited("unwind-trap", "testlib.py", [('ROOT, B = HERE.parent, HERE / "build"\n', f"ROOT, B = HERE.parent, pathlib.Path({str(work)!r})\n"),
                                               ("import unwind_trap as ut  # noqa: E402\n", "ut = _layer\n")], _layer=layer)
    space = edited_test("unwind-trap", "test_unwind_trap.py", lib)
    space.CONFIGS, build = (), space.reference
    space.reference = lambda tag, *flags: build(tag, *flags) if tag == "o2" else None
    space.fixtures()
    space.asm()
    space.refusals()
    space.corrupt()
    take(lib)


def edited_test(folder, file, lib):
    path = ROOT / folder / file
    text = path.read_text()
    for old, new in (("import testlib  # noqa: E402\nfrom testlib import *  # noqa: E402,F403\n", ""), ('("unwind_trap", "1.0", "1.0", "trap_on', '("registry_v3", "1.0", "1.0", "trap_on')):
        if text.count(old) != 1:
            raise RuntimeError(f"{folder}/{file} changed near {old!r}")
        text = text.replace(old, new)
    space = types.ModuleType("rv3_test")
    space.__dict__.update({k: v for k, v in vars(lib).items() if not k.startswith("__")}, testlib=lib, __file__=str(path))
    exec(compile(text, str(path), "exec"), space.__dict__)
    return space


def old_frames():
    """The assembly tests of frame-stack."""
    work = B / "fs"
    work.mkdir()
    space = edited("frame-stack", "test_frame_stack.py", [
        ('ROOT, B = HERE.parent, HERE / "build"\n', f"ROOT, B = HERE.parent, pathlib.Path({str(work)!r})\n"), ("import frame_stack as fs  # noqa: E402\n", "fs = _layer\n"),
        ('want[n] in got and (len(got) == 1 or n == "no_probe_other")', '("no_unwind" in got if n == "no_probe_other" else got == {want[n]})'),     # no leaf either
        ('BACKEND, ASM = HERE / "frame_stack.py"', "BACKEND, ASM = _backend")], _layer=Layer(v3, "fs", "fs_"), _backend=v3)
    space.fixtures()
    space.asm_run("asm_o2", 1000)
    space.refusals()
    take(space)


def same():
    """Default options against registry-v2: what it accepts is accepted here with the same code; the rest has a reason from the new layers."""
    old = load("registry-v2", "registry_v2")
    target = ["clang", "-target", "x86_64-pc-windows-msvc", "-c"]
    link = ["lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/dynamicbase", "/timestamp:0", "/base:0x180000000"]
    tls = ROOT / "tls-runtime"
    must(*target, "-DZERO_FILL=64", tls / "tls_dir.S", "-o", B / "dir.obj")
    must(*target, tls / "bad_ops.S", "-o", B / "bad_ops.obj")
    must(*link, f"/out:{B / 'bad_ops.dll'}", B / "bad_ops.obj", B / "dir.obj")
    cases = []
    for c in (*range(13), *range(20, 25)):
        must(*target, f"-DCASE={c}", tls / "bad_callbacks.S", "-o", B / "case.obj")
        must(*link, f"/out:{B / f'case_{c}.dll'}", B / "case.obj")
        cases.append(B / f"case_{c}.dll")
    must("x86_64-w64-mingw32-gcc", "-nostdlib", "-Wl,-e,ok_store,--no-insert-timestamp", ROOT / "leaf-entries" / "edge.s", "-o", B / "edge.exe")

    def verdict(mod, image, n):
        try:
            return [(i.code, i.rva, i.detail) for i in mod.check(image, exports=[n])]
        except Exception as exc:                        # a TLS directory that is refused as a whole
            return f"{type(exc).__name__}: {exc}"

    def body(text):
        """The code without the option markers and without the checks of the guest stack, which frame-stack makes stricter."""
        text = v3._MARK.sub("", re.sub(r"/\* unwind-trap [^\n]* \*/\n", "", text))
        room = [int(n) for n in re.findall(r"X64_STACK_SIZE - (\d+)ULL\) x64_trap\(st, \"guest stack exhausted", text)]
        over = text.count("write over the return address")
        text = re.sub(r"\n[^\n]*x64_trap\(st, \"write over the return address\"\);", "", text)
        return re.sub(r"X64_STACK_SIZE - \d+ULL\) x64_trap\(st, \"guest", "guest", text), room, over

    count = {"same code": 0, "stricter stack checks": 0, "same refusal": 0, "still refused": 0, "newly accepted": 0, "newly refused": 0}
    accepted, stricter = set(), set()
    for exe in (dll("O2"), dll("O0"), B / "bad_ops.dll", B / "edge.exe", *cases, B / "rv2" / "fixture_v2.dll", B / "rv2" / "bad_addr.dll", B / "ut" / "asm.exe", B / "fs" / "asm.exe"):
        a, b = old.PEImage(exe), v3.PEImage(exe)
        for n in sorted(a.exports):
            x, y = verdict(old, a, n), verdict(v3, b, n)
            if x == y == []:
                p, q = (body(m.translate(i, exports=[n], prefix="x_", header_name="x.h").c_source) for m, i in ((old, a), (v3, b)))
                expect(f"{exe.name} {n}: same code", p[0] == q[0])
                expect(f"{exe.name} {n}: no stack check is weaker", len(p[1]) == len(q[1]) and all(i <= j for i, j in zip(p[1], q[1])) and p[2] <= q[2])
                count["same code"] += 1
                count["stricter stack checks"] += p[1:] != q[1:]
            elif x == y:
                count["same refusal"] += 1
            elif isinstance(x, str) or isinstance(y, str):
                expect(f"{exe.name} {n}: same outcome", False, (x, y))
            elif not y:
                count["newly accepted"] += 1
                accepted.add(f"{exe.parent.name} {n}")
            elif not x:
                count["newly refused"] += 1
                stricter |= {c for c, _, _ in y}
            else:
                count["still refused"] += 1
    note(str(count))
    expect("many functions compared", count["same code"] >= 30 and count["same refusal"] > 100, count)
    expect("newly accepted: only what the tests of frame-stack and unwind-trap run against native code", all(re.match(r"ut ch_|fs (ok|tr)_", n) for n in accepted), accepted)
    expect("newly refused only for the stack holes that frame-stack closes", stricter <= {"stack_access", "too_many_args"}, stricter)
    for exe in (B / "edge.exe", dll("O2")):             # every address, not only labels
        a, b = old.PEImage(exe), v3.PEImage(exe)
        rvas = [r for s in a.sections if s.is_code for r in range(s.rva, s.rva + s.vsize)]
        x, y = ([r for r in rvas if m.is_verified_leaf(i, r)] for m, i in ((old, a), (v3, b)))
        expect(f"{exe.name}: the same leaves among {len(rvas)} addresses", x == y and len(x) >= 5, (len(x), len(y)))
        with_traps = [r for r in rvas if v3.is_verified_leaf(b, r, trap_insns=True)]
        expect(f"{exe.name}: trap_insns takes no leaf away without reason", exe.name == "edge.exe" or set(with_traps) - set(x) == {symbols("O2")["v3_leaf_check"]}, [hex(r) for r in set(with_traps) ^ set(x)])


# ---------------------------------------------------------------- deliberate faults

FAULTS = {
    "leaf proofs ignore the options": ("bool(pause_enabled()), options or _rv3_options())", "bool(pause_enabled()), v3_none)"),
    "options are not in the tag": ('f"registry_v3:{API_VERSION}:{self.rv3_options}\\n{text}"', '(f"registry_v3:{API_VERSION}\\n" + _MARK.sub("", re.sub("unwind-trap [^\\n]*|X64M_TAG .*", "", text)))'),
    "enable_tls=False may skip callbacks": ("and (deferred or not enable_tls):", "and deferred:"),
    "deferred callbacks may link": ("and (deferred or not enable_tls):", "and not enable_tls:"),
    "registry-v2 decides alone": ("rv2._analyzer_class, rv2._no_deferred_output = Analyzer, _analyzer_class, _no_deferred_output", "rv2._analyzer_class = Analyzer, _analyzer_class"),
    "hidden fragments": ("for rf in fragments(prog.image).get(fn.rva, ()):", "for rf in ():"),
    "analyzers forget their options": ("self.ut_options = ut.Options(*self.rv3_options[:3])", "pass"),
    "hints need no option": ("if insn.mnemonic in noop and not self.rv3_options.noop_hints:", "if False:"),
    "traps are on by default": ("trap_insns: bool = False ", "trap_insns: bool = True "),
    "handlers are on by default": ("allow_eh_no_unwind: bool = False ", "allow_eh_no_unwind: bool = True "),
    "reports lose the traps": ('use["trap_terminators"] = got["trap_terminators"]', "pass"),
}


def broken():
    d, s = dll("O2"), symbols("O2")
    good = (HERE / "registry_v3.py").read_text()

    def problem(m):
        c = m.instance(isa=[m.crypto_isa_layer()]) if (ROOT / "crypto-isa" / "crypto_isa.py").is_file() else None
        if c and c.Program(d).plan(HINTS).complete:
            return "a hint is accepted"
        if m.Program(d).plan(TRAP).complete or m.Program(d).plan(EH).complete:
            return "accepted by default"
        image = m.PEImage(d)
        if [m.is_verified_leaf(image, s["v3_leaf_check"], trap_insns=t) for t in (False, True, False)] != [False, True, False]:
            return "leaf"
        if m.Program(d).tag == m.Program(d, trap_insns=True).tag:
            return "tag"
        a = m.Program(d, trap_insns=True)
        an = a._analyzer()                              # made after the mode has ended
        if an.function(s["v3_assert"]).issues:
            return "options of an analyzer"
        for opts in ({"enable_tls": False}, {"allow_callbacks_deferred": True}):
            for f in (m.Program(d, **opts).runtime_source, lambda: m.translate(d, exports=["v3_split"], **opts)):
                try:
                    f()
                    return f"output with {opts}"
                except m.LiftError:
                    pass
        if m.Program(d, dynamic_calls=True, exclude=LATER, **ALL).plan(["v3_bad_hidden"]).complete:
            return "hidden fragment"
        if not m.features(a.unit(s["v3_assert"]).c_source):
            return "report"
        return None

    def variant(n, text):
        path = B / f"broken{n}.py"
        path.write_text(text)
        return v3._load(f"_rv3_broken{n}", path)

    good = good.replace("HERE = pathlib.Path(__file__).resolve().parent\n", f"HERE = pathlib.Path({str(HERE)!r})\n")
    # instance() loads the file by name: let a variant load itself
    good = good.replace('_load("_registry_v3_instance", HERE / "registry_v3.py",', '_load("_registry_v3_instance", pathlib.Path(__file__),')
    got = problem(variant("_none", good))
    expect("no problem without a fault", got is None, got)
    for n, (what, (old, new)) in enumerate(FAULTS.items()):
        if expect(f"fault exists: {what}", good.count(old) == 1, good.count(old)):
            try:
                got = problem(variant(n, good.replace(old, new.replace("v3_none", "None"))))
            except Exception as exc:
                got = f"{type(exc).__name__}: {exc}"
            expect(f"noticed: {what}", got and "Error:" not in str(got), got)
            note(f"{what}: {str(got)[:100]}")


ORDER = [fixtures, full, full_more, modes, refusals, callbacks, tags, backend, isa, coverage, broken, old_registry, old_unwind, old_frames, same]
if __name__ == "__main__":
    B.mkdir(parents=True, exist_ok=True)
    parts = [f for f in ORDER if f.__name__ in sys.argv[1:]] if sys.argv[1:] else ORDER
    begin = time.time()
    for f in parts:
        ok, bad, start = testlib.passed, testlib.failed, time.time()
        print(f"== {f.__name__}", flush=True)
        try:
            f()
        except Exception as exc:                        # a build that fails is a failed check, not a missing one
            import traceback
            expect(f"{f.__name__} ran to the end", False, f"{type(exc).__name__}: {str(exc)[:500]}\n{traceback.format_exc()[-700:]}")
        print(f"  {testlib.passed - ok} passed, {testlib.failed - bad} failed, {time.time() - start:.0f} s", flush=True)
    print(f"SUMMARY: {testlib.passed} passed, {testlib.failed} failed, {len(parts)} parts, {time.time() - begin:.0f} s")
    raise SystemExit(testlib.failed != 0)
