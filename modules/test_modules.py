"""Tests for modules.py. Run through run.sh."""
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import modules as md  # noqa: E402

B, DISPATCH = HERE / "build", HERE.parent / "dispatch"
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}")


def run(name, exe, image, rounds, want=0):
    r = subprocess.run([str(exe), str(image), str(rounds)], capture_output=True, text=True)
    print((r.stdout + r.stderr[-300:]).replace(str(B) + "/", "").rstrip())
    expect(f"{name}: native comparison", r.returncode == want, r.returncode)


def digest(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def raw_link(objects, out):
    """The plain linker, without any check of modules.py."""
    out.unlink(missing_ok=True)
    r = subprocess.run(["clang", "-arch", "arm64", *map(str, objects), "-lm", "-o", str(out)], capture_output=True, text=True)
    return r.returncode, r.stderr, out.exists()


def link_error(prog, objects, **kw):
    out = B / "must_not_exist"
    try:
        prog.link(objects, out, **kw)
    except md.LinkError as exc:
        expect("nothing is written on refusal", not list(B.glob("must_not_exist*")))
        return exc
    expect("link must fail", False)


OWN = ["md_mix", "md_even", "md_odd", "md_tree", "md_curve", "md_table", "md_tail", "md_eight", "md_state", "md_reset", "start"]
HARNESS = dict(c_files=[HERE / "harness.c", B / "native.o"], prefix="tr_")
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]


def end_to_end():
    for b in ("gcc_O1", "gcc_O2", "clang_O2"):
        image = B / f"{b}.exe"
        for tag, opt, flags, rounds in (("", True, [], 10000), ("_san", True, SAN, 1000), ("_base", False, [], 2000)):
            prog = md.Program(image, optimize=opt)
            plan = prog.plan(OWN)
            expect(f"{b}: plan is complete", plan.complete and len(plan.units) > len(OWN), plan.refused)
            objects = prog.compile_each(plan.units.values(), B / f"{b}{tag}.units", jobs=2, flags=flags)
            m = prog.link(objects, B / (b + tag), entries=OWN, flags=flags, **HARNESS)
            expect(f"{b}: one object per function", m["objects"] == m["functions"] == len(plan.units) and not m["conditional"])
            run(b + tag, B / (b + tag), image, rounds)
        print(f"  {b}: {len(plan.units)} functions in {len(objects)} objects, "
              f"{sum(len(u.requires) for u in plan.units.values())} link requirements")


def mixed_objects(prog, plan):
    """Objects may hold any number of units, and one can be built again without touching the others."""
    units = list(plan.units.values())
    single = prog.compile_each(units[:3], B / "mixed.units")
    group = prog.compile(units[3:], B / "mixed.units" / "rest.o")
    prog.link([*single, group], B / "mixed", entries=OWN, **HARNESS)
    run("mixed", B / "mixed", B / "gcc_O2.exe", 1000)
    before = digest(group)
    prog.compile_each(units[:1], B / "mixed.units")
    expect("other objects are untouched", digest(group) == before)


def deterministic(prog, plan):
    hashes = []
    for place in ("one", "two/deeper"):
        folder = B / "repeat" / place
        shutil.rmtree(folder, ignore_errors=True)
        p = md.Program(B / "gcc_O2.exe")
        objects = p.compile_each(p.plan(OWN).units.values(), folder, jobs=2)
        p.link(objects, folder / "app", entries=OWN, **HARNESS)
        support = [folder / "app.support" / n for n in ("runtime.o", "entries.o", "entries.h")]
        hashes.append([digest(f) for f in [*objects, *support, folder / "app"]])
    expect("same objects and program in another folder", hashes[0] == hashes[1], [a == b for a, b in zip(*hashes)])


def negative(prog, plan):
    ex = prog.image.exports
    folder = B / "gcc_O2.units"
    objects = [folder / f"fn_{r:x}.o" for r in plan.units]
    support = prog.support(B / "raw.support", OWN, prefix="tr_")
    main = B / "main.o"
    subprocess.run(["clang", "-arch", "arm64", "-x", "c", "-c", "-", "-o", str(main)], input="int main(void) { return 0; }", text=True, check=True)
    code, err, made = raw_link([main, *support, *objects], B / "raw")
    expect("a complete set also links by hand", code == 0 and made, err)

    # every single function is necessary: leave one out
    for r in plan.units:
        rest = [o for o in objects if o.name != f"fn_{r:x}.o"]
        e = prog.requirements(rest, OWN)
        expect(f"0x{r:x} left out is reported", list(e.missing) == [r] and not e.problems, e)
    r = next(r for r in plan.units if r not in ex.values())
    rest = [o for o in objects if o.name != f"fn_{r:x}.o"]
    e = link_error(prog, rest, entries=OWN, **HARNESS)
    expect("LinkError names the function and who needs it", f"0x{r:x}" in str(e) and all(w.endswith(".o") for w in e.missing[r]), e)
    code, err, made = raw_link([main, *support, *rest], B / "raw")
    expect("the linker refuses it too", code != 0 and not made and prog.symbol(r) in err, err)

    # defined twice
    double = prog.compile(plan.units[r], B / "double" / "copy.o")
    e = link_error(prog, [*objects, double], entries=OWN, **HARNESS)
    expect("duplicate is reported", "defined by" in str(e) and not e.missing, e)
    code, err, made = raw_link([main, *support, *objects, double], B / "raw")
    expect("the linker refuses a duplicate", code != 0 and not made and "duplicate symbol" in err, err)

    # an object of another image, and one made with other options
    for name, p in (("other image", md.Program(B / "gcc_O1.exe")), ("other options", md.Program(B / "gcc_O2.exe", optimize=False))):
        u = p.plan(["md_mix"]).units[p.image.exports["md_mix"]]
        alien = p.compile(u, B / "alien" / f"{name.split()[1]}.o")
        without = [o for o in objects if o.name != f"fn_{ex['md_mix']:x}.o"]
        e = link_error(prog, [*without, alien], entries=OWN, **HARNESS)
        expect(f"{name}: reported", "another image" in str(e) and ex["md_mix"] in e.missing, e)
        code, err, made = raw_link([main, *support, *without, alien], B / "raw")
        expect(f"{name}: the linker refuses it", code != 0 and not made, err)
        try:
            prog.compile(u, B / "alien" / "x.o")
            expect(f"{name}: compile refuses the unit", False)
        except ValueError:
            expect(name, True)

    # a changed object no longer fits its description
    bad = shutil.copy(objects[0], B / "alien" / "changed.o")
    shutil.copy(objects[1].with_suffix(".json"), B / "alien" / "changed.json")
    e = link_error(prog, [bad, *objects[1:]], entries=OWN, **HARNESS)
    expect("changed object is reported", "no matching .json" in str(e), e)

    # a function that cannot be translated: its caller is still a unit, but no program can be linked
    p = prog.plan(["md_query"])
    expect("the untranslatable callee is listed", not p.complete and len(p.refused) == 1 and ex["md_query"] in p.units, p.refused)
    lost, issues = next(iter(p.refused.items()))
    expect("with its reason", "cpuid" in issues[0].detail or issues[0].code == "unsupported", issues)
    expect("the whole closure is refused by the strict API", prog.backend.check(prog.image, exports=["md_query"]))
    objs = prog.compile_each(p.units.values(), B / "query.units")
    e = link_error(prog, objs, entries=["md_query"], prefix="tr_")
    expect("its link requirement stays open", list(e.missing) == [lost], e)
    try:
        prog.unit(lost)
        expect("no unit for it", False)
    except prog.LiftError:
        expect("no unit for it", True)

    # host calls can pass eight arguments
    p = prog.plan(["md_nine"])
    e = link_error(prog, prog.compile_each(p.units.values(), B / "nine.units"), entries=["md_nine"], prefix="tr_")
    expect("entry with nine arguments", "more than 8 arguments" in str(e), e)

    # run time: the hash guard and bad pointers
    data = bytearray((B / "gcc_O2.exe").read_bytes())
    data[0x20] ^= 1
    (B / "altered.bin").write_bytes(data)
    r = subprocess.run([str(B / "gcc_O2"), str(B / "altered.bin"), "1"], capture_output=True, text=True)
    expect("altered image refused", r.returncode == 2 and "SHA-256 mismatch" in r.stdout, r)
    code = prog.image.image_base + prog.image.exports["md_mix"]
    for what, addr, text in (("null", 0, "load outside"), ("code address", code, "load outside"),
                             ("host-like address", 0x100000000, "load outside"), ("end of address space", (1 << 64) - 4, "load outside")):
        r = subprocess.run([str(B / "gcc_O2"), str(B / "gcc_O2.exe"), "0", hex(addr)], capture_output=True, text=True)
        expect(f"{what} stops in the shared runtime", r.returncode == -6 and text in r.stderr, r)

    # the generated code: direct calls only
    for r in plan.units:
        src = (folder / f"fn_{r:x}.c").read_text()
        calls = set(re.findall(r"\b(x64m_\w+_fn_[0-9a-f]+)\(ctx", src))
        expect(f"0x{r:x}: calls are the listed requirements", calls == {prog.symbol(t) for t in plan.units[r].requires}
               and not re.search(r"\)\s*\(\s*ctx|\(\*", src[src.index("restrict ctx"):].replace("uint8_t *restrict", "")), calls)


def hand_written():
    asm = ".intel_syntax noprefix\n.text\n"
    for n, code in (("target", "lea eax, [rcx + 1]\nnop\nnop\nnop\nnop"), ("into_middle", "call target + 8"), ("fine", "call target")):
        asm += f".globl {n}\n.p2align 4, 0xCC\n.def {n}; .scl 2; .type 32; .endef\n.seh_proc {n}\n{n}:\nsub rsp, 40\n.seh_stackalloc 40\n.seh_endprologue\n{code}\nadd rsp, 40\nret\n.seh_endproc\n"
    asm += ".section .drectve\n" + "".join(f'.ascii " -export:{n}"\n' for n in ("target", "into_middle", "fine"))
    (B / "asm.s").write_text(asm)
    subprocess.run(["x86_64-w64-mingw32-gcc", str(B / "asm.s"), "-nostdlib", "-s", "-Wl,-e,fine,--no-insert-timestamp", "-o", str(B / "asm.exe")], check=True)
    prog = md.Program(B / "asm.exe")
    u = prog.unit(prog.image.exports["into_middle"])
    expect("a call into a function is marked impossible", u.impossible == u.requires and len(u.requires) == 1, u.requires)
    p = prog.plan(["into_middle"])
    expect("and refused in a plan", not p.complete and "bad_target" in {i.code for i in p.refused[u.requires[0]]}, p.refused)
    expect("a normal call is not", not prog.unit(prog.image.exports["fine"]).impossible)


def virtual_program():
    """../dispatch's program with run-time targets: with rules, the listed functions become link requirements."""
    image = B / "virtual.exe"
    be = md.load_backend()
    im = be.PEImage(image)
    cb, cmp = ["cb_add", "cb_mul", "cb_blend", "cb_nested"], ["cmp_up", "cmp_down", "cmp_low_byte"]
    methods = [e for e in im.exports if e.startswith("_Z")]
    entries = sorted(e for e in im.exports)
    strict = md.Program(im, backend=be).plan(entries)
    expect("without rules, unproven calls are refused", {"unproven_call"} <= {i.code for v in strict.refused.values() for i in v}, strict.refused)
    rules = {}
    for c in (i for v in strict.refused.values() for i in v if i.code in (be.CALL_ISSUE, be.SWITCH_ISSUE)):
        rules[c.rva] = cb + cmp + methods
    proven = md.argument_rules(be, im, ["st_fold", "st_methods"])
    expect("caller-dependent proofs become rules", len(proven) == 3 and set(proven) <= set(rules), proven)
    rules.update(proven)
    prog = md.Program(im, backend=be, rules=rules)
    plan = prog.plan(entries)
    expect("with rules the plan is complete", plan.complete, plan.refused)
    objects = prog.compile_each(plan.units.values(), B / "virtual.units", jobs=2)
    m = prog.link(objects, B / "virtual", entries=entries, prefix="dp_", flags=["-DHAVE_st_checked"],
                  c_files=[DISPATCH / "harness.c", B / "virtual_native.o"])
    expect("the program is marked conditional", m["conditional"] and any(not u["conditional"] for u in m["units"]))
    run("virtual", B / "virtual", image, 6000)
    print(f"  virtual: {m['functions']} functions in {m['objects']} objects, {sum(u['conditional'] for u in m['units'])} with caller-chosen targets")


def measurement(prog):
    img, be = prog.image, prog.backend
    ranges = [(f.begin, f.end) for f in img.runtime_functions] + [(5, 3), (0, 16), (img.runtime_functions[0].begin, img.runtime_functions[0].end - 1)]
    a = list(prog.measure(ranges, batch=64))
    reports = be.check_ranges(img, ranges)
    expect("units are exactly the self-compatible ranges", [r["class"] == "unit" for r in a] == [r.self_compatible for r in reports],
           [(x["start_rva"], x["class"], y.self_compatible) for x, y in zip(a, reports)])
    expect("callees agree with the strict reports", all([int(t, 16) for t in r["requires"]] == list(q.callees) for r, q in zip(a, reports) if r["class"] == "unit"))
    only = [r["start_rva"] for r, q in zip(a, reports) if r["class"] == "unit" and not q.compatible]
    expect("a unit without strict coverage exists", hex(img.exports["md_query"]) in only, only)
    expect("no record claims coverage", all("compatible" not in r and "strict" not in r for r in a))
    expect("batch size and jobs do not matter", a == list(prog.measure(ranges, batch=3, jobs=2)) == list(prog.measure(iter(ranges), batch=1)))
    b = list(prog.measure(ranges, compile=False))
    expect("without compiling only the mark differs", [{**r, "compiled": True} if r["class"] == "unit" else r for r in b] == a)
    # one unit that does not compile is found inside a batch
    victim, make = img.exports["md_table"], prog._make
    prog._make = lambda s, e=None: (lambda u: md.dataclasses.replace(u, c_source=u.c_source.replace("{", "{ undefined_helper(1);", 1))
                                    if s == victim and isinstance(u, md.Unit) else u)(make(s, e))
    c = list(prog.measure(ranges, batch=64))
    prog._make = make
    expect("a failing unit is isolated", [r["start_rva"] for r in c if r["class"] == "compile_failed"] == [hex(victim)]
           and [r for r in c if r["class"] != "compile_failed"] == [r for r in a if r["start_rva"] != hex(victim)], [r["class"] for r in c])
    n = {}
    for r in a:
        n[r["class"]] = n.get(r["class"], 0) + 1
    print(f"  measured ranges: {n}, {len(only)} unit(s) without strict coverage")


def backends():
    """Any module with the same API can be the backend; each has its own symbols."""
    tags = {}
    others = [HERE.parent / "precision" / "precision.py", HERE.parent / "atomics" / "atomics.py"]
    for path in others:
        if not path.exists():
            print(f"  (no {path.parent.name}/{path.name} yet: skipped)")
            continue
        try:
            prog = md.Program(B / "gcc_O2.exe", backend=path)
            entries = ["md_mix", "md_even", "md_tree", "md_eight"]
            plan = prog.plan(entries)
            expect(f"{path.stem}: complete", plan.complete, plan.refused)
            objects = prog.compile_each(plan.units.values(), B / f"backend_{path.stem}.units", jobs=2)
            prog.link(objects, B / f"backend_{path.stem}", entries=entries,
                      c_files=[write_main(entries)], prefix="tr_")
            r = subprocess.run([str(B / f"backend_{path.stem}"), str(B / "gcc_O2.exe")], capture_output=True, text=True)
            expect(f"{path.stem}: runs", r.returncode == 0, r)
            tags[path.stem] = prog.tag
            print(f"  backend {path.stem}: works")
        except Exception as exc:                 # a sibling under construction must not hide the other results
            if path.stem == "atomics":
                print(f"  backend atomics: not usable yet ({type(exc).__name__}: {str(exc)[:150]})")
            else:
                raise
    atomics = HERE.parent / "atomics"
    dll = atomics / "build" / "fixture_atomics.dll"
    if "atomics" in tags and dll.exists():       # the sibling's own fixture and harness, one object per function
        prog = md.Program(dll, backend=atomics / "atomics.py")
        entries = sorted(prog.image.exports)
        plan = prog.plan(entries)
        text, n = re.subn(r'#include "[^"]*lifted[^"]*"', "#include TRANSLATED_H", (atomics / "harness.c").read_text())
        (B / "atomics_harness.c").write_text(text)
        expect("atomics fixture: complete", plan.complete and n == 1, plan.refused)
        prog.link(prog.compile_each(plan.units.values(), B / "atomics.units", jobs=2), B / "atomics_app", entries=entries, prefix="at_",
                  c_files=[B / "atomics_harness.c"])
        r = subprocess.run([str(B / "atomics_app"), str(dll), "0"], capture_output=True, text=True)
        expect("atomics fixture: runs", r.returncode == 0 and " 0 failed" in r.stdout, r)
        print(f"  {len(plan.units)} functions of ../atomics: {r.stdout.strip()}")
    vec_extra = HERE.parent / "vector-extra"
    ve_dll = vec_extra / "build" / "fixture_vector_extra.dll"
    if ve_dll.exists() and (vec_extra / "vector_extra.py").exists():
        prog = md.Program(ve_dll, backend=vec_extra / "vector_extra.py")
        entries = sorted(prog.image.exports)
        plan = prog.plan(entries)
        text, n = re.subn(r'#include "[^"]*lifted[^"]*"', "#include TRANSLATED_H", (vec_extra / "harness.c").read_text())
        (B / "vector_extra_harness.c").write_text(text)
        expect("vector-extra fixture: complete", plan.complete and len(plan.units) == 38 and n == 1, plan.refused)
        objs = prog.compile_each(plan.units.values(), B / "vector_extra.units", jobs=2)
        expect("vector-extra fixture: 38 objects", len(objs) == 38, len(objs))
        prog.link(objs, B / "vector_extra_app", entries=entries, prefix="ve_",
                  c_files=[B / "vector_extra_harness.c"])
        r = subprocess.run([str(B / "vector_extra_app"), str(ve_dll), "0"], capture_output=True, text=True)
        expect("vector-extra fixture: runs", r.returncode == 0 and " 0 failed" in r.stdout, r)
        # modules.runtime_source() maps all immutable PE sections (incl. .edata at 0x180008000,
        # which immediately follows .bss in fixture_vector_extra.dll). Mode 1 loads 0x180008000,
        # so it is a valid RO read under modules (mode 2 stores to 0x180008000 and must trap).
        rt_src = (B / "vector_extra_app.support" / "runtime.c").read_text()
        expect("vector-extra fixture: .edata is mapped read-only in runtime.c", "0x180008000ULL" in rt_src)
        for mode in (2, 3, 4, 5, 6):
            tr = subprocess.run([str(B / "vector_extra_app"), str(ve_dll), str(mode)], capture_output=True, text=True)
            expect(f"vector-extra fixture: trap mode {mode}", tr.returncode != 0, tr)
        print(f"  {len(plan.units)} functions of ../vector-extra: {r.stdout.strip()}")
    expect("the strict API of the backend is untouched", "md_modules" not in dir(md.load_backend()))


def write_main(_):
    p = B / "small_main.c"
    p.write_text('#include <string.h>\n#include TRANSLATED_H\nint main(int c, char **v) { (void)c; static X64MutInstance in; char e[99]; IntegratedCall k; memset(&k, 0, sizeof k);\n'
                 'if (tr_instance_init_file(&in, v[1], e, 99)) return 2;\nk.arg[0] = 9; tr_md_even(&in, &k); if ((uint32_t)k.rax != WANT_EVEN) return 1;\n'
                 'for (int i = 0; i < 8; i++) k.arg[i] = 1;\ntr_md_eight(&in, &k); return k.rax != 16; }\n'.replace("WANT_EVEN", str(even(9))))
    return p


def even(n):
    return 1 if not n else odd(n - 1) + (n & 2)


def odd(n):
    return 0 if not n else even(n - 1) ^ (n & 5)


end_to_end()
prog = md.Program(B / "gcc_O2.exe")
plan = prog.plan(OWN)
mixed_objects(prog, plan)
deterministic(prog, plan)
negative(prog, plan)
hand_written()
virtual_program()
measurement(prog)
backends()
print(f"  {passed}/{passed + failed} checks passed")
sys.exit(failed != 0)
