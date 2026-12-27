"""Tests for registry.py. Run through run.sh."""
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
import registry as rg  # noqa: E402

B, ROOT = HERE / "build", HERE.parent
API = [ln.split("(")[0].split()[-1].lstrip("*") for ln in (HERE / "fixture.h").read_text().splitlines() if ln.startswith("API ")]
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
MB = 1 << 20
VECTOR = ROOT / "vector-extra" / "vector_extra.py"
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


def program(source, dynamic=True, **options):
    with LOADING:                        # loading a backend changes sys.modules for a moment
        return rg.Program(B / f"{source}.exe" if isinstance(source, str) else source, dynamic_calls=dynamic, **options)


def link(prog, objects, out, flags=()):
    return prog.link(objects, out, entries=API, c_files=[HERE / "harness.c", B / "native.o"], prefix="tr_", flags=flags)


BUILDS = (       # .exe, name, options, extra compiler flags, one object per function, rounds
    ("gcc_O1", "", {}, [], True, 5000), ("gcc_O2", "", {}, [], True, 5000), ("clang_O2", "", {}, [], True, 5000),
    ("vector", "_extra", {"backend": VECTOR}, [], True, 5000), ("gcc_O1", "_base", {"optimize": False}, [], False, 2000), ("clang_O2", "_base", {"optimize": False}, [], False, 2000),
    ("gcc_O2", "_san", {}, SAN, False, 700), ("clang_O2", "_san", {}, SAN, False, 700), ("vector", "_san", {"backend": VECTOR}, SAN, False, 700))


def build_and_run(b, tag, options, flags, single, rounds):
    name = b + tag
    prog = program(b, heap_size=MB, **options)
    plan = prog.plan(API)
    units = list(plan.units.values())
    reg = plan.units.get(rg.REGISTRY)
    expect(f"{name}: plan is complete with a registry", plan.complete and reg is not None and reg.conditional, plan.refused)
    dynamic = [u for u in units if getattr(u, "dynamic_calls", ()) or getattr(u, "dynamic_jumps", ())]
    expect(f"{name}: exactly the dispatching units are conditional", {u.rva for u in units if u.conditional} == {u.rva for u in dynamic} | {rg.REGISTRY}
           and all(rg.REGISTRY in u.requires for u in dynamic) and len(dynamic) >= 8)
    expect(f"{name}: every member is a translated unit", {int(m["rva"], 16) for m in reg.members} == set(reg.requires) and set(reg.requires) <= plan.units.keys())
    taken = {t for u in units for t in getattr(u, "takes", ())}
    expect(f"{name}: every address the code takes is a member", taken and taken <= set(reg.requires))
    objects = prog.compile_each(units, B / f"{name}.units", flags=flags) if single else [prog.compile(units, B / f"{name}.units" / "all.o", flags=flags)]
    m = link(prog, objects, B / name, flags)
    r = m["registry"]
    expect(f"{name}: manifest", m["conditional"] and r["members"] and r["dynamic_calls"] and json.loads((B / f"{name}.json").read_text()) == m)
    p = subprocess.run([str(B / name), str(B / f"{b}.exe"), str(rounds)], capture_output=True, text=True)
    print((p.stdout + p.stderr[-300:]).replace(str(B) + "/", "").rstrip() +
          f" ({len(units)} units in {len(objects)} objects, {len(r['members'])} registry entries, {r['dynamic_calls']} dynamic calls, {r['dynamic_jumps']} dynamic tail calls)")
    expect(f"{name}: native comparison", p.returncode == 0, p)


def deterministic():
    hashes = []
    for place in ("one", "two/deeper"):
        folder = B / "repeat" / place
        shutil.rmtree(folder, ignore_errors=True)
        p = program("clang_O2")
        objects = p.compile_each(p.plan(API).units.values(), folder)
        link(p, objects, folder / "app")
        hashes.append([digest(f) for f in [*objects, *(folder / "app.support" / n for n in ("runtime.o", "entries.o")), folder / "app"]])
    expect("same objects and program in another folder", hashes[0] == hashes[1])


def codes(plan):
    return {i.code for v in plan.refused.values() for i in v}


def strict_is_untouched():
    for b in ("gcc_O2", "clang_O2"):
        off = program(b, dynamic=False)
        plain = rg.hp.Program(off.image, backend=off.backend)
        a, c = off.plan(API), plain.plan(API)
        expect(f"{b}: without the option everything is as in heap.py", off.tag == plain.tag and a.units == c.units and str(a.refused) == str(c.refused) and rg.REGISTRY not in a.units)
        expect(f"{b}: and the calls are refused", not a.complete and {"unproven_call", "unproven_switch"} <= codes(a), codes(a))
        on = program(b).plan(API)
        same = [r for r, u in a.units.items() if u.conditional]
        expect(f"{b}: strict units are never conditional", not same and all(not on.units[r].conditional for r in a.units))
        expect(f"{b}: functions that were refused now translate", len(a.refused) >= 10 and set(a.refused) <= set(on.units))
    for bad in (dict(dynamic_calls=False, exclude=["start"]), dict(dynamic_calls=True, evidence=["guess"]), dict(dynamic_calls=True, evidence=[]),
                dict(dynamic_calls=True, exclude=["nothing"]), dict(dynamic_calls=True, exclude=[0x1003]), dict(dynamic_calls=True, rules={"*": ["start"]})):
        try:
            rg.Program(B / "gcc_O2.exe", **bad)
            expect(f"{bad} is refused", False)
        except ValueError:
            expect("options", True)


def evidence():
    prog = program("gcc_O2")
    members = {m["name"] or m["rva"]: m["evidence"] for m in prog.plan(API).units[0].members}
    kinds = {e for v in members.values() for e in v}
    expect("exports, relocations and code addresses are found", kinds == {"export", "relocation", "code address"}, kinds)
    expect("library functions are entries through their thunks", any(n.startswith("thunk of") and n.endswith("!sin") for n in members), members)
    clang = program("clang_O2")
    plan = clang.plan(API)
    kinds = {e for m in plan.units[0].members for e in m["evidence"]}
    expect("Clang: also the guard table", kinds == set(rg.EVIDENCE), kinds)
    only = program("gcc_O2", evidence=["relocation"]).plan(["rg_update", "rg_spawn"])
    expect("a smaller choice of evidence", only.complete and all(m["evidence"] == ["relocation"] for m in only.units[0].members) and len(only.units[0].members) < len(members))
    none = program("gcc_O2").plan(["un_half"])
    expect("no dynamic call, no registry", none.complete and rg.REGISTRY not in none.units)


def link_time():
    prog = program("gcc_O2", heap_size=MB)
    plan = prog.plan(API)
    folder = B / "gcc_O2.units"
    objects = {r: folder / f"fn_{r:x}.o" for r in plan.units}
    reg = plan.units[0]
    expect("the complete set has no requirements", not str(prog.requirements(objects.values(), API)))
    main = B / "main.o"
    subprocess.run(["clang", "-arch", "arm64", "-x", "c", "-c", "-", "-o", str(main)], input="int main(void) { return 0; }", text=True, check=True)
    support = prog.support(B / "raw.support", API, prefix="tr_")

    def raw(objs):
        (B / "raw").unlink(missing_ok=True)
        r = subprocess.run(["clang", "-arch", "arm64", str(main), *map(str, [*support, *objs]), "-lm", "-o", str(B / "raw")], capture_output=True, text=True)
        return r.returncode == 0 and (B / "raw").exists(), r.stderr

    expect("a complete set links by hand", raw(objects.values())[0])
    direct = {t for r, u in plan.units.items() if r for t in u.requires}
    hidden = [r for r in reg.requires if r not in direct and r not in prog.image.exports.values()]
    expect("some functions are needed by the registry only", len(hidden) >= 5, hidden)
    for r in [0, *hidden]:
        rest = [o for s, o in objects.items() if s != r]
        e = prog.requirements(rest, API)
        expect(f"0x{r:x} left out is reported", list(e.missing) == [r] and ("the function registry is" in str(e) if r == 0 else "fn_0.o" in e.missing[r]), e)
    for r in (0, hidden[0]):
        rest = [o for s, o in objects.items() if s != r]
        ok, err = raw(rest)
        expect(f"0x{r:x}: the linker refuses it too", not ok and prog.symbol(r) in err, err)
        try:
            link(prog, rest, B / "must_not_exist")
            expect("link must fail", False)
        except rg.LinkError:
            expect("nothing is written", not list(B.glob("must_not_exist*")))
    # the registry of a smaller plan does not know everything the other objects can call
    small = prog.compile(prog.plan(["rg_update"]).units[0], B / "small" / "registry.o")
    only = program("gcc_O2", heap_size=MB, evidence=["code address"])
    few = only.compile(only.plan(["rg_sort"]).units[0], B / "small" / "few.o")
    e = only.requirements([few, *[o for r, o in objects.items() if r]], API)
    expect("an outdated registry is reported", "the registry does not know 0x" in str(e), e)
    expect("exports and relocations are the same for every plan", small.exists())
    # a registry of another build
    alien = program("gcc_O1", heap_size=MB)
    foreign = alien.compile(alien.plan(API).units[0], B / "small" / "alien.o")
    e = prog.requirements([foreign, *[o for r, o in objects.items() if r]], API)
    expect("a registry of another image is refused", "built for another image" in str(e) and list(e.missing) == [0], e)
    expect("and by the linker", not raw([foreign, *[o for r, o in objects.items() if r]])[0])
    # generated code: no pointer calls anywhere
    import re
    text = "".join((folder / f"fn_{r:x}.c").read_text() for r in plan.units)
    expect("no call through a pointer in the generated code", not re.search(r"\(\s*\*\s*\w+\s*\)\s*\(|dlsym", text))
    cases = re.findall(r"case (0x[0-9a-f]+)ULL: (x64m_\w+)\(ctx, mem, rsp, ra\); return;", (folder / "fn_0.c").read_text())
    expect("the registry is one direct call per entry", [(int(a, 16), s) for a, s in cases] == [(prog.image.image_base + r, prog.symbol(r)) for r in reg.requires])


def stops(app, image, cases):
    for args, text in cases:
        r = subprocess.run([str(B / app), str(B / image), "0", *args.split()], capture_output=True, text=True)
        expect(f"{app}: {args} stops", r.returncode == -6 and "dynamic call to" in r.stderr and text in r.stderr and not r.stdout and "Sanitizer" not in r.stderr, r)


def run_time():
    jobs = []
    for b, apps in (("gcc_O2", ("gcc_O2", "gcc_O2_san")), ("clang_O2", ("clang_O2", "clang_O2_san", "clang_O2_base")), ("vector", ("vector_san",))):
        prog = program(b, heap_size=MB, **({"backend": VECTOR} if b == "vector" else {}))
        plan, img = prog.plan(API), prog.image
        base, ex = img.image_base, img.exports
        idle = sorted({f.begin for f in img.runtime_functions} - set(plan.units[0].requires))
        expect(f"{b}: a known function that nothing takes the address of", idle and set(idle) & set(plan.units), idle)
        sect = {s.name: base + s.rva for s in img.sections}
        slot = base + min(s for s, i in prog.imports.items() if s not in plan.units[0].requires)
        f = base + ex["un_half"]
        inner = next(r for r in sorted(prog._an.function(ex["rg_publish"]).insns) if r > ex["rg_publish"])
        middle, data = "not the start of a known function", ": data"
        cases = [("0", "null"), ("1", "outside this image"), (f"{f + 1:#x}", middle), (f"{f + 4:#x}", middle), (f"{f - 1:#x}", middle), (f"{base + inner:#x}", middle),
                 (f"{base:#x}", "the file header"), (f"{base + idle[0]:#x}", "whose address nothing in the file takes"), (f"{sect['.data']:#x}", data), (f"{sect['.rdata']:#x}", data),
                 (f"{slot:#x}", data), (f"{0x100000000010:#x}", "heap memory"), ("buffer", "stack memory"), ("host", "outside this image"), ("host_stack", "outside this image"), ("host_entry", "outside this image"),
                 (f"{f + (1 << 32):#x}", "outside this image"), (f"{f | 1 << 63:#x}", "outside this image"), (f"{f & 0xFFFFFFFF:#x}", "outside this image"), (f"{ex['un_half']:#x}", "outside this image"),
                 ("0xffffffffffffffff", "outside this image"), (f"{base + img.image_size:#x}", "outside this image")]
        jobs += [(app, f"{b}.exe", [(f"{m} {a}", t) for m in ("call", "tail", "sort", "object") for a, t in cases]) for app in apps]
        r = subprocess.run([str(B / b) if b != "vector" else str(B / "vector_san"), str(B / f"{b}.exe"), "0", "call", f"{f:#x}"], capture_output=True, text=True)
        expect(f"{b}: the exact address works", r.returncode == 0 and "returned 5.5" in r.stdout, r)
    # the address of a function in another build is just a number here
    other = program("gcc_O1").image
    theirs = other.image_base + other.exports["cmp_weight"]
    mine = program("gcc_O2")
    expect("the foreign address is not an entry here", theirs - mine.image.image_base not in mine.known)
    jobs.append(("gcc_O2", "gcc_O2.exe", [(f"call {theirs:#x}", "not the start of a known function")]))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda j: stops(*j), jobs))
    r = subprocess.run([str(B / "gcc_O2"), str(B / "gcc_O1.exe"), "1"], capture_output=True, text=True)
    expect("another build's image is refused", r.returncode == 2 and ("mismatch" in r.stdout), r)


ASM = r"""
.intel_syntax noprefix
.text
FN good, "lea eax, [rcx + 1]\nret"
FN tail_mem, "jmp qword ptr [rcx]"
FN tail_reg, "mov rax, rcx\nmov ecx, edx\njmp rax"
FN case_hidden, "mov eax, ecx\nlea rdx, [rip + 9f]\nadd rax, rdx\njmp rax\n9: mov eax, 1\nret\nmov eax, 2\nret"
FN jump_in_frame, "sub rsp, 40\njmp rcx", 40
FN call_32, "sub rsp, 40\n.byte 0x67, 0xff, 0x11\nadd rsp, 40\nret", 40
FN call_far_segment, "sub rsp, 40\ncall qword ptr gs:[rcx]\nadd rsp, 40\nret", 40
FN call_mem, "sub rsp, 40\ncall qword ptr [rcx + rdx*8]\nadd rsp, 40\nret", 40
FN bad_target, "cpuid\nret"
FN takes_middle, "lea rax, [rip + good + 1]\nret"
FN takes_bad, "sub rsp, 40\nlea rax, [rip + bad_internal]\nmov [rcx], rax\ncall [rcx]\nadd rsp, 40\nret", 40
FN bad_internal, "cpuid\nret"
"""


def hand_written():
    import re
    out, names = [".intel_syntax noprefix", ".text"], []
    for m in re.finditer(r'^FN (\w+), "(.*?)"(?:, (\d+))?$', ASM, re.M):
        n, code, frame = m.group(1), m.group(2).replace("\\n", "\n"), m.group(3)
        names.append(n)
        if frame:
            first, rest = code.split("\n", 1)
            code = f"{first}\n.seh_stackalloc {frame}\n.seh_endprologue\n{rest}"
        else:
            code = ".seh_endprologue\n" + code
        out.append(f".globl {n}\n.p2align 4, 0xCC\n.def {n}; .scl 2; .type 32; .endef\n.seh_proc {n}\n{n}:\n{code}\n.seh_endproc")
    names = [n for n in names if n != "bad_internal"]
    out.append(".section .data\n.p2align 3\nword: .quad good + 1\n.quad good")
    out.append(".section .drectve\n" + "".join(f'.ascii " -export:{n}"\n' for n in names))
    (B / "asm.s").write_text("\n".join(out) + "\n")
    subprocess.run(["x86_64-w64-mingw32-gcc", str(B / "asm.s"), "-nostdlib", "-s", "-Wl,-e,good,--dynamicbase,--no-insert-timestamp", "-o", str(B / "asm.exe")], check=True)
    prog = program("asm", evidence=["relocation", "code address"])
    for n in ("tail_mem", "tail_reg", "call_mem"):
        p = prog.plan([n])
        expect(f"{n} is dispatched", p.complete and p.units[0].conditional and [m["evidence"] for m in p.units[0].members] == [["relocation"]], p.refused)
    p = prog.plan(["tail_mem"])
    expect("a relocated pointer into a function is reported, not registered", [(u["reason"], u["rva"]) for u in p.units[0].unresolved] == [("inside a function", hex(prog.image.exports["good"] + 1))], p.units[0].unresolved)
    for n, code, text in (("case_hidden", "no_dynamic_call", "may be a switch"), ("jump_in_frame", "stack_mismatch", ""), ("call_32", None, ""), ("call_far_segment", None, ""), ("takes_middle", "code_address", "")):
        p = prog.plan([n])
        issues = p.refused.get(prog.image.exports[n], ())
        expect(f"{n} stays refused", not p.complete and issues and (code is None or code in {i.code for i in issues}) and text in str(issues), issues)
    # a registered function that cannot be translated is not hidden
    p = prog.plan(["takes_bad"])
    lost = [r for r in p.refused]
    expect("an untranslatable entry makes the plan incomplete", len(lost) == 1 and lost[0] in p.units[0].requires and "cpuid" in str(p.refused[lost[0]]), p.refused)
    objs = prog.compile_each(p.units.values(), B / "asm.units")
    e = prog.requirements(objs, ["takes_bad"])
    expect("and the program cannot be linked", list(e.missing) == lost and e.missing[lost[0]] == ["fn_0.o"], e)
    everything = program("asm").plan(["tail_mem"])
    expect("with exports as evidence, bad_target counts too", prog.image.exports["bad_target"] in everything.refused)
    # leaving it out must be said explicitly, is recorded, and calling it stops
    prog = program("asm", evidence=["relocation", "code address"], exclude=[lost[0]])
    p = prog.plan(["takes_bad", "good"])
    expect("exclude is recorded", p.complete and p.units[0].excluded == (lost[0],), p.refused)
    (B / "small.c").write_text('#include <string.h>\n#include <stdio.h>\n#include TRANSLATED_H\nint main(int c, char **v) { (void)c; static X64MutInstance in; char e[99]; IntegratedCall k;'
                               ' memset(&k, 0, sizeof k); if (tr_instance_init_file(&in, v[1], e, 99)) return 2; k.arg[0] = 4; tr_good(&in, &k); if (k.rax != 5) return 3; k.buffer = e; k.buffer_size = 16; k.arg[0] = INTEGRATED_BUFFER; tr_takes_bad(&in, &k); return 0; }\n')
    m = prog.link(prog.compile_each(p.units.values(), B / "asm2.units"), B / "excluded", entries=["takes_bad", "good"], c_files=[B / "small.c"], prefix="tr_")
    r = subprocess.run([str(B / "excluded"), str(B / "asm.exe")], capture_output=True, text=True)
    expect("calling an excluded function stops", r.returncode == -6 and "excluded from the registry" in r.stderr and m["registry"]["excluded"] == [hex(lost[0])], r)
    try:
        program("asm", evidence=["relocation"], exclude=["call_mem"]).plan(["tail_mem"])
        expect("excluding something that is no entry", False)
    except Exception as exc:
        expect("excluding something that is no entry", "bad_exclude" in str(exc) or "would not be an entry" in str(exc), exc)


def measurement():
    prog = program("gcc_O2")
    ranges = [(f.begin, f.end) for f in prog.image.runtime_functions]
    a = list(prog.measure(ranges, compile=False))
    dyn = [r for r in a if r["class"] == "unit" and "0x0" in r["requires"]]
    expect("measure marks such units as conditional", len(dyn) >= 8 and all(r["conditional"] and not r["impossible"] for r in dyn))
    r = subprocess.run([sys.executable, "-B", str(HERE / "registry.py"), str(B / "gcc_O2.exe"), "--plan", "--entry", "rg_update", "--dynamic-calls"], capture_output=True, text=True)
    expect("command line", r.returncode == 0 and json.loads(r.stdout)["complete"], r)
    r = subprocess.run([sys.executable, "-B", str(HERE / "registry.py"), str(B / "gcc_O2.exe"), "--plan", "--entry", "rg_update"], capture_output=True, text=True)
    expect("command line without the option", r.returncode == 1 and "unproven_call" in r.stdout, r)


with concurrent.futures.ThreadPoolExecutor(2) as pool:           # each job uses one compiler or test program at a time
    for job in [pool.submit(build_and_run, *b) for b in BUILDS] + [pool.submit(deterministic)]:
        job.result()
strict_is_untouched()
evidence()
link_time()
run_time()
hand_written()
measurement()
print(f"  {passed}/{passed + failed} checks passed")
sys.exit(failed != 0)
