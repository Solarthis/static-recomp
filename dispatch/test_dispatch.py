"""Tests for dispatch.py. Run through run.sh.
    native BUILD...   the fixture .exe against its own source on arm64: strict exports, then everything with rules
    pairs [same]      every native binary still matches its .exe and runs; same: analysis linked identical .exe files
    analysis          refusals, rules, unchanged behaviour of the lower layer, measurement aid, subclassing, isolation"""
import dataclasses
import hashlib
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dispatch as dp  # noqa: E402

NATIVE, ROOT = HERE / "build", HERE.parent
B = NATIVE / "analysis" if sys.argv[1] == "analysis" else NATIVE         # analysis never writes next to the native binaries
BUILDS = ["gcc_O1", "gcc_O2", "gcc_sse", "gcc_tail", "clang_O1", "clang_O2", "clang_tail"]
CALLBACKS = ["cb_add", "cb_mul", "cb_blend", "cb_nested"]
COMPARE = ["cmp_up", "cmp_down", "cmp_low_byte"]
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:500]}")


def codes(issues):
    return {i.code for i in issues}


def methods(im):
    return [e for e in im.exports if e.startswith("_Z")]


def site_rules(im):
    """One rule per open site, by the function it is in: what the source can really call there."""
    name = {r: e for e, r in im.exports.items()}
    out = {}
    for c in dp.find_calls(im):
        if not c["proven"]:
            f = name[int(c["function"], 16)]
            out[int(c["call"], 16)] = (COMPARE if f == "dp_sort" else CALLBACKS + COMPARE + methods(im) if f == "start"
                                       else methods(im) if f in ("dp_step", "dp_object") or f.startswith("_Z") else CALLBACKS)
    return out


def native(builds):
    san = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
    for b in builds:
        exe = B / f"{b}.exe"
        im = dp.PEImage(exe)
        expect(f"{b}: a real .exe with its own entry", dp.entry_point(im) == im.exports["start"] and im.base_relocs)
        strict = [e for e in im.exports if not dp.check(im, exports=[e])]
        proven = [e for e in strict if e.startswith("st_")]
        want = {"st_fold", "st_methods", "st_reset", "st_state"} | ({"st_checked"} if b.startswith("gcc") else set())
        expect(f"{b}: provable exports", set(proven) == want, proven)
        dyn = {"dp_apply", "dp_fire", "dp_notify", "dp_sort", "dp_step", "dp_object", "dp_mixed", "cb_nested", "start"}
        expect(f"{b}: strict refuses every dynamic call", not dyn & set(strict), dyn & set(strict))
        for e in sorted(dyn):
            expect(f"{b} {e}: reason", codes(dp.check(im, exports=[e])) <= {"indirect_branch", dp.CALL_ISSUE, dp.SWITCH_ISSUE},
                   dp.check(im, exports=[e]))
        flags = [f"-DHAVE_{e}" for e in proven]
        rules = site_rules(im)
        dynamic = sorted(im.exports)
        for tag, extra, opt, rounds in (("", [], True, 12000), ("_san", san, True, 1500), ("_base", [], False, 2500)):
            ref = B / ("native_san.o" if tag == "_san" else "native.o")
            r1 = dp.build(im, [HERE / "harness.c", ref], B / f"{b}_strict{tag}", exports=proven,
                          flags=["-DSTRICT", *flags, *extra], optimize=opt)
            r2 = dp.build_conditional(im, rules, [HERE / "harness.c", ref], B / (b + tag), exports=dynamic,
                                      flags=[*flags, "-UHAVE_st_checked", "-DHAVE_st_checked", *extra], optimize=opt)
            for name in (f"{b}_strict{tag}", b + tag):
                r = subprocess.run([str(B / name), str(exe), str(rounds)], capture_output=True, text=True)
                print((r.stdout + r.stderr[-600:]).replace(str(B) + "/", "").rstrip())
                expect(f"{name}: native comparison", r.returncode == 0, r.returncode)
        m1, m2 = r1.manifest, r2.manifest
        expect(f"{b}: strict result is marked strict", m1["conditional"] is False and all(c["proven"] for c in m1["pointer_calls"]))
        expect(f"{b}: conditional result is marked", m2["conditional"] is True)
        used = [c for c in m2["pointer_calls"] if not c["proven"]]
        expect(f"{b}: every rule used once", sorted(int(c["call"], 16) for c in used) == sorted(rules), used)
        jumps = [c for c in used if c["site"] == "jump"]
        expect(f"{b}: tail jumps", bool(jumps) == b.endswith("tail"), jumps)
        kinds = {}
        for c in m2["pointer_calls"]:
            kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
        print(f"  {b}: {len(im.exports)} exports, {len(m2['functions'])} functions, call sites {kinds}, {len(jumps)} of them tail jumps")
        guest_calls(b, im, r2.c_source, m2["pointer_calls"])
        # one rule for all calls gives a working program too; jumps are never covered by it
        got = dp.check_conditional(im, {"*": CALLBACKS + COMPARE + methods(im)}, exports=dynamic)
        expect(f"{b}: '*' covers calls only", bool(got) == bool(jumps), got)


def swapped_callees():
    """The comparison must notice a dispatch that reaches the wrong function."""
    im = dp.PEImage(B / "gcc_O2.exe")
    res = dp.translate_conditional(im, site_rules(im), header_name="swapped.h")
    c = res.write(B / "swapped.c")
    a, b = (f"{im.exports[n]:x}" for n in ("cb_add", "cb_mul"))
    site = next(int(c["call"], 16) for c in res.manifest["pointer_calls"] if int(c["function"], 16) == im.exports["dp_fire"])
    text = c.read_text()
    i = text.index(f"switch (callee_{site:x}) {{")
    j = text.index("default:", i)
    arms = text[i:j].replace(f": fn_{a}(", ": fn_X(").replace(f": fn_{b}(", f": fn_{a}(").replace(": fn_X(", f": fn_{b}(")
    expect("arms were swapped", arms != text[i:j])
    c.write_text(text[:i] + arms + text[j:])
    subprocess.run(["clang", *dp.CFLAGS, f'-DTRANSLATED_H="{c.with_suffix(".h")}"', "-DHAVE_st_checked", str(HERE / "harness.c"),
                    str(NATIVE / "native.o"), str(c), "-lm", "-o", str(B / "swapped")], check=True)
    r = subprocess.run([str(B / "swapped"), str(B / "gcc_O2.exe"), "300"], capture_output=True, text=True)
    expect("swapped callees are noticed", r.returncode == 1 and "FAIL dp_fire" in r.stdout, r)


def guest_calls(b, im, src, calls):
    """The generated program contains only direct C calls to translated functions."""
    body = src[src.index("static void fn_"):]
    expect(f"{b}: no call through a pointer in the generated C", not re.search(r"\(\s*\*\s*\w+\s*\)\s*\(|\)\s*\(\s*ctx|callee_\w+\s*\(", body))
    for c in calls:
        i = body.index(f"switch (callee_{int(c['call'], 16):x}) {{")
        text = body[i:body.index("\n    }", i)]
        arms = {int(x, 16) - im.image_base for x in re.findall(r"case (0x\w+)ULL: fn_", text)}
        expect(f"{b}: arms are the listed targets", arms == {int(t, 16) for t in c["targets"]} and "default: x64_trap" in text, text)


def refused(name, im, rules, text="", exports=("dp_apply",)):
    got = dp.check_conditional(im, rules, exports=exports)
    expect(f"refused rule: {name}", got and any(text in i.detail or text == i.code for i in got), got)
    try:
        dp.build_conditional(im, rules, ["harness.c"], B / "must_not_exist", exports=exports)
        expect(f"{name}: build raises", False)
    except dp.LiftError:
        expect(f"{name}: nothing written", not list(B.glob("must_not_exist*")))


ASM = {     # hand-written functions, each refused in strict mode; rules may or may not help
    "import": ("call qword ptr [rip + __imp_ext_fn]", False),
    "null constant": ("xor eax, eax\ncall rax", True),
    "absolute": ("call qword ptr [0x1000]", False),
    "segment": ("call qword ptr gs:[rcx]", False),
    "register": ("call rcx", True),
    "memory": ("call qword ptr [rcx + 8]", True),
    "indexed": ("call qword ptr [rcx + rdx*8 + 16]", True),
    "writable global": ("call qword ptr [rip + slot]", True),
    "pointer patched by the loader": ("call qword ptr [rip + fixed]", False),
    "flags after the call": ("cmp rdx, 1\ncall rcx\nsete al", False),
    "privileged instruction next to it": ("cpuid\ncall rcx", False),
    "jump with a frame": ("jmp rcx", False),
}


def assemble():
    asm = ".intel_syntax noprefix\n.data\n.p2align 3\nslot: .quad 0\nfixed: .quad good\n.text\n"
    frame = ".globl {0}\n.p2align 4, 0xCC\n.def {0}; .scl 2; .type 32; .endef\n.seh_proc {0}\n{0}:\nsub rsp, 40\n.seh_stackalloc 40\n.seh_endprologue\n{1}\nadd rsp, 40\nret\n.seh_endproc\n"
    asm += frame.format("good", "lea eax, [rcx + 1]") + frame.format("odd", "cpuid") + frame.format("fixes", "lea rax, [rip + good]")
    asm += "nine:\n.globl nine\n.def nine; .scl 2; .type 32; .endef\nmov rax, qword ptr [rsp + 0x48]\nret\n"
    names = {}
    for n, (k, (code, _)) in enumerate(ASM.items()):
        names[k] = f"v{n}"
        asm += frame.format(f"v{n}", code)
    # leaf functions: tail jumps and wrong uses of a function address
    leaf = {"tail": "jmp rcx", "tail_memory": "jmp qword ptr [rcx + 8]", "read_code": "mov eax, dword ptr [rip + good]",
            "inside": "lea rax, [rip + good + 4]\nret", "constant_tail": "lea rax, [rip + good]\njmp rax",
            "checked": "lea rax, [rip + good]\ncmp rcx, rax\njne 1f\njmp rcx\n1: ret",
            "half_checked": "lea rax, [rip + good]\ncmp ecx, eax\njne 1f\njmp rcx\n1: ret",
            "wrong_side": "lea rax, [rip + good]\ncmp rcx, rax\nje 1f\njmp rcx\n1: ret"}
    for k, code in leaf.items():
        asm += f".globl {k}\n.p2align 4, 0xCC\n.def {k}; .scl 2; .type 32; .endef\n{k}:\n{code}\nret\n"
    # callee reached from two callers: only one of them passes a known function
    asm += ".p2align 4, 0xCC\n" + frame.format("runner", "call rcx") + frame.format("runs_good", "lea rcx, [rip + good]\ncall runner")
    asm += frame.format("runs_both", "mov qword ptr [rsp + 32], rcx\nlea rcx, [rip + good]\ncall runner\nmov rcx, qword ptr [rsp + 32]\ncall runner")
    asm += frame.format("runs_null", "xor ecx, ecx\ncall runner") + frame.format("runs_odd", "lea rcx, [rip + odd]\ncall runner")
    asm += frame.format("runs_slot", "mov rcx, qword ptr [rip + slot]\ncall runner")
    every = ["good", "odd", "nine", "fixes", *names.values(), *leaf, "runner", "runs_good", "runs_both", "runs_null", "runs_odd", "runs_slot"]
    asm += ".section .drectve\n" + "".join(f'.ascii " -export:{e}"\n' for e in every)
    (B / "asm.s").write_text(asm)
    (B / "ext.def").write_text("LIBRARY ext.dll\nEXPORTS\n  ext_fn\n")
    subprocess.run(["x86_64-w64-mingw32-dlltool", "-d", str(B / "ext.def"), "-l", str(B / "ext.lib")], check=True)
    subprocess.run(["x86_64-w64-mingw32-gcc", str(B / "asm.s"), str(B / "ext.lib"), "-nostdlib", "-s", "-Wl,-e,good,--dynamicbase",
                    "-o", str(B / "asm.exe")], check=True)
    return dp.PEImage(B / "asm.exe"), names


def analysis():
    im = dp.PEImage(B / "gcc_O2.exe")
    site = next(int(c["call"], 16) for c in dp.find_calls(im, exports=["dp_apply"]))

    # ---- rules ----
    expect("a valid site rule", not dp.check_conditional(im, {site: ["cb_add"]}, exports=["dp_apply"]))
    expect("an RVA works like a name", not dp.check_conditional(im, {site: [im.exports["cb_add"]]}, exports=["dp_apply"]))
    refused("empty rules", im, {}, "no rules")
    refused("rules of the wrong type", im, ["cb_add"], "no rules")
    refused("no targets", im, {site: []}, "valid targets")
    refused("a string instead of a list", im, {site: "cb_add"}, "must be a list")
    refused("unknown name", im, {site: ["cb_add", "nothing"]}, "not a known")
    refused("inside a function", im, {site: [im.exports["cb_blend"] + 1]}, "not a known")
    refused("null target", im, {site: [0]}, "not a known")
    refused("data address", im, {site: [im.section_at(im.base_relocs[0]).rva]}, "not a known")
    refused("virtual address instead of an RVA", im, {site: [im.image_base + im.exports["cb_add"]]}, "not a known")
    refused("bool", im, {site: [True]}, "not a known")
    refused("site that is not a call", im, {site: ["cb_add"], site + 1: ["cb_add"]}, "no unproven call")
    refused("site outside the closure", im, {site: ["cb_add"], im.exports["dp_sort"]: ["cb_add"]}, "no unproven call")
    refused("text as site", im, {"0x1": ["cb_add"]}, "neither")
    refused("allowed function with its own open call", im, {site: ["cb_nested"]}, dp.CALL_ISSUE)
    expect("rules are forgotten afterwards", dp.check(im, exports=["dp_apply"]) and not dp._rules)
    rep = dp.check_ranges(im, [(f.begin, f.end) for f in im.runtime_functions])
    expect("check_ranges stays strict", any(dp.CALL_ISSUE in codes(r.issues) for r in rep))

    swapped_callees()

    # ---- hand-written cases ----
    a, names = assemble()
    for k, (_, helps) in ASM.items():
        e = names[k]
        expect(f"strict refuses: {k}", codes(dp.check(a, exports=[e])) & {"indirect_branch", dp.CALL_ISSUE}, dp.check(a, exports=[e]))
        got = dp.check_conditional(a, {"*": ["good"]}, exports=[e])
        expect(f"rules {'help' if helps else 'do not help'}: {k}", bool(got) != helps, got)
    refused("target that cannot be translated", a, {"*": ["good", "odd"]}, "unsupported", [names["register"]])
    strict = {"constant_tail": True, "checked": True, "half_checked": False, "wrong_side": False, "tail": False, "tail_memory": False,
              "read_code": False, "inside": False, "fixes": True, "runner": False, "runs_good": True, "runs_both": False,
              "runs_null": False, "runs_odd": False, "runs_slot": False}
    for e, ok in strict.items():
        got = dp.check(a, exports=[e])
        expect(f"strict {'accepts' if ok else 'refuses'}: {e}", bool(got) != ok, got)
        rf = a.runtime_function(a.exports[e])
        if rf:
            r = dp.check_ranges(a, [(rf.begin, rf.end)])[0]
            expect(f"range report agrees: {e}", r.compatible == ok, r)
            expect(f"measurement class: {e}", (dp.opportunities(a, [(rf.begin, rf.end)])[0]["class"] == "strict") == ok)
    both = dp.check(a, exports=["runs_good", "runner"])
    expect("a callee that is also called from outside is not proven", dp.CALL_ISSUE in codes(both), both)
    kinds = {e: [c.get("kind") for c in dp.find_calls(a, exports=[e])] for e in ("runs_good", "checked", "constant_tail")}
    expect("proof kinds", kinds == {"runs_good": ["argument"], "checked": ["checked"], "constant_tail": ["constant"]}, kinds)
    jump = next(int(c["call"], 16) for c in dp.find_calls(a, exports=["tail"]))
    expect("'*' never covers a jump", dp.check_conditional(a, {"*": ["good"]}, exports=["tail"]))
    expect("a jump by its site", not dp.check_conditional(a, {jump: ["good"]}, exports=["tail"]))
    refused("tail callee reads a ninth argument", a, {jump: ["nine"]}, "too_many_args", ["tail"])

    # ---- measurement aid: file with imports, code the lower layers refuse, and the fixture ----
    ranges = [(f.begin, f.end) for f in a.runtime_functions] + [(0, 16), (5, 3)]
    byname = {r: e for e, r in a.exports.items()}
    got = {byname.get(int(o["start_rva"], 16), o["start_rva"]): o["class"] for o in dp.opportunities(a, ranges)}
    want = {names[k]: "calls_only" if helps else "blocked" for k, (_, helps) in ASM.items()}
    expect("classes of the hand-written calls", {k: got[k] for k in want} == want, got)
    expect("bad ranges are blocked", got["0x0"] == got["0x5"] == "blocked", got)
    for b in ("gcc_O2", "gcc_tail", "clang_O2"):
        i = dp.PEImage(B / f"{b}.exe")
        rs = [(f.begin, f.end) for f in i.runtime_functions]
        rep, opp = dp.check_ranges(i, rs), dp.opportunities(i, rs)
        expect(f"{b}: strict class equals strict reports", [r.compatible for r in rep] == [o["class"] == "strict" for o in opp])
        expect(f"{b}: a reused strict analyzer gives the same classes", dp.opportunities(i, rs, dp.cb.CombinedAnalyzer(i)) == opp)
        n = {}
        for o in opp:
            n[o["class"]] = n.get(o["class"], 0) + 1
        print(f"  {b} ranges: {n}")
        expect(f"{b}: nothing else in the way", "blocked" not in n and n.get("calls_only"), n)

    # ---- the layer below: same results where nothing new is proven, and still refusing by itself ----
    low = dp._private_precision()
    for path, new in (("precision/build/same_calls", set()), ("precision/build/same_vm", set()), ("precision/build/same_bitops", set()),
                      ("precision/build/gcc_O2", set()), ("precision/build/clang_sse", set()), ("call-targets/build/bad_gcc", None)):
        p = ROOT / f"{path}.dll"
        if not p.exists():
            print(f"  (skipped {path}: run its run.sh first)")
            continue
        x, y = dp.PEImage(p), low.PEImage(p)
        ok_low = {e for e in y.exports if not low.check(y, exports=[e])}
        ok = {e for e in x.exports if not dp.check(x, exports=[e])}
        expect(f"{path}: nothing lost", ok_low <= ok, ok_low - ok)
        if new is None:
            print(f"  {path}: newly accepted without rules: {sorted(ok - ok_low)}")
            for e in ok - ok_low:
                expect(f"{path} {e}: every call proven", all(c["proven"] for c in dp.find_calls(x, exports=[e])))
            continue
        expect(f"{path}: nothing gained", ok == ok_low, ok - ok_low)
        rs = [(f.begin, f.end) for f in x.runtime_functions] + [(5, 3), (0, 16)]
        expect(f"{path}: same range reports", [repr(dataclasses.asdict(r)) for r in dp.check_ranges(x, rs)]
               == [repr(dataclasses.asdict(r)) for r in low.check_ranges(y, rs)])
        u = dp.translate(x, exports=sorted(ok), prefix="q_", header_name="q.h")
        v = low.translate(y, exports=sorted(ok), prefix="q_", header_name="q.h")
        expect(f"{path}: same C", u.c_source == v.c_source)
        expect(f"{path}: header only gains addresses", [t for t in u.h_source.splitlines() if "addr_" not in t and "guest addresses" not in t] == v.h_source.splitlines())
    expect("precision itself still refuses", codes(low.check(B / "gcc_O2.exe", exports=["st_fold"])) & {"indirect_branch"})

    # ---- subclassing as ../linked-coverage does ----
    class Bounded(dp.cb.CombinedAnalyzer):
        def function(self, rva):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    for i in (im, a, dp.PEImage(B / "clang_O2.exe")):
        x, y = Bounded(i), dp.Analyzer(i)
        for rva in i.exports.values():
            f, g = ([(q.rva, q.issues, sorted(q.data), q.targets) for q in an.closure([rva])] for an in (x, y))
            expect(f"0x{rva:x}: subclass agrees", repr(f) == repr(g))

    # ---- command line and isolation ----
    (B / "rules.json").write_text(json.dumps({hex(site): ["cb_add", hex(im.exports["cb_mul"])]}))
    run = lambda *o: subprocess.run([sys.executable, "dispatch.py", str(B / "gcc_O2.exe"), "--export", "dp_apply", *o], cwd=HERE, capture_output=True, text=True)  # noqa: E731
    r, q = run("--check"), run("--check", "--conditional", str(B / "rules.json"))
    expect("command line", r.returncode == 1 and q.returncode == 0 and "with these rules" in q.stdout, (r, q))
    tail = "assert not dispatch.check('build/analysis/gcc_O2.exe', exports=['st_fold'])\nassert precision.check('build/analysis/gcc_O2.exe', exports=['st_fold'])\n"
    for order in ("import precision\nimport dispatch\n", "import dispatch\nimport precision\n"):
        r = subprocess.run([sys.executable, "-c", "import sys\nsys.path[:0] = ['.', '../precision']\np = list(sys.path)\n" + order
                            + "assert sys.path == p\n" + tail], cwd=HERE, capture_output=True, text=True)
        expect("import order", r.returncode == 0, r.stderr[-300:])


def pairs(same):
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()  # noqa: E731
    ran = 0
    for b in BUILDS:
        exe = B / f"{b}.exe"
        for mode in ("", "_strict"):
            for tag in ("", "_san", "_base"):
                name = b + mode + tag
                want = json.loads((B / f"{name}.json").read_text())["pe_sha256"]
                expect(f"{name}: SHA-256 of the .exe", sha(exe) == want, (sha(exe), want))
                r = subprocess.run([str(B / name), str(exe), "200"], capture_output=True, text=True)
                expect(f"{name}: runs", r.returncode == 0, r.stdout + r.stderr[-300:])
                ran += r.returncode == 0
        if same:
            expect(f"{b}: linked again, same bytes", sha(exe) == sha(B / "analysis" / exe.name))
        # the guard itself: one changed byte in the unused DOS header is still refused, by both modes
        data = bytearray(exe.read_bytes())
        data[0x20] ^= 1
        (B / "altered.bin").write_bytes(data)
        for mode in ("", "_strict"):
            r = subprocess.run([str(B / (b + mode)), str(B / "altered.bin"), "1"], capture_output=True, text=True)
            expect(f"{b}{mode}: altered file refused", r.returncode == 2 and "SHA-256 mismatch" in r.stdout, r)
    (B / "altered.bin").unlink()
    print(f"  {ran} of {6 * len(BUILDS)} native binaries match their .exe and run")


if sys.argv[1] == "native":
    native(sys.argv[2:])
elif sys.argv[1] == "pairs":
    pairs("same" in sys.argv)
else:
    analysis()
print(f"  {' '.join(sys.argv[1:])}: {passed}/{passed + failed} checks passed")
sys.exit(failed != 0)
