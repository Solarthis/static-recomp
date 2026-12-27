"""Tests for call_targets.py. Run through run.sh.
    native BUILD...   translate the provable exports, check which are refused, compare natively with the source
    analysis          refusals, unchanged behaviour without pointer calls, subclassing, module isolation
    corruption        altered files"""
import dataclasses
import pathlib
import random
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import call_targets as ct  # noqa: E402

B, ROOT = HERE / "build", HERE.parent
BUILDS = [f"gcc_{o}" for o in ("O1", "O2", "O3", "Os")] + [f"clang_{o}" for o in ("O0", "O1", "O2", "Os")]
# correct programs whose machine code does not carry a proof this version understands
REFUSED = {
    "clang_O0": {"ct_loop", "ct_methods", "ct_offset", "ct_repeat"},     # index or pointer only in memory across calls
    **{f"clang_{o}": {"ct_holes"} for o in ("O1", "O2", "Os")},         # null entries skipped with a bit mask
}
CONSTANT = {"ct_constant", "ct_choice", "ct_repeat"}
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:400]}")


def run(cmd, **kw):
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def native(builds):
    san = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
    for b in builds:
        im = ct.PEImage(B / f"{b}.dll")
        good = [e for e in sorted(im.exports) if not ct.check(im, exports=[e])]
        expect(f"{b}: refused exports", set(im.exports) - set(good) == REFUSED.get(b, set()), good)
        flags = [f"-DHAVE_{e}" for e in good]
        for tag, extra, opt, rounds in (("", [], True, 60000), ("_san", san, True, 8000), ("_base", [], False, 8000)):
            ct.build(im, [HERE / "harness.c"], B / (b + tag), exports=good, flags=flags + extra, optimize=opt)
            r = subprocess.run([str(B / (b + tag)), str(B / f"{b}.dll"), str(rounds)], capture_output=True, text=True)
            print((r.stdout + r.stderr[-600:]).replace(str(B) + "/", "").rstrip())
            expect(f"{b}{tag}: native comparison", r.returncode == 0, r.returncode)
        m = ct.translate(im, exports=good).manifest
        src = ct.translate(im, exports=good).c_source
        kinds = {}
        for c in m["pointer_calls"]:
            kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
            for t in c["targets"]:
                expect(f"{b}: target is a translated function", f"static void fn_{t[2:]}(" in src
                       and f"case 0x{im.image_base + int(t, 16):x}ULL: fn_{t[2:]}(ctx, mem" in src, t)
        expect(f"{b}: all proven, both kinds used", all(c["proven"] for c in m["pointer_calls"]) and len(kinds) == 2, kinds)
        for e in CONSTANT & set(good):
            fn = ct.Analyzer(im).function(im.exports[e])
            expect(f"{b} {e}: constant targets", {p.kind for p in fn.pointer_calls.values()} == {"constant"})
        print(f"  {b}: {len(good)} of {len(im.exports)} exports, pointer calls {kinds}")


def link(name, asm, count, extra=()):
    run(["clang", "-target", "x86_64-pc-windows-msvc", "-c", "-x", "assembler", "-", "-o", B / f"{name}.obj"], input=asm, text=True)
    run(["lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/ignore:4108", f"/out:{B / name}.dll", B / f"{name}.obj",
         *extra, *(f"/export:v{n}" for n in range(count))])
    return ct.PEImage(B / f"{name}.dll")


# Hand-written variants. p0..p3: callees with .pdata; leaf: callee without; t{n}: the variant's table.
GO = "cmp ecx, 3\nja d{n}\nmov eax, ecx\n"
LEA = "lea r9, [rip + t{n}]\n"
CALL = LEA + "call qword ptr [r9 + rax*8]\n"
TAB = ".quad p0, p1, p2, p3\n.quad 0x1234, 0x1234\n"
R, D = ".section .rdata,\"dr\"\n", ".data\n"
GOOD = {
    "constant": ("lea rax, [rip + p1]\ncall rax\n", TAB, R),
    "constant through copies and the stack": ("lea rax, [rip + p1]\nmov [rsp + 32], rax\nmov r10, [rsp + 32]\ncall r10\n", TAB, R),
    "one of two": ("lea rax, [rip + p1]\nlea r9, [rip + p2]\ntest ecx, ecx\ncmove rax, r9\ncall rax\n", TAB, R),
    "one of two by branch": ("lea rax, [rip + p1]\ntest ecx, ecx\nje s{n}\nlea rax, [rip + p2]\ns{n}: call rax\n", TAB, R),
    "table": (GO + CALL, TAB, R),
    "loaded, then called": (GO + LEA + "mov rax, [r9 + rax*8]\ncall rax\n", TAB, R),
    "called from the stack": (GO + LEA + "mov rax, [r9 + rax*8]\nmov [rsp + 32], rax\ncall qword ptr [rsp + 32]\n", TAB, R),
    "scaled masked index": ("mov eax, ecx\nand eax, 24\n" + LEA + "call qword ptr [r9 + rax]\n", TAB, R),
    "masked index": ("mov eax, ecx\nand eax, 3\n" + CALL, TAB, R),
    "one entry": ("call qword ptr [rip + t{n} + 16]\n", TAB, R),
    "null entries tested": (GO + LEA + "mov rax, [r9 + rax*8]\ntest rax, rax\nje d{n}\ncall rax\n", ".quad p0, 0, p2, 0\n", R),
    "32-bit offsets": (GO + LEA + "movsxd rax, dword ptr [r9 + rax*4]\nadd rax, r9\ncall rax\n",
                       ".long p0-t{n}, p1-t{n}, p2-t{n}, p3-t{n}\n", R),
    "exported leaf without .pdata": ("lea rax, [rip + v0]\ncall rax\n", TAB, R),
}
BAD = {
    "argument": ("call rcx\n", TAB, R),
    "pointer in caller memory": ("call qword ptr [rcx + 8]\n", TAB, R),
    "stack argument": ("call qword ptr [rsp + 80]\n", TAB, R),
    "writable pointer": ("call qword ptr [rip + t{n}]\n", TAB, D),
    "writable table": (GO + CALL, TAB, D),
    "table in code": (GO + CALL, TAB, ".text\n"),
    "no check": ("mov eax, ecx\n" + CALL, TAB, R),
    "mask too wide": ("mov eax, ecx\nand eax, 56\n" + LEA + "call qword ptr [r9 + rax]\n", TAB, R),
    "mask not a multiple of eight": ("mov eax, ecx\nand eax, 28\n" + LEA + "call qword ptr [r9 + rax]\n", TAB, R),
    "bound too large by one": ("cmp ecx, 4\nja d{n}\nmov eax, ecx\n" + CALL, TAB, R),
    "signed check": ("cmp ecx, 3\njg d{n}\nmovsxd rax, ecx\n" + CALL, TAB, R),
    "other register checked": ("cmp edx, 3\nja d{n}\nmov eax, ecx\n" + CALL, TAB, R),
    "changed after the check": (GO + "add eax, 1\n" + CALL, TAB, R),
    "upper half not cleared": ("cmp ecx, 3\nja d{n}\nmov rax, rcx\n" + CALL, TAB, R),
    "null entry not tested": (GO + CALL, ".quad p0, 0, p2, p3\n", R),
    "null test on another register": (GO + LEA + "mov rax, [r9 + rax*8]\ntest rdx, rdx\nje d{n}\ncall rax\n", ".quad p0, 0, p2, p3\n", R),
    "null test, wrong branch": (GO + LEA + "mov rax, [r9 + rax*8]\ntest rax, rax\njne d{n}\ncall rax\n", ".quad p0, 0, p2, p3\n", R),
    "null test on the low half": (GO + LEA + "mov rax, [r9 + rax*8]\ntest eax, eax\nje d{n}\ncall rax\n", ".quad p0, 0, p2, p3\n", R),
    "entry inside a function": (GO + CALL, ".quad p0, p1, p2 + 4, p3\n", R),
    "entry in data": (GO + CALL, ".quad p0, p1, state, p3\n", R),
    "entry without relocation": (GO + CALL, ".quad p0, p1, 0x180001000, p3\n", R),
    "relocated entry read off by four": (GO + LEA + "call qword ptr [r9 + rax*8 + 4]\n", TAB, R),
    "half of a pointer": (GO + LEA + "mov eax, dword ptr [r9 + rax*8]\ncall rax\n", TAB, R),
    "leaf without any record": (GO + CALL, ".quad p0, p1, leaf, p3\n", R),
    "constant leaf without any record": ("lea rax, [rip + leaf]\ncall rax\n", TAB, R),
    "import slot": ("call qword ptr [rip + __imp_ext_fn]\n", TAB, R),
    "import loaded, then called": ("mov rax, [rip + __imp_ext_fn]\ncall rax\n", TAB, R),
    "entry is an import thunk": (GO + CALL, ".quad p0, p1, thunk, p3\n", R),
    "address inside a function": ("lea rax, [rip + p1 + 4]\ncall rax\n", TAB, R),
    "address changed": ("lea rax, [rip + p1]\nadd rax, rcx\ncall rax\n", TAB, R),
    "volatile register after a call": ("lea r10, [rip + p1]\ncall p0\ncall r10\n", TAB, R),
    "stack copy after a call": ("lea rax, [rip + p1]\nmov [rsp + 32], rax\ncall p0\ncall qword ptr [rsp + 32]\n", TAB, R),
    "stack copy overwritten through a pointer": ("lea rax, [rip + p1]\nmov [rsp + 32], rax\nmov [rdx], rcx\ncall qword ptr [rsp + 32]\n", TAB, R),
    "one path sets another value": ("lea rax, [rip + p1]\ntest ecx, ecx\nje s{n}\nmov rax, rdx\ns{n}: call rax\n", TAB, R),
    "cmov with an unknown value": ("lea rax, [rip + p1]\ntest ecx, ecx\ncmove rax, rdx\ncall rax\n", TAB, R),
    "callee cannot be translated": (GO + CALL, ".quad p0, p1, odd, p3\n", R),
    "no shadow space": ("add rsp, 32\nlea rax, [rip + p1]\ncall rax\nsub rsp, 32\n", TAB, R),
    "misaligned stack": ("push rcx\nlea rax, [rip + p1]\ncall rax\npop rcx\n", TAB, R),
    "flags after the call": ("lea rax, [rip + p1]\ncmp ecx, 3\ncall rax\nja d{n}\n", TAB, R),
    "indirect tail jump": ("add rsp, 40\nlea rax, [rip + p1]\njmp rax\n", TAB, R),
    "indirect tail jump through a table": (GO + LEA + "add rsp, 40\njmp qword ptr [r9 + rax*8]\n", TAB, R),
    "function address stored, not called": ("lea rax, [rip + p1]\nmov [rcx], rax\n", TAB, R),
    "function address passed on": ("lea rcx, [rip + p1]\ncall taker\n", TAB, R),
    "function address read as data": ("lea rax, [rip + p1]\nmov eax, [rax]\n", TAB, R),
}
INDIRECT = {"indirect_branch", "code_address", "mutable_data", "loader_data"}
OTHER = {"callee cannot be translated": "unsupported", "no shadow space": "stack_abi", "misaligned stack": "stack_abi",
         "flags after the call": "undefined_flags"}


def proc(name, body, stack=0):
    pro, epi = (f"sub rsp, {stack}\n.seh_stackalloc {stack}\n", f"add rsp, {stack}\n") if stack else ("", "")
    return (f".globl {name}\n.p2align 4, 0xCC\n.def {name}; .scl 2; .type 32; .endef\n.seh_proc {name}\n{name}:\n{pro}"
            f".seh_endprologue\n{body.replace('@epi', epi)}ret\n.seh_endproc\n")


def variants():
    asm = ".intel_syntax noprefix\n.data\n.p2align 3\nstate: .quad 2, 0\n.text\n"
    for i in range(4):
        asm += proc(f"p{i}", f"lea rax, [rdx + rdx*4 + {i}]\nadd rax, 1\n")
    asm += proc("odd", "cpuid\n") + proc("taker", "call rcx\n@epi", 40)
    asm += ".p2align 4, 0xCC\nthunk: jmp qword ptr [rip + __imp_ext_fn]\n.p2align 4, 0xCC\nleaf: lea eax, [rdx + 7]\nret\n"
    asm += ".globl v0\n.p2align 4, 0xCC\n.def v0; .scl 2; .type 32; .endef\nv0: lea eax, [rdx + 9]\nret\n"
    every = [(k, True, *v) for k, v in GOOD.items()] + [(k, False, *v) for k, v in BAD.items()]
    for n, (_, _, code, table, sect) in enumerate(every, 1):
        asm += (".text\n" + proc(f"v{n}", code + "d{n}: @epi", 40) + f"{sect}.p2align 3\nt{{n}}: {table}").replace("{n}", str(n))
    (B / "ext.def").write_text("LIBRARY ext.dll\nEXPORTS\n  ext_fn\n")
    run(["x86_64-w64-mingw32-dlltool", "-d", B / "ext.def", "-l", B / "ext.lib"])
    im = link("variants", asm, len(every) + 1, [B / "ext.lib"])
    for n, (name, good, *_) in enumerate(every, 1):
        got = ct.check(im, exports=[f"v{n}"])
        codes = {i.code for i in got}
        if good:
            calls = ct.find_calls(im, exports=[f"v{n}"])
            expect(f"accepted: {name}", not got and calls and all(c["proven"] for c in calls), got)
            if not got:
                run(["clang", *ct.CFLAGS, "-fsyntax-only", "-x", "c", "-"], text=True,
                    input=ct.translate(im, exports=[f"v{n}"]).c_source)
        else:
            expect(f"refused: {name}", codes & ({OTHER[name]} if name in OTHER else INDIRECT), got)
    print(f"  hand-written variants: {len(GOOD)} accepted, {len(BAD)} refused")
    return im, every


def analysis():
    im, every = variants()
    # ---- compiled programs without a proof ----
    for b in ("bad_gcc", "bad_clang"):
        bad = ct.PEImage(B / f"{b}.dll")
        for e in bad.exports:
            got = {i.code for i in ct.check(bad, exports=[e])}
            expect(f"{b} {e}", not got if e == "good_direct" else got & (INDIRECT | {"loader_reloc"}), got)
    # GCC and Clang without the CFG table: leaf callees without .pdata have no recorded start
    plain = ct.PEImage(B / "no_record.dll")
    why = [c.get("reason", "") for c in ct.find_calls(plain, exports=["ct_table"])]
    expect("leaf callees need a record", why and all("leaf without .pdata" in w for w in why), why)
    expect("no CFG table, no entries", not ct.guard_functions(plain) and ct.guard_functions(ct.PEImage(B / "clang_O2.dll")))

    # ---- same results as the switch adapter where there is no pointer call ----
    ad = ct._private_adapter()
    now_proven = {"bad_function_table"}      # a constant table with a checked index: what this extension is for
    for name in ("same_vm", "same_bitops", "same_bad", "same_switch"):
        a, p = ct.PEImage(B / f"{name}.dll"), ad.PEImage(B / f"{name}.dll")
        ranges = [(f.begin, f.end) for f in a.runtime_functions if f.begin not in {a.exports.get(e) for e in now_proven}]
        ranges += [(5, 3), (0, 16)]
        x, y = ct.check_ranges(a, ranges), ad.check_ranges(p, ranges)

        def text(r):
            d = {f.name: getattr(r, f.name) for f in dataclasses.fields(r)}
            d["issues"], d["callee_issues"] = ([i for i in d[k] if i.code != ct.CALL_ISSUE] for k in ("issues", "callee_issues"))
            return repr(d)
        expect(f"{name}: same range reports", list(map(text, x)) == list(map(text, y)))
        good = [e for e in a.exports if not ad.check(p, exports=[e])]
        expect(f"{name}: same accepted exports", set(good) == {e for e in a.exports if not ct.check(a, exports=[e])} - now_proven)
        if good:
            u, v = (t.translate(i, exports=good, prefix="q_", header_name="q.h") for t, i in ((ct, a), (ad, p)))
            expect(f"{name}: same C", (u.c_source, u.h_source) == (v.c_source, v.h_source))
        print(f"  {name}: {len(good)} of {len(a.exports)} exports, same as the switch adapter")
    old = {i.code for i in ad.check(B / "gcc_O2.dll", exports=["ct_table"])}
    expect("the adapter itself still refuses pointer calls", old == {"indirect_branch"}, old)

    # ---- check_ranges reaches the callees ----
    g = ct.PEImage(B / "gcc_O2.dll")
    rf = g.runtime_function(g.exports["ct_table"])
    rep = ct.check_ranges(g, [(rf.begin, rf.end)])[0]
    calls = ct.find_calls(g, ranges=[(rf.begin, rf.end)])
    expect("range report", rep.compatible and len(rep.callees) == 8 == len(calls[0]["targets"]), rep)
    n = next(i for i, v in enumerate(every, 1) if v[0] == "callee cannot be translated")
    rf = im.runtime_function(im.exports[f"v{n}"])
    rep = ct.check_ranges(im, [(rf.begin, rf.end)])[0]
    expect("a bad callee is reported as such", rep.self_compatible and not rep.compatible
           and {i.code for i in rep.callee_issues} == {"unsupported"}, rep)
    try:
        ct.build(im, ["harness.c"], B / "must_not_exist", exports=[f"v{n}"])
        expect("refused build raises", False)
    except ct.LiftError:
        expect("refused build writes nothing", not list(B.glob("must_not_exist*")))

    # ---- subclassing as ../linked-coverage does: details dropped after analysis; a looser data rule changes nothing here ----
    class Bounded(ct.cb.CombinedAnalyzer):
        def function(self, rva):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    class Permissive(ct.cb.CombinedAnalyzer):
        def _data_problem(self, rva, size):
            return None

    for b in (B / "gcc_O2.dll", B / "clang_O2.dll", B / "variants.dll"):
        i = ct.PEImage(b)
        x, y = Bounded(i), ct.Analyzer(i)
        for rva in i.exports.values():
            f, g = ([(q.rva, q.issues, sorted(q.data), q.targets, q.pointer_calls) for q in an.closure([rva])] for an in (x, y))
            expect(f"{b.name} 0x{rva:x}: subclass agrees", repr(f) == repr(g))
    for n, v in enumerate(every, 1):
        if v[0].startswith("writable"):
            fn = Permissive(im).function(im.exports[f"v{n}"])
            expect(f"permissive subclass: {v[0]}", "indirect_branch" in {i.code for i in fn.issues}, fn.issues)

    # ---- isolation ----
    tail = ("assert not ct.check('build/gcc_O2.dll', exports=['ct_table'])\n"
            "assert {i.code for i in adapter.check('build/gcc_O2.dll', exports=['ct_table'])} == {'indirect_branch'}\n")
    for order in ("import adapter\nimport call_targets as ct\n", "import call_targets as ct\nimport adapter\n"):
        r = subprocess.run([sys.executable, "-c", "import sys\nsys.path[:0] = ['.', '../switch']\np = list(sys.path)\n" + order
                            + "assert sys.path == p\n" + tail], cwd=HERE, capture_output=True, text=True)
        expect("import order", r.returncode == 0, r.stderr[-300:])


def corruption():
    rnd = random.Random(11)
    outcome, sample = {"translated": 0, "refused": 0}, []
    sources = [(B / f"{b}.dll").read_bytes() for b in ("gcc_O2", "clang_O2")]
    images = [ct.PEImage(s) for s in sources]
    names = ["ct_table", "ct_choice", "ct_methods", "ct_record", "ct_loop", "ct_tree", "ct_float"]
    slots = [{e: [int(x, 16) for c in ct.find_calls(i, exports=[e]) for x in c.get("entries", ())] for e in names} for i in images]
    for n in range(500):
        k, name = n & 1, names[n % len(names)]
        raw, im = bytearray(sources[k]), images[k]
        if n % 3 and slots[k][name]:
            rva = rnd.choice(slots[k][name])
            blob = struct.pack("<Q", rnd.choice((0, rnd.getrandbits(64), im.image_base + rnd.randrange(im.image_size),
                                                 int.from_bytes(im.read(rva, 8), "little") + rnd.randrange(-32, 32),
                                                 im.image_base + rnd.choice(im.runtime_functions).begin)))
        else:
            rva, blob = im.exports[name] + rnd.randrange(60), bytes([rnd.randrange(256)])
        s = im.section_at(rva)
        raw[rva - s.rva + s.raw_off:rva - s.rva + s.raw_off + len(blob)] = blob
        try:
            im = ct.PEImage(bytes(raw))
            an = ct.Analyzer(im)
            for f in an.closure([im.exports[name]]):
                expect(f"altered {n}: targets", all(t in an._entries() for p in f.pointer_calls.values() for t in p.targets))
            src = ct.translate(im, exports=[name]).c_source
            outcome["translated"] += 1
            if len(sample) < 8:
                sample.append(src)
        except (ct.PEError, ct.LiftError):
            outcome["refused"] += 1
        except Exception as exc:  # noqa: BLE001
            expect(f"altered {n}", False, repr(exc))
    expect("both outcomes occur", all(outcome.values()), outcome)
    for s in sample:
        run(["clang", *ct.CFLAGS, "-fsyntax-only", "-x", "c", "-"], input=s, text=True)
    print(f"  altered files: {outcome}")


part = sys.argv[1]
native(sys.argv[2:]) if part == "native" else {"analysis": analysis, "corruption": corruption}[part]()
print(f"  {' '.join(sys.argv[1:])}: {passed}/{passed + failed} passed")
sys.exit(failed != 0)
