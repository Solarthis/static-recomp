"""Tests for adapter.py: composition, refusals, unchanged output without switches, module isolation. Run through run.sh."""
import dataclasses
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adapter as ad  # noqa: E402

B, ROOT = HERE / "build", HERE.parent
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:500]}")


def codes(src, **kw):
    return {i.code for i in ad.check(src, **kw)}


def key(reports):
    """Reports as text, without the extra reason switch/ adds next to "indirect_branch"."""
    out = []
    for r in reports:
        d = {f.name: getattr(r, f.name) for f in dataclasses.fields(r)}
        for k in ("issues", "callee_issues"):
            d[k] = tuple(i for i in d[k] if i.code != ad.SWITCH_ISSUE)
        out.append(repr(d))
    return out


# a second, untouched bitops stack to compare with
plain = ad._private_stack()[1]

# ---- the connected fixture ----
SIZES = {"vm_run": 18, "vm_tick": 7, "vm_event": 8}
for b in ("vm_gcc", "vm_clang"):
    im = ad.PEImage(B / f"{b}.dll")
    for name, n in SIZES.items():
        s = ad.find_switches(im, exports=[name])
        expect(f"{b} {name}: proven", [(x["proven"], x.get("entries")) for x in s] == [(True, n)], s)
        old = {i.code for i in plain.check(plain.PEImage(B / f"{b}.dll"), exports=[name])}
        expect(f"{b} {name}: refused by plain bitops", old == {"indirect_branch"}, old)
    res = ad.translate(im)
    m = res.manifest
    ops = set(m["opcode_counts"]) & ad.BITOP_MNEMONICS
    expect(f"{b}: compiler-emitted bit operations", len(ops) >= 10, ops)
    expect(f"{b}: manifest", len(m["switches"]) == 3 and m["bitops_api_version"] == "1.1" and m["mutable_slices"], m["switches"])
    expect(f"{b}: memory limits kept", (m["mutable_page_budget_bytes"], m["mutable_virtual_cap_bytes"], m["sparse_page_size_bytes"])
           == (16 << 20, 512 << 20, 4096))
    an = ad.Analyzer(im)
    for fn in an.closure(im.exports.values()):
        for t in (t for s in fn.switches.values() for t in s.targets):
            expect(f"{b}: label emitted", res.c_source.count(f"case 0x{im.image_base + t:x}ULL: goto") >= 1
                   and t in fn.insns, hex(t))
    rf = [im.runtime_function(im.exports[n]) for n in SIZES]
    expect(f"{b}: range API", all(r.compatible for r in ad.check_ranges(im, [(r.begin, r.end) for r in rf])))
    expect(f"{b}: call graph", len(an.closure([im.exports["vm_run"]])) >= 2)

# ---- switch-free inputs: same C, same manifest, same reports, same refusals as plain bitops ----
for path in (B / "free_bitops.dll", B / "free_combined.dll", B / "bad_bitops.dll", B / "bad_combined.dll", B / "no_switch.dll"):
    a, p = ad.PEImage(path), plain.PEImage(path)
    ranges = [(f.begin, f.end) for f in a.runtime_functions] + [(5, 3), (0, 16)]
    got, want = (key(t.check_ranges(i, ranges)) for t, i in ((ad, a), (plain, p)))
    diff = [(g, w) for g, w in zip(got, want) if g != w]
    expect(f"{path.name}: same range reports", len(got) == len(want) and not diff, diff[:1])
    good = 0
    for name in a.exports:
        got, want = ad.check(a, exports=[name]), plain.check(p, exports=[name])
        if any(i.code == "indirect_branch" for i in want):     # adds the reason, still refused
            expect(f"{path.name} {name}: indirect jump stays refused", "indirect_branch" in {i.code for i in got}, got)
            got = [i for i in got if i.code != ad.SWITCH_ISSUE]
        expect(f"{path.name} {name}: same issues", repr(got) == repr(want), (got, want))
        if not want:
            good += 1
            x, y = (t.translate(i, exports=[name], prefix="q_", header_name="q.h") for t, i in ((ad, a), (plain, p)))
            expect(f"{path.name} {name}: same C", (x.c_source, x.h_source) == (y.c_source, y.h_source))
            expect(f"{path.name} {name}: same manifest", x.manifest["switches"] == [] and all(
                x.manifest[k] == v for k, v in y.manifest.items() if k not in ("translator", "api_version")))
    expect(f"{path.name}: has inputs", good or path.name.startswith("bad"))
    print(f"  {path.name}: {len(a.exports)} exports, {good} translated, identical to plain bitops")

# ---- hand-written variants: bit operations, writable globals and imports next to a switch ----
LOAD = "lea r8, [rip + t{n}]\nmovsxd rax, dword ptr [r8 + rax*4]\nadd rax, r8\njmp rax\n"
GO = "cmp ecx, 3\nja d{n}\nmov eax, ecx\n"
BODY = ("a{n}: lea eax, [rdx + 1]\nret\nb{n}: rorx eax, edx, 7\nret\nc{n}: popcnt eax, edx\nret\n"
        "e{n}: blsr eax, edx\nret\nd{n}: xor eax, eax\nret\n")
R, D = ".section .rdata,\"dr\"\n", ".data\n"
TABLE = ".p2align 2\nt{n}: .long a{n}-t{n}, b{n}-t{n}, c{n}-t{n}, e{n}-t{n}\n"
G = "dword ptr [rip + state]"
V = [  # name, accepted, code, table section
    ("bit operation before the check", 1, "rorx ecx, ecx, 3\n" + GO + LOAD, R),
    ("bit operation between check and load", 1, GO + "bswap edx\nmulx r10, r11, rdx\n" + LOAD, R),
    ("masked bit operation result", 1, "bextr eax, ecx, edx\nand eax, 3\n" + LOAD, R),
    ("global read once, then checked", 1, f"mov ecx, {G}\n" + GO + LOAD, R),
    ("global written after the check", 1, GO + f"mov {G}, edx\n" + LOAD, R),
    ("shlx keeps the flags", None, "cmp ecx, 3\nshlx r9d, edx, edx\nja d{n}\nmov eax, ecx\n" + LOAD, R),
    ("global without a check", 0, f"mov eax, {G}\n" + LOAD, R),
    ("global checked, then read again", 0, f"cmp {G}, 3\nja d{{n}}\nmov eax, {G}\n" + LOAD, R),
    ("writable table", 0, GO + LOAD, D),
    ("unchecked bit operation result", 0, "bextr eax, ecx, edx\n" + LOAD, R),
    ("unchecked popcnt", 0, "popcnt eax, ecx\n" + LOAD, R),
    ("andn replaces the flags", 0, "cmp ecx, 3\nandn r9d, edx, edx\nja d{n}\nmov eax, ecx\n" + LOAD, R),
    ("bt replaces the carry", 0, "cmp ecx, 4\nbt edx, 5\njae d{n}\nmov eax, ecx\n" + LOAD, R),
    ("bts changes the index", 0, GO + "bts eax, 9\n" + LOAD, R),
    ("btr changes the index", 0, GO + "btr eax, edx\n" + LOAD, R),
    ("bswap changes the index", 0, GO + "bswap eax\n" + LOAD, R),
    ("mulx high half overwrites the index", 0, GO + "mulx rax, r11, rcx\n" + LOAD, R),
    ("mulx low half overwrites the index", 0, GO + "mulx r11, rax, rcx\n" + LOAD, R),
    ("mulx overwrites the table base", 0, GO + LOAD.replace("movsxd", "mulx r8, r11, rcx\nmovsxd"), R),
    ("movbe loads the index", 0, GO + "movbe eax, dword ptr [rdx]\n" + LOAD, R),
    ("target from a global", 0, "jmp qword ptr [rip + state]\n", R),
    ("target from a global through a register", 0, "mov rax, qword ptr [rip + state]\njmp rax\n", R),
    ("call through a global", 0, "sub rsp, 40\ncall qword ptr [rip + state]\nadd rsp, 40\nret\n", R),
    ("imported function called", 0, "sub rsp, 40\ncall qword ptr [rip + __imp_ext_fn]\nadd rsp, 40\nret\n", R),
    ("imported function jumped to", 0, "jmp qword ptr [rip + __imp_ext_fn]\n", R),
    ("import slot read as data", 0, "mov rcx, qword ptr [rip + __imp_ext_fn]\n" + GO + LOAD, R),
    ("import called from a case", 0, GO + LOAD, R),
]
asm = ".intel_syntax noprefix\n.data\n.p2align 3\nstate: .quad 2, 0\n"
for n, (name, _, code, sect) in enumerate(V):
    body = BODY
    if name == "import called from a case":
        body = body.replace("popcnt eax, edx", "jmp qword ptr [rip + __imp_ext_fn]")
    asm += (f".text\n.globl v{n}\n.p2align 4, 0xCC\n.def v{n}; .scl 2; .type 32; .endef\nv{n}:\n{code}{body}{sect}{TABLE}"
            .replace("{n}", str(n)))
(B / "ext.def").write_text("LIBRARY ext.dll\nEXPORTS\n  ext_fn\n")
subprocess.run(["x86_64-w64-mingw32-dlltool", "-d", str(B / "ext.def"), "-l", str(B / "ext.lib")], check=True)
subprocess.run(["clang", "-target", "x86_64-pc-windows-msvc", "-march=haswell", "-c", "-x", "assembler", "-", "-o",
                str(B / "vm_variants.obj")], input=asm, text=True, check=True)
subprocess.run(["lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/ignore:4108", f"/out:{B / 'vm_variants.dll'}",
                str(B / "vm_variants.obj"), str(B / "ext.lib"), *(f"/export:v{n}" for n in range(len(V)))], check=True)
im = ad.PEImage(B / "vm_variants.dll")
for n, (name, good, *_) in enumerate(V):
    got = ad.check(im, exports=[f"v{n}"])
    if good:
        expect(f"accepted: {name}", not got, got)
        ad.translate(im, exports=[f"v{n}"])
    elif good is None:                                      # correct program; refusing it is allowed, mistranslating is not
        print(f"  {name}: {'refused (conservative)' if got else 'accepted'}")
    else:
        expect(f"refused: {name}", got, got)
        if "import" not in name:
            expect(f"refused as an indirect transfer: {name}", {i.code for i in got} & {"indirect_branch", "indirect_call"}, got)
        try:
            ad.translate(im, exports=[f"v{n}"])
            expect(f"translate raises: {name}", False)
        except ad.LiftError:
            pass
print(f"  hand-written variants: {len(V)}")
try:
    ad.build(B / "vm_variants.dll", ["harness_vm.c"], B / "must_not_exist")
    expect("refused build raises", False)
except ad.LiftError:
    expect("refused build writes nothing", not list(B.glob("must_not_exist*")))

# bit operations with no exact translation stay refused by bitops itself
odd = [("lock bts dword ptr [rcx], 3", 0), ("bt dword ptr [rcx], edx", 0), ("bt ecx, edx\njs 1f\n1:", 0), ("bt ecx, edx\njb 1f\n1:", 1)]
asm = ".intel_syntax noprefix\n.text\n" + "".join(f".globl o{n}\n.p2align 4, 0xCC\n.def o{n}; .scl 2; .type 32; .endef\no{n}:\n{c}\nret\n" for n, (c, _) in enumerate(odd))
subprocess.run(["clang", "-target", "x86_64-pc-windows-msvc", "-c", "-x", "assembler", "-", "-o", str(B / "odd.obj")], input=asm, text=True, check=True)
subprocess.run(["lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", f"/out:{B / 'odd.dll'}", str(B / "odd.obj"),
                *(f"/export:o{n}" for n in range(len(odd)))], check=True)
for n, (code, good) in enumerate(odd):
    expect(f"{code!r}", bool(codes(B / "odd.dll", exports=[f"o{n}"])) != bool(good), codes(B / "odd.dll", exports=[f"o{n}"]))


# ---- the pattern used by linked-coverage: subclass cb.CombinedAnalyzer, looser data rule, instructions dropped after analysis ----
class Bounded(ad.cb.CombinedAnalyzer):
    def _data_problem(self, rva, size):
        return super()._data_problem(rva, size)

    def function(self, rva):
        fn = self.functions.get(rva)
        if fn is None:
            fn = super().function(rva)
            fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
        return fn


class Permissive(ad.cb.CombinedAnalyzer):
    def _data_problem(self, rva, size):
        return None


for b in ("vm_gcc", "vm_clang", "vm_variants"):
    im = ad.PEImage(B / f"{b}.dll")
    x, y = Bounded(im), ad.Analyzer(im)
    for rva in im.exports.values():
        f, g = ([(q.rva, q.issues, sorted(q.data), sorted(q.targets), [s.to_dict() for s in q.switches.values()])
                 for q in an.closure([rva])] for an in (x, y))
        expect(f"{b} 0x{rva:x}: subclass agrees", repr(f) == repr(g))
n = [v[0] for v in V].index("writable table")
fn = Permissive(im).function(im.exports[f"v{n}"])
expect("a permissive subclass cannot make a writable table trusted", {i.code for i in fn.issues} >= {"indirect_branch"}, fn.issues)

# ---- isolation: any import order, siblings keep refusing, nothing is left behind, no double installation ----
expect("plain bitops unaffected", {i.code for i in plain.check(B / "vm_gcc.dll", exports=["vm_run"])} == {"indirect_branch"})
try:
    ad.jump_tables.install(ad.linked, ad.cb.CombinedAnalyzer)
    expect("second install raises", False)
except RuntimeError:
    expect("second install raises", True)
LINES = {"adapter": "import adapter", "translate": "import translate as tr", "bitops": "import bitops", "combined": "import combine"}
TAIL = """
import adapter, bitops, combine
f = "build/vm_gcc.dll"
assert not adapter.check(f)
assert {i.code for i in bitops.check(f, exports=["vm_run"])} == {"indirect_branch"}
assert "indirect_branch" in {i.code for i in combine.check(f, exports=["vm_run"])}
import translate as t2
assert not t2.check("build/gcc_O2.dll")
"""
for order in (("adapter", "translate", "bitops", "combined"), ("combined", "bitops", "translate", "adapter"), ("bitops", "adapter", "combined", "translate")):
    code = ("import sys\nsys.path[:0] = ['.', '../bitops', '../combined']\n" + "\n".join(LINES[o] for o in order) + TAIL)
    r = subprocess.run([sys.executable, "-c", code], cwd=HERE, capture_output=True, text=True)
    expect(f"import order {order}", r.returncode == 0, r.stderr[-400:])
r = subprocess.run([sys.executable, "-c", "import sys; m = set(sys.modules); p = list(sys.path); import adapter\n"
                    "assert sys.path == p, set(sys.path) - set(p)"], cwd=HERE, capture_output=True, text=True)
expect("sys.path unchanged by the import", r.returncode == 0, r.stderr[-300:])

print(f"  adapter: {passed}/{passed + failed} passed")
sys.exit(failed != 0)
