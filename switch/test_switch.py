"""Acceptance, refusal and corruption tests for switch/. Run through run.sh."""
import pathlib
import random
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import translate as tr  # noqa: E402

B = HERE / "build"
passed = failed = 0
BUILDS = [f"gcc_{o}" for o in ("O1", "O2", "O3", "Os")] + [f"clang_{o}" for o in ("O0", "O1", "O2", "Os")]


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:400]}")


def codes(src, **kw):
    return {i.code for i in tr.check(src, **kw)}


def cases():
    # ---- real compiler output: every switch is proven, with the case counts of the source ----
    # compilers may add a leading default entry, or test a single label before the table
    LABELS = {"sw_dense": {10}, "sw_negative": {9}, "sw_masked": {7, 8}, "sw_wide": {8}, "sw_top": {8}, "sw_lowest": {7},
              "sw_short": {7, 9}, "sw_nested": {6, 7}, "sw_float": {9}, "sw_tail": {7, 8}, "sw_large": {200}}
    for b in BUILDS:
        im = tr.PEImage(B / f"{b}.dll")
        found = tr.find_switches(im)
        expect(f"{b}: all proven", found and all(s["proven"] for s in found), found)
        for name, sizes in LABELS.items():
            got = {s["entries"] for s in tr.find_switches(im, exports=[name])}
            expect(f"{b} {name}: table sizes", got and got <= sizes, got)
        an = tr.Analyzer(im)
        for fn in an.closure(im.exports.values()):
            for s in fn.switches.values():
                expect(f"{b}: labels are instructions of this function", all(t in fn.insns and t in fn.stmts for t in s.targets))
        expect(f"{b}: manifest", tr.translate(im).manifest["switches"] == found)
        rf = im.runtime_function(im.exports["sw_dense"])
        expect(f"{b}: range API", not rf or tr.check_ranges(im, [(rf.begin, rf.end)])[0].compatible)

    # ---- the unmodified library still refuses them, and this one changes nothing for code without switches ----
    spec_dir = HERE.parent / "integrated"
    sys.path.insert(0, str(spec_dir))
    plain = tr._load("_plain_integrated", spec_dir / "translate.py")
    expect("integrated/ unchanged", {"indirect_branch"} == {i.code for i in plain.check(B / "gcc_O2.dll", exports=["sw_dense"])})
    other = B / "no_switch.dll"
    expect("same output without switches", tr.translate(other).c_source == plain.translate(other).c_source)

    # ---- the add-on also fits ../combined, which has its own analyzer ----
    cb = tr._load("_switch_combined", HERE.parent / "combined" / "combine.py")
    before = {i.code for i in cb.check(B / "gcc_O2.dll", exports=["sw_interpret"])}
    cb.CombinedAnalyzer = tr.jump_tables.install(cb.linked, cb.CombinedAnalyzer)
    after = cb.check(B / "gcc_O2.dll", exports=["sw_interpret"])
    expect("combined/ with the add-on", "indirect_branch" in before and not after, (before, after))
    expect("combined/ emits the switch", "case 0x" in cb.translate(B / "gcc_O2.dll", exports=["sw_interpret"]).c_source)

    # ---- compiled code that must stay refused ----
    for b in ("bad_gcc", "bad_clang"):
        im = tr.PEImage(B / f"{b}.dll")
        for name in im.exports:
            got = codes(im, exports=[name])
            expect(f"{b} {name}", got == set() if name.startswith("good") or (b, name) == ("bad_gcc", "modulo") else "indirect_branch" in got, got)
    split = {n for n in tr.PEImage(B / "gcc_split.dll").exports if codes(B / "gcc_split.dll", exports=[n])}
    expect("GCC cold-section splitting is refused, not mistranslated", split and "sw_dense" not in split, split)

    # ---- hand-written variants of one switch, each with one flaw. t: table of 4 entries; case bodies follow. ----
    LOAD = "lea r8, [rip + t{n}]\nmovsxd rax, dword ptr [r8 + rax*4]\nadd rax, r8\njmp rax\n"
    CHECK = "cmp ecx, 3\nja d{n}\nmov eax, ecx\n"
    BODY = ("a{n}: lea eax, [rdx + 1]\nret\nb{n}: lea eax, [rdx + rdx*2]\nret\nc{n}: mov eax, edx\nnot eax\nret\n"
            "e{n}: mov eax, 0x12345678\nret\nd{n}: xor eax, eax\nret\n")
    TABLE = ".p2align 2\nt{n}: .long a{n}-t{n}, b{n}-t{n}, c{n}-t{n}, e{n}-t{n}\n.long 0x7F000000, 0x7F000000\n"
    R, D, T = ".section .rdata,\"dr\"\n", ".data\n", ""
    GOOD = {
        "plain": CHECK + LOAD,
        "jae": "cmp ecx, 4\njae d{n}\nmov eax, ecx\n" + LOAD,
        "jbe over": "cmp ecx, 3\njbe g{n}\nxor eax, eax\nret\ng{n}: mov eax, ecx\n" + LOAD,
        "check a copy": "mov eax, ecx\nmov r9d, ecx\ncmp r9d, 3\nja d{n}\n" + LOAD,
        "check after offset": "lea eax, [rcx + 5]\ncmp ecx, -5\njb d{n}\ncmp ecx, -2\nja d{n}\n" + LOAD,
        "sub then ja": "mov eax, ecx\nsub ecx, 3\nja d{n}\n" + LOAD,
        "mask": "mov eax, ecx\nand eax, 3\n" + LOAD,
        "stack copy": "mov dword ptr [rsp + 8], ecx\ncmp dword ptr [rsp + 8], 3\nja d{n}\nmov eax, dword ptr [rsp + 8]\n" + LOAD,
        "signed and nonnegative": "movzx ecx, cl\ncmp ecx, 3\njg d{n}\nmov eax, ecx\n" + LOAD,
    }
    BAD = {
        "no check": "mov eax, ecx\n" + LOAD,
        "bound too large by one": "cmp ecx, 4\nja d{n}\nmov eax, ecx\n" + LOAD,
        "signed check": "cmp ecx, 3\njg d{n}\nmovsxd rax, ecx\n" + LOAD,
        "wrong direction": "cmp ecx, 3\njb d{n}\nmov eax, ecx\n" + LOAD,
        "other register checked": "cmp edx, 3\nja d{n}\nmov eax, ecx\n" + LOAD,
        "only the low byte checked": "cmp cl, 3\nja d{n}\nmov eax, ecx\n" + LOAD,
        "upper half not cleared": "cmp ecx, 3\nja d{n}\nmov rax, rcx\n" + LOAD,
        "changed after the check": "cmp ecx, 3\nja d{n}\nlea eax, [rcx + 1]\n" + LOAD,
        "reloaded from memory": "cmp dword ptr [rdx], 3\nja d{n}\nmov eax, dword ptr [rdx]\n" + LOAD,
        "stack copy overwritten through a pointer":
            "mov dword ptr [rsp + 8], ecx\ncmp ecx, 3\nja d{n}\nmov dword ptr [rdx], r8d\nmov eax, dword ptr [rsp + 8]\n" + LOAD,
        "stack copy partly overwritten":
            "mov dword ptr [rsp + 8], ecx\ncmp ecx, 3\nja d{n}\nmov byte ptr [rsp + 9], dl\nmov eax, dword ptr [rsp + 8]\n" + LOAD,
        "flags from a later compare": "cmp ecx, 3\ncmp edx, 7\nja d{n}\nmov eax, ecx\n" + LOAD,
        "second path skips the check": "test edx, edx\nje s{n}\ncmp ecx, 3\nja d{n}\ns{n}: mov eax, ecx\n" + LOAD,
        "index grows in a loop":
            "mov eax, ecx\ncmp eax, 3\nja d{n}\nmov r9d, eax\nl{n}: add r9d, 1\nsub edx, 1\njne l{n}\nmov eax, r9d\n" + LOAD,
        "huge bound": "cmp ecx, 5000\nja d{n}\nmov eax, ecx\n" + LOAD,
        "base from the caller": CHECK + "movsxd rax, dword ptr [r8 + rax*4]\nadd rax, r8\njmp rax\n",
        "wrong base added": CHECK + "lea r8, [rip + t{n}]\nmovsxd rax, dword ptr [r8 + rax*4]\nadd rax, rdx\njmp rax\n",
        "argument": "jmp rcx\n",
        "loaded pointer": "jmp qword ptr [rcx]\n",
        "constant address": "lea rax, [rip + a{n}]\njmp rax\n",
        "indirect call": "sub rsp, 40\ncall rcx\nadd rsp, 40\nret\n",
    }
    TABLES = {  # a correct check, but a table that cannot be trusted
        "writable table": (D, TABLE),
        "table in code": (T, TABLE),
        "entry inside an instruction": (R, TABLE.replace("e{n}-t{n}", "e{n}-t{n}+2")),
        "entry in another function": (R, TABLE.replace("e{n}-t{n}", "v0-t{n}")),
        "entry outside the code": (R, TABLE.replace("e{n}-t{n}", "0x700000")),
        "entry back to the function start": (R, TABLE.replace("e{n}-t{n}", "v{n}-t{n}")),
        "absolute table": (R, ".p2align 3\nt{n}: .quad a{n}, b{n}, c{n}, e{n}\n"),
    }
    variants = [(k, True, v + BODY, R, TABLE) for k, v in GOOD.items()]
    variants += [(k, False, v + BODY, R, TABLE) for k, v in BAD.items()]
    variants += [(k, False, CHECK + LOAD + BODY, sect, table) for k, (sect, table) in TABLES.items()]
    variants[-1] = (variants[-1][0], False, CHECK + "lea r8, [rip + t{n}]\njmp qword ptr [r8 + rax*8]\n" + BODY, *variants[-1][3:])
    # the index lives in a volatile register across a call
    variants.append(("index in a volatile register across a call", False,
                     ".seh_proc v{n}\nsub rsp, 40\n.seh_stackalloc 40\n.seh_endprologue\ncmp ecx, 3\nja d{n}\ncall v0\nmov eax, ecx\n"
                     "lea r8, [rip + t{n}]\nmovsxd rax, dword ptr [r8 + rax*4]\nadd rax, r8\njmp rax\n"
                     "a{n}: b{n}: c{n}: e{n}: d{n}: add rsp, 40\nret\n.seh_endproc\n", R, TABLE))
    asm = ".intel_syntax noprefix\n"
    for n, (_, _, code, sect, table) in enumerate(variants):
        asm += f".text\n.globl v{n}\n.p2align 4, 0xCC\n.def v{n}; .scl 2; .type 32; .endef\nv{n}:\n{code}{sect}{table}".replace("{n}", str(n))
    subprocess.run(["clang", "-target", "x86_64-pc-windows-msvc", "-c", "-x", "assembler", "-", "-o", str(B / "variants.obj")],
                   input=asm, text=True, check=True)
    subprocess.run(["lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/ignore:4108", f"/out:{B / 'variants.dll'}",
                    str(B / "variants.obj"), *(f"/export:v{n}" for n in range(len(variants)))], check=True)
    im = tr.PEImage(B / "variants.dll")
    for n, (name, good, *_) in enumerate(variants):
        got = codes(im, exports=[f"v{n}"])
        if good:
            s = tr.find_switches(im, exports=[f"v{n}"])
            expect(f"accepted: {name}", not got and [x["entries"] for x in s] == [4], (got, s))
        else:
            expect(f"refused: {name}", got & {"indirect_branch", "overlapping_code", "code_address", "mutable_data", "invalid_bytes"}
                   or "inside an instruction" in name and "stack_mismatch" in got, got)
    print(f"  hand-written variants: {len(GOOD)} accepted, {len(variants) - len(GOOD)} refused")


def corruption():
    # ---- corrupted tables and code: refused, or only in-function labels; never another exception ----
    rnd = random.Random(7)
    outcome = {"translated": 0, "refused": 0}
    sources = [(B / f"{b}.dll").read_bytes() for b in ("gcc_O2", "clang_O2")]
    images = [tr.PEImage(s) for s in sources]
    names = ["sw_dense", "sw_negative", "sw_top", "sw_interpret", "sw_nested", "sw_machine"]
    sample = []
    tables = [{name: tr.find_switches(i, exports=[name]) for name in names} for i in images]
    for n in range(600):
        raw = bytearray(sources[n & 1])
        im = images[n & 1]
        name = names[n % len(names)]
        if n % 3:
            s = rnd.choice(tables[n & 1][name])                      # one entry of a real table
            rva = int(s["table"], 16) + 4 * rnd.randrange(s["entries"])
            blob = struct.pack("<i", rnd.choice((rnd.randrange(-2 ** 31, 2 ** 31), struct.unpack("<i", im.read(rva, 4))[0]
                                                 + rnd.randrange(-40, 40))))
        else:                                                                         # one byte of the function
            rva, blob = im.exports[name] + rnd.randrange(80), bytes([rnd.randrange(256)])
        sect = im.section_at(rva)
        at = rva - sect.rva + sect.raw_off
        raw[at:at + len(blob)] = blob
        try:
            im = tr.PEImage(bytes(raw))
            an = tr.Analyzer(im)
            fns = an.closure([im.exports[name]])
            for f in fns:
                if not f.issues:
                    expect(f"corrupted {n}: labels", all(f.rva < t < f.end and t in f.insns for s in f.switches.values()
                                                         for t in s.targets))
            src = tr.translate(im, exports=[name]).c_source
            outcome["translated"] += 1
            if len(sample) < 12:
                sample.append(src)
        except (tr.PEError, tr.LiftError):
            outcome["refused"] += 1
        except Exception as exc:  # noqa: BLE001
            expect(f"corrupted {n}", False, repr(exc))
    expect("corruption outcomes", all(outcome.values()), outcome)
    errors = [e for e in (subprocess.run(["clang", *tr.CFLAGS, "-fsyntax-only", "-x", "c", "-"], input=s, text=True,
                                         capture_output=True).stderr for s in sample) if e]
    expect("altered code is still valid C", not errors, errors[:1])
    print(f"  corrupted inputs: {outcome}")


part = sys.argv[1]
{"cases": cases, "corruption": corruption}[part]()
print(f"  {part}: {passed}/{passed + failed} passed")
sys.exit(failed != 0)
