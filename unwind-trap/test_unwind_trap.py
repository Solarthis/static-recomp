#!/usr/bin/env python3
"""Tests of unwind_trap.py. run.sh runs all parts; one part alone: test_unwind_trap.py PART (after `fixtures`)."""
import sys
sys.dont_write_bytecode = True          # nothing is written into the folders of other layers
import json  # noqa: E402
import random  # noqa: E402
import types  # noqa: E402

import testlib  # noqa: E402
from testlib import *  # noqa: E402,F403


def fixtures():
    B.mkdir(exist_ok=True)
    (B / "asm.def").write_text("EXPORTS\n" + "\n".join(NAMES) + "\n")
    must("x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", HERE / "fixture_asm.S", B / "asm.def", "-o", ASM)
    libs = {tool: import_libraries(tool) for tool in ("gnu", "msvc")}
    for name in CONFIGS:
        cc, o = name.split("_")
        win64(f"c_{name}", cc, [HERE / "fixture_c.c"], f"-{o}")
        win64(f"cpp_{name}", cc, CPP, f"-{o}")
        lib = libs["msvc" if cc == "msvc" else "gnu"]
        win64(f"heap_{name}", cc, CPP, f"-{o}", "-DHEAP", libs=lib)
        win64(f"throw_{name}", cc, CPP, f"-{o}", "-DTHROW", libs=lib)
    win64("c_gcc_cold", "gcc", [HERE / "fixture_c.c"], "-O2", splitting=True)
    win64("chain", "msvc", [HERE / "fixture_chain.c"], "-O2", "-fwinx64-eh-unwindv2=best-effort")
    reference("o2"), reference("san", *SAN)
    reference("o2h", "-DHEAP"), reference("sanh", "-DHEAP", *SAN)
    expect("fixtures", all((B / f"{k}_{n}.exe").exists() for k in ("c", "cpp", "heap", "throw") for n in CONFIGS) and (B / "chain.exe").exists())


def objects(tag):
    return [B / f"ref_{tag}_{s}.o" for s in ("fixture_c", "fixture_chain", "model_asm", "fixture_cpp", "fixture_cpp_callee")]


def compare(be, exe, tag, names, rounds, *, san=False, traps=False, **kw):
    """Translate, compile and run against the native functions. Returns the manifest."""
    flags = [table(names), "-Wall", "-Wextra", *(["-DEXPECT_TRAPS"] if traps else []), *(SAN if san else ["-Werror"]), "-lc++"]
    m = be.build(exe, [HERE / "harness.c", *objects("san" if san else "o2")], B / tag, exports=names, flags=flags, **kw).manifest
    r = run(B / tag, exe, rounds)
    expect(f"{tag}: same as native", r.returncode == 0, r.stderr)
    note(f"{tag}: {r.stdout.strip()}")
    return m


# ---------------------------------------------------------------- assembly functions

STOPPING = [n for n in TR if n != "tr_abort"] + CT


def assembly(san):
    be, low = ut.instance(**ALL), frozen()
    for n in TR + EH + CH + CT + CE:
        if not san:
            expect(f"{n}: refused below", codes(low, ASM, n))
            expect(f"{n}: accepted", not codes(be, ASM, n), be.check(ASM, exports=[n]))
    tag = "asm_san" if san else "asm"
    rounds = 300 if san else 4000
    m = compare(be, ASM, f"{tag}_traps", STOPPING, rounds, san=san, traps=True)
    expect(f"{tag}: trap terminators", m["trap_terminators"] == 12 and m["trap_insns"] and "eh_model" not in m, m["trap_terminators"])
    m = compare(be, ASM, f"{tag}_split", EH + CH + CE, rounds, san=san)
    expect(f"{tag}: manifest", (m["translator"], m["api_version"], m["frame_stack_api_version"], m["eh_model"]) == ("unwind_trap", "1.0", "1.0", "trap_on_fault_no_unwind")
           and len(m["eh_functions"]) == 5 and len(m["split_functions"]) == len(CH + CE) and max(map(len, m["split_functions"].values())) == 16, m)
    if not san:
        compare(be, ASM, "asm_plain_traps", STOPPING, 500, traps=True, optimize=False)
        compare(be, ASM, "asm_plain_split", EH + CH + CE, 500, optimize=False)


def asm():
    assembly(False)


def asm_san():
    assembly(True)


# ---------------------------------------------------------------- refusals

WANT = {
    "unsupported": "66cc f3cc f2cc 2ecc 48cc 67cc rep_ud2 66_ud2 48_ud2 int_3 int1 ud1 fastfail hlt first nopfirst",
    "invalid_bytes": "f0cc lock_ud2",
    "chained_unwind": "call_frag tail_frag ptr_frag ptr_jump other other_mid",
    "bad_unwind": "cycle1 cycle2 missing wrongend both",
    "stack_mismatch": "depth ret", "dynamic_stack": "rbp", "undefined_flags": "flags", "bad_flow": "runoff neighbour into",
}
REFUSED = {f"no_{n}": code for code, names in WANT.items() for n in names.split()}
BAD_FRAGMENTS = "both cycle1 cycle2 cycle3 missing wrongend d17".split()


def refusals():
    be, low = ut.instance(**ALL), frozen()
    image = be.PEImage(ASM)
    expect("every function has an expected reason", set(REFUSED) == set(NO), set(REFUSED) ^ set(NO))
    for n, want in REFUSED.items():
        got = codes(be, image, n)
        expect(f"{n}: {want}", want in got and got <= {want, "bad_target", "invalid_bytes"}, got)
        expect(f"{n}: refused below", codes(low, ASM, n))
        rva = image.exports[n]
        rep = be.check_ranges(image, [(rva, image.runtime_function(rva).end)])[0]
        expect(f"{n}: refused as a range", not rep.compatible, rep)
        try:
            be.translate(image, exports=[n])
            expect(f"{n}: translate raises", False)
        except be.LiftError:
            expect(f"{n}: translate raises", True)
    for n in FR:
        want = "bad_unwind" if n[3:] in BAD_FRAGMENTS else "chained_unwind"
        expect(f"{n} as an entry: {want}", codes(be, image, n) == {want}, codes(be, image, n))
    mid = image.exports["fr_ret"] + 4
    rep = be.check_ranges(image, [(mid, mid + 4)])[0]
    expect("the middle of a fragment", {i.code for i in rep.issues} == {"bad_target", "chained_unwind"}, rep.issues)

    # what the loader changes is never an instruction of this layer
    for n in ("tr_int3", "tr_ud2"):
        changed = be.PEImage(ASM)
        fn = be.Analyzer(changed).function(changed.exports[n])
        site = next(r for r, i in fn.insns.items() if i.mnemonic == n[3:])
        for at, refused in ((site - 8, False), (site - 7, True), (site, True), (site + {'tr_int3': 1, 'tr_ud2': 2}[n], False)):
            changed.base_relocs = sorted([*image.base_relocs, at])
            got = {i.rva for i in be.check(changed, exports=[n]) if i.code == "absolute_address"}
            expect(f"{n}: relocation at {at - site:+}", (site in got) == refused, got)

    # total size of a function and its fragments
    both = sum(f.end - f.begin for f in (entry(image, "ch_ret"), entry(image, "fr_ret")))
    limit = be.linked.MAX_FUNCTION_BYTES
    for size, ok in ((both, True), (both - 1, False)):
        be.linked.MAX_FUNCTION_BYTES = size
        expect(f"size limit {size}", (not codes(be, image, "ch_ret")) == ok and (ok or "bad_target" in codes(be, image, "ch_ret")), codes(be, image, "ch_ret"))
    be.linked.MAX_FUNCTION_BYTES = limit

    cold = be.PEImage(B / "c_gcc_cold.exe")                 # GCC gives its cold blocks independent unwind data: nothing shows the owner
    refused = [n for n in UC if codes(be, cold, n)]
    expect("GCC cold blocks have no CHAININFO", set(unwind_flags(cold).values()) == {0}, unwind_flags(cold))
    expect("GCC cold blocks are refused", len(refused) >= 5 and all(codes(be, cold, n) <= {"stack_mismatch", "bad_flow", "undefined_flags", "stack_abi"} for n in refused),
           {n: codes(be, cold, n) for n in refused})
    note(f"GCC -O2 with its own cold blocks: {len(refused)} of {len(UC)} functions refused, no CHAININFO in the file")


def defaults():
    """Every option by itself, and the exact answers of frame-stack where no option applies."""
    low, off, std = frozen(), ut.instance(chained_unwind=False), ut.instance()
    only = {"tr_": ut.instance(trap_insns=True), "eh_": ut.instance(allow_eh_no_unwind=True), "ch_": std}
    expect("default options", tuple(std.options()) == (False, False, True) and tuple(ut.options()) == (False, False, True))
    files = [ASM, *(B / f"{k}_{c}.exe" for k in ("c", "cpp") for c in CONFIGS), B / "chain.exe", B / "c_gcc_cold.exe"]
    count = 0
    for exe in files:
        images = [m.PEImage(exe) for m in (low, off, std)]
        flags = unwind_flags(images[0])
        for n in sorted(images[0].exports):
            answers = [[(i.code, i.rva, i.detail) for i in m.check(im, exports=[n])] for m, im in zip((low, off, std), images)]
            count += 1
            if not expect(f"{exe.name} {n}: all options off", answers[0] == answers[1], answers[:2]):
                continue
            if 4 not in flags.values():
                expect(f"{exe.name} {n}: default options", answers[0] == answers[2], answers)
    note(f"{count} functions: all options off gives the issues of frame-stack; files without split functions also with default options")
    for n in TR:
        expect(f"{n}: default refuses", "unsupported" in codes(std, ASM, n), codes(std, ASM, n))
    for n in EH + CE:
        expect(f"{n}: default refuses", codes(std, ASM, n) == {"exception_handler"}, codes(std, ASM, n))
    for prefix, names in (("tr_", TR), ("eh_", EH), ("ch_", CH)):
        for p, be in only.items():
            for n in names:
                got = codes(be, ASM, n)
                expect(f"{n} with only the option of {p}", (not got) == (p == prefix or prefix == "ch_"), got)
    for n in CT:
        expect(f"{n} needs both options", all(codes(be, ASM, n) for p, be in only.items() if p != "tr_"))
    for name in ("trap_insns", "allow_eh_no_unwind", "chained_unwind"):
        setter, getter = getattr(std, f"set_{name}"), getattr(std, f"{name}_enabled")
        for v in (False, True):
            setter(v)
            expect(f"set_{name}({v})", getter() is v and getattr(std.options(), name) is v and f"{name}={int(v)}" in std.linked._RUNTIME_TAIL
                   and std.linked._RUNTIME_TAIL.count("/* unwind-trap ") == 1)
    api = "API_VERSION Unproven set_pause pause_enabled check check_ranges translate build find_calls opportunities check_conditional translate_conditional build_conditional"
    public = {n for n in vars(low) if not n.startswith("_") and n not in vars(__import__("builtins"))}
    own = {"ALIGNMENTS", "M64", "PROBES", "FrozenSet", "dataclasses", "ix", "Stack"}
    expect("API", all(hasattr(ut, n) for n in api.split()) and public - own <= set(vars(ut)) and ut.API_VERSION == "1.0", public - own - set(vars(ut)))
    ut.set_pause(False)
    expect("set_pause", not ut.pause_enabled() and not ut.fs.pause_enabled() and std.pause_enabled())
    ut.set_pause(True)
    try:
        ut.instance(traps=True)
        expect("unknown option", False)
    except TypeError:
        expect("unknown option", True)
    probe = only["tr_"].ProbeAnalyzer(only["tr_"].PEImage(ASM))
    fn = probe.function(probe.image.exports["tr_int3"])
    expect("ProbeAnalyzer", not fn.issues and not fn.insns, fn.issues)
    # options are read when an analyzer is created
    be = ut.instance(trap_insns=True)
    an = be.Analyzer(be.PEImage(ASM))
    be.set_trap_insns(False)
    expect("an analyzer keeps its options", not an.function(an.image.exports["tr_int3"]).issues and codes(be, ASM, "tr_int3"))


def corrupt():
    """Damaged unwind information, all options on."""
    be, image = ut.instance(**ALL), ut.PEImage(ASM)
    text, rdata, xdata = (next(s for s in image.sections if s.name == n) for n in (".text", ".rdata", ".xdata"))
    x, count = entry(image, "eh_eu").unwind, image.read(entry(image, "eh_eu").unwind, 4)[2]
    expect("eh_eu: 2 unwind codes, both handler flags", count == 2 and image.read(x, 1)[0] == 0x19, image.read(x, 12).hex())
    code, handler = x + 4, x + 8
    pdata = next(image.dirs[3][0] + 12 * k for k, f in enumerate(image.runtime_functions) if f == entry(image, "eh_eu"))
    cases = {f"version {v}": (x, bytes([v | 3 << 3])) for v in (0, 3, 4, 7)}
    cases |= {f"flags {v}": (x, bytes([1 | v << 3])) for v in (5, 6, 7, 8, 9, 16, 31)}
    cases |= {f"{n} codes": (x + 2, bytes([n])) for n in (3, 40, 255)}
    cases |= {f"operation {op}": (code + 1, bytes([op])) for op in (6, 7, 10, 11, 15)}
    cases |= {"alloc_large 2": (code + 1, b"\x21"), "codes out of order": (code, b"\0"), "code behind the prologue": (code, b"\x40"),
              "operation cut off": (code + 3, b"\x04"), "prologue of 255 bytes": (x + 1, b"\xff"), "chain without parent": (x, b"\x21")}
    cases |= {f"handler {what}": (handler, u32(v)) for what, v in {
        "0": 0, "in the headers": 0x200, "in read-only data": rdata.rva, "in unwind data": xdata.rva, "outside the image": image.image_size + 16, "0xffffffff": 0xFFFFFFFF,
        "behind the code in the file": text.rva + text.raw_size, "inside a function": image.exports["ch_ret"] + 1, "at an odd fragment": image.exports["fr_ret"] + 2}.items()}
    cases |= {f"unwind data {what}": (pdata + 8, u32(v)) for what, v in {
        "indirect": x | 1, "nowhere": image.image_size + 64, "0": 0}.items()}
    for what, (rva, data) in cases.items():
        bad = patched(image, rva, data)
        got = codes(be, bad, "eh_eu")
        expect(f"{what}: bad_unwind", "bad_unwind" in got and got <= {"bad_unwind"}, got)
        expect(f"{what}: also by default", codes(ut, bad, "eh_eu") & {"bad_unwind", "exception_handler", "chained_unwind"}, codes(ut, bad, "eh_eu"))
        expect(f"{what}: others unaffected", not codes(be, bad, "eh_e"), codes(be, bad, "eh_e"))
    shifted = bytearray(patched(image, pdata + 8, u32(x + 2)))                  # good data at an address that is no multiple of 4
    shifted[offset(image, x + 2):offset(image, x + 2) + 12] = image.read(x, 12)
    expect("misaligned: bad_unwind", codes(be, bytes(shifted), "eh_eu") == {"bad_unwind"}, codes(be, bytes(shifted), "eh_eu"))
    end = xdata.rva + min(xdata.vsize, xdata.raw_size) - 4 & ~3                 # the codes would lie behind the section
    cut = bytearray(patched(image, pdata + 8, u32(end)))
    cut[offset(image, end):offset(image, end) + 4] = b"\x19\x05\xff\x00"
    expect("codes behind the section: bad_unwind", codes(be, bytes(cut), "eh_eu") == {"bad_unwind"}, codes(be, bytes(cut), "eh_eu"))
    plain, low = patched(image, x, b"\x01"), frozen()        # damage that says "no handler" is judged as by frame-stack, which does not read further
    expect("no flags: as frame-stack", codes(be, plain, "eh_eu") == codes(low, plain, "eh_eu") == set(), codes(be, plain, "eh_eu"))
    expect("undamaged file", not codes(be, bytes(image.data), "eh_eu"))
    chars = next(k for k in range(0x80, 0x600) if image.data[k:k + 8] == b".text\0\0\0") + 36
    writable = bytearray(image.data)
    writable[chars + 3] |= 0x80
    expect("writable code", codes(be, bytes(writable), "eh_eu"), "accepted")
    fr, own = entry(image, "fr_ret"), entry(image, "ch_ret")
    cases = {"version": (fr.unwind, b"\x23"), "parent start": (fr.unwind + 4, u32(own.begin + 1)), "parent end": (fr.unwind + 8, u32(own.end - 1)),
             "parent unwind data": (fr.unwind + 12, u32(own.unwind + 4)), "parent 0": (fr.unwind + 4, bytes(12)), "codes": (fr.unwind + 2, b"\xff"),
             "version of the function": (own.unwind, b"\x03"), "codes of the function": (own.unwind + 5, b"\x0f"), "chain to a fragment of its own": (own.unwind, b"\x21")}
    for what, (rva, data) in cases.items():
        got = codes(be, patched(image, rva, data), "ch_ret")
        expect(f"fragment, {what}: bad_unwind", "bad_unwind" in got, got)
        expect(f"fragment, {what}: others unaffected", not codes(be, patched(image, rva, data), "ch_low"))
    got = codes(be, patched(image, fr.unwind, b"\x01"), "ch_ret")
    expect("a fragment without CHAININFO is another function", got == {"stack_mismatch"}, got)
    other = entry(image, "ch_low")
    got = codes(be, patched(image, fr.unwind + 4, struct.pack("<III", other.begin, other.end, other.unwind)), "ch_ret")
    expect("a fragment of another function", got == {"chained_unwind"}, got)

    # Unwind data never changes what the code does: with any damage a function is refused or translated exactly as before.
    random.seed(5)
    body = lambda s: re.sub(r"\n    /\* fn 0x[^\n]*", "", s[s.index("\nstatic void fn_"):s.rindex("\nvoid ut_")])  # noqa: E731
    kinds, good, seen = {"refused": 0, "same": 0}, {}, [n for n in EH + CH + CE + FR if n not in ("ch_deep", "fr_d17")]
    users = {n: [n] for n in EH + CH + CE} | {n: [o for o in CH + CE if f"{o[3:]}" == n[3:].rstrip("12") or n == "fr_" + o[3:]] for n in FR}
    for k in range(700):
        n = random.choice([n for n in seen if users[n]])
        start = entry(image, n).unwind
        at = start + random.randrange(20 if n.startswith("fr") else 12)
        value = image.read(at, 1)[0] ^ (1 << random.randrange(8) if k % 2 else random.randrange(1, 256))
        bad = patched(image, at, bytes([value]))
        user = users[n][0]
        try:
            text = body(be.translate(bad, exports=[user]).c_source)
        except be.LiftError:
            kinds["refused"] += 1
            continue
        good.setdefault(user, body(be.translate(image, exports=[user]).c_source))
        kinds["same"] += 1
        if text != good[user]:
            return expect(f"{user} with byte {value:#x} at {at:#x}: other code", False)
    expect("random damage", kinds["refused"] > 200 and kinds["same"] > 50, kinds)
    note(f"random damage to unwind data: {kinds['refused']} refused, {kinds['same']} translated as before, no other outcome")


# ---------------------------------------------------------------- compiled code

def usable(kind, name):
    """Without fc knowledge that a callee does not return, code that ends with such a call runs off its end."""
    return [n for n in {"c": UC, "cpp": CX}[kind] if not (n == "uc_fail" and name == "gcc_O2")]


def compiled(kind):
    be, low, trap = ut.instance(**ALL), frozen(), ut.instance(trap_insns=True)
    for name in CONFIGS:
        exe = B / f"{kind}_{name}.exe"
        names = usable(kind, name)
        flags = unwind_flags(be.PEImage(exe))
        for n in {"c": UC, "cpp": CX}[kind]:
            got = codes(be, exe, n)
            expect(f"{name} {n}: refused below", codes(low, exe, n))
            expect(f"{name} {n}: {'accepted' if n in names else 'refused'}", not got if n in names else got == {"bad_flow"}, got)
            if kind == "cpp":
                f = flags[be.PEImage(exe).exports[n]]
                expect(f"{name} {n}: has a handler", f in (1, 2, 3), f)
                expect(f"{name} {n}: trap_insns alone is not enough", "exception_handler" in codes(trap, exe, n))
        m = compare(be, exe, f"run_{kind}_{name}", names, 600)
        if kind == "cpp":
            expect(f"{name}: manifest", m["eh_model"] == ut.EH_MODEL and len(m["eh_functions"]) >= len(names), m.get("eh_functions"))
        compare(be, exe, f"run_{kind}_{name}_san", names, 120, san=True)


def c():
    compiled("c")


def cpp():
    compiled("cpp")


def chain():
    """A split function as a real compiler makes it."""
    be, low, exe = ut.instance(**ALL), frozen(), B / "chain.exe"
    image = be.PEImage(exe)
    flags = unwind_flags(image)
    expect("Clang made fragments", sum(f == 4 for f in flags.values()) >= 2 and all(image.read(f.unwind, 1)[0] & 7 == 2 for f in image.runtime_functions
                                                                                   if f.begin in [image.exports[n] for n in CC]), flags)
    for n in CC:
        expect(f"{n}: refused below", codes(low, exe, n))
        expect(f"{n}: accepted", not codes(be, image, n), be.check(image, exports=[n]))
        expect(f"{n}: refused without chained_unwind", codes(ut.instance(trap_insns=True, chained_unwind=False), exe, n))
    for f in image.runtime_functions:
        if flags[f.begin] == 4:
            rep = be.check_ranges(image, [(f.begin, f.end)])[0]
            expect(f"fragment {f.begin:#x} as an entry", {i.code for i in rep.issues} == {"chained_unwind"}, rep.issues)
    expect("cc_split needs only the default options", not codes(ut, exe, "cc_split"))
    m = compare(be, exe, "run_chain", CC, 20000)
    expect("manifest", len(m["split_functions"]) == 2 and m["chained_unwind"], m["split_functions"])
    compare(be, exe, "run_chain_plain", CC, 2000, optimize=False)
    compare(be, exe, "run_chain_san", CC, 1500, san=True)
    note(f"fragments: {m['split_functions']}")


# ---------------------------------------------------------------- separate compilation

def linked_program(module, exe, names, n, *, san=False, heap=False, wide=(), rounds=400, **opts):
    folder = {"wide_entry": "wide-entry", "win32_imports": "win32-imports"}.get(module, module)
    tag = f"{module} {exe.stem}{' ASan+UBSan' if san else ''}"
    prog = load(folder, module).Program(exe, backend=ut.instance(**{**ALL, **opts}))
    plan = prog.plan([*names, *wide])
    if not expect(f"{tag}: complete plan", plan.complete, plan.refused):
        return None
    extra = SAN if san else []
    objs = prog.compile_each(plan.units.values(), B / f"p{n}.units", jobs=1, flags=extra)
    kw = {"wide_entries": list(wide)} if wide else {}
    ref = objects(("san" if san else "o2") + ("h" if heap else ""))
    if names:
        prog.link(objs, B / f"p{n}", entries=names, c_files=[HERE / "harness.c", *ref], prefix="ut_", flags=[*extra, table(names), "-lc++", "-Wno-unused-command-line-argument"], **kw)
        r = run(B / f"p{n}", exe, 80 if san else rounds)
        expect(f"{tag}: same as native", r.returncode == 0, r.stderr)
        note(f"{tag}: {len(objs)} objects, {r.stdout.strip()}")
    return prog, plan, objs


def programs():
    number = 0
    for module, exe, names, san in (("modules", "c_msvc_O2", UC, 0), ("imports", "cpp_gnu_O2", CX, 0), ("heap", "chain", CC, 0),
                                    ("wide_entry", "asm", STOPPING + EH + CH + CE, 0), ("wide_entry", "asm", STOPPING + EH + CH + CE, 1), ("wide_entry", "cpp_msvc_O0", CX, 0)):
        number += 1
        got = linked_program(module, B / f"{exe}.exe", names, number, san=san, rounds=200)
        if got and exe == "asm" and not san:
            prog, plan, _ = got
            used = prog.backend.features("".join(u.c_source for u in plan.units.values()))
            expect("features of a plan", used["eh_model"] == ut.EH_MODEL and len(used["split_functions"]) == len(CH + CT + CE) and used["trap_terminators"] == 12, used)
    for name in CONFIGS:
        for san in (0, 1) if name in ("msvc_O2", "gcc_O0", "gnu_O2") else (0,):
            number += 1
            linked_program("win32_imports", B / f"heap_{name}.exe", CX + ["cx_heap"], number, san=san, heap=True, rounds=300)

    # 16 arguments, a handler, a fragment and an int3 in one function
    got = linked_program("wide_entry", ASM, [], "wide", wide=["wd_sum16"])
    if got:
        prog, plan, objs = got
        rva = prog.image.exports["wd_sum16"]
        expect("wd_sum16: reach through the fragment", plan.units[rva].reach == 136, plan.units[rva].reach)
        expect("wd_sum16: the 8-argument entry refuses it", "more than 8 arguments" in str(prog.requirements(objs, ["wd_sum16"])))
        prog.link(objs, B / "wide", wide_entries=["wd_sum16"], c_files=[HERE / "harness_wide.c"], prefix="ut_")
        r = run(B / "wide", ASM)
        expect("wd_sum16", r.returncode == 0, r.stderr)
        note(r.stdout.strip())
        r = run(B / "wide", ASM, "stop")
        expect("wd_sum16 stops", r.returncode == -6 and r.stderr.endswith("trap: guest int3 trap\n"), (r.returncode, r.stderr))


def refused_programs():
    """What stays refused with separate compilation, and which objects may be linked together."""
    we, wi = load("wide-entry", "wide_entry"), load("win32-imports", "win32_imports")
    be = ut.instance(**ALL)
    for name in CONFIGS:
        prog = wi.Program(B / f"throw_{name}.exe", backend=be)
        flags = unwind_flags(prog.image)
        for n in THROW:
            plan = prog.plan([n])
            got = {i.code for issues in plan.refused.values() for i in issues}
            text = " ".join(i.detail for issues in plan.refused.values() for i in issues if i.code == "unknown_import")
            api = {"cx_throw": "xxThrowException" if name.startswith("msvc") else "__cxa_throw", "cx_raise": "RaiseException",
                   "cx_cxxthrow": "_CxxThrowException", "cx_unwind": "RtlUnwindEx"}[n]
            if name == "gcc_O2" and "bad_flow" in got:                  # GCC ends the function with the call: refused before its callees matter
                expect(f"{name} {n}: ends with a call", n in ("cx_throw", "cx_cxxthrow") and got == {"bad_flow"} and not plan.complete, got)
                continue
            expect(f"{name} {n}: unknown_import {api}", flags[prog.image.exports[n]] and "unknown_import" in got and api in text, (got, text))
            expect(f"{name} {n}: refused by check", codes(be, B / f"throw_{name}.exe", n))
        expect(f"{name}: its neighbours are not", prog.plan(["cx_guard"]).complete)
    prog = we.Program(ASM, backend=be)
    for n, want in {**REFUSED, **{n: "bad_unwind" if n[3:] in BAD_FRAGMENTS else "chained_unwind" for n in FR}}.items():
        got = {i.code for issues in prog.plan([n]).refused.values() for i in issues}
        expect(f"plan of {n}: {want}", want in got, got)

    tags = {}
    for traps in (0, 1):
        for eh in (0, 1):
            for ch in (0, 1):
                p = we.Program(ASM, backend=ut.instance(trap_insns=traps, allow_eh_no_unwind=eh, chained_unwind=ch))
                tags[p.tag] = p
                expect(f"header names the options {traps}{eh}{ch}", f"trap_insns={traps} allow_eh_no_unwind={eh} chained_unwind={ch} */" in p.header)
    expect("eight tags for eight sets of options", len(tags) == 8, list(tags))
    expect("a path means the default options", we.Program(ASM, backend=BACKEND).tag == we.Program(ASM, backend=ut.instance()).tag
           and we.Program(ASM, backend=BACKEND).tag in tags)
    expect("not the tag of frame-stack", we.Program(ASM, backend=ROOT / "frame-stack" / "frame_stack.py").tag not in tags)
    a, b = we.Program(ASM, backend=ut.instance()), we.Program(ASM, backend=ut.instance(trap_insns=True))
    obj = a.compile(a.unit(a.image.exports["callee"]), B / "mixed.o")
    try:
        b.link([obj], B / "mixed", entries=["callee"])
        expect("objects of other options do not link", False)
    except we.LinkError as exc:
        expect("objects of other options do not link", "another" in str(exc) or "foreign" in str(exc) or a.tag in str(exc), exc)


# ---------------------------------------------------------------- deliberate faults

FAULTS = {
    "code behind a trap is decoded": ("'            if m == \"ret\" or _ut_is_trap(fn, insn):\\n'))\n    names", "'            if m == \"ret\":\\n'))\n    names"),
    "depths are compared at a trap": ("'        if _ut_is_trap(fn, fn.insns.get(rva)):\\n'", "'        if _ut_is_trap(fn, fn.insns.get(rva)) and rva not in states:\\n'"),
    "a function may start with int3": ('if first == rva and insn.mnemonic == "int3":', "if False:"),
    "nops hide the first int3": ("while first != rva and first in fn.insns and", "while False and"),
    "relocated traps": ("if self.image.has_base_reloc(rva, rva + insn.size):\n                return bad", "if False:\n                return bad"),
    "the wrong trap is named": ('b"\\x0f\\x0b": "ud2"}', 'b"\\x0f\\x0b": "int3"}'),
    "handlers are not checked": ('self._code(handler, handler + 1, "exception handler")', "pass"),
    "handlers inside functions": ("if other is not None and other.begin != handler:", "if False:"),
    "handlers are always allowed": ("allow_eh_no_unwind: bool = False", "allow_eh_no_unwind: bool = True"),
    "traps are always allowed": ("trap_insns: bool = False", "trap_insns: bool = True"),
    "flags 5 to 7": ("if flags > UNW_CHAININFO:", "if False:"),
    "unknown operations": ("if slots is None or op == 1 and info > 1:", "slots = slots or 1\n            if False:"),
    "codes that are cut off": ("if at_ > len(raw):", "if False:"),
    "misaligned unwind data": ("if rf.unwind & 3 or not rf.unwind:", "if not rf.unwind:"),
    "any owner": ("if self.unwind.primary(rf).begin != fn.rva:", "if False:"),
    "parents that .pdata does not list": ("if self.image.runtime_function(info.parent.begin) != info.parent:", "if self.image.runtime_function(info.parent.begin) is None:"),
    "long chains": ("MAX_CHAIN = 16 ", "MAX_CHAIN = 17 "),
    "short chains": ("MAX_CHAIN = 16 ", "MAX_CHAIN = 15 "),
    "fragments as entries": ('out.append(self.ut_unwind.fragment_issue(rf, rva, "not a function entry:"))', "pass"),
    "no total size limit": ("if self.size + rf.end - rf.begin > linked.MAX_FUNCTION_BYTES:", "if False:"),
    "a fragment runs into the start": ("if rva < fn.rva == rva + insn.size and", "if False and"),
    "the lowest instruction is the entry": ("if min(fn.insns) < fn.rva:", "if False:"),
    "case labels in fragments refused": ("and not _ut_in_fragment(self.fn, t):'", "and True:'"),
    "options are not in the tag": ('{API_VERSION}: {_options} */', '{API_VERSION} */'),
    "callees lost behind arguments": ("if any(_uses_layer(fn) for fn in linked.Analyzer.closure(self, roots)):", "if False:"),
}


def broken():
    good = BACKEND.read_text().replace("HERE = pathlib.Path(__file__).resolve().parent", f"HERE = pathlib.Path({str(HERE)!r})")
    we = load("wide-entry", "wide_entry")
    image = ut.PEImage(ASM)
    x = entry(image, "eh_eu").unwind
    damaged = {"handler in data": patched(image, x + 8, u32(next(s.rva for s in image.sections if s.name == ".rdata"))),
               "handler in a function": patched(image, x + 8, u32(image.exports["ch_ret"] + 1)), "operation 7": patched(image, x + 5, b"\x07"),
               "operation cut off": patched(image, x + 7, b"\x04"), "flags 7": patched(image, x, b"\x39")}
    pdata = next(image.dirs[3][0] + 12 * k for k, f in enumerate(image.runtime_functions) if f == entry(image, "eh_eu"))
    shifted = bytearray(patched(image, pdata + 8, u32(x + 2)))                  # valid data, but at an address that is no multiple of 4
    at = offset(image, x + 2)
    shifted[at:at + 12] = image.read(x, 12)
    damaged["misaligned"] = bytes(shifted)
    runs = ["ch_low", "ch_lownop", "ch_lowloop", "ct_trap"]

    def problem(path, n):
        be = testlib.ut._load(f"broken{n}", path)
        if any(not codes(be, ASM, k) for k in ("tr_int3", "eh_e")):
            return "accepted by default"
        first, second = we.Program(ASM, backend=be).tag, None
        be.set_trap_insns(True)
        second = we.Program(ASM, backend=be).tag
        be.set_allow_eh_no_unwind(True)
        if first == second:
            return "same tag"
        for k, want in {**REFUSED, **{f: "bad_unwind" if f[3:] in BAD_FRAGMENTS else "chained_unwind" for f in FR}}.items():
            if want not in codes(be, ASM, k):
                return f"{k} is not {want}"
        for k in TR + EH + CH + CE + CT:
            if codes(be, ASM, k):
                return f"{k} refused"
        for what, data in damaged.items():
            if "bad_unwind" not in codes(be, data, "eh_eu"):
                return what
        try:
            if any(not codes(be, B / "throw_gcc_O0.exe", k) for k in THROW):
                return "throw accepted"
        except KeyError:
            return "crash"
        img = be.PEImage(ASM)
        an = be.Analyzer(img)
        site = next(r for r, i in an.function(img.exports["tr_int3"]).insns.items() if i.mnemonic == "int3")
        img.base_relocs = sorted([*img.base_relocs, site])
        if "absolute_address" not in codes(be, img, "tr_int3"):
            return "relocated int3"
        be.linked.MAX_FUNCTION_BYTES = 40
        if not codes(be, ASM, "ch_ret"):
            return "size"
        be.linked.MAX_FUNCTION_BYTES = 1 << 20
        try:
            be.build(ASM, [HERE / "harness.c", *objects("o2")], B / f"broken{n}", exports=runs, flags=["-O1", table(runs), "-lc++"])
        except subprocess.CalledProcessError:
            return "does not compile"
        r = run(B / f"broken{n}", ASM, 200)
        return f"wrong result: {r.stderr[-200:]}" if r.returncode else None

    (B / "broken_none.py").write_text(good)
    got = problem(B / "broken_none.py", "_none")
    expect("no problem without a fault", got is None, got)
    for n, (what, (old, new)) in enumerate(FAULTS.items()):
        if not expect(f"fault exists: {what}", good.count(old) == 1, good.count(old)):
            continue
        path = B / f"broken{n}.py"
        path.write_text(good.replace(old, new))
        why = problem(path, n)
        expect(f"noticed: {what}", why)
        note(f"{what}: {str(why).strip().splitlines()[0][:90]}")
    note(f"{len(FAULTS)} deliberate faults")


# ---------------------------------------------------------------- the tests of frame-stack on this layer; its folder is only read

def frame_tests(part, options):
    """test_frame_stack.py with this backend and a build folder here. Each part returns through its own counters."""
    work = B / "fs"
    work.mkdir(parents=True, exist_ok=True)
    text = (ROOT / "frame-stack" / "test_frame_stack.py").read_text()
    for old, new in (("HERE = pathlib.Path(__file__).resolve().parent\n", f"HERE = pathlib.Path({str(ROOT / 'frame-stack')!r})\n"),
                     ('ROOT, B = HERE.parent, HERE / "build"\n', f"ROOT, B = HERE.parent, pathlib.Path({str(work)!r})\n"),
                     ("import frame_stack as fs  # noqa: E402\n", "fs = _layer\n"), ('BACKEND, ASM = HERE / "frame_stack.py"', "BACKEND, ASM = _backend")):
        if text.count(old) != 1:
            raise RuntimeError(f"test_frame_stack.py changed near {old!r}")
        text = text.replace(old, new)
    be = ut.instance(**options)

    class Layer(types.ModuleType):                          # this layer under the name and with the default prefix of the one below
        def __getattr__(self, name):
            return getattr(be if hasattr(be, name) else be.fs, name)

    layer = Layer("frame_stack")
    for name in ("build", "translate"):
        setattr(layer, name, lambda *a, _f=getattr(be, name), **kw: _f(*a, **{"prefix": "fs_", **kw}))
    space = types.ModuleType("fs_tests")
    space.__dict__.update(_layer=layer, _backend=be, __file__=str(ROOT / "frame-stack" / "test_frame_stack.py"))
    exec(compile(text, "test_frame_stack.py", "exec"), space.__dict__)
    checks = space.without_checks                           # the header line with the options is the one intended difference
    space.without_checks = lambda text: checks(ut._MARK.sub("", text))
    argv, sys.argv = sys.argv, ["test", part]
    try:
        if part == "asm":
            space.asm_run("asm_o2", 1000)
            space.asm_run("asm_plain", 500, optimize=False)
        else:
            space.PARTS[part]()
    finally:
        sys.argv = argv
    testlib.passed += space.passed
    testlib.failed += space.failed


def fs_same():
    """What frame-stack accepts is translated to the same text, whatever the options are; only the header line differs."""
    low, count = frozen(), 0
    layers = {"all options off": ut.instance(chained_unwind=False), "default options": ut.instance(), "all options on": ut.instance(**ALL)}
    for exe in (B / "fs" / "asm.exe", *sorted((B / "fs").glob("c_*.exe")), *(B / f"c_{c}.exe" for c in CONFIGS)):
        names = [n for n in sorted(low.PEImage(exe).exports) if not codes(low, exe, n)]
        for opt in (True, False):
            want = low.translate(exe, exports=names, prefix="q_", header_name="q.h", optimize=opt).c_source
            for what, be in layers.items():
                got = be.translate(exe, exports=names, prefix="q_", header_name="q.h", optimize=opt).c_source
                expect(f"{exe.name}, {what}, optimize={opt}: same code", got != want and ut._MARK.sub("", got) == want, len(names))
        count += len(names)
    note(f"{count} functions accepted by frame-stack: same generated code with all options off, default and on")


FRAME_PARTS = "asm asm_san refusals gcc clang programs regress_o2 regress_san regress_same regress_c regress_low wide".split()


def regress(part):
    return lambda: frame_tests(part, {} if part in ("asm", "asm_san", "refusals", "regress_same", "wide") else ALL)


PARTS = {f.__name__: f for f in (fixtures, asm, asm_san, refusals, defaults, corrupt, c, cpp, chain, programs, refused_programs, broken, fs_same)}
PARTS["fs_fixtures"] = regress("fixtures")
PARTS |= {f"fs_{p}": regress(p) for p in FRAME_PARTS}
if __name__ == "__main__":
    name = sys.argv[1]
    print(f"== {name}", flush=True)
    try:
        PARTS[name]()
    except Exception as exc:                    # a build that fails is a failed check, not a missing one
        import traceback
        expect(f"{name} ran to the end", False, f"{type(exc).__name__}: {exc}\n{traceback.format_exc()[-700:]}")
    print(f"  {testlib.passed} passed, {testlib.failed} failed", flush=True)
    (B / f"{name}.json").write_text(json.dumps([testlib.passed, testlib.failed]))
    raise SystemExit(testlib.failed != 0)
