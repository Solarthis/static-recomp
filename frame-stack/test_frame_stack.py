#!/usr/bin/env python3
"""Tests of frame_stack.py. run.sh runs all parts; one part alone: test_frame_stack.py PART (after `fixtures`)."""
import sys
sys.dont_write_bytecode = True          # nothing is written into the folders of other layers
import importlib.util  # noqa: E402
import json  # noqa: E402
import pathlib  # noqa: E402
import random  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
ROOT, B = HERE.parent, HERE / "build"
sys.path.insert(0, str(HERE))
import frame_stack as fs  # noqa: E402

BACKEND, ASM = HERE / "frame_stack.py", B / "asm.exe"
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
TEXT = (HERE / "fixture_asm.S").read_text()
NAMES = re.findall(r"^(?:FUNC|LEAF|READS|PROBED|BROKEN) ((?:ok|no|tr|ar)_\w+)", TEXT, re.M)
OK, NO, TR, AR = ([n for n in NAMES if n.startswith(p)] for p in ("ok_", "no_", "tr_", "ar_"))
FC = ["fc_" + n for n in "locals exits recurse switch avx32 avx64 nested big big_avx isa".split()]
COMMON = ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off", "-mavx2", "-mbmi2", "-fno-omit-frame-pointer"]
CONFIGS = {f"{cc}_{o}{tag}": (cc, f"-{o}", *extra) for cc in ("gcc", "clang") for o in ("O0", "O2") for tag, extra in (("", ()), ("_realign", ("-mstackrealign",)))}
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:900]}", flush=True)
    return bool(ok)


def note(text):
    print(f"  {text}", flush=True)


def run(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, errors="replace", timeout=600, **kw)


def must(*cmd):
    r = run(*cmd)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {r.stderr[-1500:]}")


def frozen():
    """isa-extended as it is, in an instance of its own."""
    return fs._private_isa_extended()


def codes(be, exe, name, **kw):
    return {i.code for i in be.check(exe, exports=[name], **kw)}


def win64(name, *flags, clang=False, libs=()):
    """fixture_c.c as a Win64 program."""
    obj, exe = B / f"{name}.obj", B / f"{name}.exe"
    if clang:
        must("clang", "-target", "x86_64-w64-windows-gnu", *COMMON, "-fasynchronous-unwind-tables", *flags, "-c", HERE / "fixture_c.c", "-o", obj)
    else:
        must("x86_64-w64-mingw32-gcc", *COMMON, *flags, "-c", HERE / "fixture_c.c", "-o", obj)
    must("x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", obj, *libs, "-lgcc", "-o", exe)
    return exe


def reference(tag, *flags, source=HERE / "fixture_c.c"):
    out = B / f"ref_{tag}.o"
    must("clang", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-builtin", "-ffp-contract=off", *flags, "-c", source, "-o", out)
    return out


def load(folder, name):
    sys.path.insert(0, str(ROOT / folder))
    return importlib.import_module(name)


# ---------------------------------------------------------------- parts

def fixtures():
    B.mkdir(exist_ok=True)
    (B / "asm.def").write_text("EXPORTS\n" + "\n".join(NAMES) + "\n")
    must("x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", HERE / "fixture_asm.S", B / "asm.def", "-lgcc", "-o", ASM)
    for name, (cc, *flags) in CONFIGS.items():
        win64(name, *flags, clang=cc == "clang")
    expect("fixtures", ASM.exists() and all((B / f"{n}.exe").exists() for n in CONFIGS))


TRAPS = [(f, a, 1, None if a == 0 else "frame pointer was changed") for f in ("leave", "mov", "lea") for a in (0, 8, -8, 1 << 40, 1 << 63)]
TRAPS += [(f, a, 5, None if a <= last or a >= 40 else "write over the return address")
          for f, last in (("index", 16), ("index_rsp", 24)) for a in (0, 8, 16, 25, 31, 32, 39, 40, 48)]
TRAPS += [("stos", a, 5, None if a <= 3 else "write over the return address") for a in (0, 1, 3, 5, 6, 1 << 20, (1 << 64) - 1, 1 << 63)]
TRAPS += [("deep", a, 0, None if a <= 20 else "guest stack exhausted") for a in (0, 1, 20, 100, 1 << 30)]


def asm_run(tag, rounds, **kw):
    m = fs.build(ASM, [HERE / "harness_asm.c"], B / tag, exports=OK + TR, **kw).manifest
    r = run(B / tag, ASM, "all", rounds)
    expect(f"{tag}: same as the model", r.returncode == 0, r.stderr)
    note(f"{tag}: {r.stdout.strip()}")
    for f, a, b, want in TRAPS:
        if want == "guest stack exhausted" and kw.get("optimize") is False:
            want = "store outside guest stack and mutable data"         # this emitter checks every access instead of the entry
        r = run(B / tag, ASM, "one", f, a & fs.M64, b)
        got = r.returncode == 0 and r.stdout.startswith("returned") if want is None else r.returncode == -6 and r.stderr.strip().endswith("trap: " + want)
        expect(f"{tag} tr_{f}({a:#x}) -> {want or 'returns'}", got, (r.returncode, r.stdout, r.stderr))
    return m


def asm():
    """-O2 -Wall -Wextra -Werror, with and without the optimizing emitter."""
    m = asm_run("asm_o2", 2000)
    expect("manifest", (m["translator"], m["api_version"], m["isa_extended_api_version"]) == ("frame_stack", "1.0", "1.0") and m["stack_probes"] == 4
           and m["frame_pointer_checks"] >= 15 and m["realignments"] >= 9, {k: v for k, v in m.items() if not isinstance(v, (list, dict))})
    asm_run("asm_plain", 500, optimize=False)


def asm_san():
    asm_run("asm_san", 300, flags=SAN)


WANT = {
    "stack_mismatch": "and_ret and_ret2 and_tail and_jcc_tail and_add join_and join_mod loop pop_above below deep",
    "stack_abi": "misaligned shadow shadow16",
    "dynamic_stack": "and128 and4 and_reg and_esp sub_reg sub_const rbp_value rbp_leave rbp_part rbp_ebp rbp_xchg rbp_cmov rbp_caller rbp_popped rax_cmpxchg r11_call "
                     "from_and leave16 pop_rsp xchg_rsp join join_leave probe_unknown probe_changed probe_paths",
    "stack_access": "ret_addr ret_addr_byte ret_addr_below ret_addr_vec ret_addr_rax ret_addr_xadd ret_addr_and",
    "undefined_flags": "probe_flags",
    "no_unwind": "leaf_rbp leaf_leave leaf_and leaf_r11 leaf_rbponly leaf_probe",
    "unsupported": "probe_other",       # its call is a normal call, and the callee uses gs
}


def refusals():
    """What must stay refused, for the expected reason; and what the layer below says about all of it."""
    low, want = frozen(), {f"no_{n}": code for code, names in WANT.items() for n in names.split()}
    expect("every function has an expected reason", set(want) == set(NO), set(want) ^ set(NO))
    for n in NO:
        got = codes(fs, ASM, n)
        expect(f"{n} refused: {want[n]}", want[n] in got and (len(got) == 1 or n == "no_probe_other"), got)
        rep = fs.check_ranges(ASM, [(fs.PEImage(ASM).exports[n], fs.PEImage(ASM).exports[n] + 1)])[0]
        expect(f"{n} refused as a range", not rep.compatible, rep)
        try:
            fs.translate(ASM, exports=[n])
            expect(f"{n}: translate raises", False)
        except fs.LiftError:
            expect(f"{n}: translate raises", True)
    stack = {"dynamic_stack", "stack_mismatch", "stack_abi"}
    for n in OK:
        got = codes(low, ASM, n)
        uses_leave = "leave" in re.search(rf"^(?:FUNC|PROBED) {n}\b.*?^END", TEXT, re.M | re.S)[0]
        expect(f"{n}: refused below, accepted here", (got & stack or uses_leave and "unsupported" in got or n.startswith("ok_probe") and got) and not codes(fs, ASM, n),
               (got, codes(fs, ASM, n)))
    silent = [n for n in NO if n.startswith("no_ret_addr") and not codes(low, ASM, n)]
    expect("six of the writes over the return address pass the layer below", len(silent) == 6, silent)

    we = load("wide-entry", "wide_entry")
    prog, old = we.Program(ASM, backend=BACKEND), we.Program(ASM, backend=ROOT / "isa-extended" / "isa_extended.py")
    reach = {"ar_8": 72, "ar_9": 80, "ar_32": 264, "ar_33": 272, "ar_copy9": 80, "ar_and9": 80, "ar_leaf9": 80}
    for n in AR:
        rva = prog.image.exports[n]
        expect(f"{n}: reach {reach[n]}", prog.unit(rva).reach == reach[n], prog.unit(rva).reach)
        expect(f"{n}: 8-argument entry", ("too_many_args" in codes(fs, ASM, n)) == (reach[n] > 72))
        if n != "ar_and9" and n != "ar_8":
            expect(f"{n}: the layer below misses the argument", old.unit(rva).reach < reach[n], old.unit(rva).reach)
    plan = prog.plan([n for n in AR])
    objs = prog.compile_each(plan.units.values(), B / "args.units", jobs=1)
    wide = [n for n in AR if n != "ar_33"]
    prog.link(objs, B / "args", wide_entries=wide, c_files=[HERE / "harness_args.c"], prefix="fs_")
    r = run(B / "args", ASM)
    expect("arguments through frame registers", r.returncode == 0, r.stderr)
    note(r.stdout.strip())
    expect("33 arguments refused", "more than 32 arguments" in str(prog.requirements(objs, wide_entries=["ar_33"])))


def refused_below(name):
    """Which functions of fixture_c.c the layer below refuses, for each compiler setting."""
    probes = {"fc_big", "fc_big_avx"}                       # GCC for Win64 never realigns rsp, it aligns pointers into the frame
    if name.startswith("gcc"):
        return probes
    return set(FC) if name.endswith("realign") else probes | {"fc_avx32", "fc_avx64", "fc_nested", "fc_isa"}


def compilers(part):
    low, ref, ref_san = frozen(), reference(f"c{part}"), reference(f"c{part}_san", *SAN)
    for name in [n for n in CONFIGS if n.startswith(part)]:
        exe, no_switch = B / f"{name}.exe", name.startswith("clang_O0")
        entries = [n for n in FC if not (no_switch and n == "fc_switch")]
        for n in entries:
            got = codes(low, exe, n)
            expect(f"{name} {n}: {'refused' if n in refused_below(name) else 'accepted'} below", bool(got) == (n in refused_below(name)), got)
            expect(f"{name} {n}: accepted", not codes(fs, exe, n), fs.check(exe, exports=[n])[:3])
        if no_switch:                                       # its index is in a slot addressed through rbp: not proven, as below
            expect(f"{name}: switch", "unproven_switch" in codes(fs, exe, "fc_switch") and "unproven_switch" in codes(low, exe, "fc_switch"))
        expect(f"{name} fc_wide16: more than 8 arguments", codes(fs, exe, "fc_wide16") == {"too_many_args"}, codes(fs, exe, "fc_wide16"))
        flags = ["-DNO_SWITCH"] if no_switch else []
        m = fs.build(exe, [HERE / "harness_c.c", ref], B / f"c_{name}", exports=entries, flags=flags).manifest
        r = run(B / f"c_{name}", exe, 400)
        expect(f"{name}: same as native", r.returncode == 0, r.stderr)
        note(f"{name}: {r.stdout.strip()}; {m['realignments']} realignments, {m['frame_pointer_checks']} frame pointer checks, {m['stack_probes']} probes")
        fs.build(exe, [HERE / "harness_c.c", ref_san], B / f"c_{name}_san", exports=entries, flags=[*SAN, *flags])
        r = run(B / f"c_{name}_san", exe, 60)
        expect(f"{name}: ASan+UBSan", r.returncode == 0, r.stderr)
        note(f"{name} ASan+UBSan: {r.stdout.strip()}")


def gcc():
    compilers("gcc")


def clang():
    compilers("clang")


def programs():
    """Separate compilation with every Program class."""
    ucrt = run("x86_64-w64-mingw32-gcc", "-print-file-name=libucrt.a").stdout.strip()
    k32 = run("x86_64-w64-mingw32-gcc", "-print-file-name=libkernel32.a").stdout.strip()
    win64("p_malloc", "-O2", "-mstackrealign", "-DHEAP", clang=True, libs=[ucrt])
    win64("p_win32", "-O2", "-DHEAP", "-DHEAPALLOC", clang=True, libs=[ucrt, k32])
    win64("p_win32_O0", "-O0", "-DHEAP", "-DHEAPALLOC", clang=True, libs=[ucrt, k32])
    win64("p_win32_gcc", "-O0", "-DHEAP", "-DHEAPALLOC", libs=[ucrt, k32])
    refs = {(h, s): reference(f"p{h}{s}", *(["-DHEAP"] if h else []), *(["-DHEAPALLOC"] if h == 2 else []), *(SAN if s else [])) for h in (0, 1, 2) for s in (0, 1)}
    jobs = [("modules", "modules", "clang_O2_realign", 0, 0), ("imports", "imports", "clang_O2", 0, 0), ("heap", "heap", "p_malloc", 1, 0),
            ("wide-entry", "wide_entry", "gcc_O0", 0, 0), ("wide-entry", "wide_entry", "p_malloc", 1, 1),
            ("win32-imports", "win32_imports", "p_win32", 2, 0), ("win32-imports", "win32_imports", "p_win32", 2, 1),
            ("win32-imports", "win32_imports", "p_win32_O0", 2, 0), ("win32-imports", "win32_imports", "p_win32_gcc", 2, 0)]
    for n, (folder, module, name, heap, san) in enumerate(jobs):
        exe, tag = B / f"{name}.exe", f"{module} {name}{' ASan+UBSan' if san else ''}"
        prog = load(folder, module).Program(exe, backend=BACKEND)
        no_switch, wide = name == "p_win32_O0", module in ("wide_entry", "win32_imports")
        entries = [e for e in FC if not (no_switch and e == "fc_switch")] + (["fc_heap"] if heap else [])
        plan = prog.plan(entries + ["fc_wide16"])
        if not expect(f"{tag}: complete plan", plan.complete, plan.refused):
            continue
        extra = SAN if san else []
        objs = prog.compile_each(plan.units.values(), B / f"p{n}.units", jobs=1, flags=extra)
        missing = str(prog.requirements(objs, ["fc_wide16"]))
        expect(f"{tag}: 16 arguments need the wide entry", "more than 8 arguments" in missing, missing)
        kw = {"wide_entries": ["fc_wide16"]} if wide else {}
        flags = [*extra, *(["-DHEAP"] if heap else []), *(["-DWIDE"] if wide else []), *(["-DNO_SWITCH"] if no_switch else [])]
        prog.link(objs, B / f"p{n}", entries=entries, c_files=[HERE / "harness_c.c", refs[heap, san]], prefix="fs_", flags=flags, **kw)
        r = run(B / f"p{n}", exe, 60 if san else 300)
        expect(f"{tag}: same as native", r.returncode == 0, r.stderr)
        note(f"{tag}: {len(objs)} objects, {r.stdout.strip()}")


# ---- the abstract state against a concrete machine

CODE = [bytes.fromhex(h) for h in """50 55 56 58 5d 5e 4883ec08 4883ec18 4883ec20 4883ec40 4883c408 4883c420 4883c440 4883e4f8 4883e4f0 4883e4e0 4883e4c0
    4889e5 488d6c2410 488d6c2420 488d6d08 488d6df8 4883c508 4883ed10 4889ec 488d6500 488d65f8 488d6510 c9 4889e0 4889c4 4c8d5c2430 4c89dc 498d63f0 4889eb 4889dd
    4889e6 488d66f8 4887dd 4889d5 bd01000000 40b500 4829d5 31c0 b820000000 b840000000 48c7c010000000 e800000000 4829c4 488d2424 488da42480000000""".split()]


def simulate(insn, r, probe):
    """rsp and copies as plain numbers; None: this sequence would use memory above the entry rsp."""
    m, ops, name = insn.mnemonic, insn.operands, insn.reg_name
    mask, base = fs.M64, lambda o: r[name(o.mem.base)] + o.mem.disp
    if m == "push":
        r["rsp"] -= 8
        r["mem"][r["rsp"]] = r[name(ops[0].reg)]
    elif m == "pop" or m == "leave":
        if m == "leave":
            r["rsp"] = r["rbp"]
        r["rbp" if m == "leave" else name(ops[0].reg)] = r["mem"].get(r["rsp"], 0x5555)
        r["rsp"] += 8
    elif m == "call":
        if not probe:
            for x in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
                r[x] = random.getrandbits(64)
    elif m == "xchg":
        a, b = (name(o.reg) for o in ops)
        r[a], r[b] = r[b], r[a]
    else:
        d = name(ops[0].reg)
        full = {"ebp": "rbp", "bpl": "rbp", "eax": "rax"}.get(d, d)
        v = base(ops[1]) if m == "lea" else ops[1].imm if ops[1].type == fs.cs.X86_OP_IMM else r.get(name(ops[1].reg), 0)
        old = r[full]
        v = {"mov": v, "lea": v, "add": old + v, "sub": old - v, "and": old & v, "xor": 0}[m]
        r[full] = old & ~0xFF | v & 0xFF if d == "bpl" else v & 0xFFFFFFFF if d in ("ebp", "eax") else v & mask


def abstract(mod, rounds, seed=1):
    """Random instruction sequences: whatever the tracker still claims must hold for a concrete rsp. Returns (steps, first error)."""
    random.seed(seed)
    md = mod.pilot._make_disassembler()
    insns = [next(md.disasm(c, 0x1000, 1)) for c in CODE]
    an = mod.Analyzer(mod.PEImage(ASM))
    steps = kinds = 0
    for _ in range(rounds):
        fn = mod.linked.Function(0x1000, 0x2000)
        fn.probes = {}
        entry = 0x7FF000000008 + 16 * random.randrange(1 << 12)
        r = {x: random.getrandbits(64) for x in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11")}
        r["rsp"], r["mem"] = entry, {}
        s, tracker = mod.Stack(), mod._Tracker(an, fn)
        for k in range(random.randrange(4, 24)):
            i = random.randrange(len(insns))
            insn = insns[i]
            is_probe = insn.mnemonic == "call" and random.random() < 0.7
            fn.probes = tracker.probes = {i: "probe"} if is_probe else {}
            try:
                tracker.access(insn, s)
                s = tracker.step(i, insn, s)[0]
            except mod._Refused:
                continue
            simulate(insn, r, is_probe)
            if s.lo < 0 or s.hi > 0x8000:
                break
            steps, kinds = steps + 1, kinds + (not s.exact)
            depth = entry - r["rsp"]
            ok = s.lo <= depth <= s.hi and s.mod == r["rsp"] % 16 and all(r[x] == entry - d & mod.M64 for x, d in s.regs) \
                and (s.rax is None or s.rax[0] == r["rax"]) and s.exact == (s.lo == s.hi)
            if not ok:
                return steps, kinds, f"after {insn.mnemonic} {insn.op_str}: {s}, regs {set(s.regs)}, rax {s.rax}, real depth {depth}, rsp % 16 = {r['rsp'] % 16}"
    return steps, kinds, None


def rules():
    steps, ranged, error = abstract(fs, 40000)
    expect("random stack code", error is None and steps > 100000 and ranged > 10000, (steps, ranged, error))
    note(f"{steps} random steps against a concrete machine, {ranged} of them realigned")
    S = fs.Stack
    md = fs.pilot._make_disassembler()
    tracker = fs._Tracker(fs.Analyzer(fs.PEImage(ASM)), fs.linked.Function(0x1000, 0x2000))
    for a in (16, 32, 64):                                  # the bounds are reached, and nothing lies outside
        insn = next(md.disasm(bytes([0x48, 0x83, 0xE4, 256 - a]), 0, 1))
        for d in range(0, 200, 8):
            got = tracker.step(a, insn, S().at(d))[0]
            real = {e - ((e - d) & -a) for e in range(1 << 20 | 8, (1 << 20) + 1024, 16)}
            expect(f"and rsp, -{a} at depth {d}", (got.lo, got.hi, got.mod) == (min(real), max(real), 0), (got, real))
    for x, y, want in ((S().at(8), S().at(8), "8"), (S().at(8), S().at(16), None), (S(8, 24, 0), S(40, 56, 0), "8..56 (realigned)"), (S(8, 24, 0), S(16, 32, 8), None), (S(8, 24, 0), S().at(8), None)):
        try:
            got = str(x.join(y))
        except fs._Refused:
            got = None
        expect(f"join {x} and {y}", got == want, got)
    j = S(8, 8, 0, frozenset({("rbp", 8), ("rbx", 16)}), (64, True)).join(S(8, 8, 0, frozenset({("rbp", 8), ("rbx", 24)}), (64, False)))
    expect("join keeps equal registers", j.regs == {("rbp", 8)} and j.rax is None, j)

    # the value prover forgets its stack slots when rsp or rbp is replaced
    jt = fs.jump_tables
    for code in ("c9", "4889ec", "488d6500", "4883e4e0", "4829c4"):
        fn = fs.linked.Function(0x1000, 0x2000)
        prover, st = fs.dp._Prover(fs.linked, fs.Analyzer(fs.PEImage(ASM)), fn, None), jt._State()
        st.depth = 16
        st.loc[(-16, 8)] = st.define("x")
        insn = next(md.disasm(bytes.fromhex(code), 0x1000, 1))
        prover.step(0x1000, insn, st)
        expect(f"{insn.mnemonic} {insn.op_str}: prover", st.depth is None and not any(isinstance(k, tuple) for k in st.loc) and "rsp" in prover.gpr_writes(insn), (st.depth, st.loc))
        expect(f"{insn.mnemonic} {insn.op_str}: rbp", ("rbp" in prover.gpr_writes(insn)) == (code == "c9"))
    be = fs._private_isa_extended()
    expect("isa_extended itself is unchanged", be.linked is not fs.linked and "leave" not in be.pilot.SUPPORTED_MNEMONICS and codes(be, ASM, "ok_leave"))
    api = "API_VERSION Unproven set_pause pause_enabled check check_ranges translate build find_calls opportunities check_conditional translate_conditional build_conditional"
    expect("API", all(hasattr(fs, n) for n in api.split()) and not {n for n in vars(be) if not n.startswith("_")} - set(vars(fs)) - {"ie", "BMI2_MNEMONICS", "CARRY_MNEMONICS",
           "CMPXCHG_WIDE_MNEMONICS", "LOCK_ALU_MNEMONICS", "LOCK_BIT_MNEMONICS", "PREFETCH_MNEMONICS", "STRING_MNEMONICS"}, {n for n in vars(be) if not n.startswith("_")} - set(vars(fs)))
    fs.set_pause(False)
    expect("set_pause", not fs.pause_enabled() and not fs.ix.pause_enabled())
    fs.set_pause(True)
    probe = fs.ProbeAnalyzer(fs.PEImage(ASM))
    fn = probe.function(probe.image.exports["ok_nest"])
    expect("ProbeAnalyzer", not fn.issues and not fn.insns, fn.issues)


FAULTS = {
    "padding ignored": ("(s.lo + 8, s.hi + a - 8) if s.mod == 8", "(s.lo, s.hi) if s.mod == 8"),
    "padding one step short": ("(s.lo, s.hi + a - 16)", "(s.lo, s.hi)"),
    "leave without the pop": ("return kept.at(d).move(-8), [same", "return kept.at(d), [same"),
    "other writes to rbp ignored": ("kept = s.lose(written)", "kept = s"),
    "calls keep r11": ("return s.lose(_VOLATILE), [], []", "return s, [], []"),
    "copy of a realigned rsp": ('if source == "rsp" and s.exact else', 'if source == "rsp" else'),
    "lea with the wrong sign": ("return kept.at(d - shift), [same", "return kept.at(d + shift), [same"),
    "paths with different rbp": ("self.regs & other.regs", "self.regs | other.regs"),
    "return address not protected": ("if writes and hi > -op.size and lo < 8:", "if False:"),
    "realigned range not protected": ("lo, hi = op.mem.disp - s.hi, op.mem.disp - s.lo", "lo = hi = op.mem.disp - s.lo"),
    "exact and realigned meet": ("if self.exact != other.exact or self.mod", "if self.mod"),
    "alignment not checked at calls": ("(s.mod or s.lo < 40)", "(s.lo < 40)"),
    "shadow space not checked": ("(s.mod or s.lo < 40)", "(s.mod)"),
    "ret from the lower bound": ("if (s.lo, s.hi) != (0, 0):\n                    return bad", "if s.lo:\n                    return bad"),
    "tail jump not checked": ("if rva in fn.tails and (s.lo, s.hi) != (0, 0):", "if False:"),
    "sub rsp, rax without a probe": ("and s.rax and s.rax[1]:", "and s.rax:"),
    "any size for the probe": ("if s.rax is None:", "if s.rax is None:\n                s = dataclasses.replace(s, rax=(4096, False))\n            if False:"),
    "reach through rbp ignored": ("lo = hi = op.mem.disp - d", "lo = hi = min(op.mem.disp - d, 64)"),
    "probes not compared": ("== code and not", "!= b'' and not"),
}


def broken():
    """Deliberate faults in frame_stack.py: the refusals, reaches or the concrete machine must notice each."""
    good = BACKEND.read_text().replace("HERE = pathlib.Path(__file__).resolve().parent", f"HERE = pathlib.Path({str(HERE)!r})")
    want = {f"no_{n}": code for code, names in WANT.items() for n in names.split()}

    def problem(mod):
        return abstract(mod, 3000)[2] or next((f"{k} gives {got}" for k in NO if want[k] not in (got := codes(mod, ASM, k))), None) \
            or next((f"{k} accepted" for k in AR if k != "ar_8" and not codes(mod, ASM, k)), None) or next((f"{k} refused" for k in OK if codes(mod, ASM, k)), None)

    expect("no problem without a fault", problem(fs) is None, problem(fs))
    for n, (what, (old, new)) in enumerate(FAULTS.items()):
        if not expect(f"fault exists: {what}", good.count(old) == 1, good.count(old)):
            continue
        path = B / f"broken{n}.py"
        path.write_text(good.replace(old, new))
        spec = importlib.util.spec_from_file_location(f"broken{n}", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        expect(f"noticed: {what}", problem(mod))
        del sys.modules[spec.name]
    note(f"{len(FAULTS)} deliberate faults")


# ---- the fixtures of the layers below; their folders are only read

def without_checks(text):
    return [x for x in text.splitlines() if "frame pointer was changed" not in x and "rsp is not where" not in x and "write over the return address" not in x]


def ix_fixture():
    """(exe, functions with a model, folder) of the assembly fixture of isa-extended."""
    work, cases = B / f"ix_{sys.argv[1]}", load("isa-extended", "cases")
    work.mkdir(exist_ok=True)
    cases.write(work)
    exe = work / "fixture.exe"
    must("x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", work / "fixture.s", work / "fixture.def", "-o", exe)
    return exe, [f"t_{c[0]}" for c in cases.build()] + [*cases.SMALL, *cases.STOS], work


def forms(*extra):
    """All instruction forms of isa-extended against its own model."""
    exe, names, work = ix_fixture()
    fs.build(exe, [ROOT / "isa-extended" / "harness.c"], work / "app", exports=names, prefix="ix_", flags=[f"-I{work}", *extra])
    r = run(work / "app", exe, "all", *(["200"] if extra else []))
    expect("isa-extended forms", r.returncode == 0, r.stderr)
    note(f"isa-extended forms{' ASan+UBSan' if extra else ''}: {r.stdout.strip()}")


def regress_o2():
    forms()


def regress_san():
    forms(*SAN, "-O0")                      # one file with 285 forms: -O1 takes over a minute and finds no more


def regress_same():
    """Where no frame register is involved, this layer must decide and generate the same as the one below."""
    exe, names, _ = ix_fixture()
    low, exports = frozen(), sorted(fs.PEImage(exe).exports)
    diff = [n for n in exports if codes(low, exe, n) != codes(fs, exe, n)]
    expect(f"isa-extended: same verdict for {len(exports)} functions", not diff, diff)
    kw = dict(exports=names, prefix="ix_", header_name="same.h")
    expect("isa-extended: same generated code", without_checks(low.translate(exe, **kw).c_source) == without_checks(fs.translate(exe, **kw).c_source))
    note(f"{len(exports)} functions of isa-extended: same verdict, same code")


def regress_c():
    """The C fixture of isa-extended."""
    ext, fx = ROOT / "isa-extended", ["fx_" + n for n in "mul256 add2 cas bits subxor shift pext fill swap hint run".split()]
    ref = reference("ext", source=ext / "fixture_ext.c")
    for o in ("-O2", "-O0"):
        exe = B / f"ext{o}.exe"
        must("x86_64-w64-mingw32-gcc", *COMMON, "-madx", "-mcx16", "-mprfchw", o, "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", ext / "fixture_ext.c", "-o", exe)
        fs.build(exe, [ext / "harness_ext.c", ref], B / f"ext{o}", exports=fx, prefix="ix_")
        r = run(B / f"ext{o}", exe, 500)
        expect(f"isa-extended C fixture {o}", r.returncode == 0, r.stderr)
        note(f"isa-extended C fixture {o}: {r.stdout.strip()}")


def regress_low():
    """atomics and vector-extra."""
    for folder, stem, prefix, extra in (("atomics", "atomics", "at_", ()), ("vector-extra", "vector_extra", "ve_", ("-mavx2",))):
        work = B / f"regress_{stem}"
        (work / "build").mkdir(parents=True, exist_ok=True)
        dll = work / "build" / f"fixture_{stem}.dll"
        must("x86_64-w64-mingw32-gcc", "-O2", *extra, "-fno-stack-protector", "-shared", "-nostdlib", "-e", "0", "-Wl,--image-base,0x180000000",
             "-Wl,--no-insert-timestamp", ROOT / folder / f"fixture_{stem}.c", "-o", dll)
        (work / "harness.c").write_text((ROOT / folder / "harness.c").read_text())
        c = fs.translate(dll, prefix=prefix, header_name=f"lifted_{stem}.h").write(work / "build" / f"lifted_{stem}.c")
        for tag, f in (("o2", ()), ("san", SAN)):
            must("clang", *fs.CFLAGS, *f, work / "harness.c", c, "-lm", "-o", work / tag)
            r = run(work / tag, dll, 0)
            expect(f"{folder} {tag}", r.returncode == 0, r.stderr)
            note(f"{folder} {tag}: {(r.stdout.strip().splitlines() or [''])[-1]}")


def wide():
    """The wide-entry fixture. At -O0 its arguments are read through rbp, which the layer below did not see."""
    we, src = load("wide-entry", "wide_entry"), ROOT / "wide-entry"
    t = (src / "test_wide_entry.py").read_text()
    names = re.findall(r'"(\w+)"', t[t.index("WIDE_ENTRIES"):t.index("ALL_PLAN")])
    must("clang", "-O2", "-D__declspec(x)=", "-c", src / "fixture_wide.c", "-o", B / "wide_ref.o")
    must("clang", "-D__declspec(x)=", *SAN, "-c", src / "fixture_wide.c", "-o", B / "wide_ref_san.o")
    many = {"wide_sum16": 136, "wide_sum32": 264, "wide_mix16": 136, "wide_shadow_align": 136, "wide_recurse": 136, "wide_buffer_mix": 168, "wide_over33": 272}
    for cc, o, san in (("gcc", "-O0", 0), ("gcc", "-O0", 1), ("gcc", "-O2", 0), ("clang", "-O0", 0), ("clang", "-O2", 0)):
        tag = f"wide_{cc}{o}{'_san' if san else ''}"
        exe = B / f"{tag}.exe"
        flags = ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-omit-frame-pointer", o]
        if cc == "gcc":
            must("x86_64-w64-mingw32-gcc", *flags, "-c", src / "fixture_wide.c", "-o", B / f"{tag}.obj")
        else:
            must("clang", "-target", "x86_64-w64-windows-gnu", *flags, "-fasynchronous-unwind-tables", "-c", src / "fixture_wide.c", "-o", B / f"{tag}.obj")
        must("x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,std_sum8,--no-insert-timestamp", B / f"{tag}.obj", "-lgcc", "-o", exe)
        prog = we.Program(exe, max_args=32, backend=BACKEND)
        if cc == "clang":
            # wide_shadow_align writes to (&a0)[1..3], which is only the home space in code from GCC: here it hits other things
            names, many = [n for n in names if n != "wide_shadow_align"], {n: r for n, r in many.items() if n != "wide_shadow_align"}
            if o == "-O2":
                expect(f"{tag} wide_shadow_align: write over the return address", {i.code for i in prog.plan(["wide_shadow_align"]).refused.popitem()[1]} == {"stack_access"})
        plan = prog.plan([*names, "wide_over33"])
        if not expect(f"{tag}: complete plan", plan.complete, plan.refused):
            continue
        for n, reach in many.items():
            expect(f"{tag} {n}: reach {reach}", prog.unit(prog.image.exports[n]).reach == reach, prog.unit(prog.image.exports[n]).reach)
        extra = SAN if san else ()
        objs = prog.compile_each(plan.units.values(), B / f"{tag}.units", jobs=1, flags=extra)
        for n in [*many, "wide_tail_20"]:
            expect(f"{tag} {n}: the 8-argument entry refuses it", "more than 8 arguments" in str(prog.requirements(objs, [n])))
        expect(f"{tag}: 33 arguments refused", "more than 32 arguments" in str(prog.requirements(objs, wide_entries=["wide_over33"])))
        if cc == "clang":
            continue                                        # its harness needs all functions; fc_wide16 runs in `programs`
        prog.link(objs, B / tag, entries=["std_sum8"], wide_entries=names, c_files=[src / "harness.c", B / ("wide_ref_san.o" if san else "wide_ref.o")], prefix="we_", flags=extra)
        r = run(B / tag, exe, "all", 100 if san else 250)
        expect(f"{tag}: same as native", r.returncode == 0, r.stderr)
        note(f"{tag}: {r.stdout.strip()}")
        for mode in ("trap_oob_canary", "trap_arg_count"):
            expect(f"{tag} {mode}", run(B / tag, exe, mode).returncode != 0)
    old = we.Program(B / "wide_gcc-O0.exe", max_args=32, backend=ROOT / "isa-extended" / "isa_extended.py")
    reach = old.unit(old.image.exports["wide_sum16"]).reach
    expect("the layer below lets the 8-argument entry call wide_sum16 -O0", reach <= 72, reach)


PARTS = {f.__name__: f for f in (fixtures, asm, asm_san, refusals, gcc, clang, programs, rules, broken, regress_o2, regress_san, regress_same, regress_c, regress_low, wide)}
if __name__ == "__main__":
    part = sys.argv[1]
    print(f"== {part}", flush=True)
    try:
        PARTS[part]()
    except Exception as exc:                    # a build that fails is a failed check, not a missing one
        expect(f"{part} ran to the end", False, f"{type(exc).__name__}: {exc}")
    print(f"  {passed} passed, {failed} failed", flush=True)
    (B / f"{part}.json").write_text(json.dumps([passed, failed]))
    raise SystemExit(failed != 0)
