#!/usr/bin/env python3
"""Tests of isa_extended.py. run.sh runs all parts; one part alone: test_isa_extended.py PART (after `fixtures`)."""
import importlib.util
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT, B = HERE.parent, HERE / "build"
sys.path.insert(0, str(HERE))
import cases  # noqa: E402
import isa_extended as ix  # noqa: E402

EXE = B / "fixture.exe"
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
EXT = ["fx_" + n for n in "mul256 add2 cas bits subxor shift pext fill swap hint run".split()]
WANTED = {"adcx", "adox", "xchg", "lock cmpxchg16b", "lock btc", "lock sub", "lock xor", "pext", "pdep", "sarx", "shrd", "rep stosw",
          "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw"}
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:900]}", flush=True)
    return bool(ok)


def run(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, errors="replace", timeout=300, **kw)


def must(*cmd):
    r = run(*cmd)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {r.stderr[-1500:]}")


def note(text):
    print(f"  {text}", flush=True)


def clang(out, *args, flags=()):
    must("clang", *ix.CFLAGS, *flags, f"-I{B}", *args, "-lm", "-o", out)
    return out


def define(name, path):
    return f'-D{name}="{pathlib.Path(path).resolve()}"'


def names():
    return [f"t_{c[0]}" for c in cases.build()] + [*cases.SMALL, *cases.STOS]


def compiled(name, *flags, clang_target=False, libs=()):
    """fixture_ext.c as a Win64 program."""
    out = B / f"{name}.exe"
    common = ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off", "-mbmi2", "-madx", "-mcx16", "-mprfchw", *flags]
    if clang_target:
        must("clang", "-target", "x86_64-pc-windows-msvc", *common, "-fasynchronous-unwind-tables", "-c", HERE / "fixture_ext.c", "-o", B / f"{name}.obj")
        must("lld-link", "/nologo", "/timestamp:0", "/nodefaultlib", "/dynamicbase", "/entry:start", "/subsystem:console", "/noimplib", f"/out:{out}", B / f"{name}.obj")
    else:
        must("x86_64-w64-mingw32-gcc", *common, "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", HERE / "fixture_ext.c", *libs, "-o", out)
    return out


# ---------------------------------------------------------------- parts

def fixtures():
    B.mkdir(exist_ok=True)
    cases.write(B)
    must("x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp,--dynamicbase", B / "fixture.s", B / "fixture.def", "-o", EXE)
    expect("fixture", EXE.exists())


def native():
    """-O2: all forms against the model of harness.c, traps, and the ARM64 code of the atomic helpers."""
    m = ix.build(EXE, [HERE / "harness.c"], B / "o2", exports=names(), flags=[f"-I{B}"]).manifest
    expect("manifest", m["translator"] == "isa_extended" and m["api_version"] == "1.0" and not ix.EXTENDED_MNEMONICS - set(m["opcode_counts"]), m)
    r = run(B / "o2", EXE, "all")
    expect("O2 all forms", r.returncode == 0, r.stderr)
    note(f"O2: {r.stdout.strip()}")
    traps(B / "o2")

    (B / "probe.c").write_text('#include "o2.c"\n' + "".join(f"{t} probe_{n}(X64State *s, uint64_t a, uint64_t b, uint64_t *p) {{ {c} }}\n" for t, n, c in (
        ("int", "cx16", "return x64ix_lock_cmpxchg16b(s, a, p, p + 1, b, b);"), ("int", "cx16n", "return x64ix_cmpxchg16b(s, a, p, p + 1, b, b);"),
        ("int", "cx8", "return x64ix_lock_cmpxchg8b(s, a, p, p + 1, b, b);"), ("void", "bts", "(void)p; x64ix_lock_bts64(s, a, b);"),
        ("void", "btc", "(void)p; x64ix_lock_btc64(s, a, b);"), ("void", "sub", "(void)p; x64ix_lock_sub32(s, a, b);"), ("void", "xor", "(void)p; x64ix_lock_xor8(s, a, b);"))))
    must("clang", *ix.CFLAGS, "-Wno-missing-prototypes", "-c", B / "probe.c", "-o", B / "probe.o")
    dis = run("objdump", "-d", B / "probe.o").stdout
    code = {n: body for n, body in re.findall(r"<_probe_(\w+)>:\n(.*?)(?=\n\n|\Z)", dis, re.S)}
    for n, want in (("cx16", r"\bcaspal\b"), ("cx8", r"\bcasal\b"), ("bts", r"\bldsetal\b"), ("btc", r"\bldeoral\b"), ("sub", r"\bldaddal\b"), ("xor", r"\bldeoralb\b")):
        expect(f"{n} is one ARM64 atomic instruction", re.search(want, code.get(n, "")), code.get(n))
    expect("no library calls for atomics", "___atomic" not in dis)
    expect("cmpxchg16b without lock is not atomic", "cx16n" in code and not re.search(r"\bcasp", code["cx16n"]))


def traps(app):
    odd, ro, oob = "unaligned atomic access", "attempted atomic write to immutable read-only section", "atomic access outside guest stack and mutable data"
    past, st_ro, st_oob = "write outside the caller's buffer", "attempted store to immutable read-only section", "store outside guest stack and mutable data"
    ld, shr, huge = "load outside guest stack, mutable data, and immutable data", "undefined 16-bit shrd count > 16", "rep stos count exceeds the guest address space"
    t = []
    for f, size in (("tr_cx16", 16), ("tr_cx16n", 16), ("tr_cx8", 8), ("tr_cx8n", 8)):
        t += [(f, "buf", o, None if o % size == 0 else odd) for o in (0, 1, 4, 8, 12, 240, 248)]
        t += [(f, "ro", 0, ro), (f, "abs", 0, oob), (f, "abs", 0xDEADBEE0, oob), (f, "abs", 1 << 63, oob), (f, "abs", (1 << 64) - 16, oob), (f, "big", 0x100000, oob), (f, "g", 0, None)]
    for f in ("bts16", "bts32", "bts64", "btc16", "btc64", "sub8", "sub16", "sub32", "sub64", "xor8", "xor16", "xor32", "xor64"):
        size = int(re.search(r"\d+", f)[0]) // 8
        t += [("tr_" + f, "buf", o, odd if o % size else None, 1) for o in (0, 1, 2, 4)]
        t += [("tr_" + f, "ro", 0, ro, 1), ("tr_" + f, "abs", 0, oob, 1), ("tr_" + f, "buf", 256, past, 1), ("tr_" + f, "abs", (1 << 64) - 8, oob, 1)]
    t += [("tr_bts64r", "buf", 0, None, 2047), ("tr_bts64r", "buf", 8, None, -64), ("tr_btc16r", "buf", 0, past, -1), ("tr_btc16r", "buf", 0, past, 0x7FFF),
          ("tr_btc16r", "buf", 2, None, -16), ("tr_bts64r", "ro", 0, ro, 5), ("tr_bts64r", "abs", 0, oob, 1 << 62), ("tr_bts64r", "buf", 1, odd, 64)]
    for c in (0, 1, 15, 16, 32, 33, 48, 17, 18, 31, 49, 63):
        t += [(f, "buf", 0, shr if c & 31 > 16 else None, c, 7) for f in ("tr_shrd16", "tr_shrd16r")]
    t += [("tr_shrdm", "abs", 16, None, 64), ("tr_shrdm", "abs", 16, ld, 1), ("tr_shrdm", "ro", 0, None, 0), ("tr_shrdm", "ro", 0, st_ro, 1)]
    t += [("tr_adcx", "abs", 0, ld), ("tr_pdep", "abs", 16, ld), *(("tr_pre", k, o, None) for k, o in (("abs", 0), ("abs", (1 << 64) - 1), ("abs", 0xDEADBEEF), ("ro", 1)))]
    for w in (1, 2, 4, 8):
        f, n = f"tr_stos{8 * w}", 256 // w
        t += [(f, "buf", 0, None, 0), (f, "buf", 0, None, n, 5), (f, "buf", 0, past, n + 1, 5), (f, "abs", 0, None, 0), (f, "abs", 0, st_oob, 1), (f, "ro", 0, None, 0), (f, "ro", 0, st_ro, 1),
              (f, "big", 16380, st_oob, 100), *((f, "buf", 0, huge, c) for c in ((1 << 32) // w + 1, (1 << 64) - 1, (1 << 63) + 1))]
    for f, kind, off, want, *rest in t:
        r = run(app, EXE, "one", f, kind, off, *rest)
        got = r.returncode == 0 and r.stdout.startswith("returned") if want is None else r.returncode == -6 and r.stderr.strip().endswith("trap: " + want)
        expect(f"{app.name} {f} {kind}+{off} {rest} -> {want or 'returns'}", got, (r.returncode, r.stdout, r.stderr))
    note(f"{app.name}: {len(t)} calls that must stop with the exact message or return")


def sanitized():
    """ASan + UBSan, and the unoptimized translation with all six flags visible to the harness."""
    ix.build(EXE, [HERE / "harness.c"], B / "san", exports=names(), flags=[f"-I{B}", *SAN])
    r = run(B / "san", EXE, "all", 100)
    expect("ASan+UBSan all forms", r.returncode == 0, r.stderr)
    note(f"ASan+UBSan: {r.stdout.strip()}")
    traps(B / "san")


def flags():
    ix.translate(EXE, exports=names(), optimize=False).write(B / "wb.c")
    clang(B / "wb", "-DWHITEBOX", define("TRANSLATED_C", B / "wb.c"), HERE / "harness.c")
    r = run(B / "wb", EXE, "all")
    expect("all six flags", r.returncode == 0, r.stderr)
    note(f"all flags incl. AF: {r.stdout.strip()}")


def refusals():
    img = ix.PEImage(EXE)
    expect("every form is accepted", ix.check(img, exports=names()) == [], ix.check(img, exports=names())[:5])
    neg = cases.refusals()
    for name, _, code, text in neg:
        i = ix.check(img, exports=["bad_" + name])
        expect(f"refused: {name}", i and (not code or any(x.code == code and text in x.detail for x in i)), i)
    note(f"{len(neg)} functions refused for the expected reason")
    for name in cases.SLOTS:
        ok = name in ("slot_imm", "slot_prefetch")
        i = ix.check(img, exports=[name])
        expect(f"{name}: {'accepted' if ok else 'refused'}", i == [] if ok else any(x.code == "unproven_call" for x in i), i)


def rules():
    """What the analysis assumes about each form, against the generated text and the table of defined flags; and the API."""
    img, md, L = ix.PEImage(EXE), ix.pilot._make_disassembler(), ix.linked
    F = {"C": L.CF, "P": L.PF, "A": L.AF, "Z": L.ZF, "S": L.SF, "O": L.OF}
    every = sum(F.values())
    clears = {"ADCX": "C", "ADOX": "O", "CX16": "Z", "CX8": "Z", "BTS": "C", "BTC": "C", "BTSI": "C", "BTCI": "C", "SUB": "CPAZSO", "XOR": "CPZSO"}
    reads = {"ADCX": "C", "ADOX": "O"}
    seen = set()
    for name, op, bits, text, operands, defined in cases.build():
        rva = img.exports["t_" + name]
        insns = list(md.disasm(img.read(rva, 400), rva))
        code = [i for i in insns[:insns.index(next(i for i in insns if i.mnemonic == "ret"))] if ix._handles(i)]
        if op == "NONE" and "prefetch" not in name:
            expect(f"{name}: nop", not code, code)
            continue
        if not expect(f"{name}: one new instruction", len(code) == 1, code):
            continue
        i = code[0]
        seen.add(i.mnemonic)
        kept = L._flag_step(i, every, None)[0]
        undef = L._flag_step(i, 0, None)[0]
        expect(f"{name}: undefined flags", {f for f in "CPZSO" if undef & F[f]} == {f for f in "CPZSO" if f not in defined}, undef)
        want = clears.get(op, "")
        if op == "SHRD":
            n = None if operands[2] == "%cl" else int(operands[2][1:]) & (63 if bits == 64 else 31)
            want = "" if not n else "CPZSO" if n == 1 else "CPZS"
        expect(f"{name}: flags with a new value", {f for f in F if not kept & F[f]} == set(want), kept)
        expect(f"{name}: flags read", L._flag_reads(i.mnemonic) == sum(F[f] for f in reads.get(op, "")), L._flag_reads(i.mnemonic))
        text = "\n".join(ix.pilot._lift_single_instruction(i, "f"))
        expect(f"{name}: registers written", set(re.findall(r"st->(r\w+) = ", text)) == ix.dp._Prover.gpr_writes(None, i), text)
        moved = ix.PEImage(EXE)
        moved.base_relocs = [i.address + i.size - 1]
        expect(f"{name}: refused with a base relocation", any(x.code == "absolute_address" and x.rva == i.address for x in ix.check(moved, exports=["t_" + name])))
    expect("every new mnemonic and xchg", seen == ix.EXTENDED_MNEMONICS | {"xchg"}, seen ^ ix.EXTENDED_MNEMONICS)

    ie = ix.ie
    expect("API", ix.API_VERSION == "1.0" and ix.Unproven is ix.jump_tables.Unproven and ix.NEW_MNEMONICS == ie.NEW_MNEMONICS | ix.EXTENDED_MNEMONICS)
    expect("API of isa_extra", not [n for n in dir(ie) if not n.startswith("_") and callable(getattr(ie, n)) and not hasattr(ix, n) and n not in ("Path",)],
           [n for n in dir(ie) if not n.startswith("_") and callable(getattr(ie, n)) and not hasattr(ix, n)])
    was = ix.pause_enabled()
    ix.set_pause(True)
    on = ix.pause_enabled()
    ix.set_pause(False)
    off = ix.pause_enabled()
    ix.set_pause(was)
    expect("set_pause", on is True and off is False, (on, off))
    end = img.runtime_function(img.exports["t_adcx64_rr"]).end
    rep = ix.check_ranges(img, [(img.exports["t_adcx64_rr"], end)])
    expect("check_ranges", len(rep) == 1 and rep[0].compatible, rep)
    expect("whole image check sees the refused functions", len(ix.check(img)) > 100)
    call = next(i.rva for i in ix.check(img, exports=["slot_bts"]) if i.code == "indirect_branch")
    given = {call: ["slot_imm"]}
    i = ix.check_conditional(img, given, exports=["slot_bts"])
    if expect("conditional API: check", i == [], i):
        m = ix.translate_conditional(img, given, exports=["slot_bts"]).manifest
        expect("conditional API: translate", m["translator"] == "isa_extended" and m["opcode_counts"]["lock bts"] == 2, m)
    saved = ix.pilot.SUPPORTED_MNEMONICS
    ix.pilot.SUPPORTED_MNEMONICS = saved | {"std"}
    expect("rep stos refused once a layer knows std", any("direction flag" in x.detail for x in ix.check(img, exports=["tr_stos16"])))
    ix.pilot.SUPPORTED_MNEMONICS = saved
    spec = importlib.util.spec_from_file_location("plain_isa_extra", ROOT / "isa-coverage" / "isa_extra.py")
    plain = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = plain
    spec.loader.exec_module(plain)
    expect("isa_extra itself is unchanged", plain.linked is not ix.linked and plain.check(EXE, exports=["t_adcx64_rr"]) and "adcx" not in plain.pilot.SUPPORTED_MNEMONICS)
    c = ix.translate(EXE, exports=["cx_ret"]).c_source
    body = c[c.rindex("X64_INLINE"):]
    expect("lock cmpxchg returns rax", "rax" in body, body[:600])


def threads():
    ix.translate(EXE, exports=names()).write(B / "threads.c")
    clang(B / "threads", "-Wno-unused-function", define("TRANSLATED_C", B / "threads.c"), HERE / "harness_threads.c", flags=["-O1", "-fsanitize=thread"])
    env = {"TSAN_OPTIONS": "symbolize=0:halt_on_error=1", "PATH": "/usr/bin:/bin"}       # without: a report can hang in the symbolizer
    for mode in ("shared", "instances"):
        r = run(B / "threads", EXE, mode, env=env)
        expect(f"TSan {mode}", r.returncode == 0 and not r.stderr, r.stderr)
        note(f"TSan {r.stdout.strip()}")
    r = run(B / "threads", EXE, "unlocked", env=env)
    expect("TSan reports cmpxchg16b without lock", r.returncode != 0 and "data race" in r.stderr, (r.returncode, r.stderr))


def broken():
    """The comparison must notice each of these faults."""
    src = B / "broken_base.c"
    ix.translate(EXE, exports=names(), header_name="broken_base.h").write(src)
    good = src.read_text()
    faults = {
        "adcx sets OF": ("(st->cf & 1U);\n    st->cf =", "(st->cf & 1U);\n    st->of ="), "adox reads CF": ("(b & x64_mask(bits)) + (st->of & 1U)", "(b & x64_mask(bits)) + (st->cf & 1U)"),
        "cmpxchg16b keeps rdx": ("*lo = (uint64_t)expected; *hi = (uint64_t)(expected >> 64);", "*lo = (uint64_t)expected;"),
        "cmpxchg8b keeps the upper half": ("*lo = (uint32_t)old; *hi = old >> 32;", "*lo = (*lo & ~0xFFFFFFFFULL) | (uint32_t)old; *hi = old >> 32;"),
        "lock btc sets": ("__atomic_fetch_xor(p, (uint##B##_t)(1ULL << k)", "__atomic_fetch_or(p, (uint##B##_t)(1ULL << k)"),
        "bit offset unsigned": ("x64ix_lock_bts##B##_reg(X64State *st, uint64_t base, int64_t sbit) { \\\n    uint64_t a = 0, k = 0; x64ie_bit_addr(base, sbit,",
                                "x64ix_lock_bts##B##_reg(X64State *st, uint64_t base, int64_t sbit) { \\\n    uint64_t a = 0, k = 0; x64ie_bit_addr(base, sbit & (B - 1),"),
        "lock sub flags of the new value": ("(void)x64_sub(st, __atomic_fetch_sub(", "(void)x64_sub(st, __atomic_sub_fetch("), "lock xor flags of the old value": ("__ATOMIC_SEQ_CST) ^ src, B)", "__ATOMIC_SEQ_CST), B)"),
        "pext keeps gaps": ("mask &= mask - 1, out <<= 1)\n        if (src & mask & (0ULL - mask)) r |= out;", "mask &= mask - 1, out <<= 1)\n        if (src & mask & (0ULL - mask)) r |= mask & (0ULL - mask);"),
        "pdep takes the top bit": ("mask &= mask - 1, src >>= 1)", "mask &= mask - 1, src >>= 2)"), "sarx count mod 64": (">> (cnt & (uint64_t)(bits - 1))) & x64_mask", ">> (cnt & 63)) & x64_mask"),
        "shrd without OF": ("if (cnt == 1ULL) st->of =", "if (cnt == 3ULL) st->of ="), "shrd CF one off": ("(d >> (cnt - 1ULL)) & 1ULL", "(r >> 0) & 1ULL"),
        "shrd by 0 writes": ("if (_sr_c) ", "if (_sr_c != 99) "), "rep stos one short": ("i < cnt; i++) x64_store_n(", "i + 1 < cnt; i++) x64_store_n("), "xchg copies": ("_xr_b = ", "_xr_b = _xr_a; (void)"),
    }
    for n, (what, (old, new)) in enumerate(faults.items()):
        if not expect(f"fault exists: {what}", old in good):
            continue
        c = B / f"broken{n}.c"
        c.write_text(good.replace(old, new))
        app = clang(B / f"broken{n}", define("TRANSLATED_H", B / "broken_base.h"), HERE / "harness.c", c, flags=["-O0", "-Wno-error"])
        r = run(app, EXE, "all", 40)
        expect(f"noticed: {what}", r.returncode != 0 and r.stderr, (r.returncode, r.stdout, r.stderr))
    note(f"{len(faults)} deliberate faults")


def load(folder, name):
    sys.path.insert(0, str(ROOT / folder))
    return importlib.import_module(name)


def reference(tag, *flags):
    must("clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-builtin", "-ffp-contract=off", *flags, "-c", HERE / "fixture_ext.c", "-o", B / f"ref{tag}.o")
    return B / f"ref{tag}.o"


def whole():
    """Compiler-generated code, translated as one file."""
    ref, ref_san = reference(""), reference("_san", *SAN)
    for name, exe in (("gcc_O2", compiled("gcc_O2", "-O2")), ("gcc_O0", compiled("gcc_O0", "-O0")), ("clang_O2", compiled("clang_O2", "-O2", clang_target=True))):
        i = ix.check(exe, exports=EXT)
        if not expect(f"{name}: accepted", not i, i[:4]):
            continue
        counts = ix.build(exe, [HERE / "harness_ext.c", ref], B / f"{name}_app", exports=EXT).manifest["opcode_counts"]
        missing = WANTED - set(counts) - ({"lock btc"} if name == "gcc_O0" else set())           # GCC forms lock btc only when optimizing
        expect(f"{name}: uses the new instructions", not missing, missing)
        r = run(B / f"{name}_app", exe)
        expect(f"{name}: same as native", r.returncode == 0, r.stderr)
        note(f"{name}: {r.stdout.strip()}; lock bts: {counts.get('lock bts', 0)}")
    ix.build(B / "gcc_O2.exe", [HERE / "harness_ext.c", ref_san], B / "gcc_O2_san", exports=EXT, flags=SAN)
    r = run(B / "gcc_O2_san", B / "gcc_O2.exe", 500)
    expect("gcc_O2 ASan+UBSan", r.returncode == 0, r.stderr)
    note(f"gcc_O2 ASan+UBSan: {r.stdout.strip()}")


def programs():
    """Separate compilation with every Program class; the last ones with malloc and free."""
    backend = HERE / "isa_extended.py"
    ref, ref_heap, ref_heap_san = reference("_p"), reference("_heap", "-DHEAP"), reference("_heap_san", "-DHEAP", *SAN)
    plain = compiled("prog_gcc", "-O2")
    lib = run("x86_64-w64-mingw32-gcc", "-print-file-name=libucrt.a").stdout.strip()
    heap = compiled("prog_heap", "-O2", "-DHEAP", libs=[lib])
    clang_exe = compiled("prog_clang", "-O2", clang_target=True)
    jobs = [("modules", "modules", plain, False, ()), ("imports", "imports", plain, False, ()), ("heap", "heap", heap, True, ()),
            ("wide-entry", "wide_entry", clang_exe, False, ()), ("wide-entry", "wide_entry", heap, True, SAN),
            ("win32-imports", "win32_imports", heap, True, ()), ("win32-imports", "win32_imports", heap, True, SAN)]
    for n, (folder, module, exe, has_heap, extra) in enumerate(jobs):
        tag = f"{module}{'_san' if extra else ''}"
        prog = load(folder, module).Program(exe, backend=backend)
        entries = EXT + (["fx_heap", "fx_heap_end"] if has_heap else [])
        plan = prog.plan(entries)
        if not expect(f"{tag}: complete plan", plan.complete, plan.refused):
            continue
        objs = prog.compile_each(plan.units.values(), B / f"p{n}.units", jobs=1, flags=extra)
        native_ref = ref if not has_heap else ref_heap_san if extra else ref_heap
        prog.link(objs, B / f"p{n}", entries=entries, c_files=[HERE / "harness_ext.c", native_ref], prefix="ix_", flags=[*extra, *(["-DHEAP"] if has_heap else [])])
        r = run(B / f"p{n}", exe, 300 if extra else 1000)
        expect(f"{tag}: same as native", r.returncode == 0, r.stderr)
        note(f"{tag}: {len(objs)} objects, {r.stdout.strip()}")
        if has_heap:
            r = run(B / f"p{n}", exe, "heap-end")
            expect(f"{tag}: lock cmpxchg16b over the end of a heap block stops", r.returncode == -6 and r.stdout.startswith("8 extra") and "0 extra" not in r.stdout
                   and "heap block" in r.stderr, (r.returncode, r.stdout, r.stderr))


def regress():
    """The fixtures of the layers below, translated by this one. Their folders are only read."""
    text = (ROOT / "isa-coverage" / "test_isa_extra.py").read_text()
    pos = re.findall(r'"(t_\w+)"', text[text.index("POS_EXPORTS"):text.index("SAN_FLAGS")])
    (B / "isa.def").write_text("EXPORTS\n" + "\n".join([*pos, "bad_int3", "bad_shld16_oob"]) + "\n")
    exe, src = B / "isa.exe", ROOT / "isa-coverage"
    must("x86_64-w64-mingw32-gcc", "-nostdlib", "-Wl,-e,t_lzcnt64,--no-insert-timestamp", src / "fixture_isa.s", B / "isa.def", "-o", exe)
    ix.set_pause(True)
    for tag, extra in (("isa_o2", ()), ("isa_san", SAN)):
        ix.build(exe, [src / "harness.c"], B / tag, exports=pos, prefix="ie_", flags=extra)
        r = run(B / tag, exe, "all")
        expect(f"isa-coverage {tag}", r.returncode == 0, r.stderr)
        note(f"isa-coverage {tag}: {r.stdout.strip()}")
        for mode in ("trap_unaligned_vmovntps256", "trap_unaligned_vmovntps128"):
            r = run(B / tag, exe, mode)
            expect(f"isa-coverage {tag} {mode}", r.returncode != 0 and "trap" in r.stderr, r)
    for name in ("bad_int3", "bad_shld16_oob"):
        expect(f"isa-coverage {name}", any(i.code == "unsupported" for i in ix.check(exe, exports=[name])))
    ix.set_pause(False)
    expect("isa-coverage pause off", any(i.code == "unsupported" for i in ix.check(exe, exports=["t_pause_spin"])))
    ix.set_pause(True)

    for folder, stem, prefix, extra in (("atomics", "atomics", "at_", ()), ("vector-extra", "vector_extra", "ve_", ("-mavx2",))):
        work = B / f"regress_{stem}"
        (work / "build").mkdir(parents=True, exist_ok=True)
        dll = work / "build" / f"fixture_{stem}.dll"
        must("x86_64-w64-mingw32-gcc", "-O2", *extra, "-fno-stack-protector", "-shared", "-nostdlib", "-e", "0", "-Wl,--image-base,0x180000000",
             "-Wl,--no-insert-timestamp", ROOT / folder / f"fixture_{stem}.c", "-o", dll)
        (work / "harness.c").write_text((ROOT / folder / "harness.c").read_text())
        c = ix.translate(dll, prefix=prefix, header_name=f"lifted_{stem}.h").write(work / "build" / f"lifted_{stem}.c")
        for tag, f in (("o2", ()), ("san", SAN)):
            clang(work / tag, work / "harness.c", c, flags=f)
            r = run(work / tag, dll, 0)
            expect(f"{folder} {tag}", r.returncode == 0, r.stderr)
            note(f"{folder} {tag}: {(r.stdout.strip().splitlines() or [''])[-1]}")

    we = load("wide-entry", "wide_entry")
    t = (ROOT / "wide-entry" / "test_wide_entry.py").read_text()
    wide = re.findall(r'"(\w+)"', t[t.index("WIDE_ENTRIES"):t.index("ALL_PLAN")])
    exe = B / "wide.exe"
    must("x86_64-w64-mingw32-gcc", "-O2", "-ffreestanding", "-fno-builtin", "-nostdlib", "-fno-stack-protector", "-s", "-Wl,-e,std_sum8,--no-insert-timestamp",
         ROOT / "wide-entry" / "fixture_wide.c", "-o", exe)
    must("clang", "-O2", "-D__declspec(x)=", "-c", ROOT / "wide-entry" / "fixture_wide.c", "-o", B / "wide_ref.o")
    prog = we.Program(exe, max_args=32, backend=HERE / "isa_extended.py")
    plan = prog.plan(wide)
    if expect("wide-entry: complete plan", plan.complete, plan.refused):
        prog.link(prog.compile_each(plan.units.values(), B / "wide.units", jobs=1), B / "wide", entries=["std_sum8"], wide_entries=wide,
                  c_files=[ROOT / "wide-entry" / "harness.c", B / "wide_ref.o"], prefix="we_")
        r = run(B / "wide", exe, "all", 250)
        expect("wide-entry fixture", r.returncode == 0, r.stderr)
        note(f"wide-entry: {r.stdout.strip()}")


PARTS = {f.__name__: f for f in (fixtures, native, sanitized, flags, refusals, rules, threads, broken, whole, programs, regress)}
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
