#!/usr/bin/env python3
"""Tests for leaf_entries.py on original fixtures only: ./run.sh, or name parts: edges order patched chain broken addressvalues
unaligned clang_O1 clang_O2 gcc_O2 objectcalls"""
import pathlib
import random
import re
import shutil
import struct
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import leaf_entries as le  # noqa: E402

BUILD = HERE / "build"
OC_DIR, AV_DIR = HERE.parent / "object-calls", HERE.parent / "address-values"
old = le._load("_test_object_calls_backend", OC_DIR / "object_calls.py")          # the backend below, without this layer
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
LEAVES = ["leaf_add", "leaf_mix", "leaf_max", "leaf_sum", "leaf_thunk", "leaf_choose", "leaf_tick", "leaf_scale", "Counter::get", "Counter::bump",
          "Counter::both", "Twice::get", "Twice::bump", "Twice::both"]
NOT_TAKEN = {"leaf_choose", "leaf_tick", "Counter::both"}      # called directly, or never
CASES = ["le_struct", "le_const", "le_table", "le_local", "le_float", "le_token", "le_store", "le_pass", "le_method", "le_get", "le_thunk", "le_both"]
NEW_CALLS = {"le_struct": {"leaf_add", "leaf_mix", "leaf_max", "leaf_sum"}, "le_const": {"leaf_mix"}, "le_float": {"leaf_scale"},
             "le_table": {"leaf_add", "leaf_mix", "leaf_max", "leaf_sum"}, "le_local": {"leaf_sum", "leaf_add", "leaf_thunk", "leaf_mix"},
             "le_method": {"Counter::get", "Counter::bump", "Twice::get", "Twice::bump"}, "le_get": {"Counter::get"},
             "le_thunk": {"leaf_thunk"}, "le_both": {"Twice::both"}}
DYNAMIC = {"unproven_call", "unproven_switch", "indirect_branch"}
passed = failed = 0


def expect(name, ok, detail=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(f"  {'PASS' if ok else 'FAIL'} {name}{'' if ok else ': ' + str(detail)[:700]}", flush=True)


def run(*args):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def codes(plan):
    return {i.code for v in plan.refused.values() for i in v}


def symbols(exe):
    """Leaf name -> RVA, from the linker's own list."""
    base, out = le.PEImage(BUILD / f"{exe}.exe").image_base, {}
    if exe.startswith("clang"):
        found = [(n, int(a, 16)) for n, a in re.findall(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})", (BUILD / f"{exe}.map").read_text(), re.M)]
        plain = lambda n: re.sub(r"^\?(\w+)@(?:(\w+)@)?@.*", lambda m: f"{m[2]}::{m[1]}" if m[2] else m[1], n)  # noqa: E731
    else:
        lines = subprocess.check_output(["x86_64-w64-mingw32-nm", "-C", BUILD / f"{exe}.exe"], text=True).splitlines()
        found = [(ln.split(None, 2)[2], int(ln.split()[0], 16)) for ln in lines if len(ln.split(None, 2)) == 3]
        plain = lambda n: n.split("(")[0]  # noqa: E731
    for n, a in found:
        out[plain(n)] = a - base
    return out


def text_rvas(img):
    return [t for s in img.sections if s.is_code for t in range(s.rva, s.rva + s.vsize)]


def kinds(prog, plan):
    return {p.kind for u in plan.units for f in [prog._an.function(u)] for p in [*f.pointer_calls.values(), *f.pointer_tails.values()]}


def fixtures(*exes):
    for exe in exes:
        path, syms = BUILD / f"{exe}.exe", symbols(exe)
        new, before = le.program(path), old.program(path)
        img, leaves = new.image, {n: syms[n] for n in LEAVES}
        known = before._an._entries()
        expect(f"{exe}: the linker put {len(leaves)} leaves in no .pdata range, export or other table", all(
            img.runtime_function(t) is None and t not in known for t in leaves.values()) and img.runtime_function(syms["heavy"]))
        expect(f"{exe}: each is a verified leaf entry", all(le.is_verified_leaf(img, t) for t in leaves.values()),
               {n: le.why_not_leaf(img, t) for n, t in leaves.items()})
        others = [t for t in text_rvas(img) if le.is_verified_leaf(img, t) and t not in leaves.values()]
        expect(f"{exe}: of all {len(text_rvas(img))} code bytes, only starts of functions without .pdata are entries", all(
            t in syms.values() and img.runtime_function(t) is None for t in others), list(map(hex, others)))
        plans = {n: new.plan([n]) for n in CASES}
        expect(f"{exe}: all {len(CASES)} programs accepted", all(p.complete for p in plans.values()),
               {n: p.refused for n, p in plans.items() if not p.complete})
        refused = {n: codes(before.plan([n])) for n in CASES if not before.plan([n]).complete}
        # GCC copies two of the pointers as data from .rdata, which needs no function entry
        expect(f"{exe}: object-calls refuses {len(refused)} of them", set(CASES) - set(refused) <= {"le_store"}, refused)
        expect(f"{exe}: with code_address or for the call", all(c & (DYNAMIC | {"code_address"}) for c in refused.values()), refused)
        reached = {n: {t for p in new._an.function(img.exports[n]).pointer_calls.values() for t in p.targets} for n in NEW_CALLS}
        expect(f"{exe}: the proofs name exactly the right leaves", reached == {n: {leaves[m] for m in ms} for n, ms in NEW_CALLS.items()}, reached)
        fn = new._an.function(img.exports["le_token"])
        expect(f"{exe}: taken addresses are recorded", fn.function_addresses == {leaves["leaf_add"], leaves["leaf_sum"]}
               and le.leaf_entries(img, [fn]) == sorted(fn.function_addresses), fn.function_addresses)
        found = set().union(*(kinds(new, p) for p in plans.values()))
        expect(f"{exe}: only proofs, nothing conditional", found == {"constant", "table", "object"}
               and not any(u.conditional for p in plans.values() for u in p.units.values()), found)
        for n in ("no_caller", "no_object", "no_kept"):
            expect(f"{exe}: {n} refused", not new.plan([n]).complete and codes(new.plan([n])) <= DYNAMIC, codes(new.plan([n])))

        define = [f"-D{n.upper()}=0x{img.image_base + leaves[n]:x}ULL" for n in ("leaf_add", "leaf_mix", "leaf_sum", "leaf_thunk")]
        closed = le.closed_program(path)
        roots = [*CASES, "le_apply", "le_log", "le_reset"]
        cplan = closed.plan_closed(roots)
        expect(f"{exe}: closed-calls accepts all, and a callback passed as an argument", cplan.complete and not new.plan(["le_apply"]).complete,
               cplan.refused)
        backends = {"program": (new, new.plan([*CASES, "le_log", "le_reset"]), [])}
        if cplan.complete:
            backends["closed"] = closed.context(cplan), cplan, ["-DHAVE_le_apply"]
        if exe == "clang_O2":
            for name in ("modules", "imports", "heap"):
                mod = le._load(f"_test_{name}", HERE.parent / name / f"{name}.py")
                prog = mod.Program(path, backend=mod.md.load_backend(HERE / "leaf_entries.py") if name != "modules" else HERE / "leaf_entries.py")
                backends[name] = prog, prog.plan([*CASES, "le_log", "le_reset"]), []
        for san in ([], SAN):
            refs = []
            for f in ("fixture", "leaves"):
                refs.append(BUILD / f"{exe}{'_san' if san else ''}_{f}_ref.o")
                subprocess.run(["clang++", "-arch", "arm64", "-O2", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-ffp-contract=off", "-fno-exceptions",
                                "-fno-rtti", *san, "-c", str(HERE / f"{f}.cpp"), "-o", str(refs[-1])], check=True)
            for name, (prog, plan, flags) in backends.items():
                if san and name in ("modules", "imports", "heap"):
                    continue
                tag = f"{exe}_{name}{'_san' if san else ''}"
                entries = list(plan.entries)
                objects = [prog.compile(u, BUILD / f"{tag}.units" / f"fn_{r:x}.o", flags=san) for r, u in plan.units.items()]
                own = {f"fn_{t:x}.o" for t in leaves.values()} & {o.name for o in objects}
                prog.link(objects, BUILD / tag, entries=entries, prefix="g_", c_files=[HERE / "harness.c", *refs], flags=[*san, *define, *flags])
                code, text = run(BUILD / tag, path, *(["short"] if san else []))
                expect(f"{tag}: {len(objects)} objects, {len(own)} of them leaves, equal native arm64 ({text})",
                       code == 0 and text.startswith("OK") and len(own) >= len(LEAVES) - 1, text)
                kind = run("file", "-b", BUILD / tag)[1]
                expect(f"{tag}: native arm64 program", "arm64" in kind and "x86" not in kind, kind)
        lost = BUILD / f"{exe}_program.units" / f"fn_{leaves['Counter::get']:x}.o"
        objects = [BUILD / f"{exe}_program.units" / f"fn_{r:x}.o" for r in backends["program"][1].units]
        try:
            new.link([o for o in objects if o != lost], BUILD / f"{exe}_missing", entries=["le_get"], prefix="g_")
            expect(f"{exe}: a missing leaf object", False)
        except le.wide_entry().LinkError as exc:
            expect(f"{exe}: a missing leaf object stops the link", set(exc.missing) == {leaves["Counter::get"]}, exc)

        res = le.build(path, [HERE / "harness.c", *(BUILD / f"{exe}_{f}_ref.o" for f in ("fixture", "leaves"))], BUILD / f"{exe}_whole",
                       exports=roots, prefix="g_", flags=[*define, "-DHAVE_le_apply"])
        code, text = run(BUILD / f"{exe}_whole", path)
        listed = {int(t, 16) for t in res.manifest["verified_leaf_entries"]}
        expect(f"{exe}: whole-image translate() equals native arm64 ({text})", code == 0 and text.startswith("OK"), text)
        expect(f"{exe}: its manifest lists the leaves", listed >= {t for n, t in leaves.items() if n not in NOT_TAKEN}
               and listed <= set(leaves.values()), sorted(set(leaves.values()) ^ listed))


def unaligned():
    # GCC -O1 does not align functions: nothing marks where these leaves start, so they stay refused
    path, syms = BUILD / "gcc_O1.exe", symbols("gcc_O1")
    prog = le.program(path)
    leaves = {n: syms[n] for n in LEAVES}
    odd = {n for n, t in leaves.items() if t % 16}
    expect(f"gcc_O1: {len(odd)} of {len(leaves)} leaves are not aligned and not verified", len(odd) > 8 and not any(
        le.is_verified_leaf(prog.image, leaves[n]) for n in odd))
    expect("gcc_O1: their address is refused", codes(prog.plan(["le_token"])) == {"code_address"}, codes(prog.plan(["le_token"])))


# label -> part of the reason. Everything in edge.s that is not named here or l_* has .pdata.
REASONS = {
    "own": ".pdata range", "mid_cc": ".pdata range", "mid_90": ".pdata range",
    "in_leaf_cc": "a label of", "in_leaf_90": "a label of", "in_loop": "a label of", "in_unaligned": "not 16-byte", "in_unsupported": "a label of",
    "in_nonleaf": "a label of", "computed": "a label of", "self_cc": "a label of", "self_90": "a label of", "late_target": "a label of",
    "rsp": "no_unwind", "push": "no_unwind", "rbx": "no_unwind", "xmm6": "no_unwind", "call": "no_unwind", "call_bare": "stack_abi",
    "leave": "dynamic_stack", "cpuid": "unsupported", "runs_off": "bad_flow", "data": "invalid_bytes", "text": "unsupported",
    "numbers": "unknown_data", "forever": "never returns", "ret_n": "ret with an operand", "reads_code": "code_address", "jmp_reg": "indirect_branch",
    "jmp_middle": ".pdata range", "jmp_label": ".pdata range", "below_rsp": "stack_access", "over_ra": "stack_access", "unpadded": "no padding",
    "unaligned_padded": "not 16-byte", "padding": "starts with padding", "cycle_a": "refers to itself", "cycle_b": "refers to itself",
    "into_cycle": "refers to itself", "mutual_a": "refers to itself", "mutual_b": "refers to itself", "tail_push": "no_unwind",
    "takes_push": "no_unwind", "late": "label inside itself"}
VALUES = {"l_first": "c + d", "l_cc": "c + 2 * d", "l_90": "c + 4 * d", "l_nops": "c + 8 * d", "l_behind": "c + d + 1", "l_tail": "c + 1 + 2 * d",
          "l_tail_leaf": "c + 2 + 2 * d", "l_home": "c", "l_loop": "loop(c)"}


def edges():
    path = BUILD / "edge.exe"
    prog, before = le.program(path), old.program(path)
    img = prog.image
    sym = {}
    for line in subprocess.check_output(["x86_64-w64-mingw32-nm", path], text=True).splitlines():
        a = line.split()
        if len(a) == 3 and a[2][:2] in ("l_", "n_", "x_"):
            sym[a[2]] = int(a[0], 16) - img.image_base
    bad = {n[2:]: t for n, t in sym.items() if n[0] == "n"}
    expect("every label has an expected answer", set(bad) == set(REASONS), set(bad) ^ set(REASONS))
    inside = {"own", "mid_cc", "mid_90"}
    aligned = [n for n in bad if n not in ("in_unaligned", "unaligned_padded")]
    expect("the refused labels are 16-byte aligned, and padded, except where that is the point", all(bad[n] % 16 == 0 for n in aligned) and all(
        img.read(bad[n] - 1, 1) in (b"\xcc", b"\x90", b"\x00") for n in aligned if n != "unpadded"))
    expect("only the .pdata cases have .pdata", {n for n, t in bad.items() if img.runtime_function(t)} == inside)
    for n, t in sorted(bad.items()):
        why = le.why_not_leaf(img, t)
        expect(f"n_{n}: {why}", why and REASONS[n] in why, why)
    fine = {t for n, t in sym.items() if n[0] in "lx"} - {sym["x_in_unsupported"], sym["x_in_nonleaf"], sym["x_computed"]}
    expect(f"of {len(text_rvas(img))} code bytes exactly the {len(fine)} real leaves are entries",
           {t for t in text_rvas(img) if le.is_verified_leaf(img, t)} == fine)
    allowed = {"code_address"} | DYNAMIC
    for n in sorted(img.exports):
        plan = prog.plan([n])
        if n.startswith("no_"):
            want = DYNAMIC if n == "no_call_table" else {"code_address"}
            expect(f"{n}: refused", not plan.complete and codes(plan) <= allowed and codes(plan) & want, plan.refused)
    good = sorted(n for n in img.exports if n.startswith("ok_"))
    expect(f"{len(good)} counterparts proven", all(prog.plan([n]).complete for n in good), {n: prog.plan([n]).refused for n in good})
    gained = [n for n in good if not before.plan([n]).complete]
    # ok_mixed: address-values alone accepts comparing two labels, which must survive one of them becoming a leaf
    expect(f"{len(gained)} of them refused by object-calls", set(good) - set(gained) == {"ok_heavy", "ok_host", "ok_mixed"}, set(good) - set(gained))
    found = {n: kinds(prog, prog.plan([n])) for n in ("ok_call", "ok_call_table", "ok_jump", "ok_checked")}
    expect("calls proven as constant, table and checked", found == {
        "ok_call": {"constant"}, "ok_call_table": {"table"}, "ok_jump": {"table"}, "ok_checked": {"checked"}}, found)

    at = lambda n: f"0x{img.image_base + sym[n]:x}ULL"  # noqa: E731
    lines = [f"V(sub_{sym[n]:x}, {v})" for n, v in VALUES.items()] + [f"V(sub_{sym['l_getter']:x}, {at('l_90')})"]
    stores = {n[3:]: f"l_{n[3:]}" for n in good if f"l_{n[3:]}" in sym}
    stores.update(store="l_cc", gap_cc="l_cc", gap_90="l_cc")
    lines += [f"S(ok_{n}, {at(target)})" for n, target in stores.items()]
    lines += ["V(ok_call, c + 2 * d)", "V(ok_call_table, (c & 1) + d * (c & 1 ? 4 : 2))", "V(ok_jump, (c & 1) + d * (c & 1 ? 4 : 2))",
              "V(ok_heavy, c + 2 * d)", f"V(ok_mixed, {at('l_cc')} - {at('n_mid_90')})", "V(ok_checked, 0)",
              f"same(\"ok_checked a\", guest(g_ok_checked, {at('l_cc')}, 5), {at('l_cc')} + 10);",
              f"same(\"ok_checked b\", guest(g_ok_checked, {at('l_90')}, 5), {at('l_90')} + 20);"]
    (BUILD / "edge_checks.inc").write_text("\n".join(lines) + "\n")
    entries = [*good, *(sym[n] for n in [*VALUES, "l_getter"])]
    plan = prog.plan(entries)
    for san in ([], SAN):
        tag = f"edge{'_san' if san else ''}"
        objects = prog.compile_each(plan.units.values(), BUILD / f"{tag}.units", jobs=1, flags=san)
        prog.link(objects, BUILD / tag, entries=entries, prefix="g_", c_files=[HERE / "harness_edge.c"], flags=[*san, f"-I{BUILD}"])
        code, text = run(BUILD / tag, path)
        expect(f"{tag}: {len(objects)} separately compiled functions give the expected values ({text})", code == 0 and text.startswith("OK"), text)


def order():
    """No answer may depend on what was analyzed before."""
    for path in [*(BUILD / f"{e}.exe" for e in ("edge", "clang_O2", "gcc_O1", "gcc_O2")), AV_DIR / "build" / "bad_addr.dll"]:
        data = path.read_bytes()
        img = le.PEImage(data)
        every = text_rvas(img)
        leaves = [t for t in every if le.is_verified_leaf(img, t)]
        starts = sorted({f.begin for f in img.runtime_functions} | set(img.exports.values()) | set(leaves))

        def look(rvas, fresh=False):
            an, out = le.Analyzer(le.PEImage(data)), {}
            for r in rvas:
                if fresh:
                    an = le.Analyzer(le.PEImage(data))
                f = an.function(r)
                out[r] = (tuple(f.issues), frozenset(f.function_addresses), tuple(sorted(f.pointer_calls.items())),
                          tuple(sorted(f.pointer_tails.items())), tuple(sorted(f.data)), repr(sorted(f.stmts.items())))
            return out
        mixed = random.Random(1).sample(starts, len(starts))
        first = look(starts)
        expect(f"{path.name}: {len(starts)} functions, same result forward, backward, shuffled and alone",
               first == look(reversed(starts)) == look(mixed) == look(starts, fresh=True))
        answers = []
        for seq in (every, every[::-1], random.Random(2).sample(every, len(every))):
            v = le.LeafVerifier(le.PEImage(data))
            answers.append({t: v.why_not(t) for t in seq})
        small = le._MAX_RECORDS
        le._MAX_RECORDS = 3                                    # forgetting must not matter either
        try:
            v = le.LeafVerifier(le.PEImage(data))
            answers.append({t: v.why_not(t) for t in every})
        finally:
            le._MAX_RECORDS = small
        expect(f"{path.name}: same answer and reason for all {len(every)} addresses in any order", all(a == answers[0] for a in answers))


def broken():
    """Without one of its rules the verifier must accept an address that edge.s or bad_addr.dll says is no entry."""
    data = (BUILD / "edge.exe").read_bytes()
    V, P = le.LeafVerifier, le._LeafProof

    def entries():
        v = V(le.PEImage(data))
        return {t for t in text_rvas(v.image) if v.why_not(t) is None}
    right = entries()
    # leaves are checked twice, so both checks have to go
    shape = {(P, "_check_leaf"): lambda self, fn: None, (V, "_shape"): lambda self, fn: fn.issues[0].code if fn.issues else None}
    for name, changes in (
            ("code around it", {(V, "_enclosing"): lambda self, t: None}),
            ("where a function may start", {(V, "_find_boundary"): lambda self, t: None if self.image.runtime_function(t) is None else "x"}),
            ("padding is no start", {(V, "_skip_padding"): lambda self, at, stop: at}),
            ("only leaves", shape),
            ("what it refers to", {(V, "_decide"): lambda self, t: self._alone(t)})):
        real = {(cls, attr): cls.__dict__.get(attr) for cls, attr in changes}
        for (cls, attr), wrong in changes.items():
            setattr(cls, attr, wrong)
        try:
            got = entries()
        finally:
            for (cls, attr), f in real.items():
                setattr(cls, attr, f) if f is not None else delattr(cls, attr)
        expect(f"without the rule '{name}' {len(got - right)} wrong entries appear", got - right, got ^ right)
    expect("and all rules are back", entries() == right)


def patched():
    """The same program with one fact of the file changed."""
    data = (BUILD / "edge.exe").read_bytes()
    img = le.PEImage(data)
    target, = le.program(data)._an.function(img.exports["ok_store"]).function_addresses
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    head = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
    rows = {struct.unpack_from("<I", data, h + 12)[0]: h for h in range(head, head + 40 * struct.unpack_from("<H", data, pe + 6)[0], 40)}
    raw = lambda rva: rva - img.section_at(rva).rva + img.section_at(rva).raw_off  # noqa: E731

    def refused(name, change, reason):
        d = bytearray(data)
        change(d)
        im = le.PEImage(bytes(d))
        why = le.why_not_leaf(im, target)
        expect(f"patched: {name}: {why}", why and reason in why and not le.program(bytes(d)).plan(["ok_store"]).complete, why)
    flags = rows[img.section_at(target).rva] + 36
    refused("writable code section", lambda d: struct.pack_into("<I", d, flags, struct.unpack_from("<I", d, flags)[0] | 0x80000000), "writable")
    index = next(i for i, f in enumerate(img.runtime_functions) if f.begin == img.exports["ok_store"])
    entry = raw(img.dirs[3][0]) + 12 * index
    refused("a .pdata range that covers the leaf", lambda d: struct.pack_into("<I", d, entry + 4, target + 1), ".pdata range")
    refused("an instruction in place of the padding", lambda d: d.__setitem__(raw(target) - 1, 0xC3), "no padding")
    refused("the first byte is int3", lambda d: d.__setitem__(raw(target), 0xCC), "starts with padding")
    size = rows[img.section_at(target).rva] + 16
    refused("the section ends in the file before the leaf", lambda d: struct.pack_into("<I", d, size, target - img.section_at(target).rva), "not in the file")
    for t in (-1, 1 << 40, img.sections[1].rva, 0, None, 4096.0):
        expect(f"{t} is no leaf entry", not le.is_verified_leaf(img, t))
    an = le.Analyzer(img)
    fn = an.function(img.exports["no_self_cc"])
    expect("is_verified_leaf(rva, caller_fn) refuses the caller's own range", an.is_verified_leaf(target) and an._verified_leaf(target)
           and an.is_verified_leaf(target, fn) and not an.is_verified_leaf(target, type(fn)(target - 16, target + 16)))


def chain():
    """2000 leaves in a row, each jumping to the one before."""
    count, src, exe = 2000, BUILD / "chain.s", BUILD / "chain.exe"
    lines = [".intel_syntax noprefix", ".text", ".globl start", ".def start; .scl 2; .type 32; .endef", ".seh_proc start", "start: .seh_endprologue",
             "xor eax, eax", "ret", ".seh_endproc", ".p2align 4, 0xCC", "c0: mov eax, ecx", "ret"]
    for n in range(1, count):
        lines += [".p2align 4, 0xCC", f"c{n}: inc ecx", f"jmp c{n - 1}"]
    src.write_text("\n".join(lines) + "\n")
    subprocess.run(["x86_64-w64-mingw32-gcc", "-nostdlib", "-s", "-Wl,-e,start,--no-insert-timestamp", str(src), "-o", str(exe)], check=True)
    img = le.PEImage(exe)
    first = img.runtime_functions[0].end + 15 & ~15
    t0 = time.perf_counter()
    good = [n for n in range(count) if le.is_verified_leaf(img, first + 16 * n)]
    took = time.perf_counter() - t0
    v = le.LeafVerifier(img)
    expect(f"a leaf may depend on {le.MAX_LEAF_CLOSURE - 1} others, not more ({took:.1f} s for {count} leaves)", good == list(range(le.MAX_LEAF_CLOSURE)) and took < 60
           and "more than" in v.why_not(first + 16 * (count - 1)), (good[-1:], took))
    expect("the same from the other end", [n for n in reversed(range(count)) if v.why_not(first + 16 * n) is None] == good[::-1])


def addressvalues():
    """The fixtures of address-values, read only."""
    path = AV_DIR / "build" / "bad_addr.dll"
    img, prog = le.PEImage(path), le.program(path)
    names = sorted(img.exports)
    expect("bad_addr.dll has 21 negative cases", len(names) == 21, names)
    for n in names:
        whole, unit = {i.code for i in le.check(path, exports=[n])}, codes(prog.plan([n]))
        expect(f"{n}: refused with code_address", "code_address" in whole and "code_address" in unit, (whole, unit))
    fns = [prog._an.function(r) for r in img.exports.values()]
    expect("no address in it becomes a callable entry", not any(f.function_addresses or f.pointer_calls or f.pointer_tails for f in fns))
    # Its label is `nop; nop; ret` at the start of the section: refused only because it starts with padding. The same uses of a
    # real leaf are uses of a function address, which the layers below have always allowed for functions with .pdata.
    data = bytearray(path.read_bytes())
    s = img.sections[0]
    expect("found the label", data[s.raw_off:s.raw_off + 3] == b"\x90\x90\xc3")
    data[s.raw_off:s.raw_off + 3] = b"\x31\xc0\xc3"
    real = le.program(bytes(data))
    left = sorted(n for n in names if not real.plan([n]).complete)
    expect(f"with a real leaf in its place, still refused: {', '.join(left)}", {"bad_read_code_bytes", "bad_sub_maybe", "bad_partial_pop16"} <= set(left), left)
    leaf_dll = BUILD / "real_leaf.dll"
    leaf_dll.write_bytes(data)
    (BUILD / "edge_checks.inc").with_name("deref").mkdir(exist_ok=True)
    (BUILD / "deref" / "edge_checks.inc").write_text("V(bad_deref_label, 0)\n")
    if "bad_deref_label" not in left:
        plan = real.plan(["bad_deref_label"])
        real.link(real.compile_each(plan.units.values(), BUILD / "deref.units"), BUILD / "deref_app", entries=["bad_deref_label"], prefix="g_",
                  c_files=[HERE / "harness_edge.c"], flags=[f"-I{BUILD / 'deref'}"])
        code, text = run(BUILD / "deref_app", leaf_dll)
        expect(f"reading code through such an address stops the program ({text})", code != 0 and "trap" in text, (code, text))

    path = AV_DIR / "build" / "fixture_addr.dll"
    out = subprocess.check_output(["x86_64-w64-mingw32-nm", path], text=True)
    vas = [next(hex(int(ln.split()[0], 16)) for ln in out.splitlines() if ln.endswith(f" local_label_{c}")) for c in "abc"]
    prog, below = le.program(path), old.program(path)
    names = sorted(prog.image.exports)
    plan, same = prog.plan(names), below.plan(names)
    expect("fixture_addr.dll: all accepted, generated code unchanged", plan.complete and same.complete and [
        u.c_source.replace(prog.tag, below.tag) for u in plan.units.values()] == [u.c_source for u in same.units.values()], plan.refused)
    for san in ([], SAN):
        tag = f"av{'_san' if san else ''}"
        objects = prog.compile_each(plan.units.values(), BUILD / f"{tag}.units", jobs=1, flags=san)
        prog.link(objects, BUILD / tag, entries=names, prefix="av_", c_files=[AV_DIR / "harness.c"], flags=san)
        code, text = run(BUILD / tag, path, *vas)
        expect(f"{tag}: its own harness passes ({text.splitlines()[-1] if text else ''})", code == 0 and "0 failed" in text, text)
    path = AV_DIR / "build" / "fixture_c_addr.dll"
    expect("fixture_c_addr.dll accepted", le.check(path) == [] and len(le.translate(path).manifest["entry_points"]) == 2)


def objectcalls():
    """The complete test program of object-calls, with this backend. Its folder is only read."""
    class Backend:
        """This module, plus the helpers that test uses."""
        def __getattr__(self, name):
            return getattr(le, name) if hasattr(le, name) else getattr(le.oc, name)
    folder = BUILD / "objectcalls"
    folder.mkdir(parents=True, exist_ok=True)
    for f in [*(OC_DIR / "build").glob("*.exe")]:
        shutil.copyfile(f, folder / f.name)
    before = sys.modules.get("object_calls")
    sys.modules["object_calls"] = Backend()
    try:
        t = le._load("_test_object_calls_suite", OC_DIR / "test_object_calls.py")
    finally:
        sys.modules.pop("object_calls") if before is None else sys.modules.update(object_calls=before)
    t.BUILD = folder
    for name, part in (("fixtures", t.fixtures), ("closed", t.closed), ("compatible", t.compatible), ("edges", t.edges), ("patched", t.patched),
                       ("random", t.random_programs), ("broken", lambda: t.random_programs(True))):
        print(f" object-calls {name}")
        part()
    expect(f"object-calls test program on this backend: {t.passed} passed, {t.failed} failed", t.failed == 0 and t.passed > 100)
    lost = more = 0
    for path in sorted(folder.glob("*.exe")) + [HERE.parent / d / "build" / f"{e}.exe" for d in ("dispatch", "closed-calls") for e in ("gcc_O2", "clang_O2")]:
        if path.exists():
            new, below = le.program(path), old.program(path)
            for r in sorted({f.begin for f in new.image.runtime_functions} | set(new.image.exports.values())):
                a, b = new._make(r), below._make(r)
                if isinstance(b, tuple):
                    more += not isinstance(a, tuple)
                else:
                    lost += isinstance(a, tuple) or a.c_source.replace(new.tag, below.tag) != b.c_source
    expect(f"nothing object-calls accepts is lost or changed; {more} more accepted", not lost, lost)


def main():
    parts = {"edges": edges, "order": order, "patched": patched, "chain": chain, "broken": broken, "addressvalues": addressvalues, "unaligned": unaligned,
             **{e: lambda e=e: fixtures(e) for e in ("clang_O1", "clang_O2", "gcc_O2")}, "objectcalls": objectcalls}
    for n in sys.argv[1:] or parts:
        print(n)
        parts[n]()
    print(f"{passed} passed, {failed} failed")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
