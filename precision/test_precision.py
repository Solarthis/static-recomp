"""Tests for precision.py. Run through run.sh.
    native BUILD...   linked fixture against its own source on arm64
    analysis          refusals, alignment, unchanged behaviour without the new opcodes, subclassing, isolation"""
import dataclasses
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import precision as pr  # noqa: E402

B = HERE / "build"
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:400]}")


def native(builds):
    san = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
    for b in builds:
        im = pr.PEImage(B / f"{b}.dll")
        got = pr.check(im)
        expect(f"{b}: every export accepted", not got, got)
        if got:
            continue
        # clang must not fuse a*b+c in the reference; the SSE builds have no FMA and no half precision
        flags = ["-ffp-contract=off", "-fno-math-errno", *([] if b.endswith("sse") else ["-DWITH_FMA", "-DWITH_HALF"])]
        for tag, extra, opt, rounds in (("", [], True, 20000), ("_san", san, True, 1500), ("_base", [], False, 3000)):
            pr.build(im, [HERE / "harness.c"], B / (b + tag), flags=flags + extra, optimize=opt)
            r = subprocess.run([str(B / (b + tag)), str(B / f"{b}.dll"), str(rounds)], capture_output=True, text=True)
            print((r.stdout + r.stderr[-600:]).replace(str(B) + "/", "").rstrip())
            expect(f"{b}{tag}: native comparison", r.returncode == 0, r.returncode)
        m = pr.translate(im).manifest
        ops = m["precision_opcodes"]
        print(f"  {b}: {len(im.exports)} exports, {len(m['functions'])} functions, {len(ops)} new opcodes used {sum(ops.values())} times, "
              f"{len(m['pointer_calls'])} pointer calls")
        expect(f"{b}: internal calls and new opcodes", len(m["functions"]) > len(im.exports) and len(ops) > 15, m["functions"])
        expect(f"{b}: estimates listed", set(m["estimate_opcodes"]) == {o for o in ops if "rcp" in o or "rsqrt" in o} != set())


GOOD = {
    "sse arithmetic": "addsd xmm0, xmm1\nmulpd xmm0, xmm0",
    "unaligned comisd": "xor eax, eax\ncomisd xmm0, qword ptr [rcx + 4]\nseta al",
    "unaligned scalar": "addsd xmm0, qword ptr [rcx + 1]",
    "unaligned vex": "vaddpd ymm0, ymm0, ymmword ptr [rcx + 1]",
    "constant": "mulpd xmm0, xmmword ptr [rip + k16]",
    "constant at 8": "vmulpd xmm0, xmm0, xmmword ptr [rip + k8]",
    "scalar at the end of the section": "addsd xmm0, qword ptr [rip + last]",
    "store to writable data": "cvtps2pd xmm0, xmm0\nmovupd xmmword ptr [rip + state], xmm0",
    "defined flags": "xor eax, eax\nucomisd xmm0, xmm1\nsetp al",
    "estimate": "rsqrtss xmm0, xmm0",
}
BAD = {     # name: (code, accepted reasons)
    "x87 load": ("fld qword ptr [rcx]\nfstp qword ptr [rcx]", {"unsupported_precision", "unsupported"}),
    "x87 arithmetic": ("fldz\nfld1\nfaddp st(1), st\nfstp st(0)", {"unsupported_precision", "unsupported"}),
    "rounding mode change": ("ldmxcsr dword ptr [rcx]", None),
    "rounding mode read": ("stmxcsr dword ptr [rcx]", None),
    "vex mode change": ("vldmxcsr dword ptr [rcx]", None),
    "zmm": ("vaddpd zmm0, zmm0, zmm1", None),
    "evex register": ("vaddpd xmm16, xmm16, xmm1", None),
    "embedded rounding": ("vaddsd xmm0, xmm1, xmm2, {{rz-sae}}", None),
    "write mask": ("vaddpd xmm0{{k1}}, xmm1, xmm2", None),
    "rcp14": ("vrcp14ps xmm0, xmm1", None),
    "masked move": ("vmaskmovpd xmm0, xmm1, xmmword ptr [rcx]", None),
    "non-temporal": ("movntpd xmmword ptr [rcx], xmm0", None),
    "dot product": ("dppd xmm0, xmm1, 0x31", None),
    "mmx source": ("cvtpi2pd xmm0, mm0", None),
    "mmx result": ("cvttpd2pi mm0, xmm0", None),
    "string compare": ("cmpsd", None),
    "string move": ("movsd", None),
    "undefined constant": ("addsd xmm0, qword ptr [rip + last + 0x100000]", {"unknown_data"}),
    "constant crosses the section end": ("vaddpd ymm0, ymm0, ymmword ptr [rip + last]", {"unknown_data", "loader_data"}),
    "misaligned constant": ("addpd xmm0, xmmword ptr [rip + k8]", {"misaligned_data"}),
    "store to constant": ("cvtsd2ss xmm0, xmm0\nmovss dword ptr [rip + k16], xmm0", None),
    "half store to constant": ("vcvtps2ph qword ptr [rip + k16], xmm0, 0", None),
    "undefined flags": ("mov eax, 5\nimul eax, ecx\nmov eax, 0\nsetz al\naddsd xmm0, xmm0", {"undefined_flags"}),
}


def variants():
    asm = ".intel_syntax noprefix\n.data\n.p2align 4\nstate: .quad 2, 0, 0, 0\n.section .konst,\"dr\"\n.p2align 4\nk16: .double 1.5\nk8: .double -2.5, 3.0, 4.0\nlast: .double 0.5\n"
    every = [(n, c, None) for n, c in GOOD.items()] + [(n, c.replace("{{", "{").replace("}}", "}"), r or ()) for n, (c, r) in BAD.items()]
    every.append(("estimates", "\n".join(f"{o} xmm0, xmm1" + (", xmm2" if re.match("v.*ss", o) else "") for o in sorted(pr.ESTIMATE_MNEMONICS)), None))
    asm += ".text\n"
    for n, (_, code, _) in enumerate(every):
        asm += f".globl v{n}\n.p2align 4, 0xCC\n.def v{n}; .scl 2; .type 32; .endef\n.seh_proc v{n}\nv{n}:\nsub rsp, 40\n.seh_stackalloc 40\n.seh_endprologue\n{code}\nadd rsp, 40\nret\n.seh_endproc\n"
    asm += ".section .drectve\n" + "".join(f'.ascii " -export:v{n}"\n' for n in range(len(every)))
    (B / "variants.s").write_text(asm)
    subprocess.run(["x86_64-w64-mingw32-gcc", str(B / "variants.s"), "-shared", "-nostdlib", "-s", "-Wl,-e,0,--file-alignment,16", "-o",
                    str(B / "variants.dll")], check=True)
    return pr.PEImage(B / "variants.dll"), every


TRAP = r"""
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include TRANSLATED_H
int main(int argc, char **argv) {
    (void)argc;
    static X64MutInstance in; static unsigned char buf[64]; char err[256]; int ok = 0;
    if (pr_instance_init_file(&in, argv[1], err, sizeof err)) return 2;
    for (int off = 0; off < 17; off += 4) {
        fflush(stdout);
        pid_t p = fork();
        if (!p) { IntegratedCall c; memset(&c, 0, sizeof c); c.buffer = buf; c.buffer_size = 64; c.arg[0] = INTEGRATED_BUFFER + off; freopen("/dev/null", "w", stderr); CALL(&in, &c); _exit(0); }
        int s; waitpid(p, &s, 0);
        ok += (WIFEXITED(s) && !WEXITSTATUS(s)) == (off % 16 == 0 || !NEEDS);
    }
    return ok != 5;
}
"""


def analysis():
    im, every = variants()
    index = {name: f"v{n}" for n, (name, *_) in enumerate(every)}
    plain = pr.ct
    for name, code, reasons in every:
        got = pr.check(im, exports=[index[name]])
        codes = {i.code for i in got}
        if reasons is None:
            expect(f"accepted: {name}", not got, got)
            if not got:
                subprocess.run(["clang", *pr.CFLAGS, "-fsyntax-only", "-x", "c", "-"], text=True, check=True,
                               input=pr.translate(im, exports=[index[name]]).c_source)
        else:
            expect(f"refused: {name}", codes and (not reasons or codes & set(reasons)), got)
            try:
                pr.translate(im, exports=[index[name]])
                expect(f"translate raises: {name}", False)
            except pr.LiftError:
                expect(name, True)
    print(f"  hand-written variants: {len(GOOD) + 1} accepted, {len(BAD)} refused")

    # ---- estimates can be switched off; everything else stays ----
    pr.set_estimates(False)
    got = pr.check(im, exports=[index["estimates"]])
    expect("every estimate refused", {i.code for i in got} == {"unsupported_precision"} and len(got) == len(pr.ESTIMATE_MNEMONICS), got)
    expect("float64 stays accepted", not pr.check(im, exports=[index["sse arithmetic"]]))
    fx = pr.PEImage(B / "gcc_O2.dll")
    expect("only the estimate export is refused", [e for e in fx.exports if pr.check(fx, exports=[e])] == ["px_unit"])
    pr.set_estimates(True)
    expect("estimates accepted again", not pr.check(im, exports=[index["estimates"]]))
    r = subprocess.run([sys.executable, "precision.py", "--no-estimates", "--check", "build/gcc_O2.dll"], cwd=HERE, capture_output=True, text=True)
    expect("--no-estimates", r.returncode == 1 and "rsqrt" in r.stdout + r.stderr, r)

    # ---- run-time alignment, in child processes: legacy SSE traps, scalar and VEX do not ----
    (B / "trap_main.c").write_text(TRAP)
    asm = ".intel_syntax noprefix\n.text\n"
    cases = [("addpd xmm0, xmmword ptr [rcx]", 1), ("cvtpd2ps xmm0, xmmword ptr [rcx]", 1), ("rcpps xmm0, xmmword ptr [rcx]", 1),
             ("comisd xmm0, qword ptr [rcx]", 0), ("sqrtsd xmm0, qword ptr [rcx]", 0), ("vaddpd xmm0, xmm0, xmmword ptr [rcx]", 0),
             ("cvtps2pd xmm0, qword ptr [rcx]", 0), ("vcvtph2ps ymm0, xmmword ptr [rcx]", 0)]
    for n, (code, _) in enumerate(cases):
        asm += f".globl t{n}\n.p2align 4, 0xCC\n.def t{n}; .scl 2; .type 32; .endef\nt{n}:\n{code}\nret\n"
    asm += ".section .drectve\n" + "".join(f'.ascii " -export:t{n}"\n' for n in range(len(cases)))
    (B / "trap.s").write_text(asm)
    subprocess.run(["x86_64-w64-mingw32-gcc", str(B / "trap.s"), "-shared", "-nostdlib", "-s", "-Wl,-e,0", "-o", str(B / "trap.dll")], check=True)
    for n, (code, needs) in enumerate(cases):
        pr.build(B / "trap.dll", [B / "trap_main.c"], B / "trap", exports=[f"t{n}"], flags=[f"-DCALL=pr_t{n}", f"-DNEEDS={needs}"])
        r = subprocess.run([str(B / "trap"), str(B / "trap.dll")])
        expect(f"run-time alignment: {code}", r.returncode == 0, r.returncode)

    # ---- the layer below is unchanged, and identical where no new opcode occurs ----
    ct = pr._private_call_targets()
    expect("call_targets itself still refuses", {i.code for i in ct.check(B / "gcc_O2.dll", exports=["px_energy"])} == {"unsupported_precision"},
           ct.check(B / "gcc_O2.dll", exports=["px_energy"]))
    body = lambda s: s[s.index("static void fn_"):]  # noqa: E731  the runtime text in front has grown
    for name in ("same_calls", "same_vm", "same_bitops", "same_bad"):
        a, p = pr.PEImage(B / f"{name}.dll"), ct.PEImage(B / f"{name}.dll")
        ranges = [(f.begin, f.end) for f in a.runtime_functions] + [(5, 3), (0, 16)]
        x, y = pr.check_ranges(a, ranges), ct.check_ranges(p, ranges)
        expect(f"{name}: same range reports", list(map(repr, map(dataclasses.asdict, x))) == list(map(repr, map(dataclasses.asdict, y))))
        good = [e for e in p.exports if not ct.check(p, exports=[e])]
        expect(f"{name}: same accepted exports", good == [e for e in a.exports if not pr.check(a, exports=[e])])
        if good:
            u, v = (t.translate(i, exports=good, prefix="q_", header_name="q.h") for t, i in ((pr, a), (ct, p)))
            expect(f"{name}: same C", body(u.c_source) == body(v.c_source) and u.h_source == v.h_source)
        print(f"  {name}: {len(good)} of {len(a.exports)} exports, same as call_targets")

    # ---- subclassing as ../linked-coverage does ----
    class Bounded(pr.cb.CombinedAnalyzer):
        def function(self, rva):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    # ---- clang -Os folds loop tails with masked moves, which stay refused ----
    m = pr.PEImage(B / "clang_masked.dll")
    bad = {e: {i.detail.split()[0] for i in pr.check(m, exports=[e])} for e in m.exports}
    expect("masked moves", {e: v for e, v in bad.items() if v} == {"px_step": {"vmaskmovpd", "vmaskmovps"}}, bad)

    for b in ("gcc_O2", "clang_O2", "variants"):
        i = pr.PEImage(B / f"{b}.dll")
        x, y = Bounded(i), pr.Analyzer(i)
        for rva in i.exports.values():
            f, g = ([(q.rva, q.issues, sorted(q.data), q.targets) for q in an.closure([rva])] for an in (x, y))
            expect(f"{b} 0x{rva:x}: subclass agrees", repr(f) == repr(g))

    # ---- isolation, both import orders ----
    tail = ("assert not precision.check('build/gcc_O2.dll')\n"
            "assert {i.code for i in call_targets.check('build/gcc_O2.dll', exports=['px_energy'])} == {'unsupported_precision'}\n")
    for order in ("import call_targets\nimport precision\n", "import precision\nimport call_targets\n"):
        r = subprocess.run([sys.executable, "-c", "import sys\nsys.path[:0] = ['.', '../call-targets']\np = list(sys.path)\n" + order
                            + "assert sys.path == p\n" + tail], cwd=HERE, capture_output=True, text=True)
        expect("import order", r.returncode == 0, r.stderr[-300:])


if sys.argv[1] == "native":
    native(sys.argv[2:])
else:
    analysis()
print(f"  {' '.join(sys.argv[1:])}: {passed}/{passed + failed} checks passed")
sys.exit(failed != 0)
