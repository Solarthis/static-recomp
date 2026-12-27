"""Compare every opcode added by precision.py with the original x86 machine code under Rosetta. Run through run.sh.
    test_opcodes.py [san]"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import precision as pr  # noqa: E402

B, lp = HERE / "build", pr.lp
SIZE = {32: "dword", 64: "qword", 128: "xmmword", 256: "ymmword"}
SUF = pr.integ.vector._CMP_SUFFIXES
forms = []          # (asm, comparison kind, reads flags)


def mem(bits, off=192):
    return f"{SIZE[bits]} ptr [rcx + {off}]"


def form(asm, kind=0, flags=False):
    forms.append((asm, kind, flags))


def two(op, bits=128, src=None, kind=0, tail="", sreg=None, flags=False):
    r = "ymm" if bits == 256 else "xmm"
    s = sreg or r
    for x in (f"{s}2", f"{s}1", mem(src or bits)):
        form(f"{op} {r}1, {x}{tail}", kind, flags)


def three(op, bits=128, src=None, kind=0, tail=""):
    r = "ymm" if bits == 256 else "xmm"
    for a, s in ((2, f"{r}3"), (2, f"{r}1"), (1, f"{r}2"), (2, mem(src or bits))):
        form(f"{op} {r}1, {r}{a}, {s}{tail}", kind)


def packed(op, kind=0, tail=""):
    two(op, kind=kind, tail=tail), three("v" + op, kind=kind, tail=tail), three("v" + op, 256, kind=kind, tail=tail)


def scalar(op, bits=64, kind=0, tail=""):
    two(op, src=bits, kind=kind, tail=tail), three("v" + op, src=bits, kind=kind, tail=tail)


def unary(op, kind=0, tail=""):
    two(op, kind=kind, tail=tail), two("v" + op, kind=kind, tail=tail), two("v" + op, 256, kind=kind, tail=tail)


for op in lp._ARITH:
    packed(op + "pd"), scalar(op + "sd")
for op in ("addsubpd", "haddpd", "hsubpd"):
    packed(op, int(op != "addsubpd"))        # which of two NaN operands wins in a horizontal add is not documented
unary("sqrtpd"), scalar("sqrtsd")
for n in (0, 1, 2, 3, 4, 7, 8, 11):
    unary("roundpd", tail=f", {n}"), scalar("roundsd", tail=f", {n}")
for n in range(32):
    if n < 8:
        two(f"cmp{SUF[n]}pd"), two(f"cmp{SUF[n]}sd", src=64)
    three(f"vcmp{SUF[n]}pd"), three(f"vcmp{SUF[n]}pd", 256), three(f"vcmp{SUF[n]}sd", src=64)
for op in ("comisd", "ucomisd"):
    two(op, src=64, flags=True), two("v" + op, src=64, flags=True)
two("blendvpd", tail=", xmm0"), three("vblendvpd", tail=", xmm4"), three("vblendvpd", tail=", xmm1"), three("vblendvpd", 256, tail=", ymm4")
for n in range(4):
    two("vpermilpd", tail=f", {n}")
for n in range(16):
    two("vpermilpd", 256, tail=f", {n}")
three("vpermilpd"), three("vpermilpd", 256)
two("vtestpd", flags=True), two("vtestpd", 256, flags=True)
scalar("cvtss2sd", 32), scalar("cvtsd2ss")
for v in ("", "v"):
    keep = "xmm1, xmm2" if v else "xmm1"
    for s in ("r8", "r8d", mem(32), mem(64)):
        form(f"{v}cvtsi2sd {keep}, {s}")
    for op in ("cvtsd2si", "cvttsd2si"):
        for d in ("eax", "rax"):
            form(f"{v}{op} {d}, xmm2"), form(f"{v}{op} {d}, {mem(64)}")
    for op in ("cvtps2pd", "cvtdq2pd"):
        two(v + op, src=64)
    for op in ("cvtpd2ps", "cvtpd2dq", "cvttpd2dq"):
        two(v + op)
for op in ("vcvtps2pd", "vcvtdq2pd"):
    two(op, 256, src=128, sreg="xmm")
for op in ("vcvtpd2ps", "vcvtpd2dq", "vcvttpd2dq"):
    for s in ("ymm2", "ymm1", mem(256)):
        form(f"{op} xmm1, {s}")
for order in ("132", "213", "231"):
    for op in ("vfmadd", "vfmsub", "vfnmadd", "vfnmsub", "vfmaddsub", "vfmsubadd"):
        three(f"{op}{order}pd", kind=1), three(f"{op}{order}pd", 256, kind=1)
        if not op.endswith(("addsub", "subadd")):
            three(f"{op}{order}sd", src=64, kind=1)
for op in ("rcp", "rsqrt"):
    unary(op + "ps", 2), scalar(op + "ss", 32, 2)
two("vcvtph2ps", src=64), two("vcvtph2ps", 256, src=128, sreg="xmm")
for n in (0, 1, 2, 3, 4, 7):
    for d in ("xmm1", "xmm2", mem(64, 256)):
        form(f"vcvtps2ph {d}, xmm2, {n}")
    for d in ("xmm1", "xmm2", mem(128, 256)):
        form(f"vcvtps2ph {d}, ymm2, {n}")

asm = ["#ifdef __APPLE__", "#define F(n) _op_##n", "#else", "#define F(n) op_##n", "#endif", ".intel_syntax noprefix", ".text"]
for i, (text, _, flags) in enumerate(forms):
    asm += [f".globl F({i})", ".p2align 4, 0xCC", f"F({i}):"]
    asm += [f"vmovups ymm{r}, ymmword ptr [rcx + {32 * r}]" for r in range(6)]
    asm += ["mov r8, qword ptr [rcx + 224]", "mov rax, qword ptr [rcx + 232]", text]
    if flags:
        for k, cc in enumerate(("e", "b", "p", "o", "s")):
            asm += [f"set{cc} r9b", f"mov byte ptr [rcx + {240 + k}], r9b"]
    asm += [f"vmovups ymmword ptr [rcx + {32 * r}], ymm{r}" for r in range(6)]
    asm += ["mov qword ptr [rcx + 232], rax", "vzeroupper", "ret"]


def run(*cmd):
    subprocess.run([str(c) for c in cmd], cwd=HERE, check=True)


san = sys.argv[1:] == ["san"]
if not san:                                                  # `san` reuses the files of the plain run
    (B / "opcodes.S").write_text("\n".join(asm) + "\n")
    (B / "opcodes_all.inc").write_text("\n".join(f'X({i}, "{t}", {k})' for i, (t, k, _) in enumerate(forms)) + "\n")
    (B / "opcodes.rsp").write_text("\n".join(f"/export:op_{i}" for i in range(len(forms))) + "\n")
    run("clang", "-target", "x86_64-pc-windows-msvc", "-c", "build/opcodes.S", "-o", "build/opcodes.obj")
    run("lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/out:build/opcodes.dll", "build/opcodes.obj", "@build/opcodes.rsp")
    res = pr.translate(B / "opcodes.dll")
    res.write(B / "opcodes_arm.c")
    seen = set(res.manifest["precision_opcodes"])
    print(f"  opcode names tested: {len(seen)} of {len(pr.PRECISION_MNEMONICS)}")
    if pr.PRECISION_MNEMONICS - seen:
        print("  FAIL accepted but untested:", *sorted(pr.PRECISION_MNEMONICS - seen))
        sys.exit(1)
    run("clang", "-arch", "x86_64", "-O1", "-w", "opcodes.c", "build/opcodes.S", "-o", "build/opcodes_x86")
flags = ["-O0", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"] if san else ["-O1"]
exe = "build/opcodes_san" if san else "build/opcodes"
run("clang", *pr.CFLAGS, *flags, '-DARM_H="build/opcodes_arm.h"', "-I.", "opcodes.c", "build/opcodes_arm.c", "-lm", "-o", exe)
sys.exit(subprocess.run([exe, "50" if san else "1500"], cwd=HERE).returncode)
