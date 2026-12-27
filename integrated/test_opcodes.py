"""Compare every accepted SIMD opcode with the original x86 machine code. Run through run.sh.

Writes one small function per opcode form (register, memory, aliased, 128/256-bit, immediates), builds it as a Win64 DLL
that is translated to arm64 and as an x86_64 macOS program that runs under Rosetta, and compares all results."""
import concurrent.futures
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import translate as tr  # noqa: E402

B, simd = HERE / "build", tr.simd
SIZE = {8: "byte", 16: "word", 32: "dword", 64: "qword", 128: "xmmword", 256: "ymmword"}
forms = []  # (asm, results may differ in NaN bits, reads flags)


def mem(bits, off=192):
    return f"{SIZE[bits]} ptr [rcx + {off}]"


def form(asm, nan=False, flags=False):
    forms.append((asm, nan, flags))


def two(op, bits=128, src=None, nan=False, tail=""):
    """dst, src: register, same register, memory."""
    r = "ymm" if bits == 256 else "xmm"
    for s in (f"{r}2", f"{r}1", mem(src or bits)):
        form(f"{op} {r}1, {s}{tail}", nan)


def three(op, bits=128, src=None, nan=False, tail=""):
    r = "ymm" if bits == 256 else "xmm"
    for a, s in ((2, f"{r}3"), (2, f"{r}1"), (1, f"{r}2"), (2, mem(src or bits))):
        form(f"{op} {r}1, {r}{a}, {s}{tail}", nan)


def packed(op, nan=False, tail="", wide=True):
    """Destructive SSE form plus three-operand VEX forms."""
    two(op, nan=nan, tail=tail)
    three("v" + op, nan=nan, tail=tail)
    if wide:
        three("v" + op, 256, nan=nan, tail=tail)


def unary(op, nan=False, tail="", wide=True):
    two(op, nan=nan, tail=tail)
    two("v" + op, nan=nan, tail=tail)
    if wide:
        two("v" + op, 256, nan=nan, tail=tail)


# ---- simd.py ----
for op in sorted(simd._BIN):
    packed(op)
for op in sorted(simd._UNARY):
    unary(op)
for op, (_, bits) in sorted(simd._SHIFTS.items()):
    for n in (0, 1, bits - 1, bits, 200):
        form(f"{op} xmm1, {n}")
        form(f"v{op} xmm1, xmm2, {n}")
        form(f"v{op} ymm1, ymm2, {n}")
    two(op)
    three("v" + op)
    for s in ("xmm3", "xmm1", mem(128)):
        form(f"v{op} ymm1, ymm2, {s}")
for op in sorted(simd._VAR_SHIFTS):
    three("v" + op)
    three("v" + op, 256)
for op, (_, f, t) in sorted(simd._EXTEND.items()):
    two(op, src=128 * f // t)
    two("v" + op, src=128 * f // t)
    for s in ("xmm2", "xmm1", mem(256 * f // t)):
        form(f"v{op} ymm1, {s}")
for op in ("pslldq", "psrldq"):
    for n in (0, 1, 7, 15, 16, 99):
        form(f"{op} xmm1, {n}")
        form(f"v{op} xmm1, xmm2, {n}")
        form(f"v{op} ymm1, ymm2, {n}")
for n in (0, 5, 16, 21, 32, 77):
    packed("palignr", tail=f", {n}")
for n in (0, 0x1B, 0x4E, 0xB1, 0xE4, 0xF5, 0x93):
    for op in ("pshufd", "pshuflw", "pshufhw"):
        unary(op, tail=f", {n}")
    for op in ("vpermq", "vpermpd"):
        two(op, 256, tail=f", {n}")
    packed("pblendw", tail=f", {n}")
    three("vpblendd", tail=f", {n}")
    three("vpblendd", 256, tail=f", {n}")
for n in range(4):
    two("shufpd", tail=f", {n}")
    three("vshufpd", tail=f", {n}")
    two("blendpd", tail=f", {n}")
    three("vblendpd", tail=f", {n}")
for n in range(16):
    three("vshufpd", 256, tail=f", {n}")
    three("vblendpd", 256, tail=f", {n}")
two("pblendvb", tail=", xmm0")
three("vpblendvb", tail=", xmm4")
three("vpblendvb", tail=", xmm1")
three("vpblendvb", 256, tail=", ymm4")
for op in ("vpermd", "vpermps"):
    three(op, 256)
for n in (0, 0x01, 0x20, 0x31, 0x13, 0x08, 0x80, 0x88):
    three("vperm2i128", 256, tail=f", {n}")
    three("vperm2f128", 256, tail=f", {n}")
for v in ("i128", "f128"):
    for n in (0, 1):
        for a, s in ((2, "xmm3"), (2, "xmm1"), (1, "xmm2"), (2, mem(128))):
            form(f"vinsert{v} ymm1, ymm{a}, {s}, {n}")
        form(f"vextract{v} xmm1, ymm2, {n}")
        form(f"vextract{v} xmm1, ymm1, {n}")
        form(f"vextract{v} {mem(128, 256)}, ymm2, {n}")
    form(f"vbroadcast{v} ymm1, {mem(128)}")
for op, bits in sorted(simd._BROADCAST.items()):
    for r in ("xmm", "ymm") if op != "vbroadcastsd" else ("ymm",):
        for s in ("xmm2", "xmm1", mem(bits)):
            form(f"{op} {r}1, {s}")
for v in ("", "v"):
    for op in ("movapd", "movupd", "movaps", "movups", "movdqa", "movdqu"):
        two(v + op)
        form(f"{v}{op} {mem(128, 256)}, xmm2")
        if v:
            two(v + op, 256)
            form(f"{v}{op} {mem(256, 256)}, ymm2")
    keep = "xmm1, xmm2" if v else "xmm1"
    for op in ("movlps", "movlpd", "movhps", "movhpd"):
        form(f"{v}{op} {keep}, {mem(64)}")
        form(f"{v}{op} {mem(64, 256)}, xmm2")
    for op, bits, gpr, out in (("movq", 64, "r8", "rax"), ("movd", 32, "r8d", "eax")):
        for s in (gpr, mem(bits)) + (("xmm2", "xmm1") if bits == 64 else ()):
            form(f"{v}{op} xmm1, {s}")
        form(f"{v}{op} {out}, xmm2")
        form(f"{v}{op} {mem(bits, 256)}, xmm2")
    for op, bits in (("movsd", 64), ("movss", 32)):
        form(f"{v}{op} {keep}, xmm3")
        form(f"{v}{op} {keep}, xmm1")
        form(f"{v}{op} xmm1, {mem(bits)}")
        form(f"{v}{op} {mem(bits, 256)}, xmm2")
    two(v + "movddup", src=64)
    for op, bits in sorted(simd._INSERT.items()):
        for n in (0, 1, 128 // bits - 1):
            form(f"{v}{op} {keep}, {'r8' if bits == 64 else 'r8d'}, {n}")
            form(f"{v}{op} {keep}, {mem(bits)}, {n}")
    for op, bits in sorted(simd._EXTRACT.items()):
        for n in (0, 1, 128 // bits - 1):
            form(f"{v}{op} {'rax' if bits == 64 else 'eax'}, xmm2, {n}")
            form(f"{v}{op} {mem(bits, 256)}, xmm2, {n}")
    for n in (0x00, 0x10, 0x9A, 0xE5, 0x4F, 0x30):
        form(f"{v}insertps {keep}, xmm3, {n}")
        form(f"{v}insertps {keep}, xmm1, {n}")
        form(f"{v}insertps {keep}, {mem(32)}, {n}")
    for s in ("r8", "r8d", mem(32), mem(64)):
        form(f"{v}cvtsi2ss {keep}, {s}")
    for op in ("cvttss2si", "cvtss2si"):
        for d in ("eax", "rax"):
            form(f"{v}{op} {d}, xmm2")
            form(f"{v}{op} {d}, {mem(32)}")
    for n in (0, 1, 2, 3, 4, 8, 11):
        two(v + "roundps", nan=True, tail=f", {n}")
        for s in ("xmm3", "xmm1", mem(32)):
            form(f"{v}roundss {keep}, {s}, {n}", True)
        if v:
            two(v + "roundps", 256, nan=True, tail=f", {n}")
    for op in ("pmovmskb", "movmskpd", "movmskps"):
        for r in ("xmm", "ymm") if v else ("xmm",):
            form(f"{v}{op} eax, {r}2")
    for r, bits in (("xmm", 128), ("ymm", 256)) if v else (("xmm", 128),):
        for s in (f"{r}2", f"{r}1", mem(bits)):
            form(f"{v}ptest {r}1, {s}", flags=True)
two("vmovddup", 256)

# ---- ../vector, as combined here ----
for op in ("add", "sub", "mul", "div", "min", "max"):
    nan = op not in ("min", "max")
    packed(op + "ps", nan)
    two(op + "ss", src=32, nan=nan)
    three(f"v{op}ss", src=32, nan=nan)
for op in ("andps", "andnps", "orps", "xorps", "unpcklps", "unpckhps"):
    packed(op)
for op in ("haddps", "hsubps"):
    packed(op, True)
unary("sqrtps", True)
two("sqrtss", src=32, nan=True)
three("vsqrtss", src=32, nan=True)
for op in ("movshdup", "movsldup"):
    unary(op)
for n in (0, 0x1B, 0x4E, 0xE4, 0x93, 0xFF):
    packed("shufps", tail=f", {n}")
    packed("blendps", tail=f", {n & 15}")
    two("vpermilps", tail=f", {n}")
    two("vpermilps", 256, tail=f", {n}")
three("vpermilps")
three("vpermilps", 256)
two("blendvps", tail=", xmm0")
three("vblendvps", tail=", xmm4")
three("vblendvps", 256, tail=", ymm4")
for n in (0x00, 0xFF, 0x71, 0xE5):
    packed("dpps", True, tail=f", {n}")
for op in ("movhlps", "movlhps"):
    for s in ("xmm3", "xmm1"):
        form(f"{op} xmm1, {s}")
        form(f"v{op} xmm1, xmm2, {s}")
for r in ("xmm", "ymm"):
    for s in ("xmm2", mem(32)):
        form(f"vbroadcastss {r}1, {s}")
for n in range(32):
    if n < 8:
        two("cmpps", tail=f", {n}")
        two("cmpss", src=32, tail=f", {n}")
    three("vcmpps", tail=f", {n}")
    three("vcmpps", 256, tail=f", {n}")
    three("vcmpss", src=32, tail=f", {n}")
for op in ("comiss", "ucomiss", "vcomiss", "vucomiss"):
    for s in ("xmm2", "xmm1", mem(32)):
        form(f"{op} xmm1, {s}", flags=True)
for order in ("132", "213", "231"):
    for op in ("vfmadd", "vfmsub", "vfnmadd", "vfnmsub", "vfmaddsub", "vfmsubadd"):
        three(f"{op}{order}ps", nan=True)
        three(f"{op}{order}ps", 256, nan=True)
        if op in ("vfmadd", "vfmsub", "vfnmadd", "vfnmsub"):
            three(f"{op}{order}ss", src=32, nan=True)
form("vzeroupper")

# ---- build both programs ----
asm = ["#ifdef __APPLE__", "#define F(n) _op_##n", "#else", "#define F(n) op_##n", "#endif", ".intel_syntax noprefix", ".text"]
inc = []
for i, (text, nan, flags) in enumerate(forms):
    asm += [f".globl F({i})", ".p2align 4, 0xCC", f"F({i}):"]
    asm += [f"vmovups ymm{r}, ymmword ptr [rcx + {32 * r}]" for r in range(6)]
    asm += ["mov r8, qword ptr [rcx + 224]", "mov rax, qword ptr [rcx + 232]", text]
    if flags:
        for k, cc in enumerate(("e", "b", "p", "o", "s")):
            asm += [f"set{cc} r9b", f"mov byte ptr [rcx + {240 + k}], r9b"]
    asm += [f"vmovups ymmword ptr [rcx + {32 * r}], ymm{r}" for r in range(6)]
    asm += ["mov qword ptr [rcx + 232], rax", "vzeroupper", "ret"]
    inc.append(f'X({i}, "{text}", {int(nan)})')
B.mkdir(exist_ok=True)
(B / "opcodes.S").write_text("\n".join(asm) + "\n")
(B / "opcodes_all.inc").write_text("\n".join(inc) + "\n")
(B / "opcodes.rsp").write_text("\n".join(f"/export:op_{i}" for i in range(len(forms))) + "\n")


def run(*cmd):
    subprocess.run([str(c) for c in cmd], cwd=HERE, check=True)


run("clang", "-target", "x86_64-pc-windows-msvc", "-c", "build/opcodes.S", "-o", "build/opcodes.obj")
run("lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", "/out:build/opcodes.dll", "build/opcodes.obj", "@build/opcodes.rsp")
res = tr.translate(B / "opcodes.dll")
res.write(B / "opcodes_arm.c")
spelled = {"cmpps", "cmpss", "vcmpps", "vcmpss"}  # the decoder names these by predicate, e.g. cmpltps; all are covered
accepted = tr.VECTOR_MNEMONICS - spelled
missing = sorted(accepted - set(res.manifest["opcode_counts"]))
print(f"  opcode names tested: {len(accepted) - len(missing)} of {len(accepted)}")
if missing:
    print("  FAIL accepted but untested:", *missing)
if subprocess.run(["arch", "-x86_64", "/usr/bin/true"], capture_output=True).returncode:
    print("  SKIPPED: Rosetta is not available, so there is no x86 reference")
    sys.exit(1)
run("clang", "-arch", "x86_64", "-O1", "-w", "opcodes.c", "build/opcodes.S", "-o", "build/opcodes_x86")


def compare(name, picked, cases, flags):
    """Build the translated forms (all, or the picked ones) and compare them with the reference stream."""
    src = "opcodes_arm"
    if picked is not None:
        src = "opcodes_some"
        tr.translate(B / "opcodes.dll", exports=[f"op_{i}" for i in picked]).write(B / f"{src}.c")
    (B / f"{name}.inc").write_text("\n".join(inc if picked is None else [inc[i] for i in picked]) + "\n")
    p = subprocess.run(["clang", *tr.CFLAGS, *flags, f'-DARM_H="build/{src}.h"', f'-DARM_INC="build/{name}.inc"',
                        "opcodes.c", f"build/{src}.c", "-o", f"build/{name}"], cwd=HERE, capture_output=True, text=True)
    if p.returncode:
        return 1, p.stderr[:3000]
    p = subprocess.run([f"./build/{name}", str(cases)], cwd=HERE, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr[:3000]


# Sanitizers: the first form of every opcode plus every tenth form (the full set needs minutes and gigabytes to compile).
first = {}
for i, (text, _, _) in enumerate(forms):
    first.setdefault(text.split()[0], i)
some = sorted(set(first.values()) | set(range(0, len(forms), 10)))
with concurrent.futures.ThreadPoolExecutor(2) as pool:
    jobs = [pool.submit(compare, "opcodes", None, 1000, ["-O1"]),
            pool.submit(compare, "opcodes_san", some, 100, ["-O1", "-fsanitize=address,undefined",
                                                            "-fno-sanitize-recover=undefined"])]
rc = 0
for job, label in zip(jobs, ("", "  with ASan/UBSan:\n")):
    code, text = job.result()
    rc |= code
    print(label + text, end="", flush=True)
sys.exit(rc != 0 or bool(missing))
