"""Refusal, API, ABI-violation and corrupted-input tests for integrated/. Run through run.sh."""
import pathlib
import random
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import translate as tr  # noqa: E402
from translate import Analyzer, LiftError, PEError, PEImage  # noqa: E402

B = HERE / "build"
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {info}")


def codes(src, **kw):
    return {i.code for i in tr.check(src, **kw)}


# ---- unsupported code is refused, for the right reason, and writes nothing ----
bad = PEImage(B / "bad.dll")
REFUSED = {
    "bad_mutable_float": "mutable_data", "bad_store_float": "mutable_data", "bad_double": "unsupported",
    "bad_indirect": "indirect_branch",
    "bad_import": "indirect_branch", "bad_estimate": "unsupported",
    "bad_rounding": "unsupported", "bad_stream": "unsupported", "bad_only_in_callee": "mutable_data",
    "bad_nine_args": "too_many_args",
}
expect("every bad export is covered", {n for n in bad.exports if n.startswith("bad_")} == set(REFUSED))
for name, want in REFUSED.items():
    got = codes(bad, exports=[name])
    expect(name, want in got, got)
for name in [n for n in bad.exports if n.startswith("good_")]:
    expect(f"{name} is accepted", codes(bad, exports=[name]) == set())

# ---- number formats and rounding controls outside float32/round-to-nearest are named and refused ----
PRECISION = """addsd xmm0, xmm1|mulpd xmm0, xmm1|vaddpd ymm0, ymm1, ymm2|sqrtsd xmm0, xmm1|ucomisd xmm0, xmm1|cmpltsd xmm0, xmm1
cvtss2sd xmm0, xmm1|cvtsd2ss xmm0, xmm1|cvtsi2sd xmm0, eax|cvttsd2si eax, xmm0|cvtdq2pd xmm0, xmm1|cvttpd2dq xmm0, xmm1
cvtps2pd xmm0, xmm1|vfmadd213sd xmm0, xmm1, xmm2|vfmadd231pd ymm0, ymm1, ymm2|roundsd xmm0, xmm1, 3|haddpd xmm0, xmm1
ldmxcsr dword ptr [rcx]|stmxcsr dword ptr [rcx]|vldmxcsr dword ptr [rcx]|rcpps xmm0, xmm1|rcpss xmm0, xmm1
rsqrtps xmm0, xmm1|rsqrtss xmm0, xmm1|vrcpps ymm0, ymm1|vcvtph2ps ymm0, xmm1|vcvtps2ph xmm0, ymm1, 0
fld dword ptr [rcx]|fadd st, st(1)|fldcw word ptr [rcx]|vaddps zmm0, zmm1, zmm2|vaddps xmm0 {k1}, xmm1, xmm2
vaddps zmm0, zmm1, zmm2, {rz-sae}|vcvtdq2ps zmm0, zmm1|vcvtusi2ss xmm0, xmm1, eax|vcvttss2usi eax, xmm0
vpternlogd xmm0, xmm1, xmm2, 5""".replace("\n", "|").split("|")
asm = ".intel_syntax noprefix\n.text\n" + "".join(
    f".globl p{i}\n.p2align 4, 0xCC\np{i}:\n{t}\nret\n" for i, t in enumerate(PRECISION))
subprocess.run(["clang", "-target", "x86_64-pc-windows-msvc", "-mavx512f", "-mavx512vl", "-c", "-x", "assembler", "-", "-o",
                str(B / "precision.obj")], input=asm, text=True, check=True)
subprocess.run(["lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", f"/out:{B / 'precision.dll'}",
                str(B / "precision.obj"), *(f"/export:p{i}" for i in range(len(PRECISION)))], check=True)
precision = PEImage(B / "precision.dll")
for i, t in enumerate(PRECISION):
    got = codes(precision, exports=[f"p{i}"])
    expect(f"precision: {t}", {"unsupported_precision", "unsupported"} <= got, got)

# ---- names shared with MMX and string instructions are not mistaken for SSE; aligned operands keep their check ----
SHARED = ("paddd mm0, mm1", "movq mm0, mm1", "movq mm0, qword ptr [rcx]", "pshufb mm0, mm1", "movsd", "rep movsd",
          "vcvtsi2ss xmm16, xmm1, eax", "vpaddd xmm16, xmm1, xmm2")
ALIGNED = ("movapd xmm0, xmmword ptr [rcx]", "paddd xmm0, xmmword ptr [rcx]", "cvtdq2ps xmm0, xmmword ptr [rcx]")
UNALIGNED = ("movupd xmm0, xmmword ptr [rcx]", "vpaddd xmm0, xmm0, xmmword ptr [rcx]", "pmovsxwd xmm0, qword ptr [rcx]")
both = SHARED + ALIGNED + UNALIGNED
asm = ".intel_syntax noprefix\n.text\n" + "".join(
    f".globl s{i}\n.p2align 4, 0xCC\ns{i}:\n{t}\nret\n" for i, t in enumerate(both))
subprocess.run(["clang", "-target", "x86_64-pc-windows-msvc", "-mavx512f", "-mavx512vl", "-c", "-x", "assembler", "-", "-o",
                str(B / "shared.obj")], input=asm, text=True, check=True)
subprocess.run(["lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", f"/out:{B / 'shared.dll'}",
                str(B / "shared.obj"), *(f"/export:s{i}" for i in range(len(both)))], check=True)
shared = PEImage(B / "shared.dll")
for i, t in enumerate(both):
    if t in SHARED:
        expect(f"shared name: {t}", "unsupported" in (got := codes(shared, exports=[f"s{i}"])), got)
    else:
        src = tr.translate(shared, exports=[f"s{i}"]).c_source
        expect(f"alignment check: {t}", ('"misaligned SIMD access")' in src) == (t in ALIGNED))

# ---- ordinary -O2 builds: compiler-chosen vectorization, conversions, and real 256-bit math in mx_frame's graph ----
CONVERT = {"cvtdq2ps", "cvtsi2ss", "cvttps2dq", "cvttss2si"}
for dll in ("gcc_mixed", "clang_mixed", "gcc_mixed_avx2", "clang_mixed_avx2"):
    im = PEImage(B / f"{dll}.dll")
    insns = [i for f in Analyzer(im).closure([im.exports["mx_frame"]]) for i in f.insns.values()]
    v = "v" if "avx2" in dll else ""
    ops = {i.mnemonic for f in Analyzer(im).closure(im.exports.values()) for i in f.insns.values()}
    expect(f"{dll} conversions", {v + c for c in CONVERT} <= ops, {v + c for c in CONVERT} - ops)
    wide = {i.mnemonic for i in insns if "ymm" in i.op_str}
    expect(f"{dll} 256-bit", {"vmulps", "vcvtdq2ps", "vpaddd", "vpmulld"} <= wide if v else not wide, wide)
with tempfile.TemporaryDirectory() as tmp:
    try:
        tr.build(B / "bad.dll", [], pathlib.Path(tmp, "x"))
        expect("build refuses", False)
    except LiftError:
        expect("build refuses", not list(pathlib.Path(tmp).iterdir()))
try:
    tr.check(b"MZ" + bytes(300))
    expect("not a PE", False)
except PEError:
    expect("not a PE", True)

# ---- one connected graph really mixes everything, in every build ----
for dll in ("gcc_sse", "gcc_avx", "clang_sse", "clang_avx"):
    im = PEImage(B / f"{dll}.dll")
    an = Analyzer(im)
    graph = an.closure([im.exports["fx_step"]])
    ops = {i.mnemonic for f in graph for i in f.insns.values()}
    vexed = dll.endswith("avx")
    want = {"call", "ret", "imul"} | ({"vmulps", "vmulss", "vsqrtss"} if vexed
                                      else {"mulps", "mulss", "sqrtss"})
    expect(f"{dll} opcode mix", want <= ops and any(m.startswith("vfmadd") for m in ops) == vexed, want - ops)
    expect(f"{dll} graph", len(graph) >= 9 and sum(bool(f.data) for f in graph) >= 4
           and any(m in tr.pilot._JCC_MNEMONICS for m in ops) and ops & {"ucomiss", "vucomiss", "comiss", "vcomiss"},
           (len(graph), ops))
    saved = {f"ymm[{i}].lo" for i in range(6, 16)}
    expect(f"{dll} uses nonvolatile xmm", any(f.written & saved for f in an.closure(im.exports.values())))
    ranges = [(f.rva, im.runtime_function(f.rva).end) for f in graph if im.runtime_function(f.rva)]
    expect(f"{dll} ranges", ranges and all(r.compatible for r in tr.check_ranges(im, ranges)))
    s, e = ranges[0]
    expect(f"{dll} bad ranges", not any(r.compatible for r in tr.check_ranges(im, [(s + 1, e), (s, e - 1), (e, s), (-1, 4)])))
    expect(f"{dll} deterministic", tr.translate(im).c_source == tr.translate(im).c_source)
r, = tr.check_ranges(bad, [(bad.exports["bad_only_in_callee"], bad.runtime_function(bad.exports["bad_only_in_callee"]).end)])
expect("callee issue reported separately", r.self_compatible and not r.compatible)

# ---- the ABI checks catch a program that breaks the ABI (restores edited to miss a register) ----
raw = (B / "gcc_sse.dll").read_bytes()
im = PEImage(raw)
an = Analyzer(im)
text = next(s for s in im.sections if s.is_code)


def edited(rva, blob):
    out = bytearray(raw)
    at = rva - text.rva + text.raw_off
    out[at:at + len(blob)] = blob
    return bytes(out)


def run_edited(blob):
    with tempfile.TemporaryDirectory() as tmp:
        exe = pathlib.Path(tmp, "t")
        tr.build(blob, [HERE / "harness.c"], exe, flags=["-fno-strict-aliasing", "-O1"])
        p = subprocess.run([str(exe), "once"], capture_output=True, text=True)
        return p.returncode, p.stderr


fn = an.function(im.exports["fx_nonvolatile"])
site, insn = next((r, i) for r, i in sorted(fn.insns.items(), reverse=True)
                  if i.mnemonic == "movaps" and i.op_str.startswith("xmm6, xmmword ptr [rsp"))
code = bytes(insn.bytes)
expect("restore encoding", code[:2] == b"\x0f\x28", code.hex())
rc, err = run_edited(raw)
expect("unedited program runs", rc == 0, err)
rc, err = run_edited(edited(site + 2, bytes([code[2] | 0x08])))  # restore into xmm7 instead of xmm6
expect("lost xmm6 is caught", rc != 0 and "nonvolatile xmm" in err, (rc, err))
fn = an.function(im.exports["fx_step"])
site = max(r for r, i in fn.insns.items() if i.mnemonic == "pop" and i.op_str == "rbx")
rc, err = run_edited(edited(site, b"\x59"))  # pop rcx instead of pop rbx
expect("lost rbx is caught", rc != 0 and "nonvolatile register" in err, (rc, err))
site, insn = next((r, i) for r, i in fn.insns.items() if i.mnemonic == "sub" and i.op_str.startswith("rsp") and i.size == 4)
expect("misaligned frame is refused",
       codes(edited(site + 3, bytes([insn.operands[1].imm - 8]))) & {"stack_mismatch", "stack_abi"})

# ---- the source libraries are unaffected by the combination ----
sys.path.insert(0, str(HERE.parent / "linked"))
import lift_linked as plain  # noqa: E402
expect("linked/ unchanged for others", "unsupported" in {i.code for f in plain.Analyzer(plain.PEImage(raw)).closure(
    im.exports.values()) for i in f.issues} and "ymm" not in plain._RUNTIME_HEAD)

# ---- random corruption: refusal or valid C, never another exception ----
rnd = random.Random(2)
outcome, odd = {"translated": 0, "refused": 0}, []
originals = [(B / "gcc_avx.dll").read_bytes(), raw]
mixed = [(B / f"{n}.dll").read_bytes() for n in ("gcc_mixed", "clang_mixed_avx2")]
for n in range(2000):
    if n == 1500:  # then the ordinary -O2 builds
        originals = mixed
        text = max((s for s in PEImage(mixed[0]).sections if s.is_code), key=lambda s: s.raw_size)
    blob = bytearray(originals[n & 1])
    for _ in range(rnd.choice((1, 1, 2, 6))):
        at = rnd.randrange(len(blob)) if n % 4 == 0 else text.raw_off + rnd.randrange(min(text.raw_size, len(blob) - text.raw_off))
        blob[at] = rnd.randrange(256)
    try:
        src = tr.translate(bytes(blob)).c_source
        outcome["translated"] += 1
        if n % 4 and len(odd) < 24 + 12 * (n >= 1500):
            odd.append(src)
    except (PEError, LiftError):
        outcome["refused"] += 1
    except Exception as exc:  # noqa: BLE001
        expect(f"corrupted input {n}", False, repr(exc))
expect("corruption outcomes", all(outcome.values()) and len(odd) == 36, outcome)
errors = [e for e in (subprocess.run(["clang", *tr.CFLAGS, "-fsyntax-only", "-x", "c", "-"], input=s, text=True,
                                     capture_output=True).stderr for s in odd) if e]
expect("altered code is still valid C", not errors, errors[:1])

print(f"  refusal/API/ABI: {passed}/{passed + failed} passed; corrupted inputs: {outcome}")
sys.exit(failed != 0)
