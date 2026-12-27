#!/usr/bin/env python3
"""One translator for linked Win64 PEs that mix integer code, calls, immutable data and float32 SIMD.

../linked supplies PE parsing, call-graph discovery, the stack/flag proofs and code generation;
../vector supplies float32 SSE/AVX/FMA semantics; both use ../pilot for integer semantics. They are loaded
as private module instances and combined here, so the originals behave as before for other users.

    issues = check("x.dll", exports=["f"])            # [] means translate() will succeed
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])        # raises PEError or LiftError
    exe    = build("x.dll", ["harness.c"], "out/app") # translate + compile + link for arm64
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.1"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_libraries():
    linked = _load("_integrated_linked", HERE.parent / "linked" / "lift_linked.py")
    # Give the vector lifter the same pilot instance, so errors, registers and RIP addressing agree.
    saved = sys.modules.get("lift_x86_64")
    sys.modules["lift_x86_64"] = linked.pilot
    try:
        vector = _load("_integrated_vector", HERE.parent / "vector" / "lift_vector.py")
    finally:
        if saved is None:
            del sys.modules["lift_x86_64"]
        else:
            sys.modules["lift_x86_64"] = saved
    return linked, vector


linked, vector = _load_libraries()
pilot, cs = linked.pilot, linked.cs
simd = _load("_integrated_simd", HERE / "simd.py")
Issue, RangeReport, LiftError = linked.Issue, linked.RangeReport, linked.LinkedLiftError
PEImage, PEError = linked.PEImage, linked.PEError
Source = Union[PEImage, str, pathlib.Path, bytes]

VECTOR_MNEMONICS = vector.SUPPORTED_VECTOR_MNEMONICS | simd.MNEMONICS
_ALIGNED_MOVES = {"movaps", "movdqa", "vmovaps", "vmovdqa"} | simd.ALIGNED_MOVES
_UNALIGNED_SSE = {"movups", "movdqu"} | simd.UNALIGNED_SSE
_simd_lifter = simd.Lifter(vector, pilot, cs)
_UPPER = {f"ymm[{i}].hi" for i in range(16)}
_NONVOLATILE_XMM = {f"ymm[{i}].lo" for i in range(6, 16)}


# ---------------------------------------------------------------- semantics

def _required_alignment(insn, op) -> int:
    """Alignment that x86 enforces with #GP for a memory operand."""
    m = insn.mnemonic
    if m in _ALIGNED_MOVES:
        return op.size
    return 16 if not m.startswith("v") and op.size == 16 and m not in _UNALIGNED_SSE else 0


def _lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used) -> List[str]:
    if insn.mnemonic not in VECTOR_MNEMONICS:
        return _pilot_lift_one(insn, fn_name, fn_start, fn_end, insn_addrs, reloc_by_insn, known, used)
    out: List[str] = []
    try:
        for op in insn.operands:
            if op.type == cs.X86_OP_MEM and _required_alignment(insn, op):
                addr = pilot._mem_addr_expr(insn, op, fn_name)
                out.append(f'if ({addr} & {_required_alignment(insn, op) - 1}ULL) x64_trap(st, "misaligned SIMD access");')
        if insn.mnemonic in simd.MNEMONICS:
            return out + _simd_lifter.lift(insn, fn_name)
        return out + vector._lift_vector_instruction(insn, fn_name=fn_name, rel=None, coff_obj=None)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, insn.mnemonic, insn.op_str,
                                                f"operand form not handled ({exc})") from exc


class Analyzer(linked.Analyzer):
    def _check_operands(self, fn, rva: int, insn) -> None:
        if insn.mnemonic not in VECTOR_MNEMONICS:
            super()._check_operands(fn, rva, insn)
            why = None if insn.mnemonic in pilot.SUPPORTED_MNEMONICS else simd.refusal(insn.mnemonic, insn.op_str)
            if insn.bytes[0] == 0x62:
                why = "AVX-512 encoding"
            if why:
                fn.issues.append(Issue("unsupported_precision", rva, f"{insn.mnemonic} {insn.op_str}: {why}"))
            return

        def bad(code: str, detail: str) -> None:
            fn.issues.append(Issue(code, rva, f"{insn.mnemonic} {insn.op_str}: {detail}"))

        if insn.bytes[0] == 0x62:
            bad("unsupported_precision", "AVX-512 encoding (masks, embedded rounding or zmm)")
            bad("unsupported", "AVX-512 encoding")
        if self.image.has_base_reloc(rva, rva + insn.size):
            bad("absolute_address", "instruction holds a load-address-dependent value")
        for i, op in enumerate(insn.operands):
            if op.type != cs.X86_OP_MEM:
                continue
            if op.mem.segment or insn.prefix[3] == 0x67:
                bad("unsupported", "segment override or 32-bit address size")
            if not op.mem.base and not op.mem.index:
                bad("absolute_address", "absolute memory operand")
            if not op.mem.base or insn.reg_name(op.mem.base) != "rip":
                continue
            target = rva + insn.size + op.mem.disp
            why = self._data_problem(target, op.size)
            align = _required_alignment(insn, op)
            if why:
                bad(*why)
            elif i == 0:
                bad("data_write", f"write to read-only data at 0x{target:x}")
            elif align and target % align:
                bad("misaligned_data", f"0x{target:x} is not {align}-byte aligned")
            else:
                fn.data.add(target)

    def _translate(self, fn) -> None:
        super()._translate(fn)
        text = "\n".join(s for stmts in fn.stmts.values() for s in stmts)
        for idx, half, assign in re.findall(r"st->ymm\[(\d+)\](?:\.(lo|hi))?( = )?", text):
            for h in (half,) if half else ("lo", "hi"):
                fn.touched.add(f"ymm[{idx}].{h}")
                if assign:
                    fn.written.add(f"ymm[{idx}].{h}")
        if "x64v_zeroupper(" in text:
            fn.touched |= _UPPER
            fn.written |= _UPPER

    def _check_leaf(self, fn) -> None:
        super()._check_leaf(fn)
        if fn.written & _NONVOLATILE_XMM and not fn.issues:
            fn.issues.append(Issue("no_unwind", fn.rva, "no .pdata entry, but xmm6-xmm15 are modified"))


# ---------------------------------------------------------------- generated runtime

BUFFER_SIZE = 4096
_BUFFER_OFF = linked.STACK_SIZE - 0x1100           # guest scratch for pointer arguments, guarded on both sides
_ENTRY_OFF = _BUFFER_OFF - 0x108                   # rsp % 16 == 8 at entry
BUFFER_VA = linked.STACK_BASE + _BUFFER_OFF

_CALL_TYPE = f"""#ifndef INTEGRATED_CALL_H
#define INTEGRATED_CALL_H
#include <stdint.h>
/* One Win64 call. Integer/pointer argument n < 4 goes in arg[n], float argument n < 4 in ymm[n][0];
 * argument n >= 4 goes in arg[n] either way (raw bits). __vectorcall vectors use ymm[0..5].
 * To pass pointers, set buffer/buffer_size and pass INTEGRATED_BUFFER + offset: the buffer is copied
 * in before the call and back out after it. */
#define INTEGRATED_BUFFER 0x{BUFFER_VA:x}ULL
#define INTEGRATED_BUFFER_SIZE {BUFFER_SIZE}u
typedef struct IntegratedCall {{
    uint64_t arg[8];
    float    ymm[6][8];
    void    *buffer;
    uint32_t buffer_size;
    uint64_t rax;          /* result: integer or pointer */
    float    ymm0[8];      /* result: float in [0], vector in [0..3] or [0..7] */
}} IntegratedCall;
#endif
"""

_VECTOR_MEMORY = r"""
/* float32 SIMD on the same state and memory model */
#define X64V_INLINE X64_INLINE
X64V_INLINE float x64v_load_f32(const X64State *st, uint64_t a) {
    uint32_t v = (uint32_t)x64_load32(st, a); float f; memcpy(&f, &v, 4); return f;
}
X64V_INLINE void x64v_store_f32(X64State *st, uint64_t a, float f) {
    uint32_t v; memcpy(&v, &f, 4); x64_store32(st, a, v);
}
X64V_INLINE float32x4_t x64v_load_f32x4(const X64State *st, uint64_t a) {
    return vreinterpretq_f32_u64(vcombine_u64(vcreate_u64(x64_load64(st, a)), vcreate_u64(x64_load64(st, a + 8))));
}
X64V_INLINE void x64v_store_f32x4(X64State *st, uint64_t a, float32x4_t v) {
    uint64x2_t u = vreinterpretq_u64_f32(v);
    x64_store64(st, a, vgetq_lane_u64(u, 0)); x64_store64(st, a + 8, vgetq_lane_u64(u, 1));
}
X64V_INLINE X64Ymm x64v_load_f32x8(const X64State *st, uint64_t a) {
    X64Ymm r = {x64v_load_f32x4(st, a), x64v_load_f32x4(st, a + 16)}; return r;
}
X64V_INLINE void x64v_store_f32x8(X64State *st, uint64_t a, X64Ymm v) {
    x64v_store_f32x4(st, a, v.lo); x64v_store_f32x4(st, a + 16, v.hi);
}
X64V_INLINE void x64v_zeroupper(X64State *st) {
    for (int i = 0; i < 16; i++) st->ymm[i].hi = vdupq_n_f32(0.0f);
}
"""

_ABI = rf"""
#define X64_HOST_RA 0xDEADBEEFCAFE0000ULL
#define X64_ENTRY_OFF 0x{_ENTRY_OFF:x}U
#define X64_BUFFER_OFF 0x{_BUFFER_OFF:x}U
static const uint64_t x64_nv_gpr[8] = {{0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8}};
/* Load arguments; put junk in everything Win64 leaves undefined and markers in what it preserves. */
static void x64_enter(X64State *c, uint8_t *mem, const IntegratedCall *call) {{
    if (call->buffer_size > INTEGRATED_BUFFER_SIZE) x64_trap_msg("buffer is too large");
    memset(c, 0xA5, sizeof(*c));
    c->rbx = x64_nv_gpr[0]; c->rbp = x64_nv_gpr[1]; c->rsi = x64_nv_gpr[2]; c->rdi = x64_nv_gpr[3];
    c->r12 = x64_nv_gpr[4]; c->r13 = x64_nv_gpr[5]; c->r14 = x64_nv_gpr[6]; c->r15 = x64_nv_gpr[7];
    for (int i = 6; i < 16; i++) c->ymm[i].lo = vreinterpretq_f32_u32(vdupq_n_u32(0xC0DE0000u + (uint32_t)i));
    for (int i = 0; i < 6; i++) {{ c->ymm[i].lo = vld1q_f32(call->ymm[i]); c->ymm[i].hi = vld1q_f32(call->ymm[i] + 4); }}
    c->rcx = call->arg[0]; c->rdx = call->arg[1]; c->r8 = call->arg[2]; c->r9 = call->arg[3];
    c->mem = mem; c->rsp = X64_STACK_BASE + X64_ENTRY_OFF;
    memset(mem + X64_ENTRY_OFF, 0xC3, X64_STACK_SIZE - X64_ENTRY_OFF);
    const uint64_t ra = X64_HOST_RA;
    memcpy(mem + X64_ENTRY_OFF, &ra, 8);
    memcpy(mem + X64_ENTRY_OFF + 0x28, call->arg + 4, 32);
    if (call->buffer_size) memcpy(mem + X64_BUFFER_OFF, call->buffer, call->buffer_size);
}}
static void x64_leave(const X64State *c, const uint8_t *mem, IntegratedCall *call) {{
    const uint64_t nv[8] = {{c->rbx, c->rbp, c->rsi, c->rdi, c->r12, c->r13, c->r14, c->r15}};
    if (memcmp(nv, x64_nv_gpr, sizeof nv)) x64_trap_msg("Win64 nonvolatile register not preserved");
    for (int i = 6; i < 16; i++)
        if (vminvq_u32(vceqq_u32(vreinterpretq_u32_f32(c->ymm[i].lo), vdupq_n_u32(0xC0DE0000u + (uint32_t)i))) == 0)
            x64_trap_msg("Win64 nonvolatile xmm register not preserved");
    for (uint32_t i = X64_ENTRY_OFF + 0x48; i < X64_STACK_SIZE; i++)
        if (mem[i] != 0xC3 && (i < X64_BUFFER_OFF || i >= X64_BUFFER_OFF + call->buffer_size))
            x64_trap_msg("write outside the caller's buffer");
    if (call->buffer_size) memcpy(call->buffer, mem + X64_BUFFER_OFF, call->buffer_size);
    call->rax = c->rax;
    vst1q_f32(call->ymm0, c->ymm[0].lo); vst1q_f32(call->ymm0 + 4, c->ymm[0].hi);
}}
"""

_WRAPPER = """
void %(name)s(IntegratedCall *call) {
    X64State *ctx = &x64_tls_state;
    uint8_t *mem = x64_tls_stack;
    x64_enter(ctx, mem, call);
    %(body)s(ctx, mem, ctx->rsp, X64_HOST_RA);
    x64_leave(ctx, mem, call);
}
"""


def _once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f"upstream layout changed near {old!r}; integrated/ must be reviewed")
    return text.replace(old, new)


def _vector_math() -> str:
    text = vector._runtime_preamble(0x10000, b"")
    mark = "/* NEON float32 vector operation helpers */"
    if text.count(mark) != 1:
        raise RuntimeError("vector runtime layout changed; integrated/ must be reviewed")
    return text[text.index(mark):].replace("X64VecState", "X64State")


def _install() -> None:
    """Combine the private library instances. Nothing outside this module sees these changes."""
    global _pilot_lift_one
    _pilot_lift_one = pilot._lift_single_instruction
    pilot._lift_single_instruction = _lift_one
    vector._resolve_rodata_reloc = lambda *a, **k: None  # RIP targets are proven by Analyzer instead
    step = linked._flag_step
    flag_setters = vector._UCOMI_MNEMS | simd.FLAG_SETTERS

    def flag_step(insn, undef, kind):
        if insn.mnemonic in flag_setters:
            return 0, None  # ucomiss and ptest define or clear every flag
        return step(insn, undef, kind)

    linked._flag_step = flag_step
    linked.Analyzer = Analyzer
    linked._REGS = tuple(linked._REGS) + tuple(f"ymm[{i}].{h}" for i in range(16) for h in ("lo", "hi"))
    head = _once(linked._RUNTIME_HEAD, "static-recomp/linked/lift_linked.py", "static-recomp/integrated/translate.py")
    head = _once(head, "#include <string.h>\n", "#include <string.h>\n#include <math.h>\n#include <arm_neon.h>\n"
                 "#ifdef __FAST_MATH__\n#error \"translated code needs strict IEEE arithmetic\"\n#endif\n"
                 "#pragma STDC FP_CONTRACT OFF\n" + _CALL_TYPE)
    head = _once(head, "typedef struct X64State {", "typedef struct { float32x4_t lo, hi; } X64Ymm;\n\ntypedef struct X64State {")
    head = _once(head, "    uint8_t *mem; ", "    X64Ymm ymm[16];\n    uint8_t *mem; ")
    linked._RUNTIME_HEAD = head
    linked._RUNTIME_TAIL += _VECTOR_MEMORY + _vector_math() + simd.RUNTIME
    linked._ABI_CHECK = _ABI
    linked._WRAPPER = _WRAPPER


_install()


# ---------------------------------------------------------------- public API

@dataclasses.dataclass(frozen=True)
class Result:
    c_source: str
    h_source: str
    manifest: Dict[str, object]

    def write(self, c_path: Union[str, pathlib.Path]) -> pathlib.Path:
        """Write x.c, x.h and x.json."""
        out = pathlib.Path(c_path)
        out.write_text(self.c_source)
        out.with_suffix(".h").write_text(self.h_source)
        out.with_suffix(".json").write_text(json.dumps(self.manifest, indent=2) + "\n")
        return out


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "translated_") -> Result:
    """Translate the chosen exports/ranges (default: every code export) and everything they call.

    All or nothing: raises LiftError listing every problem, or PEError for an unusable file."""
    res = linked.lift_linked(source, exports=exports, ranges=ranges, prefix=prefix)
    called = set(re.findall(r"\b(x64[vi]?_\w+)\(", res.c_source))
    defined = set(re.findall(r"(?:X64V?_INLINE|static)[^;{}()]*?\b(x64[vi]?_\w+)\(", res.c_source))
    defined |= {f"x64_{s}{op}{b}" for s in ("", "s") for op in ("load", "store") for b in (8, 16, 32, 64)}
    defined |= {f"x64i_{op}_{b}" for op in ("sll", "srl") for b in (16, 32, 64)}
    defined |= {f"x64_fused_{cc}" for cc in linked._FUSABLE} | {"x64_trap"}
    if called - defined:
        raise RuntimeError(f"generated code uses undefined helpers: {sorted(called - defined)}")
    entries = res.manifest["entry_points"]
    header = _CALL_TYPE + "".join(f"void {n}(IntegratedCall *call);\n" for n in entries)
    ops = res.manifest["opcode_counts"]
    simd = sum(n for m, n in ops.items() if m in VECTOR_MNEMONICS)
    return Result(res.c_source, header, {**res.manifest, "translator": "integrated", "api_version": API_VERSION,
                                         "simd_instructions": simd})


def check(source: Source, *, exports: Optional[Sequence[str]] = None,
          ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds. PEError only for an unusable file."""
    try:
        translate(source, exports=exports, ranges=ranges)
        return []
    except LiftError as exc:
        return list(exc.issues)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    """Per-range compatibility reports (start_rva, end_rva exclusive); bad ranges are reported, not raised."""
    return linked.check_ranges(source, ranges)


CFLAGS = ["-arch", "arm64", "-O2", "-std=c11", "-ffp-contract=off", "-Wall", "-Wextra", "-Werror"]


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "translated_", flags: Sequence[str] = ()) -> Result:
    """Translate and link a native arm64 executable from the result plus the caller's C files.

    The C files can include <output>.h, given to them as TRANSLATED_H. Nothing is written on refusal."""
    out = pathlib.Path(output)
    res = translate(source, exports=exports, prefix=prefix)
    c_path = res.write(out.with_name(out.name + ".c"))
    define = f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"'
    subprocess.run(["clang", *CFLAGS, define, *flags, *map(str, c_files), str(c_path), "-o", str(out)], check=True)
    return res


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("input")
    p.add_argument("--exports", help="comma-separated names (default: all code exports)")
    p.add_argument("--check", action="store_true", help="print the reasons for refusal as JSON; exit 1 if any")
    p.add_argument("--output", help="C file to write; .h and .json go next to it")
    p.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"), help="link an arm64 executable with these C files")
    p.add_argument("--prefix", default="translated_")
    p.add_argument("--cflag", action="append", default=[], help="extra compiler flag for --build")
    a = p.parse_args(argv)
    if sum(map(bool, (a.check, a.output, a.build))) != 1 or (a.build and len(a.build) < 2):
        p.error("use exactly one of --check, --output FILE.c, --build EXE FILE.c...")
    names = a.exports.split(",") if a.exports else None
    try:
        if a.check:
            issues = check(a.input, exports=names)
            print(json.dumps([i.to_dict() for i in issues], indent=2))
            return 1 if issues else 0
        if a.build:
            res = build(a.input, a.build[1:], a.build[0], exports=names, prefix=a.prefix, flags=a.cflag)
        else:
            res = translate(a.input, exports=names, prefix=a.prefix)
            res.write(a.output)
    except (PEError, LiftError, OSError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    m = res.manifest
    print(f"{m['source']}: {len(m['functions'])} functions, {m['total_instructions']} instructions "
          f"({m['simd_instructions']} SIMD), {sum(d['size'] for d in m['immutable_data'])} data bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
