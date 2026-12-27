"""Integer SIMD, 64-bit lane moves and int/float conversion, on top of ../vector's float32 lifter.

Every 128-bit half of a register is held as float32x4_t (st->ymm[n].lo/.hi), so operations here
reinterpret bits, work per half, and reinterpret back. Semantics are checked opcode by opcode against
the same x86 machine code under Rosetta by test_opcodes.py.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

# name -> (lane type, NEON expression of a (first source) and b (second source), result type)
_BIN: Dict[str, Tuple[str, str, str]] = {}


def _add(names: str, typ: str, fn: str, result: str = "") -> None:
    for n in names.split():
        _BIN[n] = (typ, fn if "{" in fn else fn + "({a}, {b})", result or typ)


for _c, _t in (("b", "8"), ("w", "16"), ("d", "32"), ("q", "64")):
    _add("padd" + _c, "u" + _t, "vaddq_u" + _t)
    _add("psub" + _c, "u" + _t, "vsubq_u" + _t)
    _add("pcmpeq" + _c, "u" + _t, "vceqq_u" + _t)
    _add("pcmpgt" + _c, "s" + _t, "vcgtq_s" + _t, "u" + _t)
for _c, _t in (("b", "8"), ("w", "16"), ("d", "32")):
    for _x, _n in (("s", "s"), ("u", "u")):
        _add(f"pmin{_x}{_c}", _n + _t, f"vminq_{_n}{_t}")
        _add(f"pmax{_x}{_c}", _n + _t, f"vmaxq_{_n}{_t}")
for _c, _t in (("b", "8"), ("w", "16")):
    _add("padds" + _c, "s" + _t, "vqaddq_s" + _t)
    _add("psubs" + _c, "s" + _t, "vqsubq_s" + _t)
    _add("paddus" + _c, "u" + _t, "vqaddq_u" + _t)
    _add("psubus" + _c, "u" + _t, "vqsubq_u" + _t)
    _add("pavg" + _c, "u" + _t, "vrhaddq_u" + _t)
for _c, _t in (("bw", "8"), ("wd", "16"), ("dq", "32"), ("qdq", "64")):
    _add("punpckl" + _c, "u" + _t, "vzip1q_u" + _t)
    _add("punpckh" + _c, "u" + _t, "vzip2q_u" + _t)
_add("unpcklpd", "u64", "vzip1q_u64")
_add("unpckhpd", "u64", "vzip2q_u64")
_add("pand andpd", "u32", "vandq_u32")
_add("por orpd", "u32", "vorrq_u32")
_add("pxor xorpd", "u32", "veorq_u32")
_add("pandn andnpd", "u32", "vbicq_u32({b}, {a})")
_add("pmulld", "u32", "vmulq_u32")
_add("pmullw", "u16", "vmulq_u16")
_add("pmulhw", "s16", "vcombine_s16(vshrn_n_s32(vmull_s16(vget_low_s16({a}), vget_low_s16({b})), 16), "
     "vshrn_n_s32(vmull_high_s16({a}, {b}), 16))")
_add("pmulhuw", "u16", "vcombine_u16(vshrn_n_u32(vmull_u16(vget_low_u16({a}), vget_low_u16({b})), 16), "
     "vshrn_n_u32(vmull_high_u16({a}, {b}), 16))")
_add("pmuludq", "u64", "vmull_u32(vmovn_u64({a}), vmovn_u64({b}))")
_add("pmuldq", "s64", "vmull_s32(vmovn_s64({a}), vmovn_s64({b}))")
_add("pmaddwd", "s16", "vpaddq_s32(vmull_s16(vget_low_s16({a}), vget_low_s16({b})), vmull_high_s16({a}, {b}))", "s32")
_add("packssdw", "s32", "vcombine_s16(vqmovn_s32({a}), vqmovn_s32({b}))", "s16")
_add("packusdw", "s32", "vcombine_u16(vqmovun_s32({a}), vqmovun_s32({b}))", "u16")
_add("packsswb", "s16", "vcombine_s8(vqmovn_s16({a}), vqmovn_s16({b}))", "s8")
_add("packuswb", "s16", "vcombine_u8(vqmovun_s16({a}), vqmovun_s16({b}))", "u8")
_add("phaddd", "u32", "vpaddq_u32")
_add("phaddw", "u16", "vpaddq_u16")
_add("pshufb", "u8", "vqtbl1q_u8({a}, vandq_u8({b}, vdupq_n_u8(0x8F)))")

_UNARY = {"pabsb": ("s8", "vabsq_s8({a})", "s8"), "pabsw": ("s16", "vabsq_s16({a})", "s16"),
          "pabsd": ("s32", "vabsq_s32({a})", "s32"), "cvtdq2ps": ("s32", "vcvtq_f32_s32({a})", "f32"),
          "cvttps2dq": ("f32", "x64i_cvt_s32({a}, vcvtq_s32_f32({a}))", "s32"),
          "cvtps2dq": ("f32", "x64i_cvt_s32({a}, vcvtnq_s32_f32({a}))", "s32")}
_SHIFTS = {f"p{op}{c}": (op, bits) for op in ("sll", "srl", "sra") for c, bits in (("w", 16), ("d", 32), ("q", 64))
           if (op, c) != ("sra", "q")}
_VAR_SHIFTS = {"psllvd": ("sll", 32), "psrlvd": ("srl", 32), "psravd": ("sra", 32), "psllvq": ("sll", 64), "psrlvq": ("srl", 64)}
_EXTEND = {f"pmov{x}x{f}{t}": (x, fb, tb) for x in "sz" for f, fb in (("b", 8), ("w", 16), ("d", 32))
           for t, tb in (("w", 16), ("d", 32), ("q", 64)) if tb > fb}
_MOVE128 = {"movapd", "movupd"}
_HALF_MOVES = {"movlps": 0, "movlpd": 0, "movhps": 1, "movhpd": 1}
_INSERT = {"pinsrb": 8, "pinsrw": 16, "pinsrd": 32, "pinsrq": 64}
_EXTRACT = {"pextrb": 8, "pextrw": 16, "pextrd": 32, "pextrq": 64, "extractps": 32}
_BROADCAST = {"vpbroadcastb": 8, "vpbroadcastw": 16, "vpbroadcastd": 32, "vpbroadcastq": 64, "vbroadcastsd": 64}
_ROUND = {0: "vrndnq_f32", 1: "vrndmq_f32", 2: "vrndpq_f32", 3: "vrndq_f32"}
_LEGACY_AND_VEX = (set(_BIN) | set(_UNARY) | set(_SHIFTS) | set(_EXTEND) | _MOVE128 | set(_HALF_MOVES) | set(_INSERT)
                   | set(_EXTRACT) | {"pslldq", "psrldq", "movq", "movsd", "movddup", "pshufd", "pshuflw", "pshufhw",
                                      "shufpd", "palignr", "insertps", "pblendw", "pblendvb", "blendpd", "ptest",
                                      "pmovmskb", "movmskpd", "cvtsi2ss", "cvttss2si", "cvtss2si", "roundps", "roundss"})
_VEX_ONLY = set(_BROADCAST) | {"v" + m for m in _VAR_SHIFTS} | {
    "vpermq", "vpermpd", "vpermd", "vpermps", "vperm2i128", "vinserti128", "vextracti128", "vbroadcasti128", "vpblendd"}
MNEMONICS = frozenset(_LEGACY_AND_VEX | {"v" + m for m in _LEGACY_AND_VEX} | _VEX_ONLY)
ALIGNED_MOVES = {"movapd", "vmovapd"}
UNALIGNED_SSE = {"movupd"}
FLAG_SETTERS = {"ptest", "vptest"}


def refusal(m: str, op_str: str) -> Optional[str]:
    """Name the unsupported number format or rounding control, so refusals say more than 'unknown opcode'."""
    b = m[1:] if m.startswith("v") else m
    if "mxcsr" in m:
        return "changes or reads MXCSR rounding, flush-to-zero or exception state"
    if b.startswith(("rcp", "rsqrt")):
        return "approximate result differs between CPUs"
    if b in ("cvtph2ps", "cvtps2ph") or b.endswith(("ph", "sh")) and b[:3] in ("add", "sub", "mul", "div", "min", "max"):
        return "half precision (float16)"
    if re.search(r"\b(zmm|k[0-7]\b)", op_str) or b.endswith(("d32x4", "f64x2")):
        return "AVX-512"
    if b.startswith(("cvt",)) and re.search(r"(sd|pd)", b) or b.endswith(("sd", "pd")):
        return "double precision (float64)"
    if m.startswith("f") and m not in ("fxsave", "fxrstor"):
        return "x87 extended precision"
    return None


RUNTIME = r"""
/* integer SIMD and conversions; every 128-bit half is kept as float32x4_t bits */
X64V_INLINE int32x4_t x64i_cvt_s32(float32x4_t a, int32x4_t r) {  /* NaN and out of range give 0x80000000 */
    uint32x4_t ok = vandq_u32(vcgeq_f32(a, vdupq_n_f32(-2147483648.0f)), vcltq_f32(a, vdupq_n_f32(2147483648.0f)));
    return vbslq_s32(ok, r, vdupq_n_s32(INT32_MIN));
}
X64V_INLINE uint64_t x64i_f32_to_i32(float f) {
    return f >= -2147483648.0f && f < 2147483648.0f ? (uint32_t)(int32_t)f : 0x80000000ULL;
}
X64V_INLINE uint64_t x64i_f32_to_i64(float f) {
    return f >= -9223372036854775808.0f && f < 9223372036854775808.0f ? (uint64_t)(int64_t)f : 0x8000000000000000ULL;
}
#define X64I_SHIFTS(T, S, BITS) \
    X64V_INLINE uint##T##_t x64i_sll_##S(uint##T##_t a, uint64_t n) { \
        return n >= BITS ? vdupq_n_u##S(0) : vshlq_u##S(a, vdupq_n_s##S((int##S##_t)n)); } \
    X64V_INLINE uint##T##_t x64i_srl_##S(uint##T##_t a, uint64_t n) { \
        return n >= BITS ? vdupq_n_u##S(0) : vshlq_u##S(a, vdupq_n_s##S((int##S##_t)-(int##S##_t)n)); }
X64I_SHIFTS(16x8, 16, 16) X64I_SHIFTS(32x4, 32, 32) X64I_SHIFTS(64x2, 64, 64)
X64V_INLINE uint16x8_t x64i_sra_16(uint16x8_t a, uint64_t n) {
    return vreinterpretq_u16_s16(vshlq_s16(vreinterpretq_s16_u16(a), vdupq_n_s16((int16_t)-(n > 15 ? 15 : (int16_t)n))));
}
X64V_INLINE uint32x4_t x64i_sra_32(uint32x4_t a, uint64_t n) {
    return vreinterpretq_u32_s32(vshlq_s32(vreinterpretq_s32_u32(a), vdupq_n_s32(-(n > 31 ? 31 : (int32_t)n))));
}
X64V_INLINE uint32x4_t x64i_sllv_32(uint32x4_t a, uint32x4_t n) {
    return vandq_u32(vshlq_u32(a, vreinterpretq_s32_u32(n)), vcltq_u32(n, vdupq_n_u32(32)));
}
X64V_INLINE uint32x4_t x64i_srlv_32(uint32x4_t a, uint32x4_t n) {
    return vandq_u32(vshlq_u32(a, vnegq_s32(vreinterpretq_s32_u32(n))), vcltq_u32(n, vdupq_n_u32(32)));
}
X64V_INLINE uint32x4_t x64i_srav_32(uint32x4_t a, uint32x4_t n) {
    int32x4_t c = vnegq_s32(vreinterpretq_s32_u32(vminq_u32(n, vdupq_n_u32(31))));
    return vreinterpretq_u32_s32(vshlq_s32(vreinterpretq_s32_u32(a), c));
}
X64V_INLINE uint64x2_t x64i_sllv_64(uint64x2_t a, uint64x2_t n) {
    return vandq_u64(vshlq_u64(a, vreinterpretq_s64_u64(n)), vcltq_u64(n, vdupq_n_u64(64)));
}
X64V_INLINE uint64x2_t x64i_srlv_64(uint64x2_t a, uint64x2_t n) {
    return vandq_u64(vshlq_u64(a, vnegq_s64(vreinterpretq_s64_u64(n))), vcltq_u64(n, vdupq_n_u64(64)));
}
/* 16 bytes starting at byte n (0..32) of low:high:zero */
X64V_INLINE float32x4_t x64i_bytes(float32x4_t low, float32x4_t high, uint32_t n) {
    uint8_t t[48] = {0}, o[16];
    vst1q_u8(t, vreinterpretq_u8_f32(low)); vst1q_u8(t + 16, vreinterpretq_u8_f32(high));
    memcpy(o, t + n, 16);
    return vreinterpretq_f32_u8(vld1q_u8(o));
}
X64V_INLINE float32x4_t x64i_pshufw(float32x4_t a, uint32_t imm, int base) {
    uint16_t s[8], d[8];
    vst1q_u16(s, vreinterpretq_u16_f32(a)); memcpy(d, s, 16);
    for (int i = 0; i < 4; i++) d[base + i] = s[base + ((imm >> (2 * i)) & 3U)];
    return vreinterpretq_f32_u16(vld1q_u16(d));
}
X64V_INLINE float32x4_t x64i_pblendw(float32x4_t a, float32x4_t b, uint32_t imm) {
    uint16_t m[8];
    for (int i = 0; i < 8; i++) m[i] = (imm >> i) & 1U ? 0xFFFFU : 0U;
    return vreinterpretq_f32_u16(vbslq_u16(vld1q_u16(m), vreinterpretq_u16_f32(b), vreinterpretq_u16_f32(a)));
}
X64V_INLINE float32x4_t x64i_pblendvb(float32x4_t a, float32x4_t b, float32x4_t mask) {
    return vreinterpretq_f32_u8(vbslq_u8(vcltzq_s8(vreinterpretq_s8_f32(mask)), vreinterpretq_u8_f32(b), vreinterpretq_u8_f32(a)));
}
X64V_INLINE uint64_t x64i_movmskb(float32x4_t a) {
    static const uint8_t w[16] = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};
    uint8x16_t t = vandq_u8(vcltzq_s8(vreinterpretq_s8_f32(a)), vld1q_u8(w));
    return (uint64_t)vaddv_u8(vget_low_u8(t)) | (uint64_t)vaddv_u8(vget_high_u8(t)) << 8;
}
X64V_INLINE uint64_t x64i_movmskpd(float32x4_t a) {
    uint64x2_t t = vshrq_n_u64(vreinterpretq_u64_f32(a), 63);
    return vgetq_lane_u64(t, 0) | vgetq_lane_u64(t, 1) << 1;
}
X64V_INLINE uint64_t x64i_any(float32x4_t a) { return vmaxvq_u32(vreinterpretq_u32_f32(a)) != 0; }
X64V_INLINE float32x4_t x64i_and(float32x4_t a, float32x4_t b) {
    return vreinterpretq_f32_u32(vandq_u32(vreinterpretq_u32_f32(a), vreinterpretq_u32_f32(b)));
}
X64V_INLINE float32x4_t x64i_andnot(float32x4_t a, float32x4_t b) {
    return vreinterpretq_f32_u32(vbicq_u32(vreinterpretq_u32_f32(b), vreinterpretq_u32_f32(a)));
}
X64V_INLINE void x64i_ptest(X64State *st, uint64_t both, uint64_t rest) {
    st->zf = both == 0; st->cf = rest == 0; st->of = st->sf = st->af = st->pf = 0;
}
X64V_INLINE float32x4_t x64i_u64x2(uint64_t lo, uint64_t hi) {
    return vreinterpretq_f32_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)));
}
X64V_INLINE X64Ymm x64i_permd(X64Ymm v, X64Ymm idx) {
    uint32_t s[8], i[8], d[8]; X64Ymm r;
    vst1q_u32(s, vreinterpretq_u32_f32(v.lo)); vst1q_u32(s + 4, vreinterpretq_u32_f32(v.hi));
    vst1q_u32(i, vreinterpretq_u32_f32(idx.lo)); vst1q_u32(i + 4, vreinterpretq_u32_f32(idx.hi));
    for (int k = 0; k < 8; k++) d[k] = s[i[k] & 7U];
    r.lo = vreinterpretq_f32_u32(vld1q_u32(d)); r.hi = vreinterpretq_f32_u32(vld1q_u32(d + 4));
    return r;
}
"""


def _cast(expr: str, to: str, frm: str) -> str:
    return expr if to == frm else f"vreinterpretq_{to}_{frm}({expr})"


class Lifter:
    def __init__(self, vector, pilot, cs) -> None:
        self.v, self.p, self.cs = vector, pilot, cs

    def lift(self, insn, fn: str) -> List[str]:
        out = self._lift(insn, fn)
        if out is None:
            self._no(insn, fn, "unsupported operand form")
        return out

    # ---- operands ----
    def _no(self, insn, fn, why):
        raise self.p.UnsupportedInstructionError(fn, insn.address, insn.bytes, insn.mnemonic, insn.op_str, why)

    def _is_vec(self, insn, op) -> bool:
        return op.type == self.cs.X86_OP_REG and insn.reg_name(op.reg) in self.v._VEC_REG_INFO

    def _vec(self, insn, op, fn, bits: Optional[int] = None) -> int:
        idx, width = self.v._vec_reg_info(insn, op.reg, fn) if op.type == self.cs.X86_OP_REG else self._no(insn, fn, "register expected")
        if bits is not None and width != bits:
            self._no(insn, fn, "mismatched vector widths")
        return idx

    def _addr(self, insn, op, size: int, fn) -> str:
        if op.type != self.cs.X86_OP_MEM or op.size != size:
            self._no(insn, fn, f"expected a {size}-byte memory operand")
        return self.p._mem_addr_expr(insn, op, fn)

    def _half(self, insn, op, fn, lane: str, bits: int) -> str:
        """One 128-bit half of a full-width register or memory operand."""
        if op.type == self.cs.X86_OP_MEM:
            self._addr(insn, op, bits // 8, fn)
        else:
            self._vec(insn, op, fn, bits)
        return self.v._read_f32x4(insn, op, None, None, fn, lane)

    def _low64(self, insn, op, fn) -> str:
        if op.type == self.cs.X86_OP_MEM:
            return f"x64_load64(st, {self._addr(insn, op, 8, fn)})"
        return f"vgetq_lane_u64(vreinterpretq_u64_f32(st->ymm[{self._vec(insn, op, fn, 128)}].lo), 0)"

    def _scalar_f32(self, insn, op, fn) -> str:
        if op.type == self.cs.X86_OP_MEM:
            self._addr(insn, op, 4, fn)
        else:
            self._vec(insn, op, fn, 128)
        return self.v._read_scalar_f32(insn, op, None, None, fn)

    def _gpr(self, insn, op, fn, allowed: Tuple[int, ...]) -> Tuple[str, int]:
        base, bits, high = self.p._reg_info(insn, op.reg, fn)
        if bits not in allowed or high:
            self._no(insn, fn, "unsupported general register width")
        return base, bits

    # ---- instructions ----
    def _lift(self, insn, fn: str) -> Optional[List[str]]:
        cs, m, ops = self.cs, insn.mnemonic, list(insn.operands)
        if insn.bytes[0] == 0x62 or insn.prefix[0]:
            self._no(insn, fn, "EVEX or lock/rep prefix")
        vex = m.startswith("v")
        b = m[1:] if vex else m
        lo = lambda d, e: self.v._write_ymm_lo(d, e, zero_upper=vex)  # noqa: E731
        imm = ops[-1].imm & 0xFF if ops and ops[-1].type == cs.X86_OP_IMM else None
        dbits = self.v._vec_reg_info(insn, ops[0].reg, fn)[1] if self._is_vec(insn, ops[0]) else 0
        if dbits == 256 and not vex:
            return None

        def per_half(d: int, make) -> List[str]:
            return self.v._write_ymm_256(d, make("lo"), make("hi")) if dbits == 256 else lo(d, make("lo"))

        # Destructive two-operand SSE and three-operand VEX forms share one shape: dst, a, b.
        def three(count_imm: int = 0):
            if len(ops) != (3 if vex else 2) + count_imm or not dbits:
                self._no(insn, fn, "unexpected operand count")
            return self._vec(insn, ops[0], fn), ops[1 if vex else 0], ops[2 if vex else 1]

        if b in _BIN:
            d, a, c = three()
            t, expr, r = _BIN[b]
            return per_half(d, lambda h: _cast(expr.format(a=_cast(self._half(insn, a, fn, h, dbits), t, "f32"),
                                                          b=_cast(self._half(insn, c, fn, h, dbits), t, "f32")), "f32", r))
        if b in _UNARY:
            if len(ops) != 2 or not dbits:
                return None
            t, expr, r = _UNARY[b]
            return per_half(self._vec(insn, ops[0], fn),
                            lambda h: _cast(expr.format(a=_cast(self._half(insn, ops[1], fn, h, dbits), t, "f32")), "f32", r))
        if b in _SHIFTS:
            d, a, c = three()
            op, bits = _SHIFTS[b]
            if c.type == cs.X86_OP_IMM:
                count = f"{imm}ULL"
            elif c.type == cs.X86_OP_MEM:
                count = f"x64_load64(st, {self._addr(insn, c, 16, fn)})"
            else:
                count = f"vgetq_lane_u64(vreinterpretq_u64_f32(st->ymm[{self._vec(insn, c, fn, 128)}].lo), 0)"
            shift = per_half(d, lambda h: _cast(f"x64i_{op}_{bits}({_cast(self._half(insn, a, fn, h, dbits), f'u{bits}', 'f32')}, _n)",
                                                "f32", f"u{bits}"))
            return [f"{{ uint64_t _n = {count};", *shift, "}"]
        if vex and b in _VAR_SHIFTS:
            d, a, c = three()
            op, bits = _VAR_SHIFTS[b]
            t = f"u{bits}"
            return per_half(d, lambda h: _cast(f"x64i_{op}v_{bits}({_cast(self._half(insn, a, fn, h, dbits), t, 'f32')}, "
                                               f"{_cast(self._half(insn, c, fn, h, dbits), t, 'f32')})", "f32", t))
        if b in ("pslldq", "psrldq") and imm is not None:
            d, a, _ = three()
            n = min(imm, 16)
            zero = "vdupq_n_f32(0.0f)"
            return per_half(d, lambda h: f"x64i_bytes({self._half(insn, a, fn, h, dbits)}, {zero}, {n})" if b == "psrldq"
                            else f"x64i_bytes({zero}, {self._half(insn, a, fn, h, dbits)}, {16 - n})")
        if b == "palignr" and imm is not None:
            d, a, c = three(1)
            return per_half(d, lambda h: f"x64i_bytes({self._half(insn, c, fn, h, dbits)}, {self._half(insn, a, fn, h, dbits)}, {min(imm, 32)})")
        if b in ("pshufd", "pshuflw", "pshufhw") and imm is not None and len(ops) == 3 and dbits:
            make = {"pshufd": "x64v_permilps_imm({}, %d)", "pshuflw": "x64i_pshufw({}, %d, 0)",
                    "pshufhw": "x64i_pshufw({}, %d, 4)"}[b] % imm
            return per_half(self._vec(insn, ops[0], fn), lambda h: make.format(self._half(insn, ops[1], fn, h, dbits)))
        if b == "shufpd" and imm is not None:
            d, a, c = three(1)

            def shufpd(h):
                s = imm >> (2 if h == "hi" else 0)
                x, y = (_cast(self._half(insn, o, fn, h, dbits), "u64", "f32") for o in (a, c))
                return f"x64i_u64x2(vgetq_lane_u64({x}, {s & 1}), vgetq_lane_u64({y}, {s >> 1 & 1}))"
            return per_half(d, shufpd)
        if b in ("pblendw", "blendpd") and imm is not None:
            d, a, c = three(1)

            def blend(h):
                x, y = self._half(insn, a, fn, h, dbits), self._half(insn, c, fn, h, dbits)
                if b == "pblendw":
                    return f"x64i_pblendw({x}, {y}, {imm})"
                s = imm >> (2 if h == "hi" else 0)
                return f"x64v_blendps({x}, {y}, {(s & 1) * 3 | (s >> 1 & 1) * 12})"
            return per_half(d, blend)
        if m == "vpblendd" and imm is not None:
            d, a, c = three(1)
            return per_half(d, lambda h: f"x64v_blendps({self._half(insn, a, fn, h, dbits)}, {self._half(insn, c, fn, h, dbits)}, "
                                         f"{imm >> 4 if h == 'hi' else imm & 15})")
        if b == "pblendvb" and dbits:
            if vex and len(ops) == 4:
                a, c, mask = ops[1:]
            elif not vex and len(ops) in (2, 3):  # the mask is always xmm0
                a, c, mask = ops[0], ops[1], None
            else:
                return None
            mask_of = (lambda h: self._half(insn, mask, fn, h, dbits)) if mask is not None else (lambda h: "st->ymm[0].lo")
            return per_half(self._vec(insn, ops[0], fn), lambda h: f"x64i_pblendvb({self._half(insn, a, fn, h, dbits)}, "
                            f"{self._half(insn, c, fn, h, dbits)}, {mask_of(h)})")
        if b in _EXTEND and len(ops) == 2 and dbits:
            return self._extend(insn, fn, ops, dbits, vex, *_EXTEND[b])
        if b in ("ptest", "pmovmskb", "movmskpd") and len(ops) == 2:
            src = ops[1]
            if b == "ptest":
                if not dbits:
                    return None
                halves = ("lo", "hi") if dbits == 256 else ("lo",)
                pair = [(self._half(insn, ops[0], fn, h, dbits), self._half(insn, src, fn, h, dbits)) for h in halves]
                return ["x64i_ptest(st, " + " | ".join(f"x64i_any(x64i_and({x}, {y}))" for x, y in pair) + ", "
                        + " | ".join(f"x64i_any(x64i_andnot({x}, {y}))" for x, y in pair) + ");"]
            if not self._is_vec(insn, src) or dbits:
                return None
            base, bits = self._gpr(insn, ops[0], fn, (32, 64))
            s, sbits = self.v._vec_reg_info(insn, src.reg, fn)
            f, sh = ("x64i_movmskb", 16) if b == "pmovmskb" else ("x64i_movmskpd", 2)
            e = f"{f}(st->ymm[{s}].lo)" + (f" | {f}(st->ymm[{s}].hi) << {sh}" if sbits == 256 else "")
            return [self.p._write_reg(base, bits, False, e)]
        if b in _MOVE128:
            if len(ops) != 2:
                return None
            if dbits:
                return per_half(self._vec(insn, ops[0], fn), lambda h: self._half(insn, ops[1], fn, h, dbits))
            s, sbits = self.v._vec_reg_info(insn, ops[1].reg, fn)
            addr = self._addr(insn, ops[0], sbits // 8, fn)
            return [f"x64v_store_f32x8(st, {addr}, st->ymm[{s}]);" if sbits == 256 else f"x64v_store_f32x4(st, {addr}, st->ymm[{s}].lo);"]
        if b in _HALF_MOVES or b in ("movq", "movsd", "movddup"):
            return self._move64(insn, fn, b, vex, ops, dbits, lo)
        if b in _INSERT and imm is not None:
            return self._insert(insn, fn, _INSERT[b], ops, vex, imm, lo)
        if b in _EXTRACT and imm is not None and len(ops) == 3 and not dbits:
            bits = _EXTRACT[b]
            s = self._vec(insn, ops[1], fn, 128)
            e = f"(uint64_t)vgetq_lane_u{bits}(vreinterpretq_u{bits}_f32(st->ymm[{s}].lo), {imm % (128 // bits)})"
            if ops[0].type == cs.X86_OP_MEM:
                return [f"x64_store{bits}(st, {self._addr(insn, ops[0], bits // 8, fn)}, {e});"]
            base, rbits = self._gpr(insn, ops[0], fn, (64,) if bits == 64 else (32, 64))
            return [self.p._write_reg(base, rbits, False, e)]
        if b == "insertps" and imm is not None:
            d, a, c = three(1)
            s = (f"x64v_load_f32(st, {self._addr(insn, c, 4, fn)})" if c.type == cs.X86_OP_MEM
                 else f"vgetq_lane_f32(st->ymm[{self._vec(insn, c, fn, 128)}].lo, {imm >> 6})")
            e = f"vsetq_lane_f32({s}, {self._half(insn, a, fn, 'lo', 128)}, {imm >> 4 & 3})"
            return lo(d, f"x64v_blendps({e}, vdupq_n_f32(0.0f), {imm & 15})" if imm & 15 else e)
        if m in _BROADCAST and len(ops) == 2 and dbits:
            bits = _BROADCAST[m]
            s = (f"x64_load{bits}(st, {self._addr(insn, ops[1], bits // 8, fn)})" if ops[1].type == cs.X86_OP_MEM
                 else f"vgetq_lane_u{bits}(vreinterpretq_u{bits}_f32(st->ymm[{self._vec(insn, ops[1], fn, 128)}].lo), 0)")
            e = f"vreinterpretq_f32_u{bits}(vdupq_n_u{bits}((uint{bits}_t){s}))"
            d = self._vec(insn, ops[0], fn)
            return [f"{{ float32x4_t _b = {e};", *per_half(d, lambda h: "_b"), "}"]
        if m in ("vpermq", "vpermpd", "vpermd", "vpermps", "vperm2i128", "vinserti128", "vextracti128", "vbroadcasti128"):
            return self._cross_lane(insn, fn, m, ops, dbits, imm, lo)
        if b == "cvtsi2ss" and dbits == 128:
            d, a, c = three()
            if c.type == cs.X86_OP_MEM:
                bits = c.size * 8
                if bits not in (32, 64):
                    return None
                s = f"x64_load{bits}(st, {self._addr(insn, c, c.size, fn)})"
            else:
                base, bits = self._gpr(insn, c, fn, (32, 64))
                s = f"st->{base}"
            return lo(d, f"vsetq_lane_f32((float)(int{bits}_t){s}, {self._half(insn, a, fn, 'lo', 128)}, 0)")
        if b in ("cvttss2si", "cvtss2si") and len(ops) == 2 and not dbits and ops[0].type == cs.X86_OP_REG:
            base, bits = self._gpr(insn, ops[0], fn, (32, 64))
            s = self._scalar_f32(insn, ops[1], fn)
            return [self.p._write_reg(base, bits, False, f"x64i_f32_to_i{bits}({s if b == 'cvttss2si' else f'vrndns_f32({s})'})")]
        if b in ("roundps", "roundss") and imm is not None and dbits:
            rnd = _ROUND[0 if imm & 4 else imm & 3]  # bit 2: use MXCSR, which is nearest-even in this model
            if b == "roundps":
                return per_half(self._vec(insn, ops[0], fn), lambda h: f"{rnd}({self._half(insn, ops[1], fn, h, dbits)})")
            d, a, c = three(1)
            return lo(d, f"vsetq_lane_f32(vgetq_lane_f32({rnd}(vdupq_n_f32({self._scalar_f32(insn, c, fn)})), 0), "
                         f"{self._half(insn, a, fn, 'lo', 128)}, 0)")
        return None

    def _extend(self, insn, fn, ops, dbits, vex, x, fb, tb) -> List[str]:
        d, ratio = self._vec(insn, ops[0], fn), tb // fb
        size = dbits // 8 // ratio
        if ops[1].type == self.cs.X86_OP_MEM:
            addr = self._addr(insn, ops[1], size, fn)
            src = f"x64v_load_f32x4(st, {addr})" if size == 16 else f"x64i_u64x2(x64_load{size * 8}(st, {addr}), 0)"
        else:
            src = f"st->ymm[{self._vec(insn, ops[1], fn, 128)}].lo"
        s = "s" if x == "s" else "u"

        def widen(e: str) -> str:
            bits = fb
            while bits < tb:
                e = f"vmovl_{s}{bits}(vget_low_{s}{bits}({e}))"
                bits *= 2
            return f"vreinterpretq_f32_{s}{tb}({e})"

        cast = f"vreinterpretq_{s}{fb}_f32"
        if dbits == 128:
            return self.v._write_ymm_lo(d, widen(f"{cast}({src})"), zero_upper=vex)
        return [f"{{ float32x4_t _s = {src};",
                *self.v._write_ymm_256(d, widen(f"{cast}(_s)"), widen(f"{cast}(x64i_bytes(_s, _s, {size // 2}))")), "}"]

    def _move64(self, insn, fn, b, vex, ops, dbits, lo) -> Optional[List[str]]:
        cs = self.cs
        keep = lambda op, lane: (f"vgetq_lane_u64(vreinterpretq_u64_f32(st->ymm[{self._vec(insn, op, fn, 128)}].lo), {lane})")  # noqa: E731
        if b == "movddup":
            if len(ops) != 2 or not dbits:
                return None
            d = self._vec(insn, ops[0], fn)
            if dbits == 128:
                return [f"{{ uint64_t _q = {self._low64(insn, ops[1], fn)};", *lo(d, "x64i_u64x2(_q, _q)"), "}"]
            dup = lambda h: f"vreinterpretq_f32_u64(vdupq_laneq_u64(vreinterpretq_u64_f32({self._half(insn, ops[1], fn, h, 256)}), 0))"  # noqa: E731
            return self.v._write_ymm_256(d, dup("lo"), dup("hi"))
        if not dbits:  # store, or movq to a general register
            if len(ops) != 2 or not self._is_vec(insn, ops[1]):
                return None
            e = keep(ops[1], _HALF_MOVES.get(b, 0))
            if ops[0].type == cs.X86_OP_REG:
                return [self.p._write_reg(self._gpr(insn, ops[0], fn, (64,))[0], 64, False, e)] if b == "movq" else None
            return [f"x64_store64(st, {self._addr(insn, ops[0], 8, fn)}, {e});"]
        d = self._vec(insn, ops[0], fn, 128)
        if b in _HALF_MOVES:
            if len(ops) != (3 if vex else 2) or ops[-1].type != cs.X86_OP_MEM:
                return None
            other, new = ops[1 if vex else 0], self._low64(insn, ops[-1], fn)
            return lo(d, f"x64i_u64x2({new}, {keep(other, 1)})" if _HALF_MOVES[b] == 0 else f"x64i_u64x2({keep(other, 0)}, {new})")
        if b == "movsd" and ops[-1].type == cs.X86_OP_REG:  # register form keeps the first source's upper half
            if len(ops) != (3 if vex else 2):
                return None
            return lo(d, f"x64i_u64x2({keep(ops[-1], 0)}, {keep(ops[1 if vex else 0], 1)})")
        if len(ops) != 2:
            return None
        if ops[1].type == cs.X86_OP_REG and not self._is_vec(insn, ops[1]):
            return lo(d, f"x64i_u64x2(st->{self._gpr(insn, ops[1], fn, (64,))[0]}, 0)")
        return lo(d, f"x64i_u64x2({self._low64(insn, ops[1], fn)}, 0)")

    def _insert(self, insn, fn, bits, ops, vex, imm, lo) -> Optional[List[str]]:
        if len(ops) != (4 if vex else 3):
            return None
        d, a, c = self._vec(insn, ops[0], fn, 128), ops[1 if vex else 0], ops[-2]
        if c.type == self.cs.X86_OP_MEM:
            s = f"x64_load{bits}(st, {self._addr(insn, c, bits // 8, fn)})"
        else:
            s = f"st->{self._gpr(insn, c, fn, (64,) if bits == 64 else (32, 64))[0]}"
        t = f"u{bits}"
        return lo(d, f"vreinterpretq_f32_{t}(vsetq_lane_{t}((uint{bits}_t){s}, vreinterpretq_{t}_f32("
                     f"{self._half(insn, a, fn, 'lo', 128)}), {imm % (128 // bits)}))")

    def _cross_lane(self, insn, fn, m, ops, dbits, imm, lo) -> Optional[List[str]]:
        cs, w256 = self.cs, self.v._write_ymm_256
        if m == "vextracti128":
            if imm is None or len(ops) != 3:
                return None
            e = f"st->ymm[{self._vec(insn, ops[1], fn, 256)}].{'hi' if imm & 1 else 'lo'}"
            if dbits:
                return lo(self._vec(insn, ops[0], fn, 128), e)
            return [f"x64v_store_f32x4(st, {self._addr(insn, ops[0], 16, fn)}, {e});"]
        if dbits != 256:
            return None
        d = self._vec(insn, ops[0], fn)
        if m == "vbroadcasti128":
            return [f"{{ float32x4_t _b = x64v_load_f32x4(st, {self._addr(insn, ops[1], 16, fn)});", *w256(d, "_b", "_b"), "}"]
        if m == "vinserti128" and imm is not None and len(ops) == 4:
            a = self._vec(insn, ops[1], fn, 256)
            new = self._half(insn, ops[2], fn, "lo", 128)
            return w256(d, f"st->ymm[{a}].lo", new) if imm & 1 else w256(d, new, f"st->ymm[{a}].hi")
        if m == "vperm2i128" and imm is not None and len(ops) == 4:
            a = self._vec(insn, ops[1], fn, 256)
            h = [self._half(insn, ops[2], fn, x, 256) for x in ("lo", "hi")]
            return [f"st->ymm[{d}] = x64v_perm2f128(st->ymm[{a}], (X64Ymm){{ {h[0]}, {h[1]} }}, {imm});"]
        if m in ("vpermq", "vpermpd") and imm is not None and len(ops) == 3:
            h = [self._half(insn, ops[1], fn, x, 256) for x in ("lo", "hi")]
            q = [f"vgetq_lane_u64(vreinterpretq_u64_f32(_s[{(imm >> 2 * i & 3) >> 1}]), {imm >> 2 * i & 1})" for i in range(4)]
            return [f"{{ float32x4_t _s[2] = {{ {h[0]}, {h[1]} }};", *w256(d, f"x64i_u64x2({q[0]}, {q[1]})", f"x64i_u64x2({q[2]}, {q[3]})"), "}"]
        if m in ("vpermd", "vpermps") and len(ops) == 3:
            idx = self._vec(insn, ops[1], fn, 256)
            h = [self._half(insn, ops[2], fn, x, 256) for x in ("lo", "hi")]
            return [f"st->ymm[{d}] = x64i_permd((X64Ymm){{ {h[0]}, {h[1]} }}, st->ymm[{idx}]);"]
        return None
