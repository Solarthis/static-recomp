"""float64, half precision (F16C) and reciprocal estimates as arm64 NEON, on the register model of ../integrated.

Every lane is computed in its own format: float64 stays float64, each conversion rounds once, to nearest-even unless the
instruction names another mode. min/max, compares and conversions to integer follow x86, not ARM, for NaN, signed zero and
out-of-range values. NaN results of float64 arithmetic have the x86 bits (first NaN operand, quieted; else 0xFFF8...).
"""

from __future__ import annotations

import re
from typing import Dict, List

_ARITH = {"add": "x64d_add", "sub": "x64d_sub", "mul": "x64d_mul", "div": "x64d_div", "min": "x64d_min", "max": "x64d_max"}
_PACKED_ONLY = {"haddpd": "x64d_hadd", "hsubpd": "x64d_hsub", "addsubpd": "x64d_addsub"}
_FMA = re.compile(r"v(fmadd|fmsub|fnmadd|fnmsub|fmaddsub|fmsubadd)(132|213|231)(pd|sd)$")
_FMA_NAMES = {f"v{k}{o}{t}" for k in ("fmadd", "fmsub", "fnmadd", "fnmsub", "fmaddsub", "fmsubadd")
              for o in ("132", "213", "231") for t in ("pd", "sd") if t == "pd" or k not in ("fmaddsub", "fmsubadd")}
_ROUND = {0: "vrndnq_f64", 1: "vrndmq_f64", 2: "vrndpq_f64", 3: "vrndq_f64"}
_BOTH = ({f"{op}{t}" for op in _ARITH for t in ("pd", "sd")} | set(_PACKED_ONLY) | {
    "sqrtpd", "sqrtsd", "roundpd", "roundsd", "comisd", "ucomisd", "blendvpd",
    "cvtss2sd", "cvtsd2ss", "cvtps2pd", "cvtpd2ps", "cvtsi2sd", "cvtdq2pd", "cvtsd2si", "cvttsd2si", "cvtpd2dq", "cvttpd2dq"})
_VEX_ONLY = _FMA_NAMES | {"vpermilpd", "vtestpd"}
HALF = frozenset({"vcvtph2ps", "vcvtps2ph"})
ESTIMATES = frozenset(v + op + t for v in ("", "v") for op in ("rcp", "rsqrt") for t in ("ps", "ss"))
FLAG_SETTERS = frozenset({"comisd", "ucomisd", "vcomisd", "vucomisd", "vtestpd"})


def compares(suffixes) -> Dict[str, int]:
    """Decoder name -> predicate. The plain spellings are left out: `cmpsd` is also a string instruction."""
    out = {f"vcmp{s}{t}": n for n, s in enumerate(suffixes) for t in ("pd", "sd")}
    out.update({f"cmp{s}{t}": n for n, s in enumerate(suffixes[:8]) for t in ("pd", "sd")})
    return out


def mnemonics(suffixes) -> frozenset:
    return frozenset(_BOTH | {"v" + m for m in _BOTH} | _VEX_ONLY | set(compares(suffixes))) | HALF | ESTIMATES


RUNTIME = r"""
/* ---- float64, half precision and reciprocal estimates; every 128-bit half is kept as float32x4_t bits ---- */
#define X64D_V(a) vreinterpretq_f64_f32(a)
#define X64D_F(a) vreinterpretq_f32_f64(a)
X64_INLINE double x64d_bits(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
X64_INLINE uint64_t x64d_u64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
X64_INLINE double x64d_load(const X64State *st, uint64_t a) { return x64d_bits(x64_load64(st, a)); }
X64_INLINE double x64d_get(float32x4_t a) { return vgetq_lane_f64(X64D_V(a), 0); }
X64_INLINE float32x4_t x64d_set(float32x4_t upper, double d) { return X64D_F(vsetq_lane_f64(d, X64D_V(upper), 0)); }
/* x86 NaN results: the first NaN operand made quiet, or the default NaN (sign set) when the operation created it */
X64_INLINE float64x2_t x64d_nan2(float64x2_t r, float64x2_t a, float64x2_t b) {
    uint64x2_t ok = vceqq_f64(r, r);
    if (__builtin_expect((vgetq_lane_u64(ok, 0) & vgetq_lane_u64(ok, 1)) != 0, 1)) return r;
    const uint64x2_t q = vdupq_n_u64(0x0008000000000000ULL);
    uint64x2_t n = vdupq_n_u64(0xFFF8000000000000ULL);
    n = vbslq_u64(vceqq_f64(b, b), n, vorrq_u64(vreinterpretq_u64_f64(b), q));
    n = vbslq_u64(vceqq_f64(a, a), n, vorrq_u64(vreinterpretq_u64_f64(a), q));
    return vbslq_f64(ok, r, vreinterpretq_f64_u64(n));
}
#define X64D_BIN(name, op) X64_INLINE float32x4_t x64d_##name(float32x4_t x, float32x4_t y) { \
    float64x2_t a = X64D_V(x), b = X64D_V(y); return X64D_F(x64d_nan2(op(a, b), a, b)); }
X64D_BIN(add, vaddq_f64) X64D_BIN(sub, vsubq_f64) X64D_BIN(mul, vmulq_f64) X64D_BIN(div, vdivq_f64)
/* the second operand for NaN and for equal zeros */
X64_INLINE float32x4_t x64d_min(float32x4_t x, float32x4_t y) {
    float64x2_t a = X64D_V(x), b = X64D_V(y); return X64D_F(vbslq_f64(vcltq_f64(a, b), a, b));
}
X64_INLINE float32x4_t x64d_max(float32x4_t x, float32x4_t y) {
    float64x2_t a = X64D_V(x), b = X64D_V(y); return X64D_F(vbslq_f64(vcgtq_f64(a, b), a, b));
}
X64_INLINE float32x4_t x64d_hadd(float32x4_t x, float32x4_t y) {
    float64x2_t a = vuzp1q_f64(X64D_V(x), X64D_V(y)), b = vuzp2q_f64(X64D_V(x), X64D_V(y));
    return X64D_F(x64d_nan2(vaddq_f64(a, b), a, b));
}
X64_INLINE float32x4_t x64d_hsub(float32x4_t x, float32x4_t y) {
    float64x2_t a = vuzp1q_f64(X64D_V(x), X64D_V(y)), b = vuzp2q_f64(X64D_V(x), X64D_V(y));
    return X64D_F(x64d_nan2(vsubq_f64(a, b), a, b));
}
X64_INLINE float32x4_t x64d_addsub(float32x4_t x, float32x4_t y) {
    float64x2_t a = X64D_V(x), b = X64D_V(y);
    return X64D_F(x64d_nan2(vsetq_lane_f64(vgetq_lane_f64(vsubq_f64(a, b), 0), vaddq_f64(a, b), 0), a, b));
}
X64_INLINE float32x4_t x64d_sqrt(float32x4_t x) { float64x2_t a = X64D_V(x); return X64D_F(x64d_nan2(vsqrtq_f64(a), a, a)); }
/* x * y + z with one rounding; bit i of neg_z negates z in lane i. NaN signs follow ARM, as for float32. */
X64_INLINE float32x4_t x64d_fma(float32x4_t x, float32x4_t y, float32x4_t z, int neg_xy, int neg_z) {
    uint64_t s[2] = {(uint64_t)(neg_z & 1) << 63, (uint64_t)(neg_z >> 1 & 1) << 63};
    float64x2_t w = vreinterpretq_f64_u64(veorq_u64(vreinterpretq_u64_f32(z), vld1q_u64(s)));
    return X64D_F(neg_xy ? vfmsq_f64(w, X64D_V(x), X64D_V(y)) : vfmaq_f64(w, X64D_V(x), X64D_V(y)));
}
X64_INLINE float32x4_t x64d_cmp(float32x4_t x, float32x4_t y, uint32_t pred) {
    float64x2_t a = X64D_V(x), b = X64D_V(y);
    uint64x2_t eq = vceqq_f64(a, b), lt = vcltq_f64(a, b), gt = vcgtq_f64(a, b), ones = vdupq_n_u64(~0ULL);
    uint64x2_t un = veorq_u64(vorrq_u64(eq, vorrq_u64(lt, gt)), ones), r;
    switch (pred & 7U) {
        case 0: r = eq; break;               case 1: r = lt; break;
        case 2: r = vorrq_u64(lt, eq); break; case 3: r = un; break;
        case 4: r = veorq_u64(eq, ones); break; case 5: r = vorrq_u64(un, vorrq_u64(gt, eq)); break;
        case 6: r = vorrq_u64(un, gt); break; default: r = veorq_u64(un, ones); break;
    }
    if (pred & 8U) switch (pred & 7U) {      /* AVX predicates 8-15; 16-31 differ only in exception reporting */
        case 0: r = vorrq_u64(un, eq); break; case 1: r = vorrq_u64(un, lt); break;
        case 2: r = vorrq_u64(un, vorrq_u64(lt, eq)); break; case 3: r = vdupq_n_u64(0); break;
        case 4: r = vorrq_u64(lt, gt); break; case 5: r = vorrq_u64(gt, eq); break;
        case 6: r = gt; break;               default: r = ones; break;
    }
    return vreinterpretq_f32_u64(r);
}
X64_INLINE void x64d_ucomi(X64State *st, double a, double b) {
    int un = isnan(a) || isnan(b);
    st->of = st->af = st->sf = 0; st->pf = un; st->zf = un || a == b; st->cf = un || a < b;
}
X64_INLINE uint64_t x64d_to_i32(double d) { return d >= -2147483648.0 && d < 2147483648.0 ? (uint32_t)(int32_t)d : 0x80000000ULL; }
X64_INLINE uint64_t x64d_to_i64(double d) {
    return d >= -9223372036854775808.0 && d < 9223372036854775808.0 ? (uint64_t)(int64_t)d : 0x8000000000000000ULL;
}
X64_INLINE uint32x2_t x64d_dq(float64x2_t whole) {      /* already rounded to whole numbers */
    uint32x2_t r = vdup_n_u32((uint32_t)x64d_to_i32(vgetq_lane_f64(whole, 0)));
    return vset_lane_u32((uint32_t)x64d_to_i32(vgetq_lane_f64(whole, 1)), r, 1);
}
X64_INLINE float32x4_t x64d_permil(float32x4_t a, uint64_t i0, uint64_t i1) {
    uint64_t s[2], d[2];
    vst1q_u64(s, vreinterpretq_u64_f32(a)); d[0] = s[i0 & 1U]; d[1] = s[i1 & 1U];
    return vreinterpretq_f32_u64(vld1q_u64(d));
}
X64_INLINE uint64_t x64d_u(float32x4_t a, int lane) { return lane ? vgetq_lane_u64(vreinterpretq_u64_f32(a), 1) : vgetq_lane_u64(vreinterpretq_u64_f32(a), 0); }
X64_INLINE float32x4_t x64d_blendv(float32x4_t a, float32x4_t b, float32x4_t mask) {
    return vreinterpretq_f32_u64(vbslq_u64(vcltzq_s64(vreinterpretq_s64_f32(mask)), vreinterpretq_u64_f32(b), vreinterpretq_u64_f32(a)));
}
X64_INLINE uint64_t x64d_signs(uint64x2_t a) { return (vgetq_lane_u64(a, 0) | vgetq_lane_u64(a, 1)) >> 63; }
/* float32 -> float16. mode: 0 nearest-even, 1 down, 2 up, 3 toward zero */
X64_INLINE uint64_t x64d_to_half(float32x4_t a, int mode) {
    uint16_t h[4]; float x[4], back[4]; uint64_t out;
    float16x4_t n = vcvt_f16_f32(a);
    vst1_u16(h, vreinterpret_u16_f16(n)); vst1q_f32(x, a); vst1q_f32(back, vcvt_f32_f16(n));
    if (mode)
        for (int i = 0; i < 4; i++) {        /* nearest went to the wrong side: step to the neighbour, including to/from infinity */
            int neg = h[i] >> 15, high = back[i] > x[i], low = back[i] < x[i];
            if ((mode == 1 && high) || (mode == 3 && high && !neg)) h[i] = (uint16_t)(neg ? h[i] + 1 : h[i] - 1);
            if ((mode == 2 && low) || (mode == 3 && low && neg)) h[i] = (uint16_t)(neg ? h[i] - 1 : h[i] + 1);
        }
    memcpy(&out, h, 8);
    return out;
}
X64_INLINE float32x4_t x64d_from_half(uint64_t h) { return vcvt_f32_f16(vreinterpret_f16_u64(vcreate_u64(h))); }
/* RCP/RSQRT. x86 documents a relative error of at most 1.5 * 2^-12 and leaves the exact bits to the CPU. These return the
 * quotient rounded in float32, well inside that bound. The documented special cases are exact: denormal inputs count as
 * zero, zeros give infinities, tiny results become zero, a negative rsqrt input gives the default NaN, NaNs are made quiet. */
X64_INLINE float32x4_t x64d_daz(float32x4_t a) {
    uint32x4_t s = vandq_u32(vreinterpretq_u32_f32(a), vdupq_n_u32(0x80000000U));
    return vbslq_f32(vcaltq_f32(a, vdupq_n_f32(0x1p-126f)), vreinterpretq_f32_u32(s), a);
}
X64_INLINE float32x4_t x64d_rcp(float32x4_t a) { return x64d_daz(vdivq_f32(vdupq_n_f32(1.0f), x64d_daz(a))); }
X64_INLINE float32x4_t x64d_rsqrt(float32x4_t a) {
    float32x4_t z = x64d_daz(a), r = vdivq_f32(vdupq_n_f32(1.0f), vsqrtq_f32(z));
    return vbslq_f32(vcltzq_f32(z), vreinterpretq_f32_u32(vdupq_n_u32(0xFFC00000U)), r);
}
"""


def lifter(base):
    """A Lifter on top of ../integrated/simd.py's, which supplies operand decoding and register writes."""

    class PrecisionLifter(base):
        def __init__(self, vector, pilot, cs) -> None:
            super().__init__(vector, pilot, cs)
            self.compares = compares(vector._CMP_SUFFIXES)

        def _f64(self, insn, op, fn) -> str:
            if op.type == self.cs.X86_OP_MEM:
                if insn.mnemonic == "comisd" and op.size == 16:      # the decoder reports 16 bytes, the CPU reads 8
                    return f"x64d_load(st, {self.p._mem_addr_expr(insn, op, fn)})"
                return f"x64d_load(st, {self._addr(insn, op, 8, fn)})"
            return f"x64d_get(st->ymm[{self._vec(insn, op, fn, 128)}].lo)"

        def _low128(self, insn, op, fn, size: int) -> str:
            """The low `size` bytes (8 or 16) of an xmm register or memory operand, as a vector."""
            if op.type == self.cs.X86_OP_REG:
                return f"st->ymm[{self._vec(insn, op, fn, 128)}].lo"
            a = self._addr(insn, op, size, fn)
            return f"x64v_load_f32x4(st, {a})" if size == 16 else f"x64i_u64x2(x64_load64(st, {a}), 0)"

        def _lift(self, insn, fn: str):
            cs, m, ops = self.cs, insn.mnemonic, list(insn.operands)
            if insn.bytes[0] == 0x62 or insn.prefix[0] == 0xF0:
                self._no(insn, fn, "EVEX or lock prefix")
            vex = m.startswith("v")
            b = m[1:] if vex else m
            imm = ops[-1].imm & 0xFF if ops and ops[-1].type == cs.X86_OP_IMM else None
            dbits = self.v._vec_reg_info(insn, ops[0].reg, fn)[1] if ops and self._is_vec(insn, ops[0]) else 0
            if dbits == 256 and not vex:
                return None
            fma = _FMA.match(m)
            scalar = b.endswith("sd") and b != "cvtss2sd" or b in ("cvtss2sd", "cvtsd2ss", "rcpss", "rsqrtss")
            if scalar and dbits == 256:
                return None

            def write(make) -> List[str]:
                d = self._vec(insn, ops[0], fn)
                if dbits == 256:
                    return self.v._write_ymm_256(d, make("lo"), make("hi"))
                return self.v._write_ymm_lo(d, make("lo"), zero_upper=vex)

            def three(extra: int = 0):
                """(first source, second source): dst, b for SSE and dst, a, b for VEX."""
                if len(ops) != (3 if vex else 2) + extra or not dbits:
                    self._no(insn, fn, "unexpected operand count")
                return ops[1 if vex else 0], ops[2 if vex else 1]

            half = lambda op, h: self._half(insn, op, fn, h, dbits)  # noqa: E731
            dup = lambda op: f"X64D_F(vdupq_n_f64({self._f64(insn, op, fn)}))"  # noqa: E731

            def merge(a, vector_expr: str) -> List[str]:
                """Lane 0 of the result over the rest of the first source."""
                return write(lambda h: f"x64d_set({half(a, 'lo')}, x64d_get({vector_expr}))")

            if fma:
                if len(ops) != 3 or not dbits:
                    return None
                kind, order, t = fma.groups()
                pick = {"132": (0, 2, 1), "213": (1, 0, 2), "231": (1, 2, 0)}[order]
                neg_xy = int(kind.startswith("fn"))
                neg_z = {"fmadd": 0, "fnmadd": 0, "fmsub": 3, "fnmsub": 3, "fmaddsub": 1, "fmsubadd": 2}[kind]
                if t == "sd":
                    x, y, z = (dup(ops[i]) for i in pick)
                    return merge(ops[0], f"x64d_fma({x}, {y}, {z}, {neg_xy}, {neg_z})")
                return write(lambda h: "x64d_fma({}, {}, {}, {}, {})".format(*(half(ops[i], h) for i in pick), neg_xy, neg_z))
            if m in self.compares:
                a, c = three()
                n = self.compares[m]
                if scalar:
                    return merge(a, f"x64d_cmp({half(a, 'lo')}, {dup(c)}, {n})")
                return write(lambda h: f"x64d_cmp({half(a, h)}, {half(c, h)}, {n})")
            if b[:-2] in _ARITH or b in _PACKED_ONLY:
                f = _PACKED_ONLY.get(b) or _ARITH[b[:-2]]
                a, c = three()
                if scalar:                              # both lanes hold the scalar, so the unused lane cannot matter
                    first = f"X64D_F(vdupq_n_f64(x64d_get({half(a, 'lo')})))"
                    return merge(a, f"{f}({first}, {dup(c)})")
                return write(lambda h: f"{f}({half(a, h)}, {half(c, h)})")
            if b in ("comisd", "ucomisd"):
                if len(ops) != 2 or dbits != 128:
                    return None
                return [f"x64d_ucomi(st, {self._f64(insn, ops[0], fn)}, {self._f64(insn, ops[1], fn)});"]
            if b in ("sqrtsd", "sqrtpd", "roundsd", "roundpd"):
                extra = int(b.startswith("round"))
                if extra and imm is None:
                    return None
                f = "x64d_sqrt({})"
                if extra:                               # bit 2 selects MXCSR, which is nearest-even in this model
                    f = f"X64D_F({_ROUND[0 if imm & 4 else imm & 3]}(X64D_V({{}})))"
                if scalar:
                    a, c = three(extra)
                    return merge(a, f.format(dup(c)))
                if len(ops) != 2 + extra or not dbits:
                    return None
                return write(lambda h: f.format(half(ops[1], h)))
            if b in ("rcpss", "rsqrtss"):
                a, c = three()
                s = f"vgetq_lane_f32(x64d_{b[:-2]}(vdupq_n_f32({self._scalar_f32(insn, c, fn)})), 0)"
                return write(lambda h: f"vsetq_lane_f32({s}, {half(a, 'lo')}, 0)")
            if b in ("rcpps", "rsqrtps"):
                if len(ops) != 2 or not dbits:
                    return None
                return write(lambda h: f"x64d_{b[:-2]}({half(ops[1], h)})")
            if b == "blendvpd":
                if not dbits or len(ops) not in ((4,) if vex else (2, 3)):
                    return None
                a, c = (ops[1], ops[2]) if vex else (ops[0], ops[1])
                mask = (lambda h: half(ops[3], h)) if vex else (lambda h: "st->ymm[0].lo")      # SSE: always xmm0
                return write(lambda h: f"x64d_blendv({half(a, h)}, {half(c, h)}, {mask(h)})")
            if m == "vpermilpd":
                if len(ops) != 3 or not dbits:
                    return None
                if imm is not None:
                    return write(lambda h: f"x64d_permil({half(ops[1], h)}, {imm >> (2 if h == 'hi' else 0) & 1}, "
                                           f"{imm >> (3 if h == 'hi' else 1) & 1})")
                return write(lambda h: f"x64d_permil({half(ops[1], h)}, x64d_u({half(ops[2], h)}, 0) >> 1, "
                                       f"x64d_u({half(ops[2], h)}, 1) >> 1)")
            if m == "vtestpd":
                if len(ops) != 2 or not dbits:
                    return None
                pairs = [tuple(f"vreinterpretq_u64_f32({half(o, h)})" for o in ops) for h in (("lo", "hi") if dbits == 256 else ("lo",))]
                both = " | ".join(f"x64d_signs(vandq_u64({x}, {y}))" for x, y in pairs)
                rest = " | ".join(f"x64d_signs(vbicq_u64({y}, {x}))" for x, y in pairs)
                return [f"x64i_ptest(st, {both}, {rest});"]
            return self._convert(insn, fn, b, vex, ops, dbits, imm, write, three, half)

        def _convert(self, insn, fn, b, vex, ops, dbits, imm, write, three, half):
            cs = self.cs
            if b == "cvtss2sd":
                a, c = three()
                return write(lambda h: f"x64d_set({half(a, 'lo')}, vgetq_lane_f64(vcvt_f64_f32(vdup_n_f32("
                                       f"{self._scalar_f32(insn, c, fn)})), 0))")
            if b == "cvtsd2ss":
                a, c = three()
                return write(lambda h: f"vsetq_lane_f32(vget_lane_f32(vcvt_f32_f64(vdupq_n_f64({self._f64(insn, c, fn)})), 0), "
                                       f"{half(a, 'lo')}, 0)")
            if b == "cvtsi2sd":
                a, c = three()
                if dbits != 128:
                    return None
                if c.type == cs.X86_OP_MEM:
                    bits = c.size * 8
                    if bits not in (32, 64):
                        return None
                    s = f"x64_load{bits}(st, {self._addr(insn, c, c.size, fn)})"
                else:
                    base, bits = self._gpr(insn, c, fn, (32, 64))
                    s = f"st->{base}"
                return write(lambda h: f"x64d_set({half(a, 'lo')}, (double)(int{bits}_t){s})")
            if b in ("cvtsd2si", "cvttsd2si"):
                if len(ops) != 2 or dbits or ops[0].type != cs.X86_OP_REG:
                    return None
                base, bits = self._gpr(insn, ops[0], fn, (32, 64))
                s = f"vgetq_lane_f64({'vrndq_f64' if b == 'cvttsd2si' else 'vrndnq_f64'}(vdupq_n_f64({self._f64(insn, ops[1], fn)})), 0)"
                return [self.p._write_reg(base, bits, False, f"x64d_to_i{bits}({s})")]
            if b in ("cvtps2pd", "cvtdq2pd", "cvtph2ps"):       # low half of the source widens to the whole destination
                if len(ops) != 2 or not dbits:
                    return None
                src = self._low128(insn, ops[1], fn, dbits // 16)
                widen = {"cvtps2pd": lambda h: f"X64D_F(vcvt_f64_f32(vget_{h}_f32(_s)))",
                         "cvtdq2pd": lambda h: f"X64D_F(vcvtq_f64_s64(vmovl_s32(vget_{h}_s32(vreinterpretq_s32_f32(_s)))))",
                         "cvtph2ps": lambda h: f"x64d_from_half(x64d_u(_s, {int(h == 'high')}))"}[b]
                return [f"{{ float32x4_t _s = {src};", *write(lambda h: widen("high" if h == "hi" else "low")), "}"]
            if b in ("cvtpd2ps", "cvtpd2dq", "cvttpd2dq"):      # xmm result, the rest of it zero
                if len(ops) != 2 or dbits != 128:
                    return None
                op = ops[1]
                sbits = op.size * 8 if op.type == cs.X86_OP_MEM else self.v._vec_reg_info(insn, op.reg, fn)[1]
                if sbits not in (128, 256) or sbits == 256 and not vex:
                    return None

                def narrow(h):
                    if h == "hi" and sbits == 128:
                        return "vdup_n_f32(0.0f)"
                    e = f"X64D_V({self._half(insn, op, fn, h, sbits)})"
                    if b == "cvtpd2ps":
                        return f"vcvt_f32_f64({e})"
                    return f"vreinterpret_f32_u32(x64d_dq({'vrndq_f64' if b == 'cvttpd2dq' else 'vrndnq_f64'}({e})))"
                return write(lambda h: f"vcombine_f32({narrow('lo')}, {narrow('hi')})")
            if b == "cvtps2ph":
                if len(ops) != 3 or imm is None or not self._is_vec(insn, ops[1]):
                    return None
                s, sbits = self.v._vec_reg_info(insn, ops[1].reg, fn)
                mode = 0 if imm & 4 else imm & 3
                h = [f"x64d_to_half(st->ymm[{s}].{x}, {mode})" for x in ("lo", "hi")]
                if dbits:
                    if dbits != 128:
                        return None
                    return write(lambda _: f"x64i_u64x2({h[0]}, {h[1] if sbits == 256 else '0'})")
                addr = self._addr(insn, ops[0], sbits // 16, fn)
                if sbits == 128:
                    return [f"x64_store64(st, {addr}, {h[0]});"]
                return [f"x64v_store_f32x4(st, {addr}, x64i_u64x2({h[0]}, {h[1]}));"]
            return None

    return PrecisionLifter
