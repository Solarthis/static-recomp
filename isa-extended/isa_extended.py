#!/usr/bin/env python3
"""Ordinary integer, BMI2, ADX, atomic, prefetch and string instructions on top of ../isa-coverage/isa_extra.py (v1.0).

Drop-in backend: same API as isa_extra.py (set_pause, pause_enabled, Unproven, ...) plus build() and the conditional
functions. Nothing outside this folder is changed; the layers below are loaded as a private copy.

    issues = check("x.dll", exports=["f"])                # [] means translate() succeeds
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)])
    result = translate("x.dll", exports=["f"])
    exe    = build("x.dll", ["harness.c"], "out/app")
    modules / imports / heap / wide_entry / win32_imports .Program("x.exe", backend=".../isa_extended.py")

New instructions (everything else goes to the layers below):
  adcx, adox               r32/64, r/m           carry chain in CF or OF alone, all other flags kept
  xchg                     reg, reg 8/16/32/64   no flags; both 32-bit registers are zero-extended (memory form: atomics.py)
  [lock] cmpxchg16b/8b     m128 / m64            only ZF; must be 16 / 8-byte aligned, also without lock
  lock bts, lock btc       m16/32/64, reg|imm8   signed bit offset with a register; CF defined, ZF kept
  lock sub, lock xor       m8/16/32/64, reg|imm  exact flags
  pext, pdep, sarx         r32/64                VEX only, no flags
  shrd                     r/m16/32/64, reg, imm8|cl
  prefetchnta/t0/t1/t2/w   m8                    no effect, never faults
  rep stosb/w/d/q                                forward fill; no flags

Every form is decided once, in _form(), from the raw encoding: Capstone does not report all prefixes (F0 F3 AB is just
"rep stosd"). Redundant, repeated or ignored prefixes are refused, as are segment overrides, 0x67, absolute addresses,
instructions the loader patches, writes to read-only data and unaligned RIP-relative atomic targets.

Three defects of the layers below are corrected in the private copy (see README.md): the lost rax of `lock cmpxchg`,
undefined flags after btc / lock btr / shld cl, and stack values assumed unchanged by btc / lock btr with a register offset.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import pathlib
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_ISA_EXTRA_VERSIONS = {"1.0"}

CARRY_MNEMONICS = frozenset({"adcx", "adox"})
CMPXCHG_WIDE_MNEMONICS = frozenset({"cmpxchg8b", "lock cmpxchg8b", "cmpxchg16b", "lock cmpxchg16b"})
LOCK_BIT_MNEMONICS = frozenset({"lock bts", "lock btc"})
LOCK_ALU_MNEMONICS = frozenset({"lock sub", "lock xor"})
BMI2_MNEMONICS = frozenset({"pext", "pdep", "sarx"})
PREFETCH_MNEMONICS = frozenset({"prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw"})
STRING_MNEMONICS = frozenset({"rep stosb", "rep stosw", "rep stosd", "rep stosq"})
EXTENDED_MNEMONICS: frozenset[str] = (CARRY_MNEMONICS | CMPXCHG_WIDE_MNEMONICS | LOCK_BIT_MNEMONICS | LOCK_ALU_MNEMONICS
                                      | BMI2_MNEMONICS | PREFETCH_MNEMONICS | STRING_MNEMONICS | {"shrd"})
# plus "xchg reg, reg"; the mnemonic itself belongs to atomics.py, which supports the memory form

_LEGACY_PREFIXES = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3})
_DF_WRITERS = frozenset({"std", "popf", "popfd", "popfq"})


def _private_isa_extra():
    """isa_extra with its whole stack; sys.path and modules others imported are put back."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("_isa_extended_ie", HERE.parent / "isa-coverage" / "isa_extra.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _ISA_EXTRA_VERSIONS:
        raise RuntimeError(f"isa-coverage API {mod.API_VERSION} has not been reviewed for isa-extended/")
    return mod


ie = _private_isa_extra()
av, ve, at, dp, pr, ct, bo, cb = ie.av, ie.ve, ie.at, ie.dp, ie.pr, ie.ct, ie.bo, ie.cb
linked, pilot, cs, integ, jump_tables = ie.linked, ie.pilot, ie.cs, ie.integ, ie.jump_tables

PEImage, PEError = ie.PEImage, ie.PEError
Issue, RangeReport, LiftError, Result = ie.Issue, ie.RangeReport, ie.LiftError, ie.Result
CFLAGS = list(ie.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = ie.SWITCH_ISSUE, ie.CALL_ISSUE, ie.RULE_ISSUE
JumpTable, PointerCall, find_switches = ie.JumpTable, ie.PointerCall, ie.find_switches
Unproven = ie.Unproven
set_pause, pause_enabled = ie.set_pause, ie.pause_enabled
set_estimates, entry_point = ie.set_estimates, ie.entry_point
Source, Rules = ie.Source, ie.Rules
PURE_ISA_MNEMONICS, HINT_MNEMONICS = ie.PURE_ISA_MNEMONICS, ie.HINT_MNEMONICS
NEW_MNEMONICS: frozenset[str] = ie.NEW_MNEMONICS | EXTENDED_MNEMONICS

_RUNTIME = r"""
/* ---- integer, ADX, BMI2, atomic and string helpers of isa-extended (prefix x64ix_) ---- */
X64_INLINE uint64_t x64ix_adcx(X64State *st, uint64_t a, uint64_t b, int bits) {      /* CF only */
    const __uint128_t s = (__uint128_t)(a & x64_mask(bits)) + (b & x64_mask(bits)) + (st->cf & 1U);
    st->cf = (uint8_t)((s >> bits) & 1U);
    return (uint64_t)s & x64_mask(bits);
}
X64_INLINE uint64_t x64ix_adox(X64State *st, uint64_t a, uint64_t b, int bits) {      /* OF only, as an unsigned carry */
    const __uint128_t s = (__uint128_t)(a & x64_mask(bits)) + (b & x64_mask(bits)) + (st->of & 1U);
    st->of = (uint8_t)((s >> bits) & 1U);
    return (uint64_t)s & x64_mask(bits);
}

/* Compare hi:lo with memory. Equal: store nhi:nlo, ZF = 1. Otherwise hi:lo = memory, ZF = 0. The destination must be writable
 * and aligned either way, as on x86 (x86 allows an unaligned 8-byte operand; here it stops). */
X64_INLINE int x64ix_lock_cmpxchg16b(X64State *st, uint64_t addr, uint64_t *lo, uint64_t *hi, uint64_t nlo, uint64_t nhi) {
    __uint128_t *p = (__uint128_t *)x64a_writable_ptr(st, addr, 16);
    __uint128_t expected = ((__uint128_t)*hi << 64) | *lo;
    const __uint128_t desired = ((__uint128_t)nhi << 64) | nlo;
    const int ok = __atomic_compare_exchange_n(p, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    st->zf = (uint8_t)(ok != 0);
    if (!ok) { *lo = (uint64_t)expected; *hi = (uint64_t)(expected >> 64); }
    return ok;
}
X64_INLINE int x64ix_cmpxchg16b(X64State *st, uint64_t addr, uint64_t *lo, uint64_t *hi, uint64_t nlo, uint64_t nhi) {
    __uint128_t *p = (__uint128_t *)x64a_writable_ptr(st, addr, 16);
    const __uint128_t old = *p;
    const int ok = old == (((__uint128_t)*hi << 64) | *lo);
    st->zf = (uint8_t)(ok != 0);
    if (ok) *p = ((__uint128_t)nhi << 64) | nlo;
    else { *lo = (uint64_t)old; *hi = (uint64_t)(old >> 64); }
    return ok;
}
X64_INLINE int x64ix_lock_cmpxchg8b(X64State *st, uint64_t addr, uint64_t *lo, uint64_t *hi, uint64_t nlo, uint64_t nhi) {
    uint64_t *p = (uint64_t *)x64a_writable_ptr(st, addr, 8);
    uint64_t expected = (*hi << 32) | (uint32_t)*lo;
    const uint64_t desired = (nhi << 32) | (uint32_t)nlo;
    const int ok = __atomic_compare_exchange_n(p, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    st->zf = (uint8_t)(ok != 0);
    if (!ok) { *lo = (uint32_t)expected; *hi = expected >> 32; }
    return ok;
}
X64_INLINE int x64ix_cmpxchg8b(X64State *st, uint64_t addr, uint64_t *lo, uint64_t *hi, uint64_t nlo, uint64_t nhi) {
    uint64_t *p = (uint64_t *)x64a_writable_ptr(st, addr, 8);
    const uint64_t old = *p;
    const int ok = old == ((*hi << 32) | (uint32_t)*lo);
    st->zf = (uint8_t)(ok != 0);
    if (ok) *p = (nhi << 32) | (uint32_t)nlo;
    else { *lo = (uint32_t)old; *hi = old >> 32; }
    return ok;
}

#define X64IX_ATOMIC(B) \
X64_INLINE void x64ix_lock_bts##B(X64State *st, uint64_t addr, uint64_t bit) { \
    const unsigned k = (unsigned)(bit & (B - 1)); \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, B / 8); \
    st->cf = (uint8_t)((__atomic_fetch_or(p, (uint##B##_t)(1ULL << k), __ATOMIC_SEQ_CST) >> k) & 1U); \
} \
X64_INLINE void x64ix_lock_btc##B(X64State *st, uint64_t addr, uint64_t bit) { \
    const unsigned k = (unsigned)(bit & (B - 1)); \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, B / 8); \
    st->cf = (uint8_t)((__atomic_fetch_xor(p, (uint##B##_t)(1ULL << k), __ATOMIC_SEQ_CST) >> k) & 1U); \
} \
X64_INLINE void x64ix_lock_bts##B##_reg(X64State *st, uint64_t base, int64_t sbit) { \
    uint64_t a = 0, k = 0; x64ie_bit_addr(base, sbit, B, &a, &k); x64ix_lock_bts##B(st, a, k); \
} \
X64_INLINE void x64ix_lock_btc##B##_reg(X64State *st, uint64_t base, int64_t sbit) { \
    uint64_t a = 0, k = 0; x64ie_bit_addr(base, sbit, B, &a, &k); x64ix_lock_btc##B(st, a, k); \
}
X64IX_ATOMIC(16) X64IX_ATOMIC(32) X64IX_ATOMIC(64)

#define X64IX_ATOMIC_ALU(B) \
X64_INLINE void x64ix_lock_sub##B(X64State *st, uint64_t addr, uint64_t src) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, B / 8); \
    (void)x64_sub(st, __atomic_fetch_sub(p, (uint##B##_t)src, __ATOMIC_SEQ_CST), src, B); \
} \
X64_INLINE void x64ix_lock_xor##B(X64State *st, uint64_t addr, uint64_t src) { \
    uint##B##_t *p = (uint##B##_t *)x64a_writable_ptr(st, addr, B / 8); \
    (void)x64_logic(st, __atomic_fetch_xor(p, (uint##B##_t)src, __ATOMIC_SEQ_CST) ^ src, B); \
}
X64IX_ATOMIC_ALU(8) X64IX_ATOMIC_ALU(16) X64IX_ATOMIC_ALU(32) X64IX_ATOMIC_ALU(64)

X64_INLINE uint64_t x64ix_pext(uint64_t src, uint64_t mask) {
    uint64_t r = 0;
    for (uint64_t out = 1; mask; mask &= mask - 1, out <<= 1)
        if (src & mask & (0ULL - mask)) r |= out;
    return r;
}
X64_INLINE uint64_t x64ix_pdep(uint64_t src, uint64_t mask) {
    uint64_t r = 0;
    for (; mask; mask &= mask - 1, src >>= 1)
        if (src & 1ULL) r |= mask & (0ULL - mask);
    return r;
}
X64_INLINE uint64_t x64ix_sarx(uint64_t src, uint64_t cnt, int bits) {
    return (uint64_t)((int64_t)x64_sext(src, bits) >> (cnt & (uint64_t)(bits - 1))) & x64_mask(bits);
}

/* cnt is already masked and not 0: with 0 the instruction does nothing at all. */
X64_INLINE uint64_t x64ix_shrd(X64State *st, uint64_t dst, uint64_t src, uint64_t cnt, int bits) {
    const uint64_t m = x64_mask(bits), d = dst & m, s = src & m;
    if (cnt > (uint64_t)bits) x64_trap(st, "undefined 16-bit shrd count > 16");
    const uint64_t r = (cnt == (uint64_t)bits ? s : (d >> cnt) | (s << ((uint64_t)bits - cnt))) & m;
    st->cf = (uint8_t)((d >> (cnt - 1ULL)) & 1ULL);
    if (cnt == 1ULL) st->of = (uint8_t)(((r ^ d) >> (bits - 1)) & 1ULL);
    x64_set_szp(st, r, bits);
    return r;
}

/* Forward fill: Win64 keeps DF = 0 and no supported instruction can set it. No guest memory range reaches 4 GiB, so a larger
 * count is an error in any case; it stops before the first store instead of after filling everything that is mapped. */
X64_INLINE void x64ix_rep_stos(X64State *st, uint64_t addr, uint64_t v, uint64_t cnt, uint64_t w) {
    if (cnt > (1ULL << 32) / w) x64_trap(st, "rep stos count exceeds the guest address space");
    for (uint64_t i = 0; i < cnt; i++) x64_store_n(st, addr + i * w, v, w);
}
"""


# ---------------------------------------------------------------- which encodings are accepted

@dataclasses.dataclass(frozen=True)
class _Form:
    bits: int
    mem: object = None          # the memory operand, if there is one
    store: bool = False         # it is written
    atomic: bool = False        # and must be naturally aligned
    touches: bool = True        # False: the address is never used (prefetch)


class _Refused(Exception):
    def __init__(self, detail: str, code: str = "unsupported") -> None:
        self.code, self.detail = code, detail
        super().__init__(detail)


def _is_xchg_reg(insn) -> bool:
    ops = insn.operands
    return insn.mnemonic == "xchg" and len(ops) == 2 and all(o.type == cs.X86_OP_REG for o in ops)


def _handles(insn) -> bool:
    return insn.mnemonic in EXTENDED_MNEMONICS or _is_xchg_reg(insn)


def _split(insn) -> Tuple[List[int], bytes]:
    """(sorted legacy prefixes, the rest) from the raw bytes."""
    raw = bytes(insn.bytes)
    n = 0
    while n < len(raw) and raw[n] in _LEGACY_PREFIXES:
        n += 1
    return sorted(raw[:n]), raw[n:]


def _form(insn) -> _Form:
    """The accepted form of an instruction, or _Refused. Used by the check and by the translation."""
    m, ops = insn.mnemonic, list(insn.operands)
    kinds = tuple(o.type for o in ops)
    R, M, I = cs.X86_OP_REG, cs.X86_OP_MEM, cs.X86_OP_IMM
    prefixes, rest = _split(insn)

    def need(ok: bool, detail: str) -> None:
        if not ok:
            raise _Refused(detail)

    def exact(*wanted: int) -> None:
        """Exactly these prefixes, plus 66 when it selects 16 bits."""
        bad = sorted(wanted + ((0x66,) if ops and ops[0].size == 2 else ()))
        need(prefixes == bad, f"prefixes [{' '.join(f'{p:02x}' for p in prefixes)}] instead of [{' '.join(f'{p:02x}' for p in bad)}]")

    if 0x67 in prefixes:
        raise _Refused("32-bit address size")
    if set(prefixes) & {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65}:
        raise _Refused("segment override")
    if m in BMI2_MNEMONICS:
        need(len(rest) >= 5 and rest[0] == 0xC4, "requires VEX encoding")
        need(not prefixes and rest[1] & 0x1F == 2 and not rest[2] & 4, "invalid VEX prefix")
    else:
        need(bool(rest) and rest[0] not in (0x62, 0xC4, 0xC5, 0x8F, 0xD5), "unexpected VEX, EVEX, XOP or REX2 encoding")
        need(len(rest) > 1 or rest[0] & 0xF8 == 0x90 or m in STRING_MNEMONICS, "invalid encoding")
        need(not (rest[0] & 0xF0 == 0x40 and rest[1] in _LEGACY_PREFIXES), "prefix after REX")
    bits = ops[0].size * 8 if ops else 0

    if m in CARRY_MNEMONICS:
        exact(0x66 if m == "adcx" else 0xF3)
        need(kinds in ((R, R), (R, M)) and bits in (32, 64) and ops[1].size == ops[0].size, "requires r32/r64 and r/m of the same width")
        form = _Form(bits, ops[1] if kinds[1] == M else None)
    elif m == "xchg":
        exact()
        need(bits in (8, 16, 32, 64) and ops[1].size == ops[0].size, "requires two registers of the same width")
        form = _Form(bits)
    elif m in CMPXCHG_WIDE_MNEMONICS:
        exact(*([0xF0] if m.startswith("lock ") else []))
        size = 16 if m.endswith("16b") else 8
        need(kinds == (M,) and ops[0].size == size, f"requires one {size}-byte memory operand")
        form = _Form(size * 8, ops[0], store=True, atomic=True)
    elif m in LOCK_BIT_MNEMONICS or m in LOCK_ALU_MNEMONICS:
        exact(0xF0)
        widths = (16, 32, 64) if m in LOCK_BIT_MNEMONICS else (8, 16, 32, 64)
        need(kinds in ((M, R), (M, I)) and bits in widths, "requires a memory destination and a register or immediate")
        need(kinds[1] == I or ops[1].size == ops[0].size, "mismatched operand widths")
        form = _Form(bits, ops[0], store=True, atomic=True)
    elif m in BMI2_MNEMONICS:
        need(len(ops) == 3 and bits in (32, 64) and all(o.size == ops[0].size for o in ops), "requires three r32 or r64 operands")
        at_mem = 1 if m == "sarx" else 2
        need(all(k == R or (k == M and i == at_mem) for i, k in enumerate(kinds)), "invalid operands")
        form = _Form(bits, ops[at_mem] if kinds[at_mem] == M else None)
    elif m == "shrd":
        exact()
        need(len(ops) == 3 and kinds[0] in (R, M) and kinds[1] == R and bits in (16, 32, 64) and ops[1].size == ops[0].size,
             "requires r/m16/32/64 and a register of the same width")
        need(kinds[2] == I or kinds[2] == R and insn.reg_name(ops[2].reg) == "cl", "invalid count operand")
        need(not (kinds[2] == I and bits == 16 and ops[2].imm & 31 > 16), "undefined 16-bit shrd count > 16")
        form = _Form(bits, ops[0] if kinds[0] == M else None, store=kinds[0] == M)
    elif m in PREFETCH_MNEMONICS:
        exact()
        need(kinds == (M,), "requires a memory operand")
        form = _Form(bits, ops[0], touches=False)
    elif m in STRING_MNEMONICS:
        exact(0xF3)
        need(kinds == (M, R) and bits == {"b": 8, "w": 16, "d": 32, "q": 64}[m[-1]] and ops[1].size == ops[0].size
             and pilot._reg_info(insn, ops[1].reg, "")[0] == "rax" and insn.reg_name(ops[0].mem.base) == "rdi", "invalid operands")
        need(not _DF_WRITERS & pilot.SUPPORTED_MNEMONICS, "a layer models the direction flag, which this instruction ignores")
        return _Form(bits, ops[0], store=True)
    else:
        raise _Refused("not an instruction of this layer")

    if form.mem is not None:
        why = ie._check_mem_syntax(insn, form.mem)
        if why:
            raise _Refused(why[1], why[0])
    return form


# ---------------------------------------------------------------- translation

def _lift(insn, fn_name: str) -> List[str]:
    m, ops = insn.mnemonic, insn.operands
    try:
        form = _form(insn)
    except _Refused as exc:
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, exc.detail) from exc
    bits, is_mem = form.bits, form.mem is not None

    def read(i: int) -> str:
        return pilot._read_op(insn, ops[i], fn_name, bits=bits)

    def write(i: int, expr: str) -> str:
        return pilot._write_op(insn, ops[i], expr, fn_name)

    if m in PREFETCH_MNEMONICS:
        return ["(void)0;"]
    if m in STRING_MNEMONICS:
        w = bits // 8
        return [f"{{ const uint64_t _ss_n = st->rcx; x64ix_rep_stos(st, st->rdi, {read(1)}, _ss_n, {w});",
                f"  st->rdi = st->rdi + _ss_n * {w}ULL; st->rcx = 0ULL; }}"]
    if m in CARRY_MNEMONICS:
        return [write(0, f"x64ix_{m}(st, {read(0)}, {read(1)}, {bits})")]
    if m == "xchg":
        return [f"{{ const uint64_t _xr_a = {read(0)}, _xr_b = {read(1)};", f"  {write(0, '_xr_b')} {write(1, '_xr_a')} }}"]
    if m in ("pext", "pdep"):
        return [write(0, f"x64ix_{m}({read(1)}, {read(2)})")]
    if m == "sarx":
        return [write(0, f"x64ix_sarx({read(1)}, {read(2)}, {bits})")]
    if m == "shrd":
        mask = 63 if bits == 64 else 31
        cnt = f"{ops[2].imm & mask}ULL" if ops[2].type == cs.X86_OP_IMM else f"st->rcx & {mask}ULL"
        if not is_mem:
            return [f"{{ const uint64_t _sr_c = {cnt};",
                    f"  if (_sr_c) {{ {write(0, f'x64ix_shrd(st, {read(0)}, {read(1)}, _sr_c, {bits})')} }} }}"]
        return [f"{{ const uint64_t _sr_a = {pilot._mem_addr_expr(insn, ops[0], fn_name)}, _sr_c = {cnt};",
                f"  if (_sr_c) x64_store{bits}(st, _sr_a, x64ix_shrd(st, x64_load{bits}(st, _sr_a), {read(1)}, _sr_c, {bits})); }}"]

    addr = pilot._mem_addr_expr(insn, ops[0], fn_name)
    helper = "x64ix_" + m.replace(" ", "_")
    if m in CMPXCHG_WIDE_MNEMONICS:
        # rax and rdx change only on a mismatch; the 8-byte form then clears their upper halves
        return [f"{{ uint64_t _cx_lo = st->rax, _cx_hi = st->rdx;",
                f"  if (!{helper}(st, {addr}, &_cx_lo, &_cx_hi, st->rbx, st->rcx)) {{ st->rax = _cx_lo; st->rdx = _cx_hi; }} }}"]
    if m in LOCK_ALU_MNEMONICS:
        return [f"{helper}{bits}(st, {addr}, {read(1)});"]
    if ops[1].type == cs.X86_OP_IMM:
        return [f"{helper}{bits}(st, {addr}, {ops[1].imm & (bits - 1)}ULL);"]
    return [f"{helper}{bits}_reg(st, {addr}, {ie._signed_expr(insn, ops[1], bits, fn_name)});"]


def _flags(insn, undef: int, kind):
    """linked._flag_step for the instructions of this layer."""
    m = insn.mnemonic
    CF, PF, AF, ZF, SF, OF = linked.CF, linked.PF, linked.AF, linked.ZF, linked.SF, linked.OF
    if m == "adcx":
        return undef & ~CF, None
    if m == "adox":
        return undef & ~OF, None
    if m in CMPXCHG_WIDE_MNEMONICS:
        return undef & ~ZF, None
    if m in LOCK_BIT_MNEMONICS:
        return undef & ZF | OF | SF | AF | PF, None
    if m == "lock sub":
        return 0, None
    if m == "lock xor":
        return AF, None
    if m == "shrd":
        ops = insn.operands
        if ops[2].type != cs.X86_OP_IMM:
            return undef | OF | AF, None            # the count may be 0: older flags survive
        n = ops[2].imm & (63 if ops[0].size == 8 else 31)
        return (undef, kind) if n == 0 else (AF if n == 1 else OF | AF, None)
    return undef, kind                              # xchg, pext, pdep, sarx, prefetch, rep stos: no flags


def _writes(insn) -> set:
    """General registers an instruction of this layer may change."""
    m, ops = insn.mnemonic, insn.operands
    if m in CMPXCHG_WIDE_MNEMONICS:
        return {"rax", "rdx"}
    if m in STRING_MNEMONICS:
        return {"rcx", "rdi"}
    if m in PREFETCH_MNEMONICS or ops[0].type != cs.X86_OP_REG:
        return set()
    return {pilot._reg_info(insn, o.reg, "")[0] for o in (ops if m == "xchg" else ops[:1])}


def _moving_bit(insn) -> bool:
    """A bit instruction whose register offset can select any word around the memory operand."""
    ops = insn.operands
    return insn.mnemonic in ("btc", "lock btr", "lock bts", "lock btc") and len(ops) == 2 \
        and ops[0].type == cs.X86_OP_MEM and ops[1].type == cs.X86_OP_REG


def _install():
    """Extend the private stack. Only this module and programs that use it as their backend see these changes."""
    parent = av.Analyzer
    lift_below, flags_below, reads_below = pilot._lift_single_instruction, linked._flag_step, linked._flag_reads
    writes_below, compute_below = dp._Prover.gpr_writes, jump_tables._Prover._compute
    if "x64ix_" in linked._RUNTIME_TAIL:
        raise RuntimeError("isa-extended is already installed in this module instance")
    if "x64a_writable_ptr(" not in linked._RUNTIME_TAIL or "x64ie_bit_addr(" not in linked._RUNTIME_TAIL:
        raise RuntimeError("the runtime below lacks x64a_writable_ptr or x64ie_bit_addr; isa-extended/ must be reviewed")

    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | EXTENDED_MNEMONICS
    linked._READ_ONLY_OP0 = set(linked._READ_ONLY_OP0) | PREFETCH_MNEMONICS
    linked._RUNTIME_TAIL += "\n" + _RUNTIME

    def lift_one(insn, fn_name, *rest):
        if _handles(insn):
            return _lift(insn, fn_name)
        out = lift_below(insn, fn_name, *rest)
        if insn.mnemonic == "lock cmpxchg":
            # its helper changes rax out of sight of the pass that decides which registers to load and store
            out = [*out, "st->rax = (uint64_t)(st->rax);"]
        return out

    def flag_step(insn, undef, kind):
        if _handles(insn):
            return _flags(insn, undef, kind)
        new, kind = flags_below(insn, undef, kind)
        m = insn.mnemonic
        if m in ("btc", "lock btr"):
            new |= undef & linked.ZF                # ZF is kept, so it is still undefined if it was
        elif m == "shld" and insn.operands[2].type != cs.X86_OP_IMM:
            new |= undef                            # the count may be 0
        return new, kind

    def flag_reads(m):
        return linked.CF if m == "adcx" else linked.OF if m == "adox" else reads_below(m)

    def gpr_writes(self, insn):
        return _writes(insn) if _handles(insn) else writes_below(self, insn)

    def compute(self, insn, rva, m, ops, cc, st):
        if m in PREFETCH_MNEMONICS:
            return None
        if _moving_bit(insn):
            return st.drop_slots()                  # may change any stack slot
        return compute_below(self, insn, rva, m, ops, cc, st)

    pilot._lift_single_instruction, linked._flag_step, linked._flag_reads = lift_one, flag_step, flag_reads
    dp._Prover.gpr_writes, jump_tables._Prover._compute = gpr_writes, compute

    class IsaExtendedAnalyzer(parent):
        def _check_operands(self, fn, rva: int, insn) -> None:
            if not _handles(insn):
                super()._check_operands(fn, rva, insn)
                return

            def bad(code: str, detail: str) -> None:
                fn.issues.append(Issue(code, rva, f"{insn.mnemonic} {insn.op_str}: {detail}"))

            try:
                form = _form(insn)
            except _Refused as exc:
                return bad(exc.code, exc.detail)
            if self.image.has_base_reloc(rva, rva + insn.size):
                return bad("absolute_address", "instruction holds a load-address-dependent value")
            if form.mem is None or not form.touches or not form.mem.mem.base or insn.reg_name(form.mem.mem.base) != "rip":
                return
            size, target = form.mem.size, rva + insn.size + form.mem.mem.disp
            why = self._data_problem(target, size)
            if why:
                return bad(*why)
            if form.store and self.image.section_at(target).is_immutable:
                return bad("data_write", f"write to read-only data at 0x{target:x}")
            if form.atomic and target % size:
                return bad("misaligned_data", f"0x{target:x} is not {size}-byte aligned")
            fn.data.add(target)

    class IsaExtendedProbeAnalyzer(IsaExtendedAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    cb.CombinedAnalyzer = ct.ad.Analyzer = IsaExtendedAnalyzer
    for layer in (ct, pr, dp, at, ve, av, ie):
        layer.Analyzer = IsaExtendedAnalyzer
    for layer in (dp, at, ve, av):
        layer.ProbeAnalyzer = IsaExtendedProbeAnalyzer
    return IsaExtendedAnalyzer, IsaExtendedProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


# ---------------------------------------------------------------- API

def _finish(res: Result) -> Result:
    ie._check_helpers(res)
    if _RUNTIME not in res.c_source:
        raise RuntimeError("the translated source lacks the isa-extended helpers")
    counts: Dict[str, int] = res.manifest["opcode_counts"]
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "isa_extended", "api_version": API_VERSION, "isa_extra_api_version": ie.API_VERSION,
        "pause_enabled": pause_enabled(), "isa_extended_instructions": sum(n for m, n in counts.items() if m in EXTENDED_MNEMONICS)})


def check(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds."""
    return ie.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return ie.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return ie.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return ie.opportunities(source, ranges, strict=strict)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return av.check_conditional(source, rules, exports=exports, ranges=ranges)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "ix_", header_name: str = "isa_extended.h", optimize: bool = True) -> Result:
    return _finish(ie.translate(source, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize))


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "ix_",
                          header_name: str = "isa_extended.h", optimize: bool = True) -> Result:
    return _finish(av.translate_conditional(source, rules, exports=exports, ranges=ranges, prefix=prefix,
                                            header_name=header_name, optimize=optimize))


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "ix_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    """Translate and compile together with c_files, which include TRANSLATED_H."""
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize), c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None, prefix: str = "ix_",
                      flags: Sequence[str] = (), optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate_conditional(source, rules, exports=exports, prefix=prefix, header_name=out.name + ".h",
                                        optimize=optimize), c_files, out, flags)
