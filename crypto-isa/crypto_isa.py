#!/usr/bin/env python3
"""Strict AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, and cache-hint ISA layer on top of ../frame-stack/frame_stack.py (v1.0).

Drop-in backend: preserves the full API of frame_stack.py (API_VERSION = "1.0", Unproven, set_pause, pause_enabled,
check, check_ranges, translate, build, and drop-in backend= compatibility with modules, imports, heap, wide_entry,
and win32_imports). Nothing outside static-recomp/crypto-isa/ is modified; all layers below are loaded privately.

Supported instructions (strict fail-closed validation, zero flags modified, zero GPR writes):
  Legacy 128-bit SSE (exact 66 0F 38 / 66 0F 3A; preserves upper 128 bits of YMM; 16-byte aligned m128 required):
    aesenc          xmm, xmm/m128
    aesenclast      xmm, xmm/m128
    aesdec          xmm, xmm/m128
    aesdeclast      xmm, xmm/m128
    aesimc          xmm, xmm/m128
    aeskeygenassist xmm, xmm/m128, imm8
    pclmulqdq       xmm, xmm/m128, imm8

  Pure VEX 128-bit & 256-bit (3-byte 0xC4 VEX only; 128-bit zeroes upper 128 bits of YMM; unaligned mem allowed):
    vaesenc         xmm/ymm, xmm/ymm, xmm/ymm/m128/m256
    vaesenclast     xmm/ymm, xmm/ymm, xmm/ymm/m128/m256
    vaesdec         xmm/ymm, xmm/ymm, xmm/ymm/m128/m256
    vaesdeclast     xmm/ymm, xmm/ymm, xmm/ymm/m128/m256
    vaesimc         xmm, xmm/m128                            (L=0, vvvv=1111b only)
    vaeskeygenassist xmm, xmm/m128, imm8                     (L=0, vvvv=1111b only)
    vpclmulqdq      xmm/ymm, xmm/ymm, xmm/ymm/m128/m256, imm8

  Cache-line writeback/flush hints (architectural no-op after strict memory syntax check):
    clwb            m8   (66 0F AE /6, mod != 3)
    clflush         m8   (0F AE /7, mod != 3)
    clflushopt      m8   (66 0F AE /7, mod != 3)

Explicitly refused (fail closed):
  - EVEX (0x62), XOP (0x8F), REX2 (0xD5), 2-byte VEX (0xC5)
  - Missing, duplicate, extra, or post-REX legacy prefixes; lock (0xF0), rep/repne (0xF2/0xF3)
  - Segment overrides, 0x67 address-size override, 32-bit base/index, absolute memory operands
  - DIR_BASERELOC-patched instructions
  - Unaligned RIP-relative legacy SSE m128 (static misaligned_data) and unaligned runtime legacy SSE m128 (trap)
  - Non-memory clwb/clflush/clflushopt, invalid VEX.L or VEX.vvvv for vaesimc/vaeskeygenassist
"""

from __future__ import annotations

import dataclasses
import importlib.util
import pathlib
import re
import subprocess
import sys
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_FRAME_STACK_VERSIONS = {"1.0"}

SSE_AES_MNEMONICS: FrozenSet[str] = frozenset({
    "aesenc",
    "aesenclast",
    "aesdec",
    "aesdeclast",
    "aesimc",
    "aeskeygenassist",
})
SSE_PCLMUL_MNEMONICS: FrozenSet[str] = frozenset({"pclmulqdq"})
VAES_MNEMONICS: FrozenSet[str] = frozenset({
    "vaesenc",
    "vaesenclast",
    "vaesdec",
    "vaesdeclast",
    "vaesimc",
    "vaeskeygenassist",
})
VPCLMUL_MNEMONICS: FrozenSet[str] = frozenset({"vpclmulqdq"})
CACHE_MNEMONICS: FrozenSet[str] = frozenset({"clwb", "clflush", "clflushopt"})

CRYPTO_MNEMONICS: FrozenSet[str] = (
    SSE_AES_MNEMONICS | SSE_PCLMUL_MNEMONICS | VAES_MNEMONICS | VPCLMUL_MNEMONICS | CACHE_MNEMONICS
)

_LEGACY_PREFIXES = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3})

# Exact opcode specs: mnemonic -> (vex_map, opcode_byte, num_ops, has_imm, allow_256)
_AES_OPCODES: Dict[str, Tuple[int, int, int, bool, bool]] = {
    "aesimc":           (2, 0xDB, 2, False, False),
    "aesenc":           (2, 0xDC, 2, False, False),
    "aesenclast":       (2, 0xDD, 2, False, False),
    "aesdec":           (2, 0xDE, 2, False, False),
    "aesdeclast":       (2, 0xDF, 2, False, False),
    "aeskeygenassist":  (3, 0xDF, 3, True,  False),
    "pclmulqdq":        (3, 0x44, 3, True,  False),
    "vaesimc":          (2, 0xDB, 2, False, False),
    "vaesenc":          (2, 0xDC, 3, False, True),
    "vaesenclast":      (2, 0xDD, 3, False, True),
    "vaesdec":          (2, 0xDE, 3, False, True),
    "vaesdeclast":      (2, 0xDF, 3, False, True),
    "vaeskeygenassist": (3, 0xDF, 3, True,  False),
    "vpclmulqdq":       (3, 0x44, 4, True,  True),
}


def _private_frame_stack():
    """frame_stack with its whole private stack; sys.path and sys.modules are restored."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("_crypto_isa_fs", HERE.parent / "frame-stack" / "frame_stack.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _FRAME_STACK_VERSIONS:
        raise RuntimeError(f"frame-stack API {mod.API_VERSION} has not been reviewed for crypto-isa/")
    return mod


fs = _private_frame_stack()
ix, ie, av, ve, at, dp, pr, ct, bo, cb = fs.ix, fs.ie, fs.av, fs.ve, fs.at, fs.dp, fs.pr, fs.ct, fs.bo, fs.cb
linked, pilot, cs, integ, jump_tables = fs.linked, fs.pilot, fs.cs, fs.integ, fs.jump_tables

PEImage, PEError = fs.PEImage, fs.PEError
Issue, RangeReport, LiftError, Result = fs.Issue, fs.RangeReport, fs.LiftError, fs.Result
CFLAGS = list(fs.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = fs.SWITCH_ISSUE, fs.CALL_ISSUE, fs.RULE_ISSUE
JumpTable, PointerCall, find_switches = fs.JumpTable, fs.PointerCall, fs.find_switches
Unproven = fs.Unproven
set_pause, pause_enabled = fs.set_pause, fs.pause_enabled
set_estimates, entry_point = fs.set_estimates, fs.entry_point
Source, Rules = fs.Source, fs.Rules
PURE_ISA_MNEMONICS, HINT_MNEMONICS, EXTENDED_MNEMONICS = fs.PURE_ISA_MNEMONICS, fs.HINT_MNEMONICS, fs.EXTENDED_MNEMONICS
NEW_MNEMONICS: FrozenSet[str] = fs.NEW_MNEMONICS | CRYPTO_MNEMONICS

_RUNTIME = r"""
/* ---- AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ helpers of crypto-isa (prefix x64cr_) ----
 * Pure portable C11: zero UB, zero host-endian assumptions, zero optional ISA flags required.
 * FIPS-197 S-box / InvS-box / GF(2^8) MixColumns / InvMixColumns & GF(2^128) carry-less multiply.
 */
X64_INLINE void x64cr_unpack128(float32x4_t v, uint8_t b[16]) {
    uint64x2_t u = vreinterpretq_u64_f32(v);
    uint64_t lo = vgetq_lane_u64(u, 0);
    uint64_t hi = vgetq_lane_u64(u, 1);
    for (int i = 0; i < 8; i++) {
        b[i] = (uint8_t)((lo >> (8 * i)) & 0xFFu);
        b[i + 8] = (uint8_t)((hi >> (8 * i)) & 0xFFu);
    }
}

X64_INLINE float32x4_t x64cr_pack128(const uint8_t b[16]) {
    uint64_t lo = 0ULL, hi = 0ULL;
    for (int i = 0; i < 8; i++) {
        lo |= ((uint64_t)b[i]) << (8 * i);
        hi |= ((uint64_t)b[i + 8]) << (8 * i);
    }
    return vreinterpretq_f32_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)));
}

X64_INLINE float32x4_t x64cr_load128_aligned(const X64State *st, uint64_t addr) {
    if (addr & 15ULL) x64_trap(st, "unaligned legacy SSE memory operand");
    return x64v_load_f32x4(st, addr);
}

X64_INLINE uint8_t x64cr_sbox_byte(uint8_t x) {
    static const uint8_t tbl[256] = {
        0x63u, 0x7Cu, 0x77u, 0x7Bu, 0xF2u, 0x6Bu, 0x6Fu, 0xC5u, 0x30u, 0x01u, 0x67u, 0x2Bu, 0xFEu, 0xD7u, 0xABu, 0x76u,
        0xCAu, 0x82u, 0xC9u, 0x7Du, 0xFAu, 0x59u, 0x47u, 0xF0u, 0xADu, 0xD4u, 0xA2u, 0xAFu, 0x9Cu, 0xA4u, 0x72u, 0xC0u,
        0xB7u, 0xFDu, 0x93u, 0x26u, 0x36u, 0x3Fu, 0xF7u, 0xCCu, 0x34u, 0xA5u, 0xE5u, 0xF1u, 0x71u, 0xD8u, 0x31u, 0x15u,
        0x04u, 0xC7u, 0x23u, 0xC3u, 0x18u, 0x96u, 0x05u, 0x9Au, 0x07u, 0x12u, 0x80u, 0xE2u, 0xEBu, 0x27u, 0xB2u, 0x75u,
        0x09u, 0x83u, 0x2Cu, 0x1Au, 0x1Bu, 0x6Eu, 0x5Au, 0xA0u, 0x52u, 0x3Bu, 0xD6u, 0xB3u, 0x29u, 0xE3u, 0x2Fu, 0x84u,
        0x53u, 0xD1u, 0x00u, 0xEDu, 0x20u, 0xFCu, 0xB1u, 0x5Bu, 0x6Au, 0xCBu, 0xBEu, 0x39u, 0x4Au, 0x4Cu, 0x58u, 0xCFu,
        0xD0u, 0xEFu, 0xAAu, 0xFBu, 0x43u, 0x4Du, 0x33u, 0x85u, 0x45u, 0xF9u, 0x02u, 0x7Fu, 0x50u, 0x3Cu, 0x9Fu, 0xA8u,
        0x51u, 0xA3u, 0x40u, 0x8Fu, 0x92u, 0x9Du, 0x38u, 0xF5u, 0xBCu, 0xB6u, 0xDAu, 0x21u, 0x10u, 0xFFu, 0xF3u, 0xD2u,
        0xCDu, 0x0Cu, 0x13u, 0xECu, 0x5Fu, 0x97u, 0x44u, 0x17u, 0xC4u, 0xA7u, 0x7Eu, 0x3Du, 0x64u, 0x5Du, 0x19u, 0x73u,
        0x60u, 0x81u, 0x4Fu, 0xDCu, 0x22u, 0x2Au, 0x90u, 0x88u, 0x46u, 0xEEu, 0xB8u, 0x14u, 0xDEu, 0x5Eu, 0x0Bu, 0xDBu,
        0xE0u, 0x32u, 0x3Au, 0x0Au, 0x49u, 0x06u, 0x24u, 0x5Cu, 0xC2u, 0xD3u, 0xACu, 0x62u, 0x91u, 0x95u, 0xE4u, 0x79u,
        0xE7u, 0xC8u, 0x37u, 0x6Du, 0x8Du, 0xD5u, 0x4Eu, 0xA9u, 0x6Cu, 0x56u, 0xF4u, 0xEAu, 0x65u, 0x7Au, 0xAEu, 0x08u,
        0xBAu, 0x78u, 0x25u, 0x2Eu, 0x1Cu, 0xA6u, 0xB4u, 0xC6u, 0xE8u, 0xDDu, 0x74u, 0x1Fu, 0x4Bu, 0xBDu, 0x8Bu, 0x8Au,
        0x70u, 0x3Eu, 0xB5u, 0x66u, 0x48u, 0x03u, 0xF6u, 0x0Eu, 0x61u, 0x35u, 0x57u, 0xB9u, 0x86u, 0xC1u, 0x1Du, 0x9Eu,
        0xE1u, 0xF8u, 0x98u, 0x11u, 0x69u, 0xD9u, 0x8Eu, 0x94u, 0x9Bu, 0x1Eu, 0x87u, 0xE9u, 0xCEu, 0x55u, 0x28u, 0xDFu,
        0x8Cu, 0xA1u, 0x89u, 0x0Du, 0xBFu, 0xE6u, 0x42u, 0x68u, 0x41u, 0x99u, 0x2Du, 0x0Fu, 0xB0u, 0x54u, 0xBBu, 0x16u,
    };
    return tbl[x];
}

X64_INLINE uint8_t x64cr_isbox_byte(uint8_t x) {
    static const uint8_t tbl[256] = {
        0x52u, 0x09u, 0x6Au, 0xD5u, 0x30u, 0x36u, 0xA5u, 0x38u, 0xBFu, 0x40u, 0xA3u, 0x9Eu, 0x81u, 0xF3u, 0xD7u, 0xFBu,
        0x7Cu, 0xE3u, 0x39u, 0x82u, 0x9Bu, 0x2Fu, 0xFFu, 0x87u, 0x34u, 0x8Eu, 0x43u, 0x44u, 0xC4u, 0xDEu, 0xE9u, 0xCBu,
        0x54u, 0x7Bu, 0x94u, 0x32u, 0xA6u, 0xC2u, 0x23u, 0x3Du, 0xEEu, 0x4Cu, 0x95u, 0x0Bu, 0x42u, 0xFAu, 0xC3u, 0x4Eu,
        0x08u, 0x2Eu, 0xA1u, 0x66u, 0x28u, 0xD9u, 0x24u, 0xB2u, 0x76u, 0x5Bu, 0xA2u, 0x49u, 0x6Du, 0x8Bu, 0xD1u, 0x25u,
        0x72u, 0xF8u, 0xF6u, 0x64u, 0x86u, 0x68u, 0x98u, 0x16u, 0xD4u, 0xA4u, 0x5Cu, 0xCCu, 0x5Du, 0x65u, 0xB6u, 0x92u,
        0x6Cu, 0x70u, 0x48u, 0x50u, 0xFDu, 0xEDu, 0xB9u, 0xDAu, 0x5Eu, 0x15u, 0x46u, 0x57u, 0xA7u, 0x8Du, 0x9Du, 0x84u,
        0x90u, 0xD8u, 0xABu, 0x00u, 0x8Cu, 0xBCu, 0xD3u, 0x0Au, 0xF7u, 0xE4u, 0x58u, 0x05u, 0xB8u, 0xB3u, 0x45u, 0x06u,
        0xD0u, 0x2Cu, 0x1Eu, 0x8Fu, 0xCAu, 0x3Fu, 0x0Fu, 0x02u, 0xC1u, 0xAFu, 0xBDu, 0x03u, 0x01u, 0x13u, 0x8Au, 0x6Bu,
        0x3Au, 0x91u, 0x11u, 0x41u, 0x4Fu, 0x67u, 0xDCu, 0xEAu, 0x97u, 0xF2u, 0xCFu, 0xCEu, 0xF0u, 0xB4u, 0xE6u, 0x73u,
        0x96u, 0xACu, 0x74u, 0x22u, 0xE7u, 0xADu, 0x35u, 0x85u, 0xE2u, 0xF9u, 0x37u, 0xE8u, 0x1Cu, 0x75u, 0xDFu, 0x6Eu,
        0x47u, 0xF1u, 0x1Au, 0x71u, 0x1Du, 0x29u, 0xC5u, 0x89u, 0x6Fu, 0xB7u, 0x62u, 0x0Eu, 0xAAu, 0x18u, 0xBEu, 0x1Bu,
        0xFCu, 0x56u, 0x3Eu, 0x4Bu, 0xC6u, 0xD2u, 0x79u, 0x20u, 0x9Au, 0xDBu, 0xC0u, 0xFEu, 0x78u, 0xCDu, 0x5Au, 0xF4u,
        0x1Fu, 0xDDu, 0xA8u, 0x33u, 0x88u, 0x07u, 0xC7u, 0x31u, 0xB1u, 0x12u, 0x10u, 0x59u, 0x27u, 0x80u, 0xECu, 0x5Fu,
        0x60u, 0x51u, 0x7Fu, 0xA9u, 0x19u, 0xB5u, 0x4Au, 0x0Du, 0x2Du, 0xE5u, 0x7Au, 0x9Fu, 0x93u, 0xC9u, 0x9Cu, 0xEFu,
        0xA0u, 0xE0u, 0x3Bu, 0x4Du, 0xAEu, 0x2Au, 0xF5u, 0xB0u, 0xC8u, 0xEBu, 0xBBu, 0x3Cu, 0x83u, 0x53u, 0x99u, 0x61u,
        0x17u, 0x2Bu, 0x04u, 0x7Eu, 0xBAu, 0x77u, 0xD6u, 0x26u, 0xE1u, 0x69u, 0x14u, 0x63u, 0x55u, 0x21u, 0x0Cu, 0x7Du,
    };
    return tbl[x];
}

X64_INLINE uint8_t x64cr_xtime(uint8_t x) {
    return (uint8_t)((uint8_t)(x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
}

X64_INLINE void x64cr_mix_columns(const uint8_t in[16], uint8_t out[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t s0 = in[4 * c + 0], s1 = in[4 * c + 1], s2 = in[4 * c + 2], s3 = in[4 * c + 3];
        uint8_t t = (uint8_t)(s0 ^ s1 ^ s2 ^ s3);
        out[4 * c + 0] = (uint8_t)(s0 ^ t ^ x64cr_xtime((uint8_t)(s0 ^ s1)));
        out[4 * c + 1] = (uint8_t)(s1 ^ t ^ x64cr_xtime((uint8_t)(s1 ^ s2)));
        out[4 * c + 2] = (uint8_t)(s2 ^ t ^ x64cr_xtime((uint8_t)(s2 ^ s3)));
        out[4 * c + 3] = (uint8_t)(s3 ^ t ^ x64cr_xtime((uint8_t)(s3 ^ s0)));
    }
}

X64_INLINE uint8_t x64cr_gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0u;
    for (int i = 0; i < 8; i++) {
        if (b & 1u) p ^= a;
        a = x64cr_xtime(a);
        b >>= 1;
    }
    return p;
}

X64_INLINE void x64cr_inv_mix_columns(const uint8_t in[16], uint8_t out[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t s0 = in[4 * c + 0], s1 = in[4 * c + 1], s2 = in[4 * c + 2], s3 = in[4 * c + 3];
        out[4 * c + 0] = (uint8_t)(x64cr_gmul(s0, 0x0Eu) ^ x64cr_gmul(s1, 0x0Bu) ^ x64cr_gmul(s2, 0x0Du) ^ x64cr_gmul(s3, 0x09u));
        out[4 * c + 1] = (uint8_t)(x64cr_gmul(s0, 0x09u) ^ x64cr_gmul(s1, 0x0Eu) ^ x64cr_gmul(s2, 0x0Bu) ^ x64cr_gmul(s3, 0x0Du));
        out[4 * c + 2] = (uint8_t)(x64cr_gmul(s0, 0x0Du) ^ x64cr_gmul(s1, 0x09u) ^ x64cr_gmul(s2, 0x0Eu) ^ x64cr_gmul(s3, 0x0Bu));
        out[4 * c + 3] = (uint8_t)(x64cr_gmul(s0, 0x0Bu) ^ x64cr_gmul(s1, 0x0Du) ^ x64cr_gmul(s2, 0x09u) ^ x64cr_gmul(s3, 0x0Eu));
    }
}

X64_INLINE void x64cr_shift_sub(const uint8_t in[16], uint8_t out[16]) {
    static const uint8_t perm[16] = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
    for (int i = 0; i < 16; i++) out[i] = x64cr_sbox_byte(in[perm[i]]);
}

X64_INLINE void x64cr_inv_shift_sub(const uint8_t in[16], uint8_t out[16]) {
    static const uint8_t perm[16] = {0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3};
    for (int i = 0; i < 16; i++) out[i] = x64cr_isbox_byte(in[perm[i]]);
}

X64_INLINE float32x4_t x64cr_aesenc128(float32x4_t state, float32x4_t rkey) {
    uint8_t s[16], k[16], t[16], m[16];
    x64cr_unpack128(state, s);
    x64cr_unpack128(rkey, k);
    x64cr_shift_sub(s, t);
    x64cr_mix_columns(t, m);
    for (int i = 0; i < 16; i++) m[i] ^= k[i];
    return x64cr_pack128(m);
}

X64_INLINE float32x4_t x64cr_aesenclast128(float32x4_t state, float32x4_t rkey) {
    uint8_t s[16], k[16], t[16];
    x64cr_unpack128(state, s);
    x64cr_unpack128(rkey, k);
    x64cr_shift_sub(s, t);
    for (int i = 0; i < 16; i++) t[i] ^= k[i];
    return x64cr_pack128(t);
}

X64_INLINE float32x4_t x64cr_aesdec128(float32x4_t state, float32x4_t rkey) {
    uint8_t s[16], k[16], t[16], m[16];
    x64cr_unpack128(state, s);
    x64cr_unpack128(rkey, k);
    x64cr_inv_shift_sub(s, t);
    x64cr_inv_mix_columns(t, m);
    for (int i = 0; i < 16; i++) m[i] ^= k[i];
    return x64cr_pack128(m);
}

X64_INLINE float32x4_t x64cr_aesdeclast128(float32x4_t state, float32x4_t rkey) {
    uint8_t s[16], k[16], t[16];
    x64cr_unpack128(state, s);
    x64cr_unpack128(rkey, k);
    x64cr_inv_shift_sub(s, t);
    for (int i = 0; i < 16; i++) t[i] ^= k[i];
    return x64cr_pack128(t);
}

X64_INLINE float32x4_t x64cr_aesimc128(float32x4_t src) {
    uint8_t s[16], m[16];
    x64cr_unpack128(src, s);
    x64cr_inv_mix_columns(s, m);
    return x64cr_pack128(m);
}

X64_INLINE float32x4_t x64cr_aeskeygenassist128(float32x4_t src, uint8_t rcon) {
    uint8_t s[16], d[16];
    x64cr_unpack128(src, s);
    uint8_t sx1[4] = {x64cr_sbox_byte(s[4]),  x64cr_sbox_byte(s[5]),  x64cr_sbox_byte(s[6]),  x64cr_sbox_byte(s[7])};
    uint8_t sx3[4] = {x64cr_sbox_byte(s[12]), x64cr_sbox_byte(s[13]), x64cr_sbox_byte(s[14]), x64cr_sbox_byte(s[15])};
    d[0] = sx1[0]; d[1] = sx1[1]; d[2] = sx1[2]; d[3] = sx1[3];
    d[4] = (uint8_t)(sx1[1] ^ rcon); d[5] = sx1[2]; d[6] = sx1[3]; d[7] = sx1[0];
    d[8] = sx3[0]; d[9] = sx3[1]; d[10] = sx3[2]; d[11] = sx3[3];
    d[12] = (uint8_t)(sx3[1] ^ rcon); d[13] = sx3[2]; d[14] = sx3[3]; d[15] = sx3[0];
    return x64cr_pack128(d);
}

X64_INLINE float32x4_t x64cr_pclmulqdq128(float32x4_t src1, float32x4_t src2, uint8_t imm8) {
    uint64x2_t u1 = vreinterpretq_u64_f32(src1);
    uint64x2_t u2 = vreinterpretq_u64_f32(src2);
    uint64_t a = (imm8 & 0x01u) ? vgetq_lane_u64(u1, 1) : vgetq_lane_u64(u1, 0);
    uint64_t b = (imm8 & 0x10u) ? vgetq_lane_u64(u2, 1) : vgetq_lane_u64(u2, 0);
    uint64_t lo = 0ULL, hi = 0ULL;
    for (unsigned i = 0u; i < 64u; i++) {
        if ((b >> i) & 1ULL) {
            lo ^= (a << i);
            if (i > 0u) hi ^= (a >> (64u - i));
        }
    }
    return vreinterpretq_f32_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)));
}

X64_INLINE X64Ymm x64cr_aesenc256(X64Ymm state, X64Ymm rkey) {
    X64Ymm r = {x64cr_aesenc128(state.lo, rkey.lo), x64cr_aesenc128(state.hi, rkey.hi)};
    return r;
}
X64_INLINE X64Ymm x64cr_aesenclast256(X64Ymm state, X64Ymm rkey) {
    X64Ymm r = {x64cr_aesenclast128(state.lo, rkey.lo), x64cr_aesenclast128(state.hi, rkey.hi)};
    return r;
}
X64_INLINE X64Ymm x64cr_aesdec256(X64Ymm state, X64Ymm rkey) {
    X64Ymm r = {x64cr_aesdec128(state.lo, rkey.lo), x64cr_aesdec128(state.hi, rkey.hi)};
    return r;
}
X64_INLINE X64Ymm x64cr_aesdeclast256(X64Ymm state, X64Ymm rkey) {
    X64Ymm r = {x64cr_aesdeclast128(state.lo, rkey.lo), x64cr_aesdeclast128(state.hi, rkey.hi)};
    return r;
}
X64_INLINE X64Ymm x64cr_pclmulqdq256(X64Ymm src1, X64Ymm src2, uint8_t imm8) {
    X64Ymm r = {x64cr_pclmulqdq128(src1.lo, src2.lo, imm8), x64cr_pclmulqdq128(src1.hi, src2.hi, imm8)};
    return r;
}
"""


# ---------------------------------------------------------------- strict encoding validation

@dataclasses.dataclass(frozen=True)
class _Form:
    width: int                  # 16 or 32 for vector; 1 for cache hints
    is_vex: bool = False
    is_cache: bool = False
    align16: bool = False       # legacy SSE m128 requires 16-byte alignment
    mem: object = None          # memory operand, if any


class _Refused(Exception):
    def __init__(self, detail: str, code: str = "unsupported") -> None:
        self.code, self.detail = code, detail
        super().__init__(detail)


def _split(insn) -> Tuple[List[int], bytes]:
    raw = bytes(insn.bytes)
    n = 0
    while n < len(raw) and raw[n] in _LEGACY_PREFIXES:
        n += 1
    return raw[:n], raw[n:]


def _vec_reg_index(insn, op, width: int) -> int:
    if op.type != cs.X86_OP_REG:
        raise _Refused("expected xmm/ymm register operand")
    name = insn.reg_name(op.reg)
    prefix = "xmm" if width == 16 else "ymm"
    if not name.startswith(prefix):
        raise _Refused(f"unsupported register operand {name!r} (expected {prefix}0..15)")
    idx = int(name[3:])
    if not (0 <= idx <= 15) or op.size != width:
        raise _Refused(f"invalid vector register {name!r} size={op.size}")
    return idx


def _form(insn) -> _Form:
    m, ops = insn.mnemonic, list(insn.operands)
    R, M, I = cs.X86_OP_REG, cs.X86_OP_MEM, cs.X86_OP_IMM
    if m not in CRYPTO_MNEMONICS:
        raise _Refused("not an instruction of this layer")

    prefixes, rest = _split(insn)

    def need(ok: bool, detail: str) -> None:
        if not ok:
            raise _Refused(detail)

    need(bool(rest), "truncated instruction bytes")
    if 0x67 in prefixes:
        raise _Refused("32-bit address size")
    if set(prefixes) & {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65}:
        raise _Refused("segment override")
    if set(prefixes) & {0xF0, 0xF2, 0xF3}:
        raise _Refused("lock/rep prefix not allowed")
    need(rest[0] not in (0x62, 0x8F, 0xD5, 0xC5), f"unsupported encoding prefix 0x{rest[0]:02x}")

    if m in CACHE_MNEMONICS:
        want = b"" if m == "clflush" else b"\x66"
        need(prefixes == want, f"prefixes [{' '.join(f'{p:02x}' for p in prefixes)}] instead of [{' '.join(f'{p:02x}' for p in want)}]")
        idx = 0
        if (rest[0] & 0xF0) == 0x40:
            idx = 1
            need(idx < len(rest) and rest[idx] not in _LEGACY_PREFIXES, "prefix after REX")
        need(idx + 3 <= len(rest) and rest[idx] == 0x0F and rest[idx + 1] == 0xAE, "invalid cache hint opcode")
        modrm = rest[idx + 2]
        mod, reg = (modrm >> 6) & 3, (modrm >> 3) & 7
        want_reg = 6 if m == "clwb" else 7
        need(mod != 3, f"{m} requires a memory operand")
        need(reg == want_reg, f"unexpected ModRM /{reg} for {m}")
        need(len(ops) == 1 and ops[0].type == M, f"{m} requires one memory operand")
        why = ie._check_mem_syntax(insn, ops[0])
        if why:
            raise _Refused(why[1], why[0])
        return _Form(width=1, is_cache=True, mem=ops[0])

    vex_map, opcode, num_ops, has_imm, allow_256 = _AES_OPCODES[m]
    if m in SSE_AES_MNEMONICS or m in SSE_PCLMUL_MNEMONICS:
        need(rest[0] != 0xC4, "unexpected VEX encoding on legacy SSE instruction")
        need(prefixes == b"\x66", f"prefixes [{' '.join(f'{p:02x}' for p in prefixes)}] instead of [66]")
        idx = 0
        if (rest[0] & 0xF0) == 0x40:
            idx = 1
            need(idx < len(rest) and rest[idx] not in _LEGACY_PREFIXES, "prefix after REX")
        want_escape = 0x38 if vex_map == 2 else 0x3A
        need(idx + 4 <= len(rest) and rest[idx] == 0x0F and rest[idx + 1] == want_escape and rest[idx + 2] == opcode,
             f"invalid legacy SSE opcode for {m}")
        width, is_vex, align16 = 16, False, True
    else:
        need(not prefixes, "legacy prefixes not allowed before VEX")
        need(len(rest) >= 5 and rest[0] == 0xC4, "requires 3-byte VEX encoding (0xC4)")
        v1, v2, opb = rest[1], rest[2], rest[3]
        need((v1 & 0x1F) == vex_map, f"invalid VEX map {v1 & 0x1F} for {m}")
        need((v2 & 0x03) == 1, f"invalid VEX.pp {v2 & 0x03} for {m} (expected 66)")
        L = (v2 >> 2) & 1
        need(L == 0 or allow_256, f"VEX.256 not allowed for {m}")
        if num_ops == 2 or (m == "vaeskeygenassist"):
            need(((v2 >> 3) & 0x0F) == 0x0F, f"VEX.vvvv must be 1111b for {m}")
        need(opb == opcode, f"invalid VEX opcode 0x{opb:02x} for {m}")
        width, is_vex, align16 = (32 if L else 16), True, False

    need(len(ops) == num_ops, f"{m} requires {num_ops} operands, got {len(ops)}")
    _vec_reg_index(insn, ops[0], width)

    if num_ops == 2 or (has_imm and num_ops == 3):
        src_op = ops[1]
        if has_imm:
            need(ops[2].type == I, f"{m} requires imm8 operand")
    else:
        _vec_reg_index(insn, ops[1], width)
        src_op = ops[2]
        if has_imm:
            need(ops[3].type == I, f"{m} requires imm8 operand")

    mem_op = None
    if src_op.type == R:
        _vec_reg_index(insn, src_op, width)
    elif src_op.type == M:
        need(src_op.size == width, f"mismatched memory width {src_op.size}B vs {width}B")
        why = ie._check_mem_syntax(insn, src_op)
        if why:
            raise _Refused(why[1], why[0])
        mem_op = src_op
    else:
        raise _Refused("expected xmm/ymm register or memory operand")

    return _Form(width=width, is_vex=is_vex, is_cache=False, align16=align16, mem=mem_op)


# ---------------------------------------------------------------- translation

def _read_vec(insn, op, fn_name: str, width: int, align16: bool) -> str:
    if op.type == cs.X86_OP_REG:
        idx = _vec_reg_index(insn, op, width)
        return f"st->ymm[{idx}].lo" if width == 16 else f"st->ymm[{idx}]"
    addr = pilot._mem_addr_expr(insn, op, fn_name)
    if width == 16:
        return f"x64cr_load128_aligned(st, {addr})" if align16 else f"x64v_load_f32x4(st, {addr})"
    return f"x64v_load_f32x8(st, {addr})"


def _lift(insn, fn_name: str) -> List[str]:
    m, ops = insn.mnemonic, insn.operands
    try:
        form = _form(insn)
    except _Refused as exc:
        raise pilot.UnsupportedInstructionError(fn_name, insn.address, insn.bytes, m, insn.op_str, exc.detail) from exc

    if form.is_cache:
        return ["(void)0;"]

    base = m[1:] if m.startswith("v") else m
    bits = 128 if form.width == 16 else 256
    dst = _vec_reg_index(insn, ops[0], form.width)

    if base in ("aesimc", "aeskeygenassist"):
        src_expr = _read_vec(insn, ops[1], fn_name, 16, form.align16)
        if base == "aesimc":
            call = f"x64cr_aesimc128({src_expr})"
        else:
            imm = ops[2].imm & 0xFF
            call = f"x64cr_aeskeygenassist128({src_expr}, (uint8_t){imm}u)"
    elif base == "pclmulqdq":
        if form.is_vex:
            s1_expr = _read_vec(insn, ops[1], fn_name, form.width, False)
            s2_expr = _read_vec(insn, ops[2], fn_name, form.width, False)
            imm = ops[3].imm & 0xFF
        else:
            s1_expr = _read_vec(insn, ops[0], fn_name, 16, False)
            s2_expr = _read_vec(insn, ops[1], fn_name, 16, True)
            imm = ops[2].imm & 0xFF
        call = f"x64cr_pclmulqdq{bits}({s1_expr}, {s2_expr}, (uint8_t){imm}u)"
    else:
        if form.is_vex:
            s1_expr = _read_vec(insn, ops[1], fn_name, form.width, False)
            s2_expr = _read_vec(insn, ops[2], fn_name, form.width, False)
        else:
            s1_expr = _read_vec(insn, ops[0], fn_name, 16, False)
            s2_expr = _read_vec(insn, ops[1], fn_name, 16, True)
        call = f"x64cr_{base}{bits}({s1_expr}, {s2_expr})"

    if form.width == 16:
        if form.is_vex:
            return [
                f"{{ float32x4_t _cr_r = {call};",
                f"  st->ymm[{dst}].lo = _cr_r;",
                f"  st->ymm[{dst}].hi = vdupq_n_f32(0.0f); }}",
            ]
        return [
            f"{{ float32x4_t _cr_r = {call};",
            f"  st->ymm[{dst}].lo = _cr_r; }}",
        ]
    return [
        f"{{ X64Ymm _cr_r = {call};",
        f"  st->ymm[{dst}] = _cr_r; }}",
    ]


# ---------------------------------------------------------------- hooks

def _install():
    """Extend the private frame_stack stack. Only this module and callers using it as backend= see these changes."""
    parent = fs.Analyzer
    lift_below = pilot._lift_single_instruction
    flags_below = linked._flag_step
    writes_below = dp._Prover.gpr_writes
    compute_below = jump_tables._Prover._compute
    access_below = fs._Tracker.access

    if "x64cr_" in linked._RUNTIME_TAIL:
        raise RuntimeError("crypto-isa is already installed in this module instance")

    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | CRYPTO_MNEMONICS
    linked._READ_ONLY_OP0 = set(linked._READ_ONLY_OP0) | CACHE_MNEMONICS
    linked._RUNTIME_TAIL += "\n" + _RUNTIME

    def lift_one(insn, fn_name, *rest):
        if insn.mnemonic in CRYPTO_MNEMONICS:
            return _lift(insn, fn_name)
        return lift_below(insn, fn_name, *rest)

    def flag_step(insn, undef, kind):
        if insn.mnemonic in CRYPTO_MNEMONICS:
            return undef, kind  # ALL flags and pending fused compares preserved untouched
        return flags_below(insn, undef, kind)

    def gpr_writes(self, insn):
        if insn.mnemonic in CRYPTO_MNEMONICS:
            return set()
        return writes_below(self, insn)

    def compute(self, insn, rva, m, ops, cc, st):
        if m in CACHE_MNEMONICS:
            return None
        return compute_below(self, insn, rva, m, ops, cc, st)

    def tracker_access(self, insn, s):
        if insn.mnemonic in CACHE_MNEMONICS:
            return 0, []
        return access_below(self, insn, s)

    pilot._lift_single_instruction = lift_one
    linked._flag_step = flag_step
    dp._Prover.gpr_writes = gpr_writes
    jump_tables._Prover._compute = compute
    fs._Tracker.access = tracker_access

    class CryptoIsaAnalyzer(parent):
        def _check_operands(self, fn, rva: int, insn) -> None:
            if insn.mnemonic not in CRYPTO_MNEMONICS:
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

            if form.mem is None or not form.mem.mem.base or insn.reg_name(form.mem.mem.base) != "rip":
                return

            size = 1 if form.is_cache else form.mem.size
            target = rva + insn.size + form.mem.mem.disp
            why = self._data_problem(target, size)
            if why:
                return bad(*why)
            if form.align16 and (target % 16):
                return bad("misaligned_data", f"0x{target:x} is not 16-byte aligned")
            fn.data.add(target)

    class CryptoIsaProbeAnalyzer(CryptoIsaAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    cb.CombinedAnalyzer = ct.ad.Analyzer = CryptoIsaAnalyzer
    for layer in (ct, pr, dp, at, ve, av, ie, ix, fs):
        layer.Analyzer = CryptoIsaAnalyzer
    for layer in (dp, at, ve, av, ix, fs):
        layer.ProbeAnalyzer = CryptoIsaProbeAnalyzer
    return CryptoIsaAnalyzer, CryptoIsaProbeAnalyzer


Analyzer, ProbeAnalyzer = _install()


# ---------------------------------------------------------------- API

def _check_crypto_helpers(res: Result) -> None:
    called = set(re.findall(r"\b(x64cr_\w+)\(", res.c_source))
    defined = set(re.findall(r"X64_INLINE\s+[\w\s\*]+?\s+(x64cr_\w+)\s*\(", res.c_source))
    missing = called - defined
    if missing:
        raise RuntimeError(f"undefined crypto-isa helpers: {sorted(missing)}")


def _finish(res: Result) -> Result:
    _check_crypto_helpers(res)
    if _RUNTIME not in res.c_source:
        raise RuntimeError("the translated source lacks the crypto-isa helpers")
    ops: Dict[str, int] = res.manifest["opcode_counts"]
    counts = {m: ops[m] for m in sorted(CRYPTO_MNEMONICS) if m in ops}
    return Result(res.c_source, res.h_source, {
        **res.manifest,
        "translator": "crypto_isa",
        "api_version": API_VERSION,
        "frame_stack_api_version": fs.API_VERSION,
        "crypto_isa_instructions": sum(counts.values()),
        "crypto_isa_counts": counts,
        "crypto_isa_mnemonics_supported": sorted(CRYPTO_MNEMONICS),
    })


def check(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds."""
    return fs.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    return fs.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None,
               ranges: Sequence[Tuple[int, int]] = ()) -> List[Dict[str, object]]:
    return fs.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None) -> List[Dict[str, object]]:
    return fs.opportunities(source, ranges, strict=strict)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = ()) -> List[Issue]:
    return fs.check_conditional(source, rules, exports=exports, ranges=ranges)


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "cr_", header_name: str = "crypto_isa.h", optimize: bool = True) -> Result:
    return _finish(fs.translate(source, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize))


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "cr_",
                          header_name: str = "crypto_isa.h", optimize: bool = True) -> Result:
    return _finish(fs.translate_conditional(source, rules, exports=exports, ranges=ranges, prefix=prefix,
                                            header_name=header_name, optimize=optimize))


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "cr_", flags: Sequence[str] = (),
          optimize: bool = True) -> Result:
    """Translate and compile together with c_files, which include TRANSLATED_H."""
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize), c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]],
                      output: Union[str, pathlib.Path], *, exports: Optional[Sequence[str]] = None, prefix: str = "cr_",
                      flags: Sequence[str] = (), optimize: bool = True) -> Result:
    out = pathlib.Path(output)
    return _build(translate_conditional(source, rules, exports=exports, prefix=prefix, header_name=out.name + ".h",
                                        optimize=optimize), c_files, out, flags)
