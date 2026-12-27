#!/usr/bin/env python3
"""Negative, fail-closed, semantic-edge, and API tests for static-recomp/vector/lift_vector.py."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import lift_vector as lv  # noqa: E402
import lift_x86_64 as pilot  # noqa: E402

PASSED = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


def expect_reject_raw(name: str, raw_hex: str, substr: str = "") -> None:
    raw = bytes.fromhex(raw_hex)
    try:
        lv.lift_bytes(raw, name)
        check(name, False, "expected UnsupportedInstructionError, got success")
    except pilot.UnsupportedInstructionError as exc:
        ok = (substr.lower() in str(exc).lower()) if substr else True
        check(name, ok, f"reason mismatch: {exc}")


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HERE / "lift_vector.py"), *args],
        text=True, capture_output=True, check=False,
    )


def main() -> int:
    print("=== 1. Negative raw instruction rejections (fail closed) ===")
    expect_reject_raw("reject_rsqrtps_sse", "0f52c1", "rsqrtps")
    expect_reject_raw("reject_vrsqrtps_avx", "c5f852c1", "vrsqrtps")
    expect_reject_raw("reject_rcpps_sse", "0f53c1", "rcpps")
    expect_reject_raw("reject_vrcpps_avx", "c5f853c1", "vrcpps")
    expect_reject_raw("reject_addpd_double", "660f58c1", "addpd")
    expect_reject_raw("reject_vaddpd_double", "c5f958c1", "vaddpd")
    expect_reject_raw("reject_evex_zmm", "62f17c4858c1")  # vaddps zmm0, zmm0, zmm1
    expect_reject_raw("reject_syscall", "0f05", "syscall")
    expect_reject_raw("reject_cpuid", "0fa2", "cpuid")
    expect_reject_raw("reject_x87_fadd", "d8c1", "fadd")
    expect_reject_raw("reject_lock_prefix", "f001c0", "prefix")
    expect_reject_raw("reject_fs_segment", "648b00", "fs")
    expect_reject_raw("reject_invalid_bytes", "0f0b")  # ud2
    expect_reject_raw("reject_truncated_bytes", "c5fc58")  # truncated vaddps
    expect_reject_raw("reject_indirect_jmp", "ffe0")  # jmp rax
    expect_reject_raw("reject_rip_rel_raw", "c5f8100500000000c3", "rip-relative")
    expect_reject_raw("reject_empty", "")

    print("=== 2. Bad Win64 COFF fixtures (must fail closed & emit no output) ===")
    bad_obj = HERE / "build" / "bad_fixtures.obj"
    if bad_obj.exists():
        reports = lv.probe_coff(bad_obj)
        check("bad_coff_all_rejected", all(not r.supported for r in reports), str([r.to_dict() for r in reports]))
        by_fn = {r.function: r for r in reports}
        check("bad_writable_data_rejected", not by_fn["bad_writable_data@@16"].supported)
        check("bad_rsqrt_rejected", not by_fn["bad_rsqrt@@16"].supported)
        check("bad_double_pd_rejected", not by_fn["bad_double_pd@@32"].supported)
        check("bad_external_call_rejected", not by_fn["bad_external_call@@16"].supported)
        with tempfile.TemporaryDirectory() as td:
            out_c = pathlib.Path(td) / "should_not_exist.c"
            proc = run_cli("--input", str(bad_obj), "--output", str(out_c))
            check("bad_coff_cli_exit_1", proc.returncode == 1, f"rc={proc.returncode}")
            check("bad_coff_no_output_file", not out_c.exists())
    else:
        check("bad_coff_exists", False, f"missing {bad_obj}")

    print("=== 3. Bad COFF container validation ===")
    try:
        lv.parse_coff_object(b"not a coff")
        check("reject_non_coff", False)
    except lv.CoffParseError:
        check("reject_non_coff", True)

    bad_machine = bytearray(20)
    bad_machine[0:2] = (0x014C).to_bytes(2, "little")  # x86 32-bit
    try:
        lv.parse_coff_object(bytes(bad_machine))
        check("reject_coff_wrong_machine", False)
    except lv.CoffParseError:
        check("reject_coff_wrong_machine", True)

    print("=== 4. CLI & JSON API checks ===")
    proc = run_cli("--list-supported", "--json")
    check("list_supported_exit_0", proc.returncode == 0)
    data = json.loads(proc.stdout)
    check("list_supported_has_vfmadd213ps", "vfmadd213ps" in data["supported_vector_mnemonics"])
    check("list_supported_has_vzeroupper", "vzeroupper" in data["supported_vector_mnemonics"])
    check("list_supported_excludes_rsqrtps", "rsqrtps" not in data["supported_vector_mnemonics"])

    print("=== 5. Direct raw-hex compile & run: vzeroupper + all 32 vcmpps predicates ===")
    with tempfile.TemporaryDirectory() as td:
        td_p = pathlib.Path(td)
        # vzeroupper; ret -> c5 f8 77 c3
        out_c = td_p / "vz.c"
        out_h = td_p / "vz.h"
        proc = run_cli("--raw-hex", "c5f877c3", "--name", "do_vzero", "--output", str(out_c), "--header", str(out_h))
        check("raw_hex_vzeroupper_lift", proc.returncode == 0, proc.stderr)

        # Build a sequence testing all 32 vcmpps predicates on ymm0, ymm1 -> write to [rcx + 32*p]
        seq = bytearray()
        for p in range(32):
            # vcmpps ymm2, ymm0, ymm1, p -> c5 fc c2 d1 <p>
            seq += bytes([0xC5, 0xFC, 0xC2, 0xD1, p])
            # vmovups [rcx + disp], ymm2 -> c5 fc 11 91 <disp32>
            seq += bytes([0xC5, 0xFC, 0x11, 0x91]) + (p * 32).to_bytes(4, "little", signed=True)
        seq += b"\xc3"  # ret

        cmp_c = td_p / "cmp32.c"
        cmp_h = td_p / "cmp32.h"
        proc = run_cli("--raw-hex", seq.hex(), "--name", "cmp32_all", "--output", str(cmp_c), "--header", str(cmp_h))
        check("raw_hex_cmp32_lift", proc.returncode == 0, proc.stderr)

        # Runtime trap test driver (also tests vzeroupper, cmp32 NaN/ord truth table, and OOB/RO write trap!)
        driver = td_p / "driver.c"
        driver.write_text(r'''
#include <arm_neon.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vz.h"
#include "cmp32.h"

static uint32_t f2u(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }

int main(int argc, char **argv) {
    int mode = (argc > 1) ? atoi(argv[1]) : 0;
    X64VecState st;

    if (mode == 0) {
        /* 1. vzeroupper preserves lo, zeroes hi across all 16 YMM regs */
        x64v_init(&st);
        for (int i = 0; i < 16; i++) {
            st.ymm[i].lo = vdupq_n_f32((float)(i + 1));
            st.ymm[i].hi = vdupq_n_f32((float)(i + 101));
        }
        v64l_do_vzero_call(&st);
        for (int i = 0; i < 16; i++) {
            float lo[4], hi[4];
            vst1q_f32(lo, st.ymm[i].lo);
            vst1q_f32(hi, st.ymm[i].hi);
            for (int j = 0; j < 4; j++) {
                if (lo[j] != (float)(i + 1) || hi[j] != 0.0f) return 10;
            }
        }
        /* 2. All 32 vcmpps predicates on (lt, eq, gt, nan, nan, -0, inf, -inf) */
        float a[8] = { 1.0f, 2.0f, 3.0f, NAN, 1.0f, -0.0f, INFINITY, -INFINITY };
        float b[8] = { 2.0f, 2.0f, 1.0f, 1.0f, NAN,  0.0f, INFINITY,  INFINITY };
        uint32_t out[32 * 8];
        x64v_init(&st);
        x64v_add_region(&st, 0x300000ULL, out, sizeof(out), 1);
        st.rcx = 0x300000ULL;
        st.ymm[0].lo = vld1q_f32(&a[0]); st.ymm[0].hi = vld1q_f32(&a[4]);
        st.ymm[1].lo = vld1q_f32(&b[0]); st.ymm[1].hi = vld1q_f32(&b[4]);
        v64l_cmp32_all_call(&st);
        for (int p = 0; p < 32; p++) {
            for (int i = 0; i < 8; i++) {
                int unord = isnan(a[i]) || isnan(b[i]);
                int exp = 0;
                switch (p & 15) {
                    case 0:  exp = !unord && (a[i] == b[i]); break;
                    case 1:  exp = !unord && (a[i] <  b[i]); break;
                    case 2:  exp = !unord && (a[i] <= b[i]); break;
                    case 3:  exp = unord; break;
                    case 4:  exp = unord  || (a[i] != b[i]); break;
                    case 5:  exp = unord  || !(a[i] <  b[i]); break;
                    case 6:  exp = unord  || !(a[i] <= b[i]); break;
                    case 7:  exp = !unord; break;
                    case 8:  exp = unord  || (a[i] == b[i]); break;
                    case 9:  exp = unord  || !(a[i] >= b[i]); break;
                    case 10: exp = unord  || !(a[i] >  b[i]); break;
                    case 11: exp = 0; break;
                    case 12: exp = !unord && (a[i] != b[i]); break;
                    case 13: exp = !unord && (a[i] >= b[i]); break;
                    case 14: exp = !unord && (a[i] >  b[i]); break;
                    case 15: exp = 1; break;
                }
                uint32_t exp_u = exp ? 0xFFFFFFFFU : 0U;
                if (out[p * 8 + i] != exp_u) {
                    fprintf(stderr, "cmp32 fail p=%d lane=%d got=0x%08x exp=0x%08x\n", p, i, out[p * 8 + i], exp_u);
                    return 20;
                }
            }
        }
        (void)f2u;
        return 0;
    } else if (mode == 1) {
        /* Unmapped read/write must trap (abort) */
        x64v_init(&st);
        st.rcx = 0x999999ULL; /* unmapped */
        v64l_cmp32_all_call(&st);
        return 0;
    } else if (mode == 2) {
        /* Write to read-only mapped region must trap (abort) */
        uint32_t ro[32 * 8] = {0};
        x64v_init(&st);
        x64v_add_region(&st, 0x300000ULL, ro, sizeof(ro), 0); /* writable=0 */
        st.rcx = 0x300000ULL;
        v64l_cmp32_all_call(&st);
        return 0;
    }
    return 99;
}
''', encoding="utf-8")

        bin_p = td_p / "driver"
        c_proc = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
             str(driver), str(out_c), str(cmp_c), "-lm", "-o", str(bin_p)],
            text=True, capture_output=True, check=False,
        )
        check("raw_hex_driver_compile", c_proc.returncode == 0, c_proc.stderr)
        if c_proc.returncode == 0:
            r0 = subprocess.run([str(bin_p), "0"], text=True, capture_output=True, check=False)
            check("vzeroupper_and_cmp32_runtime", r0.returncode == 0, f"rc={r0.returncode} err={r0.stderr}")
            r1 = subprocess.run([str(bin_p), "1"], text=True, capture_output=True, check=False)
            check("unmapped_write_traps", r1.returncode != 0 and "trap" in r1.stderr.lower(), r1.stderr)
            r2 = subprocess.run([str(bin_p), "2"], text=True, capture_output=True, check=False)
            check("readonly_region_write_traps", r2.returncode != 0 and "read-only" in r2.stderr.lower(), r2.stderr)

    print("=== 6. Conditional helpers (all 16 jcc/setcc/cmovcc + vucomiss + probe guard) ===")
    known = lv._known_runtime_helpers()
    required_helpers = {
        *(f"x64_cond_{cc}" for cc in (
            "o", "no", "b", "ae", "e", "ne", "be", "a",
            "s", "ns", "p", "np", "l", "ge", "le", "g",
        )),
        "x64_add", "x64_adc", "x64_sub", "x64_sbb",
        "x64_inc", "x64_dec", "x64_neg", "x64_logic",
        "x64_shl", "x64_shr", "x64_sar", "x64_rol", "x64_ror",
        "x64_imul", "x64_mul", "x64_imul1", "x64_div", "x64_idiv",
    }
    missing = sorted(required_helpers - known)
    check("all_shared_pilot_helpers_present", not missing, f"missing: {missing}")

    # Verify probe-time fail-closed guard catches a missing helper before C emission
    saved_cache = lv._KNOWN_RUNTIME_HELPERS
    try:
        lv._KNOWN_RUNTIME_HELPERS = known - {"x64_cond_ns"}
        # test eax, eax; setns al; ret -> 85 c0 0f 99 c0 c3
        rep = lv.probe_bytes(bytes.fromhex("85c00f99c0c3"), "probe_missing_ns")
        check("probe_catches_missing_helper", not rep.supported and any("x64_cond_ns" in e["message"] for e in rep.errors), str(rep.to_dict()))
    finally:
        lv._KNOWN_RUNTIME_HELPERS = saved_cache

    # Compile & differentially execute all 16 predicates across setcc, cmovcc (32b zero-ext), jcc, and vucomiss
    with tempfile.TemporaryDirectory() as td:
        td_p = pathlib.Path(td)
        # x86-64 encodings for all 16 canonical conditions (cc_idx = 0..15):
        #   setcc al   : 0F (90+cc) C0
        #   cmovcc r8d, r9d : 45 0F (40+cc) C1
        #   jcc +2     : (70+cc) 02 ; xor r10d, r10d (skip sets r10d=1)
        # For each cc_idx, call after `test edi, edi` (via edi=val, or direct flags) or `vucomiss xmm0, xmm1`.
        # Test sequences:
        # 1) cond_set16(int a, int b) -> sub/cmp a, b; setcc all 16 into byte[rcx+cc]; cmovcc eax=0xdeadbeef/0x11111111 into [rdx+4*cc]; jcc counter into [r8+4*cc]; ret
        # Keep it ultra-simple: per-cc sequence returning bitmask in eax for setcc, cmovcc, jcc, plus vucomiss.
        def build_cond_test_bytes(prefix_cmp: bytes) -> bytes:
            out = bytearray()
            out += prefix_cmp
            # For each cc in 0..15:
            #   setcc byte ptr [rcx + cc]   : 0F (90+cc) 41 <cc>
            #   mov eax, 0x100000000 (use r10=0x1122334455667788) -> copy r10 to r11, cmovcc r11d, r9d -> store qword [rdx+8*cc], r11
            #   xor r12d, r12d; jcc +6; jmp +6 ... simpler: mov r12d, 1; jcc +2; xor r12d, r12d; mov [r8+4*cc], r12d
            for cc in range(16):
                # setcc [rcx + cc]
                out += bytes([0x0F, 0x90 + cc, 0x41, cc])
                # mov r11, r10 (4D 89 D3); note preserve flags! mov does NOT touch flags.
                out += bytes([0x4D, 0x89, 0xD3])
                # cmovcc r11d, r9d (45 0F (40+cc) D9) -> 32-bit zero-extends upper 32 bits even if false!
                out += bytes([0x45, 0x0F, 0x40 + cc, 0xD9])
                # mov [rdx + 8*cc], r11 (4C 89 9A <disp32>)
                out += bytes([0x4C, 0x89, 0x9A]) + (cc * 8).to_bytes(4, "little")
                # mov r12d, 1 (41 BC 01 00 00 00) -> does NOT touch flags
                out += bytes([0x41, 0xBC, 0x01, 0x00, 0x00, 0x00])
                # jcc +6 (70+cc, 06) skipping mov r12d, 0 (41 BC 00 00 00 00) so RFLAGS stay intact
                out += bytes([0x70 + cc, 0x06, 0x41, 0xBC, 0x00, 0x00, 0x00, 0x00])
                # mov [r8 + 4*cc], r12d (45 89 A0 <disp32>)
                out += bytes([0x45, 0x89, 0xA0]) + (cc * 4).to_bytes(4, "little")
            out += b"\xc3"
            return bytes(out)

        # cmp edi, esi (39 F7)
        cmp_bytes = build_cond_test_bytes(bytes.fromhex("39f7"))
        # vucomiss xmm0, xmm1 (C5 F8 2E C1)
        uc_bytes = build_cond_test_bytes(bytes.fromhex("c5f82ec1"))
        # Mixed vector + signed conditional test (Win64 COFF compiled from original C):
        mix_c = td_p / "mix_cond.c"
        mix_c.write_text(r'''
#include <immintrin.h>
int __vectorcall vec_mix_cond(__m128 a, __m128 b, int bias) {
    __m128 diff = _mm_sub_ps(a, b);
    int mask = _mm_movemask_ps(diff);
    int score = (mask == 0) ? 100 : (mask - bias);
    if (score >= 0) {
        return score + 7;
    }
    return -score;
}
int __vectorcall vec_ucomiss_branch(float a, float b) {
    if (a == b) return 1;
    if (a < b) return 2;
    if (a > b) return 3;
    return 4; /* NaN / unordered */
}
''', encoding="utf-8")
        mix_obj = td_p / "mix_cond.obj"
        cc_win = subprocess.run(
            ["clang", "-target", "x86_64-pc-windows-msvc", "-march=haswell", "-O2",
             "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-ffreestanding",
             "-c", str(mix_c), "-o", str(mix_obj)],
            text=True, capture_output=True, check=False,
        )
        check("mix_cond_coff_compile", cc_win.returncode == 0, cc_win.stderr)

        c1, h1 = td_p / "icond.c", td_p / "icond.h"
        c2, h2 = td_p / "ucond.c", td_p / "ucond.h"
        c3, h3 = td_p / "mcond.c", td_p / "mcond.h"
        r_l1 = run_cli("--raw-hex", cmp_bytes.hex(), "--name", "icond16", "--output", str(c1), "--header", str(h1), "--prefix", "ic_")
        r_l2 = run_cli("--raw-hex", uc_bytes.hex(), "--name", "ucond16", "--output", str(c2), "--header", str(h2), "--prefix", "uc_")
        r_l3 = run_cli("--input", str(mix_obj), "--output", str(c3), "--header", str(h3), "--prefix", "mc_")
        check("icond16_lift", r_l1.returncode == 0, r_l1.stderr)
        check("ucond16_lift", r_l2.returncode == 0, r_l2.stderr)
        check("mix_cond_lift", r_l3.returncode == 0, r_l3.stderr)

        drv = td_p / "cond_drv.c"
        drv.write_text(r'''
#include <arm_neon.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "icond.h"
#include "ucond.h"
#include "mcond.h"

static int eval_cc(int cc, int cf, int pf, int zf, int sf, int of) {
    switch (cc) {
        case 0:  return of != 0;                 /* o */
        case 1:  return of == 0;                 /* no */
        case 2:  return cf != 0;                 /* b */
        case 3:  return cf == 0;                 /* ae */
        case 4:  return zf != 0;                 /* e */
        case 5:  return zf == 0;                 /* ne */
        case 6:  return (cf | zf) != 0;          /* be */
        case 7:  return (cf == 0) && (zf == 0);  /* a */
        case 8:  return sf != 0;                 /* s */
        case 9:  return sf == 0;                 /* ns */
        case 10: return pf != 0;                 /* p */
        case 11: return pf == 0;                 /* np */
        case 12: return sf != of;                /* l */
        case 13: return sf == of;                /* ge */
        case 14: return (zf != 0) || (sf != of); /* le */
        case 15: return (zf == 0) && (sf == of); /* g */
    }
    return 0;
}

static int verify_16(const char *tag, int cf, int pf, int zf, int sf, int of,
                     const uint8_t s[16], const uint64_t cm[16], const uint32_t jc[16]) {
    const uint64_t r10_lo = 0x55667788ULL;
    const uint64_t r9_lo  = 0xAABBCCDDULL;
    for (int cc = 0; cc < 16; cc++) {
        int exp = eval_cc(cc, cf, pf, zf, sf, of);
        uint64_t exp_cm = exp ? r9_lo : r10_lo; /* 32-bit cmovcc always zero-extends! */
        if (s[cc] != (uint8_t)exp || cm[cc] != exp_cm || jc[cc] != (uint32_t)exp) {
            fprintf(stderr, "%s mismatch cc=%d exp=%d set=%u cm=0x%llx jc=%u\n",
                    tag, cc, exp, s[cc], (unsigned long long)cm[cc], jc[cc]);
            return 1;
        }
    }
    return 0;
}

int main(void) {
    X64VecState st;
    uint8_t set_out[16];
    uint64_t cm_out[16];
    uint32_t jc_out[16];

    /* 1. Integer cmp edi, esi covering signed overflow, sign, parity, zero, carry */
    static const int32_t pairs[][2] = {
        {0, 0}, {5, 3}, {3, 5}, {-5, 3}, {3, -5},
        {INT32_MIN, 1}, {INT32_MAX, -1}, {1, INT32_MIN}, {-1, -1}, {2, 1},
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        int32_t a = pairs[i][0], b = pairs[i][1];
        uint32_t ua = (uint32_t)a, ub = (uint32_t)b, r = ua - ub;
        int cf = ua < ub;
        int sf = (int)((r >> 31) & 1U);
        int zf = (r == 0);
        int of = (int)((((ua ^ ub) & (ua ^ r)) >> 31) & 1U);
        uint8_t x = (uint8_t)(r & 0xFFU); x ^= x >> 4; x ^= x >> 2; x ^= x >> 1;
        int pf = (~x) & 1;

        x64v_init(&st);
        x64v_add_region(&st, 0x400000ULL, set_out, sizeof(set_out), 1);
        x64v_add_region(&st, 0x401000ULL, cm_out, sizeof(cm_out), 1);
        x64v_add_region(&st, 0x402000ULL, jc_out, sizeof(jc_out), 1);
        st.rdi = (uint64_t)ua; st.rsi = (uint64_t)ub;
        st.rcx = 0x400000ULL; st.rdx = 0x401000ULL; st.r8 = 0x402000ULL;
        st.r9  = 0x00000000AABBCCDDULL;
        st.r10 = 0x1122334455667788ULL;
        ic_icond16_call(&st);
        if (verify_16("icmp", cf, pf, zf, sf, of, set_out, cm_out, jc_out) != 0) return 1;
    }

    /* 2. Scalar float vucomiss xmm0, xmm1 across <, >, ==, -0/0, inf, NaN */
    static const float fpairs[][2] = {
        {1.0f, 2.0f}, {2.0f, 1.0f}, {2.0f, 2.0f}, {-0.0f, 0.0f},
        {NAN, 1.0f}, {1.0f, NAN}, {NAN, NAN}, {-INFINITY, INFINITY},
    };
    for (size_t i = 0; i < sizeof(fpairs) / sizeof(fpairs[0]); i++) {
        float a = fpairs[i][0], b = fpairs[i][1];
        int cf, pf, zf;
        if (isnan(a) || isnan(b)) { cf = 1; pf = 1; zf = 1; }
        else if (a > b)           { cf = 0; pf = 0; zf = 0; }
        else if (a < b)           { cf = 1; pf = 0; zf = 0; }
        else                      { cf = 0; pf = 0; zf = 1; }

        x64v_init(&st);
        x64v_add_region(&st, 0x400000ULL, set_out, sizeof(set_out), 1);
        x64v_add_region(&st, 0x401000ULL, cm_out, sizeof(cm_out), 1);
        x64v_add_region(&st, 0x402000ULL, jc_out, sizeof(jc_out), 1);
        st.ymm[0].lo = vsetq_lane_f32(a, vdupq_n_f32(0.0f), 0);
        st.ymm[1].lo = vsetq_lane_f32(b, vdupq_n_f32(0.0f), 0);
        st.rcx = 0x400000ULL; st.rdx = 0x401000ULL; st.r8 = 0x402000ULL;
        st.r9  = 0x00000000AABBCCDDULL;
        st.r10 = 0x1122334455667788ULL;
        uc_ucond16_call(&st);
        if (verify_16("vucomiss", cf, pf, zf, 0, 0, set_out, cm_out, jc_out) != 0) return 2;
    }

    /* 3. Mixed Win64 COFF vector + conditional functions */
    for (int mask_i = 0; mask_i < 16; mask_i++) {
        for (int bias = -5; bias <= 20; bias++) {
            float a[4], b[4] = {0.0f, 0.0f, 0.0f, 0.0f};
            for (int k = 0; k < 4; k++) a[k] = (mask_i & (1 << k)) ? -1.0f : 1.0f;
            int score = (mask_i == 0) ? 100 : (mask_i - bias);
            int exp = (score >= 0) ? (score + 7) : -score;
            x64v_init(&st);
            st.ymm[0].lo = vld1q_f32(a);
            st.ymm[1].lo = vld1q_f32(b);
            st.r8 = (uint64_t)(uint32_t)bias;
            mc_vec_mix_cond__40_call(&st);
            if ((int32_t)st.rax != exp) {
                fprintf(stderr, "vec_mix_cond fail mask=%d bias=%d got=%d exp=%d\n", mask_i, bias, (int32_t)st.rax, exp);
                return 3;
            }
        }
    }
    for (size_t i = 0; i < sizeof(fpairs) / sizeof(fpairs[0]); i++) {
        float a = fpairs[i][0], b = fpairs[i][1];
        int exp = (a == b) ? 1 : (a < b) ? 2 : (a > b) ? 3 : 4;
        x64v_init(&st);
        st.ymm[0].lo = vsetq_lane_f32(a, vdupq_n_f32(0.0f), 0);
        st.ymm[1].lo = vsetq_lane_f32(b, vdupq_n_f32(0.0f), 0);
        mc_vec_ucomiss_branch__16_call(&st);
        if ((int32_t)st.rax != exp) {
            fprintf(stderr, "vec_ucomiss_branch fail a=%g b=%g got=%d exp=%d\n", a, b, (int32_t)st.rax, exp);
            return 4;
        }
    }
    return 0;
}
''', encoding="utf-8")

        cbin = td_p / "cond_drv"
        cp = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-std=c11", "-ffp-contract=off",
             "-Wall", "-Wextra", "-Werror",
             str(drv), str(c1), str(c2), str(c3), "-lm", "-o", str(cbin)],
            text=True, capture_output=True, check=False,
        )
        check("cond_driver_compile", cp.returncode == 0, cp.stderr)
        if cp.returncode == 0:
            cr = subprocess.run([str(cbin)], text=True, capture_output=True, check=False)
            check("cond16_vucomiss_mix_runtime", cr.returncode == 0, f"rc={cr.returncode} err={cr.stderr}")

    print(f"\nNegative & edge tests: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
