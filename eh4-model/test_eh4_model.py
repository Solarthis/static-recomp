#!/usr/bin/env python3
"""Tests for static-recomp/eh4-model/.
Clearly distinguishes SYNTHETIC FH4 metadata validation from authentic MSVC compiler output
(no MSVC cl.exe is available on this macOS ARM64 host).

Usage:
  python3 test_eh4_model.py unit       # pure-Python codec + parser + negative tests (no compiler)
  python3 test_eh4_model.py exec       # builds synthetic FH4 PE DLL in temp dir, runs O2 + ASan/UBSan + traps
"""
from __future__ import annotations

import dataclasses
import pathlib
import re
import signal
import struct
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional

sys.dont_write_bytecode = True

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import eh4_model as e4  # noqa: E402

SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
passed = failed = 0


def expect(name: str, ok: bool, info: object = "") -> bool:
    global passed, failed
    passed += bool(ok)
    failed += not bool(ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}", flush=True)
    return bool(ok)


def run(*cmd, check: bool = True):
    return subprocess.run(list(map(str, cmd)), check=check, capture_output=True, text=True)


# ---------------------------------------------------------------- synthetic FH4 encoder helper

def _build_uwmap4(entries) -> bytes:
    """entries: list of (to_state, kind, action_rva, obj_off).
    to_state == -1 -> nextOffset 0; else 0 <= to_state < idx."""
    out = bytearray(e4.encode_unsigned(len(entries)))
    offsets: Dict[int, int] = {}
    for idx, (to_state, kind, action_rva, obj_off) in enumerate(entries):
        entry_start = len(out)
        offsets[idx] = entry_start
        next_off = 0 if to_state == -1 else (entry_start - offsets[to_state])
        assert next_off >= 0
        out += e4.encode_unsigned((next_off << 2) | (kind & 3))
        if kind == e4.UW4_NO_UW:
            pass
        elif kind in (e4.UW4_DTOR_WITH_OBJ, e4.UW4_DTOR_WITH_PTR_TO_OBJ):
            out += struct.pack("<i", action_rva)
            out += e4.encode_unsigned(obj_off)
        elif kind == e4.UW4_RVA:
            out += struct.pack("<i", action_rva)
    return bytes(out)


def _build_ipmap4(func_start: int, entries) -> bytes:
    """entries: list of (ip_rva, state) strictly ascending."""
    out = bytearray(e4.encode_unsigned(len(entries)))
    prev_ip = func_start
    for ip_rva, state in entries:
        out += e4.encode_unsigned(ip_rva - prev_ip)
        out += e4.encode_unsigned(state + 1)
        prev_ip = ip_rva
    return bytes(out)


def _build_fi4(header: int, uw_rva: Optional[int], ip_rva: int, bbt: Optional[int] = None) -> bytes:
    out = bytearray([header])
    if header & e4.FH4_BBT:
        out += e4.encode_unsigned(0 if bbt is None else bbt)
    if header & e4.FH4_UNWIND_MAP:
        out += struct.pack("<i", uw_rva or 0)
    if header & e4.FH4_TRY_BLOCK_MAP:
        out += struct.pack("<i", 0)
    out += struct.pack("<i", ip_rva)
    return bytes(out)


# ---------------------------------------------------------------- pure-Python unit tests

@dataclasses.dataclass
class _Sect:
    name: str
    start: int
    end: int
    is_immutable: bool
    is_code: bool


@dataclasses.dataclass
class _RF:
    begin: int
    end: int


class _FakeImg:
    def __init__(self, sections, mem: bytes, mem_base: int, relocs=()):
        self._sections = sections
        self._mem = mem
        self._base = mem_base
        self._relocs = list(relocs)

    def section_at(self, rva: int):
        return next((s for s in self._sections if s.start <= rva < s.end), None)

    def immutable_regions(self, sect):
        return [(sect.start, sect.end)] if sect.is_immutable else []

    def has_base_reloc(self, a: int, b: int) -> bool:
        return any(a <= r < b for r in self._relocs)

    def runtime_function(self, rva: int):
        if rva in (0x1100, 0x1120, 0x1140):
            return _RF(rva, rva + 0x10)
        return None


class _FakeUnwind:
    def __init__(self, img: _FakeImg):
        self._img = img

    def _bytes(self, rva: int, n: int) -> bytes:
        off = rva - self._img._base
        if off < 0 or off + n > len(self._img._mem):
            raise e4.BadUnwind("out of bounds")
        return self._img._mem[off:off + n]


def _check_parse(mem_base: int, uw_bytes: bytes, ip_bytes: bytes, fi_header: int, *,
                 bbt: Optional[int] = None, is_imm: bool = True, relocs=(),
                 depth: int = 0x60, expect_exc=None, label: str = "",
                 allow_noexcept: bool = False, ip_zero: bool = False) -> Optional[e4.Eh4Function]:
    uw_rva = mem_base
    ip_rva = 0 if ip_zero else (mem_base + 64)
    fi_rva = mem_base + 128
    fi_bytes = _build_fi4(fi_header, uw_rva, ip_rva, bbt=bbt)
    buf = bytearray(256)
    buf[0:len(uw_bytes)] = uw_bytes
    if not ip_zero:
        buf[64:64 + len(ip_bytes)] = ip_bytes
    buf[128:128 + len(fi_bytes)] = fi_bytes
    secs = [
        _Sect(".text", 0x1000, 0x1800, False, True),
        _Sect(".rdata" if is_imm else ".data", mem_base, mem_base + 256, is_imm, False),
    ]
    img = _FakeImg(secs, bytes(buf), mem_base, relocs=relocs)
    unw = _FakeUnwind(img)
    rf = _RF(0x1000, 0x1080)

    def chk_fn(rva, _owner):
        if img.runtime_function(rva) is None:
            raise e4.BadUnwind(f"invalid funclet 0x{rva:x}")

    try:
        res = e4.parse_fh4_function(
            img, unw, rf, depth, None, fi_rva, chk_fn, allow_noexcept=allow_noexcept
        )
        if expect_exc is not None:
            expect(label, False, f"expected {expect_exc.__name__}, got {res}")
            return None
        expect(label, True)
        return res
    except Exception as exc:
        if expect_exc is not None and isinstance(exc, expect_exc):
            expect(label, True)
            return None
        expect(label, False, f"unexpected {type(exc).__name__}: {exc}")
        return None


def part_unit() -> None:
    # 1. ReadUnsigned / encode_unsigned round-trip across ALL 5 byte-width tiers
    for val, want_len in (
        (0, 1), (1, 1), (127, 1),
        (128, 2), (16383, 2),
        (16384, 3), (2097151, 3),
        (2097152, 4), (268435455, 4),
        (268435456, 5), (0xFFFFFFFF, 5),
    ):
        enc = e4.encode_unsigned(val)
        dec, nxt = e4.read_unsigned(enc, 0, len(enc))
        expect(f"varint_{val}", len(enc) == want_len and dec == val and nxt == want_len, (enc, dec, nxt))
        # Truncated input MUST raise BadUnwind
        try:
            e4.read_unsigned(enc[:-1], 0, len(enc) - 1)
            expect(f"varint_trunc_{val}", False, "did not reject truncated varint")
        except e4.BadUnwind:
            expect(f"varint_trunc_{val}", True)

    # 2. Positive synthetic FH4 metadata covering all 4 UnwindMapEntry4 types
    hdr_ok = e4.FH4_UNWIND_MAP | e4.FH4_EHS
    uw_ok = _build_uwmap4([
        (-1, e4.UW4_NO_UW, 0, None),
        (0,  e4.UW4_DTOR_WITH_OBJ, 0x1100, 0x20),
        (1,  e4.UW4_DTOR_WITH_PTR_TO_OBJ, 0x1120, 0x30),
        (2,  e4.UW4_RVA, 0x1140, None),
    ])
    ip_ok = _build_ipmap4(0x1000, [(0x1000, -1), (0x1010, 0), (0x1020, 1), (0x1030, 2), (0x1040, 3)])
    fn = _check_parse(0x2000, uw_ok, ip_ok, hdr_ok, label="parse_all_4_types_ok")
    if fn is not None:
        expect("state_at_1035", fn.state_at(0x1035) == 2)
        expect("state_at_1045", fn.state_at(0x1045) == 3)
        expect("cleanups_order", [u.action for _, u in fn.cleanups4(3)] == [0x1140, 0x1120, 0x1100])
        expect("funclets_set", fn.funclets == [0x1100, 0x1120, 0x1140])

    # 3. Negative header / flag refusals
    for name, bad_hdr, bbt in (
        ("refuse_is_catch",      hdr_ok | e4.FH4_IS_CATCH, None),
        ("refuse_is_separated",  hdr_ok | e4.FH4_IS_SEPARATED, None),
        ("refuse_try_block_map", hdr_ok | e4.FH4_TRY_BLOCK_MAP, None),
        ("refuse_no_except",     hdr_ok | e4.FH4_NO_EXCEPT, None),
        ("refuse_reserved",      hdr_ok | e4.FH4_RESERVED, None),
        ("refuse_no_ehs",        e4.FH4_UNWIND_MAP, None),
        ("refuse_no_unwind_map", e4.FH4_EHS, None),
        ("refuse_bbt_nonzero",   hdr_ok | e4.FH4_BBT, 1),
    ):
        _check_parse(0x2000, uw_ok, ip_ok, bad_hdr, bbt=bbt, expect_exc=e4.Unsupported, label=name)

    # BBT flag with value 0 is accepted
    _check_parse(0x2000, uw_ok, ip_ok, hdr_ok | e4.FH4_BBT, bbt=0, label="accept_bbt_zero")

    # 4. Negative section / reloc / walkback / offset / IP-map refusals
    _check_parse(0x2000, uw_ok, ip_ok, hdr_ok, is_imm=False, expect_exc=e4.BadUnwind, label="refuse_writable")
    _check_parse(0x2000, uw_ok, ip_ok, hdr_ok, relocs=[0x2000], expect_exc=e4.BadUnwind, label="refuse_reloc_uw")
    _check_parse(0x2000, uw_ok, ip_ok, hdr_ok, relocs=[0x2080], expect_exc=e4.BadUnwind, label="refuse_reloc_fi")

    # Bad nextOffset (points into middle of entry, not entry boundary)
    bad_uw_off = e4.encode_unsigned(1) + e4.encode_unsigned((1 << 2) | e4.UW4_NO_UW)
    _check_parse(0x2000, bad_uw_off, ip_ok, hdr_ok, expect_exc=e4.BadUnwind, label="refuse_bad_next_offset")

    # Out-of-frame DtorWithObj / DtorWithPtrToObj offsets
    uw_oob_obj = _build_uwmap4([(-1, e4.UW4_DTOR_WITH_OBJ, 0x1100, 0x60)])
    _check_parse(0x2000, uw_oob_obj, ip_ok, hdr_ok, depth=0x60, expect_exc=e4.BadUnwind, label="refuse_dtor_obj_oob")
    uw_oob_ptr = _build_uwmap4([(-1, e4.UW4_DTOR_WITH_PTR_TO_OBJ, 0x1120, 0x5A)])
    _check_parse(0x2000, uw_oob_ptr, ip_ok, hdr_ok, depth=0x60, expect_exc=e4.BadUnwind, label="refuse_dtor_ptr_oob")

    # Unknown funclet target
    uw_bad_fn = _build_uwmap4([(-1, e4.UW4_RVA, 0x1500, None)])
    _check_parse(0x2000, uw_bad_fn, ip_ok, hdr_ok, expect_exc=e4.BadUnwind, label="refuse_bad_funclet")

    # Non-ascending IP map & out-of-range state
    bad_ip_order = _build_ipmap4(0x1000, [(0x1010, 0), (0x1010, 1)])
    _check_parse(0x2000, uw_ok, bad_ip_order, hdr_ok, expect_exc=e4.BadUnwind, label="refuse_ip_not_ascending")
    bad_ip_state = _build_ipmap4(0x1000, [(0x1010, 99)])
    _check_parse(0x2000, uw_ok, bad_ip_state, hdr_ok, expect_exc=e4.BadUnwind, label="refuse_ip_bad_state")
    bad_ip_oob = _build_ipmap4(0x1000, [(0x1200, 0)])
    _check_parse(0x2000, uw_ok, bad_ip_oob, hdr_ok, expect_exc=e4.BadUnwind, label="refuse_ip_outside_fn")

    # Defaults check: eh4_model=True without eh_model=True, and eh4_noexcept=True without eh4_model=True
    try:
        e4.Program(b"not-a-pe", eh_model=False, eh4_model=True)
        expect("refuse_eh4_without_eh", False, "unexpectedly allowed eh4_model without eh_model")
    except ValueError:
        expect("refuse_eh4_without_eh", True)
    try:
        e4.Program(b"not-a-pe", eh_model=True, eh4_model=False, eh4_noexcept=True)
        expect("refuse_noexcept_without_eh4", False, "unexpectedly allowed eh4_noexcept without eh4_model")
    except ValueError:
        expect("refuse_noexcept_without_eh4", True)

    # Simple FH4 noexcept without unwind map (opt-in only)
    hdr_ne = e4.FH4_EHS | e4.FH4_NO_EXCEPT
    ip_ne_ok = _build_ipmap4(0x1000, [(0x1000, -1), (0x1020, -1)])
    ip_ne_bad = _build_ipmap4(0x1000, [(0x1000, 0)])
    # Default allow_noexcept=False STILL refuses!
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne, allow_noexcept=False, expect_exc=e4.Unsupported, label="ne_default_refused")
    # Opt-in allow_noexcept=True accepts empty (ip_rva=0) and all-(-1) IP maps
    fn_ne0 = _check_parse(0x2000, b"", b"", hdr_ne, allow_noexcept=True, ip_zero=True, label="ne_ip_zero_ok")
    expect("ne_ip_zero_flag", fn_ne0 is not None and fn_ne0.is_noexcept is True and fn_ne0.unwind4 == ())
    fn_ne1 = _check_parse(0x2000, b"", ip_ne_ok, hdr_ne, allow_noexcept=True, label="ne_ip_minus1_ok")
    expect("ne_ip_minus1_flag", fn_ne1 is not None and fn_ne1.is_noexcept is True and len(fn_ne1.ips) == 2)
    # Reject invalid/unmodeled noexcept combinations even when allow_noexcept=True
    _check_parse(0x2000, uw_ok, ip_ne_ok, hdr_ne | e4.FH4_UNWIND_MAP, allow_noexcept=True, expect_exc=e4.Unsupported, label="ne_refuse_with_uwmap")
    _check_parse(0x2000, b"", ip_ne_bad, hdr_ne, allow_noexcept=True, expect_exc=e4.BadUnwind, label="ne_refuse_nonempty_state")
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne | e4.FH4_TRY_BLOCK_MAP, allow_noexcept=True, expect_exc=e4.Unsupported, label="ne_refuse_with_trymap")
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne | e4.FH4_IS_CATCH, allow_noexcept=True, expect_exc=e4.Unsupported, label="ne_refuse_catch")
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne | e4.FH4_IS_SEPARATED, allow_noexcept=True, expect_exc=e4.Unsupported, label="ne_refuse_separated")
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne | e4.FH4_RESERVED, allow_noexcept=True, expect_exc=e4.Unsupported, label="ne_refuse_reserved")
    _check_parse(0x2000, b"", ip_ne_ok, e4.FH4_NO_EXCEPT, allow_noexcept=True, expect_exc=e4.Unsupported, label="ne_refuse_no_ehs")
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne | e4.FH4_BBT, bbt=1, allow_noexcept=True, expect_exc=e4.Unsupported, label="ne_refuse_bbt_nonzero")
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne, relocs=[0x2040], allow_noexcept=True, expect_exc=e4.BadUnwind, label="ne_refuse_reloc_ipmap")
    _check_parse(0x2000, b"", ip_ne_ok, hdr_ne, is_imm=False, allow_noexcept=True, expect_exc=e4.BadUnwind, label="ne_refuse_writable")

    print("  unit: verified 5-tier varints, all 4 UWMap4 types, simple noexcept, 30+ refusals, and default guards")


# ---------------------------------------------------------------- synthetic Win64 PE build & ARM64 exec

def _patch_synthetic_fh4_dll(dll_path: pathlib.Path) -> None:
    """Populate synth_fh4_pool in immutable .rdata with exact FH4 bytes and patch .xdata handlerdata RVAs."""
    img = e4.PEImage(dll_path)
    raw = bytearray(dll_path.read_bytes())

    def rva_to_off(rva: int) -> int:
        s = img.section_at(rva)
        return s.raw_off + (rva - s.rva)

    # Also read non-code DATA export RVAs directly from PE export directory (PEImage.exports filters to code)
    all_exports = dict(img.exports)
    exp_rva, exp_sz = img.dirs[0]
    if exp_rva and exp_sz:
        _, _, _, _, _, _, n_funcs, n_names, rva_funcs, rva_names, rva_ords = struct.unpack("<11I", img.read(exp_rva, 40)[:40]) if False else struct.unpack("<IIHHIIIIIII", img.read(exp_rva, 40))
        funcs = struct.unpack(f"<{n_funcs}I", img.read(rva_funcs, 4 * n_funcs))
        names = struct.unpack(f"<{n_names}I", img.read(rva_names, 4 * n_names))
        ords = struct.unpack(f"<{n_names}H", img.read(rva_ords, 2 * n_names))
        for nm_rva, ord_idx in zip(names, ords):
            all_exports[img._cstr(nm_rva)] = funcs[ord_idx]

    def sym_rva(name: str) -> int:
        return all_exports[name]

    pool_rva = sym_rva("synth_fh4_pool")
    cur_rva = pool_rva

    def put(data: bytes) -> int:
        nonlocal cur_rva
        at = cur_rva
        off = rva_to_off(at)
        raw[off:off + len(data)] = data
        cur_rva += len(data)
        return at

    hdr = e4.FH4_UNWIND_MAP | e4.FH4_EHS

    # 1. fh4_demo: state 0 (NoUW) -> 1 (DtorWithObj 0x20) -> 2 (DtorWithPtrToObj 0x30) -> 3 (RVA cleanup_rva_c)
    demo_rva = sym_rva("fh4_demo")
    demo_after = sym_rva("fh4_demo_after_call")
    uw_demo = put(_build_uwmap4([
        (-1, e4.UW4_NO_UW, 0, None),
        (0,  e4.UW4_DTOR_WITH_OBJ, sym_rva("dtor_obj_a"), 0x20),
        (1,  e4.UW4_DTOR_WITH_PTR_TO_OBJ, sym_rva("dtor_ptr_b"), 0x30),
        (2,  e4.UW4_RVA, sym_rva("cleanup_rva_c"), None),
    ]))
    ip_demo = put(_build_ipmap4(demo_rva, [(sym_rva("fh4_demo_state0_ip"), 0), (demo_after, 3)]))
    fi_demo = put(_build_fi4(hdr, uw_demo, ip_demo))

    # 2. fh4_null_ptr_dtor: state 0 (DtorWithPtrToObj 0x20 -> NULL)
    null_rva = sym_rva("fh4_null_ptr_dtor")
    uw_null = put(_build_uwmap4([(-1, e4.UW4_DTOR_WITH_PTR_TO_OBJ, sym_rva("dtor_ptr_b"), 0x20)]))
    ip_null = put(_build_ipmap4(null_rva, [(sym_rva("fh4_null_ip"), 0), (sym_rva("fh4_null_after_call"), 0)]))
    fi_null = put(_build_fi4(hdr, uw_null, ip_null))

    # 3. fh4_throw_in_cleanup: state 0 (RVA cleanup_throws)
    tinc_rva = sym_rva("fh4_throw_in_cleanup")
    uw_tinc = put(_build_uwmap4([(-1, e4.UW4_RVA, sym_rva("cleanup_throws"), None)]))
    ip_tinc = put(_build_ipmap4(tinc_rva, [(sym_rva("fh4_tinc_ip"), 0), (sym_rva("fh4_tinc_after_call"), 0)]))
    fi_tinc = put(_build_fi4(hdr, uw_tinc, ip_tinc))

    # 4. fh4_noexcept_callee: simple noexcept WITHOUT unwind map (NoExcept=1, UnwindMap=0, EHs=1)
    ne_rva = sym_rva("fh4_noexcept_callee")
    ip_ne = put(_build_ipmap4(ne_rva, [(sym_rva("fh4_ne_ip"), -1)]))
    fi_ne = put(_build_fi4(e4.FH4_EHS | e4.FH4_NO_EXCEPT, None, ip_ne))

    # 5. fh4_outer_calls_noexcept: outer FH4 cleanup (RVA cleanup_rva_c) calling noexcept callee
    outer_rva = sym_rva("fh4_outer_calls_noexcept")
    uw_outer = put(_build_uwmap4([(-1, e4.UW4_RVA, sym_rva("cleanup_rva_c"), None)]))
    ip_outer = put(_build_ipmap4(outer_rva, [(sym_rva("fh4_outer_ip"), 0), (sym_rva("fh4_outer_after_call"), 0)]))
    fi_outer = put(_build_fi4(hdr, uw_outer, ip_outer))

    assert cur_rva - pool_rva <= 384, f"pool overflow: {cur_rva - pool_rva}"

    # Patch each function's .xdata handlerdata slot (right after handler RVA)
    for fn_name, fi_rva in (
        ("fh4_demo", fi_demo),
        ("fh4_null_ptr_dtor", fi_null),
        ("fh4_throw_in_cleanup", fi_tinc),
        ("fh4_noexcept_callee", fi_ne),
        ("fh4_outer_calls_noexcept", fi_outer),
    ):
        rf = img.runtime_function(sym_rva(fn_name))
        cnt = img.read(rf.unwind, 4)[2]
        data_rva = rf.unwind + 4 + 2 * ((cnt + 1) & ~1) + 4
        struct.pack_into("<i", raw, rva_to_off(data_rva), fi_rva)

    dll_path.write_bytes(raw)


def _build_synthetic_dll(tmp: pathlib.Path) -> pathlib.Path:
    obj = tmp / "fixture_eh4.o"
    dll = tmp / "fixture_eh4.dll"
    vcr1_def, vcr1_lib = tmp / "vcr1.def", tmp / "libvcr1.a"
    vcr0_def, vcr0_lib = tmp / "vcr0.def", tmp / "libvcr0.a"
    vcr1_def.write_text("LIBRARY vcruntime140_1.dll\nEXPORTS\n__CxxFrameHandler4\n")
    vcr0_def.write_text("LIBRARY vcruntime140.dll\nEXPORTS\n_CxxThrowException\n")
    run("x86_64-w64-mingw32-dlltool", "-d", vcr1_def, "-l", vcr1_lib)
    run("x86_64-w64-mingw32-dlltool", "-d", vcr0_def, "-l", vcr0_lib)
    exp_def = tmp / "exports.def"
    exp_def.write_text("\n".join([
        "EXPORTS",
        "fh4_demo", "fh4_null_ptr_dtor", "fh4_throw_in_cleanup",
        "fh4_noexcept_callee", "fh4_outer_calls_noexcept",
        "dtor_obj_a", "dtor_ptr_b", "cleanup_rva_c", "cleanup_throws",
        "do_throw_int", "record_event", "__fh4_handler_thunk", "__throw_thunk",
        "fh4_demo_state0_ip", "fh4_demo_state3_ip", "fh4_demo_after_call",
        "fh4_null_ip", "fh4_null_after_call",
        "fh4_tinc_ip", "fh4_tinc_after_call",
        "fh4_ne_ip", "fh4_outer_ip", "fh4_outer_after_call",
        "synth_fh4_pool DATA",
    ]) + "\n")
    run("x86_64-w64-mingw32-gcc", "-c", HERE / "fixture_eh4.S", "-o", obj)
    run("x86_64-w64-mingw32-gcc", "-shared", "-nostdlib",
        "-Wl,-e,0", exp_def, obj, vcr1_lib, vcr0_lib, "-o", dll)
    _patch_synthetic_fh4_dll(dll)
    return dll


def _exec_suite(tmp: pathlib.Path, dll: pathlib.Path, tag: str, extra_flags=()) -> None:
    entries = ["fh4_demo", "fh4_null_ptr_dtor", "fh4_throw_in_cleanup",
               "fh4_noexcept_callee", "fh4_outer_calls_noexcept"]
    prog = e4.Program(dll, eh_model=True, eh4_model=True, eh4_noexcept=True)
    plan = prog.plan(entries)
    if not expect(f"{tag}_plan_complete", plan.complete,
                  {hex(k): list(map(str, v)) for k, v in plan.refused.items()}):
        return
    objs = prog.compile_each(plan.units.values(), tmp / f"units_{tag}")
    exe = tmp / f"app_{tag}"
    m = prog.link(objs, exe, entries=entries, c_files=[HERE / "harness_eh4.c"], prefix="", flags=list(extra_flags))
    expect(f"{tag}_manifest_fh4_present", "eh4_model" in m and m["eh4_model"]["authentic_msvc_tested"] is False)
    expect(f"{tag}_manifest_fh4_count", len(m["eh4_model"]["fh4_functions"]) == 4, m["eh4_model"])
    expect(f"{tag}_manifest_fh4_noexcept_count", len(m["eh4_model"]["fh4_noexcept_functions"]) == 1, m["eh4_model"])
    p = run(exe, dll, check=False)
    mm = re.search(r"RESULT: (\d+) passed, (\d+) failed", p.stdout)
    expect(f"{tag}_harness_ok", p.returncode == 0 and mm is not None and int(mm.group(2)) == 0,
           p.stdout + p.stderr)
    if mm:
        print(f"  {tag} (synthetic FH4 + noexcept): {mm.group(1)} passed, {mm.group(2)} failed")
    for mode, want_substr in (
        ("trap_unhandled", "unhandled"),
        ("trap_null_ptr", "null"),
        ("trap_throw_in_cleanup", "terminate"),
        ("trap_noexcept_direct", "noexcept"),
        ("trap_noexcept_nested", "noexcept"),
        ("trap_noexcept_leaf_try", "noexcept"),
    ):
        tp = run(exe, dll, mode, check=False)
        out = (tp.stdout + tp.stderr).lower()
        expect(f"{tag}_{mode}", tp.returncode != 0 and want_substr in out,
               f"rc={tp.returncode} out={out!r}")


def part_exec() -> None:
    with tempfile.TemporaryDirectory(prefix="eh4_model_test_") as td:
        tmp = pathlib.Path(td)
        dll = _build_synthetic_dll(tmp)

        # Native C++17 reference comparison for noexcept termination behavior
        ref_exe = tmp / "ref_noexcept"
        run("clang++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", HERE / "ref_noexcept.cpp", "-o", ref_exe)
        expect("ref_native_normal_ok", run(ref_exe, "normal", check=False).returncode == 0)
        for rmode in ("direct", "nested"):
            rp = run(ref_exe, rmode, check=False)
            expect(f"ref_native_{rmode}_terminates", rp.returncode == 86 and "native_terminate_called" in rp.stderr,
                   f"rc={rp.returncode} err={rp.stderr!r}")

        # Confirm default eh4_model=False STILL refuses __CxxFrameHandler4!
        rep_off = e4.report(dll, eh4_model=False)
        fh4_off = [f for f in rep_off["functions"] if f.get("handler", "").endswith("__CxxFrameHandler4")]
        expect("default_refuses_fh4", fh4_off and all(not f["supported"] for f in fh4_off), fh4_off)

        # Confirm eh4_model=True, eh4_noexcept=False (default!) accepts 4 cleanup-only FH4 fns and REFUSES noexcept!
        rep_no_ne = e4.report(dll, eh4_model=True, eh4_noexcept=False)
        fh4_no_ne = [f for f in rep_no_ne["functions"] if f.get("handler", "").endswith("__CxxFrameHandler4")]
        expect("default_refuses_noexcept",
               sum(bool(f["supported"]) for f in fh4_no_ne) == 4
               and sum(not f["supported"] and "noexcept" in f.get("reason", "").lower() for f in fh4_no_ne) == 1,
               fh4_no_ne)

        # Confirm eh4_model=True, eh4_noexcept=True accepts all 5 synthetic FH4 functions (4 cleanup + 1 noexcept)
        rep_on = e4.report(dll, eh4_model=True, eh4_noexcept=True)
        fh4_on = [f for f in rep_on["functions"] if f.get("handler", "").endswith("__CxxFrameHandler4")]
        expect("report_accepts_5_fh4_with_noexcept", len(fh4_on) == 5 and all(f["supported"] for f in fh4_on), fh4_on)

        # Confirm X64M_TAG isolates eh4_noexcept=False from eh4_noexcept=True
        p_a = e4.Program(dll, eh_model=True, eh4_model=True, eh4_noexcept=False)
        p_b = e4.Program(dll, eh_model=True, eh4_model=True, eh4_noexcept=True)
        expect("tag_differs_for_noexcept", p_a.tag != p_b.tag, (p_a.tag, p_b.tag))

        _exec_suite(tmp, dll, "o2", [])
        _exec_suite(tmp, dll, "san", SAN)
    print("  cleanup: owned temp dir removed automatically")


def main() -> int:
    def _on_signal(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    if len(sys.argv) != 2 or sys.argv[1] not in ("unit", "exec"):
        print(f"usage: {sys.argv[0]} {{unit|exec}}", file=sys.stderr)
        return 2
    if sys.argv[1] == "unit":
        part_unit()
    else:
        part_exec()
    print(f"[{sys.argv[1]}] {passed} passed, {failed} failed")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
