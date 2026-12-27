#!/usr/bin/env python3
"""Opt-in bounded MSVC C++ FrameHandler4 (FH4) cleanup-only metadata support on ../eh-model/eh_model.py (v1.0).

Format reference: Microsoft vcruntime `ehdata4_export.h` (publicly mirrored definitions):
  - Handler: vcruntime140_1.dll!__CxxFrameHandler4
  - ReadUnsigned / ReadInt compressed integer tables (s_negLengthTab, s_shiftTab)
  - FuncInfoHeader bitfield (isCatch, isSeparated, BBT, UnwindMap, TryBlockMap, EHs, NoExcept, reserved)
  - FuncInfo4 optional fields (bbtFlags, dispUnwindMap, dispTryBlockMap, dispIPtoStateMap, dispFrame)
  - UWMap4 / UnwindMapEntry4 (types: NoUW=0, DtorWithObj=1, DtorWithPtrToObj=2, RVA=3; nextOffset >> 2 walkback)
  - IPtoStateMap4 / IPtoStateMapEntry4 (delta-encoded IP from funcStart, state encoded as ehState + 1)

Defaults are NEVER relaxed:
  - eh4_model defaults to False (identical behavior to eh_model.Program; FH4 handlers remain refused).
  - eh4_model=True requires eh_model=True (raises ValueError otherwise).
  - Refuses catch blocks (TryBlockMap=1, isCatch=1), separated maps (isSeparated=1), BBT!=0, EHs=0 (/EHa),
    NoExcept=1, reserved!=0, missing UnwindMap, writable or relocated metadata, invalid nextOffset walkbacks,
    out-of-frame object offsets, non-ascending IP maps, and non-standalone/flagged cleanup funclets.

Nothing outside static-recomp/eh4-model/ is modified.
"""

from __future__ import annotations

import bisect
import contextlib
import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import sys
from typing import Dict, List, NamedTuple, Optional, Tuple

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
API_VERSION = "1.0"
_EH_MODEL_VERSIONS = {"1.0"}

FH4_HANDLER = ("vcruntime140_1.dll", "__CxxFrameHandler4")

# FuncInfoHeader bit flags (Microsoft ehdata4_export.h, LSB -> MSB)
FH4_IS_CATCH = 0x01
FH4_IS_SEPARATED = 0x02
FH4_BBT = 0x04
FH4_UNWIND_MAP = 0x08
FH4_TRY_BLOCK_MAP = 0x10
FH4_EHS = 0x20
FH4_NO_EXCEPT = 0x40
FH4_RESERVED = 0x80

# UnwindMapEntry4::Type
UW4_NO_UW = 0
UW4_DTOR_WITH_OBJ = 1
UW4_DTOR_WITH_PTR_TO_OBJ = 2
UW4_RVA = 3

# ReadUnsigned decoding tables from Microsoft ehdata4_export.h (length = -s_negLengthTab[b0 & 0x0F])
_NEG_LEN = (-1, -2, -1, -3, -1, -2, -1, -4, -1, -2, -1, -3, -1, -2, -1, -5)
_SHIFT = (25, 18, 25, 11, 25, 18, 25, 4, 25, 18, 25, 11, 25, 18, 25, 0)

MAX_STATES = 4096
MAX_IPS = 65536


def _private_eh_model():
    """Load a private copy of eh_model.py, restoring sys.modules and sys.path."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_eh4_model_eh", ROOT / "eh-model" / "eh_model.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _EH_MODEL_VERSIONS:
        raise RuntimeError(f"eh-model API {mod.API_VERSION} has not been reviewed for eh4-model/")
    return mod


eh = _private_eh_model()
v3, md, ut = eh.v3, eh.md, eh.ut
PEImage, PEError, LinkError, LiftError, Issue = eh.PEImage, eh.PEError, eh.LinkError, eh.LiftError, eh.Issue
BadUnwind, Unsupported = eh.BadUnwind, eh.Unsupported
EH_ISSUE = eh.EH_ISSUE


# ---------------------------------------------------------------- FH4 varint codecs (ehdata4_export.h)

def read_unsigned(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    """Decode one FH4 compressed unsigned uint32 strictly within data[pos:end].
    Matches Microsoft ehdata4_export.h ReadUnsigned without underflow reads."""
    if pos < 0 or pos >= end or end > len(data):
        raise BadUnwind(f"FH4 ReadUnsigned out of bounds at offset {pos}")
    b0 = data[pos]
    length = -_NEG_LEN[b0 & 0x0F]
    if pos + length > end:
        raise BadUnwind(f"FH4 ReadUnsigned truncated: need {length} byte(s) at offset {pos}")
    if length == 1:
        val = b0 >> 1
    elif length == 2:
        val = int.from_bytes(data[pos:pos + 2], "little") >> 2
    elif length == 3:
        val = int.from_bytes(data[pos:pos + 3], "little") >> 3
    elif length == 4:
        val = int.from_bytes(data[pos:pos + 4], "little") >> 4
    else:  # length == 5
        val = int.from_bytes(data[pos + 1:pos + 5], "little")
    return val, pos + length


def read_int(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    """Decode one FH4 32-bit signed little-endian integer strictly within data[pos:end]."""
    if pos < 0 or pos + 4 > end or end > len(data):
        raise BadUnwind(f"FH4 ReadInt out of bounds at offset {pos}")
    (val,) = struct.unpack_from("<i", data, pos)
    return val, pos + 4


def encode_unsigned(value: int) -> bytes:
    """Inverse of read_unsigned() for tests and synthetic FH4 metadata generation."""
    if not (0 <= value <= 0xFFFFFFFF):
        raise ValueError(f"FH4 unsigned value out of range: {value}")
    if value <= 0x7F:
        return bytes([(value << 1) & 0xFF])
    if value <= 0x3FFF:
        return ((value << 2) | 0x01).to_bytes(2, "little")
    if value <= 0x1FFFFF:
        return ((value << 3) | 0x03).to_bytes(3, "little")
    if value <= 0x0FFFFFFF:
        return ((value << 4) | 0x07).to_bytes(4, "little")
    return b"\x0F" + value.to_bytes(4, "little")


# ---------------------------------------------------------------- FH4 function model

class Uw4Action(NamedTuple):
    to_state: int                 # previous state index, or -1 if end of unwind chain
    kind: int                     # UW4_NO_UW (0), UW4_DTOR_WITH_OBJ (1), UW4_DTOR_WITH_PTR_TO_OBJ (2), UW4_RVA (3)
    action: int                   # RVA of cleanup/dtor function, or 0 for NoUW
    obj_offset: Optional[int]     # byte offset inside establisher frame for types 1 & 2, else None


class Eh4Function(NamedTuple):
    """Checked FH4 cleanup-only or simple noexcept metadata. Compatible with eh_model.EhFunction where shared."""
    rva: int
    end: int
    depth: int
    frame: Optional[Tuple[str, int]]
    unwind4: Tuple[Uw4Action, ...]
    ips: Tuple[Tuple[int, int], ...]
    format: str = "fh4"
    is_noexcept: bool = False

    @property
    def unwind(self) -> Tuple[Tuple[int, int], ...]:
        return tuple((u.to_state, u.action) for u in self.unwind4)

    def state_at(self, address: int) -> int:
        n = bisect.bisect_right([a for a, _ in self.ips], address)
        return self.ips[n - 1][1] if n else -1

    def cleanups4(self, state: int) -> List[Tuple[int, Uw4Action]]:
        out: List[Tuple[int, Uw4Action]] = []
        while state != -1:
            u = self.unwind4[state]
            if u.kind != UW4_NO_UW:
                out.append((state, u))
            state = u.to_state
        return out

    def cleanups(self, state: int) -> List[Tuple[int, int]]:
        return [(s, u.action) for s, u in self.cleanups4(state)]

    @property
    def funclets(self) -> List[int]:
        return sorted({u.action for u in self.unwind4 if u.action})


# ---------------------------------------------------------------- FH4 parser & strict validator

def _check_imm_slice(image, unwind, rva: int, min_len: int, what: str) -> Tuple[bytes, int]:
    """Return (section_bytes_from_rva, max_len) after checking immutability and no base relocs."""
    if rva <= 0:
        raise BadUnwind(f"FH4 {what} at 0x{rva:x} is missing or negative")
    sect = image.section_at(rva)
    if sect is None:
        raise BadUnwind(f"FH4 {what} at 0x{rva:x} is not inside a section")
    if not sect.is_immutable:
        raise BadUnwind(f"FH4 {what} at 0x{rva:x} is in writable section {sect.name}")
    if rva + min_len > sect.end:
        raise BadUnwind(f"FH4 {what} at 0x{rva:x} crosses section end")
    # Find enclosing immutable region
    region = next(((a, b) for a, b in image.immutable_regions(sect) if a <= rva and rva + min_len <= b), None)
    if region is None:
        raise BadUnwind(f"FH4 {what} at 0x{rva:x} overlaps loader-patched or non-immutable area")
    max_len = region[1] - rva
    blob = unwind._bytes(rva, max_len)
    return blob, max_len


def _check_no_reloc(image, rva: int, length: int, what: str) -> None:
    if length > 0 and image.has_base_reloc(rva, rva + length):
        raise BadUnwind(f"FH4 {what} at 0x{rva:x}+{length} overlaps a base relocation")


def parse_fh4_function(
    image,
    unwind,
    rf,
    depth: int,
    frame: Optional[Tuple[str, int]],
    funcinfo_rva: int,
    check_funclet,
    *,
    allow_noexcept: bool = False,
) -> Eh4Function:
    """Strictly parse and validate one FH4 cleanup-only (or opt-in simple noexcept) FuncInfo4."""
    fi_blob, fi_max = _check_imm_slice(image, unwind, funcinfo_rva, 1, "FuncInfo4")
    pos = 0
    hdr = fi_blob[pos]
    pos += 1

    if hdr & FH4_RESERVED:
        raise Unsupported(f"FH4 FuncInfoHeader reserved bit set (0x{hdr:02x})")
    if hdr & FH4_IS_CATCH:
        raise Unsupported("FH4 catch funclet (isCatch=1) is outside cleanup-only model")
    if hdr & FH4_IS_SEPARATED:
        raise Unsupported("FH4 separated IP-to-state map (isSeparated=1) is outside cleanup-only model")
    if hdr & FH4_TRY_BLOCK_MAP:
        raise Unsupported("FH4 function has try blocks (TryBlockMap=1)")
    is_noexcept = bool(hdr & FH4_NO_EXCEPT)
    if is_noexcept and not allow_noexcept:
        raise Unsupported("FH4 noexcept flag set (NoExcept=1)")
    if not (hdr & FH4_EHS):
        raise Unsupported("FH4 non-synchronous EH (EHs=0, e.g. /EHa) is outside cleanup-only model")

    if hdr & FH4_BBT:
        bbt_flags, pos = read_unsigned(fi_blob, pos, fi_max)
        if bbt_flags != 0:
            raise Unsupported(f"FH4 non-zero BBT flags (0x{bbt_flags:x})")

    has_uw = bool(hdr & FH4_UNWIND_MAP)
    if is_noexcept:
        if has_uw:
            raise Unsupported("FH4 noexcept function with unwind map is outside simple noexcept model")
        ip_rva, pos = read_int(fi_blob, pos, fi_max)
        _check_no_reloc(image, funcinfo_rva, pos, "FuncInfo4")
        ips_list: List[Tuple[int, int]] = []
        if ip_rva != 0:
            ip_blob, ip_max = _check_imm_slice(image, unwind, ip_rva, 1, "IPtoStateMap4")
            ipos = 0
            num_ips, ipos = read_unsigned(ip_blob, ipos, ip_max)
            if not (0 < num_ips <= MAX_IPS):
                raise BadUnwind(f"FH4 IPtoStateMap4 has invalid entry count {num_ips}")
            prev_ip = 0
            for n in range(num_ips):
                delta, ipos = read_unsigned(ip_blob, ipos, ip_max)
                raw_state, ipos = read_unsigned(ip_blob, ipos, ip_max)
                ip = rf.begin + prev_ip + delta
                prev_ip += delta
                state = raw_state - 1
                if not (rf.begin <= ip <= rf.end):
                    raise BadUnwind(f"FH4 noexcept IPtoStateMap4 entry {n} IP 0x{ip:x} outside function")
                if n and ip <= ips_list[-1][0]:
                    raise BadUnwind(f"FH4 noexcept IPtoStateMap4 entry {n} IP 0x{ip:x} not strictly ascending")
                if state != -1:
                    raise BadUnwind(f"FH4 noexcept function without unwind map has non-empty state {state}")
                ips_list.append((ip, state))
            _check_no_reloc(image, ip_rva, ipos, "IPtoStateMap4")
        return Eh4Function(rf.begin, rf.end, depth, frame, (), tuple(ips_list), format="fh4", is_noexcept=True)

    if not has_uw:
        raise Unsupported("FH4 function has no unwind map (UnwindMap=0)")
    uw_rva, pos = read_int(fi_blob, pos, fi_max)
    ip_rva, pos = read_int(fi_blob, pos, fi_max)
    _check_no_reloc(image, funcinfo_rva, pos, "FuncInfo4")

    # ---- UWMap4 ----
    uw_blob, uw_max = _check_imm_slice(image, unwind, uw_rva, 1, "UWMap4")
    upos = 0
    num_states, upos = read_unsigned(uw_blob, upos, uw_max)
    if not (0 < num_states <= MAX_STATES):
        raise BadUnwind(f"FH4 UWMap4 has invalid state count {num_states}")

    entry_offsets: Dict[int, int] = {}
    actions: List[Uw4Action] = []
    for n in range(num_states):
        entry_start = upos
        entry_offsets[entry_start] = n
        raw_hdr, upos = read_unsigned(uw_blob, upos, uw_max)
        etype = raw_hdr & 0x03
        next_off = raw_hdr >> 2
        if next_off == 0:
            to_state = -1
        else:
            prev_off = entry_start - next_off
            if prev_off not in entry_offsets:
                raise BadUnwind(f"FH4 UWMap4 state {n} has invalid walkback nextOffset {next_off}")
            to_state = entry_offsets[prev_off]
            if not (0 <= to_state < n):
                raise BadUnwind(f"FH4 UWMap4 state {n} leads to invalid state {to_state}")

        if etype == UW4_NO_UW:
            action, obj_off = 0, None
        elif etype == UW4_DTOR_WITH_OBJ:
            action, upos = read_int(uw_blob, upos, uw_max)
            obj_off, upos = read_unsigned(uw_blob, upos, uw_max)
            check_funclet(action & 0xFFFFFFFF, rf)
            if depth <= 0 or obj_off >= depth:
                raise BadUnwind(f"FH4 DtorWithObj offset {obj_off} outside frame of size {depth}")
        elif etype == UW4_DTOR_WITH_PTR_TO_OBJ:
            action, upos = read_int(uw_blob, upos, uw_max)
            obj_off, upos = read_unsigned(uw_blob, upos, uw_max)
            check_funclet(action & 0xFFFFFFFF, rf)
            if depth < 8 or obj_off > depth - 8:
                raise BadUnwind(f"FH4 DtorWithPtrToObj offset {obj_off} outside frame of size {depth}")
        else:  # UW4_RVA == 3
            action, upos = read_int(uw_blob, upos, uw_max)
            obj_off = None
            check_funclet(action & 0xFFFFFFFF, rf)
        actions.append(Uw4Action(to_state, etype, action & 0xFFFFFFFF if action else 0, obj_off))
    _check_no_reloc(image, uw_rva, upos, "UWMap4")

    # ---- IPtoStateMap4 ----
    ip_blob, ip_max = _check_imm_slice(image, unwind, ip_rva, 1, "IPtoStateMap4")
    ipos = 0
    num_ips, ipos = read_unsigned(ip_blob, ipos, ip_max)
    if not (0 < num_ips <= MAX_IPS):
        raise BadUnwind(f"FH4 IPtoStateMap4 has invalid entry count {num_ips}")

    ranges = [(rf.begin, rf.end)]
    for u in actions:
        if u.action and u.kind == UW4_RVA:
            frf = image.runtime_function(u.action)
            if frf is not None:
                ranges.append((frf.begin, frf.end))

    prev_ip = 0
    ips: List[Tuple[int, int]] = []
    for n in range(num_ips):
        delta, ipos = read_unsigned(ip_blob, ipos, ip_max)
        raw_state, ipos = read_unsigned(ip_blob, ipos, ip_max)
        ip = rf.begin + prev_ip + delta
        prev_ip += delta
        state = raw_state - 1
        if not any(a <= ip <= b for a, b in ranges):
            raise BadUnwind(f"FH4 IPtoStateMap4 entry {n} IP 0x{ip:x} outside function/funclet")
        if n and ip <= ips[-1][0]:
            raise BadUnwind(f"FH4 IPtoStateMap4 entry {n} IP 0x{ip:x} not strictly ascending")
        if not (-1 <= state < num_states):
            raise BadUnwind(f"FH4 IPtoStateMap4 entry {n} has out-of-range state {state}")
        ips.append((ip, state))
    _check_no_reloc(image, ip_rva, ipos, "IPtoStateMap4")

    return Eh4Function(rf.begin, rf.end, depth, frame, tuple(actions), tuple(ips), format="fh4")


# ---------------------------------------------------------------- Eh4Index & Analyzer

class Eh4Index(eh.EhIndex):
    """EhIndex extended with opt-in cleanup-only (and opt-in simple noexcept) __CxxFrameHandler4 (FH4) support."""

    def __init__(self, image, imports=None, *, allow_noexcept: bool = False) -> None:
        super().__init__(image, imports=imports)
        self.allow_noexcept = bool(allow_noexcept)

    def function(self, rf):
        info = self.unwind.info(rf)
        if info.handler is None:
            raise Unsupported("no exception handler")
        name = self.handler_name(info.handler)
        if name != FH4_HANDLER:
            return super().function(rf)
        depth, frame = self._frame(rf)
        count = self.unwind._bytes(rf.unwind, 4)[2]
        fi_rva, = self._words(rf.unwind + 4 + 2 * (count + 1 & ~1) + 4, 1, "address of FH4 FuncInfo4")
        return parse_fh4_function(
            self.image, self.unwind, rf, depth, frame, fi_rva, self._funclet,
            allow_noexcept=self.allow_noexcept,
        )


class Analyzer(eh.Analyzer):
    def __init__(self, image) -> None:
        super().__init__(image)
        self.eh_index = Eh4Index(image)


# ---------------------------------------------------------------- runtime helpers for FH4 DtorWithObj / DtorWithPtrToObj

_FH4_DECLARATIONS = """
/* ---- FH4 direct destructor helpers (see ../eh4-model) ---- */
__attribute__((cold)) void X64M(eh4_dtor_obj)(X64State *ctx, uint8_t *mem, uint64_t frame, uint64_t obj_off,
                                              void (*dtor)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t));
__attribute__((cold)) void X64M(eh4_dtor_ptr)(X64State *ctx, uint8_t *mem, uint64_t frame, uint64_t ptr_off,
                                              void (*dtor)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t));
"""

_FH4_RUNTIME = """
/* ---- FH4 direct destructor dispatch (rcx = this; same NV-reg & stack invariants as eh_cleanup) ---- */
static void eh4_run_dtor(X64State *ctx, uint8_t *mem, uint64_t this_ptr,
                         void (*dtor)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)) {
    X64MutInstance *inst = ctx->inst;
    if (inst->eh_state != X64_EH_UNWIND) x64_trap_msg("damaged exception state");
    const uint64_t rsp = inst->eh_rsp - 48;
    inst->eh_state = X64_EH_CLEANUP;
    memset(ctx, 0xE7, sizeof *ctx);
    ctx->inst = inst; ctx->mem = mem; ctx->rsp = rsp; ctx->rcx = this_ptr;
    x64_store_n(ctx, rsp, X64_EH_RA, 8);
    dtor(ctx, mem, rsp, X64_EH_RA);
    const uint64_t nv[8] = {ctx->rbx, ctx->rbp, ctx->rsi, ctx->rdi, ctx->r12, ctx->r13, ctx->r14, ctx->r15};
    int ok = inst->eh_state == X64_EH_CLEANUP;
    for (int i = 0; i < 8; i++) ok &= nv[i] == X64_EH_JUNK;
    for (int i = 6; i < 16; i++) ok &= vminvq_u8(vceqq_u8(vreinterpretq_u8_f32(ctx->ymm[i].lo), vdupq_n_u8(0xE7))) != 0;
    if (!ok) x64_trap_msg("FH4 destructor did not keep the nonvolatile registers");
    inst->eh_cleanups++;
    inst->eh_state = X64_EH_UNWIND;
}
void X64M(eh4_dtor_obj)(X64State *ctx, uint8_t *mem, uint64_t frame, uint64_t obj_off,
                        void (*dtor)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)) {
    X64MutInstance *inst = ctx->inst;
    if (frame < inst->eh_rsp) x64_trap_msg("cleanup of a frame below the throw");
    eh4_run_dtor(ctx, mem, frame + obj_off, dtor);
}
void X64M(eh4_dtor_ptr)(X64State *ctx, uint8_t *mem, uint64_t frame, uint64_t ptr_off,
                        void (*dtor)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)) {
    X64MutInstance *inst = ctx->inst;
    if (frame < inst->eh_rsp) x64_trap_msg("cleanup of a frame below the throw");
    const uint64_t this_ptr = x64_load_n(ctx, frame + ptr_off, 8);
    if (!this_ptr) x64_trap_msg("FH4 DtorWithPtrToObj pointer is NULL");
    eh4_run_dtor(ctx, mem, this_ptr, dtor);
}
"""


# ---------------------------------------------------------------- Program

class Program(eh.Program):
    """eh_model.Program extended with opt-in cleanup-only FrameHandler4 (FH4) and opt-in simple noexcept support.
    With eh4_model=False, eh4_noexcept=False (defaults), behavior is identical to eh_model.Program."""

    def __init__(self, source, *, eh_model: bool = False, eh4_model: bool = False,
                 eh4_noexcept: bool = False, **options) -> None:
        if type(eh4_model) is not bool:
            raise TypeError("eh4_model must be True or False")
        if type(eh4_noexcept) is not bool:
            raise TypeError("eh4_noexcept must be True or False")
        if eh4_model and not eh_model:
            raise ValueError("eh4_model=True requires eh_model=True")
        if eh4_noexcept and not eh4_model:
            raise ValueError("eh4_noexcept=True requires eh4_model=True (and eh_model=True)")
        self.eh4_model = eh4_model
        self.eh4_noexcept = eh4_noexcept
        super().__init__(source, eh_model=eh_model, **options)
        if eh4_model:
            self._an.eh_index = Eh4Index(self.image, allow_noexcept=eh4_noexcept)

    def _make(self, start: int, end: Optional[int] = None):
        if not self.eh4_model:
            return super()._make(start, end)
        # Call md.Program._make through eh's parent chain, then emit FH4-aware cleanups
        unit = super(eh.Program, self)._make(start, end)
        if not self.eh_model or not isinstance(unit, md.Unit) or start in self.imports:
            return unit
        fn_eh, text = self._an.eh_functions.get(start), unit.c_source
        calls = len(eh._COMMENT.findall(text))
        if calls != text.count(eh._RETURNED) or calls != len(eh._CALL.findall(text)):
            raise RuntimeError("the generated calls look different; eh4-model/ must be reviewed")

        def leave(m) -> str:
            back = eh._PUSH.findall(m.group(2))
            if len(back) != 1:
                raise RuntimeError("the generated calls look different; eh4-model/ must be reviewed")
            state = fn_eh.state_at(int(back[0], 16) - self.image.image_base) if fn_eh else -1
            if fn_eh is None:
                return m.group(0) + "    if (X64_EH_LEFT(st)) return;\n"
            if isinstance(fn_eh, Eh4Function):
                if fn_eh.is_noexcept:
                    return (m.group(0) +
                            '    if (X64_EH_LEFT(st)) x64_trap(st, "exception escaped noexcept function (std::terminate)");\n')
                todo = fn_eh.cleanups4(state)
                if not todo:
                    return m.group(0) + "    if (X64_EH_LEFT(st)) return;\n"
                lines = []
                for s, u in todo:
                    sym = self.symbol(u.action)
                    if u.kind == UW4_RVA:
                        lines.append(f"        X64M(eh_cleanup)(ctx, mem, st->rsp, {sym});    /* fh4 rva state {s} */\n")
                    elif u.kind == UW4_DTOR_WITH_OBJ:
                        lines.append(f"        X64M(eh4_dtor_obj)(ctx, mem, st->rsp, {u.obj_offset}ULL, {sym});    /* fh4 dtor_obj state {s} */\n")
                    elif u.kind == UW4_DTOR_WITH_PTR_TO_OBJ:
                        lines.append(f"        X64M(eh4_dtor_ptr)(ctx, mem, st->rsp, {u.obj_offset}ULL, {sym});    /* fh4 dtor_ptr state {s} */\n")
                return m.group(0) + "    if (X64_EH_LEFT(st)) {\n" + "".join(lines) + "        return;\n    }\n"
            todo_fh3 = fn_eh.cleanups(state)
            if not todo_fh3:
                return m.group(0) + "    if (X64_EH_LEFT(st)) return;\n"
            return m.group(0) + "    if (X64_EH_LEFT(st)) {\n" + "".join(
                f"        X64M(eh_cleanup)(ctx, mem, st->rsp, {self.symbol(a)});    /* state {s} */\n" for s, a in todo_fh3
            ) + "        return;\n    }\n"

        text = eh._CALL.sub(leave, text)
        if fn_eh is None:
            return dataclasses.replace(unit, c_source=text)
        used = {a for a in fn_eh.funclets if f"{self.symbol(a)});" in text}
        if isinstance(fn_eh, Eh4Function) and fn_eh.is_noexcept:
            hdr_comment = f"/* fn 0x{start:x}: FH4 noexcept (no unwind map), terminate on escape */"
        else:
            tag = "FH4" if isinstance(fn_eh, Eh4Function) else "C++"
            n_states = len(fn_eh.unwind4) if isinstance(fn_eh, Eh4Function) else len(fn_eh.unwind)
            hdr_comment = f"/* fn 0x{start:x}: {tag} cleanups, {n_states} states, {len(fn_eh.funclets)} funclets */"
        text = md._swap(
            text,
            "uint64_t rsp, uint64_t ra) {\n",
            f"uint64_t rsp, uint64_t ra) {{\n    {hdr_comment}\n",
        )
        return dataclasses.replace(unit, c_source=text, requires=tuple(sorted({*unit.requires, *used})))

    def _header(self) -> str:
        text = super()._header()
        if not self.eh4_model:
            return text
        text = md._swap(text, "\n#ifndef X64M_RUNTIME\n", _FH4_DECLARATIONS + "\n#ifndef X64M_RUNTIME\n")
        key = f"eh4_model {API_VERSION} noexcept={int(self.eh4_noexcept)}\n{text}{_FH4_RUNTIME}"
        old, self.tag = self.tag, hashlib.sha256(key.encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        text = super().runtime_source()
        if not self.eh4_model:
            return text
        return text + "\n" + _FH4_RUNTIME

    def link(self, objects, output, **options):
        m = super().link(objects, output, **options)
        if self.eh4_model:
            fh4_fns, fh4_noexcept_fns, fh4_cleanups = {}, [], set()
            for o in map(pathlib.Path, objects):
                text = o.with_suffix(".c").read_text()
                fh4_fns.update(
                    (f"0x{f}", {"states": int(s), "funclets": int(n)})
                    for f, s, n in re.findall(r"/\* fn 0x([0-9a-f]+): FH4 cleanups, (\d+) states, (\d+) funclets \*/", text)
                )
                fh4_noexcept_fns.extend(
                    f"0x{f}" for f in re.findall(r"/\* fn 0x([0-9a-f]+): FH4 noexcept \(no unwind map\), terminate on escape \*/", text)
                )
                fh4_cleanups |= set(re.findall(r"X64M\(eh4_dtor_(?:obj|ptr)\)\(ctx, mem, st->rsp, \d+ULL, x64m_[0-9a-f]+_fn_([0-9a-f]+)\)", text))
                fh4_cleanups |= set(re.findall(r"X64M\(eh_cleanup\)\(ctx, mem, st->rsp, x64m_[0-9a-f]+_fn_([0-9a-f]+)\)", text))
            m["eh4_model"] = {
                "api_version": API_VERSION,
                "eh4_noexcept": self.eh4_noexcept,
                "fh4_functions": fh4_fns,
                "fh4_noexcept_functions": sorted(set(fh4_noexcept_fns)),
                "fh4_cleanups_linked": sorted(f"0x{f}" for f in fh4_cleanups),
                "format_reference": "Microsoft ehdata4_export.h",
                "authentic_msvc_tested": False,
                "validation_note": "synthetic FH4 metadata; no MSVC compiler installed on host",
            }
            out = pathlib.Path(output).resolve()
            out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def report(source, *, eh4_model: bool = True, eh4_noexcept: bool = False) -> Dict[str, object]:
    img = source if isinstance(source, PEImage) else PEImage(source)
    index = Eh4Index(img, allow_noexcept=eh4_noexcept) if eh4_model else eh.EhIndex(img)
    functions, none = [], 0
    for rf in img.runtime_functions:
        rec: Dict[str, object] = {"rva": f"0x{rf.begin:x}"}
        try:
            info = index.unwind.info(rf)
            if info.handler is None:
                none += 1
                continue
            name = index.handler_name(info.handler)
            rec["handler"] = "!".join(map(str, name)) if name else f"0x{info.handler:x}"
            fn_eh = index.function(rf)
            if isinstance(fn_eh, Eh4Function):
                rec.update(
                    supported=True, format="fh4_noexcept" if fn_eh.is_noexcept else "fh4",
                    is_noexcept=fn_eh.is_noexcept, frame_size=fn_eh.depth,
                    frame_register=fn_eh.frame and list(fn_eh.frame),
                    unwind_map=[[u.to_state, u.kind, f"0x{u.action:x}" if u.action else None, u.obj_offset] for u in fn_eh.unwind4],
                    address_map=[[f"0x{a:x}", s] for a, s in fn_eh.ips],
                )
            else:
                rec.update(
                    supported=True, format="fh3", frame_size=fn_eh.depth,
                    frame_register=fn_eh.frame and list(fn_eh.frame),
                    unwind_map=[[to, f"0x{a:x}" if a else None] for to, a in fn_eh.unwind],
                    address_map=[[f"0x{a:x}", s] for a, s in fn_eh.ips],
                )
        except (BadUnwind, PEError) as exc:
            rec.update(supported=False, damaged=True, reason=str(exc))
        except Unsupported as exc:
            rec.update(supported=False, damaged=False, reason=str(exc))
        functions.append(rec)
    return {
        "api_version": API_VERSION, "eh4_model": eh4_model, "eh4_noexcept": eh4_noexcept,
        "functions_without_handler": none, "functions": functions,
    }
