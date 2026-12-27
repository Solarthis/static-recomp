#!/usr/bin/env python3
"""Win64 static TLS, TLS startup callbacks and a minimal read-only TEB, on top of ../address-values (v1.1).

    import tls_runtime as tr
    prog = tr.program("x.exe")                        # wide_entry.Program with this backend
    plan = prog.plan(["start"])                       # includes every TLS callback and what it calls
    objs = prog.compile_each(plan.units.values(), "out/units")
    prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"], prefix="tr_")

Also a drop-in backend for modules/imports/heap/wide_entry.Program and a whole-image translator (check, check_ranges,
translate, build). Sibling folders are only read.

Accepted, byte for byte (65 REX.W 8B /r with an absolute disp32), into any 64-bit register except rsp:
    mov r64, gs:[0x08]   StackBase            X64_STACK_BASE + X64_STACK_SIZE
    mov r64, gs:[0x10]   StackLimit           X64_STACK_BASE
    mov r64, gs:[0x30]   TEB self pointer     X64_TEB_BASE (synthetic, read-only, only these five fields)
    mov r64, gs:[0x48]   thread id            0x1000 + number of the instance
    mov r64, gs:[0x58]   TLS pointer array    X64_TLS_ARRAY_BASE (synthetic, read-only, slot 0 only); needs DIR_TLS
Every other use of gs: or fs: is refused by the layers below. No host address ever reaches guest registers or memory.

TLS callbacks are strict by default: every translated function depends on all of them, so a plan or build without a
translatable callback is refused, and a guest entry traps until x64tls_attach_process() has run them.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import functools
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_ADDRESS_VALUES_VERSIONS = {"1.1"}
_WIDE_ENTRY_VERSIONS = {"1.0"}

# Synthetic guest addresses. Everything in the window that is not named here traps.
TLS_WINDOW_BASE = 0x7FF100000000
TLS_ARRAY_BASE = TLS_WINDOW_BASE               # 8 bytes, read-only: slot 0 = TLS_BLOCK_BASE
TEB_BASE = TLS_WINDOW_BASE + 0x8000            # five read-only qwords
TLS_BLOCK_BASE = TLS_WINDOW_BASE + 0x10000     # total_size bytes, read/write, per instance
TLS_WINDOW_SIZE = 32 << 20
THREAD_ID_BASE = 0x1000

MAX_TLS_RAW_BYTES = 1 << 20
MAX_TLS_TOTAL_BYTES = 16 << 20
MAX_TLS_CALLBACKS = 64
DIR_TLS_INDEX = 9
CALLBACK_REACH = 0x28                          # return address and shadow space: a callback has three register arguments
CALLBACK_ISSUE, DEFERRED_ISSUE = "tls_callbacks", "tls_callbacks_deferred"
assert TLS_BLOCK_BASE + MAX_TLS_TOTAL_BYTES <= TLS_WINDOW_BASE + TLS_WINDOW_SIZE


def _load_private(name: str, path: pathlib.Path):
    """A fresh module with its whole stack; sys.path and modules others imported are put back."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    return mod


av = _load_private("_tls_runtime_address_values", HERE.parent / "address-values" / "address_values.py")
if av.API_VERSION not in _ADDRESS_VALUES_VERSIONS:
    raise RuntimeError(f"address-values API {av.API_VERSION} has not been reviewed for tls-runtime/")

ve, at, dp, pr, ct, bo, cb = av.ve, av.at, av.dp, av.pr, av.ct, av.bo, av.cb
linked, pilot, cs, integ, jump_tables, mv = av.linked, av.pilot, av.cs, av.integ, av.jump_tables, av.cb.mv
PEImage, PEError = av.PEImage, av.PEError
Issue, RangeReport, LiftError, Result = av.Issue, av.RangeReport, av.LiftError, av.Result
NEW_MNEMONICS, ATOMIC_MNEMONICS, FENCE_MNEMONICS = av.NEW_MNEMONICS, av.ATOMIC_MNEMONICS, av.FENCE_MNEMONICS
BITOP_MNEMONICS, PRECISION_MNEMONICS, ESTIMATE_MNEMONICS = av.BITOP_MNEMONICS, av.PRECISION_MNEMONICS, av.ESTIMATE_MNEMONICS
CFLAGS = list(av.CFLAGS)
SWITCH_ISSUE, CALL_ISSUE, RULE_ISSUE = av.SWITCH_ISSUE, av.CALL_ISSUE, av.RULE_ISSUE
JumpTable, PointerCall, find_switches = av.JumpTable, av.PointerCall, av.find_switches
Unproven = jump_tables.Unproven
set_estimates, entry_point = av.set_estimates, av.entry_point
Source, Rules = av.Source, av.Rules


# ---------------------------------------------------------------- the TLS directory

class TLSValidationError(ValueError):
    """The TLS directory is malformed or not supported. Every function of such an image is refused."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code, self.detail = code, detail


@dataclasses.dataclass(frozen=True)
class TLSInfo:
    tls_dir_rva: int
    start_va: int
    end_va: int
    raw_off: int
    raw_size: int
    zero_fill: int
    total_size: int
    index_va: int
    index_raw_nonzero: bool
    callbacks_va: int
    align: int
    characteristics: int
    callbacks: Tuple[int, ...] = ()            # RVAs in call order; the same function may appear more than once
    callback_status: str = "none"              # "none", "required" (strict) or "deferred" (analysis only, never linkable)

    def to_dict(self) -> Dict[str, object]:
        d = dataclasses.asdict(self)
        for k in ("tls_dir_rva", "start_va", "end_va", "raw_off", "index_va", "callbacks_va", "characteristics"):
            d[k] = f"0x{d[k]:x}"
        d["callbacks"] = [f"0x{r:x}" for r in self.callbacks]
        return d


def _file_offset(img, rva: int, size: int) -> Optional[int]:
    """File offset of [rva, rva + size) if one section backs all of it with file bytes."""
    s = img.section_at(rva) if rva >= 0 and size >= 0 else None
    if s is None or rva + size > s.rva + s.raw_size:
        return None
    return s.raw_off + rva - s.rva


def _overlap(a: int, a_size: int, b: int, b_size: int) -> bool:
    return a_size > 0 and b_size > 0 and a < b + b_size and b < a + a_size


def _parse_callbacks(img, table_va: int) -> Tuple[int, ...]:
    """RVAs of the null-terminated callback list. The whole list, with its end mark, must be data nothing can change, and
    each entry one relocated pointer to the start of a function."""
    def bad(detail: str) -> TLSValidationError:
        return TLSValidationError(CALLBACK_ISSUE, detail)

    base = img.image_base
    if table_va % 8 or not base <= table_va < base + img.image_size:
        raise bad(f"invalid AddressOfCallBacks 0x{table_va:x}")
    known, out = set(img.exports.values()), []
    for n in range(MAX_TLS_CALLBACKS + 1):
        slot = table_va - base + 8 * n
        sect, off = img.section_at(slot), _file_offset(img, slot, 8)
        if sect is None or off is None:
            raise bad(f"callback slot {n} at 0x{slot:x} is not file-backed")
        if not sect.is_immutable or not any(a <= slot and slot + 8 <= b for a, b in img.immutable_regions(sect)):
            raise bad(f"callback slot {n} at 0x{slot:x} is not in read-only data ({sect.name})")
        va = struct.unpack_from("<Q", img.data, off)[0]
        if va == 0:
            if img.has_base_reloc(slot, slot + 8):
                raise bad(f"the end of the callback list at 0x{slot:x} is relocated")
            return tuple(out)
        if n == MAX_TLS_CALLBACKS:
            break
        if not ct._is_pointer_slot(img, slot):
            raise bad(f"callback {n} at 0x{slot:x} is not one relocated 8-byte pointer")
        rva = va - base
        code = img.section_at(rva) if 0 <= rva < img.image_size else None
        if code is None or not code.is_code or code.flags & 0x80000000 or _file_offset(img, rva, 1) is None:
            raise bad(f"callback {n} (0x{va:x}) is not in read-only code")
        rf = img.runtime_function(rva)
        if (rf is not None and rf.begin != rva) or (rf is None and rva not in known):
            raise bad(f"callback {n} (0x{va:x}) is not a known function start")
        out.append(rva)
    raise bad(f"more than {MAX_TLS_CALLBACKS} callbacks or no end of the list")


def parse_tls_directory(img, stack_base: int = linked.STACK_BASE, stack_size: int = linked.STACK_SIZE) -> Optional[TLSInfo]:
    """The validated IMAGE_TLS_DIRECTORY64, None if the image has none. Raises TLSValidationError."""
    data, base = img.data, img.image_base
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    opt, opt_size = pe + 24, struct.unpack_from("<H", data, pe + 20)[0]
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:                                         # PEImage refuses it too; this is what the layout below needs
        raise TLSValidationError("tls_unsupported", f"only PE32+ is supported, not 0x{magic:x}")
    for label, start, size in (("image", base, img.image_size), ("guest stack", stack_base, stack_size)):
        if _overlap(TLS_WINDOW_BASE, TLS_WINDOW_SIZE, start, size):
            raise TLSValidationError("tls_address_conflict", f"the {label} overlaps the synthetic TEB/TLS addresses")
    if struct.unpack_from("<I", data, opt + 108)[0] <= DIR_TLS_INDEX or opt_size < 112 + 8 * (DIR_TLS_INDEX + 1):
        return None
    rva, size = struct.unpack_from("<II", data, opt + 112 + 8 * DIR_TLS_INDEX)
    if rva == 0 and size == 0:
        return None
    off = _file_offset(img, rva, 40)
    if rva == 0 or size < 40 or off is None:
        raise TLSValidationError("tls_invalid", f"malformed TLS directory entry (0x{rva:x}, {size} bytes)")
    start_va, end_va, index_va, callbacks_va, zero_fill, chars = struct.unpack_from("<QQQQII", data, off)

    raw_size = raw_off = 0
    if start_va or end_va:
        if not base <= start_va <= end_va <= base + img.image_size:
            raise TLSValidationError("tls_invalid", f"TLS template [0x{start_va:x}, 0x{end_va:x}) is outside the image")
        raw_size = end_va - start_va
        if raw_size > MAX_TLS_RAW_BYTES:
            raise TLSValidationError("tls_limit", f"TLS template of {raw_size} bytes exceeds {MAX_TLS_RAW_BYTES}")
        if raw_size:
            found = _file_offset(img, start_va - base, raw_size)
            if found is None:
                raise TLSValidationError("tls_invalid", f"TLS template at 0x{start_va:x} is not file-backed")
            raw_off = found
    total = raw_size + zero_fill
    if total > MAX_TLS_TOTAL_BYTES:
        raise TLSValidationError("tls_limit", f"TLS block of {total} bytes exceeds {MAX_TLS_TOTAL_BYTES}")
    exp = chars >> 20 & 0xF
    align = 1 << exp - 1 if exp else 1
    if align > 4096:
        raise TLSValidationError("tls_unsupported", f"TLS alignment {align} exceeds 4096")

    index = index_va - base
    sect = img.section_at(index) if index_va >= base else None
    if index_va % 4 or sect is None or index + 4 > sect.end or not mv.is_mutable_data_section(sect):
        raise TLSValidationError("tls_invalid", f"AddressOfIndex 0x{index_va:x} is not an aligned slot in writable data")
    if img.has_base_reloc(index, index + 4):
        raise TLSValidationError("tls_invalid", f"AddressOfIndex 0x{index_va:x} overlaps a base relocation")
    callbacks = _parse_callbacks(img, callbacks_va) if callbacks_va else ()
    return TLSInfo(rva, start_va, end_va, raw_off, raw_size, zero_fill, total, index_va, any(img.read(index, 4)),
                   callbacks_va, align, chars, callbacks, "required" if callbacks else "none")


_TLS_CACHE: Dict[bytes, Union[None, TLSInfo, TLSValidationError]] = {}        # by SHA-256 of the file


def _cached(img) -> Union[None, TLSInfo, TLSValidationError]:
    sha = hashlib.sha256(img.data).digest()
    if sha not in _TLS_CACHE:
        try:
            _TLS_CACHE[sha] = parse_tls_directory(img)
        except TLSValidationError as exc:
            _TLS_CACHE[sha] = exc
    return _TLS_CACHE[sha]


def get_tls_info(img, *, allow_callbacks_deferred: bool = False) -> Optional[TLSInfo]:
    """The TLS directory with its callbacks and their status; None without one. Raises TLSValidationError.
    Deferring only changes the status of valid callbacks; a malformed list is refused either way."""
    info = _cached(img)
    if isinstance(info, TLSValidationError):
        raise info
    if info is not None and info.callbacks and allow_callbacks_deferred:
        return dataclasses.replace(info, callback_status="deferred")
    return info


# ---------------------------------------------------------------- instructions

_TEB_FIELDS = {
    0x08: "(X64_STACK_BASE + X64_STACK_SIZE)",
    0x10: "X64_STACK_BASE",
    0x30: "X64_TEB_BASE",
    0x48: "st->inst->tls_tid",
    0x58: "X64_TLS_ARRAY_BASE",
}


def teb_load(insn) -> Optional[Tuple[str, int]]:
    """(register, offset) of a supported `mov r64, qword ptr gs:[offset]`, else None. Decided on the exact nine bytes, so
    no other prefix, base, index, width or encoding can pass; the disassembler has to agree."""
    b = bytes(insn.bytes)
    if len(b) != 9 or b[0] != 0x65 or b[1] not in (0x48, 0x4C) or b[2] != 0x8B or b[3] & 0xC7 != 0x04 or b[4] != 0x25:
        return None
    disp = struct.unpack("<i", b[5:])[0]
    reg = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
           "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")[(b[3] >> 3 & 7) + (8 if b[1] & 4 else 0)]
    if disp not in _TEB_FIELDS or reg == "rsp" or insn.mnemonic != "mov" or len(insn.operands) != 2:
        return None
    dst, src = insn.operands
    if dst.type != cs.X86_OP_REG or dst.size != 8 or insn.reg_name(dst.reg) != reg:
        return None
    if src.type != cs.X86_OP_MEM or src.size != 8 or src.mem.segment != cs.X86_REG_GS or src.mem.base or src.mem.index \
            or src.mem.disp != disp:
        return None
    return reg, disp


# ---------------------------------------------------------------- generated C

_LIFECYCLE_DECLARATIONS = """
/* TLS startup callbacks, defined when the image has a TLS directory. Each runs every callback in table order with
 * (image base, reason, 0). 0 = done, -1 = no live instance, -2 = wrong order. With callbacks, guest entries trap before
 * attach_process and after detach_process; instance_reset() returns to the state before attach_process. */
struct X64MutInstance;
int x64tls_attach_process(struct X64MutInstance *inst);
int x64tls_attach_thread(struct X64MutInstance *inst);
int x64tls_detach_thread(struct X64MutInstance *inst);
int x64tls_detach_process(struct X64MutInstance *inst);
"""

_ADDRESSES = f"""
/* Synthetic guest addresses of ../tls-runtime. None of them is a host address. */
#define X64_TLS_WINDOW_BASE 0x{TLS_WINDOW_BASE:x}ULL
#define X64_TLS_WINDOW_SIZE 0x{TLS_WINDOW_SIZE:x}ULL
#define X64_TLS_ARRAY_BASE 0x{TLS_ARRAY_BASE:x}ULL
#define X64_TEB_BASE 0x{TEB_BASE:x}ULL
#define X64_TLS_BLOCK_BASE 0x{TLS_BLOCK_BASE:x}ULL

"""

_FIELDS = """    int alive;
    uint8_t *tls_block;          /* host side of the TLS block, NULL when it is empty */
    uint64_t tls_size;
    uint64_t tls_tid;
    uint8_t *tls_parked_stack;   /* holds the guest stack while entries are not allowed */
    uint32_t tls_state;
    uint32_t tls_present;        /* the image has a TLS directory */
} X64MutInstance;"""

_FN_TYPE = "(X64State *restrict ctx, uint8_t *restrict mem, uint64_t rsp, uint64_t ra)"

# After x64_trap_msg/_mv_err. Uses the k_tls_* constants of the image.
_HOST_SIDE = r"""
enum { X64TLS_PROCESS = 1, X64TLS_THREAD = 2, X64TLS_FINISHED = 4 };

/* Without a stack every kind of entry wrapper traps, including those of layers that know nothing about callbacks. */
static void x64tls_park(X64MutInstance *inst) {
    if (k_tls_callback_count && inst->stack) { inst->tls_parked_stack = inst->stack; inst->stack = NULL; }
}
static void x64tls_unpark(X64MutInstance *inst) {
    if (inst->tls_parked_stack) { inst->stack = inst->tls_parked_stack; inst->tls_parked_stack = NULL; }
}
__attribute__((unused)) static void x64tls_require_attached(const X64MutInstance *inst) {
    if (inst && inst->alive && inst->tls_parked_stack)
        x64_trap_msg("guest entry while the TLS callbacks are not attached (x64tls_attach_process)");
}
static void x64tls_fill(X64MutInstance *inst) {
    if (k_tls_total_size) memset(inst->tls_block, 0, (size_t)k_tls_total_size);
    if (k_tls_raw_size) memcpy(inst->tls_block, inst->ro_bytes + k_tls_raw_off, (size_t)k_tls_raw_size);
    inst->tls_state = 0;
}
static int x64tls_open(X64MutInstance *inst) {
    static uint64_t instances;                                    /* the only process-wide state: numbers for thread ids */
    if (k_tls_raw_size > inst->ro_size || k_tls_raw_off > inst->ro_size - k_tls_raw_size) return -1;
    if (k_tls_total_size) {
        inst->tls_block = (uint8_t *)malloc((size_t)k_tls_total_size);
        if (!inst->tls_block) return -1;
    }
    inst->tls_size = k_tls_total_size;
    inst->tls_present = X64TLS_PRESENT;
    inst->tls_tid = X64TLS_FIRST_TID + __atomic_fetch_add(&instances, 1, __ATOMIC_RELAXED);
    x64tls_fill(inst);
    return 0;
}
"""

_MEMORY = r"""
/* Everything inside the synthetic window: the TLS block to the byte, the array and the five TEB fields as whole qwords. */
__attribute__((noinline)) static uint64_t x64tls_load(const X64MutInstance *inst, uint64_t addr, uint64_t n) {
    const uint64_t o = addr - X64_TLS_BLOCK_BASE, t = addr - X64_TEB_BASE;
    if (n <= inst->tls_size && o <= inst->tls_size - n) {
        uint64_t v = 0;
        memcpy(&v, inst->tls_block + o, (size_t)n);
        return v;
    }
    if (n == 8 && addr == X64_TLS_ARRAY_BASE && inst->tls_present) return X64_TLS_BLOCK_BASE;
    if (n == 8) switch (t) {
        case 0x08: return X64_STACK_BASE + X64_STACK_SIZE;
        case 0x10: return X64_STACK_BASE;
        case 0x30: return X64_TEB_BASE;
        case 0x48: return inst->tls_tid;
        case 0x58: if (inst->tls_present) return X64_TLS_ARRAY_BASE; break;
        default: break;
    }
    if (addr >= X64_TLS_BLOCK_BASE) x64_trap_msg("TLS read out of bounds");
    if (addr >= X64_TEB_BASE) x64_trap_msg("read of an unsupported TEB field");
    x64_trap_msg("read outside slot 0 of the TLS pointer array");
}
__attribute__((noreturn, cold, noinline)) static void x64tls_bad_store(uint64_t addr) {
    if (addr >= X64_TLS_BLOCK_BASE) x64_trap_msg("TLS write out of bounds");
    if (addr >= X64_TEB_BASE) x64_trap_msg("write to the read-only TEB");
    x64_trap_msg("write to the read-only TLS pointer array");
}
__attribute__((noinline)) static void x64tls_store(X64MutInstance *inst, uint64_t addr, uint64_t v, uint64_t n) {
    const uint64_t o = addr - X64_TLS_BLOCK_BASE;
    if (n > inst->tls_size || o > inst->tls_size - n) x64tls_bad_store(addr);
    memcpy(inst->tls_block + o, &v, (size_t)n);
}

"""

# Also compiled into every separate unit, so it uses only the instance. Alignment has been checked before.
_ATOMIC = """    if (addr - X64_TLS_WINDOW_BASE < X64_TLS_WINDOW_SIZE) {
        o = addr - X64_TLS_BLOCK_BASE;
        if (n > inst->tls_size || o > inst->tls_size - n) x64_trap(st, "atomic access outside the TLS block");
        return (void *)(inst->tls_block + o);
    }
"""

_DRIVER = r"""
#if X64TLS_PRESENT
/* TLS startup callbacks: ordinary guest calls with the same register and stack checks as any host call. */
static int x64tls_notify(X64MutInstance *inst, uint32_t reason, uint32_t need, uint32_t forbid, uint32_t next) {
    if (inst == NULL || !inst->alive) return -1;
    if ((inst->tls_state & need) != need || (inst->tls_state & forbid)) return -2;
    x64tls_unpark(inst);
    for (uint32_t i = 0; i < k_tls_callback_count; i++) {
        IntegratedCall event;
        memset(&event, 0, sizeof event);
        event.arg[0] = k_expected_image_base;
        event.arg[1] = reason;
        x64_enter(&inst->ctx, inst->stack, &event);
        inst->ctx.inst = inst;
        k_tls_callbacks[i](&inst->ctx, inst->stack, inst->ctx.rsp, X64_HOST_RA);
        x64_leave(&inst->ctx, inst->stack, &event);
    }
    inst->tls_state = next;
    if (!(next & X64TLS_PROCESS)) x64tls_park(inst);
    return 0;
}
int x64tls_attach_process(X64MutInstance *inst) { return x64tls_notify(inst, 1, 0, X64TLS_PROCESS | X64TLS_FINISHED, X64TLS_PROCESS); }
int x64tls_attach_thread(X64MutInstance *inst) { return x64tls_notify(inst, 2, X64TLS_PROCESS, X64TLS_THREAD, X64TLS_PROCESS | X64TLS_THREAD); }
int x64tls_detach_thread(X64MutInstance *inst) { return x64tls_notify(inst, 3, X64TLS_PROCESS | X64TLS_THREAD, 0, X64TLS_PROCESS); }
int x64tls_detach_process(X64MutInstance *inst) { return x64tls_notify(inst, 0, X64TLS_PROCESS, 0, X64TLS_FINISHED); }
#endif
"""

# The loader stores module index 0 in _tls_index; the file may hold another value there.
_INDEX_IN_LOAD = """                    if (k_tls_index_masked && pg == NULL) {
                        for (size_t _k = 0; _k < chunk; _k++)
                            if (s->va_start + cur + _k - k_tls_index_va < 4ULL) dst[_k] = 0;
                    }
"""
_INDEX_IN_PAGE = """        for (uint64_t _k = 0; k_tls_index_masked && _k < 4ULL; _k++) {
            const uint64_t _o = k_tls_index_va + _k - (s->va_start + page_start);
            if (_o < X64_MUT_PAGE_SIZE) pg[_o] = 0;
        }
"""


def _once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f"upstream layout changed near {old!r}; tls-runtime/ must be reviewed")
    return text.replace(old, new)


def _image_constants(found, separate: bool) -> str:
    """What the runtime of one image knows. found: TLSInfo, None, TLSValidationError or KeyError (never parsed)."""
    if isinstance(found, Exception):
        why = found.detail if isinstance(found, TLSValidationError) else "the TLS directory was never checked"
        found, error = None, f'#error "refused: {re.sub(r"[^ -~]|[^A-Za-z0-9_ ().,:-]", "?", why)}"\n'
    else:
        error = ""
    present, info = int(found is not None), found or TLSInfo(0, 0, 0, 0, 0, 0, 0, 0, False, 0, 1, 0)
    name = (lambda r: f"X64M(fn_{r:x})") if separate else (lambda r: f"fn_{r:x}")
    protos = "".join(f"{'' if separate else 'static '}void {name(r)}{_FN_TYPE};\n" for r in sorted(set(info.callbacks)))
    table = ", ".join(map(name, info.callbacks)) or "NULL"
    return (f"{error}#define X64TLS_PRESENT {present}\n#define X64TLS_FIRST_TID 0x{THREAD_ID_BASE:x}ULL\n"
            f"static const uint64_t k_tls_raw_off = 0x{info.raw_off:x}ULL, k_tls_raw_size = 0x{info.raw_size:x}ULL;\n"
            f"static const uint64_t k_tls_total_size = 0x{info.total_size:x}ULL, k_tls_index_va = 0x{info.index_va:x}ULL;\n"
            f"static const int k_tls_index_masked = {int(info.index_raw_nonzero)};\n"
            f"static const uint32_t k_tls_callback_count = {len(info.callbacks)}U;\n{protos}"
            f"__attribute__((unused)) static void (*const k_tls_callbacks[{max(1, len(info.callbacks))}]){_FN_TYPE} = {{ {table} }};\n")


# ---------------------------------------------------------------- installation in the private stack

_deferring = False                              # only inside _deferral()


@contextlib.contextmanager
def _deferral(on: bool):
    global _deferring
    saved, _deferring = _deferring, bool(on)
    try:
        yield
    finally:
        _deferring = saved


def _install():
    parent = av.Analyzer
    lift, flags, emit, head_of, record = (pilot._lift_single_instruction, linked._flag_step, linked._emit_function,
                                          cb._combined_runtime_head, linked.Function)

    def lift_one(insn, *args, **kwargs):
        got = teb_load(insn)
        return [f"st->{got[0]} = {_TEB_FIELDS[got[1]]};"] if got else lift(insn, *args, **kwargs)

    def flag_step(insn, undef, kind):
        return (undef, kind) if teb_load(insn) else flags(insn, undef, kind)

    pilot._lift_single_instruction, linked._flag_step = lift_one, flag_step

    @dataclasses.dataclass
    class Function(record):
        tls_callbacks: Tuple[int, ...] = ()     # this function may only run in a program that has them

        @property
        def targets(self) -> List[int]:
            return sorted(set(super().targets).union(self.tls_callbacks))

    def emit_function(fn, by_rva, deep, base, opt) -> str:
        text = emit(fn, by_rva, deep, base, opt)
        need = getattr(fn, "tls_callbacks", ())
        if need:                                # an undefined symbol per callback: the link requirement of a separate unit
            calls = " ".join(f"fn_{r:x}(ctx, mem, rsp, ra);" for r in need)
            text += (f"\n/* never called: ties this function to the TLS callbacks of its image */\n"
                     f"__attribute__((used, cold)) static void x64tls_need_{fn.rva:x}{_FN_TYPE} {{ {calls} }}")
        return text

    linked.Function, linked._emit_function = Function, emit_function

    class TlsRuntimeAnalyzer(parent):
        """address-values plus the TEB loads above; every function depends on the image's TLS callbacks."""
        tls_deferred = False                    # DeferredAnalyzer: leave the callbacks to the caller. Analysis only.

        def __init__(self, image, *args, **kwargs) -> None:
            super().__init__(image, *args, **kwargs)
            found = _cached(self.image)
            self._tls_error = found if isinstance(found, TLSValidationError) else None
            self._tls = None if self._tls_error else found
            self.tls_deferred = type(self).tls_deferred or _deferring
            self._tls_callbacks = tuple(sorted(set(self._tls.callbacks))) if self._tls else ()

        def function(self, rva: int):
            fn = super().function(rva)
            why = self._tls_error
            if why is None and rva in self._tls_callbacks and fn.reach > CALLBACK_REACH:
                why = TLSValidationError(CALLBACK_ISSUE, "TLS callback uses stack arguments, but it only has three arguments")
            if why is not None:
                if not any(i.code == why.code and i.detail == why.detail for i in fn.issues):
                    fn.issues.append(Issue(why.code, rva, why.detail))
            elif not self.tls_deferred:
                fn.tls_callbacks = self._tls_callbacks
            return fn

        def closure(self, roots):
            """The callbacks are roots of their own: the host calls them, so nothing is assumed about their arguments."""
            roots = list(roots)
            if not self.tls_deferred and self._tls_error is None:
                roots += [r for r in self._tls_callbacks if r not in roots]
            return super().closure(roots)

        def _check_operands(self, fn, rva: int, insn) -> None:
            got = teb_load(insn)
            if got is None:
                super()._check_operands(fn, rva, insn)
            elif self.image.has_base_reloc(rva, rva + insn.size):
                fn.issues.append(Issue("absolute_address", rva, f"mov {insn.op_str}: holds a load-address-dependent value"))
            elif got[1] == 0x58 and self._tls is None and self._tls_error is None:      # an error is reported by function()
                fn.issues.append(Issue("tls_unsupported", rva, f"mov {insn.op_str}: the image has no TLS directory"))

    class DeferredAnalyzer(TlsRuntimeAnalyzer):
        tls_deferred = True

    class TlsRuntimeProbeAnalyzer(TlsRuntimeAnalyzer):
        probe = True

        def function(self, rva: int):
            fn = self.functions.get(rva)
            if fn is None:
                fn = super().function(rva)
                fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
            return fn

    def runtime_head(*, prefix, pe_sha256, **rest) -> str:
        head = head_of(prefix=prefix, pe_sha256=pe_sha256, **rest)
        size = "static const size_t k_expected_pe_size ="      # what comes before it is also the header of separate units
        head = _once(head, size, _ADDRESSES + size)
        head = _once(head, "    int alive;\n} X64MutInstance;", _FIELDS)
        verify = "static int _mv_verify_pe("
        constants = _image_constants(_TLS_CACHE.get(pe_sha256, KeyError()), prefix == "X64M_PREFIX_")
        head = _once(head, verify, constants + _HOST_SIDE + "\n" + verify)
        head = _once(head, "    inst->alive = 1;\n",
                     "    if (x64tls_open(inst) != 0) {\n"
                     "        for (size_t i = 0; i < k_mut_slice_count; i++) free(slices[i].pages);\n"
                     "        free(slices);\n        free(stack);\n        memset(inst, 0, sizeof(*inst));\n"
                     "        _mv_err(errbuf, errcap, \"TLS block allocation failed\");\n        return -5;\n    }\n"
                     "    inst->alive = 1;\n")
        done = "    memset(inst->stack, 0, X64_STACK_SIZE);\n    return 0;\n"
        head = _once(head, done, done.replace("    return", "    x64tls_park(inst);\n    return"))
        reset = "    if (inst == NULL || !inst->alive || inst->ro_bytes == NULL) return -1;\n"
        head = _once(head, reset, reset + "    x64tls_unpark(inst);\n    x64tls_fill(inst);\n")
        dirty = "    inst->dirty_count = 0;\n    inst->mut_bytes_allocated = 0;\n"
        head = _once(head, dirty, dirty + "    x64tls_park(inst);\n")
        return _once(head, "    free(inst->stack);\n", "    x64tls_unpark(inst);\n    free(inst->tls_block);\n    free(inst->stack);\n")

    cb._combined_runtime_head = runtime_head

    wrapper = "    if (inst == NULL || !inst->alive || inst->stack == NULL) {\n"
    cb._COMBINED_WRAPPER = _once(cb._COMBINED_WRAPPER, wrapper, "    x64tls_require_attached(inst);\n" + wrapper)

    mem, alive = mv._RUNTIME_MEM, '    if (inst == NULL || !inst->alive) x64_trap(st, "instance is NULL or freed");\n'
    window = "    if (addr - X64_TLS_WINDOW_BASE < X64_TLS_WINDOW_SIZE) "
    load, store = "X64_INLINE uint64_t x64_load_n(const X64State *st,", "    /* 1. Per-instance sparse mutable .data / .bss slices (lazy page allocation on write) */\n"
    reads = "    /* 1. Per-instance sparse mutable .data / .bss slices (reads NEVER allocate pages) */\n"
    mem = _once(mem, load, _MEMORY.lstrip("\n") + load)
    mem = _once(mem, alive + reads, alive + window + "return x64tls_load(inst, addr, n);\n" + reads)
    mem = _once(mem, alive + store, alive + window + "{ x64tls_store(inst, addr, v, n); return; }\n" + store)
    page = "        memcpy(pg, inst->ro_bytes + s->raw_off + page_start, (size_t)copy_len);\n"
    mem = _once(mem, page, page + _INDEX_IN_PAGE)
    step = "                dst += chunk;\n                cur += chunk;\n                rem -= chunk;\n"
    mv._RUNTIME_MEM = _once(mem, step, _INDEX_IN_LOAD + step)

    tail = linked._RUNTIME_TAIL
    start = tail.index("X64_INLINE void *x64a_writable_ptr(")
    loop = "    for (size_t i = 0; i < k_mut_slice_count; i++) {\n"
    body = tail[start:tail.index("\n}\n", start)]
    linked._RUNTIME_TAIL = tail[:start] + _once(body, loop, _ATOMIC + loop) + tail[start + len(body):]

    integ._ABI += _DRIVER
    call = integ._CALL_TYPE
    if not call.rstrip().endswith("#endif"):
        raise RuntimeError("upstream call type changed; tls-runtime/ must be reviewed")
    at_end = call.rindex("#endif")
    integ._CALL_TYPE = call[:at_end] + _LIFECYCLE_DECLARATIONS.lstrip("\n") + call[at_end:]

    cb.CombinedAnalyzer = TlsRuntimeAnalyzer
    for layer in (ct.ad, ct, pr, dp, at, ve, av):
        layer.Analyzer = TlsRuntimeAnalyzer
    for layer in (dp, at, ve, av):
        layer.ProbeAnalyzer = TlsRuntimeProbeAnalyzer
    return TlsRuntimeAnalyzer, DeferredAnalyzer, TlsRuntimeProbeAnalyzer


Analyzer, DeferredAnalyzer, ProbeAnalyzer = _install()


# ---------------------------------------------------------------- whole-image API

def _image(source: Source) -> PEImage:
    return source if isinstance(source, PEImage) else PEImage(source)


def _no_deferred_output(img, deferred: bool) -> None:
    """Output that could be compiled and run must contain its callbacks."""
    info = _cached(img)
    if deferred and isinstance(info, TLSInfo) and info.callbacks:
        raise LiftError([Issue(DEFERRED_ISSUE, r, "a TLS callback is deferred: this is analysis only and never gives a program")
                         for r in info.callbacks])


def _finish(res: Result, img) -> Result:
    info = get_tls_info(img)
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "tls_runtime", "api_version": API_VERSION, "address_values_api_version": av.API_VERSION,
        "tls_directory": info and info.to_dict(), "tls_callback_status": info.callback_status if info else "none",
        "tls_array_base": f"0x{TLS_ARRAY_BASE:x}", "tls_block_base": f"0x{TLS_BLOCK_BASE:x}", "teb_base": f"0x{TEB_BASE:x}",
        "tls_memory_model": "per_instance_guest_va_template_no_host_pointers"})


def check(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
          allow_callbacks_deferred: bool = False) -> List[Issue]:
    """Every reason translate() would refuse, including the TLS callbacks unless they are deferred."""
    with _deferral(allow_callbacks_deferred):
        return av.check(source, exports=exports, ranges=ranges)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]], *, allow_callbacks_deferred: bool = False) -> List[RangeReport]:
    """Per-range reports. Unless deferred, `callees` and `callee_issues` include the TLS callbacks."""
    with _deferral(allow_callbacks_deferred):
        return av.check_ranges(source, ranges)


def find_calls(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
               allow_callbacks_deferred: bool = False) -> List[Dict[str, object]]:
    with _deferral(allow_callbacks_deferred):
        return av.find_calls(source, exports=exports, ranges=ranges)


def opportunities(source: Source, ranges: Iterable[Tuple[int, int]], strict=None, *,
                  allow_callbacks_deferred: bool = False) -> List[Dict[str, object]]:
    with _deferral(allow_callbacks_deferred):
        return av.opportunities(source, ranges, strict=strict)


def check_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                      ranges: Sequence[Tuple[int, int]] = (), allow_callbacks_deferred: bool = False) -> List[Issue]:
    with _deferral(allow_callbacks_deferred):
        return av.check_conditional(source, rules, exports=exports, ranges=ranges)


def callback_report(source: Source) -> List[Dict[str, object]]:
    """One record per callback, in call order: can it and everything it calls be translated, and why not."""
    img = _image(source)
    info = get_tls_info(img)
    an = DeferredAnalyzer(img)
    out = []
    for n, rva in enumerate(info.callbacks if info else ()):
        issues = [i for f in an.closure([rva]) for i in f.issues]
        out.append({"index": n, "rva": f"0x{rva:x}", "compatible": not issues, "issues": [i.to_dict() for i in issues]})
    return out


def translate(source: Source, *, exports: Optional[Sequence[str]] = None, ranges: Sequence[Tuple[int, int]] = (),
              prefix: str = "tr_", header_name: str = "tls_runtime.h", optimize: bool = True,
              allow_callbacks_deferred: bool = False) -> Result:
    """All or nothing. Deferring callbacks is refused here when the image has any."""
    img = _image(source)
    _no_deferred_output(img, allow_callbacks_deferred)
    return _finish(av.translate(img, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize), img)


def translate_conditional(source: Source, rules: Rules, *, exports: Optional[Sequence[str]] = None,
                          ranges: Sequence[Tuple[int, int]] = (), prefix: str = "tr_", header_name: str = "tls_runtime.h",
                          optimize: bool = True, allow_callbacks_deferred: bool = False) -> Result:
    img = _image(source)
    _no_deferred_output(img, allow_callbacks_deferred)
    return _finish(av.translate_conditional(img, rules, exports=exports, ranges=ranges, prefix=prefix,
                                            header_name=header_name, optimize=optimize), img)


def _build(res: Result, c_files, out: pathlib.Path, flags) -> Result:
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def build(source: Source, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
          exports: Optional[Sequence[str]] = None, prefix: str = "tr_", flags: Sequence[str] = (), optimize: bool = True,
          allow_callbacks_deferred: bool = False) -> Result:
    """Link an arm64 executable. The C files include TRANSLATED_H. Nothing is written on refusal."""
    out = pathlib.Path(output)
    return _build(translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h", optimize=optimize,
                            allow_callbacks_deferred=allow_callbacks_deferred), c_files, out, flags)


def build_conditional(source: Source, rules: Rules, c_files: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path],
                      *, exports: Optional[Sequence[str]] = None, prefix: str = "tr_", flags: Sequence[str] = (),
                      optimize: bool = True, allow_callbacks_deferred: bool = False) -> Result:
    out = pathlib.Path(output)
    return _build(translate_conditional(source, rules, exports=exports, prefix=prefix, header_name=out.name + ".h",
                                        optimize=optimize, allow_callbacks_deferred=allow_callbacks_deferred), c_files, out, flags)


# ---------------------------------------------------------------- separate compilation

class _Backend:
    """This module, however it was imported."""
    def __getattr__(self, name):
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


@functools.lru_cache(maxsize=None)
def wide_entry():
    """The private wide_entry module behind program(); its LinkError reports missing functions."""
    we = _load_private("_tls_runtime_wide_entry", HERE.parent / "wide-entry" / "wide_entry.py")
    if we.API_VERSION not in _WIDE_ENTRY_VERSIONS:
        raise RuntimeError(f"wide-entry API {we.API_VERSION} has not been reviewed for tls-runtime/")
    return we


@functools.lru_cache(maxsize=None)
def _program_class():
    we = wide_entry()

    class Program(we.Program):
        """wide_entry.Program on this backend. With allow_callbacks_deferred and callbacks in the image it can plan, measure
        and compile units, but there is no runtime, support file or link for them."""

        def __init__(self, source, *, allow_callbacks_deferred: bool = False, analyzer_class=None, **options) -> None:
            img = _image(source)
            info = _cached(img)
            if isinstance(info, TLSValidationError):
                raise LiftError([Issue(info.code, 0, info.detail)])
            self.callbacks_deferred = bool(allow_callbacks_deferred and info and info.callbacks)
            self.tls_info = get_tls_info(img, allow_callbacks_deferred=allow_callbacks_deferred)
            if allow_callbacks_deferred:
                if analyzer_class is None:
                    analyzer_class = DeferredAnalyzer
                elif issubclass(analyzer_class, TlsRuntimeAnalyzer):
                    analyzer_class = type("Deferred" + analyzer_class.__name__, (analyzer_class,), {"tls_deferred": True})
                else:
                    raise ValueError("analyzer_class must be a subclass of tls_runtime.Analyzer")
            super().__init__(img, backend=_Backend(), analyzer_class=analyzer_class, **options)

        def _header(self) -> str:
            text = super()._header()
            if not self.callbacks_deferred:
                return text
            # another tag, so that these objects never link with those of a strict program
            old, self.tag = self.tag, hashlib.sha256(f"tls callbacks deferred\n{text}".encode()).hexdigest()[:16]
            return we.md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

        def runtime_source(self) -> str:
            _no_deferred_output(self.image, self.callbacks_deferred)
            text, old = super().runtime_source(), "    if (inst == NULL || !inst->alive || inst->stack == NULL) x64_trap_msg("
            return we.md._swap(text, old, "    x64tls_require_attached(inst);\n" + old, 2)      # normal and wide entries

        def support(self, *args, **options):
            _no_deferred_output(self.image, self.callbacks_deferred)
            return super().support(*args, **options)

        def link(self, objects, output, **options):
            _no_deferred_output(self.image, self.callbacks_deferred)
            m = super().link(objects, output, **options)
            m["tls_runtime"] = {"api_version": API_VERSION, "tls_directory": self.tls_info and self.tls_info.to_dict(),
                                "tls_callback_status": self.tls_info.callback_status if self.tls_info else "none"}
            out = pathlib.Path(output).resolve()
            out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
            return m

    return Program


TlsRuntimeAnalyzer = Analyzer


def program(source, **options):
    """wide_entry.Program (separate compilation, imports, heap, many arguments) with this backend.
    allow_callbacks_deferred=True: analysis without the TLS callbacks; such a program cannot be linked."""
    return _program_class()(source, **options)


# ---------------------------------------------------------------- command line

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image")
    ap.add_argument("--export", action="append", dest="exports")
    ap.add_argument("--cflag", action="append", default=[])
    ap.add_argument("--baseline", action="store_true", help="generate unoptimized code")
    ap.add_argument("--no-estimates", action="store_true", help="refuse rcp and rsqrt")
    ap.add_argument("--conditional", metavar="RULES.json")
    ap.add_argument("--allow-callbacks-deferred", action="store_true", help="analysis only: --check, --calls or --tls")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--calls", action="store_true")
    mode.add_argument("--tls", action="store_true", help="print the TLS directory and whether each callback can be translated")
    mode.add_argument("--output", metavar="FILE.c")
    mode.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"))
    o = ap.parse_args(argv)
    set_estimates(not o.no_estimates)
    defer = {"allow_callbacks_deferred": o.allow_callbacks_deferred}
    try:
        if o.tls:
            info, report = get_tls_info(_image(o.image), **defer), callback_report(o.image)
            print(json.dumps({"tls_directory": info and info.to_dict(), "callbacks": report}, indent=1))
            return int(not all(c["compatible"] for c in report))
        if o.calls:
            found = find_calls(o.image, exports=o.exports, **defer)
            print(json.dumps(found, indent=1))
            return int(not all(c["proven"] for c in found))
        rules = None
        if o.conditional:
            num = lambda v: int(v, 16) if isinstance(v, str) and re.fullmatch(r"0x[0-9a-fA-F]+", v) else v  # noqa: E731
            rules = {num(k): [num(t) for t in v] for k, v in json.loads(pathlib.Path(o.conditional).read_text()).items()}
        if o.check:
            issues = check(o.image, exports=o.exports, **defer) if rules is None else \
                check_conditional(o.image, rules, exports=o.exports, **defer)
            print("\n".join(map(str, issues)) or ("compatible" if rules is None else "compatible with these rules"))
            return int(bool(issues))
        path = pathlib.Path(o.output or o.build[0])
        opts = dict(exports=o.exports, header_name=(path.stem if o.output else path.name) + ".h", optimize=not o.baseline, **defer)
        res = translate(o.image, **opts) if rules is None else translate_conditional(o.image, rules, **opts)
        if o.output:
            res.write(path)
        else:
            _build(res, o.build[1:], path, o.cflag)
    except (LiftError, PEError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
