#!/usr/bin/env python3
"""Linked Win64 PE -> C11 (arm64) static translator: internal calls + immutable data.

Instruction semantics come from ../pilot/lift_x86_64.py (loaded as a private, unmodified
module instance). This file adds what a *linked* image needs: function discovery from the
export table, .pdata and call targets, RIP-relative data validation, static Win64 stack
proof, and faster generated code. See README.md.

    image  = PEImage("x.dll")
    report = check_ranges(image, [(start_rva, end_rva), ...])   # never raises for bad ranges
    result = lift_linked(image, exports=[...], ranges=[...])     # raises LinkedLiftError
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib.util
import json
import pathlib
import re
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from pe_image import PEError, PEImage, Section  # noqa: E402


def _load_pilot():
    spec = importlib.util.spec_from_file_location("_linked_pilot", HERE.parent / "pilot" / "lift_x86_64.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    inner = mod._mem_addr_expr

    def mem_addr(insn, op, fn_name):
        if op.mem.base and insn.reg_name(op.mem.base) == "rip" and not op.mem.segment:
            return f"(0x{insn.address + insn.size + op.mem.disp:x}ULL)"  # target already validated
        return inner(insn, op, fn_name)

    mod._mem_addr_expr = mem_addr
    return mod


pilot = _load_pilot()
cs = pilot.cs_x86

API_VERSION = "1.0"
STACK_BASE = 0x7FF000000000
STACK_SIZE = 0x10000
MAX_FRAME = STACK_SIZE // 2
MAX_FUNCTIONS = 4096
MAX_FUNCTION_BYTES = 1 << 20
MAX_DATA_BYTES = 8 << 20
WRAPPER_ARGS = 8
ARG_LIMIT = 0x28 + (WRAPPER_ARGS - 4) * 8

_REGS = tuple(pilot._GPR_NAMES)
_NONVOLATILE = {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"}
_READ_ONLY_OP0 = {"cmp", "test", "push", "mul", "div", "idiv"}
_IMPLICIT_AX_DX = {"mul", "div", "idiv"}
CF, PF, AF, ZF, SF, OF = 1, 2, 4, 8, 16, 32
ALL_FLAGS = 63
_CC_READS = {"o": OF, "no": OF, "b": CF, "ae": CF, "e": ZF, "ne": ZF, "be": CF | ZF, "a": CF | ZF,
             "s": SF, "ns": SF, "p": PF, "np": PF, "l": SF | OF, "ge": SF | OF,
             "le": ZF | SF | OF, "g": ZF | SF | OF}
_FUSABLE = {"b", "ae", "e", "ne", "be", "a", "l", "ge", "le", "g"}


@dataclasses.dataclass(frozen=True)
class Issue:
    code: str
    rva: int
    detail: str

    def to_dict(self) -> Dict[str, object]:
        return {"code": self.code, "rva": f"0x{self.rva:x}", "detail": self.detail}


class LinkedLiftError(Exception):
    def __init__(self, issues: Sequence[Issue]) -> None:
        self.issues = tuple(issues)
        super().__init__("; ".join(f"{i.code} at 0x{i.rva:x}: {i.detail}" for i in self.issues[:8]))


@dataclasses.dataclass
class Function:
    """Analysis of one function. Safe to translate only when `issues` is empty."""
    rva: int
    end: int
    issues: List[Issue] = dataclasses.field(default_factory=list)
    insns: Dict[int, object] = dataclasses.field(default_factory=dict)
    calls: Dict[int, int] = dataclasses.field(default_factory=dict)  # insn rva -> target rva
    tails: Dict[int, int] = dataclasses.field(default_factory=dict)
    data: Set[int] = dataclasses.field(default_factory=set)          # referenced RVAs
    states: Dict[int, tuple] = dataclasses.field(default_factory=dict)
    stmts: Dict[int, List[str]] = dataclasses.field(default_factory=dict)
    depth: int = 0       # deepest rsp below entry
    reach: int = 8       # highest byte touched above entry rsp
    touched: Set[str] = dataclasses.field(default_factory=set)
    written: Set[str] = dataclasses.field(default_factory=set)

    @property
    def targets(self) -> List[int]:
        return sorted(set(self.calls.values()) | set(self.tails.values()))


@dataclasses.dataclass(frozen=True)
class RangeReport:
    start_rva: int
    end_rva: int
    compatible: bool       # the range and everything it calls can be translated
    self_compatible: bool  # the range alone has no issue
    issues: Tuple[Issue, ...]
    callee_issues: Tuple[Issue, ...]
    callees: Tuple[int, ...]
    data_refs: Tuple[int, ...]
    instruction_count: int
    opcode_counts: Dict[str, int]

    def to_dict(self) -> Dict[str, object]:
        d = dataclasses.asdict(self)
        d["issues"] = [i.to_dict() for i in self.issues]
        d["callee_issues"] = [i.to_dict() for i in self.callee_issues]
        for k in ("start_rva", "end_rva"):
            d[k] = f"0x{d[k]:x}"
        for k in ("callees", "data_refs"):
            d[k] = [f"0x{v:x}" for v in d[k]]
        return d


def _cc_of(mnem: str) -> Optional[str]:
    for prefix, table in (("j", pilot._JCC_MNEMONICS), ("cmov", pilot._CMOV_MNEMONICS), ("set", pilot._SETCC_MNEMONICS)):
        if mnem in table:
            return pilot._COND_CODES[mnem[len(prefix):]]
    return None


def _is_nop(insn) -> bool:
    return insn.mnemonic == "nop" or bytes(insn.bytes) == b"\x66\x90"


def _flag_reads(m: str) -> int:
    cc = _cc_of(m)
    return _CC_READS[cc] if cc else CF if m in ("adc", "sbb") else 0


def _flag_step(insn, undef: int, kind) -> Tuple[int, object]:
    """Which flags hold an architecturally defined value after insn, and whether they are a plain compare."""
    m, ops = insn.mnemonic, insn.operands
    if m in ("cmp", "sub"):
        return 0, ops[0].size * 8
    if m in ("add", "adc", "sbb", "neg"):
        return 0, None
    if m in ("inc", "dec"):
        return undef & CF, None
    if m in ("and", "or", "xor", "test"):
        return AF, None
    if m in ("imul", "mul"):
        return ZF | SF | PF | AF, None
    if m in ("div", "idiv"):
        return ALL_FLAGS, None
    if m in ("shl", "sal", "shr", "sar", "rol", "ror"):
        bits = ops[0].size * 8
        rot = m in ("rol", "ror")
        if len(ops) == 2 and ops[1].type != cs.X86_OP_IMM:
            return undef | OF | (0 if rot else AF), None  # count may be 0: older flags survive
        n = (ops[1].imm if len(ops) == 2 else 1) & (63 if bits == 64 else 31)
        if n == 0:
            return undef, kind
        new = 0 if n == 1 else OF
        if rot:
            return (undef & ~(CF | OF)) | new, None
        return new | AF | (CF if n >= bits else 0), None
    return undef, kind


class Analyzer:
    """Caches per-function analysis of one image."""

    def __init__(self, image: PEImage) -> None:
        self.image = image
        self.functions: Dict[int, Function] = {}
        self._md = pilot._make_disassembler()

    # ---- discovery ----
    def _bounds(self, rva: int) -> Tuple[int, bool, List[Issue]]:
        """(end bound, covered by .pdata, issues) for a function entry."""
        img, bad = self.image, []
        sect = img.section_at(rva)
        if sect is None or not sect.is_code:
            return rva, False, [Issue("bad_target", rva, "not inside an executable section")]
        if sect.flags & 0x80000000:
            return rva, False, [Issue("writable_code", rva, "code section is writable")]
        limit = sect.rva + sect.raw_size
        rf = img.runtime_function(rva)
        if rf is None:
            nxt = img.next_function_begin(rva)
            return min(limit, nxt if nxt is not None else limit, rva + MAX_FUNCTION_BYTES), False, bad
        if rf.begin != rva:
            bad.append(Issue("bad_target", rva, f"inside function 0x{rf.begin:x}, not at its start"))
        try:
            flags = img.read(rf.unwind, 1)[0]
        except PEError:
            flags = 0
        if flags & 7 not in (1, 2):
            bad.append(Issue("bad_unwind", rva, "unreadable or unknown unwind info"))
        elif flags >> 3 & 4:
            bad.append(Issue("chained_unwind", rva, "split function fragment"))
        elif flags >> 3:
            bad.append(Issue("exception_handler", rva, "function has an exception/unwind handler"))
        if rf.end > limit or rf.end - rf.begin > MAX_FUNCTION_BYTES:
            bad.append(Issue("bad_target", rva, "function is not fully file-backed or is too large"))
        return rf.end, True, bad

    def function(self, rva: int) -> Function:
        fn = self.functions.get(rva)
        if fn is None:
            end, covered, bad = self._bounds(rva)
            fn = self.functions[rva] = Function(rva, end, list(bad))
            if not bad:
                self._decode(fn)
                if not fn.issues:
                    self._flow(fn)
                if not fn.issues:
                    self._translate(fn)
                if not covered and not fn.issues:
                    self._check_leaf(fn)
        return fn

    def closure(self, roots: Iterable[int]) -> List[Function]:
        seen: Dict[int, Function] = {}
        todo = list(roots)
        while todo:
            rva = todo.pop()
            if rva in seen:
                continue
            fn = seen[rva] = self.function(rva)
            if len(seen) > MAX_FUNCTIONS:
                raise LinkedLiftError([Issue("closure_limit", rva, f"more than {MAX_FUNCTIONS} reachable functions")])
            todo.extend(t for t in fn.targets if t not in seen)
        return [seen[r] for r in sorted(seen)]

    # ---- per function passes ----
    def _decode(self, fn: Function) -> None:
        img, base = self.image, self.image.image_base
        code = img.read(fn.rva, fn.end - fn.rva)
        owner: Dict[int, int] = {}
        todo = [fn.rva]

        def bad(code_: str, detail: str) -> None:
            fn.issues.append(Issue(code_, rva, detail))

        while todo:
            rva = todo.pop()
            while rva not in fn.insns:
                if not fn.rva <= rva < fn.end:
                    bad("bad_flow", "control flow runs past the end of the function")
                    break
                off = rva - fn.rva
                insn = next(self._md.disasm(code[off:off + 15], base + rva, 1), None)
                if insn is None:
                    bad("invalid_bytes", code[off:off + 8].hex())
                    break
                if any(owner.get(b, rva) != rva for b in range(rva, rva + insn.size)):
                    bad("overlapping_code", "instruction overlaps another decoded instruction")
                    break
                for b in range(rva, rva + insn.size):
                    owner[b] = rva
                fn.insns[rva] = insn
                self._check_operands(fn, rva, insn)
                m, ops = insn.mnemonic, insn.operands
                nxt = rva + insn.size
                branch = m == "jmp" or m == "call" or m in pilot._JCC_MNEMONICS
                if branch and insn.prefix[2] == 0x66:
                    bad("unsupported", "operand-size prefix on a branch")
                    break
                if branch and ops[0].type != cs.X86_OP_IMM:
                    bad("indirect_branch", f"{m} {insn.op_str}")
                    if m == "jmp":
                        break
                elif branch:
                    target = ops[0].imm - base
                    if m == "call":
                        fn.calls[rva] = target
                    elif fn.rva <= target < fn.end and target != fn.rva:
                        todo.append(target)
                    elif target == fn.rva and m != "call":
                        todo.append(target)  # loop to entry; _flow proves the stack agrees
                    else:
                        fn.tails[rva] = target
                    if m == "jmp":
                        break
                if m == "ret":
                    break
                rva = nxt
        for site, target in list(fn.calls.items()) + list(fn.tails.items()):
            sect = img.section_at(target) if target >= 0 else None
            if sect is None or not sect.is_code:
                fn.issues.append(Issue("bad_target", site, f"branch to 0x{target & (1 << 64) - 1:x} is not internal code"))
                fn.calls.pop(site, None), fn.tails.pop(site, None)

    def _check_operands(self, fn: Function, rva: int, insn) -> None:
        img, m = self.image, insn.mnemonic

        def bad(code: str, detail: str) -> None:
            fn.issues.append(Issue(code, rva, f"{m} {insn.op_str}: {detail}"))

        if _is_nop(insn):
            return
        if m not in pilot.SUPPORTED_MNEMONICS or insn.prefix[0] in (0xF0, 0xF2, 0xF3):
            bad("unsupported", "instruction is outside the integer subset")
            return
        if img.has_base_reloc(rva, rva + insn.size):
            bad("absolute_address", "instruction holds a load-address-dependent value")
        for i, op in enumerate(insn.operands):
            if op.type != cs.X86_OP_MEM:
                continue
            mem = op.mem
            if insn.prefix[3] == 0x67 and not (m == "lea" and insn.operands[0].size <= 4):
                bad("unsupported", "32-bit address size")  # pilot does not wrap these addresses
            if mem.segment:
                bad("unsupported", "segment override")
            if not mem.base and not mem.index and m != "lea":
                bad("absolute_address", "absolute memory operand")
            if m == "pop":
                bad("unsupported", "pop to memory")
            if not mem.base or insn.reg_name(mem.base) != "rip":
                continue
            if m in ("call", "jmp"):
                continue  # reported as indirect_branch
            target = rva + insn.size + mem.disp
            size = 1 if m == "lea" else op.size
            writes = i == 0 and m not in _READ_ONLY_OP0 and not (m == "imul" and len(insn.operands) == 1)
            why = self._data_problem(target, size)
            if why:
                bad(*why)
            elif writes and m != "lea":
                bad("data_write", f"write to read-only data at 0x{target:x}")
            else:
                fn.data.add(target)

    def _data_problem(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
        sect = self.image.section_at(rva) if rva >= 0 else None
        if sect is None:
            return "unknown_data", f"0x{rva & (1 << 64) - 1:x} is not inside a section"
        if sect.is_code:
            return "code_address", f"0x{rva:x} is in executable section {sect.name}"
        if not sect.is_immutable:
            return "mutable_data", f"0x{rva:x} is in writable or non-data section {sect.name}"
        if not any(a <= rva and rva + size <= b for a, b in self.image.immutable_regions(sect)):
            return "loader_data", f"0x{rva:x} is patched by the loader or crosses a section end"
        return None

    def _flow(self, fn: Function) -> None:
        """Prove rsp and flag state at every instruction. State: (rsp depth, undefined flags, compare width)."""
        states, todo = fn.states, [(fn.rva, (0, ALL_FLAGS, None))]

        def bad(rva: int, code: str, detail: str) -> None:
            fn.issues.append(Issue(code, rva, detail))

        while todo:
            rva, new = todo.pop()
            old = states.get(rva)
            if old is not None:
                if old[0] != new[0]:
                    return bad(rva, "stack_mismatch", f"rsp depth is {old[0]} or {new[0]} here")
                new = (new[0], old[1] | new[1], old[2] if old[2] == new[2] else None)
                if new == old:
                    continue
            states[rva] = new
            insn = fn.insns[rva]
            depth, undef, kind = new
            m, ops = insn.mnemonic, insn.operands
            if _is_nop(insn):
                todo.append((rva + insn.size, new))
                continue
            if _flag_reads(m) & undef:
                return bad(rva, "undefined_flags", f"{m} depends on flags with no defined value")
            for i, op in enumerate(ops):
                if op.type != cs.X86_OP_MEM or m == "lea" or not op.mem.base:
                    continue
                if insn.reg_name(op.mem.base) == "rsp" and not op.mem.index:
                    off = op.mem.disp - depth
                    if op.mem.disp < 0:
                        return bad(rva, "stack_access", "access below rsp")
                    if i == 0 and m not in _READ_ONLY_OP0 and -op.size < off < 8:
                        return bad(rva, "stack_access", "write over the return address")
                    fn.reach = max(fn.reach, off + op.size)
            if m == "ret":
                if depth:
                    bad(rva, "stack_mismatch", f"ret with {depth} bytes still on the stack")
                    return
                continue
            if m == "push":
                depth += 8
            elif m == "pop":
                depth -= 8
            elif m in ("sub", "add") and ops[0].type == cs.X86_OP_REG and insn.reg_name(ops[0].reg) == "rsp" \
                    and ops[1].type == cs.X86_OP_IMM:
                depth += ops[1].imm if m == "sub" else -ops[1].imm
            elif m == "lea" and insn.reg_name(ops[0].reg) == "rsp" and ops[1].mem.base \
                    and insn.reg_name(ops[1].mem.base) == "rsp" and not ops[1].mem.index:
                depth -= ops[1].mem.disp
            elif m == "call":
                if depth % 16 != 8 or depth < 40:
                    return bad(rva, "stack_abi", f"call with depth {depth}: misaligned or no 32-byte shadow space")
                fn.depth = max(fn.depth, depth + 8)
                undef, kind = ALL_FLAGS, None
            if depth < 0 or depth > MAX_FRAME or depth % 8:
                return bad(rva, "stack_mismatch", f"rsp depth {depth} is out of range")
            fn.depth = max(fn.depth, depth)
            if rva in fn.tails and depth:
                return bad(rva, "stack_mismatch", f"tail jump with {depth} bytes still on the stack")
            undef, kind = _flag_step(insn, undef, kind)
            state = (depth, undef, kind)
            if (m == "jmp" or m in pilot._JCC_MNEMONICS) and rva not in fn.tails:
                todo.append((ops[0].imm - self.image.image_base, state))
            if m != "jmp":
                todo.append((rva + insn.size, state))
        if fn.reach > MAX_FRAME:
            bad(fn.rva, "stack_access", "stack argument area is too large")

    def _translate(self, fn: Function) -> None:
        base = self.image.image_base
        addrs = {i.address for i in fn.insns.values()}
        for rva in sorted(fn.insns):
            insn = fn.insns[rva]
            m = insn.mnemonic
            if _is_nop(insn) or m in ("call", "jmp", "ret") or rva in fn.tails:
                fn.stmts[rva] = []
                continue
            try:
                out = pilot._lift_single_instruction(insn, f"fn_{fn.rva:x}", base + fn.rva, base + fn.end,
                                                     addrs, {}, {}, [])
            except pilot.LiftError as exc:
                fn.issues.append(Issue("unsupported", rva, getattr(exc, "reason", str(exc))))
                continue
            text = "\n".join(out)
            fn.touched |= set(re.findall(r"st->(r\w+)", text))
            written = set(re.findall(r"st->(r\w+) = ", text))
            if m in _IMPLICIT_AX_DX or (m == "imul" and len(insn.operands) == 1):
                written |= {"rax", "rdx"}
            fn.written |= written
            fn.touched |= written
            if "rsp" in written and not (
                    m in ("add", "sub") and insn.operands[1].type == cs.X86_OP_IMM and insn.operands[0].size == 8
                    or m == "lea" and insn.operands[0].size == 8 and insn.operands[1].mem.base
                    and insn.reg_name(insn.operands[1].mem.base) == "rsp" and not insn.operands[1].mem.index):
                fn.issues.append(Issue("dynamic_stack", rva, f"{m} {insn.op_str}: rsp is not statically known"))
            fn.stmts[rva] = out

    def _check_leaf(self, fn: Function) -> None:
        """Win64: code without .pdata must be a leaf that leaves rsp and nonvolatile registers alone."""
        if fn.calls or fn.depth or fn.written & (_NONVOLATILE | {"rsp"}):
            fn.issues.append(Issue("no_unwind", fn.rva, "no .pdata entry, but the code is not a Win64 leaf"))

    # ---- public checks ----
    def check_range(self, start: int, end: int) -> RangeReport:
        own: List[Issue] = []
        fn: Optional[Function] = None
        callee_issues: List[Issue] = []
        sect = self.image.section_at(start) if isinstance(start, int) and start >= 0 else None
        if sect is None or not isinstance(end, int) or end <= start or end > sect.end:
            own.append(Issue("bad_range", start if isinstance(start, int) else 0, "not a range inside one section"))
        else:
            fn = self.function(start)
            own += fn.issues
            if not own:
                last = max(r + i.size for r, i in fn.insns.items())
                rf = self.image.runtime_function(start)
                last = rf.end if rf else last
                if end < last:
                    own.append(Issue("bad_range", start, f"range cuts the function, which ends at 0x{last:x}"))
                elif not self._is_padding(last, end):
                    own.append(Issue("bad_range", last, "range continues past the function into other bytes"))
            try:
                callee_issues = [i for f in self.closure([start]) if f is not fn for i in f.issues]
            except LinkedLiftError as exc:
                callee_issues = list(exc.issues)
        counts: Dict[str, int] = {}
        for i in fn.insns.values() if fn else ():
            counts[i.mnemonic] = counts.get(i.mnemonic, 0) + 1
        return RangeReport(start, end, not own and not callee_issues, not own, tuple(own), tuple(callee_issues),
                           tuple(fn.targets) if fn else (), tuple(sorted(fn.data)) if fn else (),
                           sum(counts.values()), dict(sorted(counts.items())))

    def _is_padding(self, start: int, end: int) -> bool:
        if start == end:
            return True
        if end - start > 4096:
            return False
        code = self.image.read(start, end - start)
        pos = 0
        while pos < len(code):
            if code[pos] in (0x00, 0xCC):
                pos += 1
                continue
            insn = next(self._md.disasm(code[pos:pos + 15], 0, 1), None)
            if insn is None or not _is_nop(insn):
                return False
            pos += insn.size
        return True


def check_ranges(source: Union[PEImage, str, pathlib.Path, bytes],
                 ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    """Report, for each (start_rva, end_rva), whether it can be translated and why not.

    Raises PEError only when the file itself is unusable."""
    an = Analyzer(source if isinstance(source, PEImage) else PEImage(source))
    return [an.check_range(a, b) for a, b in ranges]


# ---------------------------------------------------------------- code generation

_RUNTIME_HEAD = r"""/* Auto-generated by static-recomp/linked/lift_linked.py -- DO NOT EDIT */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define X64_STACK_BASE 0x%xULL
#define X64_STACK_SIZE 0x%xULL
#define X64_INLINE __attribute__((unused, always_inline)) static inline

typedef struct X64State {
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint8_t  cf, pf, af, zf, sf, of;
    uint64_t fa, fb;     /* operands of the last cmp/sub */
    uint8_t *mem;        /* guest stack */
} X64State;

__attribute__((noreturn, cold, noinline, unused)) static void x64_trap_msg(const char *reason) {
    fprintf(stderr, "x64 linked runtime trap: %%s\n", reason);
    abort();
}
#define x64_trap(st, reason) x64_trap_msg(reason)
"""

_RUNTIME_MEM = r"""
X64_INLINE uint64_t x64_load_n(const X64State *st, uint64_t addr, uint64_t n) {
    uint64_t v = 0, o = addr - X64_STACK_BASE;
    if (o <= X64_STACK_SIZE - n) { memcpy(&v, st->mem + o, n); return v; }
%s    x64_trap(st, "load outside guest stack and immutable data");
}
X64_INLINE void x64_store_n(X64State *st, uint64_t addr, uint64_t v, uint64_t n) {
    uint64_t o = addr - X64_STACK_BASE;
    if (o > X64_STACK_SIZE - n) x64_trap(st, "store outside guest stack");
    memcpy(st->mem + o, &v, n);
}
/* rsp-relative accesses proven in range by the check at function entry */
X64_INLINE uint64_t x64_sload_n(const X64State *st, uint64_t addr, uint64_t n) {
    uint64_t v = 0;
    memcpy(&v, st->mem + (addr - X64_STACK_BASE), n);
    return v;
}
X64_INLINE void x64_sstore_n(X64State *st, uint64_t addr, uint64_t v, uint64_t n) {
    memcpy(st->mem + (addr - X64_STACK_BASE), &v, n);
}
#define X64_ACCESS(B) \
    X64_INLINE uint64_t x64_load##B(const X64State *st, uint64_t a) { return x64_load_n(st, a, B / 8); } \
    X64_INLINE uint64_t x64_sload##B(const X64State *st, uint64_t a) { return x64_sload_n(st, a, B / 8); } \
    X64_INLINE void x64_store##B(X64State *st, uint64_t a, uint64_t v) { x64_store_n(st, a, v, B / 8); } \
    X64_INLINE void x64_sstore##B(X64State *st, uint64_t a, uint64_t v) { x64_sstore_n(st, a, v, B / 8); }
X64_ACCESS(8) X64_ACCESS(16) X64_ACCESS(32) X64_ACCESS(64)
X64_INLINE void x64_push64(X64State *st, uint64_t v) { st->rsp -= 8; x64_store64(st, st->rsp, v); }
X64_INLINE uint64_t x64_pop64(X64State *st) { uint64_t v = x64_load64(st, st->rsp); st->rsp += 8; return v; }
X64_INLINE void x64_spush64(X64State *st, uint64_t v) { st->rsp -= 8; x64_sstore64(st, st->rsp, v); }
X64_INLINE uint64_t x64_spop64(X64State *st) { uint64_t v = x64_sload64(st, st->rsp); st->rsp += 8; return v; }
"""

_RUNTIME_TAIL = r"""
/* cmp/sub that also keeps its operands, so conditions compile to one native compare */
X64_INLINE uint64_t x64_subf(X64State *st, uint64_t a, uint64_t b, int bits) {
    st->fa = a & x64_mask(bits); st->fb = b & x64_mask(bits);
    return x64_sub(st, a, b, bits);
}
#define X64_S(v, bits) ((int64_t)((v) << (64 - (bits))) >> (64 - (bits)))
#define X64_FUSED(cc, expr) X64_INLINE int x64_fused_##cc(const X64State *st, int bits) { (void)bits; return expr; }
X64_FUSED(b,  st->fa <  st->fb) X64_FUSED(ae, st->fa >= st->fb)
X64_FUSED(e,  st->fa == st->fb) X64_FUSED(ne, st->fa != st->fb)
X64_FUSED(be, st->fa <= st->fb) X64_FUSED(a,  st->fa >  st->fb)
X64_FUSED(l,  X64_S(st->fa, bits) <  X64_S(st->fb, bits)) X64_FUSED(ge, X64_S(st->fa, bits) >= X64_S(st->fb, bits))
X64_FUSED(le, X64_S(st->fa, bits) <= X64_S(st->fb, bits)) X64_FUSED(g,  X64_S(st->fa, bits) >  X64_S(st->fb, bits))
/* 128/64 division only when the dividend really needs 128 bits */
X64_INLINE void x64_div_fast(X64State *st, uint64_t src, int bits) {
    if (bits == 64 && st->rdx == 0 && src != 0) {
        uint64_t n = st->rax; st->rax = n / src; st->rdx = n % src;
    } else x64_div(st, src, bits);
}
X64_INLINE void x64_idiv_fast(X64State *st, uint64_t src, int bits) {
    int64_t n = (int64_t)st->rax, d = (int64_t)src;
    if (bits == 64 && (int64_t)st->rdx == n >> 63 && d != 0 && d != -1) {
        st->rax = (uint64_t)(n / d); st->rdx = (uint64_t)(n % d);
    } else x64_idiv(st, src, bits);
}

static _Thread_local X64State x64_tls_state;
static _Thread_local _Alignas(16) uint8_t x64_tls_stack[X64_STACK_SIZE];
"""

_WRAPPER = r"""
uint64_t %(name)s(%(params)s) {
    X64State *ctx = &x64_tls_state;
    uint8_t *mem = x64_tls_stack;
%(clear)s    const uint64_t rsp = X64_STACK_BASE + X64_STACK_SIZE - 0x108ULL;  /* rsp %% 16 == 8 at entry */
    uint8_t *frame = mem + (X64_STACK_SIZE - 0x108ULL);
    const uint64_t frame_init[] = {X64_HOST_RA, 0, 0, 0, 0, a4, a5, a6, a7};  /* return, 32-byte shadow, args 5-8 */
    memcpy(frame, frame_init, sizeof(frame_init));
#ifdef X64_CHECK_ABI
    x64_abi_prepare(ctx, frame);
#endif
    ctx->rcx = a0; ctx->rdx = a1; ctx->r8 = a2; ctx->r9 = a3; ctx->rsp = rsp; ctx->mem = mem;
    %(body)s(ctx, mem, rsp, X64_HOST_RA);
#ifdef X64_CHECK_ABI
    x64_abi_verify(ctx, frame);
#endif
    return ctx->rax;
}
"""

_ABI_CHECK = r"""#define X64_HOST_RA 0xDEADBEEFCAFE0000ULL
#ifdef X64_CHECK_ABI
static void x64_abi_prepare(X64State *c, uint8_t *frame) {
    memset(c, 0xA5, sizeof(*c));  /* junk in every volatile register */
    c->rbx = 0xB1; c->rbp = 0xB2; c->rsi = 0xB3; c->rdi = 0xB4;
    c->r12 = 0xB5; c->r13 = 0xB6; c->r14 = 0xB7; c->r15 = 0xB8;
    memset(frame + 0x48, 0xC3, 0x108 - 0x48);
}
static void x64_abi_verify(const X64State *c, const uint8_t *frame) {
    if (c->rbx != 0xB1 || c->rbp != 0xB2 || c->rsi != 0xB3 || c->rdi != 0xB4 ||
        c->r12 != 0xB5 || c->r13 != 0xB6 || c->r14 != 0xB7 || c->r15 != 0xB8)
        x64_trap_msg("Win64 nonvolatile register not preserved");
    for (int i = 0x48; i < 0x108; i++)
        if (frame[i] != 0xC3) x64_trap_msg("caller frame overwritten");
}
#endif
"""


def _pilot_alu() -> str:
    """The pilot's ALU/flag/condition helpers, without its state struct and memory model."""
    text = pilot._runtime_preamble()
    a, b = "X64_INLINE uint64_t x64_mask(", "X64_INLINE uint64_t x64_load_n("
    c = "X64_INLINE uint64_t x64_add("
    if any(text.count(k) != 1 for k in (a, b, c)):
        raise RuntimeError("pilot runtime layout changed; linked/ must be reviewed")
    return text[text.index(a):text.index(b)] + text[text.index(c):]


def _emit_function(fn: Function, by_rva: Dict[int, Function], deep: Dict[int, Set[str]], base: int, opt: bool) -> str:
    regs = [r for r in _REGS if r in fn.touched and r != "rsp"]
    out = [f"static void fn_{fn.rva:x}(X64State *restrict ctx, uint8_t *restrict mem, uint64_t rsp, uint64_t ra) {{"]

    def sync(names: Iterable[str], to_ctx: bool) -> List[str]:
        fmt = "ctx->{0} = st->{0};" if to_ctx else "st->{0} = ctx->{0};"
        s = " ".join(fmt.format(r) for r in regs if r in names)
        return [s] if opt and s else []

    if opt:
        out.append("    X64State regs, *const st = &regs;")
        out.append("    st->mem = mem; st->rsp = rsp;")
        out.append("    st->cf = st->pf = st->af = st->zf = st->sf = st->of = 0; st->fa = st->fb = 0; (void)ctx;")
        out += ["    " + s for s in sync(regs, False)]
        out.append(f"    if (rsp - (X64_STACK_BASE + {fn.depth}ULL) > X64_STACK_SIZE - {fn.depth + fn.reach}ULL) "
                   'x64_trap(st, "guest stack exhausted");')
    else:
        out.append("    X64State *const st = ctx; (void)mem; (void)rsp;")

    def leave(callee: int) -> str:
        return f"fn_{callee:x}(ctx, mem, st->rsp, ra); return;"

    pop = "x64_spop64" if opt else "x64_pop64"
    push = "x64_spush64" if opt else "x64_push64"
    labels = {i.operands[0].imm - base for r, i in fn.insns.items()
              if (i.mnemonic == "jmp" or i.mnemonic in pilot._JCC_MNEMONICS) and r not in fn.tails}
    for rva in sorted(fn.insns):
        insn = fn.insns[rva]
        m = insn.mnemonic
        kind = fn.states[rva][2]
        if rva in labels:
            out.append(f"L_{base + rva:x}: ;")
        if _is_nop(insn):
            continue
        out.append(f"    /* 0x{rva:x}: {m} {insn.op_str} */")
        cc = _cc_of(m)
        cond = f"x64_cond_{cc}(st)"
        if opt and kind and cc in _FUSABLE:
            cond = f"x64_fused_{cc}(st, {kind})"
        if m == "ret":
            stmts = [f'if ({pop}(st) != ra) x64_trap(st, "return address changed");', *sync(fn.written, True), "return;"]
        elif rva in fn.calls:
            t = fn.calls[rva]
            shared = deep[t]
            ret = f"0x{base + rva + insn.size:x}ULL"
            stmts = [f"{push}(st, {ret});", *sync(fn.written & shared, True),
                     f"fn_{t:x}(ctx, mem, st->rsp, {ret});", *(["st->rsp += 8;"] if opt else []), *sync(shared, False)]
        elif rva in fn.tails:
            stmts = [*sync(fn.written, True), leave(fn.tails[rva])]
            if m != "jmp":
                stmts = [f"if ({cond}) {{", *("    " + s for s in stmts), "}"]
        elif m == "jmp":
            stmts = [f"goto L_{insn.operands[0].imm:x};"]
        else:
            stmts = [s.replace(f"x64_cond_{cc}(st)", cond) for s in fn.stmts[rva]] if cc else list(fn.stmts[rva])
            if opt:
                if any(o.type == cs.X86_OP_MEM and o.mem.base and not o.mem.index and insn.reg_name(o.mem.base) == "rsp"
                       for o in insn.operands):
                    stmts = [re.sub(r"x64_(load|store)(\d+)\(st, \(st->rsp", r"x64_s\1\2(st, (st->rsp", s) for s in stmts]
                stmts = [s.replace("x64_push64(", "x64_spush64(").replace("x64_pop64(", "x64_spop64(")
                         .replace("x64_div(", "x64_div_fast(").replace("x64_idiv(", "x64_idiv_fast(") for s in stmts]
                if m in ("cmp", "sub"):
                    stmts = [s.replace("x64_sub(", "x64_subf(") for s in stmts]
        out += ["    " + s for s in stmts]
    out.append("}")
    return "\n".join(out)


@dataclasses.dataclass(frozen=True)
class LinkedResult:
    c_source: str
    h_source: str
    manifest: Dict[str, object]


def lift_linked(source: Union[PEImage, str, pathlib.Path, bytes], *, exports: Optional[Sequence[str]] = None,
                ranges: Sequence[Tuple[int, int]] = (), prefix: str = "lifted_", header_name: str = "lifted.h",
                optimize: bool = True) -> LinkedResult:
    """Translate exports (default: all, unless ranges are given) and everything they call.

    All or nothing: any issue in the closure raises LinkedLiftError. Host callers pass eight
    uint64_t in Win64 order (rcx, rdx, r8, r9, then stack slots); rax is returned."""
    img = source if isinstance(source, PEImage) else PEImage(source)
    an = Analyzer(img)
    roots: Dict[str, int] = {}
    issues: List[Issue] = []
    for name in exports if exports is not None else (() if ranges else sorted(img.exports)):
        if name not in img.exports:
            issues.append(Issue("no_export", 0, f"{name!r} is not a code export"))
            continue
        cname = prefix + re.sub(r"[^A-Za-z0-9_]", "_", name)
        roots[cname if cname not in roots else f"{cname}_{img.exports[name]:x}"] = img.exports[name]
    for a, b in ranges:
        rep = an.check_range(a, b)
        issues += rep.issues
        roots[f"{prefix}sub_{a:x}"] = a
    if not roots and not issues:
        issues.append(Issue("no_roots", 0, "nothing to translate"))
    fns = an.closure(roots.values()) if not issues else []
    issues += [i for f in fns for i in f.issues]
    by_rva = {f.rva: f for f in fns}
    if not issues:
        for rva in sorted(set(roots.values())):  # stack arguments read by the root or its tail callees
            seen, todo = set(), [rva]
            while todo:
                f = by_rva[todo.pop()]
                if f.rva not in seen:
                    seen.add(f.rva)
                    todo += f.tails.values()
                    if f.reach > ARG_LIMIT:
                        issues.append(Issue("too_many_args", rva, f"reads more than {WRAPPER_ARGS} arguments"))
    regions: List[Tuple[int, int]] = []
    if not issues:
        refs = {d for f in fns for d in f.data}
        for sect in {img.section_at(d) for d in refs}:
            regions += [(a, b) for a, b in img.immutable_regions(sect) if any(a <= d < b for d in refs)]
        regions.sort()
        if sum(b - a for a, b in regions) > MAX_DATA_BYTES:
            issues.append(Issue("data_limit", regions[0][0], f"more than {MAX_DATA_BYTES} bytes of immutable data"))
        if img.image_base + img.image_size > STACK_BASE and img.image_base < STACK_BASE + STACK_SIZE:
            issues.append(Issue("address_conflict", 0, "image overlaps the guest stack addresses"))
    if issues:
        raise LinkedLiftError(issues)

    deep = {f.rva: set(f.touched) for f in fns}  # registers used by a function or anything below it
    changed = True
    while changed:
        changed = False
        for f in fns:
            merged = deep[f.rva].union(*(deep[t] for t in f.targets))
            if merged != deep[f.rva]:
                deep[f.rva], changed = merged, True

    parts = [_RUNTIME_HEAD % (STACK_BASE, STACK_SIZE)]
    loads = ""
    for a, b in regions:
        blob = img.read(a, b - a)
        rows = ",\n".join("    " + ",".join(map(str, blob[i:i + 24])) for i in range(0, len(blob), 24))
        parts.append(f"static const _Alignas(16) uint8_t x64_ro_{a:x}[{b - a}] = {{\n{rows}\n}};")
        loads += (f"    o = addr - 0x{img.image_base + a:x}ULL;\n"
                  f"    if (n <= {b - a}ULL && o <= {b - a}ULL - n) {{ memcpy(&v, x64_ro_{a:x} + o, n); return v; }}\n")
    parts += [_RUNTIME_MEM % loads, _pilot_alu(), _RUNTIME_TAIL, _ABI_CHECK]
    parts += [f"static void fn_{f.rva:x}(X64State *restrict ctx, uint8_t *restrict mem, uint64_t rsp, uint64_t ra);"
              for f in fns]
    parts += [_emit_function(f, by_rva, deep, img.image_base, optimize) for f in fns]
    params = ", ".join(f"uint64_t a{i}" for i in range(WRAPPER_ARGS))
    clear = "" if optimize else "    memset(mem, 0, X64_STACK_SIZE); memset(ctx, 0, sizeof(*ctx));  /* as pilot/win64 */\n"
    parts += [_WRAPPER % {"name": n, "params": params, "body": f"fn_{r:x}", "clear": clear} for n, r in roots.items()]

    guard = re.sub(r"\W", "_", header_name).upper()
    header = "\n".join(["/* Auto-generated by static-recomp/linked/lift_linked.py -- DO NOT EDIT */", f"#ifndef {guard}",
                        f"#define {guard}", "#include <stdint.h>", *(f"uint64_t {n}({params});" for n in roots),
                        "#endif", ""])
    opcodes: Dict[str, int] = {}
    for f in fns:
        for i in f.insns.values():
            opcodes[i.mnemonic] = opcodes.get(i.mnemonic, 0) + 1
    manifest = {
        "api_version": API_VERSION, "source": img.source, "image_base": f"0x{img.image_base:x}", "optimized": optimize,
        "entry_points": {n: f"0x{r:x}" for n, r in roots.items()},
        "total_instructions": sum(opcodes.values()), "opcode_counts": dict(sorted(opcodes.items())),
        "immutable_data": [{"rva": f"0x{a:x}", "size": b - a, "section": img.section_at(a).name} for a, b in regions],
        "functions": [{"rva": f"0x{f.rva:x}", "end": f"0x{f.end:x}", "instructions": len(f.insns),
                       "calls": [f"0x{t:x}" for t in sorted(set(f.calls.values()))],
                       "tail_calls": [f"0x{t:x}" for t in sorted(set(f.tails.values()))],
                       "data_refs": [f"0x{d:x}" for d in sorted(f.data)], "max_stack": f.depth} for f in fns],
    }
    return LinkedResult("\n".join(parts), header, manifest)


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Linked Win64 PE -> C translator / range compatibility checker")
    p.add_argument("--input", required=True)
    p.add_argument("--output", help="write C here (header and manifest next to it)")
    p.add_argument("--exports", help="comma-separated export names (default: all)")
    p.add_argument("--prefix", default="lifted_")
    p.add_argument("--baseline", action="store_true", help="emit unoptimized code, for comparison")
    p.add_argument("--check", metavar="START-END", action="append", help="check a hex RVA range; prints JSON")
    a = p.parse_args(argv)
    if bool(a.output) == bool(a.check):
        p.error("use exactly one of --output and --check")
    try:
        if a.check:
            try:
                ranges = [tuple(int(v, 16) for v in r.split("-", 1)) for r in a.check]
                reps = check_ranges(a.input, [(s, e) for s, e in ranges])
            except ValueError:
                p.error("ranges look like 1000-1030")
            print(json.dumps([r.to_dict() for r in reps], indent=2))
            return 0 if all(r.compatible for r in reps) else 1
        out = pathlib.Path(a.output)
        res = lift_linked(a.input, exports=a.exports.split(",") if a.exports else None, prefix=a.prefix,
                          header_name=out.with_suffix(".h").name, optimize=not a.baseline)
    except (PEError, LinkedLiftError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    out.write_text(res.c_source)
    out.with_suffix(".h").write_text(res.h_source)
    out.with_suffix(".json").write_text(json.dumps(res.manifest, indent=2) + "\n")
    print(f"{out.name}: {len(res.manifest['functions'])} functions, {res.manifest['total_instructions']} instructions, "
          f"{sum(d['size'] for d in res.manifest['immutable_data'])} data bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
