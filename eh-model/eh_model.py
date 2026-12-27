#!/usr/bin/env python3
"""registry_v3.Program that can run C++ cleanups: a throw destroys the objects of every frame it leaves, in the order of the tables.

    prog = Program("x.dll", eh_model=True)                # otherwise used like registry_v3.Program
    prog = Program("x.dll")                               # exactly registry_v3.Program
    report("x.dll")                                       # the exception tables of a file, checked, and why a function is refused

Supported: clang/MSVC C++ tables of __CxxFrameHandler3 with cleanups only. The exception is caught by the host, through the
additional entry <prefix>try_<name>(); any other entry stops the program at the throw, before any cleanup, like an unhandled one.
Guest catch blocks, SEH, rethrow, exceptions that need a destructor or copy constructor and all other handlers are refused.
See README.md.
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
_V3_VERSIONS = {"1.0"}
EH_ISSUE = "eh_unsupported"                                 # tables that are valid, but outside this model
HANDLER = ("vcruntime140.dll", "__CxxFrameHandler3")
FUNCINFO_MAGIC, MAX_STATES, MAX_IPS = 0x19930522, 4096, 65536
UNW_CHAININFO = 4

# The emission of calls, the shape of entries and the checks of unwind data come from here. registry_v3.py pins what it edits itself.
REVIEWED = {
    "registry-v3/registry_v3.py": "c567833d038d08a1737b83e3353df18cc848c3dbbb1bd6a1b8ca967938ae1d3e",
    "registry-v2/registry_v2.py": "3ed7ff7c08fb749fb6e6dfc77dc70079dda3ba443aeab468c77ca08e1face522",
    "unwind-trap/unwind_trap.py": "c2ca76c11291b12908dffd581c0f3be49d1ac8640c62f7c789bee9619d4bbdf7",
    "frame-stack/frame_stack.py": "48f414c37c0a55bab9e69fb7fbd59583a4cc0bfd5910b05e967460021b4e14f9",
    "tls-runtime/tls_runtime.py": "2acc4c3b881da52ae58f1c452171df9e52ac5fba77648322acf1728afb41f439",
    "win32-imports/win32_imports.py": "6be4374508fc8b19700d0020634d579b542fc837c595f1cc6615631f0b14d231",
    "wide-entry/wide_entry.py": "bcfc30952d5829e6ed9b446d4b19afd5f42d6f7433155dbb710d73cd5f73a280",
    "heap/heap.py": "ca7302cfb42f9d63a3ca9ad8642edfd4e3f5f286659018c35e6daeb58048da98",
    "imports/imports.py": "6a30c2fc2ffc31a083bfff0b5ee74e94ae673aaed9a83027517a490bbc1d4a3c",
    "modules/modules.py": "b8101e7c712a6d28df7368de78d0207a0e896a18304a68b5393acbd27135260d",
    "integrated/translate.py": "697275857a011b28a1fbeae2ffb060c2d593b41013d0eb9a6155b45c47a764b3",
}


def _private_v3():
    spec = importlib.util.spec_from_file_location("_eh_model_registry_v3", ROOT / "registry-v3" / "registry_v3.py")
    mod = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if mod.API_VERSION not in _V3_VERSIONS:
        raise RuntimeError(f"registry-v3 API {mod.API_VERSION} has not been reviewed for eh-model/")
    return mod


v3 = _private_v3()                                          # our own copy, without ISA layers
md, ut, PEImage, PEError, LinkError, LiftError, Issue = v3.md, v3.ut, v3.PEImage, v3.ut.PEError, v3.LinkError, v3.LiftError, v3.Issue
BadUnwind = ut.BadUnwind


# ---------------------------------------------------------------- exception tables

class Unsupported(Exception):
    """Valid as far as it was read, but not in the supported subset."""


class EhFunction(NamedTuple):
    """One function with cleanups. States are numbers of its unwind map; -1 means that nothing is left to destroy."""
    rva: int
    end: int
    depth: int                                              # rsp at entry - rsp in the body; the body's rsp is the establisher frame
    frame: Optional[Tuple[str, int]]                        # (register, what it holds above the establisher frame)
    unwind: Tuple[Tuple[int, int], ...]                     # state -> (next state, RVA of the cleanup or 0)
    ips: Tuple[Tuple[int, int], ...]                        # (RVA, state from there on), ascending

    def state_at(self, address: int) -> int:
        """State for a return address, as the C++ runtime looks it up: the last entry at or below it."""
        n = bisect.bisect_right([a for a, _ in self.ips], address)
        return self.ips[n - 1][1] if n else -1

    def cleanups(self, state: int) -> List[Tuple[int, int]]:
        """(state, cleanup) in the order in which they run when an exception leaves the function from this state."""
        out = []
        while state != -1:
            to, action = self.unwind[state]
            if action:
                out.append((state, action))
            state = to
        return out

    @property
    def funclets(self) -> List[int]:
        return sorted({a for _, a in self.unwind if a})


_REGS = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()


class EhIndex:
    """Reads and checks the tables of one image. Nothing in them is trusted: every address, size and order is checked."""

    def __init__(self, image, imports=None) -> None:
        self.image, self.unwind = image, ut.UnwindIndex(image)
        self.imports = v3.im.read_imports(image) if imports is None else imports

    def _words(self, rva: int, count: int, what: str) -> Tuple[int, ...]:
        if rva & 3 or not rva:
            raise BadUnwind(f"{what} at 0x{rva:x} is missing or not aligned")
        return struct.unpack(f"<{count}i", self.unwind._bytes(rva, 4 * count))

    def handler_name(self, rva: int) -> Optional[Tuple[str, Optional[str]]]:
        """The import behind an exception handler, if it is a plain import thunk."""
        with contextlib.suppress(PEError):
            code = self.image.read(rva, 6)
            if code[:2] == b"\xff\x25":
                imp = self.imports.get(rva + 6 + struct.unpack_from("<i", code, 2)[0])
                if imp is not None:
                    return imp.dll, imp.name
        return None

    def _frame(self, rf) -> Tuple[int, Optional[Tuple[str, int]]]:
        """Size of the fixed frame and the frame register, from unwind codes that UnwindIndex.info() accepted."""
        _, prolog, count, reg = self.unwind._bytes(rf.unwind, 4)
        raw, at, total, below = self.unwind._bytes(rf.unwind + 4, 2 * count), 0, 0, None
        while at < len(raw):
            op, info = raw[at + 1] & 15, raw[at + 1] >> 4
            size, slots = 0, {0: 1, 1: 2 + info, 2: 1, 3: 1, 4: 2, 5: 3, 6: 1, 8: 2, 9: 3}[op]
            if op == 0:
                size = 8
            elif op == 1:
                size = struct.unpack_from("<I", raw, at + 2)[0] if info else 8 * struct.unpack_from("<H", raw, at + 2)[0]
            elif op == 2:
                size = 8 * info + 8
            elif op == 3:
                if below is not None:
                    raise BadUnwind("the frame register is set twice")
                below = total                               # codes are listed from the end of the prologue
            total, at = total + size, at + 2 * slots
        if (below is None) != (reg & 15 == 0):
            raise BadUnwind("the frame register is named but never set, or set but not named")
        if below:
            raise Unsupported("the stack still moves after the frame register is set")
        return total, None if below is None else (_REGS[reg & 15], 16 * (reg >> 4))

    def _funclet(self, rva: int, owner) -> None:
        self.unwind._code(rva, rva + 1, "cleanup")
        rf = self.image.runtime_function(rva)
        if rf is None or rf.begin != rva or rf == owner:
            raise BadUnwind(f"cleanup 0x{rva:x} is not a function of its own")
        if self.unwind.info(rf).flags:
            raise Unsupported(f"cleanup 0x{rva:x} has a handler or is split itself")

    def function(self, rf) -> EhFunction:
        """The checked tables behind a .pdata entry with a handler. Raises BadUnwind or Unsupported."""
        info = self.unwind.info(rf)
        if info.handler is None:
            raise Unsupported("no exception handler")
        name = self.handler_name(info.handler)
        if name != HANDLER:
            raise Unsupported(f"handler {'!'.join(map(str, name)) if name else 'inside the image'}, only {HANDLER[1]} is modeled")
        depth, frame = self._frame(rf)
        count = self.unwind._bytes(rf.unwind, 4)[2]
        at, = self._words(rf.unwind + 4 + 2 * (count + 1 & ~1) + 4, 1, "address of the function data")
        magic, states, umap, tries, tmap, nips, ipmap, help_, specs, flags = self._words(at, 10, "function data")
        if magic & 0xFFFFFFFF != FUNCINFO_MAGIC:
            raise Unsupported(f"function data of kind 0x{magic & 0xFFFFFFFF:x}")
        if tries or tmap:
            raise Unsupported("the function has try blocks")
        if specs or flags != 1:
            raise Unsupported(f"exception specification or flags 0x{flags & 0xFFFFFFFF:x}")
        if not 0 < states <= MAX_STATES or not 0 < nips <= MAX_IPS:
            raise BadUnwind(f"{states} states and {nips} address ranges")
        if help_ & 7 or not 0 <= help_ <= depth - 8:
            raise BadUnwind(f"the unwind help slot {help_} is outside the frame")
        words = self._words(umap, 2 * states, "unwind map")
        unwind = tuple(zip(words[::2], words[1::2]))
        for n, (to, action) in enumerate(unwind):
            if not -1 <= to < n:                            # so it ends, and an outer object is never destroyed first
                raise BadUnwind(f"state {n} leads to state {to}")
            if action:
                self._funclet(action & 0xFFFFFFFF, rf)
        words = self._words(ipmap, 2 * nips, "address map")
        ips = tuple(zip(words[::2], words[1::2]))
        ranges = [(rf.begin, rf.end)] + [(f.begin, f.end) for _, a in unwind if a for f in [self.image.runtime_function(a)]]
        for n, (ip, state) in enumerate(ips):
            if not any(a <= ip <= b for a, b in ranges) or n and ip <= ips[n - 1][0]:
                raise BadUnwind(f"entry {n} of the address map is out of order or outside the function")
            if not -1 <= state < states:
                raise BadUnwind(f"entry {n} of the address map has state {state}")
        return EhFunction(rf.begin, rf.end, depth, frame, unwind, ips)


# ---------------------------------------------------------------- analysis of the code

class Analyzer(v3.Analyzer):
    """Accepts a function with a handler if its tables are supported and every call has the frame that they describe."""

    def __init__(self, image) -> None:
        super().__init__(image)
        self.eh_index, self.eh_functions = EhIndex(image), {}

    def _bounds(self, rva: int):
        end, covered, bad = super()._bounds(rva)
        out = []
        for i in bad:
            if i.code == "exception_handler":
                try:
                    self.eh_functions[rva] = self.eh_index.function(self.image.runtime_function(rva))
                except BadUnwind as exc:
                    out.append(Issue("bad_unwind", rva, str(exc)))
                except Unsupported as exc:
                    out.append(Issue(EH_ISSUE, rva, str(exc)))
            else:
                out.append(i)
        return end, covered, out

    def _flow(self, fn) -> None:
        super()._flow(fn)
        eh = self.eh_functions.get(fn.rva)
        if eh is None or fn.issues:
            return
        if getattr(fn, "ut_fragments", None):
            fn.issues.append(Issue(EH_ISSUE, fn.rva, "a split function with cleanups"))
        for r, insn in sorted(fn.insns.items()):
            if insn.mnemonic != "call" or r not in fn.states:
                continue
            stack = fn.states[r][0]
            if not stack.exact or stack.lo != eh.depth:
                fn.issues.append(Issue(EH_ISSUE, r, f"rsp depth is {stack}, but the unwind data says {eh.depth}"))
            elif eh.frame and stack.depth_of(eh.frame[0]) != eh.depth - eh.frame[1]:
                fn.issues.append(Issue(EH_ISSUE, r, f"{eh.frame[0]} is not proven to be the frame register of the unwind data"))


# ---------------------------------------------------------------- generated code

EH_IMPORTS = {
    ("vcruntime140.dll", "_CxxThrowException"): "X64M(eh_throw)(ctx, rsp);",
    ("vcruntime140.dll", "__std_terminate"): 'x64_trap(ctx, "std::terminate called by the guest");',
}
_FIELDS = """
    uint64_t eh_object, eh_info;   /* the exception on its way: guest addresses of the object and its ThrowInfo */
    uint64_t eh_rsp;               /* where it was thrown; cleanups run below */
    uint32_t eh_state, eh_cleanups;
} X64MutInstance;"""
_DECLARATIONS = """
/* ---- C++ exceptions, see ../eh-model ----
 * After every call: UNWIND means that the callee was left by an exception. Then the frame runs its cleanups and is left too. */
enum { X64_EH_NONE, X64_EH_CATCH, X64_EH_UNWIND, X64_EH_CLEANUP };    /* CATCH: the host waits for one */
#define X64_EH_LEFT(st) __builtin_expect((st)->inst->eh_state == X64_EH_UNWIND, 0)
void X64M(eh_throw)(X64State *ctx, uint64_t rsp);
__attribute__((cold)) void X64M(eh_cleanup)(X64State *ctx, uint8_t *mem, uint64_t frame, void (*funclet)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t));
"""
_HOST_TYPE = """#ifndef X64_EH_EXCEPTION_DEFINED
#define X64_EH_EXCEPTION_DEFINED
#define X64_EH_MAX 64
typedef struct X64EhException {
    uint32_t caught, cleanups;     /* 1 if the call ended by an exception; how many cleanups ran */
    uint32_t types, size;          /* number of types it can be caught as; bytes of the object */
    char     type[X64_EH_MAX];     /* decorated name of the thrown type, ".H" for int */
    uint8_t  bytes[X64_EH_MAX];    /* the object */
    uint64_t object;               /* its guest address, no longer valid */
} X64EhException;
#endif
"""
_RUNTIME = """
/* ---- C++ exceptions ---- */
#define X64_EH_IMAGE 0x%xULL
#define X64_EH_RA 0xDEADBEEFCAFEE700ULL            /* return address of a cleanup */
#define X64_EH_JUNK 0xE7E7E7E7E7E7E7E7ULL
static uint32_t eh_u32(const X64State *c, uint64_t at) { return (uint32_t)x64_load_n(c, at, 4); }
/* Reads the ThrowInfo and the object. Everything goes through the usual memory checks. */
static void eh_describe(const X64State *c, uint64_t object, uint64_t info, X64EhException *out) {
    memset(out, 0, sizeof *out);
    if (!info) x64_trap_msg("rethrow: outside the exception model");
    if (eh_u32(c, info) & ~3u || eh_u32(c, info + 8)) x64_trap_msg("throw with unknown attributes: outside the exception model");
    if (eh_u32(c, info + 4)) x64_trap_msg("exception object with a destructor: outside the exception model");
    const uint64_t list = X64_EH_IMAGE + eh_u32(c, info + 12);
    out->types = eh_u32(c, list);
    if (!out->types || out->types > 64) x64_trap_msg("malformed ThrowInfo");
    const uint64_t type = X64_EH_IMAGE + eh_u32(c, list + 4), name = X64_EH_IMAGE + eh_u32(c, type + 4) + 16;
    out->size = eh_u32(c, type + 20);
    if (eh_u32(c, type + 24)) x64_trap_msg("exception object with a copy constructor: outside the exception model");
    if (!out->size || out->size > X64_EH_MAX) x64_trap_msg("exception object is too large for the exception model");
    for (uint32_t i = 0; (out->type[i] = (char)x64_load_n(c, name + i, 1)); i++)
        if (i + 2 > X64_EH_MAX) x64_trap_msg("exception type name is too long for the exception model");
    for (uint32_t i = 0; i < out->size; i++) out->bytes[i] = (uint8_t)x64_load_n(c, object + i, 1);
    out->object = object;
}
/* First phase: is there a handler? Only then does anything run. rsp: at the entry of _CxxThrowException. */
void X64M(eh_throw)(X64State *ctx, uint64_t rsp) {
    X64MutInstance *inst = ctx->inst;
    X64EhException what;
    if (inst->eh_state == X64_EH_CLEANUP) x64_trap_msg("exception thrown during a cleanup (std::terminate)");
    if (inst->eh_state == X64_EH_NONE) x64_trap_msg("unhandled guest exception, no cleanup has run");
    if (inst->eh_state != X64_EH_CATCH) x64_trap_msg("damaged exception state");
    eh_describe(ctx, ctx->rcx, ctx->rdx, &what);
    inst->eh_object = ctx->rcx; inst->eh_info = ctx->rdx; inst->eh_rsp = rsp;
    inst->eh_state = X64_EH_UNWIND;
}
/* One cleanup, called as the C++ runtime does: rdx is the frame it belongs to. The dead frames below that one stay as they are until
 * the exception is caught, because the exception object is in them; so the cleanup runs below the throw. No other register has a
 * defined value, and the nonvolatile ones must come back. */
void X64M(eh_cleanup)(X64State *ctx, uint8_t *mem, uint64_t frame, void (*funclet)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)) {
    X64MutInstance *inst = ctx->inst;
    if (inst->eh_state != X64_EH_UNWIND) x64_trap_msg("damaged exception state");
    if (frame < inst->eh_rsp) x64_trap_msg("cleanup of a frame below the throw");
    const uint64_t rsp = inst->eh_rsp - 48;          /* return address, 32 bytes of shadow space, alignment */
    inst->eh_state = X64_EH_CLEANUP;
    memset(ctx, 0xE7, sizeof *ctx);
    ctx->inst = inst; ctx->mem = mem; ctx->rsp = rsp; ctx->rdx = frame;
    x64_store_n(ctx, rsp, X64_EH_RA, 8);
    funclet(ctx, mem, rsp, X64_EH_RA);
    const uint64_t nv[8] = {ctx->rbx, ctx->rbp, ctx->rsi, ctx->rdi, ctx->r12, ctx->r13, ctx->r14, ctx->r15};
    int ok = inst->eh_state == X64_EH_CLEANUP;
    for (int i = 0; i < 8; i++) ok &= nv[i] == X64_EH_JUNK;
    for (int i = 6; i < 16; i++) ok &= vminvq_u8(vceqq_u8(vreinterpretq_u8_f32(ctx->ymm[i].lo), vdupq_n_u8(0xE7))) != 0;
    if (!ok) x64_trap_msg("cleanup did not keep the nonvolatile registers");
    inst->eh_cleanups++;
    inst->eh_state = X64_EH_UNWIND;
}
"""
_ENTER_BODY = "    ctx->inst = inst;\n    body(ctx, inst->stack, ctx->rsp, X64_HOST_RA);\n"
_NOTIFY = "        inst->ctx.inst = inst;\n"
_CATCH_BODY = """    ctx->inst = inst;
    const X64State caller = *ctx;                    /* what the unwinder restores for the frame that catches */
    memset(out, 0, sizeof *out);
    inst->eh_cleanups = 0;
    inst->eh_state = X64_EH_CATCH;
    body(ctx, inst->stack, ctx->rsp, X64_HOST_RA);
    if (inst->eh_state == X64_EH_UNWIND) {
        eh_describe(ctx, inst->eh_object, inst->eh_info, out);
        out->caught = 1; out->cleanups = inst->eh_cleanups;
        *ctx = caller;
        ctx->rax = 0;
    } else if (inst->eh_state != X64_EH_CATCH) x64_trap_msg("damaged exception state");
    inst->eh_state = X64_EH_NONE;
"""
_RETURNED = "    st->rsp += 8;\n"
_CALL = re.compile(r"^    /\* 0x([0-9a-f]+): call [^\n]*\*/\n(.*?)^    st->rsp \+= 8;\n", re.M | re.S)
_PUSH = re.compile(r"^    x64_spush64\(st, 0x([0-9a-f]+)ULL\);\n", re.M)
_COMMENT = re.compile(r"^    /\* 0x[0-9a-f]+: call ", re.M)


@contextlib.contextmanager
def _mapped():
    """The two imports have a native version while a Program with eh_model=True is made or makes a unit."""
    table = v3.im.SUPPORTED
    if EH_IMPORTS.keys() & table.keys():
        raise RuntimeError("imports of the exception runtime are already mapped; eh-model/ must be reviewed")
    table.update(EH_IMPORTS)
    try:
        yield
    finally:
        for k in EH_IMPORTS:
            del table[k]


def changed_sources() -> List[str]:
    """Reviewed files that are different now."""
    return [f for f, sha in REVIEWED.items() if hashlib.sha256((ROOT / f).read_bytes()).hexdigest() != sha]


def _refuse(options) -> None:
    """eh_model=True only with what was reviewed for it. trap_insns belongs to it: compilers put int3 behind a throw."""
    fixed = {**v3.Options()._asdict(), "trap_insns": True, "optimize": True, "enable_tls": True, "allow_callbacks_deferred": False}
    wrong = sorted(k for k, need in fixed.items() if k in options and bool(options[k]) != need)
    wrong += [k for k in ("backend", "rules", "analyzer_class") if options.get(k) is not None]
    if v3.ISA_LAYERS or tuple(v3.options()) != tuple(v3.Options()):
        wrong.append("a changed registry-v3 instance")
    if wrong:
        raise ValueError(f"eh_model=True cannot be combined with this setting of {', '.join(wrong)}")
    changed = changed_sources()
    if changed:
        raise RuntimeError(f"changed since they were reviewed for eh-model/: {', '.join(changed)}")


class Program(v3.Program):
    """registry_v3.Program; with eh_model=True also C++ cleanups. Objects made with and without it do not link with each other."""

    def __init__(self, source, *, eh_model: bool = False, **options) -> None:
        if type(eh_model) is not bool:
            raise TypeError("eh_model must be True or False")
        self.eh_model = eh_model
        if not eh_model:
            super().__init__(source, **options)
            return
        _refuse(options)
        with _mapped():
            super().__init__(source, **{**options, "trap_insns": True, "analyzer_class": Analyzer})

    def _glue(self, imp):
        if not self.eh_model or (imp.dll, imp.name) not in EH_IMPORTS:
            return super()._glue(imp)
        with _mapped():
            return super()._glue(imp)

    def _make(self, start: int, end: Optional[int] = None):
        unit = super()._make(start, end)
        if not self.eh_model or not isinstance(unit, md.Unit) or start in self.imports:
            return unit
        eh, text = self._an.eh_functions.get(start), unit.c_source
        calls = len(_COMMENT.findall(text))
        if calls != text.count(_RETURNED) or calls != len(_CALL.findall(text)):
            raise RuntimeError("the generated calls look different; eh-model/ must be reviewed")

        def leave(m) -> str:
            back = _PUSH.findall(m.group(2))
            if len(back) != 1:
                raise RuntimeError("the generated calls look different; eh-model/ must be reviewed")
            state = eh.state_at(int(back[0], 16) - self.image.image_base) if eh else -1
            todo = eh.cleanups(state) if eh else []
            if not todo:
                return m.group(0) + "    if (X64_EH_LEFT(st)) return;\n"
            return m.group(0) + "    if (X64_EH_LEFT(st)) {\n" + "".join(
                f"        X64M(eh_cleanup)(ctx, mem, st->rsp, {self.symbol(a)});    /* state {s} */\n" for s, a in todo) + "        return;\n    }\n"

        text = _CALL.sub(leave, text)
        if eh is None:
            return dataclasses.replace(unit, c_source=text)
        used = {a for a in eh.funclets if f"{self.symbol(a)});" in text}       # a cleanup that no call can reach is not needed
        text = md._swap(text, "uint64_t rsp, uint64_t ra) {\n",
                        f"uint64_t rsp, uint64_t ra) {{\n    /* fn 0x{start:x}: C++ cleanups, {len(eh.unwind)} states, {len(eh.funclets)} funclets */\n")
        return dataclasses.replace(unit, c_source=text, requires=tuple(sorted({*unit.requires, *used})))

    def _header(self) -> str:
        text = super()._header()
        if not self.eh_model:
            return text
        text = md._swap(text, "\n} X64MutInstance;", _FIELDS)
        text = md._swap(text, "\n#ifndef X64M_RUNTIME\n", _DECLARATIONS + "\n#ifndef X64M_RUNTIME\n")
        key = f"eh_model {API_VERSION}\n{text}{_HOST_TYPE}{_RUNTIME}{_CATCH_BODY}{sorted(EH_IMPORTS.items())}"
        old, self.tag = self.tag, hashlib.sha256(key.encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    _CATCH_ARGS = "(X64MutInstance *inst, IntegratedCall *call, void (*body)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t), X64EhException *out)"

    def runtime_source(self) -> str:
        text = super().runtime_source()
        if not self.eh_model:
            return text
        found = re.findall(r"^void X64M\(enter\)\(.*?^\}\n", text, re.M | re.S)
        if len(found) != 1:
            raise RuntimeError("the entry function looks different; eh-model/ must be reviewed")
        catch = md._swap(found[0], found[0][:found[0].index(" {\n")], f"int X64M(enter_catch){self._CATCH_ARGS}")
        catch = md._swap(catch, _ENTER_BODY, _CATCH_BODY)                       # keeps every check of the ordinary entry
        catch = catch[:-2] + "    return (int)out->caught;\n}\n"
        text = md._swap(text, _ENTER_BODY, "    inst->eh_state = X64_EH_NONE;\n" + _ENTER_BODY, 2)        # enter and enter_wide
        text = md._swap(text, _NOTIFY, "        inst->eh_state = X64_EH_NONE;\n" + _NOTIFY)               # TLS callbacks
        return text + "\n" + _HOST_TYPE + _RUNTIME % self.image.image_base + catch

    def _entry_files_wide(self, std, wide, prefix, wide_prefix):
        c, h = super()._entry_files_wide(std, wide, prefix, wide_prefix)
        if self.eh_model:
            args = "X64MutInstance *inst, IntegratedCall *call, X64EhException *out"
            c += f"{_HOST_TYPE}int X64M(enter_catch){self._CATCH_ARGS};\n" + "".join(
                f"int {prefix}try_{n}({args}) {{ return X64M(enter_catch)(inst, call, {self.symbol(r)}, out); }}\n" for n, r in std.items())
            h += _HOST_TYPE + "/* As the entry of the same name, but the host catches: 1 = left by an exception, 0 = returned. */\n" + "".join(
                f"int {prefix}try_{n}({args});\n" for n in std)
        return c, h

    def link(self, objects, output, **options):
        m = super().link(objects, output, **options)
        if self.eh_model:
            used, funclets = {}, set()
            for o in map(pathlib.Path, objects):
                text = o.with_suffix(".c").read_text()
                used.update((f"0x{f}", {"states": int(s), "funclets": int(n)})
                            for f, s, n in re.findall(r"/\* fn 0x([0-9a-f]+): C\+\+ cleanups, (\d+) states, (\d+) funclets \*/", text))
                funclets |= set(re.findall(r"X64M\(eh_cleanup\)\(ctx, mem, st->rsp, x64m_[0-9a-f]+_fn_([0-9a-f]+)\)", text))
            m["eh_model"] = {"api_version": API_VERSION, "functions": used, "cleanups_linked": sorted(f"0x{f}" for f in funclets),
                             "caught_by": "host only", "registry_v3_nonthrowing_eh": False}
            out = pathlib.Path(output).resolve()
            out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def program(source, **options) -> Program:
    return Program(source, **options)


# ---------------------------------------------------------------- report

def report(source) -> Dict[str, object]:
    """The tables of every function with a handler. "supported" is about the tables; plan() also checks the code."""
    img = source if isinstance(source, PEImage) else PEImage(source)
    index, functions, none = EhIndex(img), [], 0
    for rf in img.runtime_functions:
        rec: Dict[str, object] = {"rva": f"0x{rf.begin:x}"}
        try:
            info = index.unwind.info(rf)
            if info.handler is None:
                none += 1
                continue
            name = index.handler_name(info.handler)
            rec["handler"] = "!".join(map(str, name)) if name else f"0x{info.handler:x}"
            eh = index.function(rf)
            rec.update(supported=True, frame_size=eh.depth, frame_register=eh.frame and list(eh.frame),
                       unwind_map=[[to, f"0x{a:x}" if a else None] for to, a in eh.unwind], address_map=[[f"0x{a:x}", s] for a, s in eh.ips])
        except (BadUnwind, PEError) as exc:
            rec.update(supported=False, damaged=True, reason=str(exc))
        except Unsupported as exc:
            rec.update(supported=False, damaged=False, reason=str(exc))
        functions.append(rec)
    return {"api_version": API_VERSION, "functions_without_handler": none, "functions": functions}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: eh_model.py FILE    prints its exception tables as JSON")
    print(json.dumps(report(sys.argv[1]), indent=1))
