#!/usr/bin/env python3
"""Separate compilation: one translated guest function per unit, many units per native program.

../dispatch translates a function only together with everything it calls. Here a function is translated by itself; each callee
becomes an undefined symbol that another arm64 object file must define. A program that lacks one does not link.

    prog  = Program("x.exe")                          # backend: ../dispatch/dispatch.py or any module with its API
    unit  = prog.unit(0x1000)                         # Unit; raises LiftError when this function itself is unsupported
    obj   = prog.compile([unit], "out/fn_1000.o")     # Mach-O with undefined symbols for its callees
    exe   = prog.link([obj, ...], "out/app", entries=["start"], c_files=["harness.c"])     # LinkError if anything is missing
    plan  = prog.plan(["start"])                      # units reachable from the entries, and the functions that are refused
    for r in prog.measure(ranges): ...                # one record per range, compiled in batches; not strict coverage
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
ABI_VERSION = 1
DEFAULT_BACKEND = HERE.parent / "dispatch" / "dispatch.py"
Path = Union[str, pathlib.Path]


class LinkError(Exception):
    """The objects do not form a complete program. .missing: {function RVA: [objects that need it]}, .problems: other reasons."""

    def __init__(self, missing: Dict[int, List[str]], problems: Sequence[str] = ()) -> None:
        self.missing, self.problems = dict(missing), list(problems)
        super().__init__("; ".join(self.problems + [
            f"function 0x{r:x} is not linked, needed by {', '.join(w)}" for r, w in sorted(self.missing.items())]))


def load_backend(path: Path = DEFAULT_BACKEND):
    """Load a translator module privately; sys.path and modules others imported are put back."""
    path = pathlib.Path(path).resolve()
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(f"_modules_backend_{path.stem}", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        sys.path.insert(0, str(path.parent))
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    return mod


def argument_rules(backend, image, exports: Sequence[str]) -> Dict[int, List[int]]:
    """Targets the backend proves only by knowing every caller. A single unit does not know its callers, so there they become
    rules: checked at run time and marked conditional. Pass the result, with any rules of your own, to Program(rules=...)."""
    return {int(c["call"], 16): [int(t, 16) for t in c["targets"]]
            for c in backend.find_calls(image, exports=exports) if c.get("proven") and c.get("kind") == "argument"}


@dataclasses.dataclass(frozen=True)
class Unit:
    rva: int
    end: int
    symbol: str
    c_source: str                       # definition only; needs the program's guest header
    requires: Tuple[int, ...]           # RVAs of the functions that must be linked in
    impossible: Tuple[int, ...]         # of those, targets that are not the start of a function: they can never be linked
    tails: Tuple[int, ...]              # required functions reached by a tail jump
    reach: int                          # bytes read or written above the return address
    conditional: bool                   # uses a caller-chosen target list
    instructions: int

    def to_dict(self) -> Dict[str, object]:
        d = dataclasses.asdict(self)
        del d["c_source"]
        d["rva"], d["end"] = f"0x{self.rva:x}", f"0x{self.end:x}"
        for k in ("requires", "impossible", "tails"):
            d[k] = [f"0x{t:x}" for t in getattr(self, k)]
        return d


@dataclasses.dataclass(frozen=True)
class Plan:
    entries: Dict[str, int]
    units: Dict[int, Unit]
    refused: Dict[int, tuple]           # RVA -> issues of functions that something needs but that cannot be translated

    @property
    def complete(self) -> bool:
        return not self.refused


def _cut(text: str, start: str, end: str) -> Tuple[str, str, str]:
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) > text.index(end):
        raise RuntimeError(f"upstream runtime changed near {start!r}; modules/ must be reviewed")
    a, b = text.index(start), text.index(end)
    return text[:a], text[a:b], text[b:]


def _swap(text: str, old: str, new: str, count: int = 1) -> str:
    if text.count(old) != count:
        raise RuntimeError(f"upstream runtime changed near {old!r}; modules/ must be reviewed")
    return text.replace(old, new)


_FN_ARGS = "(X64State *restrict ctx, uint8_t *restrict mem, uint64_t rsp, uint64_t ra)"
_SHARED = """
/* ---- defined once, in the runtime object ---- */
#define k_mut_slices X64M(mut_slices)
#define k_mut_slice_count X64M(mut_slice_count)
#define k_ro_slices X64M(ro_slices)
#define k_ro_slice_count X64M(ro_slice_count)
extern const X64Slice k_mut_slices[], k_ro_slices[];
extern const size_t k_mut_slice_count, k_ro_slice_count;
__attribute__((noreturn, cold)) void X64M(trap)(const char *reason);
uint64_t X64M(load)(const X64MutInstance *inst, uint64_t addr, uint64_t n);
void X64M(store)(X64MutInstance *inst, uint64_t addr, uint64_t v, uint64_t n);
uint8_t *X64M(ensure_page)(X64MutInstance *inst, size_t slice_idx, size_t page_idx);
"""
_UNIT_MEMORY = """
#define x64_trap_msg X64M(trap)
#define x64_trap(st, reason) X64M(trap)(reason)
#define x64_mut_ensure_page X64M(ensure_page)
/* The guest stack inline, everything else in the runtime. The state itself is not passed, so it can stay in registers. */
X64_INLINE uint64_t x64_load_n(const X64State *st, uint64_t addr, uint64_t n) {
    uint64_t v = 0, o = addr - X64_STACK_BASE;
    if (o <= X64_STACK_SIZE - n) { memcpy(&v, st->mem + o, (size_t)n); return v; }
    return X64M(load)(st->inst, addr, n);
}
X64_INLINE void x64_store_n(X64State *st, uint64_t addr, uint64_t v, uint64_t n) {
    uint64_t o = addr - X64_STACK_BASE;
    if (o <= X64_STACK_SIZE - n) { memcpy(st->mem + o, &v, (size_t)n); return; }
    X64M(store)(st->inst, addr, v, n);
}
"""
_FIND = """
/* Last slice that starts at or below addr; slices are sorted and disjoint. A large image has many. */
static size_t x64m_find(const X64Slice *s, size_t count, uint64_t addr) {
    size_t lo = 0, hi = count;
    while (lo < hi) { size_t mid = lo + (hi - lo) / 2; if (s[mid].va_start <= addr) lo = mid + 1; else hi = mid; }
    return lo ? lo - 1 : count;
}
"""
_RUNTIME_EXPORTS = """
void X64M(trap)(const char *reason) { x64_trap_msg(reason); }
uint8_t *X64M(ensure_page)(X64MutInstance *inst, size_t slice_idx, size_t page_idx) { return x64_mut_ensure_page(inst, slice_idx, page_idx); }
uint64_t X64M(load)(const X64MutInstance *inst, uint64_t addr, uint64_t n) {
    X64State s;
    s.mem = inst->stack; s.inst = (X64MutInstance *)inst;
    return x64_load_n(&s, addr, n);
}
void X64M(store)(X64MutInstance *inst, uint64_t addr, uint64_t v, uint64_t n) {
    X64State s;
    s.mem = inst->stack; s.inst = inst;
    x64_store_n(&s, addr, v, n);
}
/* A host call into the guest. body is always one of the linked functions, named by the generated entry file. */
void X64M(enter)(X64MutInstance *inst, IntegratedCall *call, void (*body)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)) {
    if (inst == NULL || !inst->alive || inst->stack == NULL) x64_trap_msg("entry called with NULL or freed instance");
    X64State *ctx = &inst->ctx;
    x64_enter(ctx, inst->stack, call);
    ctx->inst = inst;
    body(ctx, inst->stack, ctx->rsp, X64_HOST_RA);
    x64_leave(ctx, inst->stack, call);
}
"""


class Program:
    """One PE image and everything its units share. Units of different images, backends' runtimes or options cannot be mixed:
    all symbols carry a tag made from the image, the ABI version and the text of the shared header."""

    def __init__(self, source, *, backend=None, optimize: bool = True, rules: Optional[Mapping] = None,
                 analyzer_class=None) -> None:
        be = self.backend = load_backend(backend or DEFAULT_BACKEND) if backend is None or isinstance(backend, (str, pathlib.Path)) else backend
        self.cb, self.linked = be.cb, be.linked
        self.LiftError, self.Issue, self.CFLAGS = be.LiftError, be.Issue, list(be.CFLAGS)
        self.image = source if isinstance(source, be.PEImage) else be.PEImage(source)
        self.optimize = optimize
        self.rules = self._resolve(rules) if rules is not None else {}
        self.header = self._header()
        self._units: Dict[int, Union[Unit, tuple]] = {}

        class UnitAnalyzer(analyzer_class or self.cb.CombinedAnalyzer):      # e.g. one with cached data lookups
            """Looks at one function at a time. Nothing about its callers or callees is assumed."""
            def closure(self, roots):
                return [self.function(r) for r in roots]

        self._analyzer_class = UnitAnalyzer
        self._an = self._analyzer()

    # ---- analysis ----
    def _resolve(self, rules):
        for mod in (self.backend, getattr(self.backend, "dp", None), getattr(self.backend, "dispatch", None)):
            if hasattr(mod, "_resolve_rules"):
                return mod._resolve_rules(self.image, rules)
        raise ValueError("this backend has no conditional targets")

    def _analyzer(self):
        an = self._analyzer_class(self.image)
        if self.rules:
            an.rules = self.rules
        return an

    def symbol(self, rva: int) -> str:
        return f"x64m_{self.tag}_fn_{rva:x}"

    def _make(self, start: int, end: Optional[int] = None) -> Union[Unit, tuple]:
        """The unit, or the tuple of issues why this function (not its callees) cannot be translated."""
        an, img = self._an, self.image
        if end is not None:
            issues = an.check_range(start, end).issues
            if issues:
                an.functions.pop(start, None)
                return tuple(issues)
        fn = an.function(start)
        an.functions.pop(start, None)                 # keeps large scans small
        if fn.issues:
            return tuple(fn.issues)
        # unknown callees may use every register, so all of them are exchanged at calls
        deep = {t: set(self.linked._REGS) - {"rsp"} for t in fn.targets}
        text = self.linked._emit_function(fn, {start: fn}, deep, img.image_base, self.optimize)
        if self.optimize:
            text = _swap(text, "st->mem = mem; st->rsp = rsp;", "st->mem = mem; st->rsp = rsp; st->inst = ctx->inst;")
        text = _swap(text, f"static void fn_{start:x}(", f"void fn_{start:x}(")
        used = {int(x, 16) for x in re.findall(r"\bfn_([0-9a-f]+)\(ctx", text)}
        if used != set(fn.targets):
            raise RuntimeError("the generated calls differ from the analyzed ones")
        text = re.sub(r"\bfn_([0-9a-f]+)\(", lambda m: self.symbol(int(m.group(1), 16)) + "(", text)
        tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
        pointers = [*getattr(fn, "pointer_calls", {}).values(), *getattr(fn, "pointer_tails", {}).values()]

        def possible(t: int) -> bool:
            rf, sect = img.runtime_function(t), img.section_at(t)
            return sect is not None and sect.is_code and (rf is None or rf.begin == t)

        last = max(r + i.size for r, i in fn.insns.items())
        rf = img.runtime_function(start)
        return Unit(start, rf.end if rf else last, self.symbol(start), text, tuple(fn.targets),
                    tuple(t for t in fn.targets if not possible(t)), tuple(sorted({*fn.tails.values(), *tail_ptr})), fn.reach,
                    any(p.kind == "conditional" for p in pointers), len(fn.insns))

    def unit(self, start: int, end: Optional[int] = None) -> Unit:
        """Translate the function at start. With end, the range must match the function as in check_ranges."""
        got = self._make(start, end)
        if not isinstance(got, Unit):
            raise self.LiftError(got)
        return got

    def _entries(self, entries: Iterable[Union[str, int]]) -> Dict[str, int]:
        out = {}
        for e in entries:
            rva = self.image.exports.get(e) if isinstance(e, str) else e
            if rva is None:
                raise self.LiftError([self.Issue("no_export", 0, f"{e!r} is not a code export")])
            out[re.sub(r"[^A-Za-z0-9_]", "_", e) if isinstance(e, str) else f"sub_{e:x}"] = rva
        return out

    def plan(self, entries: Iterable[Union[str, int]]) -> Plan:
        """Follow the link requirements from the entries. Refused functions are listed, not hidden."""
        names = self._entries(entries)
        todo, units, refused = list(names.values()), {}, {}
        while todo:
            r = todo.pop()
            if r in units or r in refused:
                continue
            got = self._units.get(r)
            if got is None:
                got = self._units[r] = self._make(r)
            if isinstance(got, Unit):
                units[r] = got
                todo += got.requires
            else:
                refused[r] = got
        return Plan(names, dict(sorted(units.items())), dict(sorted(refused.items())))

    # ---- shared C ----
    def _header(self) -> str:
        """Everything a unit includes: guest state, memory access, instruction helpers. Sets self.tag."""
        cb, linked, img = self.cb, self.linked, self.image
        sha = hashlib.sha256(img.data).digest()
        self._head = cb._combined_runtime_head(prefix="X64M_PREFIX_", pe_size=len(img.data), pe_sha256=sha, image_base=img.image_base,
                                               image_size=img.image_size, ro_slices=[], mut_slices=[])
        types = self._head[:self._head.index("static const size_t k_expected_pe_size")]
        for h in ("CommonCrypto/CommonDigest.h", "fcntl.h", "sys/mman.h", "sys/stat.h", "unistd.h"):
            types = _swap(types, f"#include <{h}>\n", "")
        _, _, access = _cut(cb.mv._RUNTIME_MEM, "X64_INLINE uint64_t x64_load_n(", "X64_INLINE uint64_t x64_sload_n(")
        tail = linked._RUNTIME_TAIL
        if "x64_tls_state;" in tail:
            tail = _swap(tail, "static _Thread_local X64State x64_tls_state;\n"
                               "static _Thread_local _Alignas(16) uint8_t x64_tls_stack[X64_STACK_SIZE];\n", "")
        body = "\n".join([types, "#define X64M_PASTE(tag, name) x64m_##tag##_##name", "#define X64M_NAME(tag, name) X64M_PASTE(tag, name)",
                          "#define X64M(name) X64M_NAME(X64M_TAG, name)", _SHARED, "#ifndef X64M_RUNTIME", _UNIT_MEMORY, access,
                          linked._pilot_alu(), tail, "#endif"])
        key = f"{ABI_VERSION} {self.optimize} {sha.hex()} {' '.join(self.CFLAGS)}\n{body}"
        self.tag = hashlib.sha256(key.encode()).hexdigest()[:16]
        return (f"/* Generated by static-recomp/modules/modules.py. Shared by every unit of {len(img.data)}-byte image {sha.hex()} */\n"
                f"#ifndef X64M_GUEST_H\n#define X64M_GUEST_H\n#define X64M_TAG {self.tag}\n{body}\n#endif\n")

    @property
    def header_name(self) -> str:
        return f"guest_{self.tag}.h"

    def runtime_source(self) -> str:
        """Instance management, all data sections of the image and the guest memory outside the stack."""
        cb, mv, linked, img = self.cb, self.cb.mv, self.linked, self.image
        ro, rw = [], []
        for s in img.sections:
            if s.is_immutable:
                ro += img.immutable_regions(s)
            elif mv.is_mutable_data_section(s):
                rw += mv._carve_reloc_holes(img, mv.mutable_regions(img, s))
        ros, rws = mv._build_slice_descs(img, sorted(ro), writable=False), mv._build_slice_descs(img, sorted(rw), writable=True)
        issues = []
        if sum(s.vsize for s in rws) > cb.MAX_MUTABLE_VIRTUAL_BYTES:
            issues.append(self.Issue("mutable_virtual_limit", 0, "the image has too much writable data"))
        if len(img.data) >= 1 << 32:
            issues.append(self.Issue("pe_too_large", 0, "file of 4 GiB or more"))
        if img.image_base < linked.STACK_BASE + linked.STACK_SIZE and img.image_base + img.image_size > linked.STACK_BASE:
            issues.append(self.Issue("address_conflict", 0, "image overlaps the guest stack addresses"))
        if issues:
            raise self.LiftError(issues)
        head = cb._combined_runtime_head(prefix="X64M_PREFIX_", pe_size=len(img.data), pe_sha256=hashlib.sha256(img.data).digest(),
                                         image_base=img.image_base, image_size=img.image_size, ro_slices=ros, mut_slices=rws)
        body = head[head.index("static const size_t k_expected_pe_size"):]
        for n in ("ro", "mut"):
            body = _swap(body, f"static const size_t k_{n}_slice_count", f"const size_t k_{n}_slice_count")
            body = _swap(body, f"static const X64Slice k_{n}_slices[", f"const X64Slice k_{n}_slices[")
        body = re.sub(r"X64M_PREFIX_(\w+)", r"X64M(\1)", body)
        body = body.replace("x64 mutable-view runtime trap", "x64 modules runtime trap")
        mem = _cut(mv._RUNTIME_MEM, "X64_INLINE uint8_t *x64_mut_ensure_page(", "X64_INLINE uint64_t x64_sload_n(")[1]
        for n in ("ro", "mut"):
            mem = _swap(mem, f"for (size_t i = 0; i < k_{n}_slice_count; i++) {{",
                        f"for (size_t i = x64m_find(k_{n}_slices, k_{n}_slice_count, addr), once = 1; once && i < k_{n}_slice_count; once = 0) {{", 2)
        includes = "".join(f"#include <{h}>\n" for h in ("CommonCrypto/CommonDigest.h", "fcntl.h", "sys/mman.h", "sys/stat.h", "unistd.h"))
        return f'{includes}#define X64M_RUNTIME\n#include "{self.header_name}"\n{body}{_FIND}{mem}{cb.integ._ABI}{_RUNTIME_EXPORTS}'

    def _entry_files(self, names: Dict[str, int], prefix: str) -> Tuple[str, str]:
        """(C, header) with one host-callable wrapper per entry."""
        api = [("int", "instance_init", "X64MutInstance *inst, const uint8_t *pe, size_t size, char *err, size_t cap", "inst, pe, size, err, cap"),
               ("int", "instance_init_file", "X64MutInstance *inst, const char *path, char *err, size_t cap", "inst, path, err, cap"),
               ("int", "instance_reset", "X64MutInstance *inst", "inst"), ("void", "instance_free", "X64MutInstance *inst", "inst"),
               ("size_t", "instance_allocated_pages", "const X64MutInstance *inst", "inst")]
        fn = "void (*body)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)"
        c = [f'#include "{self.header_name}"', f"void X64M(enter)(X64MutInstance *inst, IntegratedCall *call, {fn});"]
        for t, n, params, args in api:
            c += [f"{t} X64M({n})({params});", f"{t} {prefix}{n}({params}) {{ {'return ' if t != 'void' else ''}X64M({n})({args}); }}"]
        for n, r in names.items():
            c += [f"void {self.symbol(r)}{_FN_ARGS};",
                  f"void {prefix}{n}(X64MutInstance *inst, IntegratedCall *call) {{ X64M(enter)(inst, call, {self.symbol(r)}); }}"]
        h = ["/* Generated by static-recomp/modules/modules.py */", "#pragma once", "#include <stddef.h>", "#include <stdint.h>",
             self.cb.integ._CALL_TYPE, "#ifndef X64_MUT_INSTANCE_DEFINED", "#define X64_MUT_INSTANCE_DEFINED",
             "typedef struct X64MutInstance { _Alignas(16) uint8_t _opaque[1024]; } X64MutInstance;", "#endif"]
        h += [f"{t} {prefix}{n}({params});" for t, n, params, _ in api]
        h += [f"void {prefix}{n}(X64MutInstance *inst, IntegratedCall *call);" for n in names]
        h += ["/* guest addresses of the exports: values to pass, never host pointers */"]
        h += [f"#define {prefix}addr_{re.sub(r'[^A-Za-z0-9_]', '_', n)} 0x{self.image.image_base + r:x}ULL" for n, r in sorted(self.image.exports.items())]
        return "\n".join(c) + "\n", "\n".join(h) + "\n"

    # ---- native objects ----
    def _source(self, units: Sequence[Unit]) -> str:
        own = {u.rva for u in units}
        need = sorted({t for u in units for t in u.requires} | own)
        return "\n".join([f'#include "{self.header_name}"', *(f"void {self.symbol(t)}{_FN_ARGS};" for t in need), *(u.c_source for u in units), ""])

    def _clang(self, args: Sequence[str], cwd: pathlib.Path) -> None:
        subprocess.run(["clang", *self.CFLAGS, *map(str, args)], cwd=cwd, check=True)

    def _write_header(self, folder: pathlib.Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        h = folder / self.header_name
        if not h.exists() or h.read_text() != self.header:
            h.write_text(self.header)

    def compile(self, units: Union[Unit, Sequence[Unit]], output: Path, *, flags: Sequence[str] = ()) -> pathlib.Path:
        """One relocatable object with one or more units; .c and .json go next to it."""
        units = [units] if isinstance(units, Unit) else list(units)
        if not units or len({u.rva for u in units}) != len(units):
            raise ValueError("needs units, each once")
        if any(u.symbol != self.symbol(u.rva) for u in units):
            raise ValueError("a unit belongs to another program")
        out = pathlib.Path(output).resolve()
        self._write_header(out.parent)
        out.with_suffix(".c").write_text(self._source(units))
        self._clang(["-c", *flags, out.with_suffix(".c").name, "-o", out.name], out.parent)
        out.with_suffix(".json").write_text(json.dumps({"tag": self.tag, "object_sha256": hashlib.sha256(out.read_bytes()).hexdigest(),
                                                         "units": [u.to_dict() for u in units]}, indent=1) + "\n")
        return out

    def compile_each(self, units: Iterable[Unit], folder: Path, *, jobs: int = 1, flags: Sequence[str] = ()) -> List[pathlib.Path]:
        """One object per unit."""
        folder = pathlib.Path(folder)
        self._write_header(folder)
        with concurrent.futures.ThreadPoolExecutor(max(1, min(jobs, 2))) as pool:
            return list(pool.map(lambda u: self.compile(u, folder / f"fn_{u.rva:x}.o", flags=flags), units))

    def symbols(self, obj: Path) -> Tuple[Set[str], Set[str]]:
        """(defined, undefined) translator symbols of an object, read from the Mach-O itself."""
        text = subprocess.run(["nm", "-g", str(obj)], check=True, capture_output=True, text=True).stdout
        found = re.findall(r"^(?:[0-9a-f]+)? +(\w) _(x64m_\w+)$", text, re.M)
        return {n for t, n in found if t != "U"}, {n for t, n in found if t == "U"}

    def requirements(self, objects: Sequence[Path], entries: Iterable[Union[str, int]] = ()) -> LinkError:
        """What is still missing or wrong, without linking. str() is empty if nothing is."""
        own = f"x64m_{self.tag}_fn_"
        rva = lambda s: int(s[len(own):], 16)  # noqa: E731
        where: Dict[int, List[str]] = {}
        need: Dict[int, List[str]] = {r: [f"entry {n}"] for n, r in self._entries(entries).items()}
        info, problems = {}, []
        for o in map(pathlib.Path, objects):
            defined, undefined = self.symbols(o)
            foreign = sorted(s for s in defined | undefined if not s.startswith(f"x64m_{self.tag}_"))
            if foreign:
                problems.append(f"{o.name} was built for another image, backend or option set ({foreign[0]})")
                continue
            for s in defined:
                where.setdefault(rva(s), []).append(o.name)
            for s in undefined:
                if s.startswith(own):
                    need.setdefault(rva(s), []).append(o.name)
            try:
                meta = json.loads(o.with_suffix(".json").read_text())
                if meta["object_sha256"] != hashlib.sha256(o.read_bytes()).hexdigest():
                    raise ValueError
                info.update({int(u["rva"], 16): u for u in meta["units"]})
            except (OSError, ValueError, KeyError):
                problems.append(f"{o.name} has no matching .json description")
        problems += [f"function 0x{r:x} is defined by {' and '.join(w)}" for r, w in sorted(where.items()) if len(w) > 1]
        for name, r in self._entries(entries).items():       # stack arguments above the eight a host call can pass
            seen, todo = set(), [r]
            while todo:
                t = todo.pop()
                if t in seen or t not in info:
                    continue
                seen.add(t)
                todo += [int(x, 16) for x in info[t]["tails"]]
                if info[t]["reach"] > self.linked.ARG_LIMIT:
                    problems.append(f"entry {name} reads more than {self.linked.WRAPPER_ARGS} arguments")
        return LinkError({r: sorted(w) for r, w in need.items() if r not in where}, problems)

    def support(self, folder: Path, entries: Iterable[Union[str, int]], *, prefix: str = "md_", flags: Sequence[str] = ()) -> List[pathlib.Path]:
        """runtime.o and entries.o (with entries.h for the host), for a link by hand."""
        folder = pathlib.Path(folder).resolve()
        self._write_header(folder)
        c, h = self._entry_files(self._entries(entries), prefix)
        (folder / "entries.h").write_text(h)
        for name, text in (("runtime", self.runtime_source()), ("entries", c)):
            (folder / f"{name}.c").write_text(text)
            self._clang(["-c", *flags, f"{name}.c", "-o", f"{name}.o"], folder)
        return [folder / "runtime.o", folder / "entries.o"]

    def link(self, objects: Sequence[Path], output: Path, *, entries: Iterable[Union[str, int]], c_files: Sequence[Path] = (),
             prefix: str = "md_", flags: Sequence[str] = ()) -> Dict[str, object]:
        """Link a complete native program; the C files include TRANSLATED_H. Raises LinkError before anything is written if a
        function is missing or defined twice, or if an object belongs to another program. The linker checks all of it again."""
        entries, objects = list(entries), [pathlib.Path(o).resolve() for o in objects]
        state = self.requirements(objects, entries)
        if state.missing or state.problems:
            raise state
        out = pathlib.Path(output).resolve()
        folder = out.with_name(out.name + ".support")
        extra = self.support(folder, entries, prefix=prefix, flags=flags)
        subprocess.run(["clang", *self.CFLAGS, f'-DTRANSLATED_H="{folder / "entries.h"}"', *flags, *map(str, c_files),
                        *map(str, [*objects, *extra]), "-lm", "-o", str(out)], check=True)
        units = [u for o in objects for u in json.loads(o.with_suffix(".json").read_text())["units"]]
        manifest = {"translator": "modules", "api_version": API_VERSION, "abi_version": ABI_VERSION, "tag": self.tag,
                    "pe_sha256": hashlib.sha256(self.image.data).hexdigest(), "entry_points": {k: f"0x{v:x}" for k, v in self._entries(entries).items()},
                    "objects": len(objects), "functions": len(units), "conditional": any(u["conditional"] for u in units), "units": units}
        out.with_name(out.name + ".json").write_text(json.dumps(manifest, indent=1) + "\n")
        return manifest

    # ---- measurement ----
    def measure(self, ranges: Iterable[Tuple[int, int]], *, compile: bool = True, batch: int = 64, jobs: int = 1) -> Iterator[Dict[str, object]]:
        """One record per range, in order, for the function alone. "class" is
        "unit" (translated, and compiled unless compile=False), "refused" (see "issues") or "compile_failed".
        A unit is NOT strict coverage: "requires" lists functions that are not checked here. Nothing is linked, run or kept.
        A batch is compiled as one file; if that fails, it is halved until the bad unit is found."""
        with tempfile.TemporaryDirectory(prefix="x64m_") as tmp, concurrent.futures.ThreadPoolExecutor(max(1, min(jobs, 2))) as pool:
            folder = pathlib.Path(tmp)
            if compile:
                self._write_header(folder)
                self._clang(["-x", "c-header", self.header_name, "-o", "guest.pch"], folder)
            count = iter(range(1 << 60))

            def failures(units: List[Unit]) -> Dict[int, str]:
                name = f"b{next(count)}"
                (folder / f"{name}.c").write_text(self._source(units))
                r = subprocess.run(["clang", *self.CFLAGS, "-include-pch", "guest.pch", "-c", f"{name}.c", "-o", f"{name}.o"], cwd=folder,
                                   capture_output=True, text=True)
                bad: Dict[int, str] = {}
                if r.returncode == 0:
                    defined, _ = self.symbols(folder / f"{name}.o")
                    bad = {u.rva: "no symbol in the object" for u in units if u.symbol not in defined}
                (folder / f"{name}.c").unlink()
                (folder / f"{name}.o").unlink(missing_ok=True)
                if r.returncode == 0:
                    return bad
                if len(units) == 1:
                    return {units[0].rva: r.stderr[-300:]}
                half = len(units) // 2
                return {**failures(units[:half]), **failures(units[half:])}

            def finish(records, work) -> Iterator[Dict[str, object]]:
                bad = work.result() if work else {}
                for rec, u in records:
                    if u is not None and u.rva in bad:
                        rec.update({"class": "compile_failed", "error": bad[u.rva]})
                    yield rec

            waiting: list = []
            records: list = []

            def submit() -> None:
                units = list({u.rva: u for _, u in records if u is not None}.values())
                waiting.append((list(records), pool.submit(failures, units) if compile and units else None))
                records.clear()

            for a, b in ranges:
                got = self._make(a, b)
                rec: Dict[str, object] = {"start_rva": f"0x{a:x}", "end_rva": f"0x{b:x}"}
                if isinstance(got, Unit):
                    rec.update({"class": "unit", "compiled": compile, "requires": [f"0x{t:x}" for t in got.requires],
                                "impossible": [f"0x{t:x}" for t in got.impossible], "conditional": got.conditional,
                                "instructions": got.instructions})
                else:
                    rec.update({"class": "refused", "issues": [i.to_dict() for i in got]})
                records.append((rec, got if isinstance(got, Unit) else None))
                if len(records) >= max(1, batch):
                    submit()
                    while len(waiting) > max(1, min(jobs, 2)):
                        yield from finish(*waiting.pop(0))
            if records:
                submit()
            while waiting:
                yield from finish(*waiting.pop(0))


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("image")
    ap.add_argument("--backend", default=str(DEFAULT_BACKEND), help="translator module with the dispatch API")
    ap.add_argument("--entry", action="append", default=[], help="export name or 0x RVA")
    ap.add_argument("--prefix", default="md_")
    ap.add_argument("--jobs", type=int, default=1, choices=(1, 2))
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true", help="list units, requirements and refused functions; exit code 1 if incomplete")
    mode.add_argument("--objects", metavar="DIR", help="compile one object per translatable function")
    mode.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"), help="compile and link a complete program")
    o = ap.parse_args()
    prog = Program(o.image, backend=o.backend)
    entries = [int(e, 16) if e.startswith("0x") else e for e in o.entry] or sorted(prog.image.exports)
    try:
        plan = prog.plan(entries)
        if o.plan:
            print(json.dumps({"complete": plan.complete, "units": [u.to_dict() for u in plan.units.values()],
                              "refused": {f"0x{r:x}": [i.to_dict() for i in v] for r, v in plan.refused.items()}}, indent=1))
            return int(not plan.complete)
        folder = pathlib.Path(o.objects or o.build[0] + ".units")
        objects = prog.compile_each(plan.units.values(), folder, jobs=o.jobs)
        if o.objects:
            print(prog.requirements(objects, entries) or "complete")
            return 0
        prog.link(objects, o.build[0], entries=entries, c_files=o.build[1:], prefix=o.prefix)
    except (LinkError, prog.LiftError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
