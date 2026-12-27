#!/usr/bin/env python3
"""Standard C imports for ../modules: a fixed table maps named imports of the Microsoft C runtime to native functions.

    prog = Program("x.exe")                       # same API as modules.Program; every supported import is one more unit
    plan = prog.plan(["start"])                   # an import without a mapping is refused: "unknown_import"
    objs = prog.compile_each(plan.units.values(), "out/units")
    prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"])       # LinkError names DLL!function if one is missing
    imports("x.exe")                              # [{"slot", "dll", "name", "supported"}]

Nothing is looked up by name at run time, no DLL is loaded and no guest value is ever used as a host address.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Tuple

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_MODULES_VERSIONS = {("1.0", 1)}


def _private_modules():
    spec = importlib.util.spec_from_file_location("_imports_modules", HERE.parent / "modules" / "modules.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if (mod.API_VERSION, mod.ABI_VERSION) not in _MODULES_VERSIONS:
        raise RuntimeError(f"modules API {mod.API_VERSION} has not been reviewed for imports/")
    return mod


md = _private_modules()
Plan, Unit = md.Plan, md.Unit
IMPORT_ISSUE = "unknown_import"
MAX_IMPORTS = 1 << 16

# ---------------------------------------------------------------- the table
_CRT = ("ucrtbase.dll", "msvcrt.dll")
_MATH_DLLS = ("api-ms-win-crt-math-l1-1-0.dll", *_CRT)
_PRIVATE_DLLS = ("api-ms-win-crt-private-l1-1-0.dll", "vcruntime140.dll", *_CRT)
_STRING_DLLS = ("api-ms-win-crt-string-l1-1-0.dll", *_CRT)

# Win64: argument n is in rcx/rdx/r8/r9 or in xmm(n), whichever its type needs. Results in rax or xmm0.
_D1 = "double x = X64MI(d)(ctx, 0); X64MI(ret_d)(ctx, {f}(x), x != x);"
_F1 = "float x = X64MI(f)(ctx, 0); X64MI(ret_f)(ctx, {f}(x), x != x);"
_D2 = "double x = X64MI(d)(ctx, 0), y = X64MI(d)(ctx, 1); X64MI(ret_d)(ctx, {f}(x, y), x != x || y != y);"
_F2 = "float x = X64MI(f)(ctx, 0), y = X64MI(f)(ctx, 1); X64MI(ret_f)(ctx, {f}(x, y), x != x || y != y);"


def _table() -> Dict[Tuple[str, str], str]:
    body: Dict[str, Tuple[Sequence[str], str]] = {}
    both = "sqrt sin cos tan asin acos atan exp log log10 sinh cosh tanh floor ceil round trunc".split()
    for n in both + ["fabs"]:
        body[n] = _MATH_DLLS, _D1.format(f=n)
    for n in both:
        body[n + "f"] = _MATH_DLLS, _F1.format(f=n + "f")
    for n in ("pow", "atan2", "fmod"):
        body[n], body[n + "f"] = (_MATH_DLLS, _D2.format(f=n)), (_MATH_DLLS, _F2.format(f=n + "f"))
    body["ldexp"] = _MATH_DLLS, "double x = X64MI(d)(ctx, 0); X64MI(ret_d)(ctx, ldexp(x, (int)(uint32_t)ctx->rdx), x != x);"
    body["frexp"] = _MATH_DLLS, ("double x = X64MI(d)(ctx, 0); int e = 0; double r = frexp(x, &e); "
                                 "x64_store_n(ctx, ctx->rdx, (uint32_t)e, 4); X64MI(ret_d)(ctx, r, x != x);")
    body["modf"] = _MATH_DLLS, ("double x = X64MI(d)(ctx, 0), i; double r = modf(x, &i); uint64_t b; memcpy(&b, &i, 8); "
                                "x64_store_n(ctx, ctx->rdx, b, 8); X64MI(ret_d)(ctx, r, x != x);")
    body["modff"] = _MATH_DLLS, ("float x = X64MI(f)(ctx, 0), i; float r = modff(x, &i); uint32_t b; memcpy(&b, &i, 4); "
                                 "x64_store_n(ctx, ctx->rdx, b, 4); X64MI(ret_f)(ctx, r, x != x);")
    move = "const uint64_t d = ctx->rcx; X64MI(move)(ctx, d, ctx->rdx, ctx->r8); X64MI(ret_i)(ctx, d);"
    body["memcpy"] = body["memmove"] = _PRIVATE_DLLS, move       # the Microsoft memcpy also allows overlap
    body["memcmp"] = _PRIVATE_DLLS, "X64MI(ret_i)(ctx, X64MI(compare)(ctx, ctx->rcx, ctx->rdx, ctx->r8));"
    body["memchr"] = _PRIVATE_DLLS, "X64MI(ret_i)(ctx, X64MI(find)(ctx, ctx->rcx, (uint8_t)ctx->rdx, ctx->r8));"
    body["memset"] = (*_PRIVATE_DLLS, *_STRING_DLLS), "const uint64_t d = ctx->rcx; X64MI(fill)(ctx, d, (uint8_t)ctx->rdx, ctx->r8); X64MI(ret_i)(ctx, d);"
    body["strlen"] = _STRING_DLLS, "X64MI(ret_i)(ctx, X64MI(length)(ctx, ctx->rcx));"
    return {(dll, n): c for n, (dlls, c) in body.items() for dll in dlls}


SUPPORTED = _table()               # (DLL in lower case, exact function name) -> C statements of the native implementation

_HELPERS = r"""#ifndef X64M_IMPORT_HELPERS
#define X64M_IMPORT_HELPERS
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
/* Native side of C runtime imports. Guest memory only through x64_load_n/x64_store_n or, inside the guest stack, st->mem. */
#define X64MI(name) x64mi_##name
static double X64MI(d)(const X64State *c, int n) { return vgetq_lane_f64(vreinterpretq_f64_f32(c->ymm[n].lo), 0); }
static float X64MI(f)(const X64State *c, int n) { return vgetq_lane_f32(c->ymm[n].lo, 0); }
/* The caller must not rely on volatile registers; a fixed pattern makes a wrong assumption visible and repeatable. */
static void X64MI(clobber)(X64State *c) {
    c->rax = c->rcx = c->rdx = c->r8 = c->r9 = c->r10 = c->r11 = 0xBADC0DEBADC0DEULL;
    for (int i = 0; i < 6; i++) c->ymm[i].lo = c->ymm[i].hi = vreinterpretq_f32_u32(vdupq_n_u32(0x7FBADBADu));
}
static void X64MI(ret_i)(X64State *c, uint64_t v) { X64MI(clobber)(c); c->rax = v; }
/* A NaN made from ordinary numbers is negative on x86 and positive on arm64. Compilers may ignore NaN signs, so this is
   decided on the bits. */
static void X64MI(ret_d)(X64State *c, double v, int nan_in) {
    uint64_t b;
    memcpy(&b, &v, 8);
    if ((b << 1) > 0xFFE0000000000000ULL && !nan_in) b = 0xFFF8000000000000ULL;
    X64MI(clobber)(c);
    c->ymm[0].lo = vreinterpretq_f32_u64(vsetq_lane_u64(b, vdupq_n_u64(0), 0));
}
static void X64MI(ret_f)(X64State *c, float v, int nan_in) {
    uint32_t b;
    memcpy(&b, &v, 4);
    if ((b << 1) > 0xFF000000u && !nan_in) b = 0xFFC00000u;
    X64MI(clobber)(c);
    c->ymm[0].lo = vreinterpretq_f32_u32(vsetq_lane_u32(b, vdupq_n_u32(0), 0));
}
static void X64MI(range)(X64State *c, uint64_t a, uint64_t n) { if (a + (n - 1) < a) x64_trap(c, "memory range wraps around"); (void)c; }
static int X64MI(on_stack)(uint64_t a, uint64_t n) { return n <= X64_STACK_SIZE && a - X64_STACK_BASE <= X64_STACK_SIZE - n; }
static void X64MI(move)(X64State *c, uint64_t d, uint64_t s, uint64_t n) {
    if (!n) return;
    X64MI(range)(c, d, n); X64MI(range)(c, s, n);
    if (X64MI(on_stack)(d, n) && X64MI(on_stack)(s, n)) {
        memmove(c->mem + (d - X64_STACK_BASE), c->mem + (s - X64_STACK_BASE), (size_t)n);
    } else if (d - s >= n) {                             /* d is below s or behind its end */
        uint64_t i = 0;
        for (; n - i >= 8; i += 8) x64_store_n(c, d + i, x64_load_n(c, s + i, 8), 8);
        for (; i < n; i++) x64_store_n(c, d + i, x64_load_n(c, s + i, 1), 1);
    } else {
        for (; n >= 8; n -= 8) x64_store_n(c, d + n - 8, x64_load_n(c, s + n - 8, 8), 8);
        for (; n; n--) x64_store_n(c, d + n - 1, x64_load_n(c, s + n - 1, 1), 1);
    }
}
static void X64MI(fill)(X64State *c, uint64_t d, uint8_t v, uint64_t n) {
    if (!n) return;
    X64MI(range)(c, d, n);
    if (X64MI(on_stack)(d, n)) { memset(c->mem + (d - X64_STACK_BASE), v, (size_t)n); return; }
    uint64_t i = 0;
    for (; n - i >= 8; i += 8) x64_store_n(c, d + i, v * 0x0101010101010101ULL, 8);
    for (; i < n; i++) x64_store_n(c, d + i, v, 1);
}
static uint64_t X64MI(compare)(X64State *c, uint64_t a, uint64_t b, uint64_t n) {
    if (!n) return 0;
    X64MI(range)(c, a, n); X64MI(range)(c, b, n);
    for (uint64_t i = 0; i < n;) {
        const uint64_t k = n - i >= 8 ? 8 : 1, x = x64_load_n(c, a + i, k), y = x64_load_n(c, b + i, k);
        if (x != y) return __builtin_bswap64(x) < __builtin_bswap64(y) ? 0xFFFFFFFFu : 1;      /* first differing byte decides */
        i += k;
    }
    return 0;
}
static uint64_t X64MI(find)(X64State *c, uint64_t a, uint8_t v, uint64_t n) {
    for (uint64_t i = 0; i < n; i++) if ((uint8_t)x64_load_n(c, a + i, 1) == v) return a + i;
    return 0;
}
static uint64_t X64MI(length)(X64State *c, uint64_t a) { uint64_t n = 0; while (x64_load_n(c, a + n, 1)) n++; return n; }
#pragma clang diagnostic pop
#endif
"""


# ---------------------------------------------------------------- the import directory

@dataclasses.dataclass(frozen=True)
class Import:
    slot: int                       # RVA of the import address table entry
    dll: str
    name: Optional[str]             # None: by ordinal
    supported: bool

    def __str__(self) -> str:
        return f"{self.dll}!{self.name or 'ordinal'}"


def read_imports(image) -> Dict[int, Import]:
    """{slot RVA: Import}. Only file bytes are read; a malformed directory raises PEError. Delay-loaded imports are not listed."""
    PEError = type(image)._cstr.__globals__["PEError"]
    out: Dict[int, Import] = {}
    rva, size = image.dirs[1]
    if not rva and not size:
        return out
    for d in range(MAX_IMPORTS):
        lookup, _, _, dll, iat = image._rva("<5I", rva + 20 * d)
        if not (lookup or dll or iat):
            return out
        if not dll or not iat or iat % 8:
            raise PEError(f"malformed import descriptor {d}")
        dll_name = image._cstr(dll).lower()
        for i in range(MAX_IMPORTS):
            entry, = image._rva("<Q", (lookup or iat) + 8 * i)
            if not entry:
                break
            if entry >> 63:
                name = None
            elif entry >> 31:
                raise PEError("malformed import name")
            else:
                name = image._cstr(entry + 2)
            slot = iat + 8 * i
            sect = image.section_at(slot)
            if slot in out or sect is None or sect.is_code or slot + 8 > sect.end or len(out) >= MAX_IMPORTS:
                raise PEError(f"malformed import table at 0x{slot:x}")
            out[slot] = Import(slot, dll_name, name, (dll_name, name) in SUPPORTED)
        else:
            raise PEError("import list has no end")
    raise PEError("import directory has no end")


@dataclasses.dataclass(frozen=True)
class ImportUnit(md.Unit):
    imported: str = ""


class LinkError(md.LinkError):
    """As in modules, with the names of missing imports."""

    def __init__(self, missing, problems=(), names: Optional[Dict[int, Import]] = None) -> None:
        super().__init__(missing, problems)
        self.imports = {r: str(names[r]) for r in self.missing if r in (names or {})}
        text = str(self)
        for r, n in self.imports.items():
            text = re.sub(rf"\bfunction 0x{r:x} is", lambda _: f"import {n} (0x{r:x}) is", text)
        self.args = (text,)


def import_slot(insn, base: int, cs, table) -> Optional[int]:
    """The import read by `call/jmp/mov reg, qword ptr [rip + d]`, or None."""
    op = insn.operands[-1]
    if op.type != cs.X86_OP_MEM or op.size != 8 or op.mem.segment or op.mem.index or insn.prefix[3] == 0x67 \
            or not op.mem.base or insn.reg_name(op.mem.base) != "rip":
        return None
    slot = insn.address + insn.size + op.mem.disp - base
    return slot if slot in table else None


def _import_prover(backend, table: Dict[int, Import]):
    """The call prover of ../call-targets, for which an import slot holds one known value: its own address."""
    ct, cs = backend.ct, backend.cs

    class ImportProver(ct._CallProver):
        def _read(self, insn, rva, op, st):
            if insn.mnemonic == "mov" and op.type == cs.X86_OP_MEM:
                slot = import_slot(insn, self.image.image_base, cs, table)
                if slot is not None and table[slot].supported:
                    return None, frozenset([self.image.image_base + slot]), frozenset([("import", slot)])
            return super()._read(insn, rva, op, st)

        def import_call(self, rva: int, states) -> set:
            insn = self.fn.insns[rva]
            op = insn.operands[0]
            if rva not in states or op.type != cs.X86_OP_REG or op.size != 8:
                return set()
            _, r, src = self._read(insn, rva, op, states[rva].copy())
            found = ct.jump_tables._values(r, ct.MAX_TARGETS)
            slots = {s[1] for s in src or () if s[0] == "import"}
            if not found or len(slots) != len(src or ()) or {v - self.image.image_base for v in found} != slots:
                return set()
            return slots

    return ImportProver


class Program(md.Program):
    """modules.Program that also accepts calls and tail jumps through import slots, directly or from a register,
    for the imports in SUPPORTED."""

    def __init__(self, source, *, backend=None, optimize: bool = True, rules=None, analyzer_class=None) -> None:
        if backend is None or isinstance(backend, (str, pathlib.Path)):
            backend = md.load_backend(backend or md.DEFAULT_BACKEND)
        if not hasattr(backend, "PointerCall") or "pointer_tails" not in backend.linked.Function.__dataclass_fields__:
            raise ValueError("this backend cannot describe jumps to imports; use dispatch.py or a layer above it")
        image = source if isinstance(source, backend.PEImage) else backend.PEImage(source)
        cs, mv = backend.cs, backend.cb.mv
        table = self.imports = read_imports(image)

        def visible(slot: int) -> bool:         # translated code could read or replace the entry
            s = image.section_at(slot)
            regions = image.immutable_regions(s) if s.is_immutable else mv.mutable_regions(image, s) if mv.is_mutable_data_section(s) else []
            return any(a < slot + 8 and slot < b for a, b in regions)

        if any(visible(s) for s in table):
            raise backend.PEError("the import address table overlaps ordinary data")

        Prover, base = _import_prover(backend, table), image.image_base
        settled = ("unproven_call", "unproven_switch", "indirect_branch")

        class ImportAnalyzer(analyzer_class or backend.cb.CombinedAnalyzer):
            def _decode(self, fn) -> None:
                super()._decode(fn)

                def settle(r: int, slots) -> None:
                    pointers = fn.pointer_calls if fn.insns[r].mnemonic == "call" else fn.pointer_tails
                    if r in pointers:
                        raise RuntimeError("the backend resolved an import; imports/ must be reviewed")
                    pointers[r] = backend.PointerCall(r, "import", (), tuple(sorted(slots)))
                    fn.issues[:] = [i for i in fn.issues if not (i.rva == r and i.code in settled)]

                loads: Dict[int, int] = {}
                for r, insn in fn.insns.items():
                    if insn.mnemonic not in ("call", "jmp", "mov"):
                        continue
                    slot = import_slot(insn, base, cs, table)
                    if slot is None:
                        continue
                    if not table[slot].supported:
                        fn.issues[:] = [i for i in fn.issues if not (i.rva == r and i.code in settled)]
                        fn.issues.append(backend.Issue(IMPORT_ISSUE, r, f"{table[slot]} has no native mapping"))
                    elif insn.mnemonic != "mov":
                        settle(r, [slot])
                    else:
                        loads[r] = slot
                if not loads:
                    return
                # `mov reg, [slot]` ... `call reg`: the value must be proven at the call. A load that no such call uses stays refused.
                used = set()
                prover = Prover(backend.linked, self, fn, self._table_problem, self._begins())
                try:
                    states = prover.run()
                except backend.Unproven:
                    return
                for r in sorted({i.rva for i in fn.issues if i.code == "indirect_branch"}):
                    slots = prover.import_call(r, states)
                    if slots:
                        settle(r, slots)
                        used |= slots
                fn.issues[:] = [i for i in fn.issues if not (i.code == "loader_data" and loads.get(i.rva) in used)]

        super().__init__(image, backend=backend, optimize=optimize, rules=rules, analyzer_class=ImportAnalyzer)

    def _make(self, start: int, end: Optional[int] = None):
        imp = self.imports.get(start)
        if imp is not None:
            if not imp.supported or end not in (None, start + 8):
                return (self.Issue(IMPORT_ISSUE, start, f"{imp} has no native mapping"),)
            return self._glue(imp)
        unit = super()._make(start, end)
        if not isinstance(unit, md.Unit) or not self.imports.keys() & set(unit.requires):
            return unit
        # the loader's value of a slot is replaced by the slot's own address: a constant that only stands for this import
        text = unit.c_source
        for slot, imp in self.imports.items():
            at = f"0x{self.image.image_base + slot:x}ULL"
            text = text.replace(f"x64_load64(st, ({at}))", f"/* {imp} */ {at}")
            if (slot in unit.requires) != (f"case {at}:" in text):
                raise RuntimeError("the generated import calls differ from the analyzed ones")
        return dataclasses.replace(unit, c_source=text, impossible=tuple(t for t in unit.impossible if t not in self.imports))

    def _glue(self, imp: Import) -> ImportUnit:
        """The native function behind the object ABI of modules.py."""
        sym = self.symbol(imp.slot)
        pop = "" if self.optimize else "    ctx->rsp = rsp + 8;\n"
        text = (f"{_HELPERS}/* {imp} */\nvoid {sym}{md._FN_ARGS} {{\n    ctx->mem = mem;\n"
                f'    if (x64_load_n(ctx, rsp, 8) != ra) x64_trap(ctx, "return address changed");\n{pop}'
                f"    {SUPPORTED[imp.dll, imp.name]}\n}}")
        return ImportUnit(imp.slot, imp.slot + 8, sym, text, (), (), (), 0, False, 0, str(imp))

    def requirements(self, objects, entries=()) -> LinkError:
        e = super().requirements(objects, entries)
        return LinkError(e.missing, e.problems, self.imports)

    def measure(self, ranges, **options):
        """As in modules; "imports" names the imports a unit needs."""
        for rec in super().measure(ranges, **options):
            if rec["class"] == "unit":
                rec["imports"] = [str(self.imports[int(t, 16)]) for t in rec["requires"] if int(t, 16) in self.imports]
            yield rec


def imports(source, backend=None) -> List[Dict[str, object]]:
    """The import table of a file and which entries have a mapping."""
    be = backend or md.load_backend()
    img = source if isinstance(source, be.PEImage) else be.PEImage(source)
    return [{"slot": f"0x{s:x}", "dll": i.dll, "name": i.name, "supported": i.supported} for s, i in sorted(read_imports(img).items())]


def main() -> int:
    if "--imports" in sys.argv[1:]:
        import json
        found = imports([a for a in sys.argv[1:] if a != "--imports"][0])
        print(json.dumps(found, indent=1))
        return int(not all(i["supported"] for i in found))
    md.Program = Program                        # the command line of modules.py: --plan, --objects, --build
    return md.main()


if __name__ == "__main__":
    sys.exit(main())
