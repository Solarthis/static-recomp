#!/usr/bin/env python3
"""Run-time dispatch between separately translated functions, on top of ../heap. Opt-in: without dynamic_calls=True nothing changes.

    prog = Program("x.exe", dynamic_calls=True)   # plus heap_size=, backend=, optimize= as in heap.Program
    plan = prog.plan(["start"])                   # forms the registry; plan.units[REGISTRY].members says why each entry is in it
    objs = prog.compile_each(plan.units.values(), "out/units")
    prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"], prefix="tr_")

A call whose target cannot be proven goes to one more object, the registry: a switch over exact guest addresses with direct calls
to translated functions. Every entry comes from the file itself: an export, a base-relocated pointer in a data section, the
Control Flow Guard table, or an address taken by translated code. Any other value stops the program. Each entry must be
translated and linked. Units that dispatch this way are marked "conditional": this is not strict coverage.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_HEAP_VERSIONS = {"1.0"}
REGISTRY = 0                    # RVA 0 is the file header, never a function: it stands for the registry
EVIDENCE = ("export", "relocation", "guard table", "code address")
_OPEN = {"unproven_call", "unproven_switch", "indirect_branch"}


def _private_heap():
    spec = importlib.util.spec_from_file_location("_registry_heap", HERE.parent / "heap" / "heap.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if mod.API_VERSION not in _HEAP_VERSIONS:
        raise RuntimeError(f"heap API {mod.API_VERSION} has not been reviewed for registry/")
    return mod


hp = _private_heap()
im, md = hp.im, hp.md
Plan, ImportUnit, IMPORT_ISSUE = md.Plan, im.ImportUnit, im.IMPORT_ISSUE


@dataclasses.dataclass(frozen=True)
class DynamicUnit(md.Unit):
    """A unit that dispatches at run time or takes the address of functions."""
    dynamic_calls: Tuple[int, ...] = ()
    dynamic_jumps: Tuple[int, ...] = ()              # tail calls through a pointer
    takes: Tuple[int, ...] = ()                      # functions and imports whose address this code can produce


@dataclasses.dataclass(frozen=True)
class RegistryUnit(md.Unit):
    members: Tuple[dict, ...] = ()                   # {"rva", "name", "evidence"}
    excluded: Tuple[int, ...] = ()
    unresolved: Tuple[dict, ...] = ()                # relocated pointers to code that is not a known function start


class LinkError(im.LinkError):
    """As in imports; .missing[REGISTRY] means that the registry object itself is not linked."""

    def __init__(self, missing, problems=(), names=None) -> None:
        super().__init__(missing, problems, names)
        self.args = (re.sub(r"\bfunction 0x0 is", "the function registry is", str(self)),)


class Program(hp.Program):
    """heap.Program; with dynamic_calls=True unproven calls to functions of this image are decided at run time.
    evidence: which kinds make a function an entry. exclude: functions (names or RVAs) that must not be entries although their
    address is known, for example because they cannot be translated; calling one stops the program."""

    def __init__(self, source, *, dynamic_calls: bool = False, evidence: Iterable[str] = EVIDENCE,
                 exclude: Iterable[Union[str, int]] = (), **options) -> None:
        self.dynamic_calls = bool(dynamic_calls)
        self.evidence = tuple(sorted(set(evidence)))
        exclude = tuple(exclude)
        if set(self.evidence) - set(EVIDENCE) or not self.evidence:
            raise ValueError(f"evidence must be some of {', '.join(EVIDENCE)}")
        if not dynamic_calls and (exclude or set(self.evidence) != set(EVIDENCE)):
            raise ValueError("evidence and exclude need dynamic_calls=True")
        if dynamic_calls and options.get("rules"):
            raise ValueError("rules and dynamic_calls cannot be combined")
        super().__init__(source, **options)
        if not self.dynamic_calls:
            return
        self._thunks = self._import_thunks()
        self._taken: Dict[int, Set[int]] = {}
        self._analyzer_class = self._dynamic_analyzer(self._analyzer_class)
        self._an = self._analyzer()
        self.known = frozenset(self._an._entries())
        self.exclude = {self._function(e) for e in exclude}

    # ---- analysis ----
    def _function(self, e: Union[str, int]) -> int:
        rva = e if type(e) is int else self.image.exports.get(e)
        if rva is None or not (rva in self.known or rva in self.imports):
            raise ValueError(f"{hex(rva) if rva is not None else repr(e)} is not a known function")
        return rva

    def _import_thunks(self) -> Dict[int, int]:
        """Code that is exactly `jmp qword ptr [slot]` for a mapped import: whoever calls it calls the import."""
        out = {}
        for s in self.image.sections:
            if not s.is_code:
                continue
            code = self.image.read(s.rva, s.end - s.rva)
            at = code.find(b"\xff\x25")
            while 0 <= at <= len(code) - 6:
                rva = s.rva + at
                slot = rva + 6 + struct.unpack_from("<i", code, at + 2)[0]
                if slot in self.imports and self.imports[slot].supported and self.image.runtime_function(rva) is None:
                    out[rva] = slot
                at = code.find(b"\xff\x25", at + 1)
        return out

    def _dynamic_analyzer(self, parent):
        prog, be, img, mv = self, self.backend, self.image, self.cb.mv

        class RegistryAnalyzer(parent):
            """Outermost layer: it sees only what every proof below has left open."""

            def _entries(self):
                if not hasattr(self, "_registry_entries"):
                    self._registry_entries = frozenset(super()._entries()) | prog._thunks.keys()
                return self._registry_entries

            def _data_problem(self, rva: int, size: int):
                """Relocated pointers in writable data are ordinary data here: the image always has its preferred base, so the
                file already holds their final value. Slots the loader fills in (imports) stay out of reach."""
                why = super()._data_problem(rva, size)
                if why and why[0] == "loader_reloc" and any(a <= rva and rva + size <= b for a, b in mv.mutable_regions(img, img.section_at(rva))):
                    return None
                return why

            def _covered(self, fn) -> bool:
                """Every byte of the function is decoded or padding, so no case of an unproven switch can be hidden in it."""
                rf = img.runtime_function(fn.rva)
                if rf is not None:
                    limit = rf.end
                else:
                    later = [e for e in self._entries() if e > fn.rva]
                    limit = min(later + [img.section_at(fn.rva).end])
                at = fn.rva
                for r in sorted(fn.insns):
                    if r > at and not self._is_padding(at, r):
                        return False
                    at = r + fn.insns[r].size
                return at <= limit and self._is_padding(at, limit)

            def _decode(self, fn) -> None:
                super()._decode(fn)
                taken = set(fn.function_addresses)
                for i in list(fn.issues):                    # the address of a mapped import used as a value
                    insn = fn.insns.get(i.rva)
                    if i.code == "loader_data" and insn is not None and insn.mnemonic == "mov" and insn.operands[0].type == be.cs.X86_OP_REG:
                        slot = im.import_slot(insn, img.image_base, be.cs, prog.imports)
                        if slot is not None and prog.imports[slot].supported:
                            taken.add(slot)
                            fn.issues.remove(i)
                for r in sorted({i.rva for i in fn.issues if i.code in _OPEN and i.rva in fn.insns}):
                    call = fn.insns[r].mnemonic == "call"
                    why = self.site_problem(fn, r)
                    if why is None and not call and not self._covered(fn):
                        why = "may be a switch: some bytes of this function are not explained"
                    if why is None:
                        self._settle(fn, r, be.PointerCall(r, "dynamic", (), (REGISTRY,)))
                    else:
                        fn.issues.append(be.Issue("no_dynamic_call", r, why))
                prog._taken[fn.rva] = taken

        return RegistryAnalyzer

    def _make(self, start: int, end: Optional[int] = None):
        if not self.dynamic_calls:
            return super()._make(start, end)
        if start == REGISTRY and end is None:
            return (self.Issue("no_registry", 0, "the registry is formed by plan()"),)
        self._taken.pop(start, None)
        unit = super()._make(start, end)
        takes = tuple(sorted(self._taken.pop(start, ())))
        if not isinstance(unit, md.Unit) or not (takes or REGISTRY in unit.requires):
            return unit
        text, calls, jumps = unit.c_source, [], []
        sym, entry = re.escape(self.symbol(REGISTRY)), f"0x{self.image.image_base:x}ULL"
        site = re.compile(rf"    switch \(callee_([0-9a-f]+)\) \{{\n        case {entry}: ({sym}\(ctx, mem, st->rsp, (?:ra|0x[0-9a-f]+ULL)\);) (break|return);\n"
                          r"        default: x64_trap\(st, \"call target was not proven\"\);\n    \}\n")

        def dispatch(m) -> str:
            (calls if m.group(3) == "break" else jumps).append(int(m.group(1), 16))
            return f"    ctx->inst->callee = callee_{m.group(1)};\n    {m.group(2)}\n" + ("    return;\n" if m.group(3) == "return" else "")

        text = site.sub(dispatch, text)
        if f"case {entry}:" in text or bool(calls or jumps) != (REGISTRY in unit.requires):
            raise RuntimeError("the generated dynamic calls differ from the analyzed ones; registry/ must be reviewed")
        fields = {f.name: getattr(unit, f.name) for f in dataclasses.fields(md.Unit)}
        fields.update(c_source=text, conditional=unit.conditional or bool(calls or jumps), impossible=tuple(t for t in unit.impossible if t != REGISTRY))
        return DynamicUnit(**fields, dynamic_calls=tuple(calls), dynamic_jumps=tuple(jumps), takes=takes)

    # ---- the registry ----
    def name(self, rva: int) -> str:
        if rva in self.imports:
            return str(self.imports[rva])
        if rva in self._thunks:
            return f"thunk of {self.imports[self._thunks[rva]]}"
        return next((n for n, r in sorted(self.image.exports.items()) if r == rva), "")

    def _file_evidence(self) -> Tuple[Dict[int, Set[str]], List[dict]]:
        img, found, unresolved = self.image, {}, {}
        if "export" in self.evidence:
            for r in img.exports.values():
                if r in self.known:
                    found.setdefault(r, set()).add("export")
        if "guard table" in self.evidence:
            for r in self.backend.ct.guard_functions(img):
                if r in self.known:
                    found.setdefault(r, set()).add("guard table")
        if "relocation" in self.evidence:
            for at in img.base_relocs:
                sect = img.section_at(at)
                if sect is None or sect.is_code or not self.backend.ct._is_pointer_slot(img, at) or at + 8 > sect.end:
                    continue
                t = int.from_bytes(img.read(at, 8), "little") - img.image_base
                code = img.section_at(t) if t >= 0 else None
                if t in self.known:
                    found.setdefault(t, set()).add("relocation")
                elif code is not None and code.is_code:
                    why = "inside a function" if img.runtime_function(t) else "no record proves that a function starts there"
                    unresolved.setdefault(t, {"rva": f"0x{t:x}", "pointer_at": f"0x{at:x}", "reason": why})
        return found, [unresolved[t] for t in sorted(unresolved)]

    def plan(self, entries) -> Plan:
        """As in modules. If anything dispatches at run time, the registry and everything it can reach belong to the plan too."""
        if not self.dynamic_calls:
            return super().plan(entries)
        names = self._entries(entries)
        todo, units, refused = list(names.values()), {}, {}
        members: Dict[int, Set[str]] = {}
        unresolved: List[dict] = []
        needed = False
        while todo:
            r = todo.pop()
            if r in units or r in refused:
                continue
            got = self._units.get(r)
            if got is None:
                got = self._units[r] = self._make(r)
            if not isinstance(got, md.Unit):
                refused[r] = got
                continue
            units[r] = got
            todo += [t for t in got.requires if t != REGISTRY]
            if REGISTRY in got.requires and not needed:
                needed = True
                found, unresolved = self._file_evidence()
                for t, why in found.items():
                    members.setdefault(t, set()).update(why)
            if "code address" in self.evidence:
                for t in getattr(got, "takes", ()):
                    members.setdefault(t, set()).add("code address")
            if needed:
                todo += [t for t in members if t not in self.exclude]
        if needed:
            stray = self.exclude - members.keys()
            if stray:
                raise self.LiftError([self.Issue("bad_exclude", t, "excluded, but it would not be an entry") for t in sorted(stray)])
            units[REGISTRY] = self._registry(members, unresolved)
        return Plan(names, dict(sorted(units.items())), dict(sorted(refused.items())))

    def _registry(self, members: Dict[int, Set[str]], unresolved: List[dict]) -> RegistryUnit:
        base, sym = self.image.image_base, self.symbol(REGISTRY)
        linked = sorted(members.keys() - self.exclude)
        excluded = sorted(self.exclude)
        c = [f"void {sym}{md._FN_ARGS} {{", "    const uint64_t callee = ctx->inst->callee;", "    ctx->inst->callee = 0;", "    switch (callee) {"]
        c += [f"    case 0x{base + t:x}ULL: {self.symbol(t)}(ctx, mem, rsp, ra); return;    /* {self.name(t) or 'internal'} */" for t in linked]
        c += ["    default: break;", "    }", "    const uint64_t o = callee - X64M_IMAGE;", '    const char *why = "outside this image";']
        idle = sorted(self.known - set(linked) - set(excluded))
        for name, rvas in (("known", idle), ("left_out", excluded)):
            c.insert(0, f"static const uint32_t {name}[] = {{{', '.join(f'0x{r:x}' for r in rvas + [0xFFFFFFFF])}}};")
        c.insert(0, f"#define X64M_IMAGE 0x{base:x}ULL")
        for s in self.image.sections:
            c.append(f"    if (o >= 0x{s.rva:x} && o < 0x{s.end:x}) why = \"{'code, but not the start of a known function' if s.is_code else 'data'}\";")
        c += [f"    if (o < 0x{min((s.rva for s in self.image.sections), default=0):x}) why = \"the file header\";",
              '    if (callee - X64_HEAP_BASE < X64_HEAP_SIZE) why = "heap memory";', '    if (callee - X64_STACK_BASE < X64_STACK_SIZE) why = "stack memory";',
              '    if (!callee) why = "null";',
              '    for (const uint32_t *p = known; *p != 0xFFFFFFFFu; p++) if (o == *p) why = "a function whose address nothing in the file takes";',
              '    for (const uint32_t *p = left_out; *p != 0xFFFFFFFFu; p++) if (o == *p) why = "a function that was excluded from the registry";',
              "    char text[160];", '    snprintf(text, sizeof text, "dynamic call to 0x%llx: %s", (unsigned long long)callee, why);', "    x64_trap_msg(text);", "}"]
        return RegistryUnit(REGISTRY, 0, sym, "\n".join(c), tuple(linked), (), tuple(linked), 0, True, 0,
                            tuple({"rva": f"0x{t:x}", "name": self.name(t), "evidence": sorted(members[t])} for t in linked), tuple(excluded), tuple(unresolved))

    # ---- shared C ----
    def _header(self) -> str:
        text = super()._header()
        if not self.dynamic_calls:
            return text
        text = md._swap(text, "\n} X64MutInstance;", "\n    uint64_t callee;               /* guest address on its way to the registry */\n} X64MutInstance;")
        old, self.tag = self.tag, hashlib.sha256(f"registry {API_VERSION}\n{text}".encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        if not self.dynamic_calls:
            return super().runtime_source()
        mv, image = self.cb.mv, self.image             # relocated pointers in writable data are readable here, see _data_problem
        carve = mv._carve_reloc_holes
        mv._carve_reloc_holes = lambda img, slices: list(slices) if img is image else carve(img, slices)
        try:
            return super().runtime_source()
        finally:
            mv._carve_reloc_holes = carve

    # ---- linking ----
    def requirements(self, objects: Sequence, entries=()) -> LinkError:
        e = super().requirements(objects, entries)
        problems = list(e.problems)
        if self.dynamic_calls:
            units = []
            for o in map(pathlib.Path, objects):
                try:
                    units += [(o.name, u) for u in json.loads(o.with_suffix(".json").read_text())["units"]]
                except (OSError, ValueError, KeyError):
                    pass                                     # already among the problems
            registry = next((u for _, u in units if "members" in u), None)
            if registry and "code address" in self.evidence:         # a registry of an older plan must not hide a function
                have = {m["rva"] for m in registry["members"]} | {f"0x{t:x}" for t in registry["excluded"]}
                for name, u in units:
                    problems += [f"the registry does not know 0x{t:x}, whose address {name} takes" for t in u.get("takes", ()) if f"0x{t:x}" not in have]
        return LinkError(e.missing, problems, self.imports)

    def link(self, objects, output, **options):
        m = super().link(objects, output, **options)
        registry = next((u for u in m["units"] if "members" in u), None)
        if registry:
            m["registry"] = {"api_version": API_VERSION, "evidence": list(self.evidence), "members": registry["members"], "unresolved": registry["unresolved"],
                             "excluded": [f"0x{t:x}" for t in registry["excluded"]],
                             "dynamic_calls": sum(len(u.get("dynamic_calls", ())) for u in m["units"]),
                             "dynamic_jumps": sum(len(u.get("dynamic_jumps", ())) for u in m["units"])}
            out = pathlib.Path(output).resolve()
            out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def main() -> int:
    """The command line of heap.py plus --dynamic-calls."""
    dynamic = "--dynamic-calls" in sys.argv
    if dynamic:
        sys.argv.remove("--dynamic-calls")
    hp.Program = lambda source, **options: Program(source, dynamic_calls=dynamic, **options)
    return hp.main()


if __name__ == "__main__":
    sys.exit(main())
