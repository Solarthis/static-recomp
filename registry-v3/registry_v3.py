#!/usr/bin/env python3
"""registry-v2 with frame-stack and unwind-trap on ONE private stack, and a place for more instruction layers.

    tls-runtime > isa-coverage > isa-extended > frame-stack > unwind-trap > [optional ISA layers] > leaf entries > Program

The originals are loaded from their own files and never changed. registry_v2.py, frame_stack.py and unwind_trap.py get a few
exactly-once edits in memory, so that they extend this stack instead of loading one of their own; their SHA-256 is pinned.

    prog = Program("x.dll")                                         # strict: every option below is off
    prog = Program("x.dll", trap_insns=True)                        # int3 / ud2 stop the program
    prog = Program("x.dll", allow_eh_no_unwind=True)                # functions with handlers, which never run
    prog = Program("x.dll", dynamic_calls=True)                     # registry-v2: checked dispatch by guest address
    v3   = instance(isa=[crypto_isa_layer()])                       # an independent copy of this module with more instructions
    v3.Program("x.dll", noop_hints=True)                            # what such a layer only models as "does nothing"
    coverage("x.dll", ranges, mode="trap")                          # counts only, one mode at a time

What a program uses of each option is reported separately (link()["registry_v3"]["report"], translate().manifest).
TLS callbacks that would not run (deferred, or enable_tls=False on an image that has some) never give a program.
"""

from __future__ import annotations

import collections
import contextlib
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import types
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
API_VERSION = "1.0"
_PINNED = {
    "registry-v2/registry_v2.py": "3ed7ff7c08fb749fb6e6dfc77dc70079dda3ba443aeab468c77ca08e1face522",
    "frame-stack/frame_stack.py": "48f414c37c0a55bab9e69fb7fbd59583a4cc0bfd5910b05e967460021b4e14f9",
    "unwind-trap/unwind_trap.py": "c2ca76c11291b12908dffd581c0f3be49d1ac8640c62f7c789bee9619d4bbdf7",
}


# ---------------------------------------------------------------- options

class Options(NamedTuple):
    trap_insns: bool = False                            # unwind-trap
    allow_eh_no_unwind: bool = False                    # unwind-trap
    chained_unwind: bool = True                         # unwind-trap; proven like any other block, so on in strict mode too
    noop_hints: bool = False                            # the instructions an ISA layer declares as "modeled as nothing"

    def __str__(self) -> str:
        return " ".join(f"{k}={int(v)}" for k, v in self._asdict().items())


class IsaLayer(NamedTuple):
    """An instruction layer written like isa-extended/ or crypto-isa/: a module that gets the module below it from one function
    without arguments and extends that one's stack in _install(). Nothing of it is imported unless it is given to instance()."""
    path: Union[str, pathlib.Path]
    loader: str                                         # name of that function; its only call is `x = loader()`
    mnemonics: Union[str, Iterable[str]]                # everything it adds, or the name of its constant with them
    noop: Union[str, Iterable[str]] = ()                # those it only checks and then ignores: need noop_hints=True
    below: str = "unwind_trap"                          # the API it expects: unwind_trap, frame_stack or isa_extended
    versions: Iterable[str] = ("1.0",)
    sha256: Optional[str] = None                        # reviewed source


def crypto_isa_layer() -> IsaLayer:
    """../crypto-isa: AES, carry-less multiplication and, with noop_hints=True, clwb, clflush and clflushopt."""
    return IsaLayer(ROOT / "crypto-isa" / "crypto_isa.py", "_private_frame_stack", "CRYPTO_MNEMONICS", "CACHE_MNEMONICS",
                    below="frame_stack", sha256="0b70400e4eb060daeb3f2daac4edaa1265a6f2317f92e513e4bb381239a74abe")


# Never an ISA extension: these change control flow or privilege, or belong to the options of unwind-trap.
_NOT_ISA = re.compile(r"(lock |rep |repne |bnd |notrack )*(j\w+|l?call|l?jmp|i?ret\w*|loop\w*|int\w*|ud\d\w*|hlt|sys\w+|enter|leave|xbegin|xabort|cpuid)")
_ISA, _DEFAULTS = globals().get("_RV3_CONFIG", ((), Options()))


# ---------------------------------------------------------------- loading the originals onto one stack

def _once(text: str, old: str, new: str, what: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f"{what} changed near {old!r}; registry-v3/ must be reviewed")
    return text.replace(old, new)


def _load(name: str, path: pathlib.Path, edits=(), sha256: Optional[str] = None, **preset):
    """A private module from the source at path, edited in memory. sys.path and modules others imported are put back."""
    path = pathlib.Path(path).resolve()
    text = path.read_text()
    if sha256 is not None and hashlib.sha256(text.encode()).hexdigest() != sha256:
        raise RuntimeError(f"{path.parent.name}/{path.name} has changed since it was reviewed for registry-v3/")
    for old, new in edits:
        text = _once(text, old, new, path.name)
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        mod.__dict__.update(preset)
        sys.modules[name] = mod
        exec(compile(text, str(path), "exec"), mod.__dict__)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    return mod


def _original(name: str, folder: str, edits=(), **preset):
    path = f"{folder}/{name}.py"
    return _load(f"_rv3_{name}", ROOT / path, edits, _PINNED[path], **preset)


def _isa_facade(g: Dict[str, object], analyzer: type, probe: type):
    """isa_extended as frame_stack sees it, but with every name taken from the shared stack."""
    mod, original = types.ModuleType("_rv3_isa_extended"), g["_ix"]
    names = """av ve at dp pr ct bo cb linked pilot cs integ jump_tables PEImage PEError Issue RangeReport LiftError Result
               SWITCH_ISSUE CALL_ISSUE RULE_ISSUE JumpTable PointerCall find_switches Unproven set_pause pause_enabled set_estimates
               entry_point Source Rules PURE_ISA_MNEMONICS HINT_MNEMONICS EXTENDED_MNEMONICS NEW_MNEMONICS CFLAGS"""
    mod.__dict__.update({n: g[n] for n in names.split()})
    mod.__dict__.update(ie=g["_ie"], Analyzer=analyzer, ProbeAnalyzer=probe, API_VERSION=original.API_VERSION,
                        PREFETCH_MNEMONICS=original.PREFETCH_MNEMONICS, STRING_MNEMONICS=original.STRING_MNEMONICS)
    return mod


class _LayerInfo(NamedTuple):
    name: str
    api_version: str
    sha256: str
    mnemonics: FrozenSet[str]
    noop: FrozenSet[str]


def _add_isa_layer(layer, n: int, below: Dict[str, object], ut) -> Tuple[_LayerInfo, type]:
    """Load one ISA layer onto the stack and check that it did what an ISA layer may do, and nothing else."""
    path = pathlib.Path(layer.path).resolve()
    if layer.below not in below:
        raise ValueError(f"below must be one of {', '.join(below)}")
    pilot, linked, parent = ut.pilot, ut.linked, ut.Analyzer if n == 0 else below["analyzer"]
    had, tail, options = pilot.SUPPORTED_MNEMONICS, linked._RUNTIME_TAIL, ut.options()
    call = re.findall(rf"^(\w+ = ){re.escape(layer.loader)}\(\)$", path.read_text(), re.M)
    if len(call) != 1:
        raise RuntimeError(f"{path.name} does not call {layer.loader}() exactly once")
    for mod in below.values():
        if isinstance(mod, types.ModuleType):
            mod.Analyzer = parent
    mod = _load(f"_rv3_isa_{path.stem}", path, [(f"\n{call[0]}{layer.loader}()\n", f"\n{call[0]}_rv3_below\n")], layer.sha256,
                _rv3_below=below[layer.below])

    def names(what) -> FrozenSet[str]:
        return frozenset(getattr(mod, what) if isinstance(what, str) else what)

    def need(ok: bool, why: str) -> None:
        if not ok:
            raise RuntimeError(f"ISA layer {path.name}: {why}")

    declared, noop = names(layer.mnemonics), names(layer.noop)
    need(mod.API_VERSION in set(layer.versions), f"API {mod.API_VERSION} has not been reviewed")
    need(isinstance(mod.Analyzer, type) and issubclass(mod.Analyzer, parent) and mod.Analyzer is not parent, "its Analyzer does not extend the stack")
    need(had <= pilot.SUPPORTED_MNEMONICS and pilot.SUPPORTED_MNEMONICS - had == declared and bool(declared),
         f"it adds {sorted(pilot.SUPPORTED_MNEMONICS ^ had)[:8]}, but declares {sorted(declared)[:8]}")
    need(noop <= declared, "noop lists instructions it does not add")
    odd = sorted(m for m in declared if _NOT_ISA.fullmatch(m))
    need(not odd, f"{odd} are not instruction-set extensions")
    need(linked._RUNTIME_TAIL.startswith(tail), "it replaced helpers of the layers below")
    need(ut.options() == options, "it changed options")
    info = _LayerInfo(path.stem, mod.API_VERSION, hashlib.sha256(path.read_bytes()).hexdigest(), declared, noop)
    return info, mod.Analyzer


def _load_stack():
    got = types.SimpleNamespace()

    def extend(g: Dict[str, object], analyzer: type, probe: type) -> type:
        """Called by registry_v2._install() in place of what isa_extended returned."""
        ix = _isa_facade(g, analyzer, probe)
        fs = got.fs = _original("frame_stack", "frame-stack", [("\nix = _private_isa_extended()\n", "\nix = _rv3_below\n")], _rv3_below=ix)
        ut = got.ut = _original("unwind_trap", "unwind-trap", [("\nfs = _private_frame_stack()\n", "\nfs = _rv3_below\n")], _rv3_below=fs)
        top, got.layers = ut.Analyzer, []
        below: Dict[str, object] = {"unwind_trap": ut, "frame_stack": fs, "isa_extended": ix}
        for n, layer in enumerate(_ISA):
            info, top = _add_isa_layer(layer, n, {**below, "analyzer": top}, ut)
            got.layers.append(info)
        noop = got.noop = frozenset().union(*(i.noop for i in got.layers)) if got.layers else frozenset()

        class CoreV3Analyzer(top):
            """Everything below the leaf entries. rv3_options is fixed when a class or an analyzer is made."""
            rv3_options: Optional[Options] = None

            def __init__(self, image) -> None:
                super().__init__(image)
                self.rv3_options = self.rv3_options or _options
                self.ut_options = ut.Options(*self.rv3_options[:3])

            def _check_operands(self, fn, rva: int, insn) -> None:
                if insn.mnemonic in noop and not self.rv3_options.noop_hints:
                    fn.issues.append(g["Issue"]("unsupported", rva, f"{insn.mnemonic}: only modeled as no operation; needs noop_hints"))
                else:
                    super()._check_operands(fn, rva, insn)

        return CoreV3Analyzer

    # leaf proofs depend on the options, so they are kept apart for each set of them
    got.rv2 = _original("registry_v2", "registry-v2", [
        ("    ix_cls, _ix_probe_cls = _ix._install()\n",
         "    ix_cls, _ix_probe_cls = _ix._install()\n    ix_cls = _rv3_extend(globals(), ix_cls, _ix_probe_cls)\n"),
        ("    def _get_proof_cls(tls_enabled: bool, tls_deferred: bool) -> type:\n        key = (bool(tls_enabled), bool(tls_deferred))\n",
         "    def _get_proof_cls(tls_enabled: bool, tls_deferred: bool, options) -> type:\n        key = (bool(tls_enabled), bool(tls_deferred), options)\n"),
        ('                {"tls_enabled": key[0], "tls_deferred": key[1]},\n',
         '                {"tls_enabled": key[0], "tls_deferred": key[1], "rv3_options": key[2]},\n'),
        ("    def _verifier_for(image, tls_enabled: bool, tls_deferred: bool) -> LeafVerifier:\n"
         "        key = (bool(tls_enabled), bool(tls_deferred), bool(pause_enabled()))\n",
         "    def _verifier_for(image, tls_enabled: bool, tls_deferred: bool, options=None) -> LeafVerifier:\n"
         "        key = (bool(tls_enabled), bool(tls_deferred), bool(pause_enabled()), options or _rv3_options())\n"),
        ("LeafVerifier(image, _get_proof_cls(key[0], key[1]))", "LeafVerifier(image, _get_proof_cls(key[0], key[1], key[3]))"),
        ("return _verifier_for(self.image, self.tls_enabled, self.tls_deferred)",
         "return _verifier_for(self.image, self.tls_enabled, self.tls_deferred, self.rv3_options)"),
    ], _rv3_extend=extend, _rv3_options=lambda: _options)
    return got


_options: Options = _DEFAULTS
_MARK = re.compile(r"/\* registry-v3 [^\n]* \*/\n")
_stack = _load_stack()
rv2, fs, ut, ISA_LAYERS, NOOP_MNEMONICS = _stack.rv2, _stack.fs, _stack.ut, tuple(_stack.layers), _stack.noop
globals().update({k: v for k, v in vars(rv2).items() if not k.startswith("_") and k not in globals()})      # same names as registry_v2
_tr = rv2._tr
Issue, LiftError, Result, PEImage, linked, cb, md = rv2.Issue, rv2.LiftError, rv2.Result, rv2.PEImage, rv2.linked, rv2.cb, rv2.md
EH_MODEL = ut.EH_MODEL
NEW_MNEMONICS: FrozenSet[str] = fs.NEW_MNEMONICS.union(*(i.mnemonics for i in ISA_LAYERS))


def options() -> Options:
    """The options of this module instance, used where a function or Program is given none."""
    return _DEFAULTS


def _set(new: Options) -> None:
    """Also written into the shared runtime text, from which every kind of Program makes X64M_TAG."""
    global _options
    _options = Options(*map(bool, new))
    ut._set(**dict(list(_options._asdict().items())[:3]))
    layers = " ".join(f"{i.name}@{i.sha256[:16]}" for i in ISA_LAYERS) or "none"
    linked._RUNTIME_TAIL = _MARK.sub("", linked._RUNTIME_TAIL) + f"/* registry-v3 {API_VERSION}: {_options} isa: {layers} */\n"


@contextlib.contextmanager
def _mode(new: Options):
    old = _options
    _set(new)
    try:
        yield
    finally:
        _set(old)


def _take(kw: Dict[str, object]) -> Options:
    """Remove the options of this layer from kw."""
    return _DEFAULTS._replace(**{k: bool(kw.pop(k)) for k in Options._fields if k in kw})


def instance(*, isa: Sequence[IsaLayer] = (), **defaults):
    """An independent copy of this module. isa: layers to add, from the bottom up. defaults: options for everything it does, so
    that it can be the backend= of modules, imports, heap, wide_entry and win32_imports."""
    unknown = set(defaults) - set(Options._fields)
    if unknown:
        raise TypeError(f"unknown options {sorted(unknown)}")
    return _load("_registry_v3_instance", HERE / "registry_v3.py", _RV3_CONFIG=(tuple(isa), Options(**{k: bool(v) for k, v in defaults.items()})))


# ---------------------------------------------------------------- analyzers

class Analyzer(rv2.Analyzer):
    """The complete analyzer. A second one of the same kind follows arguments through a closure, so that functions which only an
    upper layer accepts are not lost there."""

    def _closed(self, roots):
        if "_ut_deep" not in self.__dict__:
            deep = self._ut_deep = type(self)(self.image)
            deep.rv3_options, deep.ut_options, deep.rules, deep.follow, deep.probe = self.rv3_options, self.ut_options, self.rules, True, self.probe
            self._deep, self._deep_results, self._ut_results = deep, {}, {}
        return super()._closed(roots)


class ProbeAnalyzer(Analyzer):
    probe = True

    def function(self, rva: int):
        fn = self.functions.get(rva)
        if fn is None:
            fn = super().function(rva)
            fn.insns.clear(), fn.stmts.clear(), fn.states.clear()
        return fn


_classes: Dict[tuple, type] = {}


def _analyzer_class(*, enable_tls: bool, enable_leaves: bool, allow_callbacks_deferred: bool) -> type:
    """registry_v2 asks for its analyzers here; they get the options in force."""
    key = bool(enable_tls), bool(enable_leaves), bool(allow_callbacks_deferred or not enable_tls), _options
    if key not in _classes:
        _classes[key] = type("UnifiedV3Analyzer_t{:d}_l{:d}_d{:d}".format(*key[:3]), (Analyzer,), {
            "tls_enabled": key[0], "leaves_enabled": key[1], "tls_deferred": key[2], "rv3_options": key[3]})
    return _classes[key]


def _no_deferred_output(img, enable_tls: bool, deferred: bool) -> None:
    """A program must run the TLS callbacks of its image. registry-v2 lets enable_tls=False leave them out; this layer does not."""
    info = _tr._cached(img)
    if isinstance(info, Exception):
        raise LiftError([Issue(info.code, 0, info.detail)])
    if info is not None and info.callbacks and (deferred or not enable_tls):
        raise LiftError([Issue(rv2.DEFERRED_ISSUE, r, "this TLS callback would not run: analysis only, never a program") for r in info.callbacks])


rv2.Analyzer, rv2._analyzer_class, rv2._no_deferred_output = Analyzer, _analyzer_class, _no_deferred_output
cb.CombinedAnalyzer = rv2.ct.ad.Analyzer = Analyzer
for _layer in (rv2.ct, rv2.pr, rv2.dp, rv2.at, rv2.ve, rv2.av):
    _layer.Analyzer = Analyzer
for _layer in (rv2.dp, rv2.at, rv2.ve, rv2.av):
    _layer.ProbeAnalyzer = ProbeAnalyzer
_set(_DEFAULTS)


# ---------------------------------------------------------------- what generated code uses

_FUNCTION = re.compile(r"^(?:static )?void (?:x64m_[0-9a-f]+_)?fn_([0-9a-f]+)\([^\n]*\) \{\n(.*?)^\}", re.M | re.S)
_INSN = re.compile(r"^    /\* 0x[0-9a-f]+: ((?:lock |rep |repne )?\w+)", re.M)


def features(text: str) -> Dict[str, Dict[str, object]]:
    """{function: what it uses of the options}, from generated C. Functions that use none are not listed."""
    out = {}
    for m in _FUNCTION.finditer(text):
        body, use = m.group(2), {}
        got = ut.features(body)
        if got["trap_terminators"]:
            use["trap_terminators"] = got["trap_terminators"]
        if "eh_model" in got:
            use["eh_model"] = got["eh_model"]
        if got["split_functions"]:
            use["split_fragments"] = sum(map(len, got["split_functions"].values()))
        ops = collections.Counter(_INSN.findall(body))
        for i in ISA_LAYERS:
            real, noop = (sum(ops[x] for x in names) for names in (i.mnemonics - i.noop, i.noop))
            if real:
                use.setdefault("isa", {})[i.name] = real
            if noop:
                use.setdefault("noop_hints", {})[i.name] = noop
        if use:
            out[f"0x{m.group(1)}"] = use
    return out


def _report(used: Dict[str, Dict[str, object]], opts: Options, functions: int, dynamic: Optional[Dict[str, int]] = None) -> Dict[str, object]:
    """One section per mode; the numbers of different sections overlap and are never added up."""
    def having(key: str) -> List[str]:
        return [f for f, u in used.items() if key in u]

    dynamic = dynamic or {"enabled": False}
    special = {f for k in ("trap_terminators", "eh_model", "noop_hints") for f in having(k)}
    return {
        "strict": not special and not dynamic["enabled"],
        "functions": functions, "functions_without_special_mode": functions - len(special),
        "trap": {"enabled": opts.trap_insns, "functions": having("trap_terminators"), "terminators": sum(used[f]["trap_terminators"] for f in having("trap_terminators"))},
        "nonthrowing_eh": {"enabled": opts.allow_eh_no_unwind, "model": EH_MODEL, "functions": having("eh_model")},
        "noop_hints": {"enabled": opts.noop_hints, "functions": having("noop_hints"), "instructions": sum(sum(used[f]["noop_hints"].values()) for f in having("noop_hints"))},
        "dynamic": dynamic,
        "split_functions": {"enabled": opts.chained_unwind, "functions": having("split_fragments")},
        "isa_layers": {i.name: sum(u.get("isa", {}).get(i.name, 0) for u in used.values()) for i in ISA_LAYERS},
    }


def isa_layers() -> List[Dict[str, object]]:
    return [{"name": i.name, "api_version": i.api_version, "sha256": i.sha256, "mnemonics": sorted(i.mnemonics), "noop": sorted(i.noop)} for i in ISA_LAYERS]


# ---------------------------------------------------------------- whole-image API

def check(source, **kw) -> List[Issue]:
    """Every reason translate() would refuse; [] means it succeeds. Takes the options of registry_v2.check() and of this layer."""
    with _mode(_take(kw)):
        return rv2.check(source, **kw)


def check_ranges(source, ranges, **kw):
    with _mode(_take(kw)):
        return rv2.check_ranges(source, ranges, **kw)


def find_calls(source, **kw) -> List[Dict[str, object]]:
    with _mode(_take(kw)):
        return rv2.find_calls(source, **kw)


def why_not_leaf(source, rva: int, caller_fn=None, **kw) -> Optional[str]:
    with _mode(_take(kw)):
        return rv2.why_not_leaf(source, rva, caller_fn, **kw)


def is_verified_leaf(source, rva: int, caller_fn=None, **kw) -> bool:
    return why_not_leaf(source, rva, caller_fn, **kw) is None


def callback_report(source, **kw) -> List[Dict[str, object]]:
    with _mode(_take(kw)):
        return rv2.callback_report(source, **kw)


def translate(source, *, prefix: str = "rv3_", header_name: str = "registry_v3.h", **kw) -> Result:
    opts = _take(kw)
    with _mode(opts):
        res = rv2.translate(source, prefix=prefix, header_name=header_name, **kw)
    used = features(res.c_source)
    return Result(res.c_source, res.h_source, {
        **res.manifest, "translator": "registry_v3", "api_version": API_VERSION, "registry_v2_api_version": rv2.API_VERSION,
        "frame_stack_api_version": fs.API_VERSION, "unwind_trap_api_version": ut.API_VERSION, **opts._asdict(), **ut.features(res.c_source),
        "isa_layers": isa_layers(), "report": _report(used, opts, len(_FUNCTION.findall(res.c_source)))})


def build(source, c_files, output, *, prefix: str = "rv3_", flags: Sequence[str] = (), **kw) -> Result:
    """Translate and compile together with c_files, which include TRANSLATED_H."""
    out = pathlib.Path(output)
    res = translate(source, prefix=prefix, header_name=out.name + ".h", **kw)
    c_path = res.write(out.with_name(out.name + ".c"))
    subprocess.run(["clang", *rv2.CFLAGS, f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"', *flags,
                    *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


# ---------------------------------------------------------------- separate compilation

class LinkError(rv2.LinkError):
    pass


class Program(rv2.Program):
    """registry_v2.Program with the options of this layer. All options are part of X64M_TAG."""

    def __init__(self, source, *, analyzer_class=None, **kw) -> None:
        self.rv3_options = _take(kw)
        if analyzer_class is not None and issubclass(analyzer_class, Analyzer):
            analyzer_class = type(analyzer_class.__name__, (analyzer_class,), {"rv3_options": self.rv3_options})
        with _mode(self.rv3_options):
            super().__init__(source, analyzer_class=analyzer_class, **kw)

    def _dynamic_analyzer(self, parent):
        prog, owned = self, None

        def fragments(image) -> Dict[int, list]:
            """{function: its split fragments}, whether or not anything leads there"""
            nonlocal owned
            if owned is None:
                owned, index = {}, ut.UnwindIndex(image)
                for rf in image.runtime_functions:
                    if index.is_chained(rf):
                        with contextlib.suppress(ut.BadUnwind):     # a damaged fragment has no owner and is never translated
                            owned.setdefault(index.primary(rf).begin, []).append(rf)
            return owned

        class RegistryV3Analyzer(super()._dynamic_analyzer(parent)):
            def _covered(self, fn) -> bool:
                """An indirect jump is a tail call only if no code of the function is left unexplained, in fragments either."""
                for rf in fragments(prog.image).get(fn.rva, ()):
                    at = rf.begin
                    for r in sorted(r for r in fn.insns if rf.begin <= r < rf.end):
                        if r > at and not self._is_padding(at, r):
                            return False
                        at = r + fn.insns[r].size
                    if not (at >= rf.end or at > rf.begin and self._is_padding(at, rf.end)):
                        return False
                return super()._covered(fn)

        return RegistryV3Analyzer

    def _header(self) -> str:
        with _mode(self.rv3_options):
            text = super()._header()
        old = self.tag
        self.tag = hashlib.sha256(f"registry_v3:{API_VERSION}:{self.rv3_options}\n{text}".encode()).hexdigest()[:16]
        return rv2._swap_once(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def compile(self, units, output, *, flags: Sequence[str] = ()) -> pathlib.Path:
        out = super().compile(units, output, flags=flags)
        side = out.with_suffix(".json")
        meta = json.loads(side.read_text())
        meta["registry_v3"] = {"options": self.rv3_options._asdict(), "features": features(out.with_suffix(".c").read_text())}
        side.write_text(json.dumps(meta, indent=1) + "\n")
        return out

    def requirements(self, objects, entries=(), **kw) -> LinkError:
        e = super().requirements(objects, entries, **kw)
        problems = list(e.problems)
        for o in map(pathlib.Path, objects):
            try:
                ok = json.loads(o.with_suffix(".json").read_text()).get("registry_v3", {}).get("options") == self.rv3_options._asdict()
            except (OSError, ValueError):
                ok = True                               # reported below as missing description
            if not ok:
                problems.append(f"{o.name} was not described by registry-v3 with these options")
        return LinkError(e.missing, problems, self.imports)

    def link(self, objects, output, **kw) -> Dict[str, object]:
        objects = [pathlib.Path(o).resolve() for o in objects]
        with _mode(self.rv3_options):
            m = super().link(objects, output, **kw)
        used = {}
        for o in objects:
            used.update(json.loads(o.with_suffix(".json").read_text())["registry_v3"]["features"])
        dynamic = {"enabled": self.dynamic_calls, "calls": sum(len(u.get("dynamic_calls", ())) for u in m["units"]),
                   "jumps": sum(len(u.get("dynamic_jumps", ())) for u in m["units"])}
        m["registry_v3"] = {"api_version": API_VERSION, "options": self.rv3_options._asdict(), "isa_layers": isa_layers(),
                            "report": _report(used, self.rv3_options, len(m["units"]), dynamic)}
        out = pathlib.Path(output).resolve()
        out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def program(source, **kw) -> Program:
    return Program(source, **kw)


# ---------------------------------------------------------------- coverage, for a separate measurement

MODES: Dict[str, Dict[str, bool]] = {
    "strict": {},
    "trap": {"trap_insns": True},
    "nonthrowing": {"allow_eh_no_unwind": True},
    "trap+nonthrowing": {"trap_insns": True, "allow_eh_no_unwind": True},
    "dynamic": {"dynamic_calls": True},
    "dynamic+trap+nonthrowing": {"dynamic_calls": True, "trap_insns": True, "allow_eh_no_unwind": True},
}


def coverage(source, ranges: Iterable[Tuple[int, int]], *, mode: str = "strict", noop_hints: bool = False, enable_tls: bool = True,
             allow_callbacks_deferred: bool = False, progress=None, **kw) -> Dict[str, object]:
    """How many of the functions at ranges can be translated: alone, and with everything they need. Counts only: no address, name
    or byte of the image is in the result. One call is one mode; numbers of different modes must not be added up.
    In a dynamic mode, targets of dispatched calls are not part of "complete", and no registry is formed."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    prog = Program(source, noop_hints=noop_hints, enable_tls=enable_tls, allow_callbacks_deferred=allow_callbacks_deferred, **MODES[mode], **kw)
    ranges = list(ranges)
    size = dict(ranges)
    needs: Dict[int, Tuple[int, ...]] = {}
    marks: Dict[str, Set[int]] = collections.defaultdict(set)
    refused: Dict[str, Set[int]] = collections.defaultdict(set)
    alone, starts = 0, []
    for n, (a, b) in enumerate(ranges):
        got = prog._make(a, b)
        starts.append(a)
        if isinstance(got, md.Unit):
            alone += 1
        else:                                           # a range that is not exactly a function is not a root
            for i in got:
                marks["refused range"].add(a)
        todo = [a]
        while todo:
            r = todo.pop()
            if r in needs or r == rv2.REGISTRY and prog.dynamic_calls:
                continue
            u = prog._make(r)
            if not isinstance(u, md.Unit):
                needs[r] = ()
                for i in u:
                    refused[i.code].add(r)
                continue
            needs[r] = tuple(u.requires)
            todo += u.requires
            for f in features(u.c_source).values():
                for key, name in (("trap_terminators", "trap"), ("eh_model", "nonthrowing_eh"), ("noop_hints", "noop_hints"), ("split_fragments", "split_functions"), ("isa", "isa_layers")):
                    if key in f:
                        marks[name].add(r)
            if getattr(u, "dynamic_calls", ()) or getattr(u, "dynamic_jumps", ()):
                marks["dynamic"].add(r)
        if progress:
            progress(n + 1, len(ranges))
    users: Dict[int, List[int]] = collections.defaultdict(list)
    for r, targets in needs.items():
        for t in targets:
            users[t].append(r)

    def reaching(nodes: Iterable[int]) -> Set[int]:
        seen, todo = set(), list(nodes)
        while todo:
            r = todo.pop()
            if r not in seen:
                seen.add(r)
                todo += users[r]
        return seen

    bad = reaching(set().union(*refused.values())) if refused else set()
    complete = [a for a in starts if a not in bad and a not in marks["refused range"]]
    special = {k: reaching(marks[k]) for k in ("trap", "nonthrowing_eh", "noop_hints", "dynamic", "split_functions", "isa_layers")}
    info = prog.tls_info if enable_tls else _tr._cached(prog.image)
    skipped = bool(info is not None and not isinstance(info, Exception) and info.callbacks and (allow_callbacks_deferred or not enable_tls))
    return {
        "api_version": API_VERSION, "mode": mode, "options": prog.rv3_options._asdict(), "dynamic_calls": prog.dynamic_calls, "enable_tls": enable_tls,
        "isa_layers": [i.name for i in ISA_LAYERS], "never_add_to_other_modes": True, "linkable": not skipped and not isinstance(info, Exception),
        "analysis_only": skipped, "ranges": len(ranges), "bytes": sum(b - a for a, b in ranges),
        "alone": alone, "complete": len(complete), "complete_bytes": sum(size[a] - a for a in complete),
        "complete_using": {k: sum(a in s for a in complete) for k, s in special.items()},
        "complete_strictly": sum(not any(a in special[k] for k in ("trap", "nonthrowing_eh", "noop_hints", "dynamic")) for a in complete),
        "functions_seen": len(needs), "refused_functions": {k: len(v) for k, v in sorted(refused.items())},
        "blocked_ranges": {k: sum(a in s for a in starts) for k, v in sorted(refused.items()) for s in [reaching(v)]},
    }
