#!/usr/bin/env python3
"""Opt-in closed-program argument-propagation planner on wide-entry + address-values.

Lives solely inside static-recomp/closed-calls/; zero sibling files modified.

Strictly reuses dispatch's intraprocedural argument prover across exact internal
callers (including direct calls, tail calls, pointer calls, pointer tails, and
recursion) via a bounded fixed point over the FULL layered analyzer stack
(address-values v1.1 -> vector-extra v1.0 -> atomics v1.1 -> dispatch -> ... +
imports/heap), with ZERO conditional rules and ZERO guesses:

  - Externally callable roots ALWAYS enter with unknown arguments (`{}`).
  - If any internal caller passes an unknown/over-budget value, or has any
    uncertain/indirect edge, that argument register widens to unknown and any
    unproven call site fails closed.
  - All specialized object units, runtime.o, and entries.o carry a closure
    context tag hashing (base_tag, max_args, exact sorted roots, exact closure
    unit RVAs, and canonical proof table), preventing mixed contexts, extra
    entry points, stale/tampered objects, or missing objects at link time.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import itertools
import json
import pathlib
import re
import subprocess
import sys
import types
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
DEFAULT_WIDE_ENTRY = HERE.parent / "wide-entry" / "wide_entry.py"
DEFAULT_ADDRESS_VALUES = HERE.parent / "address-values" / "address_values.py"
DEFAULT_MAX_ARGS = 32
DEFAULT_MAX_CLOSED_FUNCTIONS = 128
DEFAULT_MAX_ARG_VALUES = 64
_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})
_BAD_PROOF_KINDS = frozenset({"conditional", "probe"})


def _load_private_module(path: pathlib.Path, mod_name: str):
    resolved = path.resolve()
    before_mods = dict(sys.modules)
    before_path = list(sys.path)
    try:
        sys.path.insert(0, str(resolved.parent))
        spec = importlib.util.spec_from_file_location(mod_name, resolved)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before_mods)
        sys.path[:] = before_path
    return mod


class _UnprovenProxy:
    """Non-mutating proxy exposing top-level `Unproven` for address-values v1.1."""

    def __init__(self, mod, unproven_exc) -> None:
        self._mod = mod
        self.Unproven = unproven_exc

    def __getattr__(self, name: str):
        return getattr(self._mod, name)


def _wrap_backend_with_unproven(be):
    if hasattr(be, "Unproven"):
        return be
    jt_u = getattr(getattr(be, "jump_tables", None), "Unproven", None)
    dp_u = getattr(getattr(be, "dp", None), "Unproven", None)
    ct_u = getattr(getattr(be, "ct", None), "Unproven", None)
    if jt_u is None or not (jt_u is dp_u is ct_u):
        raise RuntimeError("backend lacks consistent Unproven exception class")
    return _UnprovenProxy(be, jt_u)


def load_address_values():
    av = _load_private_module(DEFAULT_ADDRESS_VALUES, "_cc_address_values")
    return _wrap_backend_with_unproven(av)


we = _load_private_module(DEFAULT_WIDE_ENTRY, "_cc_wide_entry")
LinkError = we.LinkError


def _join_args_bounded(a: Optional[dict], b: dict, max_arg_values: int) -> dict:
    if a is None:
        return b
    out = {}
    for reg in a.keys() & b.keys():
        values = a[reg][0] | b[reg][0]
        if len(values) <= max_arg_values:
            src = a[reg][1] and b[reg][1] and (a[reg][1] | b[reg][1])
            out[reg] = (values, src or None)
    return out


def _cap_args(args: dict, max_arg_values: int) -> dict:
    return {reg: val for reg, val in args.items() if len(val[0]) <= max_arg_values}


@dataclasses.dataclass(frozen=True)
class ProofRecord:
    fn_rva: int
    site_rva: int
    is_tail: bool
    kind: str
    targets: Tuple[int, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "fn": f"0x{self.fn_rva:x}",
            "site": f"0x{self.site_rva:x}",
            "is_tail": self.is_tail,
            "kind": self.kind,
            "targets": [f"0x{t:x}" for t in self.targets],
        }


def _unit_fingerprint(u) -> str:
    payload = json.dumps(
        {"meta": u.to_dict(), "c_source": u.c_source},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _compute_proofs_digest(proofs: Sequence[ProofRecord]) -> str:
    proofs_json = json.dumps([p.to_dict() for p in proofs], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(proofs_json.encode()).hexdigest()[:16]


def _compute_closure_tag(
    base_tag: str,
    max_args: int,
    roots: Sequence[int],
    unit_rvas: Sequence[int],
    proofs_digest: str,
) -> str:
    ctx_key = (
        f"closed_calls:{API_VERSION}:base_tag={base_tag}:max_args={max_args}:"
        f"roots={list(roots)}:units={list(unit_rvas)}:proofs={proofs_digest}"
    )
    return hashlib.sha256(ctx_key.encode()).hexdigest()[:16]


@dataclasses.dataclass(frozen=True)
class ClosedPlan:
    entries: Mapping[str, int]
    roots: Tuple[int, ...]
    units: Mapping[int, object]             # immutable MappingProxyType: RVA -> Unit / ImportUnit
    proofs: Tuple[ProofRecord, ...]
    refused: Mapping[int, tuple]            # immutable MappingProxyType: RVA -> tuple of Issues
    closure_tag: str
    proofs_digest: str
    steps: int
    base_tag: str = ""
    pe_sha256: str = ""
    max_args: int = 0
    max_closed_functions: int = 0
    max_arg_values: int = 0
    optimize: bool = True
    heap_size: int = 0
    unit_digests: Tuple[Tuple[int, str], ...] = ()

    @property
    def complete(self) -> bool:
        return not self.refused


def _empty_refused_plan(names: Dict[str, int], roots: Tuple[int, ...], refused: Dict[int, tuple], steps: int, prog: "Program") -> ClosedPlan:
    return ClosedPlan(
        types.MappingProxyType(dict(names)),
        roots,
        types.MappingProxyType({}),
        (),
        types.MappingProxyType(dict(sorted(refused.items()))),
        "",
        "",
        steps,
        base_tag=prog.tag,
        pe_sha256=hashlib.sha256(prog.image.data).hexdigest(),
        max_args=prog.max_args,
        max_closed_functions=prog.max_closed_functions,
        max_arg_values=prog.max_arg_values,
        optimize=prog.optimize,
        heap_size=prog.heap_size,
        unit_digests=(),
    )


class ClosedContext:
    """Specialized linking/compilation context bound to one exact proven ClosedPlan."""

    def __init__(self, prog: "Program", plan: ClosedPlan) -> None:
        if not isinstance(plan, ClosedPlan):
            raise TypeError("plan must be a ClosedPlan")
        if not plan.complete or plan.refused:
            raise prog.LiftError(list(itertools.chain.from_iterable(plan.refused.values())))
        if not plan.roots:
            raise ValueError("closed plan has empty roots")
        # Validate exact origin (image SHA-256, base tag, and all program settings).
        actual_sha = hashlib.sha256(prog.image.data).hexdigest()
        if plan.base_tag != prog.tag:
            raise ValueError(f"closed plan base_tag mismatch: plan={plan.base_tag!r} != program={prog.tag!r}")
        if plan.pe_sha256 != actual_sha:
            raise ValueError("closed plan PE SHA-256 does not match this program's image")
        if plan.max_args != prog.max_args:
            raise ValueError(f"closed plan max_args mismatch: plan={plan.max_args} != program={prog.max_args}")
        if plan.max_closed_functions != prog.max_closed_functions:
            raise ValueError("closed plan max_closed_functions does not match this program")
        if plan.max_arg_values != prog.max_arg_values:
            raise ValueError("closed plan max_arg_values does not match this program")
        if plan.optimize != prog.optimize:
            raise ValueError("closed plan optimize setting does not match this program")
        if plan.heap_size != prog.heap_size:
            raise ValueError("closed plan heap_size does not match this program")

        # Validate fresh exact plan contents & closure binding (prevent tampered/forged plans).
        sorted_roots = tuple(sorted(set(plan.roots)))
        if sorted_roots != plan.roots:
            raise ValueError("closed plan roots are not strictly sorted unique RVAs")
        if not all(r in plan.units for r in plan.roots):
            raise ValueError("closed plan missing unit for one or more roots")
        for p in plan.proofs:
            if p.kind in _BAD_PROOF_KINDS:
                raise ValueError(f"closed plan contains non-strict proof kind {p.kind!r}")
        recomputed_pd = _compute_proofs_digest(plan.proofs)
        if recomputed_pd != plan.proofs_digest:
            raise ValueError("closed plan proofs_digest does not match plan proofs")
        sorted_unit_rvas = sorted(plan.units.keys())
        recomputed_tag = _compute_closure_tag(
            plan.base_tag, plan.max_args, plan.roots, sorted_unit_rvas, recomputed_pd
        )
        if recomputed_tag != plan.closure_tag:
            raise ValueError("closed plan closure_tag does not match recomputed closure binding")
        expected_digests = tuple((r, _unit_fingerprint(plan.units[r])) for r in sorted_unit_rvas)
        if expected_digests != plan.unit_digests:
            raise ValueError("closed plan unit contents do not match recorded unit_digests")
        expected_unit_set = set(sorted_unit_rvas)
        for r, u in plan.units.items():
            if u.rva != r or u.symbol != f"x64m_{recomputed_tag}_fn_{r:x}":
                raise ValueError(f"closed plan unit symbol/RVA mismatch at 0x{r:x}")
            if u.conditional:
                raise ValueError(f"closed plan contains conditional unit at 0x{r:x}")
            for t in u.requires:
                if t not in expected_unit_set:
                    raise ValueError(f"closed plan unit 0x{r:x} requires missing unit 0x{t:x}")

        self.prog = prog
        self.plan = plan
        self.tag = recomputed_tag
        self._unit_digests = dict(expected_digests)
        self._auth_units = {r: plan.units[r] for r in sorted_unit_rvas}
        self._auth_dicts = {r: plan.units[r].to_dict() for r in sorted_unit_rvas}
        self.header_name = f"guest_{self.tag}.h"
        self.header = re.sub(
            rf"#define X64M_TAG {re.escape(prog.tag)}\b",
            f"#define X64M_TAG {self.tag}",
            prog.header,
        )
        if f"#define X64M_TAG {self.tag}" not in self.header:
            raise RuntimeError("failed to specialize guest header tag")

    def symbol(self, rva: int) -> str:
        return f"x64m_{self.tag}_fn_{rva:x}"

    def _source(self, units: Sequence[object]) -> str:
        own = {u.rva for u in units}
        need = sorted({t for u in units for t in u.requires} | own)
        return "\n".join([
            f'#include "{self.header_name}"',
            *(f"void {self.symbol(t)}{we.md._FN_ARGS};" for t in need),
            *(u.c_source for u in units),
            "",
        ])

    def _write_header(self, folder: pathlib.Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        h = folder / self.header_name
        if not h.exists() or h.read_text() != self.header:
            h.write_text(self.header)

    def _meta_payload(self, obj_path: pathlib.Path, units: Sequence[object]) -> Dict[str, object]:
        return {
            "tag": self.tag,
            "object_sha256": hashlib.sha256(obj_path.read_bytes()).hexdigest(),
            "closure_context": {
                "api_version": API_VERSION,
                "closure_tag": self.tag,
                "base_tag": self.plan.base_tag,
                "pe_sha256": self.plan.pe_sha256,
                "roots": [f"0x{r:x}" for r in self.plan.roots],
                "closure_units": [f"0x{r:x}" for r in sorted(self._auth_units)],
                "proofs_digest": self.plan.proofs_digest,
                "max_args": self.prog.max_args,
            },
            "units": [self._auth_dicts[u.rva] for u in units],
        }

    def _check_authorized_unit(self, u) -> None:
        rva = getattr(u, "rva", None)
        auth = self._auth_units.get(rva)
        if auth is None:
            raise ValueError(f"unit 0x{rva:x} is not part of this closed-call plan" if isinstance(rva, int) else "foreign unit object")
        if getattr(u, "symbol", None) != self.symbol(rva):
            raise ValueError(f"unit 0x{rva:x} symbol does not belong to this closed-call context")
        if getattr(u, "conditional", False):
            raise ValueError(f"unit 0x{rva:x} is marked conditional")
        if _unit_fingerprint(u) != self._unit_digests[rva]:
            raise ValueError(f"unit 0x{rva:x} does not match authoritative proven plan unit (modified or foreign)")

    def compile(self, units: Union[object, Sequence[object]], output: Union[str, pathlib.Path], *,
                flags: Sequence[str] = ()) -> pathlib.Path:
        ulist = [units] if not isinstance(units, (list, tuple)) else list(units)
        if not ulist or len({getattr(u, "rva", None) for u in ulist}) != len(ulist):
            raise ValueError("needs units, each once")
        # Strictly reject foreign or modified units BEFORE writing any file.
        for u in ulist:
            self._check_authorized_unit(u)
        out = pathlib.Path(output).resolve()
        self._write_header(out.parent)
        out.with_suffix(".c").write_text(self._source(ulist))
        self.prog._clang(["-c", *flags, out.with_suffix(".c").name, "-o", out.name], out.parent)
        out.with_suffix(".json").write_text(json.dumps(self._meta_payload(out, ulist), indent=1) + "\n")
        return out

    def compile_each(self, units: Iterable[object], folder: Union[str, pathlib.Path], *,
                     flags: Sequence[str] = ()) -> List[pathlib.Path]:
        ulist = list(units)
        for u in ulist:
            self._check_authorized_unit(u)
        folder = pathlib.Path(folder)
        self._write_header(folder)
        return [self.compile(u, folder / f"fn_{u.rva:x}.o", flags=flags) for u in ulist]

    def symbols(self, obj: Union[str, pathlib.Path]) -> Tuple[Set[str], Set[str]]:
        return self.prog.symbols(obj)

    def _auth_reach_info(self) -> Dict[int, dict]:
        """Authoritative reach/tails derived solely from proven plan (NEVER from .json metadata)."""
        return {r: {"reach": u.reach, "tails": [f"0x{t:x}" for t in u.tails]} for r, u in self._auth_units.items()}

    def _validate_entries_and_reach(self, entries, wide_entries) -> Tuple[Dict[str, int], Dict[str, int], List[str]]:
        if not self.plan.roots:
            return {}, {}, ["closed plan has empty roots"]
        std_map = self.prog._entries(entries)
        wide_map = self.prog._entries(wide_entries)
        probs: List[str] = []
        allowed_roots = set(self.plan.roots)
        for label, emap in (("entry", std_map), ("wide entry", wide_map)):
            for name, r in emap.items():
                if r not in allowed_roots:
                    probs.append(f"{label} {name} is not in the proven closed roots")
        # Derive reach & tails strictly from the authoritative proven plan!
        auth_info = self._auth_reach_info()
        probs += self.prog._check_entry_reach(
            std_map, auth_info, self.prog.linked.ARG_LIMIT, self.prog.linked.WRAPPER_ARGS, "entry"
        )
        probs += self.prog._check_entry_reach(
            wide_map, auth_info, self.prog.wide_arg_limit, self.prog.max_args, "wide entry"
        )
        return std_map, wide_map, probs

    def _verify_object_context(self, o: pathlib.Path, defined_rvas: Set[int], seen_meta_rvas: Set[int]) -> List[str]:
        probs: List[str] = []
        try:
            meta = json.loads(o.with_suffix(".json").read_text())
        except (OSError, ValueError):
            return [f"{o.name} has no readable .json metadata"]
        if not isinstance(meta, dict):
            return [f"{o.name} .json metadata is not an object"]
        if meta.get("object_sha256") != hashlib.sha256(o.read_bytes()).hexdigest():
            probs.append(f"{o.name} failed object SHA-256 verification (stale or tampered)")
        if meta.get("tag") != self.tag:
            probs.append(f"{o.name} belongs to another context tag")
        ctx = meta.get("closure_context")
        if not isinstance(ctx, dict):
            probs.append(f"{o.name} is missing closure_context binding")
            return probs
        expected_roots = [f"0x{r:x}" for r in self.plan.roots]
        expected_units = [f"0x{r:x}" for r in sorted(self._auth_units)]
        if ctx.get("api_version") != API_VERSION:
            probs.append(f"{o.name} closure_context api_version mismatch")
        if ctx.get("closure_tag") != self.tag:
            probs.append(f"{o.name} closure_tag mismatch")
        if ctx.get("base_tag") != self.plan.base_tag:
            probs.append(f"{o.name} base_tag mismatch")
        if ctx.get("pe_sha256") != self.plan.pe_sha256:
            probs.append(f"{o.name} pe_sha256 mismatch")
        if ctx.get("roots") != expected_roots:
            probs.append(f"{o.name} roots binding mismatch")
        if ctx.get("closure_units") != expected_units:
            probs.append(f"{o.name} closure_units binding mismatch")
        if ctx.get("proofs_digest") != self.plan.proofs_digest:
            probs.append(f"{o.name} proofs_digest mismatch")
        if ctx.get("max_args") != self.prog.max_args:
            probs.append(f"{o.name} max_args mismatch")

        # Validate per-object unit descriptions strictly match exact defined units and authoritative plan!
        raw_units = meta.get("units")
        if not isinstance(raw_units, list):
            probs.append(f"{o.name} .json units field is malformed (not a list)")
            return probs
        obj_meta_rvas: Set[int] = set()
        for entry in raw_units:
            if not isinstance(entry, dict) or not isinstance(entry.get("rva"), str):
                probs.append(f"{o.name} contains malformed unit record in .json")
                continue
            try:
                rva = int(entry["rva"], 16)
            except ValueError:
                probs.append(f"{o.name} contains invalid RVA in .json unit record")
                continue
            if rva in obj_meta_rvas or rva in seen_meta_rvas:
                probs.append(f"{o.name} contains duplicate unit record 0x{rva:x} in .json")
                continue
            obj_meta_rvas.add(rva)
            seen_meta_rvas.add(rva)
            auth_dict = self._auth_dicts.get(rva)
            if auth_dict is None:
                probs.append(f"{o.name} describes unexpected unit 0x{rva:x} not in closed plan")
                continue
            if entry != auth_dict:
                probs.append(f"{o.name} unit record 0x{rva:x} does not match authoritative plan (altered metadata/reach/tails)")
        if obj_meta_rvas != defined_rvas:
            missing_meta = sorted(defined_rvas - obj_meta_rvas)
            extra_meta = sorted(obj_meta_rvas - defined_rvas)
            if missing_meta:
                probs.append(f"{o.name} .json is missing description for defined unit 0x{missing_meta[0]:x}")
            if extra_meta:
                probs.append(f"{o.name} .json describes undefined unit 0x{extra_meta[0]:x}")
        return probs

    def requirements(self, objects: Sequence[Union[str, pathlib.Path]],
                     entries: Iterable[Union[str, int]] = (), *,
                     wide_entries: Iterable[Union[str, int]] = ()) -> LinkError:
        std_map, wide_map, problems = self._validate_entries_and_reach(entries, wide_entries)
        missing: Dict[int, List[str]] = {}
        where: Dict[int, List[str]] = {}
        seen_meta_rvas: Set[int] = set()
        own = f"x64m_{self.tag}_fn_"
        rva_of = lambda s: int(s[len(own):], 16)  # noqa: E731

        for o in map(pathlib.Path, objects):
            if not o.is_file():
                problems.append(f"{o.name} is missing")
                continue
            defined, undefined = self.symbols(o)
            foreign = sorted(s for s in (defined | undefined) if not s.startswith(f"x64m_{self.tag}_"))
            if foreign:
                problems.append(f"{o.name} was built for another context/image/option set ({foreign[0]})")
                continue
            defined_rvas: Set[int] = set()
            for s in defined:
                if s.startswith(own):
                    r = rva_of(s)
                    defined_rvas.add(r)
                    where.setdefault(r, []).append(o.name)
            for s in undefined:
                if s.startswith(own):
                    missing.setdefault(rva_of(s), []).append(o.name)
            problems += self._verify_object_context(o, defined_rvas, seen_meta_rvas)

        problems += [f"function 0x{r:x} is defined by {' and '.join(w)}" for r, w in sorted(where.items()) if len(w) > 1]

        # Every closure unit must be defined (prevents silently omitting a proof-covered target).
        for r in sorted(self._auth_units):
            if r not in where:
                missing.setdefault(r, []).append("closed plan unit")
        for label, emap in (("entry", std_map), ("wide entry", wide_map)):
            for name, r in emap.items():
                if r not in where:
                    missing.setdefault(r, []).append(f"{label} {name}")

        return LinkError({r: sorted(set(w)) for r, w in missing.items() if r not in where}, problems, self.prog.imports)

    def support(self, folder: Union[str, pathlib.Path], entries: Iterable[Union[str, int]] = (), *,
                wide_entries: Iterable[Union[str, int]] = (), prefix: str = "cc_",
                wide_prefix: Optional[str] = None, flags: Sequence[str] = ()) -> List[pathlib.Path]:
        std_list = list(entries)
        wide_list = list(wide_entries)
        if not std_list and not wide_list:
            raise ValueError("support requires at least one entry in entries or wide_entries")
        # Enforce exact root and authoritative reach guards BEFORE writing any file!
        std_names, wide_names, probs = self._validate_entries_and_reach(std_list, wide_list)
        if probs:
            raise LinkError({}, probs, self.prog.imports)
        folder = pathlib.Path(folder).resolve()
        self._write_header(folder)
        wp = wide_prefix if wide_prefix is not None else f"{prefix}wide_"
        c, h = self.prog._entry_files_wide(std_names, wide_names, prefix, wp)
        c = c.replace(f'#include "{self.prog.header_name}"', f'#include "{self.header_name}"')
        c = c.replace(f"x64m_{self.prog.tag}_fn_", f"x64m_{self.tag}_fn_")
        rt = self.prog.runtime_source().replace(f'#include "{self.prog.header_name}"', f'#include "{self.header_name}"')
        (folder / "entries.h").write_text(h)
        for name, text in (("runtime", rt), ("entries", c)):
            (folder / f"{name}.c").write_text(text)
            self.prog._clang(["-c", *flags, f"{name}.c", "-o", f"{name}.o"], folder)
        return [folder / "runtime.o", folder / "entries.o"]

    def link(self, objects: Sequence[Union[str, pathlib.Path]], output: Union[str, pathlib.Path], *,
             entries: Iterable[Union[str, int]] = (), wide_entries: Iterable[Union[str, int]] = (),
             c_files: Sequence[Union[str, pathlib.Path]] = (), prefix: str = "cc_",
             wide_prefix: Optional[str] = None, flags: Sequence[str] = ()) -> Dict[str, object]:
        std_list = list(entries)
        wide_list = list(wide_entries)
        if not std_list and not wide_list:
            raise ValueError("link requires at least one entry in entries or wide_entries")
        objects = [pathlib.Path(o).resolve() for o in objects]
        state = self.requirements(objects, std_list, wide_entries=wide_list)
        if state.missing or state.problems:
            raise state
        out = pathlib.Path(output).resolve()
        folder = out.with_name(out.name + ".support")
        wp = wide_prefix if wide_prefix is not None else f"{prefix}wide_"
        extra = self.support(folder, std_list, wide_entries=wide_list, prefix=prefix, wide_prefix=wp, flags=flags)
        subprocess.run(
            [
                "clang", *self.prog.CFLAGS,
                f'-DTRANSLATED_H="{folder / "entries.h"}"',
                *flags,
                *map(str, c_files),
                *map(str, [*objects, *extra]),
                "-lm", "-o", str(out),
            ],
            check=True,
        )
        std_map = self.prog._entries(std_list)
        wide_map = self.prog._entries(wide_list)
        manifest = {
            "translator": "closed_calls",
            "api_version": API_VERSION,
            "closure_tag": self.tag,
            "base_tag": self.plan.base_tag,
            "proofs_digest": self.plan.proofs_digest,
            "roots": [f"0x{r:x}" for r in self.plan.roots],
            "proofs": [p.to_dict() for p in self.plan.proofs],
            "wide_entry": {
                "api_version": we.API_VERSION,
                "max_args": self.prog.max_args,
                "wide_arg_limit": self.prog.wide_arg_limit,
                "wide_prefix": wp,
                "wide_entries": {k: f"0x{v:x}" for k, v in wide_map.items()},
            },
            "entry_points": {k: f"0x{v:x}" for k, v in std_map.items()},
            "pe_sha256": self.plan.pe_sha256,
            "objects": len(objects),
            "functions": len(self._auth_units),
            "conditional": False,
        }
        out.with_name(out.name + ".json").write_text(json.dumps(manifest, indent=1) + "\n")
        return manifest


class Program(we.Program):
    """wide-entry.Program with opt-in strict closed-program argument propagation.

    Uses address-values v1.1 by default (with local non-mutating Unproven export).
    Refuses conditional rules entirely.
    """

    def __init__(
        self,
        source,
        *,
        max_args: int = DEFAULT_MAX_ARGS,
        max_closed_functions: int = DEFAULT_MAX_CLOSED_FUNCTIONS,
        max_arg_values: int = DEFAULT_MAX_ARG_VALUES,
        heap_size: int = we.DEFAULT_HEAP,
        backend=None,
        optimize: bool = True,
        analyzer_class=None,
    ) -> None:
        if type(max_closed_functions) is not int or max_closed_functions < 1:
            raise ValueError("max_closed_functions must be a positive int")
        if type(max_arg_values) is not int or max_arg_values < 1:
            raise ValueError("max_arg_values must be a positive int")
        self.max_closed_functions = max_closed_functions
        self.max_arg_values = max_arg_values
        if backend is None:
            backend = load_address_values()
        else:
            backend = _wrap_backend_with_unproven(backend)
        super().__init__(
            source,
            max_args=max_args,
            heap_size=heap_size,
            backend=backend,
            optimize=optimize,
            rules=None,  # strictly NO conditional rules
            analyzer_class=analyzer_class,
        )

    def _possible_code_target(self, t: int) -> bool:
        rf = self.image.runtime_function(t)
        sect = self.image.section_at(t)
        return sect is not None and sect.is_code and (rf is None or rf.begin == t)

    def _emit_specialized_unit(self, fn, specialized_sym, closed_tag_hint: str = ""):
        img = self.image
        start = fn.rva
        deep = {t: set(self.linked._REGS) - {"rsp"} for t in fn.targets}
        text = self.linked._emit_function(fn, {start: fn}, deep, img.image_base, self.optimize)
        if self.optimize:
            text = we.md._swap(text, "st->mem = mem; st->rsp = rsp;", "st->mem = mem; st->rsp = rsp; st->inst = ctx->inst;")
        text = we.md._swap(text, f"static void fn_{start:x}(", f"void fn_{start:x}(")
        used = {int(x, 16) for x in re.findall(r"\bfn_([0-9a-f]+)\(ctx", text)}
        if used != set(fn.targets):
            raise RuntimeError("the generated calls differ from the analyzed ones")
        text = re.sub(r"\bfn_([0-9a-f]+)\(", lambda m: specialized_sym(int(m.group(1), 16)) + "(", text)
        # Apply imports.py slot constant substitution verbatim!
        if self.imports.keys() & set(fn.targets):
            for slot, imp in self.imports.items():
                at = f"0x{img.image_base + slot:x}ULL"
                text = text.replace(f"x64_load64(st, ({at}))", f"/* {imp} */ {at}")
                if (slot in fn.targets) != (f"case {at}:" in text):
                    raise RuntimeError("the generated import calls differ from the analyzed ones")
        tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
        pointers = [*getattr(fn, "pointer_calls", {}).values(), *getattr(fn, "pointer_tails", {}).values()]
        last = max(r + i.size for r, i in fn.insns.items())
        rf = img.runtime_function(start)
        return we.md.Unit(
            start,
            rf.end if rf else last,
            specialized_sym(start),
            text,
            tuple(fn.targets),
            tuple(t for t in fn.targets if t not in self.imports and not self._possible_code_target(t)),
            tuple(sorted({*fn.tails.values(), *tail_ptr})),
            fn.reach,
            any(p.kind in _BAD_PROOF_KINDS for p in pointers),
            len(fn.insns),
        )

    def _emit_specialized_import(self, imp, specialized_sym):
        sym = specialized_sym(imp.slot)
        pop = "" if self.optimize else "    ctx->rsp = rsp + 8;\n"
        text = (
            f"{we.im._HELPERS}/* {imp} */\nvoid {sym}{we.md._FN_ARGS} {{\n    ctx->mem = mem;\n"
            f'    if (x64_load_n(ctx, rsp, 8) != ra) x64_trap(ctx, "return address changed");\n{pop}'
            f"    {we.im.SUPPORTED[imp.dll, imp.name]}\n}}"
        )
        return we.im.ImportUnit(imp.slot, imp.slot + 8, sym, text, (), (), (), 0, False, 0, str(imp))

    def plan_closed(self, entries: Iterable[Union[str, int]]) -> ClosedPlan:
        """Strictly prove argument propagation over exact internal callers of `entries`.

        Externally callable roots ALWAYS start with unknown arguments (`{}`).
        Any unresolved call, non-strict proof, unknown import, impossible target,
        or budget overflow fails closed (`plan.complete == False`).
        """
        names = self._entries(entries)
        roots = tuple(sorted(set(names.values())))
        if not roots:
            raise ValueError("plan_closed requires at least one entry")
        root_set = set(roots)
        max_fns = self.max_closed_functions
        max_vals = self.max_arg_values
        max_steps = 16 * max_fns

        # Fresh specialized analyzer using the FULL layered class (Import + AddressValues + VectorExtra + Atomics + Dispatch!)
        # Never calls dispatch._closed() because dispatch._closed() instantiates plain DispatchAnalyzer, losing layers!
        spec_an = self._analyzer_class(self.image)
        spec_an.rules = {}
        spec_an.follow = True

        # Check root entries are valid code targets (not imports / mid-function).
        refused: Dict[int, tuple] = {}
        for r in roots:
            if r in self.imports or not self._possible_code_target(r):
                refused[r] = (self.Issue("bad_range", r, "closed root is not a valid code function start"),)
        if refused:
            return _empty_refused_plan(names, roots, refused, 0, self)

        args: Dict[int, dict] = {r: {} for r in roots}     # {} == unknown inputs (mandatory for all external roots!)
        out_fns: Dict[int, object] = {}
        import_nodes: Set[int] = set()
        results_cache: Dict[tuple, object] = {}
        todo: List[int] = list(roots)
        steps = 0

        while todo:
            rva = todo.pop()
            steps += 1
            if steps > max_steps:
                refused[rva] = (self.Issue("closed_budget_exceeded", rva, f"exceeded max steps ({max_steps})"),)
                return _empty_refused_plan(names, roots, refused, steps, self)
            if len(args) > max_fns:
                refused[rva] = (self.Issue("closed_budget_exceeded", rva, f"exceeded max_closed_functions ({max_fns})"),)
                return _empty_refused_plan(names, roots, refused, steps, self)

            cur_args = _cap_args(args[rva], max_vals)
            key = (rva, tuple(sorted((k, v[0], v[1] or frozenset()) for k, v in cur_args.items())))
            if key not in results_cache:
                if len(results_cache) > 8 * max_fns:
                    results_cache.clear()
                spec_an.known_args = cur_args
                spec_an.functions.pop(rva, None)
                results_cache[key] = spec_an.function(rva)
            fn = out_fns[rva] = results_cache[key]

            for site, targets in fn.sites():
                raw_out = fn.arguments.get(site, {})
                site_out = _cap_args(raw_out, max_vals)
                for t in targets:
                    if t in self.imports:
                        imp = self.imports[t]
                        if not imp.supported:
                            refused[t] = (self.Issue(we.im.IMPORT_ISSUE, t, f"{imp} has no native mapping"),)
                        else:
                            import_nodes.add(t)
                        continue
                    if not self._possible_code_target(t):
                        refused[t] = (self.Issue("impossible_target", t, "callee is not a valid function start"),)
                        continue
                    old = args.get(t)
                    # External roots stay {} forever (cannot assume internal callers are the only callers!).
                    new = {} if t in root_set else _join_args_bounded(old, site_out, max_vals)
                    if new != old:
                        args[t] = new
                        if len(args) > max_fns:
                            refused[t] = (self.Issue("closed_budget_exceeded", t, f"exceeded max_closed_functions ({max_fns})"),)
                            return _empty_refused_plan(names, roots, refused, steps, self)
                        todo.append(t)

        # Fail closed on ANY remaining issue, non-strict proof, or unreachable garbage.
        for rva, fn in sorted(out_fns.items()):
            if fn.issues:
                refused[rva] = tuple(fn.issues)
            for p in itertools.chain(fn.pointer_calls.values(), fn.pointer_tails.values()):
                if p.kind in _BAD_PROOF_KINDS:
                    refused[rva] = (*refused.get(rva, ()), self.Issue("non_strict_proof", p.rva, f"disallowed proof kind {p.kind}"))
            for t in fn.targets:
                if t in self.imports:
                    if not self.imports[t].supported:
                        refused[t] = (self.Issue(we.im.IMPORT_ISSUE, t, f"{self.imports[t]} has no native mapping"),)
                elif not self._possible_code_target(t):
                    refused[t] = (self.Issue("impossible_target", t, "callee is not a valid function start"),)
                elif t not in out_fns:
                    refused[t] = (self.Issue("missing_closure_node", t, "callee missing from finalized closure"),)

        if refused:
            return _empty_refused_plan(names, roots, refused, steps, self)

        # Build canonical proof table & closure-bound specialized tag!
        proof_list: List[ProofRecord] = []
        for rva, fn in sorted(out_fns.items()):
            for site, p in sorted(fn.pointer_calls.items()):
                proof_list.append(ProofRecord(rva, site, False, p.kind, tuple(sorted(p.targets))))
            for site, p in sorted(fn.pointer_tails.items()):
                proof_list.append(ProofRecord(rva, site, True, p.kind, tuple(sorted(p.targets))))
        proofs = tuple(proof_list)
        proofs_digest = _compute_proofs_digest(proofs)

        all_unit_rvas = sorted(set(out_fns.keys()) | import_nodes)
        closure_tag = _compute_closure_tag(self.tag, self.max_args, roots, all_unit_rvas, proofs_digest)
        sym_fn = lambda r: f"x64m_{closure_tag}_fn_{r:x}"  # noqa: E731

        units: Dict[int, object] = {}
        try:
            for rva in sorted(out_fns):
                units[rva] = self._emit_specialized_unit(out_fns[rva], sym_fn, closure_tag)
            for slot in sorted(import_nodes):
                units[slot] = self._emit_specialized_import(self.imports[slot], sym_fn)
        except self.LiftError as exc:
            refused[roots[0]] = tuple(exc.issues)
            return _empty_refused_plan(names, roots, refused, steps, self)

        sorted_units = dict(sorted(units.items()))
        unit_digests = tuple((r, _unit_fingerprint(sorted_units[r])) for r in sorted_units)
        return ClosedPlan(
            types.MappingProxyType(dict(names)),
            roots,
            types.MappingProxyType(sorted_units),
            proofs,
            types.MappingProxyType({}),
            closure_tag,
            proofs_digest,
            steps,
            base_tag=self.tag,
            pe_sha256=hashlib.sha256(self.image.data).hexdigest(),
            max_args=self.max_args,
            max_closed_functions=self.max_closed_functions,
            max_arg_values=self.max_arg_values,
            optimize=self.optimize,
            heap_size=self.heap_size,
            unit_digests=unit_digests,
        )

    def context(self, plan: ClosedPlan) -> ClosedContext:
        return ClosedContext(self, plan)
