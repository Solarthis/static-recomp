#!/usr/bin/env python3
"""Combined Win64 PE -> C11/NEON translator: internal calls + float32 SIMD +
read-only PE backing view + isolated per-instance sparse mutable .data/.bss.

Imports `../integrated` and `../mutable-view` (and through them `../linked`,
`../vector`, `../pilot`) read-only as private module instances. Zero sibling
directories are modified; all existing safety caps stay unchanged:
  - MAX_MUTABLE_BYTES = 16 MiB per-instance allocated lazy-page budget
  - MAX_MUTABLE_VIRTUAL_BYTES = 512 MiB bounded sparse virtual span
  - SPARSE_PAGE_SIZE = 4 KiB
  - BUFFER_SIZE = 4,096 B caller buffer for pointer arguments
  - STACK_SIZE = 64 KiB per-instance guest stack

API:
    issues = check("x.dll", exports=["f"])             # [] means translate() succeeds
    reps   = check_ranges("x.dll", [(0x1000, 0x1040)]) # per-range reports
    result = translate("x.dll", exports=["f"])         # Result(.c, .h, .json)
    exe    = build("x.dll", ["harness.c"], "out/app")  # compile + link arm64

CLI:
    python3 combine.py x.dll --check [--exports a,b]
    python3 combine.py x.dll --output out.c [--exports a,b] [--prefix cb_] [--baseline]
    python3 combine.py x.dll --build out/app harness.c [--exports a,b] [--prefix cb_]
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_modules():
    # Ensure sibling import paths resolve only for module loading without changing originals.
    integ = _load("_combined_integrated", HERE.parent / "integrated" / "translate.py")
    mv = _load("_combined_mutable_view", HERE.parent / "mutable-view" / "mutable_view.py")
    return integ, mv


integ, mv = _load_modules()
linked = integ.linked
vector = integ.vector
simd = integ.simd
pilot = integ.pilot
cs = integ.cs

PEImage, PEError = linked.PEImage, linked.PEError
Issue, RangeReport, LiftError = linked.Issue, linked.RangeReport, linked.LinkedLiftError
Source = Union[PEImage, str, pathlib.Path, bytes]

VECTOR_MNEMONICS = integ.VECTOR_MNEMONICS
MAX_MUTABLE_BYTES = mv.MAX_MUTABLE_BYTES
MAX_MUTABLE_VIRTUAL_BYTES = mv.MAX_MUTABLE_VIRTUAL_BYTES
SPARSE_PAGE_SIZE = mv.SPARSE_PAGE_SIZE


class CombinedAnalyzer(integ.Analyzer):
    """Combines integrated's SIMD/alignment/refusal checks with mutable-view's
    validated .data/.bss & loader-hole rules (using the SAME linked/pilot instance)."""

    def _data_problem(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
        sect = self.image.section_at(rva) if rva >= 0 else None
        if sect is None:
            return "unknown_data", f"0x{rva & ((1 << 64) - 1):x} is not inside a section"
        if sect.is_code:
            return "code_address", f"0x{rva:x} is in executable section {sect.name}"
        if sect.is_immutable:
            if not any(a <= rva and rva + size <= b for a, b in self.image.immutable_regions(sect)):
                return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
            return None
        if mv.is_mutable_data_section(sect):
            if any(not (rva + size <= a or rva >= b) for a, b in self.image.protected):
                return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
            if self.image.has_base_reloc(rva, rva + size):
                return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
            if not any(a <= rva and rva + size <= b for a, b in mv.mutable_regions(self.image, sect)):
                return "loader_data", f"0x{rva:x} crosses section end or loader-patched slot in {sect.name}"
            return None
        return "unsupported_section", f"0x{rva:x} is in unsupported section {sect.name} (flags=0x{sect.flags:08x})"

    def _check_operands(self, fn, rva: int, insn) -> None:
        img, m = self.image, insn.mnemonic

        def bad(code: str, detail: str) -> None:
            fn.issues.append(Issue(code, rva, f"{m} {insn.op_str}: {detail}"))

        if m not in VECTOR_MNEMONICS:
            if linked._is_nop(insn):
                return
            if m not in pilot.SUPPORTED_MNEMONICS or insn.prefix[0] in (0xF0, 0xF2, 0xF3):
                why = simd.refusal(m, insn.op_str)
                if why:
                    bad("unsupported_precision", why)
                else:
                    bad("unsupported", "instruction is outside the integer subset")
                return
            if img.has_base_reloc(rva, rva + insn.size):
                bad("absolute_address", "instruction holds a load-address-dependent value")
            for i, op in enumerate(insn.operands):
                if op.type != cs.X86_OP_MEM:
                    continue
                mem = op.mem
                if insn.prefix[3] == 0x67 and not (m == "lea" and insn.operands[0].size <= 4):
                    bad("unsupported", "32-bit address size")
                if mem.segment:
                    bad("unsupported", "segment override")
                if not mem.base and not mem.index and m != "lea":
                    bad("absolute_address", "absolute memory operand")
                if m == "pop":
                    bad("unsupported", "pop to memory")
                if not mem.base or insn.reg_name(mem.base) != "rip":
                    continue
                if m in ("call", "jmp"):
                    continue
                target = rva + insn.size + mem.disp
                size = 1 if m == "lea" else op.size
                writes = i == 0 and m not in linked._READ_ONLY_OP0 and not (m == "imul" and len(insn.operands) == 1)
                why = self._data_problem(target, size)
                if why:
                    bad(*why)
                    continue
                sect = img.section_at(target)
                if writes and m != "lea" and sect is not None and sect.is_immutable:
                    bad("data_write", f"write to read-only data at 0x{target:x}")
                else:
                    fn.data.add(target)
            return

        # Vector instruction checks (supports mutable .data/.bss + immutable .rdata).
        if insn.bytes[0] == 0x62:
            bad("unsupported_precision", "AVX-512 encoding (masks, embedded rounding or zmm)")
        if img.has_base_reloc(rva, rva + insn.size):
            bad("absolute_address", "instruction holds a load-address-dependent value")
        for i, op in enumerate(insn.operands):
            if op.type != cs.X86_OP_MEM:
                continue
            if op.mem.segment or insn.prefix[3] == 0x67:
                bad("unsupported", "segment override or 32-bit address size")
            if not op.mem.base and not op.mem.index:
                bad("absolute_address", "absolute memory operand")
            if not op.mem.base or insn.reg_name(op.mem.base) != "rip":
                continue
            target = rva + insn.size + op.mem.disp
            why = self._data_problem(target, op.size)
            align = integ._required_alignment(insn, op)
            if why:
                bad(*why)
                continue
            sect = img.section_at(target)
            if i == 0 and sect is not None and sect.is_immutable:
                bad("data_write", f"write to read-only data at 0x{target:x}")
            elif align and target % align:
                bad("misaligned_data", f"0x{target:x} is not {align}-byte aligned")
            else:
                fn.data.add(target)


def _combined_runtime_head(
    *,
    prefix: str,
    pe_size: int,
    pe_sha256: bytes,
    image_base: int,
    image_size: int,
    ro_slices: Sequence[mv.SliceDesc],
    mut_slices: Sequence[mv.SliceDesc],
) -> str:
    head = mv._runtime_head(
        prefix=prefix,
        pe_size=pe_size,
        pe_sha256=pe_sha256,
        image_base=image_base,
        image_size=image_size,
        ro_slices=ro_slices,
        mut_slices=mut_slices,
    )
    head = integ._once(
        head,
        "static-recomp/mutable-view/mutable_view.py",
        "static-recomp/combined/combine.py",
    )
    head = integ._once(
        head,
        "#include <string.h>\n",
        "#include <string.h>\n#include <math.h>\n#include <arm_neon.h>\n"
        "#ifdef __FAST_MATH__\n#error \"translated code needs strict IEEE arithmetic\"\n#endif\n"
        "#pragma STDC FP_CONTRACT OFF\n" + integ._CALL_TYPE,
    )
    head = integ._once(
        head,
        "typedef struct X64State {",
        "typedef struct { float32x4_t lo, hi; } X64Ymm;\n\ntypedef struct X64State {",
    )
    head = integ._once(
        head,
        "    uint8_t *mem;\n",
        "    X64Ymm ymm[16];\n    uint8_t *mem;\n",
    )
    head = integ._once(
        head,
        '_Static_assert(sizeof(X64MutInstance) <= 320, "opaque X64MutInstance header size exceeded");',
        '_Static_assert(sizeof(X64MutInstance) <= 1024, "opaque X64MutInstance header size exceeded");',
    )
    return head


_COMBINED_WRAPPER = """
void %(name)s(X64MutInstance *inst, IntegratedCall *call) {
    if (inst == NULL || !inst->alive || inst->stack == NULL) {
        x64_trap_msg("wrapper called with NULL or freed instance");
    }
    X64State *ctx = &inst->ctx;
    uint8_t *mem = inst->stack;
    x64_enter(ctx, mem, call);
    ctx->inst = inst;
    %(body)s(ctx, mem, ctx->rsp, X64_HOST_RA);
    x64_leave(ctx, mem, call);
}
"""


@dataclasses.dataclass(frozen=True)
class Result:
    c_source: str
    h_source: str
    manifest: Dict[str, object]

    def write(self, c_path: Union[str, pathlib.Path]) -> pathlib.Path:
        out = pathlib.Path(c_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.c_source, encoding="utf-8")
        out.with_suffix(".h").write_text(self.h_source, encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(self.manifest, indent=2) + "\n", encoding="utf-8")
        return out


def _translate_impl(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
    prefix: str = "cb_",
    header_name: str = "combined.h",
    optimize: bool = True,
) -> Result:
    img = source if isinstance(source, PEImage) else PEImage(source)
    an = CombinedAnalyzer(img)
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
        for rva in sorted(set(roots.values())):
            seen: Set[int] = set()
            todo = [rva]
            while todo:
                f = by_rva[todo.pop()]
                if f.rva not in seen:
                    seen.add(f.rva)
                    todo += f.tails.values()
                    if f.reach > linked.ARG_LIMIT:
                        issues.append(Issue("too_many_args", rva, f"reads more than {linked.WRAPPER_ARGS} arguments"))

    ro_slices: List[mv.SliceDesc] = []
    mut_slices: List[mv.SliceDesc] = []
    if not issues:
        refs = {d for f in fns for d in f.data}
        ro_regions: List[Tuple[int, int]] = []
        mut_regions: List[Tuple[int, int]] = []
        for sect in {img.section_at(d) for d in refs}:
            if sect is None:
                continue
            if sect.is_immutable:
                ro_regions += [(a, b) for a, b in img.immutable_regions(sect) if any(a <= d < b for d in refs)]
            elif mv.is_mutable_data_section(sect):
                base_slices = mv._carve_reloc_holes(img, mv.mutable_regions(img, sect))
                mut_regions += [(a, b) for a, b in base_slices if any(a <= d < b for d in refs)]
        ro_regions.sort()
        mut_regions.sort()
        if img.image_base + img.image_size > linked.STACK_BASE and img.image_base < linked.STACK_BASE + linked.STACK_SIZE:
            issues.append(Issue("address_conflict", 0, "image overlaps the guest stack addresses"))
        if not issues:
            ro_slices = mv._build_slice_descs(img, ro_regions, writable=False)
            mut_slices = mv._build_slice_descs(img, mut_regions, writable=True)
            mut_raw_total = sum(s.raw_size for s in mut_slices)
            mut_virt_total = sum(s.vsize for s in mut_slices)
            if mut_raw_total > MAX_MUTABLE_BYTES:
                issues.append(Issue(
                    "mutable_limit", mut_regions[0][0],
                    f"file-backed mutable prefix {mut_raw_total}B exceeds {MAX_MUTABLE_BYTES}B budget",
                ))
            if mut_virt_total > MAX_MUTABLE_VIRTUAL_BYTES:
                issues.append(Issue(
                    "mutable_virtual_limit", mut_regions[0][0],
                    f"mutable virtual span {mut_virt_total}B exceeds {MAX_MUTABLE_VIRTUAL_BYTES}B cap",
                ))
    if issues:
        raise LiftError(issues)

    pe_sha256 = hashlib.sha256(img.data).digest()
    pe_size = len(img.data)
    if pe_size >= (1 << 32):
        raise LiftError([Issue("pe_too_large", 0, "PE size >= 4 GiB unsupported by CC_SHA256")])

    deep = {f.rva: set(f.touched) for f in fns}
    changed = True
    while changed:
        changed = False
        for f in fns:
            merged = deep[f.rva].union(*(deep[t] for t in f.targets))
            if merged != deep[f.rva]:
                deep[f.rva], changed = merged, True

    emitted_fns: List[str] = []
    for f in fns:
        code = linked._emit_function(f, by_rva, deep, img.image_base, optimize)
        code = code.replace(
            "st->mem = mem; st->rsp = rsp;",
            "st->mem = mem; st->rsp = rsp; st->inst = ctx->inst;",
        )
        emitted_fns.append(code)

    tail = linked._RUNTIME_TAIL.replace(
        "static _Thread_local X64State x64_tls_state;\n"
        "static _Thread_local _Alignas(16) uint8_t x64_tls_stack[X64_STACK_SIZE];\n",
        "/* No TLS mutable state: all state lives in caller-owned X64MutInstance. */\n",
    )

    parts = [
        _combined_runtime_head(
            prefix=prefix,
            pe_size=pe_size,
            pe_sha256=pe_sha256,
            image_base=img.image_base,
            image_size=img.image_size,
            ro_slices=ro_slices,
            mut_slices=mut_slices,
        ),
        mv._RUNTIME_MEM,
        linked._pilot_alu(),
        tail,
        integ._ABI,
    ]
    parts += [
        f"static void fn_{f.rva:x}(X64State *restrict ctx, uint8_t *restrict mem, uint64_t rsp, uint64_t ra);"
        for f in fns
    ]
    parts += emitted_fns
    parts += [_COMBINED_WRAPPER % {"name": n, "body": f"fn_{r:x}"} for n, r in roots.items()]
    c_source = "\n".join(parts)

    called = set(re.findall(r"\b(x64[vi]?_\w+)\(", c_source))
    defined = set(re.findall(r"(?:X64V?_INLINE|static)[^;{}()]*?\b(x64[vi]?_\w+)\(", c_source))
    defined |= {f"x64_{s}{op}{b}" for s in ("", "s") for op in ("load", "store") for b in (8, 16, 32, 64)}
    defined |= {f"x64i_{op}_{b}" for op in ("sll", "srl") for b in (16, 32, 64)}
    defined |= {f"x64_fused_{cc}" for cc in linked._FUSABLE} | {"x64_trap", "x64_trap_msg", "x64_mut_ensure_page"}
    missing = sorted(called - defined)
    if missing:
        raise RuntimeError(f"generated code uses undefined helpers: {missing}")

    guard = re.sub(r"\W", "_", header_name).upper()
    header = "\n".join([
        "/* Auto-generated by static-recomp/combined/combine.py — DO NOT EDIT */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "#include <stddef.h>",
        "#include <stdint.h>",
        integ._CALL_TYPE,
        "#ifndef X64_MUT_INSTANCE_DEFINED",
        "#define X64_MUT_INSTANCE_DEFINED",
        "typedef struct X64State X64State;",
        "typedef struct X64MutInstance { uint8_t _opaque[1024]; } X64MutInstance;",
        "#endif",
        f"int {prefix}instance_init(X64MutInstance *inst, const uint8_t *pe_bytes, size_t pe_size, char *errbuf, size_t errcap);",
        f"int {prefix}instance_init_file(X64MutInstance *inst, const char *path, char *errbuf, size_t errcap);",
        f"int {prefix}instance_reset(X64MutInstance *inst);",
        f"void {prefix}instance_free(X64MutInstance *inst);",
        f"size_t {prefix}instance_allocated_bytes(const X64MutInstance *inst);",
        f"size_t {prefix}instance_allocated_pages(const X64MutInstance *inst);",
        f"size_t {prefix}instance_virtual_bytes(const X64MutInstance *inst);",
        *(f"void {n}(X64MutInstance *inst, IntegratedCall *call);" for n in roots),
        "#endif",
        "",
    ])

    opcodes: Dict[str, int] = {}
    for f in fns:
        for i in f.insns.values():
            opcodes[i.mnemonic] = opcodes.get(i.mnemonic, 0) + 1
    simd_count = sum(n for m, n in opcodes.items() if m in VECTOR_MNEMONICS)

    manifest: Dict[str, object] = {
        "translator": "combined",
        "api_version": API_VERSION,
        "integrated_api_version": integ.API_VERSION,
        "mutable_api_version": mv.MUTABLE_API_VERSION,
        "mode": "per_instance_sparse_mutable_plus_readonly_view_plus_simd",
        "embedded_data_bytes": 0,
        "source": img.source,
        "pe_file_size": pe_size,
        "pe_sha256": pe_sha256.hex(),
        "image_base": f"0x{img.image_base:x}",
        "image_size": f"0x{img.image_size:x}",
        "optimized": optimize,
        "entry_points": {n: f"0x{r:x}" for n, r in roots.items()},
        "total_instructions": sum(opcodes.values()),
        "simd_instructions": simd_count,
        "opcode_counts": dict(sorted(opcodes.items())),
        "immutable_slices": [dataclasses.asdict(s) | {"rva": f"0x{s.rva:x}", "raw_off": f"0x{s.raw_off:x}"} for s in ro_slices],
        "mutable_slices": [dataclasses.asdict(s) | {"rva": f"0x{s.rva:x}", "raw_off": f"0x{s.raw_off:x}"} for s in mut_slices],
        "immutable_virtual_bytes_total": sum(s.vsize for s in ro_slices),
        "mutable_virtual_bytes_total": sum(s.vsize for s in mut_slices),
        "mutable_raw_bytes_total": sum(s.raw_size for s in mut_slices),
        "mutable_page_budget_bytes": MAX_MUTABLE_BYTES,
        "mutable_virtual_cap_bytes": MAX_MUTABLE_VIRTUAL_BYTES,
        "sparse_page_size_bytes": SPARSE_PAGE_SIZE,
        "functions": [
            {
                "rva": f"0x{f.rva:x}",
                "end": f"0x{f.end:x}",
                "instructions": len(f.insns),
                "calls": [f"0x{t:x}" for t in sorted(set(f.calls.values()))],
                "tail_calls": [f"0x{t:x}" for t in sorted(set(f.tails.values()))],
                "data_refs": [f"0x{d:x}" for d in sorted(f.data)],
                "max_stack": f.depth,
            }
            for f in fns
        ],
    }
    return Result(c_source, header, manifest)


def translate(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
    prefix: str = "cb_",
    header_name: str = "combined.h",
    optimize: bool = True,
) -> Result:
    return _translate_impl(
        source, exports=exports, ranges=ranges, prefix=prefix, header_name=header_name, optimize=optimize
    )


def check(
    source: Source,
    *,
    exports: Optional[Sequence[str]] = None,
    ranges: Sequence[Tuple[int, int]] = (),
) -> List[Issue]:
    try:
        translate(source, exports=exports, ranges=ranges)
        return []
    except LiftError as exc:
        return list(exc.issues)


def check_ranges(source: Source, ranges: Iterable[Tuple[int, int]]) -> List[RangeReport]:
    img = source if isinstance(source, PEImage) else PEImage(source)
    an = CombinedAnalyzer(img)
    return [an.check_range(a, b) for a, b in ranges]


CFLAGS = list(integ.CFLAGS)


def build(
    source: Source,
    c_files: Sequence[Union[str, pathlib.Path]],
    output: Union[str, pathlib.Path],
    *,
    exports: Optional[Sequence[str]] = None,
    prefix: str = "cb_",
    flags: Sequence[str] = (),
) -> Result:
    out = pathlib.Path(output)
    res = translate(source, exports=exports, prefix=prefix, header_name=out.name + ".h")
    c_path = res.write(out.with_name(out.name + ".c"))
    define = f'-DTRANSLATED_H="{c_path.with_suffix(".h").resolve()}"'
    subprocess.run(["clang", *CFLAGS, define, *flags, *map(str, c_files), str(c_path), "-lm", "-o", str(out)], check=True)
    return res


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Combined Win64 PE -> C11/NEON translator (calls + SIMD + RO view + sparse RW).")
    p.add_argument("input")
    p.add_argument("--exports", help="comma-separated names (default: all code exports)")
    p.add_argument("--check", action="store_true", help="print refusal reasons as JSON; exit 1 if any")
    p.add_argument("--output", help="output C file path (.h and .json next to it)")
    p.add_argument("--build", nargs="+", metavar=("EXE", "FILE.c"), help="compile and link arm64 executable")
    p.add_argument("--prefix", default="cb_")
    p.add_argument("--baseline", action="store_true")
    p.add_argument("--cflag", action="append", default=[])
    a = p.parse_args(argv)
    if sum(map(bool, (a.check, a.output, a.build))) != 1 or (a.build and len(a.build) < 2):
        p.error("use exactly one of --check, --output FILE.c, --build EXE FILE.c...")
    names = a.exports.split(",") if a.exports else None
    try:
        if a.check:
            issues = check(a.input, exports=names)
            print(json.dumps([i.to_dict() for i in issues], indent=2))
            return 1 if issues else 0
        if a.build:
            res = build(a.input, a.build[1:], a.build[0], exports=names, prefix=a.prefix, flags=a.cflag)
        else:
            res = translate(
                a.input,
                exports=names,
                prefix=a.prefix,
                header_name=pathlib.Path(a.output).with_suffix(".h").name,
                optimize=not a.baseline,
            )
            res.write(a.output)
    except (PEError, LiftError, OSError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    m = res.manifest
    print(
        f"{m['source']}: {len(m['functions'])} functions, {m['total_instructions']} insns "
        f"({m['simd_instructions']} SIMD), embedded=0B, ro={m['immutable_virtual_bytes_total']}B, "
        f"mut_virt={m['mutable_virtual_bytes_total']}B"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
