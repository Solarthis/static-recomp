#!/usr/bin/env python3
"""Opt-in wide host-call entry ABI adapter on top of ../heap/heap.py + vector-extra.

Lives solely inside static-recomp/wide-entry/; zero sibling files modified.

Preserves complete compatibility with the existing 8-argument `IntegratedCall`
wrapper (`entries=[...]`, still strictly limited to `ARG_LIMIT = 72` bytes), and
adds an opt-in wide host-call wrapper (`wide_entries=[...]`) supporting
`max_args` Win64 argument slots (8..64, default 32) via `IntegratedWideCall`:

  - arg[0..3]       -> rcx, rdx, r8, r9 (integer/pointer)
  - ymm[0..5]       -> xmm/ymm 0..5 (float/double args 0..3 in ymm[n][0])
  - arg[4..N-1]     -> [rsp + 0x28 + (k - 4) * 8] (raw 64-bit bits on guest stack)
  - 32-byte Win64 shadow space at [rsp + 0x08 .. rsp + 0x28)
  - 16-byte stack alignment preserved at entry (RSP % 16 == 8)
  - 192-byte canary guard preserved between arg slots and INTEGRATED_BUFFER
  - Upper bound `wide_arg_limit = 0x28 + (max_args - 4) * 8` strictly enforced
    at link time (LinkError; never silently drops excess arguments)
  - Runtime traps on arg_count > max_args, NULL call/instance, buffer > 4096,
    NULL buffer with nonzero buffer_size, canary corruption, or NV reg clobber
  - `max_args` is hashed into `self.tag` so objects/support files built for
    different `max_args` values cannot be mixed at link time.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_HEAP_VERSIONS = {"1.0"}
DEFAULT_MAX_ARGS = 32
MIN_MAX_ARGS = 8
HARD_MAX_ARGS = 64
BUFFER_OFF = 0xEF00
CANARY_GAP = 0xC0


def _private_heap():
    spec = importlib.util.spec_from_file_location(
        "_wide_entry_heap", HERE.parent / "heap" / "heap.py"
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if mod.API_VERSION not in _HEAP_VERSIONS:
        raise RuntimeError(f"heap API {mod.API_VERSION} has not been reviewed for wide-entry/")
    return mod


hp = _private_heap()
im = hp.im
md = hp.md
LinkError = hp.LinkError
DEFAULT_HEAP = hp.DEFAULT_HEAP
DEFAULT_BACKEND = HERE.parent / "vector-extra" / "vector_extra.py"


def compute_layout(max_args: int) -> Tuple[int, int]:
    """Return (wide_arg_limit_bytes, entry_off_wide) preserving RSP % 16 == 8 and >= 192B canary gap."""
    if type(max_args) is not int or not (MIN_MAX_ARGS <= max_args <= HARD_MAX_ARGS):
        raise ValueError(f"max_args must be an int in [{MIN_MAX_ARGS}, {HARD_MAX_ARGS}], got {max_args!r}")
    wide_arg_limit = 0x28 + (max_args - 4) * 8
    raw = BUFFER_OFF - wide_arg_limit - CANARY_GAP
    # Round down to an address ending in 0x8 so Win64 entry RSP % 16 == 8.
    entry_off = ((raw - 0x8) & ~0xF) + 0x8
    if entry_off < 0x8000:
        raise ValueError(f"max_args={max_args} leaves insufficient guest stack space")
    if entry_off + wide_arg_limit > BUFFER_OFF - CANARY_GAP:
        raise AssertionError("wide entry canary gap invariant violated")
    return wide_arg_limit, entry_off


_WIDE_CALL_TYPE = """#ifndef INTEGRATED_WIDE_CALL_H
#define INTEGRATED_WIDE_CALL_H
#include <stdint.h>
#define INTEGRATED_WIDE_MAX_ARGS {max_args}u
#define INTEGRATED_WIDE_ARG_LIMIT {arg_limit}u
typedef struct IntegratedWideCall {{
    uint64_t arg[{max_args}];  /* arg[0..3] -> rcx/rdx/r8/r9; arg[4..N-1] -> [rsp+0x28..] */
    float    ymm[6][8];        /* float/double args 0..3 go in ymm[n][0]; vectors in [0..3]/[0..7] */
    uint32_t arg_count;        /* 0 means all {max_args} slots valid; 1..{max_args} copies only those slots */
    uint32_t buffer_size;      /* <= INTEGRATED_BUFFER_SIZE (4096) */
    void    *buffer;           /* copied to/from INTEGRATED_BUFFER before/after the call */
    uint64_t rax;              /* result: integer or pointer */
    float    ymm0[8];          /* result: float/double in [0], vector in [0..3]/[0..7] */
}} IntegratedWideCall;
#endif
"""

_WIDE_RUNTIME = r"""
#define X64_ENTRY_OFF_WIDE {entry_off}U
#define X64_WIDE_MAX_ARGS {max_args}U
#define X64_WIDE_ARG_LIMIT {arg_limit}U
static void x64_enter_wide(X64State *c, uint8_t *mem, const IntegratedWideCall *call) {{
    if (call == NULL) x64_trap_msg("wide entry called with NULL call");
    if (call->arg_count > X64_WIDE_MAX_ARGS) x64_trap_msg("too many arguments for wide call wrapper");
    if (call->buffer_size > INTEGRATED_BUFFER_SIZE) x64_trap_msg("buffer is too large");
    if (call->buffer_size && call->buffer == NULL) x64_trap_msg("buffer is NULL with nonzero buffer_size");
    const uint32_t n_args = call->arg_count ? call->arg_count : X64_WIDE_MAX_ARGS;
    memset(c, 0xA5, sizeof(*c));
    c->rbx = x64_nv_gpr[0]; c->rbp = x64_nv_gpr[1]; c->rsi = x64_nv_gpr[2]; c->rdi = x64_nv_gpr[3];
    c->r12 = x64_nv_gpr[4]; c->r13 = x64_nv_gpr[5]; c->r14 = x64_nv_gpr[6]; c->r15 = x64_nv_gpr[7];
    for (int i = 6; i < 16; i++) c->ymm[i].lo = vreinterpretq_f32_u32(vdupq_n_u32(0xC0DE0000u + (uint32_t)i));
    for (int i = 0; i < 6; i++) {{ c->ymm[i].lo = vld1q_f32(call->ymm[i]); c->ymm[i].hi = vld1q_f32(call->ymm[i] + 4); }}
    c->rcx = call->arg[0]; c->rdx = call->arg[1]; c->r8 = call->arg[2]; c->r9 = call->arg[3];
    c->mem = mem; c->rsp = X64_STACK_BASE + X64_ENTRY_OFF_WIDE;
    memset(mem + X64_ENTRY_OFF_WIDE, 0xC3, X64_STACK_SIZE - X64_ENTRY_OFF_WIDE);
    const uint64_t ra = X64_HOST_RA;
    memcpy(mem + X64_ENTRY_OFF_WIDE, &ra, 8);
    if (n_args > 4U) memcpy(mem + X64_ENTRY_OFF_WIDE + 0x28U, call->arg + 4, (size_t)(n_args - 4U) * 8U);
    if (call->buffer_size) memcpy(mem + X64_BUFFER_OFF, call->buffer, call->buffer_size);
}}
static void x64_leave_wide(const X64State *c, const uint8_t *mem, IntegratedWideCall *call) {{
    const uint64_t nv[8] = {{c->rbx, c->rbp, c->rsi, c->rdi, c->r12, c->r13, c->r14, c->r15}};
    if (memcmp(nv, x64_nv_gpr, sizeof nv)) x64_trap_msg("Win64 nonvolatile register not preserved");
    for (int i = 6; i < 16; i++)
        if (vminvq_u32(vceqq_u32(vreinterpretq_u32_f32(c->ymm[i].lo), vdupq_n_u32(0xC0DE0000u + (uint32_t)i))) == 0)
            x64_trap_msg("Win64 nonvolatile xmm register not preserved");
    for (uint32_t i = X64_ENTRY_OFF_WIDE + X64_WIDE_ARG_LIMIT; i < X64_STACK_SIZE; i++)
        if (mem[i] != 0xC3 && (i < X64_BUFFER_OFF || i >= X64_BUFFER_OFF + call->buffer_size))
            x64_trap_msg("write outside the caller's buffer");
    if (call->buffer_size) memcpy(call->buffer, mem + X64_BUFFER_OFF, call->buffer_size);
    call->rax = c->rax;
    vst1q_f32(call->ymm0, c->ymm[0].lo); vst1q_f32(call->ymm0 + 4, c->ymm[0].hi);
}}
void X64M(enter_wide)(X64MutInstance *inst, IntegratedWideCall *call, void (*body)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)) {{
    if (inst == NULL || !inst->alive || inst->stack == NULL) x64_trap_msg("entry called with NULL or freed instance");
    if (call == NULL) x64_trap_msg("wide entry called with NULL call");
    X64State *ctx = &inst->ctx;
    x64_enter_wide(ctx, inst->stack, call);
    ctx->inst = inst;
    body(ctx, inst->stack, ctx->rsp, X64_HOST_RA);
    x64_leave_wide(ctx, inst->stack, call);
}}
"""


class Program(hp.Program):
    """heap.Program with opt-in wide host-call wrappers (`wide_entries=[...]`).

    Standard `entries=[...]` keep the exact original 8-argument `IntegratedCall`
    ABI and refuse functions reading more than 8 arguments.
    """

    def __init__(
        self,
        source,
        *,
        max_args: int = DEFAULT_MAX_ARGS,
        heap_size: int = DEFAULT_HEAP,
        backend=None,
        **options,
    ) -> None:
        self.max_args = max_args
        self.wide_arg_limit, self.entry_off_wide = compute_layout(max_args)
        if backend is None:
            backend = DEFAULT_BACKEND
        super().__init__(source, heap_size=heap_size, backend=backend, **options)

    def _wide_call_type_c(self) -> str:
        return _WIDE_CALL_TYPE.format(max_args=self.max_args, arg_limit=self.wide_arg_limit)

    def _header(self) -> str:
        text = super()._header()
        # Inject IntegratedWideCall typedef cleanly (guarded by INTEGRATED_WIDE_CALL_H)
        # and include max_args/layout in tag so different wide-ABI builds never mix.
        text = md._swap(
            text,
            "\n#ifndef X64M_RUNTIME\n",
            "\n" + self._wide_call_type_c() + "\n#ifndef X64M_RUNTIME\n",
        )
        old = self.tag
        key = f"wide_entry:{API_VERSION}:{self.max_args}:{self.wide_arg_limit}:{self.entry_off_wide}\n{text}"
        self.tag = hashlib.sha256(key.encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        text = super().runtime_source()
        anchor = "    x64_leave(ctx, inst->stack, call);\n}\n"
        wide_rt = _WIDE_RUNTIME.format(
            entry_off=f"0x{self.entry_off_wide:x}",
            max_args=self.max_args,
            arg_limit=self.wide_arg_limit,
        )
        return md._swap(text, anchor, anchor + wide_rt)

    def _entry_files_wide(
        self,
        std_names: Dict[str, int],
        wide_names: Dict[str, int],
        prefix: str,
        wide_prefix: str,
    ) -> Tuple[str, str]:
        c, h = super()._entry_files(std_names, prefix)
        fn_sig = "void (*body)(X64State *restrict, uint8_t *restrict, uint64_t, uint64_t)"
        if wide_names:
            c_extra = [f"void X64M(enter_wide)(X64MutInstance *inst, IntegratedWideCall *call, {fn_sig});"]
            h_extra = ["", self._wide_call_type_c().rstrip()]
            for name, rva in wide_names.items():
                sym = self.symbol(rva)
                if f"void {sym}{md._FN_ARGS};" not in c:
                    c_extra.append(f"void {sym}{md._FN_ARGS};")
                c_extra.append(
                    f"void {wide_prefix}{name}(X64MutInstance *inst, IntegratedWideCall *call) "
                    f"{{ X64M(enter_wide)(inst, call, {sym}); }}"
                )
                h_extra.append(f"void {wide_prefix}{name}(X64MutInstance *inst, IntegratedWideCall *call);")
            h_extra.append(f"#define {prefix}WIDE_MAX_ARGS {self.max_args}u")
            h_extra.append(f"#define {prefix}WIDE_ARG_LIMIT {self.wide_arg_limit}u")
            c = c + "\n".join(c_extra) + "\n"
            h = h + "\n".join(h_extra) + "\n"
        return c, h

    def _check_entry_reach(
        self,
        entries_map: Dict[str, int],
        info: Dict[int, dict],
        limit_bytes: int,
        max_arg_slots: int,
        kind_label: str,
    ) -> List[str]:
        problems: List[str] = []
        for name, r in entries_map.items():
            seen, todo = set(), [r]
            while todo:
                t = todo.pop()
                if t in seen or t not in info:
                    continue
                seen.add(t)
                todo += [int(x, 16) for x in info[t]["tails"]]
                if info[t]["reach"] > limit_bytes:
                    problems.append(
                        f"{kind_label} {name} reads more than {max_arg_slots} arguments "
                        f"(reach {info[t]['reach']}B > {limit_bytes}B)"
                    )
                    break
        return problems

    def requirements(
        self,
        objects: Sequence[Union[str, pathlib.Path]],
        entries: Iterable[Union[str, int]] = (),
        *,
        wide_entries: Iterable[Union[str, int]] = (),
    ) -> LinkError:
        std_list = list(entries)
        wide_list = list(wide_entries)
        # Validate standard entries (<= 8 args / 72 B) using upstream check verbatim.
        err = super().requirements(objects, std_list)
        if not wide_list:
            return err

        own = f"x64m_{self.tag}_fn_"
        rva_of = lambda s: int(s[len(own):], 16)  # noqa: E731
        where: Dict[int, List[str]] = {}
        info: Dict[int, dict] = {}
        missing = dict(err.missing)
        problems = list(err.problems)
        wide_map = self._entries(wide_list)

        for o in map(pathlib.Path, objects):
            defined, undefined = self.symbols(o)
            foreign = [s for s in (defined | undefined) if not s.startswith(f"x64m_{self.tag}_")]
            if foreign:
                continue
            for s in defined:
                if s.startswith(own):
                    where.setdefault(rva_of(s), []).append(o.name)
            try:
                meta = json.loads(o.with_suffix(".json").read_text())
                if meta["object_sha256"] == hashlib.sha256(o.read_bytes()).hexdigest():
                    info.update({int(u["rva"], 16): u for u in meta["units"]})
            except (OSError, ValueError, KeyError):
                pass

        for name, r in wide_map.items():
            if r not in where:
                missing.setdefault(r, []).append(f"wide entry {name}")
        problems += self._check_entry_reach(
            wide_map, info, self.wide_arg_limit, self.max_args, "wide entry"
        )
        return LinkError({r: sorted(set(w)) for r, w in missing.items()}, problems, self.imports)

    def support(
        self,
        folder: Union[str, pathlib.Path],
        entries: Iterable[Union[str, int]] = (),
        *,
        wide_entries: Iterable[Union[str, int]] = (),
        prefix: str = "md_",
        wide_prefix: Optional[str] = None,
        flags: Sequence[str] = (),
    ) -> List[pathlib.Path]:
        folder = pathlib.Path(folder).resolve()
        self._write_header(folder)
        std_names = self._entries(entries)
        wide_names = self._entries(wide_entries)
        wp = wide_prefix if wide_prefix is not None else f"{prefix}wide_"
        c, h = self._entry_files_wide(std_names, wide_names, prefix, wp)
        (folder / "entries.h").write_text(h)
        for name, text in (("runtime", self.runtime_source()), ("entries", c)):
            (folder / f"{name}.c").write_text(text)
            self._clang(["-c", *flags, f"{name}.c", "-o", f"{name}.o"], folder)
        return [folder / "runtime.o", folder / "entries.o"]

    def link(
        self,
        objects: Sequence[Union[str, pathlib.Path]],
        output: Union[str, pathlib.Path],
        *,
        entries: Iterable[Union[str, int]] = (),
        wide_entries: Iterable[Union[str, int]] = (),
        c_files: Sequence[Union[str, pathlib.Path]] = (),
        prefix: str = "md_",
        wide_prefix: Optional[str] = None,
        flags: Sequence[str] = (),
    ) -> Dict[str, object]:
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
                "clang", *self.CFLAGS,
                f'-DTRANSLATED_H="{folder / "entries.h"}"',
                *flags,
                *map(str, c_files),
                *map(str, [*objects, *extra]),
                "-lm", "-o", str(out),
            ],
            check=True,
        )
        units = [u for o in objects for u in json.loads(o.with_suffix(".json").read_text())["units"]]
        std_map = self._entries(std_list)
        wide_map = self._entries(wide_list)
        manifest = {
            "translator": "wide_entry",
            "api_version": API_VERSION,
            "heap": {"api_version": hp.API_VERSION, "base": f"0x{hp.HEAP_BASE:x}", "size": self.heap_size},
            "wide_entry": {
                "api_version": API_VERSION,
                "max_args": self.max_args,
                "wide_arg_limit": self.wide_arg_limit,
                "entry_off_wide": f"0x{self.entry_off_wide:x}",
                "wide_prefix": wp,
                "wide_entries": {k: f"0x{v:x}" for k, v in wide_map.items()},
            },
            "abi_version": md.ABI_VERSION,
            "tag": self.tag,
            "pe_sha256": hashlib.sha256(self.image.data).hexdigest(),
            "entry_points": {k: f"0x{v:x}" for k, v in std_map.items()},
            "objects": len(objects),
            "functions": len(units),
            "conditional": any(u["conditional"] for u in units),
            "units": units,
        }
        out.with_name(out.name + ".json").write_text(json.dumps(manifest, indent=1) + "\n")
        return manifest
