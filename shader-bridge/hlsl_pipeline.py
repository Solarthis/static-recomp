#!/usr/bin/env python3
"""Reusable offline HLSL -> SPIR-V -> validated MSL + reflection pipeline.

Resolves Khronos/MoltenVK tools dynamically from PATH (or env overrides GLSLANG,
SPIRV_VAL, MVK_SHADER_CONVERTER) and writes relative asset paths into the
generated JSON manifest (zero hardcoded machine-specific paths).

Hardens against real toolchain quirks:
  - Deletes any pre-existing output files before each stage (no stale artifacts).
  - Rejects zero-exit errors: glslangValidator 'Entry point not found' warnings
    and MoltenVKShaderConverter '[mvk-error]' diagnostics.
  - Always validates SPIR-V with spirv-val before conversion.
  - Parses generated MSL directly to derive stage-specific buffer/texture/sampler
    bindings and vertex attributes (never assumes hard-coded Metal slot indices).
  - Fails closed on unsupported binding shapes (resource arrays, duplicate slots,
    missing entry point).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Sequence


def _find_tool(env_name: str, exe_name: str) -> pathlib.Path:
    raw = os.environ.get(env_name)
    if raw:
        p = pathlib.Path(raw)
        if p.is_file() and os.access(p, os.X_OK):
            return p
        raise ShaderPipelineError(f"{env_name}={raw!r} is not an executable file")
    found = shutil.which(exe_name)
    if not found:
        raise ShaderPipelineError(f"required tool {exe_name!r} not found in PATH (set {env_name})")
    return pathlib.Path(found)


class ShaderPipelineError(RuntimeError):
    """Raised on any compile, validation, conversion, or reflection failure."""


@dataclasses.dataclass(frozen=True)
class Binding:
    name: str
    slot: int
    kind: str       # "buffer" | "texture" | "sampler"
    ctype: str
    struct_name: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class VertexAttr:
    name: str
    location: int
    ctype: str


@dataclasses.dataclass(frozen=True)
class ShaderArtifact:
    name: str
    stage: str      # "vert" | "frag"
    entry: str
    hlsl_path: str  # relative to manifest/out dir when possible
    spv_path: str
    msl_path: str
    buffers: List[Binding]
    textures: List[Binding]
    samplers: List[Binding]
    attributes: List[VertexAttr]
    vertex_buffer_slot: Optional[int]

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "stage": self.stage,
            "entry": self.entry,
            "hlsl_path": self.hlsl_path,
            "spv_path": self.spv_path,
            "msl_path": self.msl_path,
            "buffers": [dataclasses.asdict(b) for b in self.buffers],
            "textures": [dataclasses.asdict(t) for t in self.textures],
            "samplers": [dataclasses.asdict(s) for s in self.samplers],
            "attributes": [dataclasses.asdict(a) for a in self.attributes],
            "vertex_buffer_slot": self.vertex_buffer_slot,
        }


def _rm_stale(*paths: pathlib.Path) -> None:
    for p in paths:
        p.unlink(missing_ok=True)


def _rel_str(path: pathlib.Path, base: pathlib.Path) -> str:
    try:
        return os.path.relpath(path, base)
    except ValueError:
        return path.name


def parse_msl_reflection(msl_text: str, stage: str, entry: str) -> Dict[str, object]:
    """Parse exact entry-point signature and vertex attributes from generated MSL."""
    msl_stage = "vertex" if stage == "vert" else "fragment"
    sig_re = re.compile(
        rf"\b{msl_stage}\s+[\w:<>,\s\*&]+?\b{re.escape(entry)}\s*\((.*?)\)\s*\{{",
        re.MULTILINE | re.DOTALL,
    )
    m = sig_re.search(msl_text)
    if not m:
        raise ShaderPipelineError(f"generated MSL does not define {msl_stage} entry '{entry}'")
    params = m.group(1)

    buffers: List[Binding] = []
    textures: List[Binding] = []
    samplers: List[Binding] = []
    seen_slots = {"buffer": set(), "texture": set(), "sampler": set()}

    for raw_param in params.split(","):
        p = raw_param.strip()
        if not p or "[[stage_in]]" in p:
            continue
        if re.search(r"\barray\s*<", p):
            raise ShaderPipelineError(f"unsupported resource array binding in MSL param: {p!r}")
        bm = re.search(r"\[\[\s*(buffer|texture|sampler)\s*\(\s*(\d+)\s*\)\s*\]\]", p)
        if not bm:
            raise ShaderPipelineError(f"unsupported or unrecognized MSL parameter binding: {p!r}")
        kind, slot = bm.group(1), int(bm.group(2))
        if slot in seen_slots[kind]:
            raise ShaderPipelineError(f"duplicate {kind} slot {slot} in entry '{entry}'")
        seen_slots[kind].add(slot)
        before = p[:bm.start()].strip()
        nm = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", before)
        if not nm:
            raise ShaderPipelineError(f"cannot parse binding name from MSL param: {p!r}")
        name = nm.group(1)
        ctype = before[:nm.start()].strip()
        struct_name = None
        if kind == "buffer":
            sm = re.search(r"(?:constant|device)\s+([A-Za-z_][A-Za-z0-9_]*)", ctype)
            struct_name = sm.group(1) if sm else None
        b = Binding(name=name, slot=slot, kind=kind, ctype=ctype, struct_name=struct_name)
        if kind == "buffer":
            buffers.append(b)
        elif kind == "texture":
            textures.append(b)
        else:
            samplers.append(b)

    attrs: List[VertexAttr] = []
    if stage == "vert":
        in_re = re.compile(rf"struct\s+{re.escape(entry)}_in\s*\{{([^}}]*)\}}", re.MULTILINE)
        im = in_re.search(msl_text)
        if im:
            seen_locs = set()
            for line in im.group(1).splitlines():
                line = line.strip().rstrip(";").strip()
                if not line:
                    continue
                am = re.search(r"^(.*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[\[\s*attribute\s*\(\s*(\d+)\s*\)\s*\]\]$", line)
                if not am:
                    raise ShaderPipelineError(f"unsupported vertex attribute line: {line!r}")
                loc = int(am.group(3))
                if loc in seen_locs:
                    raise ShaderPipelineError(f"duplicate vertex attribute location {loc} in '{entry}'")
                seen_locs.add(loc)
                attrs.append(VertexAttr(name=am.group(2), location=loc, ctype=am.group(1).strip()))

    vbuf_slot: Optional[int] = None
    if stage == "vert":
        used = {b.slot for b in buffers}
        slot = 0
        while slot in used:
            slot += 1
        if slot > 30:
            raise ShaderPipelineError("no free Metal vertex buffer slot available")
        vbuf_slot = slot

    return {
        "buffers": sorted(buffers, key=lambda x: x.slot),
        "textures": sorted(textures, key=lambda x: x.slot),
        "samplers": sorted(samplers, key=lambda x: x.slot),
        "attributes": sorted(attrs, key=lambda x: x.location),
        "vertex_buffer_slot": vbuf_slot,
    }


def compile_hlsl_to_msl(
    hlsl_path: pathlib.Path,
    stage: str,
    entry: str,
    out_dir: pathlib.Path,
    name: Optional[str] = None,
) -> ShaderArtifact:
    """Compile one HLSL entry point -> SPIR-V -> validated MSL + relative reflection."""
    if stage not in ("vert", "frag"):
        raise ShaderPipelineError(f"unsupported stage {stage!r}")
    glslang = _find_tool("GLSLANG", "glslangValidator")
    spvval = _find_tool("SPIRV_VAL", "spirv-val")
    mvksc = _find_tool("MVK_SHADER_CONVERTER", "MoltenVKShaderConverter")

    hlsl_path = pathlib.Path(hlsl_path).resolve()
    out_dir = pathlib.Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = name or entry
    spv_path = out_dir / f"{stem}.spv"
    msl_path = out_dir / f"{stem}.metal"

    _rm_stale(spv_path, msl_path)

    r1 = subprocess.run(
        [str(glslang), "-D", "-V", "-S", stage, "-e", entry, str(hlsl_path), "-o", str(spv_path)],
        capture_output=True, text=True,
    )
    diag1 = (r1.stdout + "\n" + r1.stderr).strip()
    if r1.returncode != 0 or re.search(r"(Entry point not found|ERROR:)", diag1, re.IGNORECASE):
        _rm_stale(spv_path, msl_path)
        raise ShaderPipelineError(f"glslangValidator failed for {hlsl_path.name}:{entry} (rc={r1.returncode}): {diag1}")
    if not spv_path.exists() or spv_path.stat().st_size == 0:
        _rm_stale(spv_path, msl_path)
        raise ShaderPipelineError(f"glslangValidator produced no output for {entry}")

    r2 = subprocess.run([str(spvval), str(spv_path)], capture_output=True, text=True)
    if r2.returncode != 0:
        _rm_stale(spv_path, msl_path)
        raise ShaderPipelineError(f"spirv-val failed for {entry}: {(r2.stdout + r2.stderr).strip()}")

    r3 = subprocess.run(
        [str(mvksc), "-Iv", "-si", str(spv_path), "-mo", str(msl_path)],
        capture_output=True, text=True,
    )
    diag3 = (r3.stdout + "\n" + r3.stderr).strip()
    if r3.returncode != 0 or re.search(r"(\[mvk-error\]|conversion error)", diag3, re.IGNORECASE):
        _rm_stale(spv_path, msl_path)
        raise ShaderPipelineError(f"MoltenVKShaderConverter failed for {entry} (rc={r3.returncode}): {diag3}")
    if not msl_path.exists() or msl_path.stat().st_size == 0:
        _rm_stale(spv_path, msl_path)
        raise ShaderPipelineError(f"MoltenVKShaderConverter produced no output for {entry}")

    msl_text = msl_path.read_text(encoding="utf-8")
    try:
        refl = parse_msl_reflection(msl_text, stage, entry)
    except ShaderPipelineError:
        _rm_stale(msl_path)
        raise

    return ShaderArtifact(
        name=stem,
        stage=stage,
        entry=entry,
        hlsl_path=_rel_str(hlsl_path, out_dir),
        spv_path=_rel_str(spv_path, out_dir),
        msl_path=_rel_str(msl_path, out_dir),
        buffers=refl["buffers"],
        textures=refl["textures"],
        samplers=refl["samplers"],
        attributes=refl["attributes"],
        vertex_buffer_slot=refl["vertex_buffer_slot"],
    )


def build_all(specs: Sequence[tuple], out_dir: pathlib.Path, manifest_path: pathlib.Path) -> Dict[str, object]:
    artifacts = [compile_hlsl_to_msl(h, st, en, out_dir, nm) for (h, st, en, nm) in specs]
    manifest = {
        "pipeline": "glslangValidator -> spirv-val -> MoltenVKShaderConverter (-Iv)",
        "shaders": {a.name: a.to_dict() for a in artifacts},
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Compile HLSL -> SPIR-V -> validated MSL + relative reflection manifest")
    here = pathlib.Path(__file__).resolve().parent
    ap.add_argument("--src-dir", default=str(here), help="Directory containing shaders.hlsl and shaders_multi.hlsl")
    ap.add_argument("--out-dir", default=str(here / "build"), help="Output directory for .spv, .metal, shaders_manifest.json")
    o = ap.parse_args(argv)
    src = pathlib.Path(o.src_dir)
    out = pathlib.Path(o.out_dir)
    specs = [
        (src / "shaders.hlsl", "vert", "vs_main", "vs_main"),
        (src / "shaders.hlsl", "frag", "ps_textured", "ps_textured"),
        (src / "shaders.hlsl", "frag", "ps_alt", "ps_alt"),
        (src / "shaders_multi.hlsl", "vert", "vs_multi", "vs_multi"),
        (src / "shaders_multi.hlsl", "frag", "ps_blend_two_tex", "ps_blend_two_tex"),
    ]
    try:
        manifest = build_all(specs, out, out / "shaders_manifest.json")
    except ShaderPipelineError as exc:
        print(f"SHADER PIPELINE ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Compiled & reflected {len(manifest['shaders'])} shaders -> {out / 'shaders_manifest.json'}")
    for k, s in manifest["shaders"].items():
        bs = [(b["struct_name"] or b["name"], b["slot"]) for b in s["buffers"]]
        ts = [(t["name"], t["slot"]) for t in s["textures"]]
        ss = [(x["name"], x["slot"]) for x in s["samplers"]]
        print(f"  {k:18s} ({s['stage']}): bufs={bs} vbuf={s['vertex_buffer_slot']} tex={ts} samp={ss}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
