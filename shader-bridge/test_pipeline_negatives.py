#!/usr/bin/env python3
"""Negative, stale-output, zero-exit error, and unsupported-binding reflection tests
for static-recomp/shader-bridge/hlsl_pipeline.py.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hlsl_pipeline as hp  # noqa: E402

passed = 0
failed = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


with tempfile.TemporaryDirectory() as d:
    td = pathlib.Path(d)

    # 1. Bad HLSL syntax (also plant stale .spv and .metal -> MUST be removed!)
    bad_syn = td / "bad_syntax.hlsl"
    bad_syn.write_text("float4 bad_ps(float4 p : SV_POSITION) : SV_TARGET { return float4(1.0, ; }\n")
    (td / "bad_syn.spv").write_bytes(b"STALE_SPV")
    (td / "bad_syn.metal").write_text("STALE_MSL")
    try:
        hp.compile_hlsl_to_msl(bad_syn, "frag", "bad_ps", td, name="bad_syn")
        check("reject_bad_hlsl_syntax", False)
    except hp.ShaderPipelineError:
        check("reject_bad_hlsl_syntax", not (td / "bad_syn.spv").exists() and not (td / "bad_syn.metal").exists())

    # 2. Undeclared HLSL identifier
    bad_und = td / "bad_undecl.hlsl"
    bad_und.write_text("float4 bad_ps(float4 p : SV_POSITION) : SV_TARGET { return g_missing_var; }\n")
    try:
        hp.compile_hlsl_to_msl(bad_und, "frag", "bad_ps", td, name="bad_und")
        check("reject_bad_hlsl_undeclared", False)
    except hp.ShaderPipelineError:
        check("reject_bad_hlsl_undeclared", True)

    # 3. Missing entry point (glslang exits 0 with warning + stub SPV -> pipeline MUST reject & clean!)
    (td / "no_ent.spv").write_bytes(b"STALE_SPV")
    (td / "no_ent.metal").write_text("STALE_MSL")
    try:
        hp.compile_hlsl_to_msl(HERE / "shaders.hlsl", "frag", "no_such_entry", td, name="no_ent")
        check("reject_missing_entry_zero_exit", False)
    except hp.ShaderPipelineError:
        check("reject_missing_entry_zero_exit", not (td / "no_ent.spv").exists() and not (td / "no_ent.metal").exists())

    # 4. Corrupt SPIR-V rejected by spirv-val AND MoltenVKShaderConverter zero-exit [mvk-error]
    corrupt = td / "bad_corrupt.spv"
    corrupt.write_bytes(b"\x03\x02\x23\x07\x00\x00\x01\x00dead")
    import subprocess
    r_val = subprocess.run([str(hp._find_tool("SPIRV_VAL", "spirv-val")), str(corrupt)], capture_output=True, text=True)
    check("reject_corrupt_spv_spirv_val", r_val.returncode != 0)
    r_mvk = subprocess.run([str(hp._find_tool("MVK_SHADER_CONVERTER", "MoltenVKShaderConverter")), "-Iv", "-si", str(corrupt), "-mo", str(td / "neg.metal")], capture_output=True, text=True)
    check("detect_corrupt_spv_mvk_error", "[mvk-error]" in (r_mvk.stdout + r_mvk.stderr))

    # 5. Reflection rejects unsupported binding shapes (array, duplicate slot, missing entry)
    for label, msl in [
        ("reject_refl_texture_array", "fragment float4 f(array<texture2d<float>, 2> t [[texture(0)]]) { return 0; }"),
        ("reject_refl_dup_slot", "fragment float4 f(texture2d<float> a [[texture(0)]], texture2d<float> b [[texture(0)]]) { return 0; }"),
        ("reject_refl_missing_entry", "fragment float4 other(texture2d<float> a [[texture(0)]]) { return 0; }"),
    ]:
        try:
            hp.parse_msl_reflection(msl, "frag", "f")
            check(label, False)
        except hp.ShaderPipelineError:
            check(label, True)

print(f"shader-bridge pipeline negative checks: {passed} passed, {failed} failed")
raise SystemExit(0 if failed == 0 else 1)
