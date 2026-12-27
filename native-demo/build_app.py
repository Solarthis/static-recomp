#!/usr/bin/env python3
"""Package standalone ARM64 macOS diagnostic bundle: build/ARM64 Render Test.app.

Reuses read-only sibling sources only:
  - ../metal-bridge/fixture_scene.c
  - ../modules/modules.py + ../vector-extra/vector_extra.py
  - ../shader-bridge/{hlsl_pipeline.py, shaders.hlsl, shaders_multi.hlsl}

Zero writes outside static-recomp/native-demo/.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
RECOMP = HERE.parent
METAL_BRIDGE = RECOMP / "metal-bridge"
SHADER_BRIDGE = RECOMP / "shader-bridge"
MODULES_DIR = RECOMP / "modules"
VECTOR_EXTRA_PY = RECOMP / "vector-extra" / "vector_extra.py"

BUILD = HERE / "build"
SHADERS_OUT = BUILD / "shaders"
UNITS_DIR = BUILD / "units"
SUPPORT_DIR = BUILD / "support"
DLL = BUILD / "fixture_scene.dll"

APP_NAME = "ARM64 Render Test"
APP = BUILD / f"{APP_NAME}.app"
CONTENTS = APP / "Contents"
MACOS = CONTENTS / "MacOS"
RESOURCES = CONTENTS / "Resources"
EXE = MACOS / APP_NAME


def main() -> int:
    # 1. Compile original HLSL shaders -> validated MSL + relative manifest
    sys.path.insert(0, str(SHADER_BRIDGE))
    import hlsl_pipeline as hp  # noqa: E402

    specs = [
        (SHADER_BRIDGE / "shaders.hlsl", "vert", "vs_main", "vs_main"),
        (SHADER_BRIDGE / "shaders.hlsl", "frag", "ps_textured", "ps_textured"),
        (SHADER_BRIDGE / "shaders.hlsl", "frag", "ps_alt", "ps_alt"),
        (SHADER_BRIDGE / "shaders_multi.hlsl", "vert", "vs_multi", "vs_multi"),
        (SHADER_BRIDGE / "shaders_multi.hlsl", "frag", "ps_blend_two_tex", "ps_blend_two_tex"),
    ]
    manifest = hp.build_all(specs, SHADERS_OUT, SHADERS_OUT / "shaders_manifest.json")
    print(f"Built & reflected {len(manifest['shaders'])} shaders into build/shaders/")

    # 2. Translate Win64 PE fixture -> 4 individual ARM64 Mach-O units via modules/ + vector-extra/
    sys.path.insert(0, str(MODULES_DIR))
    import modules as md  # noqa: E402

    prog = md.Program(DLL, backend=VECTOR_EXTRA_PY)
    entries = sorted(prog.image.exports)
    plan = prog.plan(entries)
    if not plan.complete:
        raise RuntimeError(f"incomplete plan: {plan.refused}")
    objs = prog.compile_each(plan.units.values(), UNITS_DIR, jobs=2, flags=["-mmacosx-version-min=13.0"])
    req = prog.requirements(objs, entries)
    if req.missing or req.problems:
        raise RuntimeError(f"link requirements failed: {req}")
    support_objs = prog.support(SUPPORT_DIR, entries, prefix="mb_", flags=["-mmacosx-version-min=13.0"])
    entries_h = SUPPORT_DIR / "entries.h"
    print(f"Compiled {len(objs)} ARM64 Mach-O units: {[o.name for o in objs]}")

    # 3. Compile Obj-C render engine + AppKit host (zero warnings)
    common_flags = [
        "clang", "-arch", "arm64", "-O2", "-fobjc-arc",
        "-mmacosx-version-min=13.0",
        "-Wall", "-Wextra", "-Werror",
        f'-DTRANSLATED_H="{entries_h}"',
    ]
    eng_o = BUILD / "render_engine.o"
    main_o = BUILD / "main.o"
    subprocess.run([*common_flags, "-c", str(HERE / "render_engine.m"), "-o", str(eng_o)], check=True)
    subprocess.run([*common_flags, "-c", str(HERE / "main.m"), "-o", str(main_o)], check=True)

    # 4. Assemble .app bundle
    if APP.exists():
        shutil.rmtree(APP)
    MACOS.mkdir(parents=True)
    RESOURCES.mkdir(parents=True)

    subprocess.run(
        [
            "clang", "-arch", "arm64", "-mmacosx-version-min=13.0",
            str(main_o), str(eng_o), *map(str, objs), *map(str, support_objs),
            "-framework", "Cocoa", "-framework", "Metal", "-framework", "Foundation", "-lm",
            "-o", str(EXE),
        ],
        check=True,
    )
    shutil.copy2(HERE / "Info.plist", CONTENTS / "Info.plist")

    # Copy ONLY minimal runtime resources (relative manifest paths inside Resources/)
    shutil.copy2(DLL, RESOURCES / "fixture_scene.dll")
    bundle_manifest = json.loads((SHADERS_OUT / "shaders_manifest.json").read_text(encoding="utf-8"))
    for info in bundle_manifest["shaders"].values():
        msl_name = pathlib.Path(info["msl_path"]).name
        shutil.copy2(SHADERS_OUT / msl_name, RESOURCES / msl_name)
        info["msl_path"] = msl_name
        info["hlsl_path"] = ""
        info["spv_path"] = ""
    (RESOURCES / "shaders_manifest.json").write_text(json.dumps(bundle_manifest, indent=2) + "\n", encoding="utf-8")

    # 5. Ad-hoc local code sign
    subprocess.run(["codesign", "--force", "--sign", "-", "--deep", str(APP)], check=True)
    print(f"Packaged & ad-hoc signed: {APP.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
