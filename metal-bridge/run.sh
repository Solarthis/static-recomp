#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original freestanding Win64 scene DLL (mingw-w64, AVX2) ==="
nice -n 15 x86_64-w64-mingw32-gcc -O2 -mavx2 -ffreestanding -fno-stack-protector \
  -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_scene.c -o build/fixture_scene.dll

echo "=== 2. Translate via ../modules + ../vector-extra and build standard + ASan/UBSan hosts ==="
nice -n 15 python3 build_units.py

echo "=== 3. Verify separate units and vmaskmovps emission ==="
nice -n 15 python3 -c '
import json, pathlib
s = json.loads(pathlib.Path("build/scene_build_summary.json").read_text())
assert s["objects"] == 4 and s["functions"] == 4, s
req_counts = sum(len(v) for v in s["unit_requires"].values())
assert req_counts >= 2, s
src = "\n".join(p.read_text() for p in pathlib.Path("build/units").glob("*.c"))
assert "vmaskmovps" in src and "x64ve_maskstore32_128" in src, "vmaskmovps not emitted"
print("Verified", s["objects"], "Mach-O units with", req_counts, "cross-function link requirements (vmaskmovps active)")
'

echo "=== 4. Run offscreen Metal render, independent ref, and indexed/textured/depth tests (O2) ==="
nice -n 15 ./build/metal_host build/fixture_scene.dll

echo "=== 5. Run ASan + UBSan instrumented Metal host ==="
nice -n 15 ./build/metal_host_asan build/fixture_scene.dll

echo "=== ALL METAL-BRIDGE CHECKS PASSED ==="
