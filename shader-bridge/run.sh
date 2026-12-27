#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
rm -rf build
mkdir -p build

echo "=== 1. Compile & reflect original HLSL shaders (relative manifest paths) ==="
nice -n 15 python3 hlsl_pipeline.py --src-dir . --out-dir build

echo "=== 2. Negative, stale-output, zero-exit error & unsupported-binding checks ==="
nice -n 15 python3 test_pipeline_negatives.py

echo "=== 3. Compile read-only ../metal-bridge/fixture_scene.c -> Win64 PE -> ARM64 units + hosts ==="
nice -n 15 x86_64-w64-mingw32-gcc -O2 -mavx2 -ffreestanding -fno-stack-protector \
  -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  ../metal-bridge/fixture_scene.c -o build/fixture_scene.dll
nice -n 15 python3 build_units.py

echo "=== 4. Run Metal shader-bridge verification (O2, strict zero over-tolerance) ==="
nice -n 15 ./build/shader_host build/fixture_scene.dll build/shaders_manifest.json

echo "=== 5. Run ASan + UBSan instrumented Metal host ==="
nice -n 15 ./build/shader_host_asan build/fixture_scene.dll build/shaders_manifest.json

echo "=== ALL SHADER-BRIDGE CHECKS PASSED ==="
