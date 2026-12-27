#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
rm -rf build
mkdir -p build

APP="build/ARM64 Render Test.app"
EXE="$APP/Contents/MacOS/ARM64 Render Test"

echo "=== 1. Compile read-only ../metal-bridge/fixture_scene.c -> Win64 PE DLL ==="
nice -n 15 x86_64-w64-mingw32-gcc -O2 -mavx2 -ffreestanding -fno-stack-protector \
  -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  ../metal-bridge/fixture_scene.c -o build/fixture_scene.dll

echo "=== 2. Translate, build & ad-hoc sign ARM64 Render Test.app ==="
nice -n 15 python3 build_app.py

echo "=== 3. Verify signature, architecture, system-only dylibs & clean manifest ==="
codesign --verify --strict --verbose=2 "$APP"
ARCHS=$(lipo -archs "$EXE")
echo "Architectures: $ARCHS"
test "$ARCHS" = "arm64"
file "$EXE"
echo "Linked libraries:"
otool -L "$EXE"
if otool -L "$EXE" | tail -n +2 | grep -vE '^\s+(/System/Library/|/usr/lib/)'; then
  echo "FAIL: non-system dynamic library dependency found!"; exit 1
fi
if grep -qE '/Users/|/opt/homebrew/' "$APP/Contents/Resources/shaders_manifest.json"; then
  echo "FAIL: machine-specific path found in bundled manifest!"; exit 1
fi
echo "Resources:"
ls -la "$APP/Contents/Resources"

echo "=== 4. Run headless --self-test inside build/ ==="
nice -n 15 "$EXE" --self-test

echo "=== 5. Verify relocatable bundle in clean temp directory (no checkout dependency) ==="
TMPDIR_CLEAN=$(mktemp -d)
trap 'rm -rf "$TMPDIR_CLEAN"' EXIT
cp -R "$APP" "$TMPDIR_CLEAN/"
(cd "$TMPDIR_CLEAN" && nice -n 15 "$TMPDIR_CLEAN/ARM64 Render Test.app/Contents/MacOS/ARM64 Render Test" --self-test)

echo "=== ALL NATIVE-DEMO CHECKS PASSED ==="
