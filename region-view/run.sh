#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Generate deterministic 8.5 MiB immutable data blob ==="
python3 gen_rodata.py build/big_rodata.bin

echo "=== 2. Compile original Win64 DLL (>8 MiB .rdata, real Win64 .pdata + calls) ==="
x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  -Wa,-Ibuild fixture_bigro.c big_rodata_win64.S -o build/fixture_bigro.dll
file build/fixture_bigro.dll

echo "=== 3. Translate with region_view.py (zero embedded payload) ==="
python3 region_view.py \
  --input build/fixture_bigro.dll \
  --output build/lifted_bigro.c \
  --prefix rvl_

echo "=== 4. Compile translated C + native ARM64 reference + harness (-Werror) ==="
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c build/lifted_bigro.c -o build/lifted_bigro_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c fixture_bigro.c -o build/fixture_bigro_ref_arm64.o
clang -arch arm64 -c -Ibuild big_rodata_arm64.S -o build/big_rodata_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  harness.c build/lifted_bigro_arm64.o build/fixture_bigro_ref_arm64.o build/big_rodata_arm64.o \
  -o build/harness
file build/harness

echo "=== 5. Run differential tests on Apple Silicon ==="
./build/harness build/fixture_bigro.dll 0

echo "=== 6. Run negative, wrong-backing, zero-fill & trap tests ==="
python3 test_region_view.py

echo "=== ALL REGION-VIEW CHECKS PASSED ==="
