#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original Win64 bitops + negative DLLs ==="
x86_64-w64-mingw32-gcc -O2 -march=haswell -mmovbe -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_bitops.c -o build/fixture_bitops.dll
x86_64-w64-mingw32-gcc -O2 -march=haswell -mmovbe -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  bad_bitops.c -o build/bad_bitops.dll

echo "=== 2. Translate fixture_bitops.dll with bitops.py ==="
python3 bitops.py build/fixture_bitops.dll --output build/lifted_bitops.c --prefix bo_

echo "=== 3. Compile lifted C + harness (arm64, -Werror) ==="
clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  -c build/lifted_bitops.c -o build/lifted_bitops_arm64.o
clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  harness.c build/lifted_bitops_arm64.o -lm -o build/harness

echo "=== 4. Run differential, edge-value & flag tests ==="
./build/harness build/fixture_bitops.dll

echo "=== 5. Run rejection, undefined-flag, API & regression tests ==="
python3 test_bitops.py

echo "=== ALL BITOPS CHECKS PASSED ==="
