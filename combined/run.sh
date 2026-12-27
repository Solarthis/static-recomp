#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original Win64 combined DLL + negative DLL ==="
x86_64-w64-mingw32-gcc -O2 -msse3 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_combined.c -o build/fixture_combined.dll
x86_64-w64-mingw32-dlltool -d dummy_cb.def -l build/libdummy_cb.a
x86_64-w64-mingw32-gcc -O2 -msse3 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  bad_combined.c build/libdummy_cb.a -o build/bad_combined.dll
file build/fixture_combined.dll build/bad_combined.dll

echo "=== 2. Translate fixture_combined.dll with combine.py ==="
python3 combine.py build/fixture_combined.dll --output build/lifted_combined.c --prefix cb_

echo "=== 3. Compile lifted C11/NEON + harness (arm64, -Werror) ==="
clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  -c build/lifted_combined.c -o build/lifted_combined_arm64.o
clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  harness.c build/lifted_combined_arm64.o -lm -o build/harness
file build/harness

echo "=== 4. Run differential, cross-page SIMD, isolation & reset tests ==="
./build/harness build/fixture_combined.dll 0

echo "=== 5. Run negative, refusal, bounds, budget & immutability tests ==="
python3 test_combined.py

echo "=== ALL COMBINED CHECKS PASSED ==="
