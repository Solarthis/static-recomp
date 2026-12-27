#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original Win64 atomics + negative DLLs ==="
nice -n 15 x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_atomics.c -o build/fixture_atomics.dll
nice -n 15 x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  bad_atomics.c -o build/bad_atomics.dll

echo "=== 2. Translate fixture_atomics.dll with atomics.py ==="
nice -n 15 python3 atomics.py build/fixture_atomics.dll --output build/lifted_atomics.c

echo "=== 3. Compile lifted C + harness (arm64, -Werror) ==="
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  -c build/lifted_atomics.c -o build/lifted_atomics_arm64.o
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  harness.c build/lifted_atomics_arm64.o -lm -o build/harness

echo "=== 4. Run differential, flag, width & isolation tests ==="
nice -n 15 ./build/harness build/fixture_atomics.dll 0

echo "=== 5. Run ASan + UBSan build & tests ==="
nice -n 15 clang -arch arm64 -O1 -g -std=c11 -ffp-contract=off -fsanitize=address,undefined \
  -fno-omit-frame-pointer -Wall -Wextra -Werror \
  harness.c build/lifted_atomics.c -lm -o build/harness_asan
nice -n 15 ./build/harness_asan build/fixture_atomics.dll 0

echo "=== 6. Run negative, ARM64-opcode, subclassing & dispatch regression tests ==="
nice -n 15 python3 test_atomics.py

echo "=== ALL ATOMICS CHECKS PASSED ==="
