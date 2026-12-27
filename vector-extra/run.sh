#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original Win64 vector-extra + negative DLLs ==="
nice -n 15 x86_64-w64-mingw32-gcc -O2 -mavx2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_vector_extra.c -o build/fixture_vector_extra.dll
nice -n 15 x86_64-w64-mingw32-gcc -O2 -mavx2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  bad_vector_extra.c -o build/bad_vector_extra.dll

echo "=== 2. Translate fixture_vector_extra.dll with vector_extra.py ==="
nice -n 15 python3 vector_extra.py build/fixture_vector_extra.dll --output build/lifted_vector_extra.c

echo "=== 3. Compile lifted C + harness (arm64, -Werror) ==="
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  -c build/lifted_vector_extra.c -o build/lifted_vector_extra_arm64.o
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  harness.c build/lifted_vector_extra_arm64.o -lm -o build/harness

echo "=== 4. Run differential, masking, fuzz & isolation tests ==="
nice -n 15 ./build/harness build/fixture_vector_extra.dll 0

echo "=== 5. Run ASan + UBSan build & tests ==="
nice -n 15 clang -arch arm64 -O1 -g -std=c11 -ffp-contract=off -fsanitize=address,undefined \
  -fno-omit-frame-pointer -Wall -Wextra -Werror \
  harness.c build/lifted_vector_extra.c -lm -o build/harness_asan
nice -n 15 ./build/harness_asan build/fixture_vector_extra.dll 0

echo "=== 6. Run negative, trap, NEON-opcode, API & mixed regression tests ==="
nice -n 15 python3 test_vector_extra.py

echo "=== ALL VECTOR-EXTRA CHECKS PASSED ==="
