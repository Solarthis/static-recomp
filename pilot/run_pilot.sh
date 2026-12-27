#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original test functions to x86-64 Mach-O object ==="
clang -target x86_64-apple-darwin -march=x86-64 -O2 \
  -fno-asynchronous-unwind-tables -fno-stack-protector -mno-red-zone \
  -fno-vectorize -fno-slp-vectorize \
  -c test_funcs.c -o build/test_funcs_x86_64.o
file build/test_funcs_x86_64.o

echo "=== 2. Probe and statically lift x86-64 machine code -> C ==="
python3 lift_x86_64.py --probe --input build/test_funcs_x86_64.o
python3 lift_x86_64.py \
  --input build/test_funcs_x86_64.o \
  --output build/lifted_x86_64.c \
  --header build/lifted_x86_64.h \
  --manifest build/lift_manifest.json

echo "=== 3. Compile lifted C + reference + harness to native arm64 Mach-O ==="
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c build/lifted_x86_64.c -o build/lifted_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c test_funcs.c -o build/test_funcs_ref_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  harness.c build/lifted_arm64.o build/test_funcs_ref_arm64.o -o build/pilot_harness
file build/pilot_harness

echo "=== 4. Run differential tests on native arm64 ==="
./build/pilot_harness

echo "=== 5. Run negative & importable-API tests ==="
python3 test_negative.py

echo "=== 6. Run sign-condition regression tests ==="
python3 test_sign_conditions.py

echo "=== ALL PILOT CHECKS PASSED ==="
