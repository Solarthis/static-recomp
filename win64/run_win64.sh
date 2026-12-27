#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile connected Win64 functions to x86-64 COFF ==="
clang -target x86_64-pc-windows-msvc -march=x86-64 -O2 \
  -fno-asynchronous-unwind-tables -fno-stack-protector -ffreestanding \
  -fno-vectorize -fno-slp-vectorize \
  -c win64_funcs.c -o build/win64_funcs.obj
file build/win64_funcs.obj

echo "=== 2. Lift Win64 COFF (internal calls only, no stubs) -> C ==="
python3 lift_win64.py \
  --input build/win64_funcs.obj \
  --output build/lifted_win64.c \
  --header build/lifted_win64.h \
  --manifest build/lift_manifest.json

echo "=== 3. Compile lifted C + native arm64 reference + harness ==="
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c build/lifted_win64.c -o build/lifted_win64_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c win64_funcs.c -o build/win64_ref_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  harness.c build/lifted_win64_arm64.o build/win64_ref_arm64.o -o build/win64_harness
file build/win64_harness

echo "=== 4. Run differential tests on M5 ==="
./build/win64_harness

echo "=== 5. Run negative & closure tests ==="
python3 test_negative.py
