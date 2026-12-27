#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original Win64 COFF vector math fixtures ==="
clang -target x86_64-pc-windows-msvc -march=haswell -O2 \
  -fno-asynchronous-unwind-tables -fno-stack-protector -ffreestanding \
  -c fixtures_vec.c -o build/fixtures_vec.obj
clang -target x86_64-pc-windows-msvc -march=x86-64 -msse4.1 -O2 \
  -fno-asynchronous-unwind-tables -fno-stack-protector -ffreestanding \
  -c fixtures_sse.c -o build/fixtures_sse.obj
clang -target x86_64-pc-windows-msvc -march=haswell -O2 \
  -fno-asynchronous-unwind-tables -fno-stack-protector -ffreestanding \
  -c bad_fixtures.c -o build/bad_fixtures.obj
file build/fixtures_vec.obj build/fixtures_sse.obj

echo "=== 2. Probe and lift Win64 COFF -> C11 + Apple Silicon NEON ==="
python3 lift_vector.py --probe --input build/fixtures_vec.obj
python3 lift_vector.py --probe --input build/fixtures_sse.obj
python3 lift_vector.py \
  --input build/fixtures_vec.obj \
  --output build/lifted_vec.c \
  --header build/lifted_vec.h \
  --manifest build/manifest_vec.json \
  --prefix v64l_
python3 lift_vector.py \
  --input build/fixtures_sse.obj \
  --output build/lifted_sse.c \
  --header build/lifted_sse.h \
  --manifest build/manifest_sse.json \
  --prefix ssel_

echo "=== 3. Compile lifted NEON C11 + differential harness (arm64, -Werror) ==="
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c build/lifted_vec.c -o build/lifted_vec_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c build/lifted_sse.c -o build/lifted_sse_arm64.o
clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  harness_vec.c build/lifted_vec_arm64.o build/lifted_sse_arm64.o -lm \
  -o build/harness_vec
file build/harness_vec

echo "=== 4. Run differential tests on Apple Silicon ==="
./build/harness_vec

echo "=== 5. Run negative, fail-closed, vzeroupper, cmp32, and trap tests ==="
python3 test_negative.py

echo "=== ALL VECTOR CHECKS PASSED ==="
