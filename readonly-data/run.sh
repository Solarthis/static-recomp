#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build

echo "=== Step 1: Compile Windows x64 COFF fixtures ==="
x86_64-w64-mingw32-gcc -O2 -fno-asynchronous-unwind-tables -fno-stack-protector \
  -c fixture.c -o build/fixture.obj
x86_64-w64-mingw32-gcc -O2 -fno-asynchronous-unwind-tables -fno-stack-protector \
  -c bad_fixtures.c -o build/bad_fixtures.obj

echo "=== Step 2: Auto-resolve COFF RIP-relative .rdata & translate to ARM64 ==="
python3 resolve_and_translate.py \
  --input build/fixture.obj \
  --func table_score \
  --output-asm build/table_score_translated.s \
  --output-manifest build/manifest.json

echo "=== Step 3: Assemble ARM64 & run differential tests ==="
clang -arch arm64 -O2 -Wall -Wextra -c build/table_score_translated.s -o build/table_score_translated.o
clang -arch arm64 -O2 -Wall -Wextra -c diff_test.c -o build/diff_test.o
clang -arch arm64 build/table_score_translated.o build/diff_test.o -o build/diff_test
file build/diff_test
./build/diff_test

echo "=== Step 4: Run negative rejection tests ==="
python3 test_negative.py
