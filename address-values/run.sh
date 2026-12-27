#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
rm -rf build
mkdir -p build

echo "=== 1. Assemble original Win64 positive + negative code-label DLLs ==="
nice -n 15 x86_64-w64-mingw32-gcc -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_addr.s -o build/fixture_addr.dll
nice -n 15 x86_64-w64-mingw32-gcc -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  bad_addr.s -o build/bad_addr.dll
nice -n 15 x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_c_addr.c -o build/fixture_c_addr.dll

VA_A=$(x86_64-w64-mingw32-nm build/fixture_addr.dll | awk '$3=="local_label_a"{print "0x"$1}')
VA_B=$(x86_64-w64-mingw32-nm build/fixture_addr.dll | awk '$3=="local_label_b"{print "0x"$1}')
VA_C=$(x86_64-w64-mingw32-nm build/fixture_addr.dll | awk '$3=="local_label_c"{print "0x"$1}')

echo "=== 2. Translate fixture_addr.dll with address_values.py ==="
nice -n 15 python3 address_values.py build/fixture_addr.dll --output build/lifted_addr.c

echo "=== 3. Build & run native ARM64 harness (-O2 -Werror) ==="
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  -c build/lifted_addr.c -o build/lifted_addr.o
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  '-DTRANSLATED_H="build/lifted_addr.h"' \
  harness.c build/lifted_addr.o -lm -o build/harness
nice -n 15 ./build/harness build/fixture_addr.dll "$VA_A" "$VA_B" "$VA_C"

echo "=== 4. Build & run ASan + UBSan harness ==="
nice -n 15 clang -arch arm64 -O1 -g -std=c11 -ffp-contract=off \
  -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Werror '-DTRANSLATED_H="build/lifted_addr.h"' \
  harness.c build/lifted_addr.c -lm -o build/harness_asan
nice -n 15 ./build/harness_asan build/fixture_addr.dll "$VA_A" "$VA_B" "$VA_C"

echo "=== 5. Run negative, non-widening, modules/imports & regression tests ==="
nice -n 15 python3 test_address_values.py

echo "=== ALL ADDRESS-VALUES CHECKS PASSED ==="
