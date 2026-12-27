#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original Win64 mutable (.data/.bss/.rdata) + negative DLLs ==="
x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_mut.c -o build/fixture_mut.dll
x86_64-w64-mingw32-dlltool -d dummy_imp.def -l build/libdummy_imp.a
x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  bad_mut_fixture.c build/libdummy_imp.a -o build/bad_mut_fixture.dll
x86_64-w64-mingw32-gcc -O2 -fno-stack-protector -shared -nostdlib -e 0 \
  -Wl,--image-base,0x180000000 -Wl,--no-insert-timestamp \
  fixture_large_bss.c -o build/fixture_large_bss.dll
file build/fixture_mut.dll build/bad_mut_fixture.dll build/fixture_large_bss.dll

echo "=== 2. Translate fixture_mut.dll + fixture_large_bss.dll ==="
python3 mutable_view.py \
  --input build/fixture_mut.dll \
  --output build/lifted_mut.c \
  --prefix mvl_
python3 mutable_view.py \
  --input build/fixture_large_bss.dll \
  --output build/lifted_large_bss.c \
  --prefix mvlb_

echo "=== 3. Compile lifted C + native ARM64 reference + harnesses (-Werror) ==="
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c build/lifted_mut.c -o build/lifted_mut_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c fixture_mut.c -o build/fixture_mut_ref_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  harness.c build/lifted_mut_arm64.o build/fixture_mut_ref_arm64.o \
  -o build/harness
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  -c build/lifted_large_bss.c -o build/lifted_large_bss_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror \
  harness_sparse.c build/lifted_large_bss_arm64.o \
  -o build/harness_sparse
file build/harness build/harness_sparse

echo "=== 4. Run differential, persistence, reset & 2-instance isolation tests ==="
./build/harness build/fixture_mut.dll 0
./build/harness_sparse build/fixture_large_bss.dll 0

echo "=== 5. Run negative, loader-data, import, bounds, budget & immutability tests ==="
python3 test_mutable_view.py

echo "=== ALL MUTABLE-VIEW CHECKS PASSED ==="
