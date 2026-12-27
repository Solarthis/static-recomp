#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p build

echo "=== 1. Compile original Win64 TLS + negative DLLs (MSVC target + lld-link) ==="
nice -n 15 clang -target x86_64-pc-windows-msvc -O2 -mavx2 -fno-stack-protector \
  -c fixture_tls.c -o build/fixture_tls.obj
nice -n 15 clang -target x86_64-pc-windows-msvc -O2 -fno-stack-protector \
  -c tls_stub.c -o build/tls_stub.obj
nice -n 15 lld-link /nologo /dll /noentry /nodefaultlib /dynamicbase /timestamp:0 \
  /out:build/fixture_tls.dll build/fixture_tls.obj build/tls_stub.obj

nice -n 15 clang -target x86_64-pc-windows-msvc -O2 -fno-stack-protector \
  -c tls_stub_cb.c -o build/tls_stub_cb.obj
nice -n 15 lld-link /nologo /dll /noentry /nodefaultlib /dynamicbase /timestamp:0 \
  /out:build/bad_tls_callbacks.dll build/fixture_tls.obj build/tls_stub_cb.obj

nice -n 15 clang -target x86_64-pc-windows-msvc -O2 -fno-stack-protector \
  -c bad_tls_ops.c -o build/bad_tls_ops.obj
nice -n 15 lld-link /nologo /dll /noentry /nodefaultlib /dynamicbase /timestamp:0 \
  /out:build/bad_tls_ops.dll build/bad_tls_ops.obj

echo "=== 2. Translate fixture_tls.dll with thread_local.py ==="
nice -n 15 python3 thread_local.py build/fixture_tls.dll --output build/lifted_tls.c
TLS_TOTAL=$(python3 -c 'import json; print(json.load(open("build/lifted_tls.json"))["tls_directory"]["total_size"])')

echo "=== 3. Compile lifted C + harness (arm64, -Werror, -pthread) ==="
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror \
  -c build/lifted_tls.c -o build/lifted_tls_arm64.o
nice -n 15 clang -arch arm64 -O2 -std=c11 -ffp-contract=off -Wall -Wextra -Werror -pthread \
  harness.c build/lifted_tls_arm64.o -lm -o build/harness

echo "=== 4. Run differential, reset, isolation & pthread tests (tls_total=$TLS_TOTAL) ==="
nice -n 15 ./build/harness build/fixture_tls.dll 0 "$TLS_TOTAL"

echo "=== 5. Run ASan + UBSan build & tests ==="
nice -n 15 clang -arch arm64 -O1 -g -std=c11 -ffp-contract=off -fsanitize=address,undefined \
  -fno-omit-frame-pointer -Wall -Wextra -Werror -pthread \
  harness.c build/lifted_tls.c -lm -o build/harness_asan
nice -n 15 ./build/harness_asan build/fixture_tls.dll 0 "$TLS_TOTAL"

echo "=== 6. Run negative, trap, modules separate-compile & regression tests ==="
nice -n 15 python3 test_thread_local.py

echo "=== ALL THREAD-LOCAL CHECKS PASSED ==="
