#!/usr/bin/env bash
# Original fixtures -> Win64 .exe files (Clang, GCC, assembly), only built, never executed as such.
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p build
common=(-std=c++17 -Wall -Wextra -Werror -ffreestanding -fno-builtin -fno-stack-protector -fno-exceptions -fno-rtti)
for o in O1 O2; do
  for f in fixture leaves; do
    clang++ -target x86_64-pc-windows-msvc -$o "${common[@]}" -fasynchronous-unwind-tables -c $f.cpp -o build/clang_$o.$f.obj
  done
  lld-link /nologo /timestamp:0 /entry:le_reset /subsystem:console /nodefaultlib /dynamicbase /noimplib /opt:noicf \
    /map:build/clang_$o.map /out:build/clang_$o.exe build/clang_$o.fixture.obj build/clang_$o.leaves.obj
done
for o in O1 O2; do
  x86_64-w64-mingw32-g++ -$o "${common[@]}" -c fixture.cpp -o build/gcc_$o.fixture.obj
  x86_64-w64-mingw32-g++ -$o "${common[@]}" -fno-asynchronous-unwind-tables -fno-unwind-tables -c leaves.cpp -o build/gcc_$o.leaves.obj
  x86_64-w64-mingw32-g++ -nostdlib -Wl,-e,le_reset,--no-insert-timestamp build/gcc_$o.fixture.obj build/gcc_$o.leaves.obj -o build/gcc_$o.exe
done
x86_64-w64-mingw32-gcc -nostdlib -Wl,-e,ok_store,--no-insert-timestamp edge.s -o build/edge.exe
