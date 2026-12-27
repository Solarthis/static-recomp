#!/usr/bin/env bash
# Original fixture -> Win64 .exe files (GCC, Clang), only built, never executed as such.
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p build
common=(-ffreestanding -fno-builtin -fno-stack-protector -fno-exceptions -fno-rtti)
for o in O0 O1 O2; do
  x86_64-w64-mingw32-g++ -$o "${common[@]}" -nostdlib -s -Wl,-e,oc_reset,--no-insert-timestamp fixture.cpp -o build/gcc_$o.exe
done
x86_64-w64-mingw32-g++ -O2 -fno-devirtualize -fno-optimize-sibling-calls "${common[@]}" -nostdlib -s -Wl,-e,oc_reset,--no-insert-timestamp fixture.cpp -o build/gcc_plain.exe
clang -target x86_64-pc-windows-msvc -c ../call-targets/loadcfg.s -o build/loadcfg.obj     # the linker lists every function whose address is taken
for o in O1 O2; do
  clang++ -target x86_64-pc-windows-gnu -$o "${common[@]}" -fasynchronous-unwind-tables -Xclang -cfguard-no-checks -c fixture.cpp -o build/clang_$o.obj
  lld-link /nologo /timestamp:0 /lldmingw /entry:oc_reset /subsystem:console /nodefaultlib /dynamicbase /noimplib \
    /out:build/clang_$o.exe build/clang_$o.obj build/loadcfg.obj /guard:cf,nolongjmp,noehcont
done
x86_64-w64-mingw32-gcc -nostdlib -s -Wl,-e,ok_plain,--no-insert-timestamp edge.s -o build/edge.exe
