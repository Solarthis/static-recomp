#!/usr/bin/env bash
# Tests for modules.py: one process, at most two compiler jobs, low priority.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
renice -n 15 -p $$ >/dev/null
keep() { if cmp -s "$1.new" "$1"; then rm "$1.new"; else mv -f "$1.new" "$1"; fi; }      # no timestamps, replaced only if changed
F="-ffreestanding -fno-stack-protector -fno-math-errno -ffp-contract=off"
G="-nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp -fno-reorder-blocks-and-partition -fno-ipa-ra"
L="/nologo /timestamp:0 /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib"
clang -target x86_64-pc-windows-msvc -c ../call-targets/loadcfg.s -o build/loadcfg.obj
echo 'int _fltused = 1;' | clang -target x86_64-pc-windows-msvc -x c -c - -o build/fltused.obj
for o in O1 O2; do x86_64-w64-mingw32-gcc $F $G -$o -march=haswell fixture.c -o build/gcc_$o.exe.new; keep build/gcc_$o.exe; done
clang -target x86_64-pc-windows-msvc -fasynchronous-unwind-tables $F -O2 -Xclang -cfguard-no-checks -c fixture.c -o build/clang_O2.obj
lld-link $L /out:build/clang_O2.exe.new build/clang_O2.obj build/loadcfg.obj build/fltused.obj /guard:cf,nolongjmp,noehcont; keep build/clang_O2.exe
clang -O2 -Wall -Wextra -ffp-contract=off -c fixture.c -o build/native.o
# ../dispatch's original C++ fixture (virtual methods, callbacks), built here from its sources
C="-std=c++17 $F -fno-exceptions -fno-rtti -fno-threadsafe-statics"
x86_64-w64-mingw32-g++ $C $G -O2 -march=haswell -I../dispatch ../dispatch/fixture.cpp -o build/virtual.exe.new; keep build/virtual.exe
clang++ $C -O2 -c ../dispatch/fixture.cpp -o build/virtual_native.o
python3 test_modules.py && echo PASSED || { echo FAILED; exit 1; }
