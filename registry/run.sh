#!/usr/bin/env bash
# Tests for registry.py: at most two jobs, low priority, silent. The .exe files are never run.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
renice -n 15 -p $$ >/dev/null
keep() { if cmp -s "$1.new" "$1"; then rm "$1.new"; else mv -f "$1.new" "$1"; fi; }      # no timestamps, replaced only if changed
F="-std=c++17 -ffreestanding -fno-builtin -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-stack-protector -ffp-contract=off"
G="-nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp"
LIB="$(dirname "$(x86_64-w64-mingw32-gcc -print-file-name=libucrt.a)")"
gcc() { local o=$1; shift; x86_64-w64-mingw32-g++ $F $G fixture.cpp "$@" -lucrt -o build/$o.exe.new; keep build/$o.exe; }
gcc gcc_O1 -O1; gcc gcc_O2 -O2 -march=haswell -mno-avx2; gcc vector -O2 -mavx2
# the Microsoft object model, with the linker's Control Flow Guard table
T="-target x86_64-pc-windows-msvc"
clang $T -c ../call-targets/loadcfg.s -o build/loadcfg.obj
echo 'int _fltused = 1;' | clang $T -x c -c - -o build/fltused.obj
clang++ $T $F -O2 -fasynchronous-unwind-tables -Xclang -cfguard-no-checks -c fixture.cpp -o build/clang_O2.obj
lld-link /nologo /timestamp:0 /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib /guard:cf,nolongjmp,noehcont \
  /out:build/clang_O2.exe.new build/clang_O2.obj build/loadcfg.obj build/fltused.obj "$LIB/libucrt.a"; keep build/clang_O2.exe
clang++ $F -O2 -Wall -Wextra -fno-vectorize -fno-slp-vectorize -c fixture.cpp -o build/native.o
python3 test_registry.py && echo PASSED || { echo FAILED; exit 1; }
