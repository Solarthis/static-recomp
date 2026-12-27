#!/usr/bin/env bash
# Tests for fast.py: at most two jobs, low priority, silent, no window. The .exe files are never run.
#   ./run.sh                     everything, about two minutes
#   ./run.sh probe|fixtures|frame|timing|options ...      only these parts
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/heap build/registry build/frame
export PYTHONDONTWRITEBYTECODE=1
renice -n 15 -p $$ >/dev/null
LIB="$(dirname "$(x86_64-w64-mingw32-gcc -print-file-name=libucrt.a)")"
G="-nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp"
C="-fno-builtin -fno-stack-protector -ffp-contract=off"
X="-std=c++17 -ffreestanding $C -fno-exceptions -fno-rtti -fno-threadsafe-statics"
T="-target x86_64-pc-windows-msvc"
LINK="lld-link /nologo /timestamp:0 /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib"
keep() { if cmp -s "$1.new" "$1"; then rm "$1.new"; else mv -f "$1.new" "$1"; fi; }
cc() { local o=build/$1.exe s=$2; shift 2; x86_64-w64-mingw32-gcc $C $G "$s" "$@" -lucrt -o $o.new; keep $o; }
cxx() { local o=build/$1.exe s=$2; shift 2; x86_64-w64-mingw32-g++ $X $G "$s" "$@" -lucrt -o $o.new; keep $o; }
msvc() {        # the Microsoft object model, with the linker's Control Flow Guard table
  clang++ $T $X -O2 -fasynchronous-unwind-tables -Xclang -cfguard-no-checks -c "$2" -o build/$1.obj
  $LINK /guard:cf,nolongjmp,noehcont /out:build/$1.exe.new build/$1.obj build/loadcfg.obj build/fltused.obj "$LIB/libucrt.a"; keep build/$1.exe; }
clang $T -c ../call-targets/loadcfg.s -o build/loadcfg.obj
echo 'int _fltused = 1;' | clang $T -x c -c - -o build/fltused.obj
cc probe probe_fixture.c -O1 -mavx2
cxx gcc_O2 ../frame-runtime/fixture.cpp -O2 -march=haswell -mno-avx2; cxx vector ../frame-runtime/fixture.cpp -O2 -mavx2; msvc clang_O2 ../frame-runtime/fixture.cpp
cp build/gcc_O2.exe build/vector.exe build/clang_O2.exe build/frame/; chmod -x build/*.exe build/frame/*.exe
cc heap/gcc_O1 ../heap/fixture.c -O1; cc heap/gcc_O3 ../heap/fixture.c -O3 -march=haswell; cc heap/extra ../heap/fixture.c -O2 -mavx2 -DEXTRA
clang -target x86_64-pc-windows-gnu -isystem "$LIB/../include" $C -O2 -fasynchronous-unwind-tables -c ../heap/fixture.c -o build/heap/clang_O2.obj
$LINK /lldmingw /out:build/heap/clang_O2.exe.new build/heap/clang_O2.obj "$LIB/libucrt.a"; keep build/heap/clang_O2.exe
clang -O2 -Wall -Wextra -fno-builtin -ffp-contract=off -DEXTRA -c ../heap/fixture.c -o build/heap/native.o
cxx registry/gcc_O1 ../registry/fixture.cpp -O1; cxx registry/gcc_O2 ../registry/fixture.cpp -O2 -march=haswell -mno-avx2; cxx registry/vector ../registry/fixture.cpp -O2 -mavx2
msvc registry/clang_O2 ../registry/fixture.cpp
clang++ $X -O2 -Wall -Wextra -fno-vectorize -fno-slp-vectorize -c ../registry/fixture.cpp -o build/registry/native.o
python3 test_fast.py "$@" && echo PASSED || { echo FAILED; exit 1; }
