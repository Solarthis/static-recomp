#!/usr/bin/env bash
# Build the fixture DLLs, prove and translate their pointer calls, compare natively on arm64. At most two jobs at once.
# ./run.sh runs everything; ./run.sh native or analysis runs one part.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
part=${1:-all}; fail=0
case $part in all|native|analysis) ;; *) echo "usage: $0 [native|analysis]"; exit 2 ;; esac
F="-ffreestanding -fno-stack-protector -fno-math-errno -march=haswell"
CALLS="-fno-optimize-sibling-calls"       # tail calls through pointers become indirect jumps, which stay refused
T="-target x86_64-pc-windows-msvc"
clang $T -c loadcfg.s -o build/loadcfg.obj
echo 'int _fltused = 1;' | clang $T -x c -c - -o build/fltused.obj
printf 'LIBRARY ext.dll\nEXPORTS\n  ext_fn\n' >build/ext.def
x86_64-w64-mingw32-dlltool -d build/ext.def -l build/ext.lib
gcc_dll() { x86_64-w64-mingw32-gcc $F $3 "$1" ${4:-} -shared -nostdlib -s -Wl,-e,0 -o "build/$2.dll"; }
clang_dll() {   # source, name, compiler flags, extra linker input
  clang $T -fasynchronous-unwind-tables $F $3 -c "$1" -o "build/$2.obj"
  lld-link /nologo /dll /noentry /nodefaultlib "/out:build/$2.dll" "build/$2.obj" build/fltused.obj ${4:-}
}
GCC="O1 O2 O3 Os"; CLANG="O0 O1 O2 Os"
for o in $GCC;   do gcc_dll   fixture.c gcc_$o   "-$o $CALLS -fno-reorder-blocks-and-partition -fno-ipa-ra"; done
for o in $CLANG; do clang_dll fixture.c clang_$o "-$o $CALLS -Xclang -cfguard-no-checks" "build/loadcfg.obj /guard:cf,nolongjmp,noehcont"; done
clang_dll fixture.c no_record "-O2 $CALLS"
gcc_dll   bad_fixture.c bad_gcc   "-O2 $CALLS" build/ext.lib
clang_dll bad_fixture.c bad_clang "-O2 $CALLS" build/ext.lib
# inputs without pointer calls, from the siblings' sources; nothing is written there
gcc_dll   ../switch/fixture_vm.c        same_vm     "-O2 -fno-reorder-blocks-and-partition"
gcc_dll   ../switch/fixture.c           same_switch "-O2 -fno-reorder-blocks-and-partition -fno-ipa-ra"
gcc_dll   ../switch/bad_fixture.c       same_bad    "-O2 -fno-reorder-blocks-and-partition"
gcc_dll   ../bitops/fixture_bitops.c    same_bitops "-O2 -mmovbe"

both() {        # two independent jobs
  python3 test_calls.py $1 >build/a.log 2>&1 & a=$!
  python3 test_calls.py $2 >build/b.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/a.log build/b.log
}
if [ $part != analysis ]; then both "native gcc_O1 gcc_O2 gcc_O3 gcc_Os" "native clang_O0 clang_O1 clang_O2 clang_Os"; fi
if [ $part != native ]; then both analysis corruption; fi
[ $fail = 0 ] && echo "PASSED: $part" || { echo "FAILED: $part"; exit 1; }
