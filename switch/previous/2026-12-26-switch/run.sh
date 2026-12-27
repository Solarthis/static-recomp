#!/usr/bin/env bash
# Build the fixture DLLs, prove and translate their switches, run native arm64 comparisons. At most two jobs at once.
# ./run.sh runs everything; ./run.sh native or analysis runs one part (each builds the DLLs it needs).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
part=${1:-all}; fail=0
case $part in all|native|analysis) ;; *) echo "usage: $0 [native|analysis]"; exit 2 ;; esac
F="-ffreestanding -fno-stack-protector -fno-math-errno"
gcc_dll()   { x86_64-w64-mingw32-gcc $F $3 "$1" -shared -nostdlib -s -Wl,-e,0 -o "build/$2.dll"; }
clang_dll() {
  clang -target x86_64-pc-windows-msvc -fasynchronous-unwind-tables $F $3 -c "$1" -o "build/$2.obj"
  lld-link /nologo /dll /noentry /nodefaultlib "/out:build/$2.dll" "build/$2.obj" build/fltused.obj
}
echo 'int _fltused = 1;' | clang -target x86_64-pc-windows-msvc -x c -c - -o build/fltused.obj
GCC="O1 O2 O3 Os"; CLANG="O0 O1 O2 Os"
for o in $GCC;   do gcc_dll   fixture.c gcc_$o   "-$o -fno-reorder-blocks-and-partition -fno-ipa-ra"; done
for o in $CLANG; do clang_dll fixture.c clang_$o "-$o"; done
gcc_dll   fixture.c gcc_split "-O2"
gcc_dll   bad_fixture.c bad_gcc   "-O2 -fno-reorder-blocks-and-partition"
clang_dll bad_fixture.c bad_clang "-O2"
gcc_dll   ../integrated/mixed.c no_switch "-O2"

check() {
  python3 translate.py build/$1.dll --build build/$1 harness.c
  ./build/$1
  python3 translate.py build/$1.dll --build build/$1_san harness.c \
    --cflag=-O1 --cflag=-fsanitize=address,undefined --cflag=-fno-sanitize-recover=undefined >/dev/null
  ./build/$1_san
}
if [ $part != analysis ]; then
  (set -e; for o in $GCC;   do check gcc_$o;   done) >build/gcc.log 2>&1 & a=$!
  (set -e; for o in $CLANG; do check clang_$o; done) >build/clang.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/gcc.log build/clang.log
fi
if [ $part != native ]; then
  python3 test_switch.py cases      >build/cases.log 2>&1 & a=$!
  python3 test_switch.py corruption >build/corruption.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/cases.log build/corruption.log
fi
[ $fail = 0 ] && echo "PASSED: $part" || { echo "FAILED: $part"; exit 1; }
