#!/usr/bin/env bash
# Build the fixture DLLs, prove and translate their switches, run native arm64 comparisons. At most two jobs at once.
# ./run.sh runs everything; ./run.sh native, analysis or adapter runs one part (each builds the DLLs it needs).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
part=${1:-all}; fail=0
case $part in all|native|analysis|adapter) ;; *) echo "usage: $0 [native|analysis|adapter]"; exit 2 ;; esac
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
if [ $part = all ] || [ $part = adapter ]; then
  gcc_dll   fixture_vm.c vm_gcc   "-O2 -march=haswell -fno-reorder-blocks-and-partition"
  clang_dll fixture_vm.c vm_clang "-O2 -march=haswell"
  # switch-free inputs, built from the siblings' sources with their flags; nothing is written there
  plain_dll() { x86_64-w64-mingw32-gcc -O2 $3 -fno-stack-protector -shared -nostdlib -e 0 -Wl,--image-base,0x180000000 \
                  -Wl,--no-insert-timestamp "$1" ${4:-} -o "build/$2.dll"; }
  plain_dll ../bitops/fixture_bitops.c     free_bitops   "-march=haswell -mmovbe"
  plain_dll ../bitops/bad_bitops.c         bad_bitops    "-march=haswell -mmovbe"
  plain_dll ../combined/fixture_combined.c free_combined "-msse3"
  x86_64-w64-mingw32-dlltool -d ../combined/dummy_cb.def -l build/libdummy_cb.a
  plain_dll ../combined/bad_combined.c     bad_combined  "-msse3" build/libdummy_cb.a
fi

check() {
  python3 translate.py build/$1.dll --build build/$1 harness.c
  ./build/$1
  python3 translate.py build/$1.dll --build build/$1_san harness.c \
    --cflag=-O1 --cflag=-fsanitize=address,undefined --cflag=-fno-sanitize-recover=undefined >/dev/null
  ./build/$1_san
}
check_vm() {
  python3 adapter.py build/$1.dll --build build/$1 harness_vm.c --cflag=-I.
  ./build/$1 build/$1.dll 400000
  python3 adapter.py build/$1.dll --build build/$1_san harness_vm.c --cflag=-I. \
    --cflag=-O1 --cflag=-fsanitize=address,undefined --cflag=-fno-sanitize-recover=undefined >/dev/null
  ./build/$1_san build/$1.dll 40000
}
if [ $part = all ] || [ $part = native ]; then
  (set -e; for o in $GCC;   do check gcc_$o;   done) >build/gcc.log 2>&1 & a=$!
  (set -e; for o in $CLANG; do check clang_$o; done) >build/clang.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/gcc.log build/clang.log
fi
if [ $part = all ] || [ $part = analysis ]; then
  python3 test_switch.py cases      >build/cases.log 2>&1 & a=$!
  python3 test_switch.py corruption >build/corruption.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/cases.log build/corruption.log
fi
if [ $part = all ] || [ $part = adapter ]; then
  (set -e; check_vm vm_gcc; check_vm vm_clang) >build/vm.log 2>&1 & a=$!
  python3 test_adapter.py >build/adapter.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/vm.log build/adapter.log
fi
[ $fail = 0 ] && echo "PASSED: $part" || { echo "FAILED: $part"; exit 1; }
