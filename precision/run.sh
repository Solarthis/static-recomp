#!/usr/bin/env bash
# Tests for precision.py, at most two jobs at once. ./run.sh runs everything; ./run.sh opcodes|native|analysis runs one part.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
part=${1:-all}; fail=0
case $part in all|opcodes|native|analysis) ;; *) echo "usage: $0 [opcodes|native|analysis]"; exit 2 ;; esac
F="-ffreestanding -fno-stack-protector -fno-math-errno -ffp-contract=off -fno-optimize-sibling-calls"
AVX="-march=haswell -DWITH_HALF -DWITH_FMA"
T="-target x86_64-pc-windows-msvc"
echo 'int _fltused = 1;' | clang $T -x c -c - -o build/fltused.obj
clang $T -c ../call-targets/loadcfg.s -o build/loadcfg.obj
gcc_dll() { x86_64-w64-mingw32-gcc $F $3 -fno-reorder-blocks-and-partition "$1" -shared -nostdlib -s -Wl,-e,0 -o "build/$2.dll"; }
clang_dll() {
  clang $T -fasynchronous-unwind-tables $F $3 -Xclang -cfguard-no-checks -c "$1" -o "build/$2.obj"
  lld-link /nologo /dll /noentry /nodefaultlib "/out:build/$2.dll" "build/$2.obj" build/fltused.obj build/loadcfg.obj /guard:cf,nolongjmp,noehcont
}
if [ $part != opcodes ]; then
  gcc_dll   fixture.c gcc_O1   "-O1 $AVX -fno-ipa-ra"
  gcc_dll   fixture.c gcc_O2   "-O2 $AVX -fno-ipa-ra"
  gcc_dll   fixture.c gcc_O3   "-O3 $AVX -fno-ipa-ra"
  gcc_dll   fixture.c gcc_sse  "-O2 -msse4.1 -fno-ipa-ra"
  clang_dll fixture.c clang_O1 "-O1 $AVX"
  clang_dll fixture.c clang_O2 "-O2 $AVX"
  clang_dll fixture.c clang_Os "-Os $AVX -fno-vectorize"
  clang_dll fixture.c clang_masked "-Os $AVX"
  clang_dll fixture.c clang_sse "-O2 -msse4.1"
  # inputs without the new opcodes, from the siblings' sources; nothing is written there
  gcc_dll ../call-targets/fixture.c     same_calls  "-O2 -march=haswell -fno-ipa-ra"
  gcc_dll ../switch/bad_fixture.c       same_bad    "-O2 -march=haswell"
  gcc_dll ../switch/fixture_vm.c        same_vm     "-O2 -march=haswell"
  gcc_dll ../bitops/fixture_bitops.c    same_bitops "-O2 -march=haswell -mmovbe"
fi
both() {        # two independent jobs
  python3 $1 >build/a.log 2>&1 & a=$!
  python3 $2 >build/b.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/a.log build/b.log
}
G="test_precision.py native gcc_O1 gcc_O2 gcc_O3 gcc_sse"; C="test_precision.py native clang_O1 clang_O2 clang_Os clang_sse"
case $part in       # "san" uses files written by the plain opcode run
  all)      both "$G" test_opcodes.py; both "$C" "test_opcodes.py san"; python3 test_precision.py analysis || fail=1 ;;
  native)   both "$G" "$C" ;;
  opcodes)  python3 test_opcodes.py || fail=1; python3 test_opcodes.py san || fail=1 ;;
  analysis) python3 test_precision.py analysis || fail=1 ;;
esac
[ $fail = 0 ] && echo "PASSED: $part" || { echo "FAILED: $part"; exit 1; }
