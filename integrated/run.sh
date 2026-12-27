#!/usr/bin/env bash
# Build the fixture DLLs, translate them, link native arm64 test programs and run every check. At most two jobs at once.
# ./run.sh runs everything; ./run.sh builds, refusal or opcodes runs one part (refusal needs the DLLs from builds).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
part=${1:-all}; fail=0
finish() { [ $fail = 0 ] && echo "PASSED: $part" || { echo "FAILED: $part"; exit 1; }; }
export PYTHONDONTWRITEBYTECODE=1
case $part in
  refusal) python3 test_integrated.py || fail=1; finish; exit ;;
  opcodes) python3 test_opcodes.py || fail=1; finish; exit ;;       # runs two jobs itself
  all|builds) ;;
  *) echo "usage: $0 [builds|refusal|opcodes]"; exit 2 ;;
esac
# The first four builds keep the restricted flags of the float32 milestone.
COMMON="-O2 -ffreestanding -fno-stack-protector -fno-math-errno -ffp-contract=off -fno-strict-aliasing"

gcc_dll()   { x86_64-w64-mingw32-gcc $COMMON $3 "$1" -shared -nostdlib -s -Wl,-e,0 -o "build/$2.dll" ${4:-}; }
clang_dll() {
  clang -target x86_64-pc-windows-msvc -fasynchronous-unwind-tables $COMMON -fno-vectorize -fno-slp-vectorize $3 -c "$1" -o "build/$2.obj"
  lld-link /nologo /dll /noentry /nodefaultlib "/out:build/$2.dll" "build/$2.obj" build/fltused.obj
}
# MSVC-target float code references this linker marker, normally supplied by the CRT.
echo 'int _fltused = 1;' | clang -target x86_64-pc-windows-msvc -x c -c - -o build/fltused.obj

gcc_dll   fixture.c gcc_sse   "-march=x86-64 -mno-sse2"
gcc_dll   fixture.c gcc_avx   "-march=x86-64 -mavx -mfma -DFX_FMA"
clang_dll fixture.c clang_sse "-march=x86-64 -mno-sse2"
clang_dll fixture.c clang_avx "-march=x86-64 -mavx -mfma -DFX_FMA"
gcc_dll   bad_fixture.c bad   "-march=x86-64" -lkernel32

# Ordinary -O2 code: default instruction set, compiler-chosen vectorization. -ffreestanding only because nothing is linked.
PLAIN="-O2 -ffreestanding -fno-stack-protector -fno-math-errno"
AVX2="-mavx2 -mfma -ffp-contract=off"
plain_gcc()   { x86_64-w64-mingw32-gcc $PLAIN $3 "$1" -shared -nostdlib -s -Wl,-e,0 -o "build/$2.dll"; }
plain_clang() {
  clang -target x86_64-pc-windows-msvc -fasynchronous-unwind-tables $PLAIN $3 -c "$1" -o "build/$2.obj"
  lld-link /nologo /dll /noentry /nodefaultlib "/out:build/$2.dll" "build/$2.obj" build/fltused.obj
}
for c in gcc clang; do
  plain_$c mixed.c   ${c}_mixed      ""
  plain_$c mixed.c   ${c}_mixed_avx2 "$AVX2"
  plain_$c fixture.c ${c}_plain      "-fno-strict-aliasing"   # fixture.c reads floats through int pointers
  plain_$c fixture.c ${c}_plain_avx2 "$AVX2 -DFX_FMA -fno-strict-aliasing"
done

# Translate, link and run one build, then again with the translated code under AddressSanitizer and UBSan.
check() {
  local t=$1 h=harness.c flags=(--cflag=-fno-strict-aliasing)
  case $t in *mixed*) h=harness_mixed.c ;; esac
  case $t in *avx*) flags+=(--cflag=-DFX_FMA) ;; esac
  case $t in clang*) flags+=(--cflag=-DHAS_VECTORCALL) ;; esac
  python3 translate.py build/$t.dll --build build/$t $h "${flags[@]}"
  ./build/$t
  python3 translate.py build/$t.dll --build build/${t}_san $h "${flags[@]}" \
    --cflag=-fsanitize=address,undefined --cflag=-fno-sanitize-recover=undefined >/dev/null
  ./build/${t}_san
}
lane() { for t in "$@"; do check $t; done; }

(set -e; lane gcc_sse gcc_avx gcc_plain gcc_plain_avx2 gcc_mixed gcc_mixed_avx2) >build/gcc.log 2>&1 & gcc=$!
(set -e; lane clang_sse clang_avx clang_plain clang_plain_avx2 clang_mixed clang_mixed_avx2) >build/clang.log 2>&1 & clang=$!
wait $gcc || fail=1
wait $clang || fail=1
cat build/gcc.log build/clang.log
if [ $part = all ]; then
  python3 test_integrated.py || fail=1
  python3 test_opcodes.py || fail=1
fi
finish
