#!/usr/bin/env bash
# Build the fixture DLLs, translate them, link native arm64 test programs and run every check. At most two jobs at once.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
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

python3 test_integrated.py >build/refusal.log 2>&1 &
refusal=$!
for t in gcc_sse gcc_avx clang_sse clang_avx; do
  flags=(--cflag=-fno-strict-aliasing)
  case $t in *avx) flags+=(--cflag=-DFX_FMA) ;; esac
  case $t in clang*) flags+=(--cflag=-DHAS_VECTORCALL) ;; esac
  python3 translate.py build/$t.dll --build build/$t harness.c "${flags[@]}"
  ./build/$t
  # Again with the translated code under AddressSanitizer and UBSan.
  python3 translate.py build/$t.dll --build build/${t}_san harness.c "${flags[@]}" \
    --cflag=-fsanitize=address,undefined --cflag=-fno-sanitize-recover=undefined >/dev/null
  ./build/${t}_san
done
file build/gcc_sse build/gcc_avx build/clang_sse build/clang_avx
wait $refusal && ok=1 || ok=0
cat build/refusal.log
[ $ok = 1 ] || { echo FAILED; exit 1; }
