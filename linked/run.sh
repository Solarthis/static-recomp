#!/usr/bin/env bash
# Build fixtures with two toolchains, translate, differential-test, reject-test. "./run.sh bench" adds timings.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
X86="-march=x86-64 -mgeneral-regs-only -ffreestanding -fno-stack-protector"
WARN="-arch arm64 -O2 -std=c11 -Wall -Wextra -Werror"

mingw() { x86_64-w64-mingw32-gcc $X86 "$1" "$2" -shared -nostdlib -s -Wl,-e,0 -o "$3" "${@:4}"; }
llvm() {
  clang -target x86_64-pc-windows-msvc -fasynchronous-unwind-tables $X86 "$1" -c "$2" -o "${3%.dll}.obj"
  lld-link /nologo /dll /noentry /nodefaultlib "/out:$3" "${3%.dll}.obj"
}
for o in O1 O2 Os; do
  mingw -$o fixture.c build/fixture_$o.dll
  llvm -$o fixture.c build/clang_$o.dll
done
mingw -O2 bad_fixture.c build/bad.dll -mno-stack-arg-probe -lkernel32

one() {
  local t=$1 defs
  python3 lift_linked.py --input build/$t.dll --output build/$t.c --prefix lifted_
  python3 lift_linked.py --input build/$t.dll --output build/${t}_base.c --prefix base_ --baseline >/dev/null
  defs="-DLIFTED_H=\"build/$t.h\" -DBASE_H=\"build/${t}_base.h\""
  clang $WARN -DX64_CHECK_ABI $defs harness.c build/$t.c build/${t}_base.c -o build/$t.test
  ./build/$t.test
  # Same translation under sanitizers: generated C must not rely on undefined behaviour.
  clang $WARN -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -DX64_CHECK_ABI \
    -DLIFTED_H="\"build/$t.h\"" -c build/$t.c -o build/$t.san.o
  clang $WARN -DLIFTED_H="\"build/$t.h\"" -c harness.c -o build/$t.harness.o
  clang -arch arm64 -fsanitize=address,undefined build/$t.harness.o build/$t.san.o -o build/$t.san
  ./build/$t.san
}
TARGETS="fixture_O1 fixture_O2 fixture_Os clang_O1 clang_O2 clang_Os"
pids=()
status=0
for t in $TARGETS; do
  (one $t) >build/$t.log 2>&1 &
  if [ -n "${SERIAL:-}" ]; then wait $! || status=1; else pids+=($!); fi
done
python3 test_linked.py >build/reject.log 2>&1 & pids+=($!)
for p in "${pids[@]}"; do wait $p || status=1; done
for t in $TARGETS reject; do cat build/$t.log; done
[ $status = 0 ] || { echo FAILED; exit 1; }
if [ "${1:-}" = bench ]; then
  for t in fixture_O2 clang_O2; do
    clang $WARN -DLIFTED_H="\"build/$t.h\"" -DBASE_H="\"build/${t}_base.h\"" harness.c build/$t.c build/${t}_base.c -o build/$t.bench
    echo "$t"; ./build/$t.bench bench
  done
fi
