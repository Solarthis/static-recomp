#!/usr/bin/env bash
# Tests for dispatch.py, at most two jobs at once, at low priority. ./run.sh [all|native|analysis]
# A native binary only accepts the exact .exe it was translated from (SHA-256). So the .exe files are linked without timestamps,
# replaced only when their content changes, and analysis links its own copies in build/analysis instead of touching build/.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/analysis
export PYTHONDONTWRITEBYTECODE=1
part=${1:-all}; fail=0
case $part in all|native|analysis) ;; *) echo "usage: $0 [all|native|analysis]"; exit 2 ;; esac
renice -n 15 -p $$ >/dev/null
F="-std=c++17 -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector -fno-math-errno -ffp-contract=off -fno-threadsafe-statics"
T="-target x86_64-pc-windows-gnu"
clang -target x86_64-pc-windows-msvc -c ../call-targets/loadcfg.s -o build/loadcfg.obj
keep() { if cmp -s "$D/$1.new" "$D/$1.exe"; then rm "$D/$1.new"; else mv -f "$D/$1.new" "$D/$1.exe"; fi; }
gcc_exe() { x86_64-w64-mingw32-g++ $F $2 -fno-reorder-blocks-and-partition -fno-ipa-ra ${3:-fixture.cpp} -nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp -o "$D/$1.new"; keep "$1"; }
clang_exe() {       # Itanium C++ names as on arm64; the linker's function table records leaf functions without .pdata
  clang++ $T -fasynchronous-unwind-tables $F $2 -Xclang -cfguard-no-checks -c fixture.cpp -o "$D/$1.obj"
  lld-link /nologo /timestamp:0 /lldmingw /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib "/out:$D/$1.new" "$D/$1.obj" build/loadcfg.obj /guard:cf,nolongjmp,noehcont
  keep "$1"
}
S="-fno-optimize-sibling-calls"
images() {           # directory
  D=$1
  gcc_exe gcc_O1 "-O1 -march=haswell $S"; gcc_exe gcc_O2 "-O2 -march=haswell $S"
  gcc_exe gcc_sse "-O2 $S";               gcc_exe gcc_tail "-O2 -march=haswell"
  clang_exe clang_O1 "-O1 -march=haswell $S"; clang_exe clang_O2 "-O2 -march=haswell $S"; clang_exe clang_tail "-O2"
}
clang++ $F -O2 -Wall -Wextra -c fixture.cpp -o build/native.o
clang++ $F -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -c fixture.cpp -o build/native_san.o

both() {            # two independent jobs
  python3 $1 >build/a.log 2>&1 & a=$!
  python3 $2 >build/b.log 2>&1 & b=$!
  wait $a || fail=1
  wait $b || fail=1
  cat build/a.log build/b.log
}
if [ $part != analysis ]; then
  images build
  both "test_dispatch.py native gcc_O1 gcc_O2 gcc_sse gcc_tail" "test_dispatch.py native clang_O1 clang_O2 clang_tail"; fi
if [ $part != native ]; then images build/analysis; python3 test_dispatch.py analysis || fail=1; fi
# whatever ran above, every native binary must still match its .exe and run
if [ $part = all ]; then python3 test_dispatch.py pairs same || fail=1
elif [ -e build/gcc_O1 ]; then python3 test_dispatch.py pairs || fail=1
else echo "  no native binaries to check yet: ./run.sh native"; fi
[ $fail = 0 ] && echo "PASSED: $part" || { echo "FAILED: $part"; exit 1; }
