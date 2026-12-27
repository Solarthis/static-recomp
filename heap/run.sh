#!/usr/bin/env bash
# Tests for heap.py: at most two jobs, low priority, silent. The .exe files are never run.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
renice -n 15 -p $$ >/dev/null
keep() { if cmp -s "$1.new" "$1"; then rm "$1.new"; else mv -f "$1.new" "$1"; fi; }      # no timestamps, replaced only if changed
F="-fno-builtin -fno-stack-protector -ffp-contract=off"        # no-builtin: the library calls stay calls
G="-nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp"
LIB="$(dirname "$(x86_64-w64-mingw32-gcc -print-file-name=libucrt.a)")"
gcc() { local o=$1; shift; x86_64-w64-mingw32-gcc $F $G fixture.c "$@" -lucrt -o build/$o.exe.new; keep build/$o.exe; }
gcc gcc_O1 -O1; gcc gcc_O3 -O3 -march=haswell; gcc extra -O2 -mavx2 -DEXTRA
clang -target x86_64-pc-windows-gnu -isystem "$LIB/../include" $F -O2 -fasynchronous-unwind-tables -c fixture.c -o build/clang_O2.obj
lld-link /nologo /lldmingw /timestamp:0 /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib \
  /out:build/clang_O2.exe.new build/clang_O2.obj "$LIB/libucrt.a"; keep build/clang_O2.exe
clang -O2 -Wall -Wextra -fno-builtin -ffp-contract=off -DEXTRA -c fixture.c -o build/native.o
python3 test_heap.py && echo PASSED || { echo FAILED; exit 1; }
