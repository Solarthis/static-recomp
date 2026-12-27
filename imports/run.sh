#!/usr/bin/env bash
# Tests for imports.py: one process, at most two compiler jobs, low priority. The .exe files are never run.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
export PYTHONDONTWRITEBYTECODE=1
renice -n 15 -p $$ >/dev/null
keep() { if cmp -s "$1.new" "$1"; then rm "$1.new"; else mv -f "$1.new" "$1"; fi; }      # no timestamps, replaced only if changed
F="-ffreestanding -fno-builtin -fno-stack-protector -ffp-contract=off"        # no-builtin: the library calls stay calls
G="-nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp"
LIB="$(dirname "$(x86_64-w64-mingw32-gcc -print-file-name=libucrt.a)")"
gcc() { local o=$1; shift; x86_64-w64-mingw32-gcc $F $G fixture.c "$@" -lucrt -o build/$o.exe.new; keep build/$o.exe; }
gcc gcc_O1 -O1; gcc gcc_O2 -O2 -march=haswell; gcc direct -O1 -DDIRECT
clang -target x86_64-pc-windows-gnu $F -O2 -fasynchronous-unwind-tables -c fixture.c -o build/clang_O2.obj
lld-link /nologo /lldmingw /timestamp:0 /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib \
  /out:build/clang_O2.exe.new build/clang_O2.obj "$LIB/libucrt.a"; keep build/clang_O2.exe
clang -O2 -Wall -Wextra -fno-builtin -ffp-contract=off -c fixture.c -o build/native.o
LIB="$LIB" python3 test_imports.py && echo PASSED || { echo FAILED; exit 1; }
