#!/usr/bin/env bash
# Build the original Win64 fixtures into build/.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
win() { nice -n 15 clang -target x86_64-pc-windows-msvc -mavx2 -mbmi2 -mbmi "$@"; }
dll() { nice -n 15 lld-link /nologo /dll /noentry /nodefaultlib /dynamicbase /timestamp:0 /base:0x180000000 "/out:build/$1.dll" "${@:2}"; }

python3 -B gen_regs.py build
win -c -DZERO_FILL=64 tls_dir.S -o build/dir_empty.obj
win -c '-DCALLBACKS=cb_first, cb_second' tls_dir.S -o build/dir_two.obj
win -c ops.S -o build/ops.obj
win -c build/regs.S -o build/regs.obj
win -O2 -fno-stack-protector -c fixture_tls.c -o build/fixture_tls.obj
dll tls build/fixture_tls.obj build/ops.obj build/regs.obj build/dir_empty.obj
for o in O1 O2; do
    win "-$o" -fno-stack-protector -c fixture_callbacks.c -o "build/callbacks_$o.obj"
    dll "callbacks_$o" "build/callbacks_$o.obj" build/dir_two.obj
done
win -O2 -fno-builtin -fno-stack-protector -c fixture_heap.c -o build/fixture_heap.obj
dll heap build/fixture_heap.obj build/dir_two.obj "$(dirname "$(x86_64-w64-mingw32-gcc -print-file-name=libucrt.a)")/libucrt.a"
win -c bad_ops.S -o build/bad_ops.obj
dll bad_ops build/bad_ops.obj build/dir_empty.obj
dll no_dir build/regs.obj                       # TEB loads in an image without a TLS directory
for c in 0 1 2 3 4 5 6 7 8 9 10 11 12 20 21 22 23 24; do
    win -c "-DCASE=$c" bad_callbacks.S -o "build/case_$c.obj"
    dll "case_$c" "build/case_$c.obj"
done
