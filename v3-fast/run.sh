#!/bin/bash
# Builds the original test programs from source in a temporary folder, runs the tests one after another at nice 15 and removes everything.
# ./run.sh --static   lightweight: generated text and syntax only, no program is built or run
# ./run.sh            everything
# ./run.sh PART…      some of: static probe weak timing metal
# The Win64 .exe files are only read. No window, no sound.
set -u
cd "$(dirname "$0")" || exit 1
renice 15 $$ >/dev/null 2>&1
export PYTHONDONTWRITEBYTECODE=1 V3_FAST_BUILD
V3_FAST_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/v3-fast.XXXXXX")" || exit 1
child=
cleanup() {
    trap - EXIT INT TERM HUP
    if [ -n "$child" ]; then kill -TERM -- "-$child" 2>/dev/null; wait "$child" 2>/dev/null; fi
    rm -rf "${V3_FAST_BUILD:?}"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM HUP

build() {                                               # the same flags as ../fast-runtime and ../v3-metal, one compiler at a time
    set -e
    local out="$V3_FAST_BUILD" lib
    local c="-fno-builtin -fno-stack-protector -ffp-contract=off" g="-nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp"
    local x="-std=c++17 -ffreestanding $c -fno-exceptions -fno-rtti -fno-threadsafe-statics" t="-target x86_64-pc-windows-msvc"
    if [[ " $* " == *" probe "* || " $* " == *" weak "* ]]; then
        x86_64-w64-mingw32-gcc $c $g probe_tls.c -O1 -mavx2 -lucrt -o "$out/probe.exe"
    fi
    if [[ " $* " == *" timing "* || " $* " == *" metal "* ]]; then
        lib="$(dirname "$(x86_64-w64-mingw32-gcc -print-file-name=libucrt.a)")"
        x86_64-w64-mingw32-g++ $x $g ../frame-runtime/fixture.cpp -O2 -march=haswell -mno-avx2 -lucrt -o "$out/gcc_O2.exe"
        x86_64-w64-mingw32-g++ $x $g ../frame-runtime/fixture.cpp -O2 -mavx2 -lucrt -o "$out/vector.exe"
        clang $t -c ../call-targets/loadcfg.s -o "$out/loadcfg.obj"
        echo 'int _fltused = 1;' | clang $t -x c -c - -o "$out/fltused.obj"
        clang++ $t $x -O2 -fasynchronous-unwind-tables -Xclang -cfguard-no-checks -c ../frame-runtime/fixture.cpp -o "$out/clang_O2.obj"
        lld-link /nologo /timestamp:0 /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib /guard:cf,nolongjmp,noehcont \
            "/out:$out/clang_O2.exe" "$out/clang_O2.obj" "$out/loadcfg.obj" "$out/fltused.obj" "$lib/libucrt.a"
    fi
    find "$out" -name "*.exe" -exec chmod -x {} +
}

if [ "${1:-}" = "--static" ]; then set -- static; fi
if [ $# -eq 0 ]; then set -- static probe weak timing metal; fi
set -m                                                  # its own process group, so that cleanup reaches the compilers too
( build "$@"; exec python3 test_v3_fast.py "$@" ) &
child=$!
wait "$child"
status=$?
exit "$status"
