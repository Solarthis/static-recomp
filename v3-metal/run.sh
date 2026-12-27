#!/usr/bin/env bash
# Builds the original frame-runtime Win64 fixtures from sibling SOURCES in a unique
# temporary directory, runs sequential nice-15 single-compiler registry-v3 translation
# and offscreen Metal verification, and removes all temporary files on exit.
# The Win64 .exe files are never executed and never marked executable.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
FR_SRC="$ROOT/frame-runtime"
CT_SRC="$ROOT/call-targets"

# Static-check mode needs no temp dir, compilation, or Metal execution.
if [ "${1:-}" = "--static-check" ]; then
    export PYTHONDONTWRITEBYTECODE=1
    exec python3 "$HERE/v3_metal.py" --static-check
fi

renice -n 15 -p $$ >/dev/null 2>&1 || true
export PYTHONDONTWRITEBYTECODE=1
export V3_METAL_BUILD
V3_METAL_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/v3-metal.XXXXXX")" || exit 1

child=
cleanup() {
    trap - EXIT INT TERM HUP
    if [ -n "$child" ]; then
        kill -TERM -- "-$child" 2>/dev/null || true
        wait "$child" 2>/dev/null || true
    fi
    rm -rf "${V3_METAL_BUILD:?}"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM HUP

F="-std=c++17 -ffreestanding -fno-builtin -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-stack-protector -ffp-contract=off"
G="-nostdlib -s -Wl,-e,start,--dynamicbase,--no-insert-timestamp"
LIB="$(dirname "$(x86_64-w64-mingw32-gcc -print-file-name=libucrt.a)")"

build_gcc() {
    local out="$1"; shift
    # shellcheck disable=SC2086
    x86_64-w64-mingw32-g++ $F $G -I"$FR_SRC" "$FR_SRC/fixture.cpp" "$@" -lucrt -o "$V3_METAL_BUILD/$out.exe"
    chmod -x "$V3_METAL_BUILD/$out.exe"
}

# Strictly sequential Win64 fixture builds (one compiler at a time, sources only).
build_gcc gcc_O2 -O2 -march=haswell -mno-avx2
build_gcc vector -O2 -mavx2

# Microsoft object model with linker Control Flow Guard table (/guard:cf).
T="-target x86_64-pc-windows-msvc"
clang $T -c "$CT_SRC/loadcfg.s" -o "$V3_METAL_BUILD/loadcfg.obj"
printf 'int _fltused = 1;\n' | clang $T -x c -c - -o "$V3_METAL_BUILD/fltused.obj"
# shellcheck disable=SC2086
clang++ $T $F -O2 -fasynchronous-unwind-tables -Xclang -cfguard-no-checks \
    -I"$FR_SRC" -c "$FR_SRC/fixture.cpp" -o "$V3_METAL_BUILD/clang_O2.obj"
lld-link /nologo /timestamp:0 /entry:start /subsystem:console /nodefaultlib /dynamicbase /noimplib \
    /guard:cf,nolongjmp,noehcont \
    "/out:$V3_METAL_BUILD/clang_O2.exe" \
    "$V3_METAL_BUILD/clang_O2.obj" \
    "$V3_METAL_BUILD/loadcfg.obj" \
    "$V3_METAL_BUILD/fltused.obj" \
    "$LIB/libucrt.a"
chmod -x "$V3_METAL_BUILD/clang_O2.exe"

# Run translation + offscreen Metal verification in its own process group so cleanup catches child compilers.
set -m
python3 "$HERE/v3_metal.py" "$@" &
child=$!
set +e
wait "$child"
status=$?
child=
if [ "$status" -eq 0 ]; then
    echo "PASSED"
else
    echo "FAILED (exit $status)"
fi
exit "$status"
