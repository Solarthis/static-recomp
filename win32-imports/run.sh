#!/usr/bin/env bash
# All tests: original fixtures only, silent, low priority. Two jobs at a time, each with one compiler or test program. The .exe
# files are never run as such.
set -euo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null
export PYTHONDONTWRITEBYTECODE=1
rm -rf build && mkdir -p build
python3 -c 'import testlib; testlib.float_cases()'
part() { python3 test_win32_imports.py "$@" > "build/$1.log" 2>&1; }
part programs & first=$!
{ s=0; for p in refuse regress backends broken; do part $p || s=1; done; exit $s; } & second=$!
status=0
wait $first || status=1
wait $second || status=1
cat build/{programs,refuse,regress,backends,broken}.log
[ $status = 0 ] && echo PASSED || { echo FAILED; exit 1; }
