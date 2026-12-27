#!/usr/bin/env bash
# Everything, at low priority, never more than two jobs at once. No Win64 program is executed.
set -uo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
renice -n 15 -p $$ >/dev/null
./build.sh || exit 1
python3 -B test_leaf_entries.py objectcalls clang_O1 > build/second.log 2>&1 & a=$!
python3 -B test_leaf_entries.py edges order patched chain broken addressvalues unaligned clang_O2 gcc_O2; one=$?
wait $a; two=$?
cat build/second.log
[ $one = 0 ] && [ $two = 0 ] && echo "ALL PASSED" || { echo "FAILED"; exit 1; }
