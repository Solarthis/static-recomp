#!/usr/bin/env bash
# All tests: original fixtures only, silent, low priority, at most two compilers at a time.
set -euo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null
export PYTHONDONTWRITEBYTECODE=1
rm -rf build
./build.sh
python3 test_tls_runtime.py whole refuse > build/first.log 2>&1 & first=$!
python3 test_tls_runtime.py programs regress > build/second.log 2>&1 & second=$!
status=0
wait $first || status=1
wait $second || status=1
cat build/first.log build/second.log
[ $status = 0 ] && echo PASSED || { echo FAILED; exit 1; }
