#!/bin/bash
# Builds the original fixtures from source in a temporary folder, runs all tests one after another at nice 15, and removes everything.
# ./run.sh            all parts
# ./run.sh PART…      some parts (fixtures first): see ORDER in test_registry_v3.py
set -u
cd "$(dirname "$0")" || exit 1
renice 15 $$ >/dev/null 2>&1
export PYTHONDONTWRITEBYTECODE=1 RV3_BUILD
RV3_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/registry-v3.XXXXXX")" || exit 1
child=
cleanup() {
    trap - EXIT INT TERM HUP
    if [ -n "$child" ]; then kill -TERM -- "-$child" 2>/dev/null; wait "$child" 2>/dev/null; fi
    rm -rf "${RV3_BUILD:?}"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM HUP
set -m                                                  # the tests get their own process group, so that cleanup reaches the compilers too
python3 test_registry_v3.py "$@" &
child=$!
wait "$child"
status=$?
exit "$status"
