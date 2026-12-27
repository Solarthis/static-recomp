#!/bin/bash
# Builds the original fixtures from source in a temporary folder, runs all tests one after another at nice 15, and removes everything.
# ./run.sh            all parts
# ./run.sh PART…      some parts: see ORDER in test_eh_model.py
set -u
cd "$(dirname "$0")" || exit 1
renice 15 $$ >/dev/null 2>&1
export PYTHONDONTWRITEBYTECODE=1 EH_BUILD
EH_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/eh-model.XXXXXX")" || exit 1
child=
cleanup() {
    trap - EXIT INT TERM HUP
    if [ -n "$child" ]; then kill -TERM -- "-$child" 2>/dev/null; wait "$child" 2>/dev/null; fi
    rm -rf "${EH_BUILD:?}"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM HUP
set -m                                                  # the tests get their own process group, so that cleanup reaches the compilers too
python3 test_eh_model.py "$@" &
child=$!
wait "$child"
status=$?
exit "$status"
