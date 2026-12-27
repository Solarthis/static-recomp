#!/usr/bin/env bash
# Self-cleaning sequential runner: nice -n 15, single worker, owned TemporaryDirectory cleanup only
# (zero wildcard rm -rf), zero dependency on sibling builds.
set -euo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null 2>&1 || true
export PYTHONDONTWRITEBYTECODE=1

child_pid=""
cleanup() {
    if [[ -n "$child_pid" ]]; then
        kill -TERM "$child_pid" 2>/dev/null || true
        wait "$child_pid" 2>/dev/null || true
    fi
}
trap cleanup INT TERM

run_part() {
    nice -n 15 python3 test_init_tables.py "$1" &
    child_pid=$!
    wait "$child_pid"
    child_pid=""
}

run_part static
run_part build_run
