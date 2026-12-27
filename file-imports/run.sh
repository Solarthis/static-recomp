#!/usr/bin/env bash
# Self-contained runner: sequential, nice -n 15, single worker, automatic temp-dir cleanup,
# zero dependency on sibling builds.
set -euo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null 2>&1 || true
export PYTHONDONTWRITEBYTECODE=1
nice -n 15 python3 test_file_imports.py static
nice -n 15 python3 test_file_imports.py build_run
