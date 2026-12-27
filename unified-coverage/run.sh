#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null 2>&1 || true
export PYTHONDONTWRITEBYTECODE=1
python3 -B test_unified_strict.py
