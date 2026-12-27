#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
nice -n 15 python3 -B test_closed_calls.py
