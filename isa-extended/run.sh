#!/usr/bin/env bash
# All tests: original fixtures only, silent, low priority. Two jobs at a time, each with one compiler or test program.
set -uo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null
export PYTHONDONTWRITEBYTECODE=1
PARTS=(fixtures sanitized flags programs whole broken native rules regress threads refusals)          # long ones first
rm -rf build && mkdir -p build
part() { python3 test_isa_extended.py "$1" > "build/$1.log" 2>&1; }
part fixtures
export -f part
printf '%s\n' "${PARTS[@]:1}" | xargs -P 2 -I{} bash -c 'part {}'
for p in "${PARTS[@]}"; do cat "build/$p.log"; done
python3 - "${PARTS[@]}" <<'P'
import json, pathlib, sys
r = [json.loads(p.read_text()) if (p := pathlib.Path("build", n + ".json")).exists() else [0, 1] for n in sys.argv[1:]]
ok, bad = (sum(x) for x in zip(*r))
print(f"SUMMARY: {ok} passed, {bad} failed, {len(r)} parts")
raise SystemExit(bad != 0)
P
