#!/usr/bin/env bash
# All tests: original fixtures only, silent, nice 15, single worker (sequential).
set -uo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null 2>&1 || true
export PYTHONDONTWRITEBYTECODE=1
PARTS=(fixtures crypto_o2 crypto_san refusals flags programs regress_fs)
rm -rf build && mkdir -p build
for p in "${PARTS[@]}"; do
    s=$SECONDS
    nice -n 15 python3 test_crypto_isa.py "$p" > "build/$p.log" 2>&1
    echo "  $((SECONDS - s)) s" >> "build/$p.log"
done
for p in "${PARTS[@]}"; do cat "build/$p.log"; done
python3 - "${PARTS[@]}" <<'P'
import json, pathlib, sys
r = [json.loads(p.read_text()) if (p := pathlib.Path("build", n + ".json")).exists() else [0, 1] for n in sys.argv[1:]]
ok, bad = (sum(x) for x in zip(*r))
print(f"SUMMARY: {ok} passed, {bad} failed, {len(r)} parts")
raise SystemExit(bad != 0)
P
