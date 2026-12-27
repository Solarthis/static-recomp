#!/usr/bin/env bash
# All tests: original fixtures only, silent, low priority. At most two parts that compile run at a time, each with one
# compiler or test program; the parts in PURE only need Python and run next to them.
set -uo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null
export PYTHONDONTWRITEBYTECODE=1
BUILDS=(regress_o2 regress_san programs wide regress_low clang gcc regress_c asm_san asm refusals)          # long ones first
PURE=(broken rules regress_same)
rm -rf build && mkdir -p build
part() { local s=$SECONDS; python3 test_frame_stack.py "$1" > "build/$1.log" 2>&1; echo "  $((SECONDS - s)) s" >> "build/$1.log"; }
part fixtures
export -f part
printf '%s\n' "${PURE[@]}" | xargs -P 1 -I{} bash -c 'part {}' &
printf '%s\n' "${BUILDS[@]}" | xargs -P 2 -I{} bash -c 'part {}'
wait
ALL=(fixtures "${BUILDS[@]}" "${PURE[@]}")
for p in "${ALL[@]}"; do cat "build/$p.log"; done
python3 - "${ALL[@]}" <<'P'
import json, pathlib, sys
r = [json.loads(p.read_text()) if (p := pathlib.Path("build", n + ".json")).exists() else [0, 1] for n in sys.argv[1:]]
ok, bad = (sum(x) for x in zip(*r))
print(f"SUMMARY: {ok} passed, {bad} failed, {len(r)} parts")
raise SystemExit(bad != 0)
P
