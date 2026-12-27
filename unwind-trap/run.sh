#!/usr/bin/env bash
# All tests: original fixtures only, silent, low priority. At most two parts run at a time, each with one compiler or test
# program. The fs_ parts are the tests of frame-stack on this layer; everything is written to build/.
set -uo pipefail
cd "$(dirname "$0")"
renice -n 15 -p $$ >/dev/null
export PYTHONDONTWRITEBYTECODE=1
FIRST=(fixtures fs_fixtures)
PARTS=(fs_regress_san fs_regress_o2 programs fs_programs fs_wide fs_regress_c fs_clang fs_gcc fs_regress_low c cpp chain asm asm_san fs_asm fs_asm_san
       refused_programs broken defaults corrupt refusals fs_refusals fs_regress_same fs_same)                    # long ones first
rm -rf build && mkdir -p build
part() { local s=$SECONDS; python3 test_unwind_trap.py "$1" > "build/$1.log" 2>&1; echo "  $((SECONDS - s)) s" >> "build/$1.log"; }
export -f part
for p in "${FIRST[@]}"; do part "$p"; done
printf '%s\n' "${PARTS[@]}" | xargs -P 2 -I{} bash -c 'part {}'
ALL=("${FIRST[@]}" "${PARTS[@]}")
for p in "${ALL[@]}"; do cat "build/$p.log"; done
python3 - "${ALL[@]}" <<'P'
import json, pathlib, sys
r = [json.loads(p.read_text()) if (p := pathlib.Path("build", n + ".json")).exists() else [0, 1] for n in sys.argv[1:]]
own = [sum(x) for x in zip(*(v for v, n in zip(r, sys.argv[1:]) if not n.startswith("fs_")))]
ok, bad = (sum(x) for x in zip(*r))
print(f"own parts: {own[0]} passed, {own[1]} failed")
print(f"SUMMARY: {ok} passed, {bad} failed, {len(r)} parts")
raise SystemExit(bad != 0)
P
