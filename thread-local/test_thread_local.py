#!/usr/bin/env python3
"""Verification, negative refusal, trap, synthetic-corruption, modules separate-compilation,
and regression tests for static-recomp/thread-local/.
"""

from __future__ import annotations

import json
import pathlib
import re
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import thread_local as tl  # noqa: E402

BUILD = HERE / "build"
DLL = BUILD / "fixture_tls.dll"
BAD_CB_DLL = BUILD / "bad_tls_callbacks.dll"
BAD_SEG_DLL = BUILD / "bad_tls_ops.dll"
HARNESS = BUILD / "harness"
VECTOR_EXTRA_DLL = HERE.parent / "vector-extra" / "build" / "fixture_vector_extra.dll"
ATOMICS_DLL = HERE.parent / "atomics" / "build" / "fixture_atomics.dll"
MODULES_DIR = HERE.parent / "modules"

passed = 0
failed = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f": {detail}" if detail else ""))


print("=== 1. TLS metadata, API & isolation from unmodified vector-extra/ ===")
manifest = json.loads((BUILD / "lifted_tls.json").read_text())
tls_meta = manifest.get("tls_directory")
check("manifest_records_translator", manifest.get("translator") == "thread_local")
check("manifest_records_tls_dir", isinstance(tls_meta, dict) and tls_meta.get("zero_fill") == 64, str(tls_meta))
check("manifest_records_nonzero_raw_idx_masked", tls_meta.get("index_raw_nonzero") is True, str(tls_meta))
check("manifest_no_host_pointers_model", manifest.get("tls_memory_model") == "per_instance_guest_va_template_no_host_pointers")
check("api_version_1_0", tl.API_VERSION == "1.0")
check("vector_extra_api_preserved", tl.NEW_MNEMONICS == tl.ve.NEW_MNEMONICS and tl.ATOMIC_MNEMONICS == tl.ve.ATOMIC_MNEMONICS)
tls_total = int(tls_meta["total_size"])

# Verify unmodified vector-extra/ refuses fixture_tls.dll (default refusal preserved!)
r_ve = subprocess.run(
    [sys.executable, str(HERE.parent / "vector-extra" / "vector_extra.py"), str(DLL), "--check"],
    capture_output=True, text=True,
)
check("vector_extra_still_rejects_tls_dll", r_ve.returncode != 0)

# Verify generated C never embeds host pointer casts or raw host TLS pointers
c_src = (BUILD / "lifted_tls.c").read_text()
check("no_pthread_host_tls_used_in_guest", "_Thread_local" not in c_src and "pthread_getspecific" not in c_src)
check("uses_synthetic_tls_array_base", "X64_TLS_ARRAY_BASE" in c_src)

print("=== 2. Runtime traps (TLS bounds, RO pointer array, nonzero slot) ===")
for mode, name in [
    (1, "trap_tls_read_past_end"),
    (2, "trap_tls_write_straddle_end"),
    (3, "trap_tls_array_write_ro"),
    (4, "trap_tls_nonzero_slot1"),
    (5, "trap_tls_read_negative_offset"),
]:
    r = subprocess.run([str(HARNESS), str(DLL), str(mode), str(tls_total)], capture_output=True, text=True)
    check(name, r.returncode != 0, f"rc={r.returncode} stderr={r.stderr.strip()}")

print("=== 3. Negative Win64 DLL refusals ===")
# 3a. Nonempty TLS callback list (MUST refuse even on exports without gs:[0x58]!)
cb_issues = tl.check(BAD_CB_DLL)
check("reject_nonempty_tls_callbacks", any(i.code == "tls_callbacks" for i in cb_issues), str(cb_issues))
r_cb = subprocess.run([sys.executable, str(HERE / "thread_local.py"), str(BAD_CB_DLL), "--check"], capture_output=True, text=True)
check("cli_refuses_nonempty_tls_callbacks", r_cb.returncode != 0 and "callback" in r_cb.stdout)

# 3b. Invalid segment / gs:[...] forms (no DIR_TLS, plus wrong disp/indexed/write/32b/fs/rsp)
bad_seg_img = tl.PEImage(BAD_SEG_DLL.read_bytes())
for exp in sorted(bad_seg_img.exports):
    issues = tl.check(BAD_SEG_DLL, exports=[exp])
    check(f"reject_{exp}", bool(issues), "unexpectedly accepted")

# 3c. Synthetic corrupted / oversized DIR_TLS validation checks
raw_base = bytearray(DLL.read_bytes())
pe_off = struct.unpack_from("<I", raw_base, 0x3C)[0]
dd_tls_rva, dd_tls_sz = struct.unpack_from("<II", raw_base, pe_off + 24 + 112 + 9 * 8)
base_img = tl.PEImage(bytes(raw_base))
dir_off = tl._file_slice_for_rva(base_img, dd_tls_rva, 40)

def check_corrupt(name: str, mutate_fn) -> None:
    b = bytearray(raw_base)
    mutate_fn(b)
    try:
        tl.parse_tls_directory(tl.PEImage(bytes(b)))
        check(name, False, "unexpectedly accepted")
    except tl.TLSValidationError:
        check(name, True)

check_corrupt("reject_truncated_dir_tls", lambda b: struct.pack_into("<I", b, pe_off + 24 + 112 + 9 * 8 + 4, 24))
check_corrupt("reject_oversized_zfill", lambda b: struct.pack_into("<I", b, dir_off + 32, 32 * 1024 * 1024))
check_corrupt("reject_bad_start_end_order", lambda b: struct.pack_into("<QQ", b, dir_off, 0x180005080, 0x180005000))
check_corrupt("reject_unaligned_index_va", lambda b: struct.pack_into("<Q", b, dir_off + 16, 0x180003001))
check_corrupt("reject_ro_index_va", lambda b: struct.pack_into("<Q", b, dir_off + 16, 0x180002000))
check_corrupt("reject_bad_alignment_chars", lambda b: struct.pack_into("<I", b, dir_off + 36, 0x00E00000))

print("=== 4. Separate compilation via modules/ (one object per function) ===")
sys.path.insert(0, str(MODULES_DIR))
import modules as md  # noqa: E402

prog = md.Program(DLL, backend=HERE / "thread_local.py")
entries = sorted(prog.image.exports)
plan = prog.plan(entries)
check("modules_plan_complete", plan.complete and len(plan.units) == len(entries), str(plan.refused))
objs = prog.compile_each(plan.units.values(), BUILD / "modules.units", jobs=2)
check("modules_compiled_all_objects", len(objs) == len(plan.units), str(len(objs)))
h_txt, n = re.subn(r'#include "[^"]*lifted[^"]*"', "#include TRANSLATED_H", (HERE / "harness.c").read_text())
(BUILD / "modules_harness.c").write_text(h_txt)
prog.link(objs, BUILD / "modules_tls_app", entries=entries, prefix="tl_",
          c_files=[BUILD / "modules_harness.c"], flags=["-pthread"])
r_m = subprocess.run([str(BUILD / "modules_tls_app"), str(DLL), "0", str(tls_total)], capture_output=True, text=True)
check("modules_tls_app_passes_all_incl_pthread", r_m.returncode == 0 and " 0 failed" in r_m.stdout, r_m.stdout + r_m.stderr)
for mode in (1, 2, 3, 4, 5):
    tr = subprocess.run([str(BUILD / "modules_tls_app"), str(DLL), str(mode), str(tls_total)], capture_output=True, text=True)
    check(f"modules_tls_app_trap_mode_{mode}", tr.returncode != 0, f"rc={tr.returncode}")

print("=== 5. Regressions on frozen vector-extra/ and atomics/ fixtures (read-only) ===")
if VECTOR_EXTRA_DLL.exists():
    res_ve = tl.translate(VECTOR_EXTRA_DLL)
    check("regression_vector_extra_translates", res_ve.manifest["vector_extra_instructions"] == 39)
if ATOMICS_DLL.exists():
    res_at = tl.translate(ATOMICS_DLL)
    check("regression_atomics_translates", res_at.manifest["atomic_instructions"] == 38)

print(f"\nthread-local verification tests: {passed} passed, {failed} failed")
raise SystemExit(0 if failed == 0 else 1)
