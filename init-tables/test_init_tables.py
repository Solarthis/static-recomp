#!/usr/bin/env python3
"""Tests for static-recomp/init-tables/ (self-contained, auto temp-dir cleanup, no sibling builds).

Usage:
  python3 test_init_tables.py static     # lightweight static + unit tests of the proof domain (no compiler)
  python3 test_init_tables.py build_run  # full Win64 fixture build + strict/dynamic registry-v3 + O2 + ASan/UBSan
"""
from __future__ import annotations

import dataclasses
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
from typing import Dict, List

sys.dont_write_bytecode = True

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import init_tables as it  # noqa: E402

SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
POS_EXPORTS = [
    "it_ptr_loop_nullcheck",
    "it_ptr_loop_nonnull",
    "it_ptr_loop_ne",
    "it_idx_loop_nullcheck",
    "it_idx_loop_nonnull",
    "it_single_entry",
    "it_asm_byte_off_loop",
    "it_asm_mem_nullcheck_call",
    "it_asm_reverse_ptr_loop",
]
BAD_EXPORTS = [
    "bad_writable_table",
    "bad_null_unchecked",
    "bad_unbounded_loop",
    "bad_unknown_target",
    "bad_data_target",
    "bad_asm_mid_func_target",
    "bad_asm_misaligned_stride",
]

passed = failed = 0


def expect(name: str, ok: bool, info: object = "") -> bool:
    global passed, failed
    passed += bool(ok)
    failed += not bool(ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}", flush=True)
    return bool(ok)


def run(*cmd, check: bool = True):
    return subprocess.run(list(map(str, cmd)), check=check, capture_output=True, text=True)


@dataclasses.dataclass
class _FakeSect:
    name: str
    start: int
    end: int
    is_immutable: bool
    is_code: bool


class _FakeImage:
    """Minimal synthetic PEImage stub for pure-Python _validate_table unit tests (no compiler)."""

    def __init__(self, image_base: int, sections: List[_FakeSect], mem: Dict[int, bytes], relocs: List[int]) -> None:
        self.image_base = image_base
        self._sections = sections
        self._mem = mem
        self.base_relocs = sorted(relocs)

    def section_at(self, rva: int):
        for s in self._sections:
            if s.start <= rva < s.end:
                return s
        return None

    def immutable_regions(self, sect):
        return [(sect.start, sect.end)] if sect.is_immutable else []

    def read(self, rva: int, size: int) -> bytes:
        return self._mem[rva][:size]

    def runtime_function(self, rva: int):
        return None


def check_static() -> None:
    """Lightweight static & proof-domain unit tests (zero compiler invocations)."""
    expect("api_version_1_0", it.API_VERSION == "1.0")
    expect("rv3_api_version_1_0", it.v3.API_VERSION == "1.0")
    expect("program_subclasses_rv3", issubclass(it.Program, it.v3.Program))
    expect("analyzer_subclasses_rv3", issubclass(it.Analyzer, it.v3.Analyzer))

    # Reject conditional rules immediately
    try:
        it.Program(b"not-a-pe", rules={0x1000: [0x2000]})
        expect("reject_conditional_rules", False, "unexpectedly accepted rules=")
    except ValueError:
        expect("reject_conditional_rules", True)

    # Pure unit tests of _validate_table on synthetic image
    base = 0x10000000
    secs = [
        _FakeSect(".text",  0x1000, 0x2000, False, True),
        _FakeSect(".rdata", 0x2000, 0x3000, True,  False),
        _FakeSect(".data",  0x3000, 0x4000, False, False),
    ]
    fn1, fn2 = base + 0x1000, base + 0x1040
    known = frozenset({0x1000, 0x1040})
    mem = {
        0x2000: fn1.to_bytes(8, "little"),
        0x2008: (0).to_bytes(8, "little"),
        0x2010: fn2.to_bytes(8, "little"),
        0x2018: (0x12345678).to_bytes(8, "little"),        # unrelocated bogus int
        0x2020: (base + 0x1010).to_bytes(8, "little"),     # mid-function
        0x2028: (base + 0x2000).to_bytes(8, "little"),     # points to data
        0x3000: fn1.to_bytes(8, "little"),                 # writable .data
    }
    relocs = [0x2000, 0x2010, 0x2020, 0x2028, 0x3000]
    img = _FakeImage(base, secs, mem, relocs)

    # Valid immutable table with null slot
    tbl = it._validate_table(img, 0x2000, 0x2018, known)
    expect("valid_tbl_count", len(tbl.entries) == 3)
    expect("valid_tbl_nulls", tbl.null_slots == (0x2008,))
    expect("valid_tbl_targets", tbl.targets == (0x1000, 0x1040))
    expect("valid_tbl_section", tbl.section == ".rdata")

    # Reject writable .data table
    for label, start, end in (
        ("refuse_writable", 0x3000, 0x3008),
        ("refuse_unrelocated", 0x2018, 0x2020),
        ("refuse_mid_func", 0x2020, 0x2028),
        ("refuse_data_target", 0x2028, 0x2030),
        ("refuse_all_null", 0x2008, 0x2010),
        ("refuse_unaligned", 0x2004, 0x200c),
        ("refuse_oob", 0x2ff8, 0x3008),
        ("refuse_empty", 0x2000, 0x2000),
    ):
        try:
            it._validate_table(img, start, end, known)
            expect(label, False, "unexpectedly validated bad table")
        except it.Unproven:
            expect(label, True)

    # Branch refinement unit tests (null check + pointer/index bounds)
    sv_un = it._SlotVal(0x2000, 0x2018, False, "pointer_lt")
    st_un = it._State((("rax", sv_un),), it._Cmp("test_self", "rax", it._Const(0)))
    st_nz = it._refine_branch(st_un, "je", False)
    st_z = it._refine_branch(st_un, "je", True)
    expect("refine_null_false_edge_nonnull", st_nz is not None and st_nz.get("rax").non_null is True)
    expect("refine_null_true_edge_zero", st_z is not None and st_z.get("rax") == it._Const(0))

    p_st = it._State((("rbx", it._Ptr(0x2000, 0, 24)),), it._Cmp("cmp_val", "rbx", it._Ptr(0x2000, 24, 24)))
    p_lt = it._refine_branch(p_st, "jb", True)
    p_ne = it._refine_branch(p_st, "jne", True)
    expect("refine_ptr_lt_exact", p_lt is not None and p_lt.get("rbx") == it._Ptr(0x2000, 0, 16))
    expect("refine_ptr_ne_exact", p_ne is not None and p_ne.get("rbx") == it._Ptr(0x2000, 0, 16))

    # Join preserves non_null ONLY when both paths checked
    j_bad = it._join_val(it._SlotVal(0x2000, 0x2018, True, "pointer_lt"),
                         it._SlotVal(0x2000, 0x2018, False, "pointer_lt"))
    expect("join_nonnull_conservative", j_bad.non_null is False)

    # Verify guarded_mem is path-sensitive inside _State.join and cleared only on base/index writes
    gm_ptr = (it._Ptr(0x2000, 0, 16), frozenset({"rbx"}))
    s_gm = it._State((), None, "pointer_lt", gm_ptr)
    s_no = it._State((), None, "pointer_lt", None)
    expect("state_join_drops_unguarded_mem", s_gm.join(s_no).guarded_mem is None)
    expect("state_keeps_gm_on_unrelated_reg", s_gm.set("rcx", it._TOP).guarded_mem == gm_ptr)
    expect("state_clears_gm_on_base_reg", s_gm.set("rbx", it._TOP).guarded_mem is None)

    for name in ("init_tables.py", "fixture_init.c", "fixture_init_asm.S", "harness_init.c", "run.sh", "README.md"):
        expect(f"exists_{name}", (HERE / name).exists())

    print(f"  static: verified API, no-conditional-rules, _validate_table, branch refinement, join soundness")


def _build_fixture_dll(tmp: pathlib.Path) -> pathlib.Path:
    c_o = tmp / "fixture_init.o"
    s_o = tmp / "fixture_init_asm.o"
    dll = tmp / "fixture_init.dll"
    run("x86_64-w64-mingw32-gcc", "-c", "-O2", "-ffreestanding", "-fno-builtin",
        "-fno-stack-protector", "-ffp-contract=off", HERE / "fixture_init.c", "-o", c_o)
    run("x86_64-w64-mingw32-gcc", "-c", HERE / "fixture_init_asm.S", "-o", s_o)
    run("x86_64-w64-mingw32-gcc", "-shared", "-nostdlib", "-Wl,--export-all-symbols",
        "-Wl,-e,0", c_o, s_o, "-o", dll)
    return dll


def _compile_and_exec(tmp: pathlib.Path, dll: pathlib.Path, tag: str, *, dynamic: bool = False, extra_flags=()) -> None:
    prog = it.Program(dll, dynamic_calls=dynamic)
    plan = prog.plan(POS_EXPORTS)
    if not expect(f"{tag}_plan_complete", plan.complete, {hex(k): list(map(str, v)) for k, v in plan.refused.items()}):
        return
    units_dir = tmp / f"units_{tag}"
    objs = prog.compile_each(plan.units.values(), units_dir)
    exe = tmp / f"app_{tag}"
    m = prog.link(objs, exe, entries=POS_EXPORTS, c_files=[HERE / "harness_init.c"], prefix="", flags=list(extra_flags))
    expect(f"{tag}_manifest_no_cond_rules", m.get("init_tables", {}).get("conditional_rules") is False)
    expect(f"{tag}_manifest_proofs_pos", m.get("init_tables", {}).get("table_calls_proven", 0) == 8,
           m.get("init_tables"))
    if not dynamic:
        expect(f"{tag}_rv3_strict_mode", m.get("registry_v3", {}).get("report", {}).get("strict") is True,
               m.get("registry_v3", {}).get("report"))
    else:
        # Proven init-table calls must NOT be downgraded to dynamic dispatch
        dyn = m.get("registry_v3", {}).get("report", {}).get("dynamic", {})
        expect(f"{tag}_dynamic_not_used_for_init_tables", dyn.get("calls", 0) == 0, dyn)
    p = run(exe, dll, check=False)
    mm = re.search(r"RESULT: (\d+) passed, (\d+) failed", p.stdout)
    expect(f"{tag}_harness_ok", p.returncode == 0 and mm is not None and int(mm.group(2)) == 0,
           p.stdout + p.stderr)
    if mm:
        print(f"  {tag}: {mm.group(1)} passed, {mm.group(2)} failed, "
              f"{m['init_tables']['table_calls_proven']} init-table call(s) proven")


def check_build_run() -> None:
    """Full compile & execution suite in an auto-cleaned temp directory (zero dependency on sibling builds)."""
    with tempfile.TemporaryDirectory(prefix="init_tables_test_") as td:
        tmp = pathlib.Path(td)
        dll = _build_fixture_dll(tmp)
        _compile_and_exec(tmp, dll, "strict_o2", dynamic=False, extra_flags=[])
        _compile_and_exec(tmp, dll, "strict_san", dynamic=False, extra_flags=SAN)
        _compile_and_exec(tmp, dll, "with_dynamic_o2", dynamic=True, extra_flags=[])

        # Every negative fixture MUST be refused by strict init_tables.Program
        for bad in BAD_EXPORTS:
            bprog = it.Program(dll)
            bplan = bprog.plan([bad])
            expect(f"refuse_{bad}", not bplan.complete, f"unexpectedly proved {bad}")
        print(f"  refusals: verified {len(BAD_EXPORTS)} negative fixtures refused")
    print("  cleanup: temp dir removed automatically")


def main() -> int:
    def _on_signal(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    if len(sys.argv) != 2 or sys.argv[1] not in ("static", "build_run"):
        print(f"usage: {sys.argv[0]} {{static|build_run}}", file=sys.stderr)
        return 2
    if sys.argv[1] == "static":
        check_static()
    else:
        check_build_run()
    print(f"[{sys.argv[1]}] {passed} passed, {failed} failed")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
