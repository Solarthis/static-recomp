#!/usr/bin/env python3
"""Tests of crypto_isa.py. Run via ./run.sh or: python3 test_crypto_isa.py PART (after `fixtures`)."""
import sys
sys.dont_write_bytecode = True

import importlib.util  # noqa: E402
import json  # noqa: E402
import pathlib  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
B = HERE / "build"
sys.path.insert(0, str(HERE))
import crypto_isa as ci  # noqa: E402

BACKEND = HERE / "crypto_isa.py"
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
ASM_DLL = B / "fixture_crypto.dll"
C_DLL = B / "fixture_crypto_c.dll"
PROG_DLL = B / "fixture_prog.dll"

POS_ASM = [
    "cr_aes128_enc_sse",
    "cr_aes128_dec_sse",
    "cr_aes256_enc_sse",
    "cr_aes256_dec_sse",
    "cr_aes128_enc_mem_sse",
    "cr_aes128_dec_mem_sse",
    "cr_vaes128_enc_dec_round",
    "cr_vaeskeygen_128",
    "cr_aes128_enc2_vaes256",
    "cr_aes128_dec2_vaes256",
    "cr_vaes_unaligned",
    "cr_pclmul_all_sse",
    "cr_vpclmul128_all",
    "cr_vpclmul256_all",
    "cr_sse_vs_vex_upper",
    "cr_flags_preserved",
    "cr_sse_aligned_trap",
    "cr_pclmul_aligned_trap",
    "cr_cache_hints",
    "cr_rip_rel_aligned",
]
POS_C = ["cc_aes128_enc_dec", "cc_clmul_karatsuba"]
BAD_ASM = re.findall(r"^EXPORT (bad_\w+)", (HERE / "fixture_crypto.S").read_text(), re.M)

passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed += bool(ok)
    failed += not bool(ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}", flush=True)
    return bool(ok)


def run(*cmd, check=True):
    return subprocess.run(list(map(str, cmd)), check=check, capture_output=True, text=True)


def merge_pe_exports():
    """Compile fixture_crypto.S and fixture_crypto_c.c into one DLL (ASM_DLL) and PROG_DLL."""
    B.mkdir(parents=True, exist_ok=True)
    asm_o = B / "fixture_crypto.o"
    c_o = B / "fixture_crypto_c.o"
    run("x86_64-w64-mingw32-gcc", "-c", HERE / "fixture_crypto.S", "-o", asm_o)
    run("x86_64-w64-mingw32-gcc", "-c", "-O2", "-maes", "-mpclmul", "-mavx2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off",
        HERE / "fixture_crypto_c.c", "-o", c_o)
    run("x86_64-w64-mingw32-gcc", "-shared", "-nostdlib", "-Wl,--export-all-symbols",
        "-Wl,-e,0", asm_o, c_o, "-o", ASM_DLL)
    run("x86_64-w64-mingw32-gcc", "-shared", "-nostdlib", "-O2", "-maes", "-mpclmul", "-mavx2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off",
        "-Wl,--export-all-symbols", "-Wl,-e,0", HERE / "fixture_prog.c", "-o", PROG_DLL)


def part_fixtures():
    merge_pe_exports()
    expect("fixture_asm_dll_exists", ASM_DLL.exists())
    expect("fixture_prog_dll_exists", PROG_DLL.exists())
    expect("bad_count", len(BAD_ASM) >= 20, f"got {len(BAD_ASM)}")
    print(f"  built fixtures: {len(POS_ASM)} asm exports, {len(POS_C)} C exports, {len(BAD_ASM)} negative exports")


def _run_crypto_suite(tag, extra_flags):
    exports = POS_ASM + POS_C
    issues = ci.check(ASM_DLL, exports=exports)
    if not expect(f"{tag}_check_clean", issues == [], issues):
        return
    out_exe = B / f"crypto_{tag}"
    res = ci.build(ASM_DLL, [HERE / "harness_crypto.c"], out_exe,
                   exports=exports, prefix="", flags=extra_flags)
    expect(f"{tag}_manifest_translator", res.manifest.get("translator") == "crypto_isa")
    expect(f"{tag}_manifest_api", res.manifest.get("api_version") == "1.0")
    expect(f"{tag}_manifest_count_pos", res.manifest.get("crypto_isa_instructions", 0) > 100,
           res.manifest.get("crypto_isa_counts"))
    expect(f"{tag}_manifest_all_mnemonics",
           set(res.manifest.get("crypto_isa_counts", {}).keys()) == ci.CRYPTO_MNEMONICS,
           sorted(ci.CRYPTO_MNEMONICS - set(res.manifest.get("crypto_isa_counts", {}).keys())))
    p = run(out_exe, ASM_DLL, check=False)
    m = re.search(r"RESULT: (\d+) passed, (\d+) failed", p.stdout)
    expect(f"{tag}_harness_exit0", p.returncode == 0 and m is not None and int(m.group(2)) == 0,
           p.stdout + p.stderr)
    if m:
        print(f"  {tag}: {m.group(1)} passed, {m.group(2)} failed (in-harness checks), "
              f"{res.manifest['crypto_isa_instructions']} crypto/cache instructions translated")
    # Runtime alignment traps for legacy SSE m128 operands
    for mode, label in (("trap_aes", "unaligned_legacy_aesenc_traps"),
                        ("trap_pclmul", "unaligned_legacy_pclmul_traps")):
        tp = run(out_exe, ASM_DLL, mode, check=False)
        expect(f"{tag}_{label}", tp.returncode != 0 and "unaligned" in (tp.stderr + tp.stdout).lower(),
               f"rc={tp.returncode} out={tp.stdout!r} err={tp.stderr!r}")


def part_crypto_o2():
    _run_crypto_suite("o2", [])


def part_crypto_san():
    _run_crypto_suite("san", SAN)


def _patch_basereloc(src_pe: pathlib.Path, dst_pe: pathlib.Path, export_name: str) -> bool:
    """Inject a synthetic DIR_BASERELOC entry overlapping the first crypto insn in export_name."""
    img = ci.PEImage(src_pe)
    rva = img.exports[export_name]
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    target_rva = rva
    for insn in md.disasm(img.read(rva, 64), rva):
        if insn.mnemonic in ci.CRYPTO_MNEMONICS:
            target_rva = insn.address
            break
    raw = bytearray(src_pe.read_bytes())
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    opt_off = pe_off + 24
    # PE32+ DataDirectory[5] is BASERELOC (at opt_off + 112 + 5*8)
    reloc_dd = opt_off + 112 + 5 * 8
    page_rva = target_rva & ~0xFFF
    off_in_page = target_rva & 0xFFF
    entry = (10 << 12) | off_in_page  # IMAGE_REL_BASED_DIR64
    block = struct.pack("<IIHH", page_rva, 12, entry, 0)
    num_sec = struct.unpack_from("<H", raw, pe_off + 6)[0]
    sec_off = opt_off + struct.unpack_from("<H", raw, pe_off + 20)[0]
    placed_rva = None
    for i in range(num_sec):
        so = sec_off + i * 40
        vsize, va, rsize, ptr = struct.unpack_from("<IIII", raw, so + 8)
        if rsize >= 32 and ptr + rsize <= len(raw):
            tail = ptr + rsize - 16
            if raw[tail:tail + 12] == b"\x00" * 12:
                raw[tail:tail + 12] = block
                placed_rva = va + (rsize - 16)
                new_vsize = max(vsize, rsize)
                struct.pack_into("<I", raw, so + 8, new_vsize)
                break
    if placed_rva is None:
        return False
    struct.pack_into("<II", raw, reloc_dd, placed_rva, 12)
    dst_pe.write_bytes(raw)
    return True


def part_refusals():
    for name in BAD_ASM:
        issues = ci.check(ASM_DLL, exports=[name])
        expect(f"refuse_{name}", len(issues) >= 1, f"unexpectedly accepted {name}")
        if name in ("bad_rip_unaligned_aesenc", "bad_rip_unaligned_pclmul"):
            expect(f"code_{name}", any(i.code == "misaligned_data" for i in issues), issues)
        elif name in ("bad_abs_aesenc", "bad_abs_clwb"):
            expect(f"code_{name}", any(i.code == "absolute_address" for i in issues), issues)
    # DIR_BASERELOC refusal on an otherwise valid function
    reloc_dll = B / "fixture_reloc.dll"
    patched = _patch_basereloc(ASM_DLL, reloc_dll, "cr_rip_rel_aligned")
    expect("basereloc_patched", patched)
    if patched:
        issues = ci.check(reloc_dll, exports=["cr_rip_rel_aligned"])
        expect("refuse_basereloc_aesenc",
               any(i.code == "absolute_address" for i in issues), issues)
    # Check raw-byte validator rejects EVEX, XOP, C5, duplicate 66, 67, seg, lock/rep, bad modrm
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    bad_raw = [
        ("evex_vaesenc", "62f27548dcc2"),
        ("evex_vaesenc_256", "62f27528dcc2"),
        ("evex_vpclmul", "62f3754844c200"),
        ("66_before_vex", "66c4e271dcc2"),
        ("dup66_aesenc", "66660f38dcc1"),
        ("rex_before_66", "40660f38dcc1"),
        ("seg_aesenc", "64660f38dc01"),
        ("67_aesenc", "67660f38dc01"),
        ("seg_clwb", "64660fae31"),
        ("67_clwb", "67660fae31"),
        ("nonmem_clwb", "660faef1"),
    ]
    for label, hx in bad_raw:
        insns = list(md.disasm(bytes.fromhex(hx), 0x1000))
        if not insns:
            expect(f"raw_refuse_{label}", True)
            continue
        i = insns[0]
        if i.mnemonic not in ci.CRYPTO_MNEMONICS:
            expect(f"raw_refuse_{label}", True)
            continue
        try:
            ci._form(i)
            expect(f"raw_refuse_{label}", False, f"accepted {label}")
        except ci._Refused:
            expect(f"raw_refuse_{label}", True)
    print(f"  refusals: verified {len(BAD_ASM)} exported bad forms, DIR_BASERELOC, and {len(bad_raw)} raw encodings")


def part_flags():
    """Verify exact flag preservation, fused-compare preservation, gpr_writes == empty set, and API compatibility."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    samples = [
        "660f38dcc1", "660f38ddc1", "660f38dec1", "660f38dfc1",
        "660f38dbc1", "660f3adfc11b", "660f3a44c111",
        "c4e271dcc2", "c4e275dcc2", "c4e271ddc2", "c4e275ddc2",
        "c4e271dec2", "c4e275dec2", "c4e271dfc2", "c4e275dfc2",
        "c4e279dbc1", "c4e379dfc101", "c4e37144c210", "c4e37544c211",
        "660fae31", "0fae39", "660fae39",
    ]
    seen = set()
    for hx in samples:
        insns = list(md.disasm(bytes.fromhex(hx), 0x1000))
        expect(f"decode_{hx}", len(insns) == 1)
        i = insns[0]
        seen.add(i.mnemonic)
        for undef_in in (0, ci.linked.ALL_FLAGS, ci.linked.CF | ci.linked.AF):
            for kind_in in (None, ("cmp", 32), ("test", 64)):
                u2, k2 = ci.linked._flag_step(i, undef_in, kind_in)
                expect(f"flags_{i.mnemonic}_{undef_in}_{kind_in}", (u2, k2) == (undef_in, kind_in))
        expect(f"gpr_writes_empty_{i.mnemonic}", ci.dp._Prover.gpr_writes(None, i) == set())
    expect("all_16_mnemonics_tested", seen == ci.CRYPTO_MNEMONICS, sorted(ci.CRYPTO_MNEMONICS - seen))
    # Preserve API exports
    for attr in ("API_VERSION", "Unproven", "set_pause", "pause_enabled", "check", "check_ranges",
                 "translate", "build", "check_conditional", "translate_conditional", "build_conditional",
                 "find_calls", "opportunities", "set_estimates", "entry_point"):
        expect(f"api_{attr}", hasattr(ci, attr))
    expect("api_version_1_0", ci.API_VERSION == "1.0")
    orig_pause = ci.pause_enabled()
    ci.set_pause(False)
    expect("pause_toggle_off", ci.pause_enabled() is False)
    ci.set_pause(orig_pause)
    expect("pause_toggle_restore", ci.pause_enabled() == orig_pause)
    print(f"  flags/api: verified all {len(seen)} mnemonics preserve all flags & fused compares, empty gpr_writes, API v1.0")


def _load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def part_programs():
    """Verify separate compilation via wide-entry.Program and win32-imports.Program with backend=crypto_isa.py."""
    for label, mod_path, use_wide in (
        ("wide_entry", ROOT / "wide-entry" / "wide_entry.py", True),
        ("win32_imports", ROOT / "win32-imports" / "win32_imports.py", False),
    ):
        mod = _load_mod(f"_test_{label}", mod_path)
        prog = mod.Program(PROG_DLL, backend=BACKEND)
        plan = prog.plan(["prog_aes_clmul_hash"])
        units_dir = B / f"units_{label}"
        if units_dir.exists():
            shutil.rmtree(units_dir)
        objs = prog.compile_each(plan.units.values(), units_dir)
        exe = B / f"prog_{label}"
        if use_wide:
            prog.link(objs, exe, wide_entries=["prog_aes_clmul_hash"],
                      c_files=[HERE / "harness_prog.c"], prefix="", wide_prefix="", flags=["-DUSE_WIDE"])
        else:
            prog.link(objs, exe, entries=["prog_aes_clmul_hash"],
                      c_files=[HERE / "harness_prog.c"], prefix="")
        p = run(exe, PROG_DLL, check=False)
        expect(f"program_{label}_run", p.returncode == 0 and "RESULT: 1 passed, 0 failed" in p.stdout,
               p.stdout + p.stderr)
        print(f"  program {label}: OK")


def part_regress_fs():
    """Regression check on frame-stack's own built asm.exe fixture (if present)."""
    fs_asm = ROOT / "frame-stack" / "build" / "asm.exe"
    fs_src = ROOT / "frame-stack" / "fixture_asm.S"
    fs_harness = ROOT / "frame-stack" / "harness_asm.c"
    if not fs_asm.exists() or not fs_src.exists():
        print("  regress_fs: skipped (frame-stack/build/asm.exe not present)")
        expect("regress_fs_present", True)
        return
    names = re.findall(r"^(?:FUNC|LEAF|READS|PROBED|BROKEN) ((?:ok|tr)_\w+)", fs_src.read_text(), re.M)
    bad = re.findall(r"^(?:FUNC|LEAF|READS|PROBED|BROKEN) (no_\w+)", fs_src.read_text(), re.M)
    issues_ok = ci.check(fs_asm, exports=names)
    expect("regress_fs_ok_clean", issues_ok == [], issues_ok)
    refused = sum(bool(ci.check(fs_asm, exports=[n])) for n in bad)
    expect("regress_fs_bad_all_refused", refused == len(bad), f"{refused}/{len(bad)}")
    out = B / "regress_fs_asm"
    ci.build(fs_asm, [fs_harness], out, exports=names, prefix="fs_")
    p = run(out, str(fs_asm), "all", "200", check=False)
    expect("regress_fs_exec", p.returncode == 0, p.stdout + p.stderr)
    print(f"  regress_fs: {len(names)} ok exports executed, {refused}/{len(bad)} bad exports refused")


PARTS = {
    "fixtures": part_fixtures,
    "crypto_o2": part_crypto_o2,
    "crypto_san": part_crypto_san,
    "refusals": part_refusals,
    "flags": part_flags,
    "programs": part_programs,
    "regress_fs": part_regress_fs,
}


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in PARTS:
        print(f"usage: {sys.argv[0]} {{{'|'.join(PARTS)}}}", file=sys.stderr)
        return 2
    name = sys.argv[1]
    PARTS[name]()
    (B / f"{name}.json").write_text(json.dumps([passed, failed]))
    print(f"[{name}] {passed} passed, {failed} failed")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
