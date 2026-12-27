"""Rejection, range-API and corrupted-input tests. Inputs are built from this folder's sources by run.sh."""
import pathlib
import random
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from lift_linked import Analyzer, LinkedLiftError, PEError, PEImage, check_ranges, lift_linked, pilot  # noqa: E402

B = HERE / "build"
passed = failed = 0


def check(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {info}")


def codes(src, **kw):
    try:
        lift_linked(src, **kw)
        return set()
    except LinkedLiftError as exc:
        return {i.code for i in exc.issues}


# ---- every unsupported construct is refused for the right reason ----
bad = PEImage(B / "bad.dll")
EXPECT = {
    "bad_read_global": "mutable_data", "bad_write_global": "mutable_data", "bad_table_address": "mutable_data",
    "bad_import": "indirect_branch", "bad_indirect": "indirect_branch", "bad_function_address": "code_address",
    "bad_tsc": "unsupported", "bad_atomic": "unsupported", "bad_alloca": "dynamic_stack",
    "bad_only_in_callee": "mutable_data", "bad_nine_args": "too_many_args",
}
for name, want in EXPECT.items():
    got = codes(bad, exports=[name])
    check(name, want in got, got)
check("good export of a bad image", not codes(bad, exports=["good_neighbour"]))
check("whole bad image", codes(bad))
check("unknown export", codes(bad, exports=["nope"]) == {"no_export"})

# ---- range API ----
for dll in ("fixture_O2.dll", "clang_O2.dll"):
    img = PEImage(B / dll)
    an = Analyzer(img)
    fns = [f for f in an.closure(img.exports.values())]
    ranges = [(f.rva, img.runtime_function(f.rva).end if img.runtime_function(f.rva)
               else max(r + i.size for r, i in f.insns.items())) for f in fns]
    reps = check_ranges(img, ranges)
    check(f"{dll} all ranges", all(r.compatible for r in reps), [r.to_dict() for r in reps if not r.compatible])
    check(f"{dll} calls+data in one function",
          any(r.callees and r.data_refs for r in reps) and any(not img.runtime_function(f.rva) for f in fns) == ("clang" in dll))
    s, e = max(ranges, key=lambda r: r[1] - r[0])
    r = check_ranges(img, [(s + 1, e), (s, e - 1), (s, e + 64), (e, s), (-5, 10), (1 << 40, 1 << 41), (0x2000, 0x2010)])
    check(f"{dll} malformed ranges", not any(x.compatible for x in r), [x.to_dict() for x in r if x.compatible])
    check(f"{dll} lift by range", lift_linked(img, ranges=[(s, e)]).c_source)
r, = check_ranges(bad, [(bad.exports["bad_only_in_callee"],
                         bad.runtime_function(bad.exports["bad_only_in_callee"]).end)])
check("callee problem is reported as such", r.self_compatible and not r.compatible and r.callee_issues, r.to_dict())

# ---- hostile edits to a valid image ----
raw = (B / "fixture_O2.dll").read_bytes()
img = PEImage(raw)
an = Analyzer(img)
text = next(s for s in img.sections if s.is_code)
fns = an.closure(img.exports.values())
off = lambda rva: rva - text.rva + text.raw_off  # noqa: E731


def patched(at, blob):
    out = bytearray(raw)
    out[at:at + len(blob)] = blob
    return bytes(out)


def section_flags(name, flags):
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    n, opt = struct.unpack_from("<H", raw, pe + 6)[0], struct.unpack_from("<H", raw, pe + 20)[0]
    for i in range(n):
        h = pe + 24 + opt + i * 40
        if raw[h:h + 8].rstrip(b"\0") == name:
            return patched(h + 36, struct.pack("<I", flags))
    raise AssertionError(name)


site, target = next((s, t) for f in fns for s, t in f.calls.items())
retarget = lambda rva: patched(off(site) + 1, struct.pack("<i", rva - site - 5))  # noqa: E731
check("call into function middle", "bad_target" in codes(retarget(target + 1)))
check("call into data", "bad_target" in codes(retarget(0x2000)))
check("call outside image", "bad_target" in codes(retarget(0x7000000)))
lea, fn = next((r, f) for f in fns for r, i in f.insns.items() if i.mnemonic == "lea" and "rip" in i.op_str)
redata = lambda rva: patched(off(lea) + 3, struct.pack("<i", rva - lea - 7))  # noqa: E731
check("data outside image", "unknown_data" in codes(redata(0x7000000)))
check("data in code", "code_address" in codes(redata(text.rva)))
check("data in headers", "unknown_data" in codes(redata(0x10)))
idata = next(s for s in img.sections if s.name == ".idata")
check("data in import tables", "loader_data" in codes(redata(idata.rva)))
check("rdata made writable", "mutable_data" in codes(section_flags(b".rdata", 0xC0000040)))
check("text made writable", "writable_code" in codes(section_flags(b".text", 0xE0000020)))
sub = next((r, i) for f in fns for r, i in f.insns.items() if i.mnemonic == "sub" and i.op_str.startswith("rsp") and i.size == 4)
for amount in (sub[1].operands[1].imm - 8, sub[1].operands[1].imm + 8, 0):
    check(f"wrong frame size {amount}", codes(patched(off(sub[0]) + 3, bytes([amount]))) & {"stack_mismatch", "stack_abi"})
ret = next(r for f in fns for r, i in f.insns.items() if i.mnemonic == "ret")
for blob, want in ((b"\x90", "bad_flow"), (b"\xCC", "unsupported"), (b"\x06", "invalid_bytes")):
    got = codes(patched(off(ret), blob))
    check(f"ret replaced by {blob.hex()}", got, got)
for blob in (b"", b"MZ", raw[:200], raw[:0x500], b"\x7fELF" + raw[4:], (HERE / "fixture.c").read_bytes()):
    try:
        PEImage(blob)
        check("not a PE", False, blob[:8])
    except PEError:
        check("not a PE", True)

# ---- jns/js, setns/sets, cmovns/cmovs stay distinct (the pilot table once mapped ns to s) ----
check("ns condition", pilot._COND_CODES["ns"] == "ns" and pilot._COND_CODES["s"] == "s")
for d in ("fixture_O1", "fixture_O2", "fixture_Os", "clang_O1", "clang_O2", "clang_Os"):
    im = PEImage(B / f"{d}.dll")
    seen = {i.mnemonic for f in Analyzer(im).closure(im.exports.values()) for i in f.insns.values()}
    check(f"sign conditions in {d}", {"jns", "setns", "cmovns", "js", "sets", "cmovs"} <= seen, seen)
check("deterministic output", lift_linked(raw).c_source == lift_linked(raw).c_source)

# ---- random corruption: a clean refusal or a translation, never another exception ----
rnd = random.Random(1)
odd = []  # translations of altered code must still be valid C
outcome = {"translated": 0, "refused": 0}
for n in range(3000):
    blob = bytearray(raw)
    lo, hi = (0, 0x400) if n % 3 == 0 else (text.raw_off, text.raw_off + text.raw_size) if n % 3 == 1 else (0, len(raw))
    for _ in range(rnd.choice((1, 1, 2, 8))):
        blob[rnd.randrange(lo, hi)] = rnd.randrange(256)
    try:
        res = lift_linked(bytes(blob))
        outcome["translated"] += 1
        if n % 3 == 1 and res.c_source not in odd and len(odd) < 48:
            odd.append(res.c_source)
    except (PEError, LinkedLiftError):
        outcome["refused"] += 1
    except Exception as exc:  # noqa: BLE001
        check(f"corrupted input {n}", False, repr(exc))
        break
check("corruption run", sum(outcome.values()) == 3000 and all(outcome.values()), outcome)



def compiles(src):
    cmd = ["clang", "-arch", "arm64", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-x", "c", "-"]
    return subprocess.run(cmd, input=src.encode(), capture_output=True).stderr.decode()


with ThreadPoolExecutor(4) as pool:
    errors = [e for e in pool.map(compiles, odd) if e]
check(f"altered code compiles ({len(odd)})", len(odd) == 48 and not errors, errors[:1])

print(f"  rejection/API: {passed}/{passed + failed} passed; corrupted inputs: {outcome}")
sys.exit(failed != 0)
