#!/usr/bin/env python3
"""Tests for tls_runtime.py on original fixtures only; ./build.sh first. Parts: whole programs refuse regress (default all).
Each part runs one compiler at a time, so run.sh can run two of them together."""
import ast
import functools
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import subprocess
import sys
import typing

HERE = pathlib.Path(__file__).resolve().parent
ROOT, B = HERE.parent, HERE / "build"
sys.path.insert(0, str(HERE))
import tls_runtime as tr  # noqa: E402

BACKEND = HERE / "tls_runtime.py"
SAN = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer"]
TSAN = ["-O1", "-g", "-fsanitize=thread"]
STACK, STACK_SIZE = tr.linked.STACK_BASE, tr.linked.STACK_SIZE
ARRAY, TEB, BLOCK = tr.TLS_ARRAY_BASE, tr.TEB_BASE, tr.TLS_BLOCK_BASE
IMAGES = {"tls": ("fixture_tls.c", False), "callbacks_O1": ("fixture_callbacks.c", True), "callbacks_O2": ("fixture_callbacks.c", True)}
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:600]}", flush=True)


def raises(name, kind, fn, *args, has="", **kw):
    try:
        got = fn(*args, **kw)
    except kind as exc:
        expect(name, has in str(exc), exc)
        return exc
    expect(name, False, f"accepted: {str(got)[:200]}")


def sh(*cmd, **kw):
    return subprocess.run([*map(str, cmd)], capture_output=True, text=True, **kw)


def image(name):
    return tr.PEImage(B / f"{name}.dll")


@functools.lru_cache(maxsize=None)
def layer(name):
    """A sibling Program module, loaded from its folder."""
    spec = importlib.util.spec_from_file_location(f"_test_{name}", ROOT / name.replace("_", "-") / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- native programs

def host_files(name, flags=()):
    """(C files, flags) that turn an image into a harness; config.h describes the image to the C code."""
    source, callbacks = IMAGES[name]
    img, info = image(name), tr.get_tls_info(image(name))
    own = [n for n in sorted(img.exports) if n.startswith(("cx_", "ft_"))]
    d = B / f"{name}.host"
    d.mkdir(exist_ok=True)
    values = {"STACK_BASE": STACK, "STACK_SIZE": STACK_SIZE, "ARRAY_BASE": ARRAY, "TEB_BASE": TEB, "BLOCK_BASE": BLOCK, "FIRST_TID": tr.THREAD_ID_BASE,
              "IMAGE_BASE": img.image_base, "TLS_TOTAL": info.total_size, "TLS_RAW": info.raw_size, "TLS_RAW_OFF": info.raw_off}
    lists = {"FUNCTIONS": sorted(img.exports), "REFERENCE_FUNCTIONS": own}
    text = "".join(f"#define {k} {v:#x}ull\n" for k, v in values.items()) + "".join(f"#define {k}(X) {' '.join(f'X({n})' for n in v)}\n" for k, v in lists.items())
    (d / "config.h").write_text(text + ((B / "regs.h").read_text() if name == "tls" else ""))
    ref = d / f"reference{'_tsan' if flags == TSAN else '_san' if flags else ''}.o"
    subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wall", "-Wextra", "-Werror", *flags, "-DREFERENCE", "-c", HERE / source, "-o", ref], check=True)
    return ["harness.c", ref], ["-pthread", f"-I{d}", *(["-DCALLBACKS"] if callbacks else []), *flags]


def native(tag, exe, name, rounds):
    r = sh(exe, B / f"{name}.dll", "test", rounds)
    print(f"  {tag}: {r.stdout.strip()} {r.stderr[-300:]}", flush=True)
    expect(f"{tag}: native comparison", r.returncode == 0 and ", 0 failed" in r.stdout, r)


def steps(exe, name, *what):
    r = sh(exe, B / f"{name}.dll", "run", *what)
    return r.returncode, [int(x, 16) for x in r.stdout.split()], r.stderr


def traps(exe, name, before, step, message):
    """`before` works, then `step` traps with this message."""
    code, out, err = steps(exe, name, *before, step)
    expect(f"{exe.name}: trap of {step}", code == 134 and len(out) == len(before) and message in err, (code, out, err))


def tls_traps(exe):
    total = tr.get_tls_info(image("tls")).total_size
    t = functools.partial(traps, exe, "tls")
    for bits in (8, 16, 32, 64):
        n = bits // 8
        last = total - n
        t([f"op_read{bits}:{last:x}"], f"op_read{bits}:{last + 1:x}", "TLS read out of bounds")
        t([f"op_write{bits}:{last:x}:1"], f"op_write{bits}:{last + 1:x}:1", "TLS write out of bounds")
        for op in ("xadd", "xchg"):
            t([f"op_{op}{bits}:{last:x}:1"], f"op_{op}{bits}:{total:x}:1", "atomic access outside the TLS block")
            t([], f"op_{op}{bits}:{2**64 - n:x}:1", "atomic access outside the TLS block")
            if n > 1:
                t([f"op_{op}{bits}:{n:x}:1"], f"op_{op}{bits}:{n + 1:x}:1", "align")
    for off in (-1, -8, 1 << 24, tr.TLS_WINDOW_SIZE - (BLOCK - ARRAY) - 8):
        t([], f"op_read64:{off % 2**64:x}", "")
        t([], f"op_write64:{off % 2**64:x}:1", "")
    t([], f"op_read256:{total - 24:x}:7ff00000ef00", "TLS read out of bounds")
    for op in ("cmpxchg64", "lock_inc", "lock_dec", "lock_add", "lock_or", "lock_and"):
        t([f"op_{op}:{total - 8:x}:0"], f"op_{op}:{total:x}:0", "atomic access outside the TLS block")
    good = (0x08, 0x10, 0x30, 0x48, 0x58)
    for off in sorted({*range(0, 0x80, 8), 0x0C, 0x2C, 0x34, 0x5C, 0x1478, 0x1480, 0x1000} - set(good)):
        t(["op_teb_read:30"], f"op_teb_read:{off:x}", "read of an unsupported TEB field")
    for off in good:                                                              # only whole fields, and never written
        t([f"op_teb_read:{off:x}"], f"op_teb_read32:{off:x}", "read of an unsupported TEB field")
        t([], f"op_teb_write:{off:x}:1", "write to the read-only TEB")
        t([], f"op_xadd_at:{TEB + off:x}:1", "atomic access outside the TLS block")
    code, out, _ = steps(exe, "tls", "op_teb_read128:8")                          # two whole fields next to each other
    expect("StackBase and StackLimit in one load", code == 0, out)
    for off in (0, 0x10, 0x28, 0x30, 0x40, 0x48, 0x50, 0x58, 0x0C):               # one half is not a field
        t([], f"op_teb_read128:{off:x}", "read of an unsupported TEB field")
    t([], "op_teb_write:0:1", "write to the read-only TEB")
    for off in (8, 16, 1, 4, 0x7FF8):
        t(["op_slot_read:0"], f"op_slot_read:{off:x}", "slot 0 of the TLS pointer array")
    t([], f"op_slot_read:{2**64 - 8:x}", "")                                      # just below the window
    for off in (0, 8):
        t([], f"op_slot_write:{off:x}:1", "write to the read-only TLS pointer array")
        t([], f"op_xadd_at:{ARRAY + off:x}:1", "atomic access outside the TLS block")
    t([f"op_load_at:{BLOCK:x}"], f"op_load_at:{ARRAY + tr.TLS_WINDOW_SIZE:x}", "")
    code, out, _ = steps(exe, "tls", "op_teb_read:48", "reset", "op_teb_read:48", "op_teb_read:8", "op_teb_read:10")
    expect("TEB values", code == 0 and out == [0x1000, 0, 0x1000, STACK + STACK_SIZE, STACK], out)


def callback_traps(exe, name, message="TLS callbacks are not attached"):
    t = functools.partial(traps, exe, name)
    t([], "cx_seed", message)
    t(["attach_process", "cx_seed", "reset"], "cx_seed", message)
    t(["attach_process", "cx_work:1:2", "detach_process"], "cx_digest", message)
    t(["attach_process", "attach_thread", "detach_thread", "detach_process", "reset"], "cx_log", message)
    minus2 = 2**64 - 2
    code, out, err = steps(exe, name, "attach_thread", "detach_thread", "detach_process", "attach_process", "attach_process", "detach_thread",
                           "attach_thread", "attach_thread", "detach_thread", "detach_thread", "detach_process", "attach_process", "detach_process", "reset", "attach_process")
    expect(f"{exe.name}: return codes", code == 0 and out == [minus2] * 3 + [0] + [minus2] * 2 + [0, minus2] * 2 + [0] + [minus2] * 2 + [0, 0], (out, err))
    reasons = lambda out: [(v >> 60, v >> 56 & 15) for v in out]  # noqa: E731
    code, out, _ = steps(exe, name, "attach_process", "attach_thread", "detach_thread", *(f"cx_log:{i:x}" for i in range(7)))
    expect(f"{exe.name}: every callback in order", code == 0 and reasons(out[3:]) == [(1, 1), (2, 1), (1, 2), (2, 2), (1, 3), (2, 3), (0, 0)], out)


def whole():
    for name, (_, callbacks) in IMAGES.items():
        for tag, optimize, flags, rounds in (("", True, [], 20000), ("_san", True, SAN, 1500), ("_base", False, [], 4000), ("_tsan", True, TSAN, 1500)):
            if name == "callbacks_O1" and tag:
                continue
            c_files, use = host_files(name, flags)
            exe = B / f"{name}{tag}"
            res = tr.build(B / f"{name}.dll", [HERE / f if isinstance(f, str) else f for f in c_files], exe, flags=use, optimize=optimize)
            native(exe.name, exe, name, rounds)
            if not tag:
                m, info = res.manifest, tr.get_tls_info(image(name))
                expect(f"{name}: manifest", m["translator"] == "tls_runtime" and m["tls_directory"] == info.to_dict() and
                       m["tls_callback_status"] == ("required" if callbacks else "none"), m)
                expect(f"{name}: no host thread storage", not re.search(r"_Thread_local|pthread|__thread", res.c_source))
            if tag in ("", "_san"):
                box = B / f"{name}{tag}.whitebox"
                subprocess.run(["clang", *tr.CFLAGS, *use, f'-DGENERATED_C="{exe}.c"', HERE / "whitebox.c", "-lm", "-o", box], check=True)
                r = sh(box, B / f"{name}.dll")
                print(f"  {box.name}: {r.stdout.strip()} {r.stderr[-300:]}", flush=True)
                expect(f"{box.name}: no host address, clean state", r.returncode == 0, r)
        for tag in ("", "_san") if name != "callbacks_O1" else ("",):
            (callback_traps(B / f"{name}{tag}", name) if callbacks else tls_traps(B / f"{name}{tag}"))
    again = [tr.translate(B / "callbacks_O2.dll", header_name="callbacks_O2.h").c_source for _ in range(2)]
    expect("same output every time", again[0] == again[1] == (B / "callbacks_O2.c").read_text())
    r = sh(sys.executable, "-B", BACKEND, B / "callbacks_O2.dll", "--output", B / "cli.c")
    expect("command line output", r.returncode == 0 and (B / "cli.c").exists() and (B / "cli.json").exists(), r)


def app(prog, name, tag, *, single, flags=(), rounds=3000, message="NULL or freed instance", **link):
    entries = sorted(prog.image.exports)
    plan = prog.plan(entries)
    expect(f"{tag}: plan is complete", plan.complete and not any(u.conditional for u in plan.units.values()), plan.refused)
    callbacks = set(tr.get_tls_info(image(name)).callbacks)
    expect(f"{tag}: plan has the callbacks", callbacks <= set(plan.units))
    units = list(plan.units.values())
    folder = B / f"{tag}.units"
    c_files, use = host_files(name, flags)
    c_files = [HERE / f if isinstance(f, str) else f for f in c_files]
    objects = prog.compile_each(units, folder, flags=flags) if single else [prog.compile(units[i::2], folder / f"part{i}.o", flags=flags) for i in range(2)]
    exe = B / f"{tag}_app"
    prog.link(objects, exe, entries=entries, prefix="tr_", c_files=c_files, flags=use, **link)
    native(f"{tag} ({len(units)} functions, {len(objects)} objects)", exe, name, rounds)
    if callbacks:
        callback_traps(exe, name, message)
    return units, objects, exe


def programs():
    explicit = "TLS callbacks are not attached"
    md, im, hp, we = map(layer, ("modules", "imports", "heap", "wide_entry"))
    units, objects, _ = app(md.Program(B / "callbacks_O2.dll", backend=BACKEND), "callbacks_O2", "modules_callbacks", single=True)
    app(md.Program(B / "tls.dll", backend=str(BACKEND)), "tls", "modules_tls", single=False)
    app(im.Program(B / "callbacks_O2.dll", backend=tr), "callbacks_O2", "imports_callbacks", single=False)
    app(hp.Program(B / "callbacks_O2.dll", backend=tr), "callbacks_O2", "heap_callbacks", single=False)
    app(we.Program(B / "callbacks_O2.dll", backend=tr), "callbacks_O2", "wide_callbacks", single=False)
    app(we.Program(B / "tls.dll", backend=tr), "tls", "wide_tls", single=False)
    app(tr.program(B / "callbacks_O2.dll"), "callbacks_O2", "program_callbacks", single=True, message=explicit)
    app(tr.program(B / "callbacks_O2.dll"), "callbacks_O2", "program_callbacks_san", single=False, flags=SAN, rounds=800, message=explicit)
    app(tr.program(B / "callbacks_O1.dll", optimize=False), "callbacks_O1", "program_callbacks_base", single=False, message=explicit)
    _, _, exe = app(tr.program(B / "tls.dll"), "tls", "program_tls", single=False)
    tls_traps(exe)
    app(tr.program(B / "tls.dll"), "tls", "program_tls_san", single=False, flags=SAN, rounds=800)

    # callbacks that allocate, atomics on the heap, imports and an entry with ten arguments
    for tag, flags in (("", []), ("_san", SAN)):
        prog = tr.program(B / "heap.dll", max_args=16, heap_size=1 << 20)
        plan = prog.plan(["hx_get", "hx_wide"])
        expect("heap image: plan", plan.complete, plan.refused)
        objs = prog.compile_each(plan.units.values(), B / f"heap{tag}.units", flags=flags)
        exe = B / f"heap{tag}_app"
        m = prog.link(objs, exe, entries=["hx_get"], wide_entries=["hx_wide"], c_files=[HERE / "harness_heap.c"], prefix="tr_", flags=flags)
        expect("heap image: manifest", m["tls_runtime"]["tls_callback_status"] == "required" and json.loads((B / f"heap{tag}_app.json").read_text()) == m)
        r = sh(exe, B / "heap.dll")
        print(f"  heap{tag}: {r.stdout.strip()} {r.stderr[-300:]}", flush=True)
        expect(f"heap{tag}: all layers together", r.returncode == 0, r)
        r = sh(exe, B / "heap.dll", "early")
        expect(f"heap{tag}: wide entry before attach", r.returncode == 134 and explicit in r.stderr, r)

    # a callback that is not linked: found by requirements() and also by the plain linker
    prog = md.Program(B / "callbacks_O2.dll", backend=BACKEND)
    first, second = tr.get_tls_info(prog.image).callbacks
    get = prog.image.exports["cx_seed"]
    paths = {u.rva: o for u, o in zip(units, objects)}
    for left_out in (first, second):
        rest = [o for r, o in paths.items() if r != left_out]
        exc = raises("missing callback", md.LinkError, prog.link, rest, B / "must_not_exist", entries=["cx_seed"], has=f"0x{left_out:x}")
        expect("only the callback is missing", exc and set(exc.missing) == {left_out}, exc)
        r = sh("clang", "-arch", "arm64", "-r", paths[get], "-o", B / "seed_only.o")
        expect("the object needs the callback", r.returncode == 0 and prog.symbol(left_out) in sh("nm", "-u", B / "seed_only.o").stdout, r)
        support = prog.support(B / "raw.support", ["cx_seed"], prefix="tr_")
        (B / "main.c").write_text("int main(void) { return 0; }\n")
        r = sh("clang", "-arch", "arm64", B / "main.c", *support, *rest, "-lm", "-o", B / "must_not_exist")
        expect("the plain linker refuses too", r.returncode != 0 and prog.symbol(left_out) in r.stderr, r)
    expect("nothing was written", not list(B.glob("must_not_exist*")))


# ---------------------------------------------------------------- refusals

def patched(name, edit):
    """The image with its bytes edited: edit(data, file offset of the TLS directory, offset of its data directory entry)."""
    img = image(name)
    data = bytearray(img.data)
    entry = struct.unpack_from("<I", data, 0x3C)[0] + 24 + 112 + 72
    edit(data, tr._file_offset(img, struct.unpack_from("<I", data, entry)[0], 40), entry)
    return tr.PEImage(bytes(data))


def relocate(data, img, rva):
    """Move the first base relocation of the file onto rva."""
    off = tr._file_offset(img, struct.unpack_from("<I", data, struct.unpack_from("<I", data, 0x3C)[0] + 24 + 112 + 40)[0], 10)
    struct.pack_into("<I", data, off, rva & ~0xFFF)
    struct.pack_into("<H", data, off + 8, 0xA000 | rva & 0xFFF)


def refuse():
    # 1. unsupported instructions
    bad = image("bad_ops")
    expect("the bad_ops image itself is fine", tr.get_tls_info(bad) is not None and tr.get_tls_info(bad).callback_status == "none")
    for n in sorted(bad.exports):
        expect(f"refused: {n}", tr.check(bad, exports=[n]))
        raises(f"no code for {n}", tr.LiftError, tr.translate, bad, exports=[n])
    print(f"  {len(bad.exports)} unsupported instruction forms", flush=True)
    img = image("tls")
    at = img.exports["op_teb_read"]
    moved = patched("tls", lambda d, *_: relocate(d, img, at + 5))
    expect("relocated gs load", tr.check(img, exports=["op_teb_read"]) == [] and {i.code for i in tr.check(moved, exports=["op_teb_read"])} == {"absolute_address"})
    none = image("no_dir")
    for n in sorted(none.exports):
        codes = {i.code for i in tr.check(none, exports=[n])}
        expect(f"without a TLS directory: {n}", codes == ({"tls_unsupported"} if n.endswith("_58") else set()), codes)
    expect("no directory, no info", tr.get_tls_info(none) is None and tr.callback_report(none) == [])

    # 2. malformed directories refuse every function
    base = img.image_base
    info = tr.get_tls_info(img)
    text, rdata = img.exports["op_index"], info.tls_dir_rva
    q = lambda field, value: lambda d, o, e: struct.pack_into("<Q", d, o + 8 * field, value)  # noqa: E731
    i4 = lambda field, value: lambda d, o, e: struct.pack_into("<I", d, o + 32 + 4 * field, value)  # noqa: E731
    cases = {
        "short directory": lambda d, o, e: struct.pack_into("<I", d, e + 4, 39), "directory without address": lambda d, o, e: struct.pack_into("<I", d, e, 0),
        "directory outside the image": lambda d, o, e: struct.pack_into("<I", d, e, 0x7FFFFFF0), "template backwards": q(1, info.start_va - 8),
        "template below the image": q(0, base - 8), "template beyond the image": q(1, base + img.image_size + 8), "template start only": q(1, 0),
        "template not in the file": q(1, info.start_va + 0xF00), "zero fill too large": i4(0, 0xFFFFFFFF),
        "block one byte too large": i4(0, tr.MAX_TLS_TOTAL_BYTES - info.raw_size + 1), "alignment 8192": i4(1, 0xE << 20), "alignment 15": i4(1, 0xF << 20),
        "index not aligned": q(2, info.index_va + 1), "index in read-only data": q(2, base + rdata), "index in code": q(2, base + (text & ~3)),
        "index zero": q(2, 0), "index outside the image": q(2, base + img.image_size), "index below the image": q(2, base - 4),
        "index relocated": lambda d, o, e: relocate(d, img, info.index_va - base), "list not aligned": q(3, info.callbacks_va + 4),
        "list outside the image": q(3, base + img.image_size), "list below the image": q(3, base - 8), "list in code": q(3, base + (text & ~7)),
        "list in writable data": q(3, info.index_va + 8 & ~7), "list of other data": q(3, base + rdata)}
    for name, edit in cases.items():
        broken = patched("tls", edit)
        raises(f"directory: {name}", tr.TLSValidationError, tr.get_tls_info, broken)
        raises(f"directory, deferred: {name}", tr.TLSValidationError, tr.get_tls_info, broken, allow_callbacks_deferred=True)
        for deferred in (False, True):
            expect(f"every function is refused: {name}", tr.check(broken, exports=["op_carry"], allow_callbacks_deferred=deferred))
            raises(f"program: {name}", tr.LiftError, tr.program, broken, allow_callbacks_deferred=deferred)
        raises(f"translate: {name}", tr.LiftError, tr.translate, broken, exports=["op_carry"])
    largest = tr.get_tls_info(patched("tls", i4(0, tr.MAX_TLS_TOTAL_BYTES - info.raw_size)))
    expect("the largest block is allowed", largest.total_size == tr.MAX_TLS_TOTAL_BYTES)
    gone = patched("tls", lambda d, o, e: struct.pack_into("<II", d, e, 0, 0))
    expect("directory removed", tr.get_tls_info(gone) is None and tr.check(gone, exports=["op_teb_chain"]) == [] and tr.check(gone, exports=["op_index"]) == [] and
           {i.code for i in tr.check(gone, exports=["op_slot_read"])} == {"tls_unsupported"})
    raises("PE32", tr.PEError, patched, "tls", lambda d, o, e: struct.pack_into("<H", d, struct.unpack_from("<I", d, 0x3C)[0] + 24, 0x10B))
    three = image("case_7")
    slot = tr._file_offset(three, tr.get_tls_info(three).callbacks_va - three.image_base, 24)
    raises("relocated end of the list", tr.TLSValidationError, tr.get_tls_info, patched("case_7", lambda d, *_: struct.pack_into("<Q", d, slot + 16, 0)), has="relocated")
    print(f"  {len(cases)} malformed directories", flush=True)

    # 3. callback lists, in every way to reach them
    md, we = layer("modules"), layer("wide_entry")
    ok = {0: 1, 6: 64, 7: 3}
    for case, count in ok.items():
        got = tr.get_tls_info(image(f"case_{case}"))
        expect(f"case {case} is valid", len(got.callbacks) == count and got.callback_status == "required" and tr.check(image(f"case_{case}")) == [], got)
    starts = tr.get_tls_info(three).callbacks
    expect("order and repetition are kept", starts[0] == starts[2] != starts[1] == three.exports["plain"])
    lists = {1: "not in read-only data", 2: "not one relocated", 3: "not a known function start", 4: "not in read-only code", 5: "not in read-only code",
             8: "not file-backed", 9: "more than 64", 10: "not a known function start", 11: "callback 1", 12: "not in read-only code"}
    code = {20: "cpuid", 21: "cpuid", 22: "gs:[0x60]", 23: "three arguments", 24: "indirect_branch"}
    for case, why in {**lists, **code}.items():
        path = B / f"case_{case}.dll"
        for n in ("plain", "uses_tls"):
            expect(f"case {case}: {n} is refused", why in " ".join(map(str, tr.check(path, exports=[n]))), tr.check(path, exports=[n]))
            raises(f"case {case}: translate {n}", tr.LiftError, tr.translate, path, exports=[n], has=why)
        plan = md.Program(path, backend=tr).plan(["plain"])
        expect(f"case {case}: modules plan", not plan.complete and plan.refused, plan)
        r = sh(sys.executable, "-B", BACKEND, path, "--output", B / "must_not_exist.c")
        expect(f"case {case}: command line", r.returncode == 1 and why in r.stderr and not (B / "must_not_exist.c").exists(), r)
        if case in lists:
            raises(f"case {case}: info", tr.TLSValidationError, tr.get_tls_info, image(f"case_{case}"), has=why)
            raises(f"case {case}: program", tr.LiftError, tr.program, path, has=why)
            expect(f"case {case}: deferring does not help", tr.check(path, exports=["plain"], allow_callbacks_deferred=True))
            source = md.Program(path, backend=tr).runtime_source()
            expect(f"case {case}: runtime does not compile", source.count("#error") == 1)
        else:
            expect(f"case {case}: program plan", not tr.program(path).plan(["plain"]).complete)
            report = tr.callback_report(path)
            expect(f"case {case}: report", [c["compatible"] for c in report] == [False], report)
            expect(f"case {case}: deferred analysis", tr.check(path, allow_callbacks_deferred=True) == [])
    print(f"  {len(lists)} bad callback lists, {len(code)} callbacks that cannot be translated", flush=True)

    # 4. deferred: analysis only
    path = B / "case_20.dll"
    img = tr.PEImage(path)
    expect("status is recorded", tr.get_tls_info(img, allow_callbacks_deferred=True).callback_status == "deferred" and tr.get_tls_info(img).callback_status == "required")
    expect("deferring needs callbacks", tr.get_tls_info(image("tls"), allow_callbacks_deferred=True).callback_status == "none")
    for target in (path, B / "callbacks_O2.dll"):
        raises("deferred translate", tr.LiftError, tr.translate, target, allow_callbacks_deferred=True, has=tr.DEFERRED_ISSUE)
        raises("deferred build", tr.LiftError, tr.build, target, [HERE / "harness.c"], B / "must_not_exist", allow_callbacks_deferred=True, has=tr.DEFERRED_ISSUE)
        r = sh(sys.executable, "-B", BACKEND, target, "--output", B / "must_not_exist.c", "--allow-callbacks-deferred")
        expect("deferred command line", r.returncode == 1 and tr.DEFERRED_ISSUE in r.stderr, r)
    expect("deferred check on the command line", sh(sys.executable, "-B", BACKEND, path, "--check", "--allow-callbacks-deferred").returncode == 0)
    rva = img.exports["uses_tls"]
    end = rva + 10
    strict, loose = (tr.check_ranges(path, [(rva, end)], allow_callbacks_deferred=d)[0] for d in (False, True))
    expect("ranges", strict.self_compatible and strict.callee_issues and loose.self_compatible and not loose.callee_issues, (strict, loose))
    expect("ranges name the callback", starts and tr.get_tls_info(img).callbacks[0] in strict.callees and not loose.callees, (strict, loose))
    late = tr.program(path, allow_callbacks_deferred=True)
    plan = late.plan(["plain", "uses_tls"])
    expect("deferred plan", plan.complete and len(plan.units) == 2 and late.tls_info.callback_status == "deferred", plan.refused)
    objs = late.compile_each(plan.units.values(), B / "deferred.units")
    for what, call in (("link", lambda: late.link(objs, B / "must_not_exist", entries=["plain"])), ("runtime", late.runtime_source),
                       ("support", lambda: late.support(B / "must_not_exist.support", ["plain"]))):
        raises(f"deferred {what}", tr.LiftError, call, has=tr.DEFERRED_ISSUE)
    strict = tr.program(path)
    expect("tags differ", strict.tag != late.tag)
    raises("deferred objects in a strict program", tr.wide_entry().LinkError, strict.link, objs, B / "must_not_exist", entries=["plain"])
    raises("strict program without its callback", tr.wide_entry().LinkError, strict.link,
           strict.compile_each([strict.unit(img.exports["plain"])], B / "strict.units"), B / "must_not_exist", entries=["plain"], has=f"0x{tr.get_tls_info(img).callbacks[0]:x}")
    raw = we.Program(path, backend=tr, analyzer_class=tr.DeferredAnalyzer)
    expect("DeferredAnalyzer in a plain program", raw.plan(["plain"]).complete)
    raw_objs = raw.compile_each(raw.plan(["plain"]).units.values(), B / "raw_deferred.units")
    (B / "main_refuse.c").write_text("int main(void) { return 0; }\n")
    r = sh("clang", "-arch", "arm64", B / "main_refuse.c", *raw.support(B / "raw_deferred.support", ["plain"]), *raw_objs, "-lm", "-o", B / "must_not_exist")
    undefined = set(re.findall(r'^  "_(\w+)"', r.stderr, re.M))
    expect("DeferredAnalyzer never links: only the callback is missing", r.returncode and undefined == {raw.symbol(tr.get_tls_info(img).callbacks[0])}, r)
    expect("nothing was written", not (B / "must_not_exist").exists() and not (B / "must_not_exist.c").exists())


# ---------------------------------------------------------------- the layers below still behave

def regress():
    expect("Unproven", tr.Unproven is tr.jump_tables.Unproven and tr.API_VERSION == "1.0")
    public = {n for n in vars(tr.av) if not n.startswith("_") and n not in vars(typing)}
    expect("all public names of address_values", public <= set(vars(tr)), public - set(vars(tr)))

    dll = ROOT / "address-values/build/fixture_addr.dll"
    nm = subprocess.check_output(["x86_64-w64-mingw32-nm", dll], text=True)
    labels = [next(f"0x{line.split()[0]}" for line in nm.splitlines() if line.endswith(f" local_label_{c}")) for c in "abc"]
    for tag, flags in (("", []), ("_san", SAN)):
        tr.build(dll, [ROOT / "address-values/harness.c"], B / f"address_values{tag}", prefix="av_", flags=flags)
        r = sh(B / f"address_values{tag}", dll, *labels)
        print(f"  address-values{tag}: {r.stdout.strip().splitlines()[-1]}", flush=True)
        expect(f"address-values harness{tag}", r.returncode == 0 and " 0 failed" in r.stdout, r)
    bad = tr.PEImage(ROOT / "address-values/build/bad_addr.dll")
    for n in sorted(bad.exports):
        expect(f"address-values still refuses {n}", tr.check(bad, exports=[n]) and
               [str(i) for i in tr.check(bad, exports=[n])] == [str(i) for i in BASE.check(bad.data, exports=[n])])
    c_dll = ROOT / "address-values/build/fixture_c_addr.dll"
    expect("computed goto", tr.check(c_dll) == [] and len(tr.translate(c_dll).manifest["entry_points"]) == 2)

    dll = ROOT / "thread-local/build/fixture_tls.dll"
    (B / "thread_local_harness.c").write_text(re.sub(r'#include "[^"]*lifted[^"]*"', "#include TRANSLATED_H", (ROOT / "thread-local/harness.c").read_text()))
    total = tr.get_tls_info(tr.PEImage(dll)).total_size
    for tag, flags in (("", []), ("_san", SAN)):
        exe = B / f"thread_local{tag}"
        tr.build(dll, [B / "thread_local_harness.c"], exe, prefix="tl_", flags=["-pthread", *flags])
        r = sh(exe, dll, 0, total)
        print(f"  thread-local{tag}: {r.stdout.strip()}", flush=True)
        expect(f"thread-local harness{tag}", r.returncode == 0 and " 0 failed" in r.stdout, r)
    for mode in range(1, 6):
        r = sh(B / "thread_local", dll, mode, total)
        expect(f"thread-local trap {mode}", r.returncode == -6 and "runtime trap" in r.stderr, r)
    seg = tr.PEImage(ROOT / "thread-local/build/bad_tls_ops.dll")
    accepted = [n for n in sorted(seg.exports) if not tr.check(seg, exports=[n])]
    expect("of its refused forms only gs:[0x30] is new", accepted == ["bad_gs_teb_self"], accepted)
    raises("its callback is a leaf without .pdata", tr.TLSValidationError, tr.get_tls_info, tr.PEImage(ROOT / "thread-local/build/bad_tls_callbacks.dll"), has="known function start")

    for folder, key, want in (("vector-extra", "vector_extra", 39), ("atomics", "atomic", 38)):
        path = ROOT / folder / "build" / f"fixture_{folder.replace('-', '_')}.dll"
        got = tr.translate(path).manifest
        expect(f"{folder} instructions", got[f"{key}_instructions"] == want, got[f"{key}_instructions"])
        worse = tr.PEImage(ROOT / folder / "build" / f"bad_{folder.replace('-', '_')}.dll")
        for n in sorted(worse.exports):
            expect(f"{folder}: same answer for {n}", [str(i) for i in tr.check(worse, exports=[n])] == [str(i) for i in BASE.check(worse.data, exports=[n])])

    # the program layers' own fixtures and harnesses, unchanged, on this backend
    for name, exe, args, kw in (("modules", "gcc_O2", [2000], {}), ("imports", "gcc_O2", [2000], {}), ("heap", "gcc_O3", [1000], {"heap_size": 1 << 20})):
        mod, d = layer(name), ROOT / name
        prog = mod.Program(d / f"build/{exe}.exe", backend=tr, **kw)
        api = re.findall(r"^API .*?(\w+)\(", (d / "fixture.h").read_text(), re.M)
        if name == "modules":                       # its list leaves out the functions it wants refused
            api = ast.literal_eval(re.search(r"^OWN = (\[.*?\])", (d / "test_modules.py").read_text(), re.M)[1])
        entries = [n for n in api if n in prog.image.exports and not n.startswith("im_unknown")]
        plan = prog.plan(entries)
        expect(f"{name} fixture: plan", plan.complete, plan.refused)
        obj = prog.compile(list(plan.units.values()), B / f"own_{name}.units" / "all.o")
        prog.link([obj], B / f"own_{name}", entries=entries, prefix="tr_", c_files=[d / "harness.c", d / "build/native.o"])
        r = sh(B / f"own_{name}", d / f"build/{exe}.exe", *args)
        print(f"  {name} fixture: {(r.stdout or r.stderr[-200:]).strip().split('/')[-1]} ({len(plan.units)} functions)", flush=True)
        expect(f"{name} fixture: native comparison", r.returncode == 0, r)
    prog = tr.program(ROOT / "wide-entry/build/fixture_O2.exe", max_args=32)
    names = ["std_sum8", "wide_sum16", "wide_sum32", "wide_mix16", "wide_shadow_align", "wide_recurse", "wide_buffer_mix", "wide_tail_20", "wide_oob_buf", "wide_read_slot15"]
    plan = prog.plan(names)
    obj = prog.compile(list(plan.units.values()), B / "own_wide.units" / "all.o")
    prog.link([obj], B / "own_wide", entries=["std_sum8"], wide_entries=names, prefix="we_", c_files=[ROOT / "wide-entry/harness.c", ROOT / "wide-entry/build/ref.o"])
    r = sh(B / "own_wide", ROOT / "wide-entry/build/fixture_O2.exe", "all", 200)
    print(f"  wide-entry fixture: {r.stdout.strip()}", flush=True)
    expect("wide-entry fixture: native comparison", plan.complete and r.returncode == 0, r)


def main():
    parts = {"whole": whole, "programs": programs, "refuse": refuse, "regress": regress}
    for name in sys.argv[1:] or parts:
        before = passed, failed
        print(f"== {name}", flush=True)
        if name == "regress":
            global BASE
            BASE = layer("address_values")              # a separate copy without this layer
        parts[name]()
        print(f"== {name}: {passed - before[0]} passed, {failed - before[1]} failed", flush=True)
    return int(failed > 0)


if __name__ == "__main__":
    raise SystemExit(main())
