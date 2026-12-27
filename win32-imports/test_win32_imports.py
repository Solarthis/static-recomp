"""Tests for win32_imports.py: test_win32_imports.py PART..., parts: programs backends broken refuse regress. Run through run.sh."""
import hashlib
import json
import re
import shutil

import testlib as t
from testlib import B, ENTRIES, HERE, ROOT, SAN, expect, fixture, grouped, program, run, wi

MB = 1 << 20
HARNESS = [HERE / "harness.c"]
CORE = "api-ms-win-core-"
# Written out from the task, not taken from the table under test: category -> names, and the API sets they must be known in.
REQUIRED = {
    ("api-ms-win-crt-math-l1-1-0.dll",): """fmin fminf fmax fmaxf fma fmaf copysign copysignf _copysign _copysignf _chgsign _chgsignf cbrt cbrtf hypot hypotf log2 log2f
        exp2 exp2f expm1 expm1f log1p log1pf acosh acoshf asinh asinhf atanh atanhf rint rintf nearbyint nearbyintf lrint lrintf llrint llrintf ldexpf frexpf scalbn scalbnf
        nextafter nextafterf _finite _finitef _isnan _isnanf _dclass _fdclass""",
    ("api-ms-win-crt-string-l1-1-0.dll",): """strcmp strncmp strcpy strncpy strcat strncat strnlen strspn strcspn strpbrk _stricmp _strnicmp wcslen wcscmp wcsncmp wcscpy wcsncpy
        wcsnlen wmemcpy wmemmove wmemcmp wmemset wmemchr _strdup _wcsdup""",
    ("api-ms-win-crt-private-l1-1-0.dll", "vcruntime140.dll"): "strchr strrchr strstr wcschr wcsrchr wcsstr",
    ("api-ms-win-crt-utility-l1-1-0.dll",): "abs labs llabs",
    ("api-ms-win-crt-convert-l1-1-0.dll",): "atoi atol atoll strtol strtoul strtoll strtoull strtod strtof",
    ("api-ms-win-crt-heap-l1-1-0.dll",): "_msize _recalloc _aligned_malloc _aligned_free _aligned_realloc",
    (CORE + "heap-l1-1-0.dll", CORE + "heap-l1-2-0.dll"): "GetProcessHeap HeapAlloc HeapReAlloc HeapFree HeapSize HeapValidate",
    (CORE + "processthreads-l1-1-0.dll", CORE + "processthreads-l1-1-1.dll"): "TlsAlloc TlsFree TlsGetValue TlsSetValue GetCurrentThreadId GetCurrentProcessId",
    (CORE + "errorhandling-l1-1-0.dll",): "GetLastError SetLastError",
    (CORE + "synch-l1-1-0.dll", CORE + "synch-l1-2-0.dll"): """InitializeSRWLock AcquireSRWLockExclusive TryAcquireSRWLockExclusive ReleaseSRWLockExclusive AcquireSRWLockShared
        TryAcquireSRWLockShared ReleaseSRWLockShared InitializeCriticalSection InitializeCriticalSectionAndSpinCount InitializeCriticalSectionEx EnterCriticalSection
        TryEnterCriticalSection LeaveCriticalSection DeleteCriticalSection""",
    (CORE + "profile-l1-1-0.dll",): "QueryPerformanceFrequency QueryPerformanceCounter",
    (CORE + "sysinfo-l1-1-0.dll",): "GetTickCount GetTickCount64"}


def build(name, exe, options, flags, single=False, scan=False):
    """Plan, compile and link the main fixture; returns the program path."""
    prog = program(exe, **options)
    plan = prog.plan(ENTRIES)
    found = {u.imported.split("!")[1] for u in plan.units.values() if isinstance(u, wi.ImportUnit)}
    expect(f"{name}: plan is complete", plan.complete and not any(u.conditional for u in plan.units.values()), plan.refused)
    expect(f"{name}: every import is used", {n for _, n in wi.ADDED} <= found, {n for _, n in wi.ADDED} - found)
    units, folder = plan.units.values(), B / f"{name}.units"
    objects = prog.compile_each(units, folder, flags=flags) if single else grouped(prog, units, folder, flags)
    tag = "_san" if flags == SAN else "_tsan" if flags else ""
    native = [B / f"native_{n}{tag}.o" for n in ("fixture", "ref_win32")]
    if not all(p.exists() for p in native):
        native = t.references(tag, flags)
    extra = [*flags, "-pthread", f"-I{B}", *(["-DMONOTONIC"] if options.get("clock_mode") == "monotonic" else [])]
    out = B / name
    if scan:                                                  # the runtime object is replaced by one that contains the scan
        folder = B / f"{name}.support"
        _, entries = prog.support(folder, ENTRIES, prefix="tr_", flags=flags)
        shutil.copy(HERE / "scan.c", folder / "scan.c")
        t.must("clang", *prog.CFLAGS, "-c", *flags, folder / "scan.c", "-o", folder / "scan.o")
        t.must("clang", *prog.CFLAGS, *extra, "-DSCAN", f'-DTRANSLATED_H="{folder / "entries.h"}"', *HARNESS, *native, *objects, entries, folder / "scan.o", "-lm", "-o", out)
    else:
        m = prog.link(objects, out, entries=ENTRIES, prefix="tr_", c_files=[*HARNESS, *native], flags=extra)
        w = m["win32_imports"]
        expect(f"{name}: manifest", w["clock_mode"] == prog.clock_mode and m["heap"]["size"] == prog.heap_size and json.loads((B / f"{name}.json").read_text()) == m, w)
    return out


def compare(name, exe, options=None, flags=(), rounds=100, **how):
    out = build(name, exe, options or {}, list(flags), **how)
    r = run(out, exe, rounds, timeout=300)
    print((r.stdout + re.sub(r"(?m)^maybe .*\n", "", r.stderr)[-1500:]).replace(str(B) + "/", "").rstrip(), flush=True)
    expect(f"{name}: native comparison", r.returncode == 0 and " passed" in r.stdout and "Sanitizer" not in r.stderr, r)
    return out


def scan_twice(app, exe, rounds):
    """What scan.c calls "maybe": an address of this process differs between two runs, a coincidence does not."""
    seen = []
    for _ in range(2):
        lines = re.findall(r"^maybe (.*) (0x\w+)$", run(app, exe, rounds, timeout=300).stderr, re.M)
        seen.append(dict(lines))
    moved = [k for k in seen[0] if k in seen[1] and seen[0][k] != seen[1][k]]
    print(f"  scan: {len(seen[0])} and {len(seen[1])} unaligned candidates in two runs, moved with the program: {moved}")
    expect("scan: only the planted unaligned address moves", len(moved) >= 1 and {k.split()[0] for k in moved} == {"5"}, seen)


def programs():
    exe = {n: fixture(n) for n in ("gcc_classic", "gcc_msvcrt", "gcc_mingw", "clang_apiset")}
    for name, path in exe.items():
        listed = wi.imports(path)
        dlls = {i["dll"] for i in listed}
        expect(f"{name}: real import table", all(i["supported"] for i in listed) and len(listed) >= 135, listed)
        expect(f"{name}: DLLs", {"gcc_classic": dlls == {"kernel32.dll", "vcruntime140.dll", "ucrtbase.dll"}, "gcc_msvcrt": dlls == {"kernel32.dll", "msvcrt.dll"}}.get(
            name, len([d for d in dlls if d.startswith("api-ms-win-crt-")]) == 6), dlls)
    sets = {i["dll"] for i in wi.imports(exe["clang_apiset"])}
    expect("clang_apiset: every API set is used", sets == {d for d, _ in wi.SUPPORTED if d.startswith("api-ms-win-")}, sets)
    compare("gcc_classic", exe["gcc_classic"], {"heap_size": MB}, rounds=300, single=True)
    compare("clang_apiset", exe["clang_apiset"], {"heap_size": MB}, rounds=60, scan=True)
    scan_twice(B / "clang_apiset", exe["clang_apiset"], 60)
    compare("gcc_msvcrt", exe["gcc_msvcrt"], rounds=100)
    compare("gcc_mingw_base", exe["gcc_mingw"], {"optimize": False, "heap_size": MB}, rounds=60)
    compare("gcc_mingw_monotonic", exe["gcc_mingw"], {"clock_mode": "monotonic", "heap_size": 4 * MB}, rounds=40)
    compare("gcc_classic_san", exe["gcc_classic"], {"heap_size": MB}, SAN, rounds=40)
    compare("clang_apiset_san", exe["clang_apiset"], {"heap_size": 4 * MB}, SAN, rounds=40)
    compare("gcc_classic_tsan", exe["gcc_classic"], {"heap_size": MB}, ["-O1", "-fsanitize=thread"], rounds=16)
    mistakes(exe["gcc_classic"])


BLOCK, ALIGNED, STR, STO = "that is not a live heap block", "that _aligned_malloc did not return", "load outside a live heap block", "store outside a live heap block"
POWER, SRW, CS, CONST = "alignment is not a power of two", "SRWLOCK address is NULL or not aligned", "does not hold an initialized CRITICAL_SECTION", "read-only section"
MISTAKES = {
    "free_aligned": BLOCK, "aligned_free_malloc": ALIGNED, "aligned_free_twice": ALIGNED, "aligned_free_inside": ALIGNED, "aligned_free_wild": ALIGNED, "realloc_aligned": BLOCK,
    "recalloc_aligned": BLOCK, "msize_aligned": BLOCK, "msize_null": BLOCK, "aligned_realloc_malloc": ALIGNED, "aligned_realloc_other": "another alignment",
    "alignment_0": POWER, "alignment_3": POWER, "alignment_48": POWER, "alignment_huge": POWER, "heapfree_aligned": BLOCK, "heapfree_twice": BLOCK, "heaprealloc_aligned": BLOCK,
    "heaprealloc_freed": BLOCK, "heap_flags": "unsupported flags", "heap_exceptions": "HEAP_GENERATE_EXCEPTIONS", "free_heap_handle": BLOCK, "read_heap_handle": "load outside",
    "read_past_aligned": STR, "read_before_aligned": STR, "write_before_aligned": STO, "read_freed_aligned": STR, "read_shrunk": STR,
    "strcpy_overflow": STO, "strcat_overflow": STO, "strncpy_overflow": STO, "strcpy_rdata": CONST, "strcpy_null": "store outside", "strcmp_null": "load outside", "strchr_no_end": STR,
    "strnlen_too_far": STR, "strdup_no_end": STR, "strdup_wild": "load outside", "wcslen_odd_end": STR, "wcscpy_rdata": CONST, "wmemset_overflow": STO, "wmemcpy_wraps": "wraps around",
    "strtol_base_1": "invalid base", "strtol_base_37": "invalid base", "strtol_null": "load outside", "strtol_end_rdata": CONST, "strtod_end_wild": "store outside", "strtod_no_end": STR,
    "qpc_rdata": CONST, "qpc_null": "store outside", "qpf_block_end": STO,
    "srw_null": SRW, "srw_unaligned": SRW, "srw_rdata": CONST, "srw_code": "load outside", "srw_garbage": "does not hold an SRWLOCK", "srw_unlock_free": "not held exclusively",
    "srw_unlock_twice": "not held exclusively", "srw_unlock_shared": "not held exclusively", "srw_unshare_free": "not held shared", "srw_unshare_exclusive": "not held shared",
    "srw_lock_twice": "deadlock", "srw_lock_shared": "deadlock", "srw_share_exclusive": "deadlock", "srw_freed": STR,
    "cs_never": CS, "cs_leave_free": "LeaveCriticalSection of a section that is not held", "cs_leave_twice": "LeaveCriticalSection of a section that is not held",
    "cs_delete_held": "DeleteCriticalSection of a section that is held", "cs_delete_twice": CS, "cs_enter_deleted": CS, "cs_init_held": "initialization of a CRITICAL_SECTION that is held",
    "cs_init_rdata": CONST, "cs_init_short": STO, "cs_init_null": "CRITICAL_SECTION address", "cs_init_unaligned": "CRITICAL_SECTION address", "cs_moved": CS, "cs_token": CS,
    "cs_depth": "was overwritten", "cs_reset": CS, "cs_other_instance": CS}


def mistakes(exe):
    known = set(re.findall(r'IS\("(\w+)"\)', (HERE / "harness.c").read_text()))
    expect("every mistake is in the list", known == MISTAKES.keys(), known ^ MISTAKES.keys())
    for app in ("gcc_classic", "gcc_classic_san"):
        for name, text in MISTAKES.items():
            r = run(B / app, exe, "bad", name)
            expect(f"{app}: {name} stops", r.returncode == -6 and text in r.stderr and not r.stdout and "Sanitizer" not in r.stderr, (r.returncode, r.stdout, r.stderr))
    print(f"  {len(MISTAKES)} kinds of misuse stop with their own message in two builds")


def backends():
    exe = fixture("gcc_classic") if not (B / "gcc_classic.exe").exists() else B / "gcc_classic.exe"
    for name in t.BACKENDS:
        compare(f"on_{name}", exe, {"backend": name, "heap_size": MB}, rounds=16)
    for name in ("leaf_entries", "tls_runtime"):
        compare(f"on_{name}_san", exe, {"backend": name, "heap_size": MB}, SAN, rounds=8)

    def small(name, image, options, entries, harness, flags=()):
        prog = program(image, **options)
        plan = prog.plan(entries)
        if not expect(f"{name}: plan", plan.complete, plan.refused):
            return None
        prog.link(grouped(prog, plan.units.values(), B / f"{name}.units", flags), B / name, entries=entries, prefix="tr_", c_files=[HERE / harness], flags=list(flags))
        r = run(B / name, image)
        print("  " + name + ": " + r.stdout.strip())
        expect(f"{name}: runs", r.returncode == 0 and "Sanitizer" not in r.stderr, r)
        return B / name

    libs = t.import_libraries(t.IMPORTED, "apiset", B / "lib_backends", "msvc")
    leaf = t.msvc("leaf", HERE / "fixture_leaf.c", libs, "-O2")
    expect("leaf callbacks need leaf-entries", not program(leaf).plan(["lf_run"]).complete)
    for flags in ((), SAN):
        small("leaf" + "_san" * bool(flags), leaf, {"backend": "leaf_entries"}, ["lf_run", "start"], "harness_leaf.c", flags)
    t.must("clang", "-target", "x86_64-pc-windows-msvc", "-c", HERE / "tls_dir.S", "-o", B / "tls_dir.obj")
    tls = t.msvc("tls", HERE / "fixture_tls.c", libs, "-O2", dll=True, objects=[B / "tls_dir.obj"])
    for flags in ((), SAN):
        app = small("tls" + "_san" * bool(flags), tls, {"backend": "tls_runtime"}, ["tl_add", "tl_ids"], "harness_tls.c", flags)
        if app:
            r = run(app, tls, "early")
            expect("an entry before the TLS callbacks stops", r.returncode == -6 and "trap" in r.stderr, r)


# One deliberate fault each, in the C text of the layer: the comparison with the native model must fail.
FAULTS = {
    "NaN keeps its signalling bit": ("_HELPERS", "return b | 0x00400000u;", "return b;"),
    "lrint out of range saturates": ("_HELPERS", "? (uint32_t)(int32_t)r : 0x80000000u", "? (uint32_t)(int32_t)r : 0x7FFFFFFFu"),
    "strncpy does not fill up": ("_HELPERS", "if (v) { v = X64MI_CH(s); s += w; } x64", "if (!v) break; v = X64MI_CH(s); s += w; x64"),
    "case folding one letter short": ("_HELPERS", "v - 'A' < 26 ? v + 32", "v - 'A' < 25 ? v + 32"),
    "strtol overflow wraps": ("_HELPERS", "if (over || v > limit) {", "if (over > 1 || v > limit) {"),
    "strtod forgets later digits": ("_HELPERS", "else if (more) {", "else if (0 && more) {"),
    "HeapReAlloc copies one byte less": ("_RUNTIME", "memcpy(win32_bytes(h, p), win32_bytes(h, addr), (size_t)(old < size ? old : size));\n        X64M(heap_free)",
                                         "memcpy(win32_bytes(h, p), win32_bytes(h, addr), (size_t)(old < size ? old : size) - (old > 0 && size > 0));\n        X64M(heap_free)"),
    "aligned block at a multiple of 16": ("_RUNTIME", "align < 16 ? 1 : align / 16;", "1;"),
    "_aligned_free loses count": ("_RUNTIME", "inst->heap->blocks--; inst->heap->bytes -= heap_head(inst->heap, g)->size;\n    heap_release_chunk", "inst->heap->bytes -= heap_head(inst->heap, g)->size;\n    heap_release_chunk"),
    "a used TLS slot keeps its value": ("_RUNTIME", "w->tls_used[i] = 1; w->tls[i] = 0;", "w->tls_used[i] = 1;", "*v = 0; inst->win->tls_used[slot] = 0;", "inst->win->tls_used[slot] = 0;"),
    "TlsGetValue keeps the last error": ("_RUNTIME", "    inst->win_error = 0;                 ", "                 "),
    "one TLS slot less": ("_RUNTIME", f"#define WIN32_TLS_SLOTS {wi.TLS_SLOTS}u", f"#define WIN32_TLS_SLOTS {wi.TLS_SLOTS - 1}u"),
    "a reset keeps the Win32 state": ("_RUNTIME", "    inst->win = NULL; inst->win_error = 0; inst->win_clock = 0;", "    inst->win = NULL; inst->win_clock = 0;"),
    "last shared reader stays": ("_RUNTIME", "next = readers == 1 ? 0 : v - 16;", "next = v - 16;"),
    "critical section shows a wrong depth": ("_RUNTIME", "CS_DEPTH, e->depth, 4);", "CS_DEPTH, e->depth != 0, 4);"),
}


def broken():
    exe = fixture("gcc_classic") if not (B / "gcc_classic.exe").exists() else B / "gcc_classic.exe"
    native = t.references("", [])
    caught = 0
    for number, (what, (place, *changes)) in enumerate(FAULTS.items()):
        good = getattr(wi, place)
        try:
            text = good
            for old, new in zip(changes[::2], changes[1::2]):
                text = wi.md._swap(text, old, new)
            setattr(wi, place, text)
            prog, app = program(exe, heap_size=MB), B / f"broken{number}"
            prog.link(grouped(prog, prog.plan(ENTRIES).units.values(), B / f"broken{number}.units", ["-O0"]), app, entries=ENTRIES, prefix="tr_",
                      c_files=[*HARNESS, *native], flags=["-pthread", f"-I{B}"])
        finally:
            setattr(wi, place, good)
        r = run(app, exe, 16, timeout=60)
        caught += expect(f"noticed: {what}", r.returncode == 1 and "FAIL" in r.stdout or r.returncode == -6 and "trap" in r.stderr, (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    print(f"  {caught} of {len(FAULTS)} deliberate faults are noticed")


# ---------------------------------------------------------------- refusals
def codes(plan):
    return {i.code for v in plan.refused.values() for i in v}


def tiny(name, code, flavour, *flags, entry="f"):
    (B / f"{name}.c").write_text(code)
    return t.gcc(name, B / f"{name}.c", t.import_libraries(list(flavour), flavour, B / f"lib_{name}", "gnu"), "-O2", *flags, entry=entry)


def caller(names):
    return "".join(f"unsigned long long {n}(unsigned long long);\n__declspec(dllexport) unsigned long long f{'' if i == 0 else i}(unsigned long long x) {{ return {n}(x) + 1; }}\n"
                   for i, n in enumerate(names))


def names():
    for dlls, text in REQUIRED.items():
        classic = ("kernel32.dll",) if dlls[0].startswith(CORE) else ("ucrtbase.dll", "msvcrt.dll")
        for n in text.split():
            missing = [d for d in (*dlls, *classic) if (d, n) not in wi.ADDED]
            expect(f"{n} is mapped", not missing, missing)
    required = {n for text in REQUIRED.values() for n in text.split()}
    expect("nothing else was added", required == {n for _, n in wi.ADDED}, required ^ {n for _, n in wi.ADDED})
    for number, dll in enumerate(sorted({d for d, _ in wi.SUPPORTED})):        # each pair in a real import table
        own = sorted(n for d, n in wi.SUPPORTED if d == dll)
        code = "".join(f"void {n}(void);\n__declspec(dllexport) void go_{n}(void) {{ {n}(); }}\n" for n in own)
        exe = tiny(f"dll{number}", code, {n: dll.upper() if number % 2 else dll for n in own}, entry="go_" + own[0])
        prog = program(exe, backend="dispatch")
        plan, listed = prog.plan([f"go_{n}" for n in own]), {(i.dll, i.name) for i in prog.imports.values()}
        expect(f"{dll}: all {len(own)} functions", plan.complete and listed == {(dll, n) for n in own} and all(i.supported for i in prog.imports.values()), plan.refused)


UNKNOWN = {"VirtualAlloc": "kernel32.dll", "CreateThread": "kernel32.dll", "Sleep": "kernel32.dll", "HeapCreate": "kernel32.dll", "FlsAlloc": "kernel32.dll", "InitOnceExecuteOnce": "kernel32.dll",
           "_errno": "ucrtbase.dll", "_aligned_offset_malloc": "ucrtbase.dll", "_expand": "ucrtbase.dll", "strtok": "ucrtbase.dll", "wcscat": "ucrtbase.dll", "exit": "api-ms-win-crt-runtime-l1-1-0.dll",
           # known functions in the wrong place
           "HeapAlloc": "ucrtbase.dll", "HeapFree": "user32.dll", "TlsAlloc": "api-ms-win-core-heap-l1-1-0.dll", "strcpy": "kernel32.dll", "strcmp": "vcruntime140.dll", "GetLastError": "kernel32.dll.dll",
           "GetTickCount": "api-ms-win-core-sysinfo-l1-2-9.dll", "heapalloc": "kernel32.dll"}


def refuse():
    names()
    good = {"GetTickCount64": "KERNEL32.dll"}
    prog = program(tiny("unknown", caller([*good, *UNKNOWN]), {**good, **UNKNOWN}))
    expect("a known import next to unknown ones", prog.plan(["f"]).complete)
    for i, (n, dll) in enumerate(UNKNOWN.items(), 1):
        plan = prog.plan([f"f{i}"])
        expect(f"{dll}!{n} is refused", codes(plan) == {wi.IMPORT_ISSUE} and f"{dll}!{n} has no native mapping" in str(plan.refused), plan.refused)
        expect(f"{dll}!{n} is listed as unsupported", [s.supported for s in prog.imports.values() if (s.dll, s.name) == (dll, n)] == [False])
    plan = prog.plan(["f1"])
    folder = B / "unknown.units"
    try:
        prog.link(grouped(prog, plan.units.values(), folder), B / "must_not_exist", entries=["f1"])
        expect("an unknown import cannot be linked", False)
    except wi.LinkError as exc:
        expect("an unknown import cannot be linked", plan.refused and set(exc.missing) & set(plan.refused) and not list(B.glob("must_not_exist*")), (exc, plan.refused))
    prog = program(tiny("ordinal", caller(["HeapFree", "HeapSize"]), {"HeapFree @77 NONAME": "kernel32.dll", "HeapSize": "kernel32.dll"}))
    expect("an ordinal is refused", codes(prog.plan(["f"])) == {wi.IMPORT_ISSUE} and "ordinal" in str(prog.plan(["f"]).refused) and prog.plan(["f1"]).complete, prog.plan(["f"]).refused)
    # delay-loaded imports have their own table, which nothing here reads
    (B / "delay.c").write_text(caller(["GetTickCount64"]) + "void *__delayLoadHelper2(void *a, void *b) { return a ? b : a; }\n")
    libs = t.import_libraries(["GetTickCount64"], {"GetTickCount64": "kernel32.dll"}, B / "lib_delay", "msvc")
    delay = t.msvc("delay", B / "delay.c", ["/delayload:kernel32.dll", *libs], "-O2", entry="f")
    prog = program(delay)
    expect("a delay-loaded import is refused", not prog.imports and not prog.plan(["f"]).complete, prog.plan(["f"]).units)
    # an import as a value
    code = ("typedef unsigned long long u; __declspec(dllimport) u GetTickCount64(void);\nu (*volatile keep)(void);\n#define API __declspec(dllexport)\n"
            "API void f(void) { keep = GetTickCount64; }\nAPI void *g(void) { return (void *)GetTickCount64; }\nAPI u ok(void) { u (*p)(void) = GetTickCount64; return p() + p() * p(); }\n")
    prog = program(tiny("value", code, {"GetTickCount64": "kernel32.dll"}))
    expect("an import used as a value is refused", not prog.plan(["f"]).complete and not prog.plan(["g"]).complete and prog.plan(["ok"]).complete)

    exe = B / "refuse_classic.exe"
    shutil.copy(fixture_copy(), exe)
    link_time(exe)
    options(exe)


def fixture_copy():
    """This part runs next to `programs`, so it makes its own copy of the main fixture."""
    return t.gcc("refuse_main", HERE / "fixture.c", t.import_libraries(t.IMPORTED, "classic", B / "lib_refuse", "gnu"), "-O2")


def link_time(exe):
    prog = program(exe, heap_size=MB)
    plan = prog.plan(ENTRIES)
    imports = {r: u for r, u in plan.units.items() if isinstance(u, wi.ImportUnit)}
    objects = dict(zip(plan.units, prog.compile_each(plan.units.values(), B / "refuse.units", jobs=1)))
    whole = prog.requirements(list(objects.values()), ENTRIES)
    expect("complete set", not whole.missing and not whole.problems, whole)
    for r, u in list(imports.items())[::9]:
        e = prog.requirements([o for s, o in objects.items() if s != r], ENTRIES)
        expect(f"missing {u.imported} is named", list(e.missing) == [r] and f"import {u.imported}" in str(e), e)
    for what, change in (("clock", {"clock_mode": "monotonic"}), ("heap size", {"heap_size": 2 * MB}), ("max_args", {"max_args": 16})):
        other = program(exe, **{"heap_size": MB, **change})
        expect(f"objects for another {what} do not mix", other.tag != prog.tag and "built for another image" in str(other.requirements(list(objects.values())[:1], [])))
    again = program(exe, heap_size=MB)
    one = again.compile([again.plan(ENTRIES).units[next(iter(imports))]], B / "refuse_again" / "one.o")
    digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()  # noqa: E731
    expect("the same object in another folder", again.tag == prog.tag and digest(one) == digest(objects[next(iter(imports))]))
    # what the native side may call: the runtime of this program, plain memory functions, the math library and the two number readers
    maths = {n for n in REQUIRED[("api-ms-win-crt-math-l1-1-0.dll",)].split() if not n.startswith("_")} | {"rint"}
    allowed = {"memcpy", "memmove", "memset", "bzero", "strtod_l", "strtof_l", "snprintf", "__snprintf_chk", "__memcpy_chk", "__stack_chk_fail", "__stack_chk_guard"} | maths
    seen = set()
    for r, u in imports.items():
        found = {s[1:] for s in run("nm", "-u", objects[r]).stdout.split() if not s.startswith(f"_x64m_{prog.tag}_")}
        seen |= found
        expect(f"{u.imported}: calls only what it may", found <= allowed, found - allowed)
    text = "".join((B / "refuse.units" / f"fn_{r:x}.c").read_text() for r in imports) + prog.runtime_source()
    expect("no lookup at run time", not re.search(r"dlsym|dlopen|NSLookup|_dyld", text))
    print(f"  {len(imports)} import objects refer only to: {' '.join(sorted(seen))}")


def options(exe):
    for bad in ({"clock_mode": "real"}, {"clock_mode": None}, {"heap_size": 100}, {"heap_size": True}, {"max_args": 7}, {"max_args": 65}):
        try:
            program(exe, **bad)
            expect(f"{bad} is refused", False)
        except ValueError:
            expect("option", True)
    # our table is private: the layers below, loaded by anybody else, still refuse these imports
    with t.LOADING:
        for name, path in (("wide_entry", "wide-entry/wide_entry.py"), ("heap", "heap/heap.py")):
            mod = wi.md.load_backend(ROOT / path)
            expect(f"{name}.py alone still refuses HeapAlloc", codes(mod.Program(exe).plan(["wi_words"])) == {"unknown_import"})
    script = HERE / "win32_imports.py"
    r = run("python3", "-B", script, exe, "--plan", "--entry", "start", "--heap-size", MB, "--clock-mode", "monotonic", "--max-args", 16)
    expect("command line: plan", r.returncode == 0 and json.loads(r.stdout)["complete"], r)
    r = run("python3", "-B", script, "--imports", exe)
    expect("command line: imports", r.returncode == 0 and all(i["supported"] for i in json.loads(r.stdout)), r)
    r = run("python3", "-B", script, exe, "--plan", "--clock-mode", "fast")
    expect("command line: bad clock", r.returncode == 2 and "--clock-mode needs" in r.stderr, r)


# ---------------------------------------------------------------- the frozen layers below
def regress():
    ucrt = t.mingw_library("ucrt")

    def layer(folder, name, source, libs, flags, harness, entries, args, options=None, wide=(), prefix="tr_", native_flags=(), defs=(), san=False):
        src = ROOT / folder
        exe = t.gcc(name, src / source, libs, *flags, *defs, entry=entries[0] if folder == "wide-entry" else "start")
        extra = SAN if san else []
        native = B / f"{name}_native.o"
        t.must("clang", "-O2", "-fno-builtin", "-ffp-contract=off", *native_flags, *extra, *defs, "-c", src / source, "-o", native)
        prog = program(exe, **(options or {}))
        if entries == "exports":
            entries = sorted(n for n in prog.image.exports if "unknown" not in n)
        plan = prog.plan([*entries, *wide])
        expect(f"{name}: plan", plan.complete, plan.refused)
        prog.link(grouped(prog, plan.units.values(), B / f"{name}.units", extra), B / name, entries=entries, prefix=prefix, c_files=[src / harness, native],
                  flags=[*extra, *defs], **({"wide_entries": wide} if wide else {}))
        r = run(B / name, exe, *args, timeout=300)
        print(f"  {folder} {name}: " + (r.stdout + r.stderr[-300:]).replace(str(B) + "/", "").strip())
        expect(f"{name}: the harness of {folder}/ passes", r.returncode == 0 and "Sanitizer" not in r.stderr, r)
        return exe, prog

    for name, flags, san in (("imports_O2", ["-O2", "-march=haswell"], False), ("imports_O1_san", ["-O1"], True)):
        exe, prog = layer("imports", name, "fixture.c", [ucrt], flags, "harness.c", "exports", [400 if san else 3000], san=san)
        expect(f"{name}: toupper is still unknown", codes(prog.plan(["im_unknown"])) == {wi.IMPORT_ISSUE})
    for args, text in (("c b0 0 16", "load outside"), ("m 0 b0 8", "store outside"), ("l 0 0 0", "load outside"), ("c b0 0xfffffffffffffff8 64", "wraps around")):
        r = run(B / "imports_O2", B / "imports_O2.exe", 0, *args.split())
        expect(f"imports: {args} stops", r.returncode == -6 and text in r.stderr, r)
    for name, san in (("heap_O3", False), ("heap_O3_san", True)):
        layer("heap", name, "fixture.c", [ucrt], ["-O3", "-march=haswell"], "harness.c", "exports", [500 if san else 2000], {"heap_size": MB}, defs=["-DEXTRA"], san=san)
        for args, text in (("peek 40 1", "load outside a live"), ("free_twice", "free of an address"), ("free_inside 16", "free of"), ("fake_head", "free of"), ("realloc_freed", "realloc of"),
                           ("peek_reset", "load outside"), ("atomic 40", "atomic access outside a live heap block"), ("other_free", "free of")):
            r = run(B / name, B / f"{name}.exe", 0, *args.split())
            expect(f"{name}: {args} stops", r.returncode == -6 and text in r.stderr and not r.stdout, r)
    wide = re.findall(r'"(\w+)"', re.search(r"WIDE_ENTRIES = \[(.*?)\]", (ROOT / "wide-entry" / "test_wide_entry.py").read_text(), re.S).group(1))
    for name, flags, san in (("wide_O2", ["-O2"], False), ("wide_O0_san", ["-O0"], True)):
        exe, prog = layer("wide-entry", name, "fixture_wide.c", [], flags, "harness.c", ["std_sum8"], ["all", 100], wide=wide, prefix="we_", native_flags=["-D__declspec(x)="], san=san)
        for mode in ("trap_arg_count", "trap_buf_too_big", "trap_call_null", "trap_inst_freed", "trap_oob_canary"):
            expect(f"{name}: {mode}", run(B / name, exe, mode).returncode != 0)
        if san:                             # -O0 code addresses its arguments through rbp, which `reach` of the layer below does not see
            continue
        plan = prog.plan(["wide_sum16"])
        try:
            prog.link(grouped(prog, plan.units.values(), B / f"{name}.refuse"), B / f"{name}_not", entries=["wide_sum16"])
            expect(f"{name}: 16 arguments need a wide entry", False)
        except wi.LinkError as exc:
            expect(f"{name}: 16 arguments need a wide entry", "reads more than 8 arguments" in str(exc), exc)


if __name__ == "__main__":
    B.mkdir(exist_ok=True)
    for part in t.sys.argv[1:]:
        {"programs": programs, "backends": backends, "broken": broken, "refuse": refuse, "regress": regress}[part]()
    print(f"{' '.join(t.sys.argv[1:])}: {t.passed} passed, {t.failed} failed", flush=True)
    raise SystemExit(t.failed != 0)
