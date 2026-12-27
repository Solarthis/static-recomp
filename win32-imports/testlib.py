"""What the test programs share: fixtures, import libraries, builds and counting. Used by test_win32_imports.py."""
import concurrent.futures
import pathlib
import re
import subprocess
import sys
import threading

HERE = pathlib.Path(__file__).resolve().parent
ROOT, B = HERE.parent, HERE / "build"
sys.path.insert(0, str(HERE))
import win32_imports as wi  # noqa: E402

REF = ["-O2", "-Wall", "-Wextra", "-Werror", "-pthread"]
SAN = ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
API = re.findall(r"^API .*?(\w+)\(", (HERE / "fixture.h").read_text(), re.M)
ENTRIES = [n for n in API]
IMPORTED = {n for _, n in wi.ADDED} | {"malloc", "free", "realloc", "memcpy", "strlen"}
BACKENDS = {"dispatch": "dispatch/dispatch.py", "vector_extra": "vector-extra/vector_extra.py", "address_values": "address-values/address_values.py",
            "object_calls": "object-calls/object_calls.py", "leaf_entries": "leaf-entries/leaf_entries.py", "tls_runtime": "tls-runtime/tls_runtime.py",
            "thread_local": "thread-local/thread_local.py"}
LOADING, COUNT = threading.Lock(), threading.Lock()
passed = failed = 0


def expect(name, ok, info=""):
    global passed, failed
    with COUNT:
        passed, failed = passed + bool(ok), failed + (not ok)
    if not ok:
        print(f"  FAIL {name}: {str(info)[:900]}", flush=True)
    return bool(ok)


def run(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, errors="replace", **kw)


def must(*cmd):
    r = run(*cmd)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {r.stderr[-1500:]}")


def program(source, **options):
    if options.get("backend") in BACKENDS:
        options["backend"] = ROOT / BACKENDS[options["backend"]]
    with LOADING:                                       # loading a backend changes sys.modules for a moment
        return wi.Program(source, **options)


# ---- import libraries: which DLL each function comes from ----
def dll_for(name, flavour):
    dlls = sorted(d for d, n in wi.SUPPORTED if n == name)
    wanted = {"classic": ("kernel32.dll", "vcruntime140.dll", "ucrtbase.dll"), "msvcrt": ("kernel32.dll", "msvcrt.dll")}.get(flavour)
    if wanted:
        return next(d for d in wanted if d in dlls)
    sets = [d for d in dlls if d.startswith("api-ms-win-")]
    return sets[sum(map(ord, name)) % len(sets)]        # both versions of an API set are used


def import_libraries(names, flavour, folder, tool):
    """One library per DLL from our own .def files, for GNU ld or for lld-link."""
    folder.mkdir(parents=True, exist_ok=True)
    groups = {}
    for n in sorted(names):
        groups.setdefault(dll_for(n, flavour) if isinstance(flavour, str) else flavour[n], []).append(n)
    libs = []
    for number, (dll, members) in enumerate(groups.items()):
        d = folder / f"{number}_{dll}.def"
        d.write_text(f"LIBRARY {dll}\nEXPORTS\n" + "\n".join(members) + "\n")
        lib = d.with_name(d.stem + (".lib" if tool == "msvc" else ".a"))
        if tool == "msvc":
            must("lld-link", "/lib", "/nologo", f"/def:{d}", "/machine:x64", f"/out:{lib}")
        else:
            must("x86_64-w64-mingw32-dlltool", "-d", d, "-l", lib, "-m", "i386:x86-64")
        libs.append(lib)
    return libs


def float_cases():
    """float_cases.h: texts with the exact bits of the nearest double and float, worked out with fractions."""
    from fractions import Fraction

    def bits(v, mant, emin, emax, width):                # nearest, ties to even; v >= 0
        if v == 0:
            return 0
        e = v.numerator.bit_length() - v.denominator.bit_length()
        if Fraction(2) ** e > v:
            e -= 1
        e = max(e, emin)
        n = round(v / Fraction(2) ** (e - mant))         # Python rounds halves to even
        out = n + ((e - emin) << mant) if n >= 1 << mant or e > emin else n
        return min(out, (2 * emax + 1) << mant)

    both = lambda v: (bits(v, 52, -1022, 1023, 64), bits(v, 23, -126, 127, 32))  # noqa: E731
    out = []

    def case(text, v, used=None, neg=False, special=None):
        d, f = special or both(v)
        out.append((text, d | neg << 63, f | neg << 31, len(text) if used is None else used))

    def decimal(v):                                      # a dyadic fraction written out completely
        s = v.denominator.bit_length() - 1
        n = str(v.numerator * 5 ** s).rjust(s + 1, "0")
        return n[:-s] + "." + n[-s:] if s else n

    two = Fraction(2)
    for mant, emin in ((52, -1022), (23, -126)):
        low = two ** (emin - mant)
        for v in (low / 2, low * 3 / 2, 1 + two ** (-mant - 1), 1 + 3 * two ** (-mant - 1), two ** emin - low / 2):
            t = decimal(v)                               # exactly between two numbers, then a little more or less
            case(t, v)
            if "." in t:
                case(t + "0" * 300 + "1", v + Fraction(1, 10 ** (len(t) - t.index(".") + 300)))
                case("-" + t, v, neg=True)
    big = two ** 1024 - two ** 970
    case(str(big), big), case(str(big - 1), big - 1), case(str(2 ** 128 - 2 ** 103), two ** 128 - two ** 103), case(str(2 ** 128 - 2 ** 103 - 1), two ** 128 - two ** 103 - 1)
    case("9007199254740993", Fraction(9007199254740993)), case("16777217", Fraction(16777217)), case("0.1", Fraction(1, 10)), case("1e23", Fraction(10) ** 23)
    case("0." + "0" * 900 + "1e901", Fraction(1)), case("1" + "0" * 900 + "e-900", Fraction(1)), case("0" * 900 + "7", Fraction(7)), case("1e-400", Fraction(0)), case("0e999999999999999999999", Fraction(0))
    inf, nan = (0x7FF << 52, 0xFF << 23), (0x7FF8 << 48, 0x7FC00000)
    case("1e400", 0, special=inf), case("-1e99999999999999999999", 0, neg=True, special=inf), case(" \t+INF", 0, special=inf), case("-iNfInItYx", 0, 9, True, inf), case("infinit", 0, 3, special=inf)
    case("nan", 0, special=nan), case("-NaN", 0, neg=True, special=nan), case("nan(ind)", 0, special=nan), case("-nan(a_9)b", 0, 9, True, nan), case("nan(a-9)", 0, 3, special=nan), case("nan(12", 0, 3, special=nan)
    case("0x1.8p1", Fraction(3)), case("0X.8P-1", Fraction(1, 4)), case("0x", Fraction(0), 1), case("0x.p1", Fraction(0), 1), case("0x1p", Fraction(1), 3), case("0x1.p+", Fraction(1), 4), case("-0x0p5", Fraction(0), neg=True)
    case("0x1.00000000000008p0", 1 + two ** -53), case("0x1.00000000000008" + "0" * 900 + "1p0", 1 + two ** -53 + two ** -4000), case("0x1.000001p0", 1 + two ** -24), case("0x1p-1075", two ** -1075), case("0x1.8p-1075", 3 * two ** -1076), case("0x1p1024", 0, special=inf)
    case("1e", Fraction(1), 1), case("1e+", Fraction(1), 1), case("1.e2", Fraction(100)), case(".5.5", Fraction(1, 2), 2), case("1,5", Fraction(1), 1), case("1d5", Fraction(1), 1), case("-0", Fraction(0), neg=True)
    for t in ("", ".", "+", "-.", "e5", "+-1", " ", "in", "x"):
        case(t, Fraction(0), 0)
    text = "typedef struct { const char *text; uint64_t d; uint32_t f, used; } FloatCase;\nstatic const FloatCase k_float_cases[] = {\n"
    text += "".join('    {"%s", 0x%xULL, 0x%xu, %d},\n' % (t.replace("\t", "\\t"), d, f, u) for t, d, f, u in out) + "};\n"
    (B / "float_cases.h").write_text(text)
    return len(out)


def gcc(name, source, libs, *flags, entry="start"):
    out = B / f"{name}.exe"
    must("x86_64-w64-mingw32-gcc", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off", "-nostdlib", "-s", "-fno-reorder-blocks-and-partition",
         f"-Wl,-e,{entry},--dynamicbase,--no-insert-timestamp", *flags, source, *libs, "-o", out)
    return out


def msvc(name, source, libs, *flags, entry="start", base=None, objects=(), dll=False):
    out, obj = B / f"{name}.{'dll' if dll else 'exe'}", B / f"{name}.obj"
    must("clang", "-target", "x86_64-pc-windows-msvc", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off",
         "-fasynchronous-unwind-tables", *flags, "-c", source, "-o", obj)
    must("lld-link", "/nologo", "/timestamp:0", "/nodefaultlib", "/dynamicbase", *(["/dll", "/noentry"] if dll else [f"/entry:{entry}", "/subsystem:console", "/noimplib"]),
         *([f"/base:{base:#x}"] if base else []), f"/out:{out}", obj, *objects, *libs)
    return out


def mingw_library(name):
    return run("x86_64-w64-mingw32-gcc", f"-print-file-name=lib{name}.a").stdout.strip()


# Real import libraries of MinGW, plus our own for the functions that Windows headers define inline.
INLINE = {"hypotf", "ldexpf", "frexpf", "wmemcpy", "wmemmove", "wmemcmp", "wmemset", "wmemchr"}


def fixture(name):
    src = HERE / "fixture.c"
    if name == "gcc_classic":
        return gcc(name, src, import_libraries(IMPORTED, "classic", B / "lib_classic", "gnu"), "-O2")
    if name == "gcc_msvcrt":
        return gcc(name, src, import_libraries(IMPORTED, "msvcrt", B / "lib_msvcrt", "gnu"), "-O3", "-march=haswell")
    if name == "gcc_mingw":
        return gcc(name, src, [*import_libraries(INLINE, "apiset", B / "lib_inline", "gnu"), mingw_library("ucrt"), mingw_library("kernel32")], "-O1")
    if name == "clang_apiset":
        return msvc(name, src, import_libraries(IMPORTED, "apiset", B / "lib_apiset", "msvc"), "-O2", "-DDIRECT", base=0x210000000000)
    raise KeyError(name)


# ---- native programs ----
def grouped(prog, units, folder, flags=(), size=40):
    units = list(units)
    parts = [units[i:i + size] for i in range(0, len(units), size)]
    return [prog.compile(p, folder / f"part{n}.o", flags=flags) for n, p in enumerate(parts)]


def references(tag, flags):
    """The native side, compiled once per set of flags."""
    out = []
    for n in ("fixture", "ref_win32"):
        o = B / f"native_{n}{tag}.o"
        must("clang", "-std=c11", *REF, *flags, "-fno-builtin", "-ffp-contract=off", "-c", HERE / f"{n}.c", "-o", o)
        out.append(o)
    return out


def finish():
    print(f"  {passed}/{passed + failed} checks passed", flush=True)
    return failed != 0


__all__ = [n for n in dir() if not n.startswith("_")]
