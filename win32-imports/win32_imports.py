#!/usr/bin/env python3
"""More named imports for ../wide-entry: CRT math, strings, number parsing and heap, and a bounded part of the Win32 core API.

    import win32_imports as wi
    prog = wi.Program("x.exe", clock_mode="deterministic")      # otherwise wide_entry.Program: backend=, heap_size=, max_args=
    plan = prog.plan(["start"])                                 # an import without a mapping is refused: "unknown_import"
    objs = prog.compile_each(plan.units.values(), "out/units")
    prog.link(objs, "out/app", entries=["start"], c_files=["harness.c"], prefix="tr_")
    wi.imports("x.exe")                                         # [{"slot", "dll", "name", "supported"}]

Every import is one more native unit. No DLL is loaded and nothing is looked up by name at run time. Guest memory is only
reached through the checked accesses of the layers below. What the guest gets back is a number, a guest address or one of the
synthetic values defined here, never a host address. All state belongs to one instance and goes away with instance_reset().
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import sys
from typing import Dict, Iterable, List, Tuple

HERE = pathlib.Path(__file__).resolve().parent
API_VERSION = "1.0"
_WIDE_ENTRY_VERSIONS = {"1.0"}
CLOCK_MODES = ("deterministic", "monotonic")

PROCESS_HEAP = 0x7F000001                 # GetProcessHeap(): a handle, not an address
TLS_SLOTS = 1088                          # 64 + 1024, as in Windows
FIRST_ID = 0x1000                         # thread ids without ../tls-runtime; the process id is the same number with bit 30 set
CLOCK_HZ = 10_000_000                     # QueryPerformanceFrequency
CLOCK_START, CLOCK_STEP = 100_000_000, 1000      # deterministic clock: starts at 10 s, every query is 0.1 ms later


def _private_wide_entry():
    """Our own copy of the whole stack: extending its import table does not affect other users of it."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("_win32_imports_wide_entry", HERE.parent / "wide-entry" / "wide_entry.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _WIDE_ENTRY_VERSIONS:
        raise RuntimeError(f"wide-entry API {mod.API_VERSION} has not been reviewed for win32-imports/")
    return mod


we = _private_wide_entry()
hp, im, md = we.hp, we.im, we.md
LinkError, ImportUnit, IMPORT_ISSUE = we.LinkError, im.ImportUnit, im.IMPORT_ISSUE
DEFAULT_HEAP, DEFAULT_MAX_ARGS, DEFAULT_BACKEND = we.DEFAULT_HEAP, we.DEFAULT_MAX_ARGS, we.DEFAULT_BACKEND

# ---------------------------------------------------------------- the table
_CRT = ("ucrtbase.dll", "msvcrt.dll")


def _crt(*sets: str) -> Tuple[str, ...]:
    return (*(f"api-ms-win-crt-{s}-l1-1-0.dll" for s in sets), *_CRT)


def _core(*sets: str) -> Tuple[str, ...]:
    return ("kernel32.dll", *(f"api-ms-win-core-{s}.dll" for s in sets))


_MATH, _STRING, _HEAP, _CONVERT, _UTILITY = map(_crt, ("math", "string", "heap", "convert", "utility"))
_SEARCH = ("vcruntime140.dll", *_crt("private"))           # where the Microsoft runtime keeps strchr and its relatives
_WHEAP, _THREADS = _core("heap-l1-1-0", "heap-l1-2-0"), _core("processthreads-l1-1-0", "processthreads-l1-1-1")
_SYNCH, _PROFILE = _core("synch-l1-1-0", "synch-l1-2-0"), _core("profile-l1-1-0")
_SYSINFO, _ERRORS = _core("sysinfo-l1-1-0"), _core("errorhandling-l1-1-0")

_RET = "X64MI(ret_i)(ctx, {});"
_A, _B, _C, _D = "ctx->rcx", "ctx->rdx", "ctx->r8", "ctx->r9"
_ALL = "~0ULL"


def _math() -> Dict[str, str]:
    """A NaN argument comes back quiet, with its own sign and payload; a NaN made from ordinary numbers is negative, as on x86."""
    out: Dict[str, str] = {}
    for s, t, n in (("", "double", "d"), ("f", "float", "f")):
        def get(names: str) -> str:
            return "".join(f"const {t} {v} = X64MI({n})(ctx, {i}); const uint{64 if n == 'd' else 32}_t {v}b = X64MI({n}b)(ctx, {i}); (void){v}; (void){v}b; "
                           for i, v in enumerate(names))

        def nans(names: str) -> str:
            return "".join(f"if (X64MI(nan{n})({v}b)) X64MI(ret_{n}b)(ctx, X64MI(quiet{n})({v}b)); else " for v in names)

        def simple(expr: str, names: str) -> str:
            return get(names) + nans(names) + f"X64MI(ret_{n})(ctx, {expr}, 0);"

        for f in "cbrt log2 exp2 expm1 log1p acosh asinh atanh rint nearbyint".split():
            out[f + s] = simple(f"{f}{s}(x)", "x")
        sign = "0x8000000000000000ULL" if n == "d" else "0x80000000U"
        for f in ("copysign", "_copysign"):                 # these two families only move bits, also for a NaN
            out[f + s] = get("xy") + f"X64MI(ret_{n}b)(ctx, (xb & ~{sign}) | (yb & {sign}));"
        out["_chgsign" + s] = get("x") + f"X64MI(ret_{n}b)(ctx, xb ^ {sign});"
        for f in ("fmin", "fmax"):                          # a single NaN is ignored; -0 counts as smaller than +0
            out[f + s] = (get("xy") + f"if (X64MI(nan{n})(yb)) X64MI(ret_{n}b)(ctx, X64MI(nan{n})(xb) ? X64MI(quiet{n})(xb) : xb); "
                          f"else if (X64MI(nan{n})(xb)) X64MI(ret_{n}b)(ctx, yb); else X64MI(ret_{n})(ctx, {f}{s}(x, y), 0);")
        out["hypot" + s] = get("xy") + f"if (isinf(x) || isinf(y)) X64MI(ret_{n})(ctx, INFINITY, 0); else " + nans("xy") + f"X64MI(ret_{n})(ctx, hypot{s}(x, y), 0);"
        out["nextafter" + s] = simple(f"nextafter{s}(x, y)", "xy")
        out["fma" + s] = simple(f"fma{s}(x, y, z)", "xyz")
        out["scalbn" + s] = simple(f"scalbn{s}(x, (int)(uint32_t)ctx->rdx)", "x")
        for f, r in (("lrint", "to_i32"), ("llrint", "to_i64")):       # long has 32 bits on Win64
            out[f + s] = get("x") + _RET.format(f"X64MI({r})(rint(x))")
        out["_finite" + s] = get("x") + _RET.format("isfinite(x)")
        out["_isnan" + s] = get("x") + _RET.format(f"X64MI(nan{n})(xb)")
        v = "xb << 1, 53" if n == "d" else "(uint64_t)xb << 33, 56"             # without the sign; where the exponent starts
        out["_dclass" if n == "d" else "_fdclass"] = get("x") + _RET.format(f"X64MI(class)({v})")
    out["ldexpf"] = out["scalbnf"].replace("scalbnf", "ldexpf")
    out["frexpf"] = ("const float x = X64MI(f)(ctx, 0); const uint32_t xb = X64MI(fb)(ctx, 0); int e = 0; const float r = frexpf(x, &e); "
                     "x64_store_n(ctx, ctx->rdx, (uint32_t)e, 4); if (X64MI(nanf)(xb)) X64MI(ret_fb)(ctx, X64MI(quietf)(xb)); else X64MI(ret_f)(ctx, r, 0);")
    return out


def _strings() -> Dict[str, Tuple[Iterable[str], str]]:
    out: Dict[str, Tuple[Iterable[str], str]] = {}

    def both(narrow: str, wide: str, dlls, code: str) -> None:
        """The same function for 1-byte and 2-byte characters. @W: the width, @C: the character in rdx."""
        for name, w, c in ((narrow, "1", "(uint8_t)ctx->rdx"), (wide, "2", "(uint16_t)ctx->rdx")):
            if name:
                out[name] = dlls, code.replace("@W", w).replace("@C", c)

    keep = "const uint64_t d = ctx->rcx; {} X64MI(ret_i)(ctx, d);"
    end = f"d + @W * X64MI(slen)(ctx, d, @W, {_ALL})"
    both("", "wcslen", _STRING, _RET.format(f"X64MI(slen)(ctx, {_A}, @W, {_ALL})"))
    both("strnlen", "wcsnlen", _STRING, _RET.format(f"X64MI(slen)(ctx, {_A}, @W, {_B})"))
    both("strcmp", "wcscmp", _STRING, _RET.format(f"X64MI(scmp)(ctx, {_A}, {_B}, @W, {_ALL}, 0)"))
    both("strncmp", "wcsncmp", _STRING, _RET.format(f"X64MI(scmp)(ctx, {_A}, {_B}, @W, {_C}, 0)"))
    both("_stricmp", "", _STRING, _RET.format(f"X64MI(scmp)(ctx, {_A}, {_B}, @W, {_ALL}, 1)"))
    both("_strnicmp", "", _STRING, _RET.format(f"X64MI(scmp)(ctx, {_A}, {_B}, @W, {_C}, 1)"))
    both("strcpy", "wcscpy", _STRING, keep.format(f"X64MI(scopy)(ctx, d, {_B}, @W);"))
    both("strncpy", "wcsncpy", _STRING, keep.format(f"X64MI(sncopy)(ctx, d, {_B}, @W, {_C});"))
    both("strcat", "", _STRING, keep.format(f"X64MI(scopy)(ctx, {end}, {_B}, @W);"))
    both("strncat", "", _STRING, keep.format(f"X64MI(sncat)(ctx, {end}, {_B}, @W, {_C});"))
    both("strspn", "", _STRING, _RET.format(f"X64MI(span)(ctx, {_A}, {_B}, @W, 1)"))
    both("strcspn", "", _STRING, _RET.format(f"X64MI(span)(ctx, {_A}, {_B}, @W, 0)"))
    both("strpbrk", "", _STRING, f"const uint64_t p = {_A} + @W * X64MI(span)(ctx, {_A}, {_B}, @W, 0); " + _RET.format("x64_load_n(ctx, p, @W) ? p : 0"))
    both("strchr", "wcschr", _SEARCH, _RET.format(f"X64MI(schr)(ctx, {_A}, @W, @C)"))
    both("strrchr", "wcsrchr", _SEARCH, _RET.format(f"X64MI(srchr)(ctx, {_A}, @W, @C)"))
    both("strstr", "wcsstr", _SEARCH, _RET.format(f"X64MI(sstr)(ctx, {_A}, {_B}, @W)"))
    both("_strdup", "_wcsdup", _STRING, _RET.format(f"X64MI(sdup)(ctx, {_A}, @W)"))
    out["wmemcpy"] = out["wmemmove"] = _STRING, keep.format(f"X64MI(move)(ctx, d, {_B}, X64MI(wbytes)(ctx, {_C}));")
    out["wmemcmp"] = _STRING, _RET.format(f"X64MI(wcompare)(ctx, {_A}, {_B}, X64MI(wbytes)(ctx, {_C}))")
    out["wmemset"] = _STRING, keep.format(f"X64MI(wfill)(ctx, d, (uint16_t){_B}, X64MI(wbytes)(ctx, {_C}));")
    out["wmemchr"] = _STRING, _RET.format(f"X64MI(wfind)(ctx, {_A}, (uint16_t){_B}, X64MI(wbytes)(ctx, {_C}))")
    for n, t in (("abs", "uint32_t"), ("labs", "uint32_t"), ("llabs", "uint64_t")):
        out[n] = _UTILITY, f"const {t} v = ({t}){_A}; " + _RET.format(f"v >> {31 if t == 'uint32_t' else 63} ? ({t})(0 - v) : v")
    for n, bits, signed in (("l", 32, 1), ("ul", 32, 0), ("ll", 64, 1), ("ull", 64, 0)):
        out["strto" + n] = _CONVERT, _RET.format(f"X64MI(parse_int)(ctx, {_A}, {_B}, (uint32_t){_C}, {bits}, {signed})")
    for n, bits in (("atoi", 32), ("atol", 32), ("atoll", 64)):
        out[n] = _CONVERT, _RET.format(f"X64MI(parse_int)(ctx, {_A}, 0, 10, {bits}, 1)")
    out["strtod"] = _CONVERT, f"X64MI(ret_db)(ctx, X64MI(parse_float)(ctx, {_A}, {_B}, 0));"
    out["strtof"] = _CONVERT, f"X64MI(ret_fb)(ctx, (uint32_t)X64MI(parse_float)(ctx, {_A}, {_B}, 1));"
    return out


def _call(fn: str, *args: str) -> str:
    return _RET.format(f"X64M(win32_{fn})({', '.join(('ctx->inst', *args))})")


def _do(fn: str, *args: str) -> str:
    return f"X64M(win32_{fn})({', '.join(('ctx->inst', *args))}); X64MI(clobber)(ctx);"


def _services() -> Dict[str, Tuple[Iterable[str], str]]:
    out: Dict[str, Tuple[Iterable[str], str]] = {}

    def add(dlls, **bodies: str) -> None:
        out.update({n: (dlls, c) for n, c in bodies.items()})

    b32, c32 = f"(uint32_t){_B}", f"(uint32_t){_C}"
    add(_HEAP, _msize=_call("msize", _A), _recalloc=_call("recalloc", _A, _B, _C), _aligned_malloc=_call("aligned_malloc", _A, _B),
        _aligned_free=_do("aligned_free", _A), _aligned_realloc=_call("aligned_realloc", _A, _B, _C))
    add(_WHEAP, GetProcessHeap=_RET.format("X64_WIN32_PROCESS_HEAP"), HeapAlloc=_call("heap_alloc", _A, b32, _C),
        HeapReAlloc=_call("heap_realloc", _A, b32, _C, _D), HeapFree=_call("heap_free", _A, b32, _C),
        HeapSize=_call("heap_size", _A, b32, _C), HeapValidate=_call("heap_validate", _A, b32, _C))
    add(_THREADS, TlsAlloc=_call("tls_alloc"), TlsFree=_call("tls_free", f"(uint32_t){_A}"), TlsGetValue=_call("tls_get", f"(uint32_t){_A}"),
        TlsSetValue=_call("tls_set", f"(uint32_t){_A}", _B), GetCurrentThreadId=_RET.format("X64_WIN32_TID(ctx->inst)"),
        GetCurrentProcessId=_RET.format("0x40000000u | (X64_WIN32_TID(ctx->inst) & 0x3FFFFFFFu)"))
    add(_ERRORS, GetLastError=_RET.format("ctx->inst->win_error"), SetLastError=f"ctx->inst->win_error = (uint32_t){_A}; X64MI(clobber)(ctx);")
    lock = {op: _do("srw", _A, f"X64_SRW_{op}") for op in ("INIT", "LOCK", "UNLOCK", "LOCK_SHARED", "UNLOCK_SHARED")}
    add(_SYNCH, InitializeSRWLock=lock["INIT"], AcquireSRWLockExclusive=lock["LOCK"], ReleaseSRWLockExclusive=lock["UNLOCK"],
        AcquireSRWLockShared=lock["LOCK_SHARED"], ReleaseSRWLockShared=lock["UNLOCK_SHARED"],
        TryAcquireSRWLockExclusive=_call("srw", _A, "X64_SRW_TRY"), TryAcquireSRWLockShared=_call("srw", _A, "X64_SRW_TRY_SHARED"),
        InitializeCriticalSection=_do("cs_init", _A, "0", "0"), InitializeCriticalSectionAndSpinCount=_call("cs_init", _A, f"{b32} & 0xFFFFFFu", "0"),
        InitializeCriticalSectionEx=_call("cs_init", _A, b32, c32), EnterCriticalSection=_do("cs_enter", _A),
        TryEnterCriticalSection=_call("cs_enter", _A), LeaveCriticalSection=_do("cs_leave", _A), DeleteCriticalSection=_do("cs_delete", _A))
    add(_PROFILE, QueryPerformanceFrequency=f"x64_store_n(ctx, {_A}, {CLOCK_HZ}, 8); " + _RET.format("1"),
        QueryPerformanceCounter=f"const uint64_t p = {_A}; x64_store_n(ctx, p, X64M(win32_clock)(ctx->inst), 8); " + _RET.format("1"))
    add(_SYSINFO, GetTickCount=_RET.format(f"(uint32_t)(X64M(win32_clock)(ctx->inst) / {CLOCK_HZ // 1000})"),
        GetTickCount64=_RET.format(f"X64M(win32_clock)(ctx->inst) / {CLOCK_HZ // 1000}"))
    return out


def _table() -> Dict[Tuple[str, str], str]:
    body = {**{n: (_MATH, c) for n, c in _math().items()}, **_strings(), **_services()}
    return {(dll, n): c for n, (dlls, c) in body.items() for dll in dlls}


ADDED = _table()                          # what this layer adds: (DLL in lower case, exact function name) -> C statements
if ADDED.keys() & im.SUPPORTED.keys():
    raise RuntimeError("a layer below now maps the same imports; win32-imports/ must be reviewed")
im.SUPPORTED.update(ADDED)
SUPPORTED = im.SUPPORTED                  # including those of ../imports and ../heap

# ---------------------------------------------------------------- C for the import units

_HELPERS = r"""#ifndef X64M_WIN32_HELPERS
#define X64M_WIN32_HELPERS
#include <xlocale.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
/* ---- numbers; everything about NaN is decided on the bits ---- */
static uint64_t X64MI(db)(const X64State *c, int n) { return vgetq_lane_u64(vreinterpretq_u64_f32(c->ymm[n].lo), 0); }
static uint32_t X64MI(fb)(const X64State *c, int n) { return vgetq_lane_u32(vreinterpretq_u32_f32(c->ymm[n].lo), 0); }
static void X64MI(ret_db)(X64State *c, uint64_t b) { X64MI(clobber)(c); c->ymm[0].lo = vreinterpretq_f32_u64(vsetq_lane_u64(b, vdupq_n_u64(0), 0)); }
static void X64MI(ret_fb)(X64State *c, uint32_t b) { X64MI(clobber)(c); c->ymm[0].lo = vreinterpretq_f32_u32(vsetq_lane_u32(b, vdupq_n_u32(0), 0)); }
static int X64MI(nand)(uint64_t b) { return (b << 1) > 0xFFE0000000000000ULL; }
static int X64MI(nanf)(uint32_t b) { return (b << 1) > 0xFF000000u; }
static uint64_t X64MI(quietd)(uint64_t b) { return b | 0x0008000000000000ULL; }
static uint32_t X64MI(quietf)(uint32_t b) { return b | 0x00400000u; }
/* out of range or NaN: the x86 "integer indefinite" value */
static uint64_t X64MI(to_i32)(double r) { return r >= -0x1p31 && r < 0x1p31 ? (uint32_t)(int32_t)r : 0x80000000u; }
static uint64_t X64MI(to_i64)(double r) { return r >= -0x1p63 && r < 0x1p63 ? (uint64_t)(int64_t)r : 0x8000000000000000ULL; }
/* For the bits behind the sign: -2 subnormal, -1 normal, 0 zero, 1 infinite, 2 NaN, as the Microsoft runtime numbers them. */
static uint64_t X64MI(class)(uint64_t b, int exponent_at) {
    const uint64_t e = b >> exponent_at, top = ~0ULL >> exponent_at, m = b << (64 - exponent_at);
    return (uint32_t)(e == top ? (m ? 2 : 1) : e ? -1 : m ? -2 : 0);
}
/* ---- strings of w-byte characters, "C" locale; one checked access per character ---- */
#define X64MI_CH(a) x64_load_n(c, (a), w)
static uint64_t X64MI(slen)(X64State *c, uint64_t a, uint64_t w, uint64_t max) { uint64_t n = 0; while (n < max && X64MI_CH(a + n * w)) n++; return n; }
static uint64_t X64MI(lower)(uint64_t v) { return v - 'A' < 26 ? v + 32 : v; }
static uint64_t X64MI(scmp)(X64State *c, uint64_t a, uint64_t b, uint64_t w, uint64_t max, int fold) {
    for (; max; max--, a += w, b += w) {
        uint64_t x = X64MI_CH(a), y = X64MI_CH(b);
        if (fold) { x = X64MI(lower)(x); y = X64MI(lower)(y); }
        if (x != y) return x < y ? 0xFFFFFFFFu : 1;
        if (!x) return 0;
    }
    return 0;
}
static void X64MI(scopy)(X64State *c, uint64_t d, uint64_t s, uint64_t w) {
    for (uint64_t v = 1; v; d += w, s += w) { v = X64MI_CH(s); x64_store_n(c, d, v, w); }
}
static void X64MI(sncopy)(X64State *c, uint64_t d, uint64_t s, uint64_t w, uint64_t n) {        /* the rest is filled with zeros */
    for (uint64_t v = 1; n; n--, d += w) { if (v) { v = X64MI_CH(s); s += w; } x64_store_n(c, d, v, w); }
}
static void X64MI(sncat)(X64State *c, uint64_t d, uint64_t s, uint64_t w, uint64_t n) {
    for (uint64_t v; n && (v = X64MI_CH(s)); n--, d += w, s += w) x64_store_n(c, d, v, w);
    x64_store_n(c, d, 0, w);
}
static uint64_t X64MI(schr)(X64State *c, uint64_t a, uint64_t w, uint64_t v) {
    for (;; a += w) { const uint64_t x = X64MI_CH(a); if (x == v) return a; if (!x) return 0; }
}
static uint64_t X64MI(srchr)(X64State *c, uint64_t a, uint64_t w, uint64_t v) {
    for (uint64_t last = 0;; a += w) { const uint64_t x = X64MI_CH(a); if (x == v) last = a; if (!x) return last; }
}
static uint64_t X64MI(sstr)(X64State *c, uint64_t a, uint64_t b, uint64_t w) {
    for (;; a += w)
        for (uint64_t i = 0;; i += w) {
            const uint64_t y = X64MI_CH(b + i);
            if (!y) return a;
            const uint64_t x = X64MI_CH(a + i);
            if (!x) return 0;
            if (x != y) break;
        }
}
/* how many characters from s are (in = 1) or are not (in = 0) in the set */
static uint64_t X64MI(span)(X64State *c, uint64_t s, uint64_t set, uint64_t w, int in) {
    for (uint64_t n = 0;; n++) { const uint64_t x = X64MI_CH(s + n * w); if (!x || (X64MI(schr)(c, set, w, x) != 0) != in) return n; }
}
static uint64_t X64MI(sdup)(X64State *c, uint64_t s, uint64_t w) {
    if (!s) return 0;
    const uint64_t n = (X64MI(slen)(c, s, w, ~0ULL) + 1) * w, p = X64M(heap_malloc)(c->inst, n);
    if (p) X64MI(move)(c, p, s, n);
    return p;
}
static uint64_t X64MI(wbytes)(X64State *c, uint64_t n) { if (n >> 63) x64_trap(c, "memory range wraps around"); (void)c; return n * 2; }
static uint64_t X64MI(wcompare)(X64State *c, uint64_t a, uint64_t b, uint64_t n) {
    for (uint64_t i = 0; i < n; i += 2) { const uint64_t x = x64_load_n(c, a + i, 2), y = x64_load_n(c, b + i, 2); if (x != y) return x < y ? 0xFFFFFFFFu : 1; }
    return 0;
}
static void X64MI(wfill)(X64State *c, uint64_t d, uint64_t v, uint64_t n) { for (uint64_t i = 0; i < n; i += 2) x64_store_n(c, d + i, v, 2); }
static uint64_t X64MI(wfind)(X64State *c, uint64_t a, uint64_t v, uint64_t n) {
    for (uint64_t i = 0; i < n; i += 2) if (x64_load_n(c, a + i, 2) == v) return a + i;
    return 0;
}
/* ---- numbers in text ---- */
static uint64_t X64MI(digit)(uint64_t v) { return v - '0' < 10 ? v - '0' : (v | 32) - 'a' < 26 ? (v | 32) - 'a' + 10 : 99; }
static uint64_t X64MI(at)(X64State *c, uint64_t a) { return x64_load_n(c, a, 1); }
static uint64_t X64MI(sign)(X64State *c, uint64_t p, int *neg) {       /* behind white space and one sign */
    uint64_t v = X64MI(at)(c, p);
    while (v == ' ' || v - 9 < 5) v = X64MI(at)(c, ++p);
    *neg = v == '-';
    return p + (v == '-' || v == '+');
}
static uint64_t X64MI(parse_int)(X64State *c, uint64_t text, uint64_t end, uint32_t base, int bits, int is_signed) {
    if (base == 1 || base > 36) x64_trap(c, "number conversion with an invalid base");
    int neg, any = 0, over = 0;
    uint64_t p = X64MI(sign)(c, text, &neg), v = 0, d;
    if ((base == 0 || base == 16) && X64MI(at)(c, p) == '0' && (X64MI(at)(c, p + 1) | 32) == 'x' && X64MI(digit)(X64MI(at)(c, p + 2)) < 16) { p += 2; base = 16; }
    else if (base == 0) base = X64MI(at)(c, p) == '0' ? 8 : 10;
    for (; (d = X64MI(digit)(X64MI(at)(c, p))) < base; p++, any = 1) {
        over |= __builtin_mul_overflow(v, base, &v);
        over |= __builtin_add_overflow(v, d, &v);
    }
    const uint64_t all = bits == 32 ? 0xFFFFFFFFu : ~0ULL, limit = is_signed ? (all >> 1) + (uint64_t)neg : all;
    if (over || v > limit) { v = limit; if (!is_signed) neg = 0; }          /* the nearest value; unsigned: always the largest */
    if (end) x64_store_n(c, end, any ? p : text, 8);
    return (neg ? 0 - v : v) & all;
}
/* If the letters of `word` stand at p, in either case: their number. */
static uint64_t X64MI(word)(X64State *c, uint64_t p, const char *word) {
    uint64_t n = 0;
    for (; word[n]; n++) if ((X64MI(at)(c, p + n) | 32) != (uint64_t)word[n]) return 0;
    return n;
}
/* The bits of the nearest double or float. The digits are first copied, shortened without changing the result. */
static uint64_t X64MI(parse_float)(X64State *c, uint64_t text, uint64_t end, int single) {
    enum { KEEP = 800 };                                    /* more digits than any halfway case has; one more for "something follows" */
    char b[KEEP + 40];
    int neg, any = 0, dot = 0, more = 0;
    uint64_t p = X64MI(sign)(c, text, &neg), n, stop = text, out = 0, v;
    const uint64_t sign = single ? 0x80000000u : 0x8000000000000000ULL, inf = single ? 0x7F800000u : 0x7FF0000000000000ULL;
    if ((n = X64MI(word)(c, p, "inf"))) {
        stop = p + n + X64MI(word)(c, p + n, "inity");
        out = inf;
    } else if ((n = X64MI(word)(c, p, "nan"))) {
        stop = p += n;
        if (X64MI(at)(c, p) == '(') {
            while ((v = X64MI(at)(c, ++p)) == '_' || X64MI(digit)(v) < 36) { }
            if (v == ')') stop = p + 1;
        }
        out = single ? 0x7FC00000u : 0x7FF8000000000000ULL;
    } else {
        uint64_t base = 10;
        int64_t shift = 0;                                  /* of the kept digits, in digits */
        if (X64MI(at)(c, p) == '0' && (X64MI(at)(c, p + 1) | 32) == 'x' &&
            (X64MI(digit)(v = X64MI(at)(c, p + 2)) < 16 || (v == '.' && X64MI(digit)(X64MI(at)(c, p + 3)) < 16))) { base = 16; p += 2; }
        size_t used = 0;
        b[used++] = '0';
        if (base == 16) b[used++] = 'x';
        const size_t first = used;
        for (;; p++) {
            v = X64MI(at)(c, p);
            if (v == '.' && !dot) { dot = 1; continue; }
            if (X64MI(digit)(v) >= base) break;
            any = 1;
            shift -= dot;
            if (used == first && v == '0') continue;
            if (used < first + KEEP) b[used++] = (char)v; else { shift++; more |= v != '0'; }
        }
        if (any) {
            int64_t e = 0;
            int down;
            stop = p;
            if ((v | 32) == (base == 16 ? 'p' : 'e')) {
                const uint64_t s = X64MI(at)(c, p + 1);
                p += 1 + (s == '+' || s == '-');
                down = s == '-';
                for (; (v = X64MI(at)(c, p)) - '0' < 10; stop = ++p) if (e < 1000000000000000LL) e = e * 10 + (int64_t)(v - '0');
                if (down) e = -e;
            }
            if (used == first) b[used++] = '0';
            else if (more) { b[used++] = '1'; shift--; }
            e += base == 16 ? shift * 4 : shift;
            if (e > 9999) e = 9999;                         /* far beyond the range of a double, whatever the digits are */
            if (e < -9999) e = -9999;
            snprintf(b + used, sizeof b - used, "%c%lld", base == 16 ? 'p' : 'e', (long long)e);
            if (single) { const float r = strtof_l(b, NULL, NULL); uint32_t w; memcpy(&w, &r, 4); out = w; }        /* NULL: the "C" locale */
            else { const double r = strtod_l(b, NULL, NULL); memcpy(&out, &r, 8); }
        }
    }
    if (end) x64_store_n(c, end, stop, 8);
    return stop == text ? 0 : neg ? out | sign : out;
}
#undef X64MI_CH
#pragma clang diagnostic pop
#endif
"""

# ---------------------------------------------------------------- C for the shared header and the runtime object

_FIELDS = """
    struct X64Win32 *win;         /* host side only, NULL until TLS slots or critical sections are used */
    uint64_t win_clock;
    uint32_t win_error, win_tid;
} X64MutInstance;"""

_DECLARATIONS = f"""
/* ---- Win32 services, defined in the runtime object ---- */
#define X64_WIN32_PROCESS_HEAP 0x{PROCESS_HEAP:x}ULL
#define X64_WIN32_TID(inst) @TID@
enum {{ X64_SRW_INIT, X64_SRW_LOCK, X64_SRW_TRY, X64_SRW_UNLOCK, X64_SRW_LOCK_SHARED, X64_SRW_TRY_SHARED, X64_SRW_UNLOCK_SHARED }};
uint64_t X64M(win32_msize)(X64MutInstance *inst, uint64_t addr);
uint64_t X64M(win32_recalloc)(X64MutInstance *inst, uint64_t addr, uint64_t count, uint64_t size);
uint64_t X64M(win32_aligned_malloc)(X64MutInstance *inst, uint64_t size, uint64_t align);
uint64_t X64M(win32_aligned_realloc)(X64MutInstance *inst, uint64_t addr, uint64_t size, uint64_t align);
void X64M(win32_aligned_free)(X64MutInstance *inst, uint64_t addr);
uint64_t X64M(win32_heap_alloc)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t size);
uint64_t X64M(win32_heap_realloc)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr, uint64_t size);
uint64_t X64M(win32_heap_free)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr);
uint64_t X64M(win32_heap_size)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr);
uint64_t X64M(win32_heap_validate)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr);
uint64_t X64M(win32_tls_alloc)(X64MutInstance *inst);
uint64_t X64M(win32_tls_free)(X64MutInstance *inst, uint32_t slot);
uint64_t X64M(win32_tls_get)(X64MutInstance *inst, uint32_t slot);
uint64_t X64M(win32_tls_set)(X64MutInstance *inst, uint32_t slot, uint64_t value);
uint64_t X64M(win32_srw)(X64MutInstance *inst, uint64_t addr, int op);
uint64_t X64M(win32_cs_init)(X64MutInstance *inst, uint64_t addr, uint32_t spin, uint32_t flags);
uint64_t X64M(win32_cs_enter)(X64MutInstance *inst, uint64_t addr);
void X64M(win32_cs_leave)(X64MutInstance *inst, uint64_t addr);
void X64M(win32_cs_delete)(X64MutInstance *inst, uint64_t addr);
uint64_t X64M(win32_clock)(X64MutInstance *inst);
"""

# Before instance_reset(). The counter is the only thing instances share; ids are given out in order of creation.
_EARLY = f"""static void win32_drop(X64MutInstance *inst);
__attribute__((unused)) static uint32_t win32_next_id(void) {{
    static uint32_t instances;
    return {FIRST_ID}u + __atomic_fetch_add(&instances, 1, __ATOMIC_RELAXED) % 0x3FFF0000u;
}}
"""

_CLOCK = {
    "deterministic": f"""
/* 100 ns units. Depends only on how often this instance has asked. */
uint64_t X64M(win32_clock)(X64MutInstance *inst) {{ return {CLOCK_START}ULL + (inst->win_clock += {CLOCK_STEP}); }}
""",
    "monotonic": """
#include <time.h>
/* 100 ns units of the host's monotonic clock */
uint64_t X64M(win32_clock)(X64MutInstance *inst) {
    struct timespec t;
    (void)inst;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) x64_trap_msg("the host clock is not available");
    return (uint64_t)t.tv_sec * 10000000ULL + (uint64_t)t.tv_nsec / 100;
}
"""}

# At the end of the runtime object, where the static functions of ../heap are visible.
_RUNTIME = f"""
#define WIN32_TLS_SLOTS {TLS_SLOTS}u""" + r"""
/* ---- Win32 services ---- */
enum { WIN32_INVALID_HANDLE = 6, WIN32_NOT_ENOUGH_MEMORY = 8, WIN32_INVALID_PARAMETER = 87, WIN32_NO_MORE_ITEMS = 259 };
enum { WIN32_CS_BUCKETS = 1024, WIN32_CS_LIMIT = 1 << 20 };
typedef struct { uint64_t addr, token; uint32_t depth, next; } Win32Cs;      /* next: same bucket, or next unused entry; 0 = none */
struct X64Win32 {
    uint64_t tls[WIN32_TLS_SLOTS];
    uint8_t tls_used[WIN32_TLS_SLOTS];
    Win32Cs *cs;                                                             /* entry 0 is never used */
    uint32_t cs_cap, cs_count, cs_unused, bucket[WIN32_CS_BUCKETS];
    uint64_t generation;
};
static struct X64Win32 *win32_get(X64MutInstance *inst) {
    if (inst->win) return inst->win;
    inst->win = calloc(1, sizeof *inst->win);
    if (!inst->win) x64_trap_msg("no host memory for Win32 state");
    return inst->win;
}
static void win32_drop(X64MutInstance *inst) {
    if (inst->win) free(inst->win->cs);
    free(inst->win);
    inst->win = NULL; inst->win_error = 0; inst->win_clock = 0;
}
static uint64_t win32_fail(X64MutInstance *inst, uint32_t error) { inst->win_error = error; return 0; }

/* ---- heap ----
 * All blocks live in the heap of ../heap. A block of _aligned_malloc has a mark of its own in the shadow of its head: HEAP_ALIGNED +
 * log2 of the alignment. free, realloc, _msize and HeapFree look for HEAP_LIVE there and so refuse it, and _aligned_free refuses
 * all others. The shadow is not part of guest memory. */
static uint8_t *win32_bytes(const struct X64Heap *h, uint64_t addr) { return h->mem + (addr - X64_HEAP_BASE); }
/* Give the live chunk g room for size bytes where it is. 0: not possible, nothing has changed. */
static int win32_resize(struct X64Heap *h, uint32_t g, uint64_t size) {
    const uint64_t old = heap_head(h, g)->size;
    const uint32_t units = heap_units(size);
    const uint8_t mark = h->shadow[g];
    uint32_t have = heap_head(h, g)->units;
    const uint32_t next = g + have;
    if (!units) return 0;
    if (have < units) {
        if (h->shadow[next] != HEAP_FREE || have + heap_head(h, next)->units < units) return 0;
        heap_remove(h, next);
        h->shadow[next] = 0;
        have += heap_head(h, next)->units;
    }
    heap_trim(h, g, have, units);
    heap_open(h, g, size);
    h->shadow[g] = mark;
    if (size > old) memset(h->mem + 16 * ((uint64_t)g + 1) + old, HEAP_JUNK, (size_t)(size - old));
    h->bytes += size - old;
    return 1;
}
uint64_t X64M(win32_msize)(X64MutInstance *inst, uint64_t addr) {
    const uint32_t g = heap_block(inst, addr, "_msize of an address that is not a live heap block");
    return heap_head(inst->heap, g)->size;
}
uint64_t X64M(win32_recalloc)(X64MutInstance *inst, uint64_t addr, uint64_t count, uint64_t size) {
    uint64_t n;
    if (!addr) return X64M(heap_calloc)(inst, count, size);
    const uint32_t g = heap_block(inst, addr, "_recalloc of an address that is not a live heap block");
    const uint64_t old = heap_head(inst->heap, g)->size;
    if (__builtin_mul_overflow(count, size, &n)) return 0;
    const uint64_t p = X64M(heap_realloc)(inst, addr, n);
    if (p && n > old) memset(win32_bytes(inst->heap, p) + old, 0, (size_t)(n - old));
    return p;
}
static uint32_t win32_log2(uint64_t align) {
    if (!align || (align & (align - 1))) x64_trap_msg("alignment is not a power of two");
    return 63u - (uint32_t)__builtin_clzll(align);
}
static uint32_t win32_aligned_block(X64MutInstance *inst, uint64_t addr, const char *what) {
    const uint64_t o = addr - X64_HEAP_BASE;
    const struct X64Heap *h = inst->heap;
    if (h == NULL || o >= X64_HEAP_SIZE || o % 16 || o < 32 || (h->shadow[o / 16 - 1] & 0xE0) != HEAP_ALIGNED) x64_trap_msg(what);
    return (uint32_t)(o / 16 - 1);
}
uint64_t X64M(win32_aligned_malloc)(X64MutInstance *inst, uint64_t size, uint64_t align) {
    const uint32_t shift = win32_log2(align), units = heap_units(size);
    struct X64Heap *h = heap_get(inst);
    if (!h || !units || align > X64_HEAP_SIZE) return 0;
    const uint64_t step = align < 16 ? 1 : align / 16;                       /* the heap itself starts at a multiple of any alignment */
    for (int b = heap_bin(units); b < HEAP_BINS; b++)
        for (uint32_t g = h->bins[b]; g; g = heap_link(h, g)->next) {
            const uint32_t have = heap_head(h, g)->units;
            uint64_t at = ((uint64_t)g + step) / step * step - 1;            /* first head >= g whose block is aligned */
            if (at - g == 1) at += step;                                     /* what is left in front must be a chunk of its own */
            const uint64_t lead = at - g;
            if (lead + units > have) continue;
            const uint32_t u = (uint32_t)at;
            heap_remove(h, g);
            h->shadow[g] = 0;
            if (lead) heap_insert(h, g, (uint32_t)lead);
            heap_head(h, u)->units = have - (uint32_t)lead;
            h->shadow[u] = HEAP_LIVE;
            heap_trim(h, u, have - (uint32_t)lead, units);
            heap_open(h, u, size);
            h->shadow[u] = (uint8_t)(HEAP_ALIGNED + shift);
            memset(h->mem + 16 * ((uint64_t)u + 1), HEAP_JUNK, 16 * (size_t)(heap_head(h, u)->units - 1));
            h->blocks++; h->bytes += size;
            return HEAP_ADDR(u);
        }
    return 0;
}
void X64M(win32_aligned_free)(X64MutInstance *inst, uint64_t addr) {
    if (!addr) return;
    const uint32_t g = win32_aligned_block(inst, addr, "_aligned_free of an address that _aligned_malloc did not return");
    inst->heap->blocks--; inst->heap->bytes -= heap_head(inst->heap, g)->size;
    heap_release_chunk(inst->heap, g);
}
uint64_t X64M(win32_aligned_realloc)(X64MutInstance *inst, uint64_t addr, uint64_t size, uint64_t align) {
    const uint32_t shift = win32_log2(align);
    if (!addr) return X64M(win32_aligned_malloc)(inst, size, align);
    const uint32_t g = win32_aligned_block(inst, addr, "_aligned_realloc of an address that _aligned_malloc did not return");
    struct X64Heap *h = inst->heap;
    if (h->shadow[g] != HEAP_ALIGNED + shift) x64_trap_msg("_aligned_realloc with another alignment");
    if (!size) { X64M(win32_aligned_free)(inst, addr); return 0; }
    if (win32_resize(h, g, size)) return addr;
    const uint64_t old = heap_head(h, g)->size, p = X64M(win32_aligned_malloc)(inst, size, align);
    if (!p) return 0;
    memcpy(win32_bytes(h, p), win32_bytes(h, addr), (size_t)(old < size ? old : size));
    X64M(win32_aligned_free)(inst, addr);
    return p;
}
enum { WIN32_NO_SERIALIZE = 1, WIN32_EXCEPTIONS = 4, WIN32_ZERO_MEMORY = 8, WIN32_IN_PLACE = 0x10 };
static int win32_heap_ok(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint32_t known) {
    if (flags & ~known) x64_trap_msg("unsupported flags for a heap function");
    if (heap != X64_WIN32_PROCESS_HEAP) inst->win_error = WIN32_INVALID_HANDLE;
    return heap == X64_WIN32_PROCESS_HEAP;
}
static uint64_t win32_no_memory(X64MutInstance *inst, uint32_t flags) {
    if (flags & WIN32_EXCEPTIONS) x64_trap_msg("heap allocation failed with HEAP_GENERATE_EXCEPTIONS");
    return win32_fail(inst, WIN32_NOT_ENOUGH_MEMORY);
}
/* As heap_block, but the answer is 0 if there is no such block. */
static uint32_t win32_find_block(const X64MutInstance *inst, uint64_t addr) {
    const uint64_t o = addr - X64_HEAP_BASE;
    const struct X64Heap *h = inst->heap;
    return h == NULL || o >= X64_HEAP_SIZE || o % 16 || o < 32 || h->shadow[o / 16 - 1] != HEAP_LIVE ? 0 : (uint32_t)(o / 16 - 1);
}
uint64_t X64M(win32_heap_alloc)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t size) {
    if (!win32_heap_ok(inst, heap, flags, WIN32_NO_SERIALIZE | WIN32_EXCEPTIONS | WIN32_ZERO_MEMORY)) return 0;
    const uint64_t p = X64M(heap_malloc)(inst, size);
    if (!p) return win32_no_memory(inst, flags);
    if (flags & WIN32_ZERO_MEMORY) memset(win32_bytes(inst->heap, p), 0, (size_t)size);
    return p;
}
uint64_t X64M(win32_heap_realloc)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr, uint64_t size) {
    if (!win32_heap_ok(inst, heap, flags, WIN32_NO_SERIALIZE | WIN32_EXCEPTIONS | WIN32_ZERO_MEMORY | WIN32_IN_PLACE)) return 0;
    if (!addr) return win32_fail(inst, WIN32_INVALID_PARAMETER);
    const uint32_t g = heap_block(inst, addr, "HeapReAlloc of an address that is not a live heap block");
    struct X64Heap *h = inst->heap;
    const uint64_t old = heap_head(h, g)->size;
    uint64_t p = addr;
    if (!win32_resize(h, g, size)) {                                         /* a size of 0 keeps a block, unlike realloc */
        if ((flags & WIN32_IN_PLACE) || !(p = X64M(heap_malloc)(inst, size))) return win32_no_memory(inst, flags);
        memcpy(win32_bytes(h, p), win32_bytes(h, addr), (size_t)(old < size ? old : size));
        X64M(heap_free)(inst, addr);
    }
    if ((flags & WIN32_ZERO_MEMORY) && size > old) memset(win32_bytes(h, p) + old, 0, (size_t)(size - old));
    return p;
}
uint64_t X64M(win32_heap_free)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr) {
    if (!win32_heap_ok(inst, heap, flags, WIN32_NO_SERIALIZE)) return 0;
    if (addr) (void)heap_block(inst, addr, "HeapFree of an address that is not a live heap block");
    X64M(heap_free)(inst, addr);
    return 1;
}
uint64_t X64M(win32_heap_size)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr) {
    if (!win32_heap_ok(inst, heap, flags, WIN32_NO_SERIALIZE)) return ~0ULL;
    const uint32_t g = win32_find_block(inst, addr);
    if (g) return heap_head(inst->heap, g)->size;
    inst->win_error = WIN32_INVALID_PARAMETER;
    return ~0ULL;
}
uint64_t X64M(win32_heap_validate)(X64MutInstance *inst, uint64_t heap, uint32_t flags, uint64_t addr) {
    if (!win32_heap_ok(inst, heap, flags, WIN32_NO_SERIALIZE)) return 0;
    return addr ? win32_find_block(inst, addr) != 0 : X64M(instance_heap_check)(inst) == 0;
}

/* ---- dynamic TLS: one instance is one guest thread ---- */
uint64_t X64M(win32_tls_alloc)(X64MutInstance *inst) {
    struct X64Win32 *w = win32_get(inst);
    for (uint32_t i = 0; i < WIN32_TLS_SLOTS; i++)
        if (!w->tls_used[i]) { w->tls_used[i] = 1; w->tls[i] = 0; return i; }
    inst->win_error = WIN32_NO_MORE_ITEMS;
    return 0xFFFFFFFFu;
}
static uint64_t *win32_tls_slot(X64MutInstance *inst, uint32_t slot) {
    struct X64Win32 *w = inst->win;
    if (w && slot < WIN32_TLS_SLOTS && w->tls_used[slot]) return &w->tls[slot];
    inst->win_error = WIN32_INVALID_PARAMETER;
    return NULL;
}
uint64_t X64M(win32_tls_free)(X64MutInstance *inst, uint32_t slot) {
    uint64_t *v = win32_tls_slot(inst, slot);
    if (!v) return 0;
    *v = 0; inst->win->tls_used[slot] = 0;
    return 1;
}
uint64_t X64M(win32_tls_get)(X64MutInstance *inst, uint32_t slot) {
    const uint64_t *v = win32_tls_slot(inst, slot);
    if (!v) return 0;
    inst->win_error = 0;                                                     /* tells a stored 0 from a failure */
    return *v;
}
uint64_t X64M(win32_tls_set)(X64MutInstance *inst, uint32_t slot, uint64_t value) {
    uint64_t *v = win32_tls_slot(inst, slot);
    if (!v) return 0;
    *v = value;
    return 1;
}

/* ---- slim reader/writer locks ----
 * The whole state is the guest's 8 bytes, with the values Windows uses when nobody waits: 0 free, 1 exclusive, 16 * readers + 1
 * shared. With one guest thread, waiting would be a deadlock, so it stops the program. */
uint64_t X64M(win32_srw)(X64MutInstance *inst, uint64_t addr, int op) {
    if (!addr || addr % 8) x64_trap_msg("SRWLOCK address is NULL or not aligned to 8 bytes");
    if (op == X64_SRW_INIT) { X64M(store)(inst, addr, 0, 8); return 0; }
    const uint64_t v = X64M(load)(inst, addr, 8), readers = v >> 4;
    if (v && ((v & 15) != 1 || readers > 0xFFFFFFFFu)) x64_trap_msg("this memory does not hold an SRWLOCK");
    const int held = v != 0, shared = readers != 0;
    uint64_t next = 0;
    switch (op) {
    case X64_SRW_LOCK: if (held) x64_trap_msg("deadlock: AcquireSRWLockExclusive of a lock this thread holds"); next = 1; break;
    case X64_SRW_TRY: if (held) return 0; next = 1; break;
    case X64_SRW_UNLOCK: if (!held || shared) x64_trap_msg("ReleaseSRWLockExclusive of a lock that is not held exclusively"); break;
    case X64_SRW_LOCK_SHARED: if (held && !shared) x64_trap_msg("deadlock: AcquireSRWLockShared of a lock this thread holds exclusively"); next = 16 * (readers + 1) + 1; break;
    case X64_SRW_TRY_SHARED: if (held && !shared) return 0; next = 16 * (readers + 1) + 1; break;
    default: if (!shared) x64_trap_msg("ReleaseSRWLockShared of a lock that is not held shared"); next = readers == 1 ? 0 : v - 16; break;
    }
    X64M(store)(inst, addr, next, 8);
    return 1;
}

/* ---- critical sections ----
 * The table entry decides; the guest's 40 bytes hold the documented fields for a debugger or a curious program and, in place of the
 * semaphore handle, a token that is new for every initialization. If the bytes no longer match the entry, the program stops: the
 * section was moved, overwritten, deleted or never initialized. */
enum { CS_DEBUG = 0, CS_LOCKS = 8, CS_DEPTH = 12, CS_OWNER = 16, CS_TOKEN = 24, CS_SPIN = 32 };
static void win32_cs_show(X64MutInstance *inst, const Win32Cs *e) {
    X64M(store)(inst, e->addr + CS_LOCKS, e->depth ? 0xFFFFFFFEu : 0xFFFFFFFFu, 4);
    X64M(store)(inst, e->addr + CS_DEPTH, e->depth, 4);
    X64M(store)(inst, e->addr + CS_OWNER, e->depth ? X64_WIN32_TID(inst) : 0, 8);
}
/* Where the number of the entry for addr is stored; it is 0 if there is none. */
static uint32_t *win32_cs_link(struct X64Win32 *w, uint64_t addr) {
    uint32_t *link = &w->bucket[(addr >> 3) * 0x9E3779B97F4A7C15ULL >> 54];
    while (*link && w->cs[*link].addr != addr) link = &w->cs[*link].next;
    return link;
}
static uint32_t *win32_cs_find(X64MutInstance *inst, uint64_t addr) {
    if (!addr || addr % 8) x64_trap_msg("CRITICAL_SECTION address is NULL or not aligned to 8 bytes");
    const uint64_t token = X64M(load)(inst, addr + CS_TOKEN, 8);             /* a bad address is reported as such */
    uint32_t *link = win32_cs_link(win32_get(inst), addr);
    if (!*link || inst->win->cs[*link].token != token) x64_trap_msg("this memory does not hold an initialized CRITICAL_SECTION");
    const Win32Cs *e = &inst->win->cs[*link];
    if (X64M(load)(inst, addr + CS_LOCKS, 4) != (e->depth ? 0xFFFFFFFEu : 0xFFFFFFFFu) || X64M(load)(inst, addr + CS_DEPTH, 4) != e->depth ||
        X64M(load)(inst, addr + CS_OWNER, 8) != (e->depth ? X64_WIN32_TID(inst) : 0)) x64_trap_msg("a CRITICAL_SECTION was overwritten");
    return link;
}
uint64_t X64M(win32_cs_init)(X64MutInstance *inst, uint64_t addr, uint32_t spin, uint32_t flags) {
    if (!addr || addr % 8) x64_trap_msg("CRITICAL_SECTION address is NULL or not aligned to 8 bytes");
    if ((spin & 0xFF000000u) || (flags & ~0x1F000000u)) return win32_fail(inst, WIN32_INVALID_PARAMETER);
    struct X64Win32 *w = win32_get(inst);
    uint32_t i = *win32_cs_link(w, addr);
    if (i) {                                                                 /* the memory was used again without DeleteCriticalSection */
        if (w->cs[i].depth && X64M(load)(inst, addr + CS_TOKEN, 8) == w->cs[i].token) x64_trap_msg("initialization of a CRITICAL_SECTION that is held");
    } else {
        i = w->cs_unused;
        if (i) w->cs_unused = w->cs[i].next;
        else {
            if (w->cs_count + 1 >= w->cs_cap) {
                const uint32_t cap = w->cs_cap ? w->cs_cap * 2 : 64;
                Win32Cs *more = cap > WIN32_CS_LIMIT ? NULL : realloc(w->cs, cap * sizeof *more);
                if (!more) x64_trap_msg("too many critical sections");
                w->cs = more; w->cs_cap = cap;
            }
            i = ++w->cs_count;
        }
        w->cs[i] = (Win32Cs){ .addr = addr };
        *win32_cs_link(w, addr) = i;                                         /* the end of its bucket */
    }
    Win32Cs *e = &w->cs[i];
    e->depth = 0;
    e->token = 0xC5C5000000000000ULL + ++w->generation;
    X64M(store)(inst, addr + CS_DEBUG, ~0ULL, 8);
    win32_cs_show(inst, e);
    X64M(store)(inst, addr + CS_TOKEN, e->token, 8);
    X64M(store)(inst, addr + CS_SPIN, spin, 8);
    return 1;
}
uint64_t X64M(win32_cs_enter)(X64MutInstance *inst, uint64_t addr) {         /* the only thread always gets it */
    const uint32_t i = *win32_cs_find(inst, addr);
    Win32Cs *e = &inst->win->cs[i];
    if (e->depth == 0x7FFFFFFFu) x64_trap_msg("CRITICAL_SECTION entered too often");
    e->depth++;
    win32_cs_show(inst, e);
    return 1;
}
void X64M(win32_cs_leave)(X64MutInstance *inst, uint64_t addr) {
    const uint32_t i = *win32_cs_find(inst, addr);
    Win32Cs *e = &inst->win->cs[i];
    if (!e->depth) x64_trap_msg("LeaveCriticalSection of a section that is not held");
    e->depth--;
    win32_cs_show(inst, e);
}
void X64M(win32_cs_delete)(X64MutInstance *inst, uint64_t addr) {
    uint32_t *link = win32_cs_find(inst, addr);
    struct X64Win32 *w = inst->win;
    const uint32_t i = *link;
    if (w->cs[i].depth) x64_trap_msg("DeleteCriticalSection of a section that is held");
    *link = w->cs[i].next;
    w->cs[i] = (Win32Cs){ .next = w->cs_unused };
    w->cs_unused = i;
    for (uint64_t o = 0; o < 40; o += 8) X64M(store)(inst, addr + o, 0, 8);
}
"""

# Changes to text of the layers below, each in exactly one place.
_PATCHES = (
    ("\nstatic void heap_drop(X64MutInstance *inst);\nint X64M(instance_reset)(", "\nstatic void heap_drop(X64MutInstance *inst);\n" + _EARLY + "int X64M(instance_reset)("),
    ("    inst->mut_bytes_allocated = 0;\n    heap_drop(inst);\n", "    inst->mut_bytes_allocated = 0;\n    heap_drop(inst);\n    win32_drop(inst);\n"),
    ("    heap_drop(inst);\n    free(inst->dirty);\n", "    heap_drop(inst);\n    win32_drop(inst);\n    free(inst->dirty);\n"),
    ("enum { HEAP_LIVE = 0xF1,", "enum { HEAP_ALIGNED = 0xC0 /* to 0xDF */, HEAP_LIVE = 0xF1,"),
    ("        const int live = h->shadow[g] == HEAP_LIVE;\n",
     "        const int aligned = (h->shadow[g] & 0xE0) == HEAP_ALIGNED, live = aligned || h->shadow[g] == HEAP_LIVE;\n"
     "        if (aligned && HEAP_ADDR(g) & ((1ULL << (h->shadow[g] & 31)) - 1)) return 10;\n"),
)


class Program(we.Program):
    """wide_entry.Program with the imports in SUPPORTED. clock_mode "deterministic": time depends only on the number of clock
    queries of the instance; "monotonic": the clock of the host."""

    def __init__(self, source, *, clock_mode: str = "deterministic", max_args: int = DEFAULT_MAX_ARGS,
                 heap_size: int = DEFAULT_HEAP, backend=None, **options) -> None:
        if clock_mode not in CLOCK_MODES:
            raise ValueError(f"clock_mode must be one of {', '.join(CLOCK_MODES)}, not {clock_mode!r}")
        self.clock_mode = clock_mode
        super().__init__(source, max_args=max_args, heap_size=heap_size, backend=backend, **options)

    def _header(self) -> str:
        text = super()._header()
        self._own_ids = not re.search(r"\n    uint64_t tls_tid;", text)          # else the thread id of ../tls-runtime's TEB
        text = md._swap(text, "\n} X64MutInstance;", _FIELDS)
        tid = "((inst)->win_tid)" if self._own_ids else "((uint32_t)(inst)->tls_tid)"
        text = md._swap(text, "\n#ifndef X64M_RUNTIME\n", _DECLARATIONS.replace("@TID@", tid) + "\n#ifndef X64M_RUNTIME\n")
        old = self.tag
        key = f"win32_imports:{API_VERSION}\n{text}{_PATCHES!r}{_RUNTIME}{_CLOCK[self.clock_mode]}"
        self.tag = hashlib.sha256(key.encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        text = super().runtime_source()
        for old, new in _PATCHES:
            text = md._swap(text, old, new)
        if self._own_ids:
            text = md._swap(text, "    inst->alive = 1;\n", "    inst->win_tid = win32_next_id();\n    inst->alive = 1;\n")
        return text + _RUNTIME + _CLOCK[self.clock_mode]

    def _glue(self, imp) -> ImportUnit:
        unit = super()._glue(imp)
        if (imp.dll, imp.name) not in ADDED:
            return unit
        return dataclasses.replace(unit, c_source=md._swap(unit.c_source, im._HELPERS, im._HELPERS + _HELPERS))

    def link(self, objects, output, **options) -> Dict[str, object]:
        m = super().link(objects, output, **options)
        m["win32_imports"] = {"api_version": API_VERSION, "clock_mode": self.clock_mode, "tls_slots": TLS_SLOTS,
                              "process_heap": f"0x{PROCESS_HEAP:x}", "thread_ids": "own" if self._own_ids else "tls_runtime"}
        out = pathlib.Path(output).resolve()
        out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def imports(source, backend=None) -> List[Dict[str, object]]:
    """All import slots of a file; "supported" tells whether this layer or one below has a mapping."""
    return im.imports(source, backend)


def main() -> int:
    """The command line of ../imports (--imports, --plan, --objects, --build) with --heap-size, --max-args and --clock-mode."""
    options: Dict[str, object] = {}
    for flag, name, kind in (("--heap-size", "heap_size", int), ("--max-args", "max_args", int), ("--clock-mode", "clock_mode", str)):
        if flag in sys.argv:
            i = sys.argv.index(flag)
            value = (sys.argv[i + 1:] or [""])[0]
            if kind is int and not re.fullmatch(r"\d+", value) or kind is str and value not in CLOCK_MODES:
                print(f"{flag} needs {'a number' if kind is int else ' or '.join(CLOCK_MODES)}", file=sys.stderr)
                return 2
            options[name] = kind(value)
            del sys.argv[i:i + 2]
    im.Program = lambda source, **rest: Program(source, **options, **rest)
    return im.main()


if __name__ == "__main__":
    sys.exit(main())
