/* Original fixture for win32_imports.py: ordinary C that uses the C runtime and the Win32 core API through DLL imports. */
#include "fixture.h"
#ifdef _MSC_VER
int _fltused;
#endif
#ifdef _WIN32
void *memcpy(void *, const void *, __SIZE_TYPE__);
__SIZE_TYPE__ strlen(const char *);
#else
#include <string.h>
#endif
#define INTERNAL __attribute__((noinline)) static
#define P(t, v) ((t)(uintptr_t)(v))
#define U(p) ((u64)(uintptr_t)(p))
#define ERROR_MARK 0x1234u
static const char k_text[] = "read-only text";
static const wch k_wide[] = {'r', 'e', 'a', 'd', '-', 'o', 'n', 'l', 'y', 0};
static const u64 k_zero[5] = {0, 0, 0, 0, 0};
GLOBAL Section g_section;
GLOBAL u64 g_lock, g_space[8] = {1, 2, 3, 4, 5, 6, 7, 8};
GLOBAL u32 g_calls;

INTERNAL u64 mix(u64 h, u64 v) { h = (h ^ v) * 0x9E3779B97F4A7C15ull; return h ^ h >> 29; }
INTERNAL u32 next(u32 *s) { *s = *s * 1664525u + 1013904223u; return *s >> 7; }
INTERNAL i32 sign(i32 v) { return (v > 0) - (v < 0); }

#define CASE(n) case __COUNTER__ - BASE: return W(n)(x);
API double wi_d1(u32 k, double x) { enum { BASE = __COUNTER__ + 1 }; switch (k) { D1(CASE) } return x; }
API float wi_f1(u32 k, float x) { enum { BASE = __COUNTER__ + 1 }; switch (k) { F1(CASE) } return x; }
#undef CASE
#define CASE(n) case __COUNTER__ - BASE: return W(n)(x, y);
API double wi_d2(u32 k, double x, double y) { enum { BASE = __COUNTER__ + 1 }; switch (k) { D2(CASE) } return x; }
API float wi_f2(u32 k, float x, float y) { enum { BASE = __COUNTER__ + 1 }; switch (k) { F2(CASE) } return x; }
API double wi_d3(double x, double y, double z) { g_calls++; return W(fma)(x, y, z); }
API float wi_f3(float x, float y, float z) { g_calls++; return W(fmaf)(x, y, z); }
API double wi_scale(double x, i32 n) { g_calls++; return W(scalbn)(x, n); }
API float wi_scalef(u32 k, float x, i32 n) { g_calls++; return k ? W(ldexpf)(x, n) : W(scalbnf)(x, n); }
API float wi_split(float x, i32 *e) { g_calls++; return W(frexpf)(x, e); }
API u64 wi_dk(u32 k, double x) {
    switch (k) {
    case 0: return (u32)W(lrint)(x);
    case 1: return (u64)W(llrint)(x);
    case 2: return W(_finite)(x) != 0;
    case 3: return W(_isnan)(x) != 0;
    default: return (u32)(i32)W(_dclass)(x);
    }
}
API u64 wi_fk(u32 k, float x) {
    switch (k) {
    case 0: return (u32)W(lrintf)(x);
    case 1: return (u64)W(llrintf)(x);
    case 2: return W(_finitef)(x) != 0;
    case 3: return W(_isnanf)(x) != 0;
    default: return (u32)(i32)W(_fdclass)(x);
    }
}
API u64 wi_str(u32 k, char *a, const char *b, u64 n) {
    switch (k) {
    case S_CMP: return (u32)sign(W(strcmp)(a, b));
    case S_NCMP: return (u32)sign(W(strncmp)(a, b, n));
    case S_CPY: return U(W(strcpy)(a, b));
    case S_NCPY: return U(W(strncpy)(a, b, n));
    case S_CAT: return U(W(strcat)(a, b));
    case S_NCAT: return U(W(strncat)(a, b, n));
    case S_CHR: return U(W(strchr)(a, (i32)n));
    case S_RCHR: return U(W(strrchr)(a, (i32)n));
    case S_STR: return U(W(strstr)(a, b));
    case S_NLEN: return W(strnlen)(a, n);
    case S_SPN: return W(strspn)(a, b);
    case S_CSPN: return W(strcspn)(a, b);
    case S_PBRK: return U(W(strpbrk)(a, b));
    case S_ICMP: return (u32)sign(W(_stricmp)(a, b));
    case S_NICMP: return (u32)sign(W(_strnicmp)(a, b, n));
    }
    return 0;
}
API u64 wi_wstr(u32 k, wch *a, const wch *b, u64 n) {
    switch (k) {
    case X_LEN: return W(wcslen)(a);
    case X_CMP: return (u32)sign(W(wcscmp)(a, b));
    case X_NCMP: return (u32)sign(W(wcsncmp)(a, b, n));
    case X_CPY: return U(W(wcscpy)(a, b));
    case X_NCPY: return U(W(wcsncpy)(a, b, n));
    case X_CHR: return U(W(wcschr)(a, (wch)n));
    case X_RCHR: return U(W(wcsrchr)(a, (wch)n));
    case X_STR: return U(W(wcsstr)(a, b));
    case X_NLEN: return W(wcsnlen)(a, n);
    case X_MCPY: return U(W(wmemcpy)(a, b, n));
    case X_MMOVE: return U(W(wmemmove)(a, b, n));
    case X_MCMP: return (u32)sign(W(wmemcmp)(a, b, n));
    case X_MSET: return U(W(wmemset)(a, (wch)U(b), n));
    case X_MCHR: return U(W(wmemchr)(a, (wch)U(b), n));
    }
    return 0;
}
API u64 wi_int(u32 k, const char *s, char **end, u64 base) {
    switch (k) {
    case N_TOL: return (u32)W(strtol)(s, end, (i32)base);
    case N_TOUL: return W(strtoul)(s, end, (i32)base);
    case N_TOLL: return (u64)W(strtoll)(s, end, (i32)base);
    case N_TOULL: return W(strtoull)(s, end, (i32)base);
    case N_ATOI: return (u32)W(atoi)(s);
    case N_ATOL: return (u32)W(atol)(s);
    case N_ATOLL: return (u64)W(atoll)(s);
    case N_ABS: return (u32)W(abs)((i32)base);
    case N_LABS: return (u32)W(labs)((i32)base);
    case N_LLABS: return (u64)W(llabs)((int64_t)base);
    }
    return 0;
}
API u64 wi_flt(u32 k, const char *s, char **end) {
    union { double d; u64 u; } a;
    union { float f; u32 u; } b;
    if (k == 0) { a.d = W(strtod)(s, end); return a.u; }
    b.f = W(strtof)(s, end);
    return b.u;
}
API u64 wi_win(u32 k, u64 a, u64 b, u64 c, u64 d) {
    void *p = P(void *, a);
    u64 *lock = P(u64 *, a);
    Section *cs = P(Section *, a);
    switch (k) {
    case V_MALLOC: return U(W(malloc)(a));
    case V_FREE: W(free)(p); return 0;
    case V_REALLOC: return U(W(realloc)(p, b));
    case V_MSIZE: return W(_msize)(p);
    case V_RECALLOC: return U(W(_recalloc)(p, b, c));
    case V_AMALLOC: return U(W(_aligned_malloc)(a, b));
    case V_AFREE: W(_aligned_free)(p); return 0;
    case V_AREALLOC: return U(W(_aligned_realloc)(p, b, c));
    case V_STRDUP: return U(W(_strdup)(P(const char *, a)));
    case V_WCSDUP: return U(W(_wcsdup)(P(const wch *, a)));
    case V_HEAP: return W(GetProcessHeap)();
    case V_HALLOC: return U(W(HeapAlloc)(a, (u32)b, c));
    case V_HREALLOC: return U(W(HeapReAlloc)(a, (u32)b, P(void *, c), d));
    case V_HFREE: return (u32)W(HeapFree)(a, (u32)b, P(void *, c));
    case V_HSIZE: return W(HeapSize)(a, (u32)b, P(void *, c));
    case V_HVALID: return (u32)W(HeapValidate)(a, (u32)b, P(void *, c));
    case V_TALLOC: return W(TlsAlloc)();
    case V_TFREE: return (u32)W(TlsFree)((u32)a);
    case V_TGET: return W(TlsGetValue)((u32)a);
    case V_TSET: return (u32)W(TlsSetValue)((u32)a, b);
    case V_ERR: return W(GetLastError)();
    case V_SETERR: W(SetLastError)((u32)a); return 0;
    case V_TID: return W(GetCurrentThreadId)();
    case V_PID: return W(GetCurrentProcessId)();
    case V_SRWINIT: W(InitializeSRWLock)(lock); return 0;
    case V_LOCK: W(AcquireSRWLockExclusive)(lock); return 0;
    case V_TRYLOCK: return W(TryAcquireSRWLockExclusive)(lock);
    case V_UNLOCK: W(ReleaseSRWLockExclusive)(lock); return 0;
    case V_SHARE: W(AcquireSRWLockShared)(lock); return 0;
    case V_TRYSHARE: return W(TryAcquireSRWLockShared)(lock);
    case V_UNSHARE: W(ReleaseSRWLockShared)(lock); return 0;
    case V_CSINIT: W(InitializeCriticalSection)(cs); return 0;
    case V_CSSPIN: return (u32)W(InitializeCriticalSectionAndSpinCount)(cs, (u32)b);
    case V_CSEX: return (u32)W(InitializeCriticalSectionEx)(cs, (u32)b, (u32)c);
    case V_ENTER: W(EnterCriticalSection)(cs); return 0;
    case V_TRYENTER: return (u32)W(TryEnterCriticalSection)(cs);
    case V_LEAVE: W(LeaveCriticalSection)(cs); return 0;
    case V_DELETE: W(DeleteCriticalSection)(cs); return 0;
    case V_QPF: return (u32)W(QueryPerformanceFrequency)(P(int64_t *, a));
    case V_QPC: return (u32)W(QueryPerformanceCounter)(P(int64_t *, a));
    case V_TICK: return W(GetTickCount)();
    case V_TICK64: return W(GetTickCount64)();
    }
    return 0;
}
API u64 wi_peek(const void *p, u32 size) { return size == 1 ? *(const uint8_t *)p : size == 2 ? *(const uint16_t *)p : size == 4 ? *(const u32 *)p : *(const u64 *)p; }
API void wi_poke(void *p, u64 v, u32 size) {
    if (size == 1) *(uint8_t *)p = (uint8_t)v; else if (size == 2) *(uint16_t *)p = (uint16_t)v; else if (size == 4) *(u32 *)p = (u32)v; else *(u64 *)p = v;
}
API u64 wi_where(u32 k) { return k == 0 ? U(&g_section) : k == 1 ? U(&g_lock) : k == 2 ? U(g_space) : k == 3 ? U(k_text) : k == 4 ? U(k_wide) : U(k_zero); }

/* Splits a text into words, sorts them without regard to case, removes repeated ones and joins the rest. */
API u64 wi_words(const char *text, char *out, u32 room) {
    u64 heap = W(GetProcessHeap)(), h = 0, used = 0;
    u32 count = 0, cap = 4;
    char **words = W(HeapAlloc)(heap, 8, cap * sizeof *words), *copy = W(_strdup)(text);
    if (!words || !copy) return 0;
    for (char *p = copy + W(strspn)(copy, " ,.;"); *p; p += W(strspn)(p, " ,.;")) {
        u64 n = W(strcspn)(p, " ,.;");
        char saved = p[n];
        p[n] = 0;
        u32 at = 0;
        i32 order = 1;
        while (at < count && (order = W(_stricmp)(words[at], p)) < 0) at++;
        if (at == count || order) {
            if (count == cap) { cap *= 2; words = W(HeapReAlloc)(heap, 8, words, cap * sizeof *words); if (!words) return 1; }
            for (u32 i = count++; i > at; i--) words[i] = words[i - 1];
            words[at] = W(_strdup)(p);
        }
        p[n] = saved;
        p += n;
    }
    h = mix(h, W(HeapSize)(heap, 0, words));
    out[0] = 0;
    for (u32 i = 0; i < count; i++) {
        u64 n = strlen(words[i]);
        if (used + n + 2 < room) {
            W(strncat)(out, words[i], i % 3 == 2 ? 2 : n);
            W(strcat)(out, "|");
            used += n + 1;
        }
        const char *e = W(strpbrk)(words[i], "aeiou"), *r = W(strrchr)(words[i], 'e');
        h = mix(h, (e ? U(e - words[i]) : 99) * 256 + (r ? U(r - words[i]) : 99) + W(_strnicmp)(words[i], "the", 3) * 0ull);
        h = mix(h, W(strncmp)(words[i], "th", 2) == 0);
        W(free)(words[i]);
    }
    h = mix(h, W(strstr)(out, "|") ? U(W(strstr)(out, "|") - out) : 1);
    h = mix(h, (u64)W(HeapFree)(heap, 0, words));
    W(free)(copy);
    g_calls++;
    return mix(h, count);
}
/* The same text as UTF-16, with characters above 255 mixed in. */
API u64 wi_wide(const char *text, u32 seed) {
    u64 n = W(strnlen)(text, 200), h = n;
    wch *a = W(malloc)((n + 1) * sizeof *a), pair[3] = {0x4E00, 0xD83D, 0}, small[12];
    if (!a) return 0;
    for (u64 i = 0; i <= n; i++) a[i] = i < n ? (wch)(uint8_t)text[i] : 0;
    for (u32 i = 0; i < 4 && n; i++) { u64 at = next(&seed) % n; a[at] = (wch)(0x4E00 + (next(&seed) & 3)); if (at + 1 < n) a[at + 1] = 0xD83D; }
    wch *b = W(_wcsdup)(a);
    if (!b) return 0;
    h = mix(h, W(wcslen)(b) * 8 + (u64)(W(wcscmp)(a, b) == 0));
    wch *hit = W(wcsstr)(b, pair), *last = W(wcsrchr)(b, 0xD83D), *first = W(wcschr)(b, 0x4E01), *space = W(wmemchr)(b, ' ', n);
    h = mix(h, hit ? U(hit - b) + 1 : 0); h = mix(h, last ? U(last - b) + 1 : 0);
    h = mix(h, first ? U(first - b) + 1 : 0); h = mix(h, space ? U(space - b) + 1 : 0);
    W(wcsncpy)(small, b, 11); small[11] = 0;
    h = mix(h, W(wcsnlen)(small, 12));
    if (n > 8) { W(wmemmove)(b + 2, b, n - 4); W(wmemset)(b, 0xFFFF, 2); W(wmemcpy)(b + n - 2, pair, 2); }
    h = mix(h, (u64)(i32)sign(W(wcsncmp)(a, b, 5)) & 3); h = mix(h, (u64)(i32)sign(W(wmemcmp)(a, b, n)) & 3);
    for (u64 i = 0; i < n; i++) h = mix(h, b[i]);
    W(wcscpy)(small, k_wide);
    h = mix(h, small[8]);
    W(free)(a); W(free)(b);
    return h;
}
/* Sixteen blocks of all kinds that are written, resized, checked and freed at random. */
typedef struct { uint8_t *p; u64 n; u32 align, fill; } Slot;
INTERNAL u64 look(const Slot *s) {
    u64 h = s->n, bad = 0;
    for (u64 i = 0; i < s->n; i++) bad += s->p[i] != (uint8_t)(s->fill + i);
    return mix(h, bad);
}
INTERNAL void write_slot(Slot *s, u32 fill) { s->fill = fill; for (u64 i = 0; i < s->n; i++) s->p[i] = (uint8_t)(fill + i); }
API u64 wi_blocks(u32 seed, u32 rounds) {
    Slot slot[16];
    u64 heap = W(GetProcessHeap)(), h = seed;
    for (u32 i = 0; i < 16; i++) slot[i] = (Slot){0, 0, 0, 0};
    for (u32 r = 0; r < rounds + 16; r++) {
        Slot *s = &slot[r < rounds ? next(&seed) % 16 : r - rounds];
        u32 kind = (u32)(s - slot) % 4, op = next(&seed) % 4, n = next(&seed) % 700, fill = next(&seed) & 255;
        if (!s->p && r < rounds) {
            s->n = n;
            if (kind == 0) s->p = W(malloc)(n);
            else if (kind == 1) { s->p = W(HeapAlloc)(heap, fill & 1 ? 8 : 0, n); if (fill & 1) for (u32 i = 0; i < n; i++) h += s->p[i]; }
            else if (kind == 2) { s->p = W(_recalloc)(0, n, 1); for (u32 i = 0; i < n; i++) h += s->p[i]; }
            else { s->align = 1u << (fill % 13); s->p = W(_aligned_malloc)(n, s->align); h = mix(h, U(s->p) % s->align); }
            if (!s->p) return 0;
            write_slot(s, fill);
        } else if (s->p && op && n && r < rounds) {
            u64 old = s->n, keep = old < n ? old : n;
            h = mix(h, look(s));
            if (kind == 0) s->p = W(realloc)(s->p, n);
            else if (kind == 1) s->p = W(HeapReAlloc)(heap, 8, s->p, n);
            else if (kind == 2) s->p = W(_recalloc)(s->p, n, 1);
            else { s->p = W(_aligned_realloc)(s->p, n, s->align); h = mix(h, U(s->p) % s->align); }
            if (!s->p) return 1;
            s->n = keep;
            h = mix(h, look(s));
            if (kind == 1 || kind == 2) for (u64 i = keep; i < n; i++) h += s->p[i];
            s->n = n;
            if (kind == 0 || kind == 2) h = mix(h, W(_msize)(s->p));
            if (kind == 1) h = mix(h, W(HeapSize)(heap, 0, s->p) + (u64)(W(HeapValidate)(heap, 0, s->p) != 0));
            write_slot(s, fill);
        } else if (s->p) {
            h = mix(h, look(s));
            if (kind == 1) h = mix(h, (u64)(W(HeapFree)(heap, 1, s->p) != 0));
            else if (kind == 3) W(_aligned_free)(s->p);
            else W(free)(s->p);
            *s = (Slot){0, 0, 0, 0};
        }
    }
    return mix(h, (u64)(W(HeapValidate)(heap, 0, 0) != 0));
}
/* Locks, thread slots, last error and clocks around a list whose head is kept in a TLS slot. */
typedef struct Node { struct Node *next; u64 key; } Node;
INTERNAL void push(u32 tls, u64 key) {
    W(EnterCriticalSection)(&g_section);
    Node *n = W(HeapAlloc)(W(GetProcessHeap)(), 8, sizeof *n);
    if (n) { n->next = P(Node *, W(TlsGetValue)(tls)); n->key = key; W(TlsSetValue)(tls, U(n)); }
    W(LeaveCriticalSection)(&g_section);
}
API u64 wi_session(u32 seed, u32 rounds) {
    u64 h = seed, heap = W(GetProcessHeap)();
    int64_t t0, t1, hz = 0;
    u32 tls = W(TlsAlloc)(), extra[8], held = 0;
    h = mix(h, tls);
    if (seed & 1) W(InitializeCriticalSection)(&g_section);
    else h = mix(h, seed & 2 ? (u64)W(InitializeCriticalSectionEx)(&g_section, 4000, 0) : (u64)W(InitializeCriticalSectionAndSpinCount)(&g_section, 0x80000400u));
    h = mix(h, g_section.spin);
    W(InitializeSRWLock)(&g_lock);
    h = mix(h, (u64)W(QueryPerformanceFrequency)(&hz) + (u64)hz);
    W(QueryPerformanceCounter)(&t0);
    for (u32 r = 0; r < rounds; r++) {
        u32 v = next(&seed), depth = v >> 4 & 7;
        switch (v % 8) {
        case 0:
            for (u32 i = 0; i < depth; i++) W(EnterCriticalSection)(&g_section);
            h = mix(h, (u32)g_section.depth * 4u + (g_section.locks != -1) * 2u + (g_section.owner == (depth ? W(GetCurrentThreadId)() : 0)));
            for (u32 i = 0; i < depth; i++) W(LeaveCriticalSection)(&g_section);
            h = mix(h, (u32)g_section.depth + (u64)(g_section.locks == -1));
            break;
        case 1:
            h = mix(h, (u64)W(TryEnterCriticalSection)(&g_section)); push(tls, v); h = mix(h, (u32)g_section.depth);
            W(LeaveCriticalSection)(&g_section);
            break;
        case 2:
            W(AcquireSRWLockExclusive)(&g_lock);
            h = mix(h, W(TryAcquireSRWLockExclusive)(&g_lock) * 2u + W(TryAcquireSRWLockShared)(&g_lock)); h = mix(h, g_lock);
            W(ReleaseSRWLockExclusive)(&g_lock);
            break;
        case 3:
            for (u32 i = 0; i <= depth; i++) if (i & 1) h = mix(h, W(TryAcquireSRWLockShared)(&g_lock)); else W(AcquireSRWLockShared)(&g_lock);
            h = mix(h, W(TryAcquireSRWLockExclusive)(&g_lock)); h = mix(h, g_lock);
            for (u32 i = 0; i <= depth; i++) W(ReleaseSRWLockShared)(&g_lock);
            h = mix(h, W(TryAcquireSRWLockExclusive)(&g_lock));
            W(ReleaseSRWLockExclusive)(&g_lock);
            break;
        case 4:
            if (held < 8) { extra[held] = W(TlsAlloc)(); h = mix(h, extra[held] * 2ull + (u64)W(TlsSetValue)(extra[held], v)); held++; }
            else while (held) { held--; h = mix(h, W(TlsGetValue)(extra[held])); h = mix(h, (u64)W(TlsFree)(extra[held])); h = mix(h, W(TlsGetValue)(extra[held]) + W(GetLastError)()); }
            break;
        case 5: h = mix(h, W(GetTickCount64)() * 3 + W(GetTickCount)()); break;
        case 6:
            W(SetLastError)(v);
            h = mix(h, W(GetLastError)()); h = mix(h, U(W(HeapAlloc)(heap + 1, 0, 8)) + W(GetLastError)());
            h = mix(h, W(HeapSize)(heap, 0, &g_section) + W(GetLastError)()); h = mix(h, W(TlsGetValue)(0xFFFFFFFFu) + W(GetLastError)());
            h = mix(h, (u64)W(InitializeCriticalSectionEx)(&g_section, 0xFF000000u, 0) + W(GetLastError)());
            break;
        default: push(tls, r);
        }
    }
    while (held) h = mix(h, (u64)W(TlsFree)(extra[--held]));
    for (Node *n = P(Node *, W(TlsGetValue)(tls)), *after; n; n = after) { after = n->next; h = mix(h, n->key); h = mix(h, (u64)W(HeapFree)(heap, 0, n)); }
    W(QueryPerformanceCounter)(&t1);
    h = mix(h, (u64)(t1 - t0) + (u64)(t1 > t0));
    h = mix(h, (u64)W(TlsFree)(tls));
    W(DeleteCriticalSection)(&g_section);
    return mix(h, g_section.semaphore + g_section.debug + (u32)g_section.locks);
}
/* A small expression reader: numbers of all kinds parsed from text, then the math functions. */
API u64 wi_numbers(u32 seed) {
    static const char k_list[] = " 12, -0x1F; 077 .5e3 +1e-3, 4294967296 -9223372036854775809 0x1.8p4 1e400 inf";
    char text[sizeof k_list], *p = text, *end;
    double sum = 0, value;
    u64 h = seed;
    memcpy(text, k_list, sizeof text);
    text[1] = (char)('1' + seed % 9);
    while (*p) {
        const char *was = p;
        i32 a = W(strtol)(p, &end, 0); u32 b = W(strtoul)(p, 0, 10); int64_t c = W(strtoll)(p, 0, 16); u64 d = W(strtoull)(p, 0, 0);
        h = mix(h, (u32)a + (u64)b * 3 + (u64)c * 5 + d * 7 + U(end - p));
        value = W(strtod)(p, &p);
        if (p == was) { p++; continue; }
        if (W(_finite)(value)) sum = W(fma)(value, 0.5, W(hypot)(sum, W(cbrt)(value)));
        h = mix(h, (u64)W(llrint)(W(fmin)(W(fmax)(value * 16, -1e6), 1e6)) + (u64)W(_dclass)(value));
        W(strtof)(was, &end);
        h = mix(h, U(end - was) + (u64)W(llabs)(W(atoll)(was)) + (u32)W(abs)(W(atoi)(was)));
    }
    memcpy(&value, &sum, 8);
    u64 bits; memcpy(&bits, &value, 8);
    return mix(h, bits);
}
API u64 start(void) {
    char out[200];
    u64 h = wi_words("the quick brown fox; the lazy dog, The END. an apple tree", out, sizeof out);
    for (const char *p = out; *p; p++) h = mix(h, (uint8_t)*p);
    h = mix(h, wi_wide("a wide text, written with narrow letters", 7));
    h = mix(h, wi_blocks(11, 200));
    h = mix(h, wi_session(5, 100));
    return mix(h, wi_numbers(3));
}
