/* The arm64 reference: a second, independent model of the same functions on host memory, written from the documented behaviour.
 * State is per host thread, so one thread corresponds to one instance. Only valid use reaches it; misuse is tested separately. */
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fenv.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "fixture.h"
void ref_reset(void);
u64 ref_live_blocks(void);

/* ---- math: the bits of x86. A NaN argument comes back quiet; a new NaN is negative. ---- */
static u64 bd(double x) { u64 b; memcpy(&b, &x, 8); return b; }
static u32 bf(float x) { u32 b; memcpy(&b, &x, 4); return b; }
static double db(u64 b) { double x; memcpy(&x, &b, 8); return x; }
static float fb(u32 b) { float x; memcpy(&x, &b, 4); return x; }
static double quiet(double x) { return db(bd(x) | 1ull << 51); }
static float quietf(float x) { return fb(bf(x) | 1u << 22); }
static double fix(double r) { return isnan(r) ? db(0xFFF8ull << 48) : r; }
static float fixf(float r) { return isnan(r) ? fb(0xFFC00000u) : r; }
#define R1(n) double ref_##n(double x) { return isnan(x) ? quiet(x) : fix(n(x)); } float ref_##n##f(float x) { return isnan(x) ? quietf(x) : fixf(n##f(x)); }
R1(cbrt) R1(log2) R1(exp2) R1(expm1) R1(log1p) R1(acosh) R1(asinh) R1(atanh) R1(rint) R1(nearbyint)
double ref__chgsign(double x) { return db(bd(x) ^ 1ull << 63); }
float ref__chgsignf(float x) { return fb(bf(x) ^ 1u << 31); }
double ref_copysign(double x, double y) { return db(bd(x) << 1 >> 1 | bd(y) >> 63 << 63); }
float ref_copysignf(float x, float y) { return fb(bf(x) << 1 >> 1 | bf(y) >> 31 << 31); }
double ref__copysign(double x, double y) { return ref_copysign(x, y); }
float ref__copysignf(float x, float y) { return ref_copysignf(x, y); }
#define R2(s, t, q, b) \
    t ref_fmin##s(t x, t y) { return isnan(x) ? (isnan(y) ? q(x) : y) : isnan(y) ? x : x == y ? (signbit(x) ? x : y) : x < y ? x : y; } \
    t ref_fmax##s(t x, t y) { return isnan(x) ? (isnan(y) ? q(x) : y) : isnan(y) ? x : x == y ? (signbit(x) ? y : x) : x > y ? x : y; } \
    t ref_nextafter##s(t x, t y) { return isnan(x) ? q(x) : isnan(y) ? q(y) : nextafter##s(x, y); } \
    t ref_hypot##s(t x, t y) { return isinf(x) || isinf(y) ? (t)INFINITY : isnan(x) ? q(x) : isnan(y) ? q(y) : hypot##s(x, y); } \
    t ref_scalbn##s(t x, i32 n) { return isnan(x) ? q(x) : scalbn##s(x, n); }
R2(, double, quiet, bd)
R2(f, float, quietf, bf)
double ref_fma(double x, double y, double z) { return isnan(x) ? quiet(x) : isnan(y) ? quiet(y) : isnan(z) ? quiet(z) : fix(fma(x, y, z)); }
float ref_fmaf(float x, float y, float z) { return isnan(x) ? quietf(x) : isnan(y) ? quietf(y) : isnan(z) ? quietf(z) : fixf(fmaf(x, y, z)); }
float ref_ldexpf(float x, i32 n) { return ref_scalbnf(x, n); }
float ref_frexpf(float x, i32 *e) { *e = 0; if (isnan(x)) return quietf(x); return isinf(x) || x == 0 ? x : frexpf(x, e); }
int64_t ref_llrint(double x) { return x >= -9223372036854775808.0 && x < 9223372036854775808.0 ? llrint(x) : INT64_MIN; }
i32 ref_lrint(double x) { const int64_t v = ref_llrint(x); return v < INT32_MIN || v > INT32_MAX ? INT32_MIN : (i32)v; }
i32 ref_lrintf(float x) { return ref_lrint(x); }
int64_t ref_llrintf(float x) { return ref_llrint(x); }
i32 ref__finite(double x) { return (bd(x) >> 52 & 0x7FF) != 0x7FF; }
i32 ref__finitef(float x) { return (bf(x) >> 23 & 0xFF) != 0xFF; }
i32 ref__isnan(double x) { return !ref__finite(x) && bd(x) << 12; }
i32 ref__isnanf(float x) { return !ref__finitef(x) && bf(x) << 9; }
short ref__dclass(double x) { const u64 e = bd(x) >> 52 & 0x7FF, m = bd(x) << 12; return e == 0x7FF ? (m ? 2 : 1) : e ? -1 : m ? -2 : 0; }
short ref__fdclass(float x) { const u32 e = bf(x) >> 23 & 0xFF, m = bf(x) << 9; return e == 0xFF ? (m ? 2 : 1) : e ? -1 : m ? -2 : 0; }

/* ---- strings ---- */
i32 ref_strcmp(const char *a, const char *b) { return strcmp(a, b); }
i32 ref_strncmp(const char *a, const char *b, u64 n) { return strncmp(a, b, n); }
char *ref_strcpy(char *a, const char *b) { return strcpy(a, b); }
char *ref_strncpy(char *a, const char *b, u64 n) { return strncpy(a, b, n); }
char *ref_strcat(char *a, const char *b) { return strcat(a, b); }
char *ref_strncat(char *a, const char *b, u64 n) { return strncat(a, b, n); }
char *ref_strchr(const char *a, i32 c) { return strchr(a, c); }
char *ref_strrchr(const char *a, i32 c) { return strrchr(a, c); }
char *ref_strstr(const char *a, const char *b) { return strstr(a, b); }
u64 ref_strnlen(const char *a, u64 n) { return strnlen(a, n); }
u64 ref_strspn(const char *a, const char *b) { return strspn(a, b); }
u64 ref_strcspn(const char *a, const char *b) { return strcspn(a, b); }
char *ref_strpbrk(const char *a, const char *b) { return strpbrk(a, b); }
i32 ref__stricmp(const char *a, const char *b) { return strcasecmp(a, b); }
i32 ref__strnicmp(const char *a, const char *b, u64 n) { return strncasecmp(a, b, n); }
u64 ref_wcslen(const wch *a) { const wch *p = a; while (*p) p++; return (u64)(p - a); }
u64 ref_wcsnlen(const wch *a, u64 n) { for (u64 i = 0; i < n; i++) if (!a[i]) return i; return n; }
i32 ref_wmemcmp(const wch *a, const wch *b, u64 n) { for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return (i32)a[i] - b[i]; return 0; }
i32 ref_wcsncmp(const wch *a, const wch *b, u64 n) { const u64 k = ref_wcsnlen(a, n); return ref_wmemcmp(a, b, k < n ? k + 1 : n); }
i32 ref_wcscmp(const wch *a, const wch *b) { return ref_wmemcmp(a, b, ref_wcslen(a) + 1); }
wch *ref_wcscpy(wch *a, const wch *b) { return memcpy(a, b, 2 * (ref_wcslen(b) + 1)); }
wch *ref_wcsncpy(wch *a, const wch *b, u64 n) { const u64 k = ref_wcsnlen(b, n); memset(a, 0, 2 * n); memcpy(a, b, 2 * k); return a; }
wch *ref_wmemchr(const wch *a, wch c, u64 n) { for (; n; a++, n--) if (*a == c) return (wch *)a; return 0; }
wch *ref_wcschr(const wch *a, wch c) { return ref_wmemchr(a, c, ref_wcslen(a) + 1); }
wch *ref_wcsrchr(const wch *a, wch c) { for (u64 i = ref_wcslen(a) + 1; i--;) if (a[i] == c) return (wch *)a + i; return 0; }
wch *ref_wcsstr(const wch *a, const wch *b) {
    const u64 n = ref_wcslen(a), k = ref_wcslen(b);
    for (u64 i = 0; i + k <= n; i++) if (!memcmp(a + i, b, 2 * k)) return (wch *)a + i;
    return 0;
}
wch *ref_wmemcpy(wch *a, const wch *b, u64 n) { return memcpy(a, b, 2 * n); }
wch *ref_wmemmove(wch *a, const wch *b, u64 n) { return memmove(a, b, 2 * n); }
wch *ref_wmemset(wch *a, wch c, u64 n) { for (u64 i = 0; i < n; i++) a[i] = c; return a; }

/* ---- numbers: the sign apart, the magnitude in 128 bits ---- */
i32 ref_abs(i32 v) { return v < 0 ? (i32)-(u32)v : v; }
i32 ref_labs(i32 v) { return ref_abs(v); }
int64_t ref_llabs(int64_t v) { return v < 0 ? (int64_t)-(u64)v : v; }
static u64 whole(const char *s, char **end, i32 base, u64 most, u64 least, int is_signed) {
    static const char digits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    const char *p = s;
    while (*p && strchr(" \t\n\v\f\r", *p)) p++;
    const int neg = *p == '-';
    if (*p == '-' || *p == '+') p++;
    const int hex = p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && isxdigit((unsigned char)p[2]);
    if (base == 0) base = hex ? 16 : *p == '0' ? 8 : 10;
    if (base == 16 && hex) p += 2;
    unsigned __int128 v = 0;
    const char *first = p, *d;
    for (; *p && (d = strchr(digits, tolower((unsigned char)*p))) && d - digits < base; p++) if (v >> 64 == 0) v = v * (unsigned)base + (unsigned)(d - digits);
    if (end) *end = (char *)(p == first ? s : p);
    if (is_signed) return neg ? (v > least ? 0 - least : 0 - (u64)v) : v > most ? most : (u64)v;
    return v > most ? most : neg ? 0 - (u64)v : (u64)v;
}
i32 ref_strtol(const char *s, char **e, i32 b) { return (i32)(u32)whole(s, e, b, INT32_MAX, 1ull << 31, 1); }
u32 ref_strtoul(const char *s, char **e, i32 b) { return (u32)whole(s, e, b, UINT32_MAX, 0, 0); }
int64_t ref_strtoll(const char *s, char **e, i32 b) { return (int64_t)whole(s, e, b, INT64_MAX, 1ull << 63, 1); }
u64 ref_strtoull(const char *s, char **e, i32 b) { return whole(s, e, b, UINT64_MAX, 0, 0); }
i32 ref_atoi(const char *s) { return ref_strtol(s, 0, 10); }
i32 ref_atol(const char *s) { return ref_strtol(s, 0, 10); }
int64_t ref_atoll(const char *s) { return ref_strtoll(s, 0, 10); }
double ref_strtod(const char *s, char **e) { return strtod(s, e); }
float ref_strtof(const char *s, char **e) { return strtof(s, e); }

/* ---- heap: host blocks with a list of what is live ---- */
typedef struct { void *p; u64 n, align; } Live;                                   /* align 0: not from _aligned_malloc */
static _Thread_local struct {
    Live *live; u64 count, cap;
    u64 tls[1088]; uint8_t used[1088];
    u32 error; u64 clock, token;
} st;
u64 ref_live_blocks(void) { return st.count; }
void ref_reset(void) { while (st.count) free(st.live[--st.count].p); free(st.live); memset(&st, 0, sizeof st); }
static Live *find(const void *p) { for (u64 i = 0; i < st.count; i++) if (st.live[i].p == p) return &st.live[i]; return 0; }
static void *get(u64 n, u64 align) {
    if (st.count == st.cap) { st.cap = st.cap * 2 + 16; st.live = realloc(st.live, st.cap * sizeof *st.live); assert(st.live); }
    void *p = 0;
    if (posix_memalign(&p, align < 16 ? 16 : align, n ? n : 1)) abort();
    memset(p, 0xCD, n);
    st.live[st.count++] = (Live){p, n, align};
    return p;
}
static void drop(void *p, int aligned) { if (!p) return; Live *l = find(p); assert(l && !l->align == !aligned); free(p); *l = st.live[--st.count]; }
static void *resize(void *p, u64 n, u64 align, int zero) {
    const Live old = *find(p);
    char *q = get(n, align);
    memcpy(q, p, old.n < n ? old.n : n);
    if (zero && n > old.n) memset(q + old.n, 0, n - old.n);
    drop(p, align != 0);
    return q;
}
void *ref_malloc(u64 n) { return get(n, 0); }
void ref_free(void *p) { drop(p, 0); }
void *ref_realloc(void *p, u64 n) { if (!p) return get(n, 0); if (!n) { drop(p, 0); return 0; } return resize(p, n, 0, 0); }
u64 ref__msize(void *p) { return find(p)->n; }
void *ref__recalloc(void *p, u64 c, u64 n) {
    if (!p) return memset(get(c * n, 0), 0, c * n);
    if (!(c * n)) { drop(p, 0); return 0; }
    return resize(p, c * n, 0, 1);
}
void *ref__aligned_malloc(u64 n, u64 a) { return get(n, a); }
void ref__aligned_free(void *p) { drop(p, 1); }
void *ref__aligned_realloc(void *p, u64 n, u64 a) { if (!p) return get(n, a); if (!n) { drop(p, 1); return 0; } return resize(p, n, a, 0); }
char *ref__strdup(const char *s) { return s ? strcpy(get(strlen(s) + 1, 0), s) : 0; }
wch *ref__wcsdup(const wch *s) { return s ? ref_wcscpy(get(2 * ref_wcslen(s) + 2, 0), s) : 0; }
#define HANDLE 0x7F000001ull
static int right(u64 heap) { if (heap != HANDLE) st.error = 6; return heap == HANDLE; }
u64 ref_GetProcessHeap(void) { return HANDLE; }
void *ref_HeapAlloc(u64 h, u32 f, u64 n) { if (!right(h)) return 0; void *p = get(n, 0); return f & 8 ? memset(p, 0, n) : p; }
void *ref_HeapReAlloc(u64 h, u32 f, void *p, u64 n) { return right(h) ? resize(p, n, 0, (f & 8) != 0) : 0; }
i32 ref_HeapFree(u64 h, u32 f, void *p) { (void)f; if (!right(h)) return 0; drop(p, 0); return 1; }
u64 ref_HeapSize(u64 h, u32 f, const void *p) { (void)f; if (!right(h)) return UINT64_MAX; const Live *l = find(p); if (l && !l->align) return l->n; st.error = 87; return UINT64_MAX; }
i32 ref_HeapValidate(u64 h, u32 f, const void *p) { (void)f; return right(h) && (!p || (find(p) && !find(p)->align)); }

/* ---- threads ---- */
u32 ref_TlsAlloc(void) { for (u32 i = 0; i < 1088; i++) if (!st.used[i]) { st.used[i] = 1; st.tls[i] = 0; return i; } st.error = 259; return UINT32_MAX; }
static int slot(u32 i) { const int ok = i < 1088 && st.used[i]; if (!ok) st.error = 87; return ok; }
i32 ref_TlsFree(u32 i) { if (!slot(i)) return 0; st.used[i] = 0; return 1; }
u64 ref_TlsGetValue(u32 i) { if (!slot(i)) return 0; st.error = 0; return st.tls[i]; }
i32 ref_TlsSetValue(u32 i, u64 v) { if (!slot(i)) return 0; st.tls[i] = v; return 1; }
u32 ref_GetLastError(void) { return st.error; }
void ref_SetLastError(u32 e) { st.error = e; }
u32 ref_GetCurrentThreadId(void) { return 0x1000; }
u32 ref_GetCurrentProcessId(void) { return 0x40001000; }
/* ---- locks: only what one thread can see ---- */
void ref_InitializeSRWLock(u64 *l) { *l = 0; }
uint8_t ref_TryAcquireSRWLockExclusive(u64 *l) { if (*l) return 0; *l = 1; return 1; }
void ref_AcquireSRWLockExclusive(u64 *l) { const int ok = ref_TryAcquireSRWLockExclusive(l); assert(ok); (void)ok; }
void ref_ReleaseSRWLockExclusive(u64 *l) { assert(*l == 1); *l = 0; }
uint8_t ref_TryAcquireSRWLockShared(u64 *l) { if (*l == 1) return 0; *l = *l ? *l + 16 : 17; return 1; }
void ref_AcquireSRWLockShared(u64 *l) { const int ok = ref_TryAcquireSRWLockShared(l); assert(ok); (void)ok; }
void ref_ReleaseSRWLockShared(u64 *l) { assert(*l > 1); *l = *l == 17 ? 0 : *l - 16; }
i32 ref_InitializeCriticalSectionEx(Section *s, u32 spin, u32 flags) {
    if (spin >> 24 || flags & ~0x1F000000u) { st.error = 87; return 0; }
    *s = (Section){UINT64_MAX, -1, 0, 0, ++st.token, spin};
    return 1;
}
i32 ref_InitializeCriticalSectionAndSpinCount(Section *s, u32 spin) { return ref_InitializeCriticalSectionEx(s, spin & 0xFFFFFF, 0); }
void ref_InitializeCriticalSection(Section *s) { ref_InitializeCriticalSectionEx(s, 0, 0); }
void ref_EnterCriticalSection(Section *s) { s->depth++; s->locks = -2; s->owner = ref_GetCurrentThreadId(); }
i32 ref_TryEnterCriticalSection(Section *s) { ref_EnterCriticalSection(s); return 1; }
void ref_LeaveCriticalSection(Section *s) { assert(s->depth > 0); if (!--s->depth) { s->locks = -1; s->owner = 0; } }
void ref_DeleteCriticalSection(Section *s) { assert(!s->depth); memset(s, 0, sizeof *s); }
/* ---- the deterministic clock: 10 s at the start, 0.1 ms per question ---- */
static u64 clock_now(void) { return 100000000 + 1000 * ++st.clock; }
i32 ref_QueryPerformanceFrequency(int64_t *f) { *f = 10000000; return 1; }
i32 ref_QueryPerformanceCounter(int64_t *t) { *t = (int64_t)clock_now(); return 1; }
u64 ref_GetTickCount64(void) { return clock_now() / 10000; }
u32 ref_GetTickCount(void) { return (u32)ref_GetTickCount64(); }
