/* Shared by fixture.c, ref_win32.c and harness.c. The same functions exist translated from a Win64 .exe and built for arm64,
 * where every import `f` is replaced by the independent model `ref_f` of ref_win32.c. `long` has 32 bits, wchar_t 16. */
#pragma once
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef int32_t i32;
typedef uint16_t wch;
#ifdef _WIN32
#ifdef DIRECT
#define LIB __declspec(dllimport)
#else
#define LIB extern
#endif
#define W(n) n
#define API __declspec(dllexport) __attribute__((noinline))
#define GLOBAL static
#else
#define LIB extern
#define W(n) ref_##n
#define API __attribute__((noinline))
#define GLOBAL static _Thread_local                 /* one thread of the reference is one instance */
#endif
typedef struct { u64 debug; i32 locks, depth; u64 owner, semaphore, spin; } Section;    /* CRITICAL_SECTION */

/* ---- the imports: X(result, name, arguments) ---- */
#define D1(X) X(cbrt) X(log2) X(exp2) X(expm1) X(log1p) X(acosh) X(asinh) X(atanh) X(rint) X(nearbyint) X(_chgsign)
#define F1(X) X(cbrtf) X(log2f) X(exp2f) X(expm1f) X(log1pf) X(acoshf) X(asinhf) X(atanhf) X(rintf) X(nearbyintf) X(_chgsignf)
#define D2(X) X(fmin) X(fmax) X(copysign) X(_copysign) X(hypot) X(nextafter)
#define F2(X) X(fminf) X(fmaxf) X(copysignf) X(_copysignf) X(hypotf) X(nextafterf)
#define ID(n) LIB double W(n)(double);
D1(ID)
#undef ID
#define ID(n) LIB float W(n)(float);
F1(ID)
#undef ID
#define ID(n) LIB double W(n)(double, double);
D2(ID)
#undef ID
#define ID(n) LIB float W(n)(float, float);
F2(ID)
#undef ID
#define OTHERS(X) \
    X(double, fma, (double, double, double)) X(float, fmaf, (float, float, float)) X(double, scalbn, (double, i32)) \
    X(float, scalbnf, (float, i32)) X(float, ldexpf, (float, i32)) X(float, frexpf, (float, i32 *)) \
    X(i32, lrint, (double)) X(i32, lrintf, (float)) X(int64_t, llrint, (double)) X(int64_t, llrintf, (float)) \
    X(i32, _finite, (double)) X(i32, _finitef, (float)) X(i32, _isnan, (double)) X(i32, _isnanf, (float)) X(short, _dclass, (double)) X(short, _fdclass, (float)) \
    X(i32, strcmp, (const char *, const char *)) X(i32, strncmp, (const char *, const char *, u64)) X(char *, strcpy, (char *, const char *)) \
    X(char *, strncpy, (char *, const char *, u64)) X(char *, strcat, (char *, const char *)) X(char *, strncat, (char *, const char *, u64)) \
    X(char *, strchr, (const char *, i32)) X(char *, strrchr, (const char *, i32)) X(char *, strstr, (const char *, const char *)) \
    X(u64, strnlen, (const char *, u64)) X(u64, strspn, (const char *, const char *)) X(u64, strcspn, (const char *, const char *)) \
    X(char *, strpbrk, (const char *, const char *)) X(i32, _stricmp, (const char *, const char *)) X(i32, _strnicmp, (const char *, const char *, u64)) \
    X(u64, wcslen, (const wch *)) X(i32, wcscmp, (const wch *, const wch *)) X(i32, wcsncmp, (const wch *, const wch *, u64)) \
    X(wch *, wcscpy, (wch *, const wch *)) X(wch *, wcsncpy, (wch *, const wch *, u64)) X(wch *, wcschr, (const wch *, wch)) \
    X(wch *, wcsrchr, (const wch *, wch)) X(wch *, wcsstr, (const wch *, const wch *)) X(u64, wcsnlen, (const wch *, u64)) \
    X(wch *, wmemcpy, (wch *, const wch *, u64)) X(wch *, wmemmove, (wch *, const wch *, u64)) X(i32, wmemcmp, (const wch *, const wch *, u64)) \
    X(wch *, wmemset, (wch *, wch, u64)) X(wch *, wmemchr, (const wch *, wch, u64)) \
    X(i32, abs, (i32)) X(i32, labs, (i32)) X(int64_t, llabs, (int64_t)) X(i32, atoi, (const char *)) X(i32, atol, (const char *)) X(int64_t, atoll, (const char *)) \
    X(i32, strtol, (const char *, char **, i32)) X(u32, strtoul, (const char *, char **, i32)) X(int64_t, strtoll, (const char *, char **, i32)) \
    X(u64, strtoull, (const char *, char **, i32)) X(double, strtod, (const char *, char **)) X(float, strtof, (const char *, char **)) \
    X(void *, malloc, (u64)) X(void, free, (void *)) X(void *, realloc, (void *, u64)) \
    X(u64, _msize, (void *)) X(void *, _recalloc, (void *, u64, u64)) X(void *, _aligned_malloc, (u64, u64)) X(void, _aligned_free, (void *)) \
    X(void *, _aligned_realloc, (void *, u64, u64)) X(char *, _strdup, (const char *)) X(wch *, _wcsdup, (const wch *)) \
    X(u64, GetProcessHeap, (void)) X(void *, HeapAlloc, (u64, u32, u64)) X(void *, HeapReAlloc, (u64, u32, void *, u64)) X(i32, HeapFree, (u64, u32, void *)) \
    X(u64, HeapSize, (u64, u32, const void *)) X(i32, HeapValidate, (u64, u32, const void *)) \
    X(u32, TlsAlloc, (void)) X(i32, TlsFree, (u32)) X(u64, TlsGetValue, (u32)) X(i32, TlsSetValue, (u32, u64)) \
    X(u32, GetLastError, (void)) X(void, SetLastError, (u32)) X(u32, GetCurrentThreadId, (void)) X(u32, GetCurrentProcessId, (void)) \
    X(void, InitializeSRWLock, (u64 *)) X(void, AcquireSRWLockExclusive, (u64 *)) X(uint8_t, TryAcquireSRWLockExclusive, (u64 *)) \
    X(void, ReleaseSRWLockExclusive, (u64 *)) X(void, AcquireSRWLockShared, (u64 *)) X(uint8_t, TryAcquireSRWLockShared, (u64 *)) \
    X(void, ReleaseSRWLockShared, (u64 *)) X(void, InitializeCriticalSection, (Section *)) \
    X(i32, InitializeCriticalSectionAndSpinCount, (Section *, u32)) X(i32, InitializeCriticalSectionEx, (Section *, u32, u32)) \
    X(void, EnterCriticalSection, (Section *)) X(i32, TryEnterCriticalSection, (Section *)) X(void, LeaveCriticalSection, (Section *)) \
    X(void, DeleteCriticalSection, (Section *)) X(i32, QueryPerformanceFrequency, (int64_t *)) X(i32, QueryPerformanceCounter, (int64_t *)) \
    X(u32, GetTickCount, (void)) X(u64, GetTickCount64, (void))
#define DECLARE(r, n, a) LIB r W(n) a;
OTHERS(DECLARE)
#undef DECLARE

/* ---- direct calls: wi_str, wi_wstr, wi_int and wi_win choose one import by number ---- */
enum { S_CMP, S_NCMP, S_CPY, S_NCPY, S_CAT, S_NCAT, S_CHR, S_RCHR, S_STR, S_NLEN, S_SPN, S_CSPN, S_PBRK, S_ICMP, S_NICMP, S_COUNT };
enum { X_LEN, X_CMP, X_NCMP, X_CPY, X_NCPY, X_CHR, X_RCHR, X_STR, X_NLEN, X_MCPY, X_MMOVE, X_MCMP, X_MSET, X_MCHR, X_COUNT };
enum { N_TOL, N_TOUL, N_TOLL, N_TOULL, N_ATOI, N_ATOL, N_ATOLL, N_ABS, N_LABS, N_LLABS, N_COUNT };
enum { V_MALLOC, V_FREE, V_REALLOC, V_MSIZE, V_RECALLOC, V_AMALLOC, V_AFREE, V_AREALLOC, V_STRDUP, V_WCSDUP,
       V_HEAP, V_HALLOC, V_HREALLOC, V_HFREE, V_HSIZE, V_HVALID, V_TALLOC, V_TFREE, V_TGET, V_TSET, V_ERR, V_SETERR, V_TID, V_PID,
       V_SRWINIT, V_LOCK, V_TRYLOCK, V_UNLOCK, V_SHARE, V_TRYSHARE, V_UNSHARE, V_CSINIT, V_CSSPIN, V_CSEX, V_ENTER, V_TRYENTER, V_LEAVE, V_DELETE,
       V_QPF, V_QPC, V_TICK, V_TICK64, V_COUNT };
API double wi_d1(u32 k, double x);
API float wi_f1(u32 k, float x);
API double wi_d2(u32 k, double x, double y);
API float wi_f2(u32 k, float x, float y);
API double wi_d3(double x, double y, double z);
API float wi_f3(float x, float y, float z);
API double wi_scale(double x, i32 n);
API float wi_scalef(u32 k, float x, i32 n);
API float wi_split(float x, i32 *e);
API u64 wi_dk(u32 k, double x);                           /* lrint llrint _finite _isnan _dclass */
API u64 wi_fk(u32 k, float x);
API u64 wi_str(u32 k, char *a, const char *b, u64 n);
API u64 wi_wstr(u32 k, wch *a, const wch *b, u64 n);
API u64 wi_int(u32 k, const char *s, char **end, u64 base);
API u64 wi_flt(u32 k, const char *s, char **end);         /* the bits of strtod or strtof */
API u64 wi_win(u32 k, u64 a, u64 b, u64 c, u64 d);
API u64 wi_peek(const void *p, u32 size);
API void wi_poke(void *p, u64 v, u32 size);
API u64 wi_where(u32 k);                                  /* addresses of guest objects */
/* ---- programs that combine them; the results do not depend on addresses ---- */
API u64 wi_words(const char *text, char *out, u32 room);
API u64 wi_wide(const char *text, u32 seed);
API u64 wi_blocks(u32 seed, u32 rounds);
API u64 wi_session(u32 seed, u32 rounds);
API u64 wi_numbers(u32 seed);
API u64 start(void);
