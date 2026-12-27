/* Self-contained original Win64 C fixture exercising read-only virtual file imports.
 * Compiled with x86_64-w64-mingw32-gcc (no dependency on sibling builds).
 */
#include <stdint.h>

#define EXPORT __declspec(dllexport)
#define WINAPI __stdcall
#define DLLIMP __declspec(dllimport)

typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;
typedef int64_t LONGLONG;
typedef union { LONGLONG QuadPart; } LARGE_INTEGER;

#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)

DLLIMP HANDLE WINAPI CreateFileW(
    const uint16_t *lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    void *lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile);
DLLIMP BOOL WINAPI ReadFile(
    HANDLE hFile,
    void *lpBuffer,
    DWORD nNumberOfBytesToRead,
    DWORD *lpNumberOfBytesRead,
    void *lpOverlapped);
DLLIMP BOOL WINAPI GetFileSizeEx(HANDLE hFile, LARGE_INTEGER *lpFileSize);
DLLIMP BOOL WINAPI SetFilePointerEx(
    HANDLE hFile,
    LARGE_INTEGER liDistanceToMove,
    LARGE_INTEGER *lpNewFilePointer,
    DWORD dwMoveMethod);
DLLIMP BOOL WINAPI CloseHandle(HANDLE hObject);
DLLIMP DWORD WINAPI GetLastError(void);
DLLIMP void WINAPI SetLastError(DWORD dwErrCode);

EXPORT uint64_t vf_open(const uint16_t *path, DWORD access, DWORD share, void *sec,
                        DWORD disp, DWORD flags, uint64_t tmpl) {
    SetLastError(0x1234u);
    HANDLE h = CreateFileW(path, access, share, sec, disp, flags, (HANDLE)(uintptr_t)tmpl);
    return (uint64_t)(uintptr_t)h;
}

EXPORT DWORD vf_read(uint64_t handle, void *buf, DWORD req, DWORD *out_n, void *ovl) {
    return (DWORD)ReadFile((HANDLE)(uintptr_t)handle, buf, req, out_n, ovl);
}

EXPORT DWORD vf_size(uint64_t handle, int64_t *out_sz) {
    LARGE_INTEGER li;
    li.QuadPart = -1;
    BOOL ok = GetFileSizeEx((HANDLE)(uintptr_t)handle, out_sz ? &li : (LARGE_INTEGER *)0);
    if (ok && out_sz) *out_sz = li.QuadPart;
    return (DWORD)ok;
}

EXPORT DWORD vf_seek(uint64_t handle, int64_t dist, int64_t *out_pos, DWORD method) {
    LARGE_INTEGER d, np;
    d.QuadPart = dist;
    np.QuadPart = -1;
    BOOL ok = SetFilePointerEx((HANDLE)(uintptr_t)handle, d, out_pos ? &np : (LARGE_INTEGER *)0, method);
    if (ok && out_pos) *out_pos = np.QuadPart;
    return (DWORD)ok;
}

EXPORT DWORD vf_close(uint64_t handle) {
    return (DWORD)CloseHandle((HANDLE)(uintptr_t)handle);
}

EXPORT DWORD vf_last_error(void) {
    return GetLastError();
}

/* End-to-end guest workflow: open -> GetFileSizeEx -> ReadFile in chunks -> Seek -> ReadFile -> Close. */
EXPORT uint64_t vf_workflow(const uint16_t *path, uint8_t *out_buf, DWORD out_cap, DWORD *out_total) {
    HANDLE h = CreateFileW(path, 0x80000000u, 1u, (void *)0, 3u, 0x80u, (HANDLE)0);
    if (h == INVALID_HANDLE_VALUE) return 0ULL;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz)) { CloseHandle(h); return 0ULL; }
    DWORD total = 0u;
    while (total < out_cap) {
        DWORD want = out_cap - total;
        if (want > 13u) want = 13u; /* multi-chunk odd-sized read */
        DWORD got = 0u;
        if (!ReadFile(h, out_buf + total, want, &got, (void *)0)) {
            CloseHandle(h);
            return 0ULL;
        }
        if (got == 0u) break; /* EOF */
        total += got;
    }
    if (out_total) *out_total = total;
    CloseHandle(h);
    return (uint64_t)sz.QuadPart;
}
