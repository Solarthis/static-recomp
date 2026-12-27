#!/usr/bin/env python3
"""Opt-in read-only virtual file imports on top of ../win32-imports/win32_imports.py (v1.0).

Drop-in subclass of win32_imports.Program with per-instance, caller-supplied immutable in-memory files only
and synthetic opaque 64-bit handles. Zero guest access to host filesystem, devices, or network.

Supported Win32 imports (explicit DLL mappings, no wildcards):
  kernel32.dll, api-ms-win-core-file-l1-1-0.dll, api-ms-win-core-file-l1-2-0.dll, api-ms-win-core-file-l1-2-1.dll:
    CreateFileW        read-only OPEN_EXISTING only; rejects writes, create/truncate, overlapped, non-NULL
                       security/template, bad path traversal, drive/device/UNC paths, and reserved DOS names
    ReadFile           synchronous only (lpOverlapped == NULL); Win32 EOF = TRUE with *lpNumberOfBytesRead == 0
    GetFileSizeEx      writes signed 64-bit file size via checked guest memory store
    SetFilePointerEx   FILE_BEGIN / FILE_CURRENT / FILE_END with overflow & negative-seek checks

  kernel32.dll, api-ms-win-core-handle-l1-1-0.dll:
    CloseHandle        closes synthetic virtual file handles; rejects NULL, INVALID_HANDLE_VALUE, PROCESS_HEAP,
                       unknown, and stale/double-closed handles

Host-side C API added to the generated header:
  int    vfs_add_file(X64MutInstance *inst, const char *path, const uint8_t *data, size_t size);
  void   vfs_clear_files(X64MutInstance *inst);
  size_t vfs_file_count(const X64MutInstance *inst);
  size_t vfs_open_handles(const X64MutInstance *inst);

Every instance starts with an empty virtual file table and its own handle/generation table. All virtual files and
open handles belong solely to that X64MutInstance and are dropped on instance_reset() and instance_free().
Nothing outside static-recomp/file-imports/ is modified.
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
_WIN32_IMPORTS_VERSIONS = {"1.0"}

# Limits (per X64MutInstance)
MAX_VIRTUAL_FILES = 128
MAX_OPEN_HANDLES = 256
MAX_PATH_CHARS = 260
MAX_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB cap per mounted in-memory file

# Win32 constants
INVALID_HANDLE_VALUE = 0xFFFFFFFFFFFFFFFF
HANDLE_MAGIC_TAG = 0x7E000000  # distinct from 0, INVALID_HANDLE_VALUE, and PROCESS_HEAP (0x7F000001)

ERROR_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_TOO_MANY_OPEN_FILES = 4
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_HANDLE = 6
ERROR_NOT_ENOUGH_MEMORY = 8
ERROR_NOT_SUPPORTED = 50
ERROR_INVALID_PARAMETER = 87
ERROR_INVALID_NAME = 123
ERROR_NEGATIVE_SEEK = 131
ERROR_ALREADY_EXISTS = 183
ERROR_FILENAME_EXCED_RANGE = 206

# Explicit DLL lists (NO wildcards)
FILE_DLLS: Tuple[str, ...] = (
    "kernel32.dll",
    "api-ms-win-core-file-l1-1-0.dll",
    "api-ms-win-core-file-l1-2-0.dll",
    "api-ms-win-core-file-l1-2-1.dll",
)
HANDLE_DLLS: Tuple[str, ...] = (
    "kernel32.dll",
    "api-ms-win-core-handle-l1-1-0.dll",
)


def _private_win32_imports():
    """Load a private copy of win32_imports (and its full stack), restoring sys.modules and sys.path."""
    before, saved = dict(sys.modules), list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location(
            "_file_imports_wi", HERE.parent / "win32-imports" / "win32_imports.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before)
        sys.path[:] = saved
    if mod.API_VERSION not in _WIN32_IMPORTS_VERSIONS:
        raise RuntimeError(f"win32-imports API {mod.API_VERSION} has not been reviewed for file-imports/")
    return mod


wi = _private_win32_imports()
we, hp, im, md = wi.we, wi.hp, wi.im, wi.md
LinkError, ImportUnit, IMPORT_ISSUE = wi.LinkError, wi.ImportUnit, wi.IMPORT_ISSUE
DEFAULT_HEAP, DEFAULT_MAX_ARGS, DEFAULT_BACKEND = wi.DEFAULT_HEAP, wi.DEFAULT_MAX_ARGS, wi.DEFAULT_BACKEND
CLOCK_MODES, PROCESS_HEAP = wi.CLOCK_MODES, wi.PROCESS_HEAP


def _file_table() -> Dict[Tuple[str, str], str]:
    out: Dict[Tuple[str, str], str] = {}
    specs: List[Tuple[Tuple[str, ...], str, str]] = [
        (
            FILE_DLLS,
            "CreateFileW",
            "const uint64_t _vf_r = X64MI(vfs_create_w)(ctx, rsp); X64MI(ret_i)(ctx, _vf_r);",
        ),
        (
            FILE_DLLS,
            "ReadFile",
            "const uint64_t _vf_r = X64MI(vfs_read)(ctx, rsp); X64MI(ret_i)(ctx, _vf_r);",
        ),
        (
            FILE_DLLS,
            "GetFileSizeEx",
            "const uint64_t _vf_r = X64MI(vfs_size)(ctx); X64MI(ret_i)(ctx, _vf_r);",
        ),
        (
            FILE_DLLS,
            "SetFilePointerEx",
            "const uint64_t _vf_r = X64MI(vfs_seek)(ctx); X64MI(ret_i)(ctx, _vf_r);",
        ),
        (
            HANDLE_DLLS,
            "CloseHandle",
            "const uint64_t _vf_r = X64M(vfs_close)(ctx->inst, ctx->rcx); X64MI(ret_i)(ctx, _vf_r);",
        ),
    ]
    for dlls, name, body in specs:
        for dll in dlls:
            out[(dll, name)] = body
    return out


ADDED: Dict[Tuple[str, str], str] = _file_table()
if ADDED.keys() & im.SUPPORTED.keys():
    raise RuntimeError(f"overlap with existing win32_imports mappings: {sorted(ADDED.keys() & im.SUPPORTED.keys())}")
im.SUPPORTED.update(ADDED)
SUPPORTED = im.SUPPORTED

# ---------------------------------------------------------------- C glue helpers (per import unit)

_FILE_HELPERS = r"""#ifndef X64M_FILE_HELPERS
#define X64M_FILE_HELPERS
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"

/* Read a bounded NUL-terminated UTF-16LE string from guest memory.
 * Rejects non-ASCII code units (>= 0x7F) and control chars (< 0x20) cleanly. */
static uint32_t X64MI(vfs_read_wpath)(X64State *c, uint64_t addr, char out[261]) {
    if (!addr) return 87u; /* ERROR_INVALID_PARAMETER */
    size_t n = 0;
    for (;;) {
        if (n >= 260u) {
            uint64_t term = x64_load_n(c, addr + n * 2ULL, 2);
            if (term == 0ULL) break;
            return 206u; /* ERROR_FILENAME_EXCED_RANGE */
        }
        uint64_t ch = x64_load_n(c, addr + n * 2ULL, 2);
        if (ch == 0ULL) break;
        if (ch < 0x20ULL || ch >= 0x7FULL) return 123u; /* ERROR_INVALID_NAME */
        out[n++] = (char)ch;
    }
    out[n] = '\0';
    return 0u;
}

static uint64_t X64MI(vfs_create_w)(X64State *c, uint64_t rsp) {
    char path[261];
    uint32_t err = X64MI(vfs_read_wpath)(c, c->rcx, path);
    if (err != 0u) {
        c->inst->win_error = err;
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    uint32_t access = (uint32_t)c->rdx;
    uint32_t share = (uint32_t)c->r8;
    uint64_t sec_attr = c->r9;
    uint32_t disp = (uint32_t)x64_load_n(c, rsp + 0x28ULL, 8);
    uint32_t flags = (uint32_t)x64_load_n(c, rsp + 0x30ULL, 8);
    uint64_t tmpl = x64_load_n(c, rsp + 0x38ULL, 8);
    return X64M(vfs_open)(c->inst, path, access, share, sec_attr, disp, flags, tmpl);
}

static uint64_t X64MI(vfs_read)(X64State *c, uint64_t rsp) {
    uint64_t handle = c->rcx;
    uint64_t buf = c->rdx;
    uint32_t req = (uint32_t)c->r8;
    uint64_t out_n_addr = c->r9;
    uint64_t overlapped = x64_load_n(c, rsp + 0x28ULL, 8);

    if (overlapped != 0ULL) {
        c->inst->win_error = 50u; /* ERROR_NOT_SUPPORTED: synchronous only */
        return 0ULL;
    }
    if (out_n_addr != 0ULL) {
        x64_store_n(c, out_n_addr, 0ULL, 4);
    }
    if (req > 0u && buf == 0ULL) {
        c->inst->win_error = 87u; /* ERROR_INVALID_PARAMETER */
        return 0ULL;
    }

    uint64_t avail = 0ULL;
    uint32_t err = X64M(vfs_read_begin)(c->inst, handle, &avail);
    if (err != 0u) {
        c->inst->win_error = err;
        return 0ULL;
    }

    uint32_t total = (uint32_t)((avail < (uint64_t)req) ? avail : (uint64_t)req);
    if (total > 0u) {
        if (buf + ((uint64_t)total - 1ULL) < buf) {
            x64_trap(c, "ReadFile destination range wraps around");
        }
        uint8_t tmp[4096];
        uint32_t done = 0u;
        while (done < total) {
            uint32_t chunk = total - done;
            if (chunk > (uint32_t)sizeof(tmp)) chunk = (uint32_t)sizeof(tmp);
            uint32_t got = X64M(vfs_read_copy)(c->inst, handle, done, tmp, chunk);
            for (uint32_t i = 0u; i < got; i++) {
                x64_store_n(c, buf + (uint64_t)done + (uint64_t)i, tmp[i], 1);
            }
            done += got;
            if (got == 0u) break;
        }
        X64M(vfs_read_commit)(c->inst, handle, done);
        total = done;
    }

    if (out_n_addr != 0ULL) {
        x64_store_n(c, out_n_addr, (uint64_t)total, 4);
    }
    c->inst->win_error = 0u; /* ERROR_SUCCESS (EOF is TRUE with *out_n == 0) */
    return 1ULL;
}

static uint64_t X64MI(vfs_size)(X64State *c) {
    uint64_t handle = c->rcx;
    uint64_t out_addr = c->rdx;
    uint64_t sz = 0ULL;
    uint32_t err = X64M(vfs_get_size)(c->inst, handle, &sz);
    if (err != 0u) {
        c->inst->win_error = err;
        return 0ULL;
    }
    if (out_addr == 0ULL) {
        c->inst->win_error = 87u; /* ERROR_INVALID_PARAMETER */
        return 0ULL;
    }
    x64_store_n(c, out_addr, sz, 8);
    c->inst->win_error = 0u;
    return 1ULL;
}

static uint64_t X64MI(vfs_seek)(X64State *c) {
    uint64_t handle = c->rcx;
    int64_t dist = (int64_t)c->rdx;
    uint64_t out_addr = c->r8;
    uint32_t method = (uint32_t)c->r9;
    uint64_t next_pos = 0ULL;
    uint32_t err = X64M(vfs_seek_compute)(c->inst, handle, dist, method, &next_pos);
    if (err != 0u) {
        c->inst->win_error = err;
        return 0ULL;
    }
    if (out_addr != 0ULL) {
        x64_store_n(c, out_addr, next_pos, 8);
    }
    X64M(vfs_seek_commit)(c->inst, handle, next_pos);
    c->inst->win_error = 0u;
    return 1ULL;
}

#pragma clang diagnostic pop
#endif
"""

# ---------------------------------------------------------------- Header & Runtime C code

_FIELDS = """
    struct X64Vfs *vfs;           /* host side only, NULL until virtual files are mounted */
} X64MutInstance;"""

_DECLARATIONS = f"""
/* ---- Read-only virtual file imports (per instance, in-memory only) ---- */
#define X64_VFS_MAX_FILES {MAX_VIRTUAL_FILES}u
#define X64_VFS_MAX_HANDLES {MAX_OPEN_HANDLES}u
#define X64_VFS_MAX_PATH {MAX_PATH_CHARS}u
#define X64_VFS_INVALID_HANDLE 0x{INVALID_HANDLE_VALUE:x}ULL
int X64M(vfs_add_file)(X64MutInstance *inst, const char *path, const uint8_t *data, size_t size);
void X64M(vfs_clear_files)(X64MutInstance *inst);
size_t X64M(vfs_file_count)(const X64MutInstance *inst);
size_t X64M(vfs_open_handles)(const X64MutInstance *inst);
uint64_t X64M(vfs_open)(X64MutInstance *inst, const char *path, uint32_t access, uint32_t share,
                        uint64_t sec_attr, uint32_t disp, uint32_t flags, uint64_t tmpl);
uint32_t X64M(vfs_read_begin)(X64MutInstance *inst, uint64_t handle, uint64_t *avail_out);
uint32_t X64M(vfs_read_copy)(X64MutInstance *inst, uint64_t handle, uint32_t off, uint8_t *dst, uint32_t len);
void X64M(vfs_read_commit)(X64MutInstance *inst, uint64_t handle, uint32_t advanced);
uint32_t X64M(vfs_get_size)(X64MutInstance *inst, uint64_t handle, uint64_t *size_out);
uint32_t X64M(vfs_seek_compute)(X64MutInstance *inst, uint64_t handle, int64_t dist, uint32_t method, uint64_t *pos_out);
void X64M(vfs_seek_commit)(X64MutInstance *inst, uint64_t handle, uint64_t new_pos);
uint64_t X64M(vfs_close)(X64MutInstance *inst, uint64_t handle);
"""

_EARLY = "static void vfs_drop(X64MutInstance *inst);\n"

_VFS_RUNTIME = f"""
/* ---- Read-only in-memory virtual filesystem (per instance, zero host FS/device/network access) ---- */
#define VFS_MAX_FILES {MAX_VIRTUAL_FILES}u
#define VFS_MAX_HANDLES {MAX_OPEN_HANDLES}u
#define VFS_MAX_PATH {MAX_PATH_CHARS}u
#define VFS_MAX_FILE_BYTES {MAX_FILE_BYTES}ULL
#define VFS_HANDLE_TAG 0x{HANDLE_MAGIC_TAG:x}ULL
#define VFS_INVALID_HANDLE 0x{INVALID_HANDLE_VALUE:x}ULL
""" + r"""
enum {
    VFS_ERR_OK = 0,
    VFS_ERR_FILE_NOT_FOUND = 2,
    VFS_ERR_TOO_MANY_OPEN_FILES = 4,
    VFS_ERR_ACCESS_DENIED = 5,
    VFS_ERR_INVALID_HANDLE = 6,
    VFS_ERR_NOT_ENOUGH_MEMORY = 8,
    VFS_ERR_NOT_SUPPORTED = 50,
    VFS_ERR_INVALID_PARAMETER = 87,
    VFS_ERR_INVALID_NAME = 123,
    VFS_ERR_NEGATIVE_SEEK = 131,
    VFS_ERR_ALREADY_EXISTS = 183,
    VFS_ERR_FILENAME_EXCED_RANGE = 206,
};

typedef struct {
    char path[VFS_MAX_PATH + 1];
    uint8_t *data;
    uint64_t size;
    uint8_t used;
} VfsFile;

typedef struct {
    uint64_t handle;
    uint64_t pos;
    uint32_t file_idx;
    uint8_t used;
} VfsHandle;

struct X64Vfs {
    VfsFile files[VFS_MAX_FILES];
    VfsHandle handles[VFS_MAX_HANDLES];
    uint32_t file_count;
    uint32_t open_count;
    uint32_t next_gen;
};

static struct X64Vfs *vfs_ensure(X64MutInstance *inst) {
    if (inst->vfs) return inst->vfs;
    inst->vfs = (struct X64Vfs *)calloc(1, sizeof(*inst->vfs));
    if (!inst->vfs) x64_trap_msg("no host memory for virtual file state");
    inst->vfs->next_gen = 1u;
    return inst->vfs;
}

static void vfs_drop(X64MutInstance *inst) {
    if (!inst->vfs) return;
    for (uint32_t i = 0; i < VFS_MAX_FILES; i++) {
        free(inst->vfs->files[i].data);
        inst->vfs->files[i].data = NULL;
    }
    free(inst->vfs);
    inst->vfs = NULL;
}

static int vfs_is_reserved_name(const char *seg, size_t len) {
    /* Compare base name before first '.' against Win32 DOS device names (case-insensitive, already lowered). */
    size_t base = 0;
    while (base < len && seg[base] != '.') base++;
    if (base == 3) {
        if ((seg[0] == 'c' && seg[1] == 'o' && seg[2] == 'n') ||
            (seg[0] == 'p' && seg[1] == 'r' && seg[2] == 'n') ||
            (seg[0] == 'a' && seg[1] == 'u' && seg[2] == 'x') ||
            (seg[0] == 'n' && seg[1] == 'u' && seg[2] == 'l')) return 1;
    } else if (base == 4) {
        if (((seg[0] == 'c' && seg[1] == 'o' && seg[2] == 'm') ||
             (seg[0] == 'l' && seg[1] == 'p' && seg[2] == 't')) &&
            seg[3] >= '1' && seg[3] <= '9') return 1;
    }
    return 0;
}

/* Strictly validate & normalize a relative ASCII virtual path:
 * - Rejects NULL, empty, > VFS_MAX_PATH chars, control chars, non-ASCII, ':', '<', '>', '"', '|', '?', '*'
 * - Rejects leading/trailing slashes, empty segments ('//'), '.', '..', trailing dot/space in a segment
 * - Rejects reserved DOS device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
 * - Normalizes '\' -> '/' and ASCII uppercase -> lowercase. */
static uint32_t vfs_normalize_path(const char *in, char out[VFS_MAX_PATH + 1]) {
    if (!in) return VFS_ERR_INVALID_PARAMETER;
    size_t len = 0;
    while (in[len] != '\0') {
        if (len >= VFS_MAX_PATH) return VFS_ERR_FILENAME_EXCED_RANGE;
        unsigned char ch = (unsigned char)in[len];
        if (ch < 0x20u || ch >= 0x7Fu) return VFS_ERR_INVALID_NAME;
        if (ch == '<' || ch == '>' || ch == ':' || ch == '"' || ch == '|' || ch == '?' || ch == '*') {
            return VFS_ERR_INVALID_NAME;
        }
        if (ch == '\\') ch = '/';
        else if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32u);
        out[len++] = (char)ch;
    }
    out[len] = '\0';
    if (len == 0u || out[0] == '/' || out[len - 1u] == '/') return VFS_ERR_INVALID_NAME;

    size_t pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && out[end] != '/') end++;
        size_t slen = end - pos;
        if (slen == 0u) return VFS_ERR_INVALID_NAME;
        const char *seg = out + pos;
        if (slen == 1u && seg[0] == '.') return VFS_ERR_INVALID_NAME;
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') return VFS_ERR_ACCESS_DENIED;
        if (seg[slen - 1u] == '.' || seg[slen - 1u] == ' ') return VFS_ERR_INVALID_NAME;
        if (vfs_is_reserved_name(seg, slen)) return VFS_ERR_ACCESS_DENIED;
        pos = (end < len) ? (end + 1u) : len;
    }
    return VFS_ERR_OK;
}

static VfsHandle *vfs_find_handle(const X64MutInstance *inst, uint64_t handle) {
    struct X64Vfs *v = inst ? inst->vfs : NULL;
    if (!v || handle == 0ULL || handle == VFS_INVALID_HANDLE || handle == X64_WIN32_PROCESS_HEAP) {
        return NULL;
    }
    if ((handle & 0xFFFFFF00ULL) != VFS_HANDLE_TAG) return NULL;
    uint32_t idx = (uint32_t)(handle & 0xFFu);
    if (idx >= VFS_MAX_HANDLES) return NULL;
    VfsHandle *h = &v->handles[idx];
    if (!h->used || h->handle != handle || h->file_idx >= VFS_MAX_FILES || !v->files[h->file_idx].used) {
        return NULL;
    }
    return h;
}

int X64M(vfs_add_file)(X64MutInstance *inst, const char *path, const uint8_t *data, size_t size) {
    if (!inst) return VFS_ERR_INVALID_PARAMETER;
    if (size > 0u && !data) return VFS_ERR_INVALID_PARAMETER;
    if ((uint64_t)size > VFS_MAX_FILE_BYTES) return VFS_ERR_INVALID_PARAMETER;
    char norm[VFS_MAX_PATH + 1];
    uint32_t err = vfs_normalize_path(path, norm);
    if (err != VFS_ERR_OK) return (int)err;

    struct X64Vfs *v = vfs_ensure(inst);
    uint32_t free_idx = VFS_MAX_FILES;
    for (uint32_t i = 0; i < VFS_MAX_FILES; i++) {
        if (v->files[i].used) {
            if (strcmp(v->files[i].path, norm) == 0) return VFS_ERR_ALREADY_EXISTS;
        } else if (free_idx == VFS_MAX_FILES) {
            free_idx = i;
        }
    }
    if (free_idx == VFS_MAX_FILES) return VFS_ERR_NOT_ENOUGH_MEMORY;

    uint8_t *copy = NULL;
    if (size > 0u) {
        copy = (uint8_t *)malloc(size);
        if (!copy) return VFS_ERR_NOT_ENOUGH_MEMORY;
        memcpy(copy, data, size);
    }
    VfsFile *f = &v->files[free_idx];
    memcpy(f->path, norm, strlen(norm) + 1u);
    f->data = copy;
    f->size = (uint64_t)size;
    f->used = 1u;
    v->file_count++;
    return VFS_ERR_OK;
}

void X64M(vfs_clear_files)(X64MutInstance *inst) {
    vfs_drop(inst);
}

size_t X64M(vfs_file_count)(const X64MutInstance *inst) {
    return (inst && inst->vfs) ? (size_t)inst->vfs->file_count : 0u;
}

size_t X64M(vfs_open_handles)(const X64MutInstance *inst) {
    return (inst && inst->vfs) ? (size_t)inst->vfs->open_count : 0u;
}

uint64_t X64M(vfs_open)(X64MutInstance *inst, const char *path, uint32_t access, uint32_t share,
                        uint64_t sec_attr, uint32_t disp, uint32_t flags, uint64_t tmpl) {
    enum {
        W_GENERIC_READ = 0x80000000u,
        W_FILE_READ_DATA = 0x0001u,
        W_FILE_READ_EA = 0x0008u,
        W_FILE_READ_ATTRIBUTES = 0x0080u,
        W_READ_CONTROL = 0x00020000u,
        W_SYNCHRONIZE = 0x00100000u,
        W_ALLOWED_ACCESS = W_GENERIC_READ | W_FILE_READ_DATA | W_FILE_READ_EA |
                           W_FILE_READ_ATTRIBUTES | W_READ_CONTROL | W_SYNCHRONIZE,
        W_OPEN_EXISTING = 3u,
        W_ALLOWED_SHARE = 0x00000007u, /* READ | WRITE | DELETE */
        W_ALLOWED_FLAGS = 0x00000001u | 0x00000080u | 0x08000000u | 0x10000000u,
        /* READONLY | NORMAL | SEQUENTIAL_SCAN | RANDOM_ACCESS */
    };
    char norm[VFS_MAX_PATH + 1];
    uint32_t err = vfs_normalize_path(path, norm);
    if (err != VFS_ERR_OK) { inst->win_error = err; return VFS_INVALID_HANDLE; }
    if (sec_attr != 0ULL || tmpl != 0ULL) { inst->win_error = VFS_ERR_NOT_SUPPORTED; return VFS_INVALID_HANDLE; }
    if ((access & ~W_ALLOWED_ACCESS) != 0u || (access & (W_GENERIC_READ | W_FILE_READ_DATA)) == 0u) {
        inst->win_error = VFS_ERR_ACCESS_DENIED;
        return VFS_INVALID_HANDLE;
    }
    if ((share & ~W_ALLOWED_SHARE) != 0u) {
        inst->win_error = VFS_ERR_INVALID_PARAMETER;
        return VFS_INVALID_HANDLE;
    }
    if (disp != W_OPEN_EXISTING) {
        inst->win_error = (disp >= 1u && disp <= 5u) ? VFS_ERR_ACCESS_DENIED : VFS_ERR_INVALID_PARAMETER;
        return VFS_INVALID_HANDLE;
    }
    if ((flags & ~W_ALLOWED_FLAGS) != 0u) {
        inst->win_error = VFS_ERR_NOT_SUPPORTED;
        return VFS_INVALID_HANDLE;
    }

    struct X64Vfs *v = inst->vfs;
    if (!v) { inst->win_error = VFS_ERR_FILE_NOT_FOUND; return VFS_INVALID_HANDLE; }

    uint32_t fidx = VFS_MAX_FILES;
    for (uint32_t i = 0; i < VFS_MAX_FILES; i++) {
        if (v->files[i].used && strcmp(v->files[i].path, norm) == 0) {
            fidx = i;
            break;
        }
    }
    if (fidx == VFS_MAX_FILES) { inst->win_error = VFS_ERR_FILE_NOT_FOUND; return VFS_INVALID_HANDLE; }

    uint32_t hidx = VFS_MAX_HANDLES;
    for (uint32_t i = 0; i < VFS_MAX_HANDLES; i++) {
        if (!v->handles[i].used) {
            hidx = i;
            break;
        }
    }
    if (hidx == VFS_MAX_HANDLES) { inst->win_error = VFS_ERR_TOO_MANY_OPEN_FILES; return VFS_INVALID_HANDLE; }

    uint32_t gen = v->next_gen++;
    if (gen == 0u) gen = v->next_gen++;
    uint64_t handle = (((uint64_t)gen) << 32) | VFS_HANDLE_TAG | (uint64_t)hidx;
    v->handles[hidx] = (VfsHandle){ .handle = handle, .pos = 0ULL, .file_idx = fidx, .used = 1u };
    v->open_count++;
    inst->win_error = VFS_ERR_OK;
    return handle;
}

uint32_t X64M(vfs_read_begin)(X64MutInstance *inst, uint64_t handle, uint64_t *avail_out) {
    VfsHandle *h = vfs_find_handle(inst, handle);
    if (!h) return VFS_ERR_INVALID_HANDLE;
    const VfsFile *f = &inst->vfs->files[h->file_idx];
    *avail_out = (h->pos < f->size) ? (f->size - h->pos) : 0ULL;
    return VFS_ERR_OK;
}

uint32_t X64M(vfs_read_copy)(X64MutInstance *inst, uint64_t handle, uint32_t off, uint8_t *dst, uint32_t len) {
    VfsHandle *h = vfs_find_handle(inst, handle);
    if (!h || !dst || len == 0u) return 0u;
    const VfsFile *f = &inst->vfs->files[h->file_idx];
    uint64_t start = h->pos + (uint64_t)off;
    if (start < h->pos || start >= f->size) return 0u;
    uint64_t rem = f->size - start;
    uint32_t n = (rem < (uint64_t)len) ? (uint32_t)rem : len;
    if (n > 0u) memcpy(dst, f->data + start, (size_t)n);
    return n;
}

void X64M(vfs_read_commit)(X64MutInstance *inst, uint64_t handle, uint32_t advanced) {
    VfsHandle *h = vfs_find_handle(inst, handle);
    if (h) h->pos += (uint64_t)advanced;
}

uint32_t X64M(vfs_get_size)(X64MutInstance *inst, uint64_t handle, uint64_t *size_out) {
    VfsHandle *h = vfs_find_handle(inst, handle);
    if (!h) return VFS_ERR_INVALID_HANDLE;
    *size_out = inst->vfs->files[h->file_idx].size;
    return VFS_ERR_OK;
}

uint32_t X64M(vfs_seek_compute)(X64MutInstance *inst, uint64_t handle, int64_t dist, uint32_t method, uint64_t *pos_out) {
    VfsHandle *h = vfs_find_handle(inst, handle);
    if (!h) return VFS_ERR_INVALID_HANDLE;
    const VfsFile *f = &inst->vfs->files[h->file_idx];
    __int128 base = 0;
    if (method == 0u) base = 0;                            /* FILE_BEGIN */
    else if (method == 1u) base = (__int128)h->pos;        /* FILE_CURRENT */
    else if (method == 2u) base = (__int128)f->size;       /* FILE_END */
    else return VFS_ERR_INVALID_PARAMETER;
    __int128 target = base + (__int128)dist;
    if (target < 0) return VFS_ERR_NEGATIVE_SEEK;
    if (target > (__int128)0x7FFFFFFFFFFFFFFFLL) return VFS_ERR_INVALID_PARAMETER;
    *pos_out = (uint64_t)target;
    return VFS_ERR_OK;
}

void X64M(vfs_seek_commit)(X64MutInstance *inst, uint64_t handle, uint64_t new_pos) {
    VfsHandle *h = vfs_find_handle(inst, handle);
    if (h) h->pos = new_pos;
}

uint64_t X64M(vfs_close)(X64MutInstance *inst, uint64_t handle) {
    VfsHandle *h = vfs_find_handle(inst, handle);
    if (!h) {
        inst->win_error = VFS_ERR_INVALID_HANDLE;
        return 0ULL;
    }
    h->used = 0u;
    h->handle = 0ULL;
    h->pos = 0ULL;
    h->file_idx = 0u;
    inst->vfs->open_count--;
    inst->win_error = VFS_ERR_OK;
    return 1ULL;
}
"""

_PATCHES = (
    (
        "\nstatic void heap_drop(X64MutInstance *inst);\n",
        "\nstatic void heap_drop(X64MutInstance *inst);\n" + _EARLY,
    ),
    (
        "    inst->mut_bytes_allocated = 0;\n    heap_drop(inst);\n    win32_drop(inst);\n",
        "    inst->mut_bytes_allocated = 0;\n    heap_drop(inst);\n    win32_drop(inst);\n    vfs_drop(inst);\n",
    ),
    (
        "    heap_drop(inst);\n    win32_drop(inst);\n    free(inst->dirty);\n",
        "    heap_drop(inst);\n    win32_drop(inst);\n    vfs_drop(inst);\n    free(inst->dirty);\n",
    ),
)


class Program(wi.Program):
    """win32_imports.Program extended with opt-in read-only in-memory virtual file imports."""

    def __init__(self, source, *, clock_mode: str = "deterministic", max_args: int = DEFAULT_MAX_ARGS,
                 heap_size: int = DEFAULT_HEAP, backend=None, **options) -> None:
        super().__init__(source, clock_mode=clock_mode, max_args=max_args, heap_size=heap_size,
                         backend=backend, **options)

    def _header(self) -> str:
        text = super()._header()
        text = md._swap(text, "\n} X64MutInstance;", _FIELDS)
        text = md._swap(text, "\n#ifndef X64M_RUNTIME\n", _DECLARATIONS + "\n#ifndef X64M_RUNTIME\n")
        old = self.tag
        key = f"file_imports:{API_VERSION}\n{text}{_PATCHES!r}{_VFS_RUNTIME}"
        self.tag = hashlib.sha256(key.encode()).hexdigest()[:16]
        return md._swap(text, f"#define X64M_TAG {old}\n", f"#define X64M_TAG {self.tag}\n")

    def runtime_source(self) -> str:
        text = super().runtime_source()
        for old, new in _PATCHES:
            text = md._swap(text, old, new)
        return text + _VFS_RUNTIME

    def _glue(self, imp) -> ImportUnit:
        unit = super()._glue(imp)
        if (imp.dll, imp.name) not in ADDED:
            return unit
        return dataclasses.replace(unit, c_source=md._swap(unit.c_source, im._HELPERS, im._HELPERS + _FILE_HELPERS))

    def _entry_files_wide(self, std_names, wide_names, prefix, wp):
        c, h = super()._entry_files_wide(std_names, wide_names, prefix, wp)
        pub_h = (
            f"\n/* ---- Read-only virtual file imports host API ---- */\n"
            f"#ifndef X64_VFS_INVALID_HANDLE\n#define X64_VFS_INVALID_HANDLE 0x{INVALID_HANDLE_VALUE:x}ULL\n#endif\n"
            f"#ifndef X64_WIN32_PROCESS_HEAP\n#define X64_WIN32_PROCESS_HEAP 0x{PROCESS_HEAP:x}ULL\n#endif\n"
            f"int vfs_add_file(X64MutInstance *inst, const char *path, const uint8_t *data, size_t size);\n"
            f"void vfs_clear_files(X64MutInstance *inst);\n"
            f"size_t vfs_file_count(const X64MutInstance *inst);\n"
            f"size_t vfs_open_handles(const X64MutInstance *inst);\n"
        )
        pub_c = (
            f"\nint vfs_add_file(X64MutInstance *inst, const char *path, const uint8_t *data, size_t size) "
            f"{{ return X64M(vfs_add_file)(inst, path, data, size); }}\n"
            f"void vfs_clear_files(X64MutInstance *inst) {{ X64M(vfs_clear_files)(inst); }}\n"
            f"size_t vfs_file_count(const X64MutInstance *inst) {{ return X64M(vfs_file_count)(inst); }}\n"
            f"size_t vfs_open_handles(const X64MutInstance *inst) {{ return X64M(vfs_open_handles)(inst); }}\n"
        )
        h = md._swap(h, "\n#endif\n", pub_h + "\n#endif\n") if h.endswith("\n#endif\n") else h + pub_h
        return c + pub_c, h

    def link(self, objects, output, **options) -> Dict[str, object]:
        m = super().link(objects, output, **options)
        m["file_imports"] = {
            "api_version": API_VERSION,
            "file_dlls": list(FILE_DLLS),
            "handle_dlls": list(HANDLE_DLLS),
            "max_virtual_files": MAX_VIRTUAL_FILES,
            "max_open_handles": MAX_OPEN_HANDLES,
            "max_path_chars": MAX_PATH_CHARS,
            "mode": "read_only_in_memory",
        }
        out = pathlib.Path(output).resolve()
        out.with_name(out.name + ".json").write_text(json.dumps(m, indent=1) + "\n")
        return m


def imports(source, backend=None) -> List[Dict[str, object]]:
    """All import slots of a PE image; 'supported' reflects file_imports + all layers below."""
    return im.imports(source, backend)
