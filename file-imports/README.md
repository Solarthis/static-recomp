# Opt-in read-only virtual file imports (`static-recomp/file-imports/`)

[file_imports.py](file_imports.py) (API 1.0) layers read-only on top of a private copy of `../win32-imports/win32_imports.py` v1.0. No sibling folder is modified. It provides per-instance, caller-supplied immutable in-memory virtual files behind synthetic opaque 64-bit handles, with zero guest access to the host filesystem, devices, or network.

## Test commands

```bash
python3 test_file_imports.py static   # light static/API/mapping checks only (no compiler invoked)
./run.sh                              # sequential nice -n 15 full build+run (static + build_run, auto temp-dir cleanup)
```

> Note: `./run.sh` builds self-contained original Win64 C fixtures inside a `tempfile.TemporaryDirectory()` (automatically removed on exit) and has no dependency on any sibling `build/` directory.

## Supported explicit Win32 mappings (18 entries, no wildcards)

| Function | Explicit DLLs | Semantics |
|---|---|---|
| `CreateFileW` | `kernel32.dll`, `api-ms-win-core-file-l1-1-0.dll`, `api-ms-win-core-file-l1-2-0.dll`, `api-ms-win-core-file-l1-2-1.dll` | Read-only `OPEN_EXISTING` only (`GENERIC_READ`/`FILE_READ_DATA`); rejects writes, create/truncate/open-always, execute/all, `dwDesiredAccess == 0`, non-NULL `lpSecurityAttributes`/`hTemplateFile`, unknown share bits, overlapped/unsupported flags, NULL/overlong paths, non-ASCII/control chars, `:`, `< > " | ? *`, leading/trailing/double slashes, `.`, `..`, trailing dot/space, and reserved DOS names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`). |
| `ReadFile` | same 4 file DLLs | Synchronous only (`lpOverlapped == NULL`); copies via checked `x64_store_n` byte stores; Win32 EOF returns `TRUE` with `*lpNumberOfBytesRead == 0` and `LastError == 0`. |
| `GetFileSizeEx` | same 4 file DLLs | Writes signed 64-bit `LARGE_INTEGER` size via checked `x64_store_n`. |
| `SetFilePointerEx` | same 4 file DLLs | `FILE_BEGIN`, `FILE_CURRENT`, `FILE_END` using `__int128` overflow/negative-seek checking (`ERROR_NEGATIVE_SEEK = 131`); updates position only after `lpNewFilePointer` store succeeds; seeking past EOF is allowed and reads 0 bytes. |
| `CloseHandle` | `kernel32.dll`, `api-ms-win-core-handle-l1-1-0.dll` | Closes synthetic handle; rejects `NULL`, `INVALID_HANDLE_VALUE`, `PROCESS_HEAP`, unknown, double-closed, and stale handles from reused slots (64-bit generation tag). |

## Host-side C API (per `X64MutInstance`)

```c
int    vfs_add_file(X64MutInstance *inst, const char *path, const uint8_t *data, size_t size);
void   vfs_clear_files(X64MutInstance *inst);
size_t vfs_file_count(const X64MutInstance *inst);
size_t vfs_open_handles(const X64MutInstance *inst);
```

- Every instance starts with an empty virtual filesystem and isolated handle/generation table.
- `vfs_add_file()` applies the same strict path normalizer as `CreateFileW` (`\` -> `/`, ASCII case-insensitive) and copies `data` into instance-owned memory.
- `instance_reset()` and `instance_free()` free all mounted files and close all open handles via `vfs_drop()`.

## Synthetic handles & error codes

- Handles have the form `((uint64_t)gen << 32) | 0x7E000000ULL | slot_idx` (`gen >= 1`, `slot_idx` in `0..255`), distinct from `0`, `INVALID_HANDLE_VALUE` (`~0ULL`), and `PROCESS_HEAP` (`0x7F000001`). Never a host pointer.
- Error codes returned via `GetLastError()`: `ERROR_SUCCESS` (0), `ERROR_FILE_NOT_FOUND` (2), `ERROR_TOO_MANY_OPEN_FILES` (4), `ERROR_ACCESS_DENIED` (5), `ERROR_INVALID_HANDLE` (6), `ERROR_NOT_ENOUGH_MEMORY` (8), `ERROR_NOT_SUPPORTED` (50), `ERROR_INVALID_PARAMETER` (87), `ERROR_INVALID_NAME` (123), `ERROR_NEGATIVE_SEEK` (131), `ERROR_ALREADY_EXISTS` (183), `ERROR_FILENAME_EXCED_RANGE` (206).

## Verification results

`./run.sh` (2026-12-27, sequential, `nice -n 15`, automatic temp-dir cleanup, zero dependency on sibling builds):
- `[static]` **56 passed, 0 failed** (18 explicit mappings, 0 wildcards, 0 forbidden host FS/device/net calls, 3/3 unique patch anchors)
- `[build_run]` **27 passed, 0 failed**:
  - `k32_o2` (`kernel32.dll`, `-O2 -Wall -Wextra -Werror`): 73/73 in-harness checks + 2/2 runtime pointer/buffer traps
  - `k32_san` (`kernel32.dll`, `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined`): 73/73 in-harness checks + 2/2 runtime traps
  - `apiset_l1_1_0` (`api-ms-win-core-file-l1-1-0.dll` + `api-ms-win-core-handle-l1-1-0.dll`): 73/73 + 2/2 traps
  - `apiset_l1_2_0` (`api-ms-win-core-file-l1-2-0.dll` + `api-ms-win-core-handle-l1-1-0.dll`): 73/73 + 2/2 traps
  - `apiset_l1_2_1` (`api-ms-win-core-file-l1-2-1.dll` + `api-ms-win-core-handle-l1-1-0.dll`): 73/73 + 2/2 traps
  - `api-ms-win-core-file-l9-9-9.dll` refused by both `imports()` and `Program.plan()` (`unknown_import`)

## Limitations

- Virtual paths are restricted to relative ASCII paths up to 260 UTF-16 code units (case-insensitive, normalized `\` -> `/`); absolute paths, UNC paths, drive letters, alternate data streams, and non-ASCII Unicode paths fail closed.
- Only synchronous `ReadFile` is supported (`lpOverlapped == NULL`); async/overlapped I/O, directory enumeration, writes, metadata mutation, memory-mapped files, and `api-ms-win-core-file-l2-1-0.dll` (`CreateFile2` / `GetFileInformationByHandleEx`) are not implemented.
- Per-instance limits: 128 virtual files, 256 concurrent open handles, 64 MiB cap per mounted file.
- `ReadFile` copies through checked byte-wise `x64_store_n` stores, prioritizing strict bounds/immutable-page checks over bulk throughput.
