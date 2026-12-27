/* Native ARM64 test harness for static-recomp/file-imports/.
 * Tests positive workflows, Win32 errors/EOF/LastError, handle generation safety, per-instance isolation,
 * instance_reset(), and fail-closed rejection of writes, bad paths, invalid modes, and invalid pointers.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include TRANSLATED_H

#define GENERIC_READ            0x80000000u
#define GENERIC_WRITE           0x40000000u
#define GENERIC_EXECUTE         0x20000000u
#define GENERIC_ALL             0x10000000u
#define FILE_READ_DATA          0x0001u
#define FILE_WRITE_DATA         0x0002u
#define FILE_SHARE_READ         0x0001u
#define FILE_SHARE_WRITE        0x0002u
#define CREATE_NEW              1u
#define CREATE_ALWAYS           2u
#define OPEN_EXISTING           3u
#define OPEN_ALWAYS             4u
#define TRUNCATE_EXISTING       5u
#define FILE_ATTRIBUTE_READONLY 0x01u
#define FILE_ATTRIBUTE_NORMAL   0x80u
#define FILE_FLAG_SEQUENTIAL    0x08000000u
#define FILE_FLAG_OVERLAPPED    0x40000000u
#define FILE_BEGIN              0u
#define FILE_CURRENT            1u
#define FILE_END                2u

#define ERR_OK                  0u
#define ERR_FILE_NOT_FOUND      2u
#define ERR_TOO_MANY_OPEN       4u
#define ERR_ACCESS_DENIED       5u
#define ERR_INVALID_HANDLE      6u
#define ERR_NOT_SUPPORTED       50u
#define ERR_INVALID_PARAM       87u
#define ERR_INVALID_NAME        123u
#define ERR_NEGATIVE_SEEK       131u
#define ERR_ALREADY_EXISTS      183u
#define ERR_FILENAME_RANGE      206u

#define BUF_ADDR INTEGRATED_BUFFER

static int g_pass = 0, g_fail = 0;
static void check(int ok, const char *name) {
    if (ok) { g_pass++; }
    else { g_fail++; printf("  FAIL %s\n", name); }
}

static size_t put_utf16(uint8_t *dst, const char *ascii) {
    size_t i = 0;
    for (; ascii[i] != '\0'; i++) {
        dst[i * 2] = (uint8_t)ascii[i];
        dst[i * 2 + 1] = 0u;
    }
    dst[i * 2] = 0u;
    dst[i * 2 + 1] = 0u;
    return (i + 1u) * 2u;
}

static uint32_t get_err(X64MutInstance *inst) {
    IntegratedWideCall c;
    memset(&c, 0, sizeof(c));
    c.arg_count = 0;
    vf_last_error(inst, &c);
    return (uint32_t)c.rax;
}

static uint64_t call_open(X64MutInstance *inst, const char *path, uint32_t access, uint32_t share,
                          uint64_t sec, uint32_t disp, uint32_t flags, uint64_t tmpl) {
    uint8_t buf[600];
    memset(buf, 0, sizeof(buf));
    uint32_t bsz = (uint32_t)put_utf16(buf, path);
    IntegratedWideCall c;
    memset(&c, 0, sizeof(c));
    c.arg_count = 7;
    c.arg[0] = BUF_ADDR;
    c.arg[1] = access;
    c.arg[2] = share;
    c.arg[3] = sec;
    c.arg[4] = disp;
    c.arg[5] = flags;
    c.arg[6] = tmpl;
    c.buffer = buf;
    c.buffer_size = bsz;
    vf_open(inst, &c);
    return c.rax;
}

static uint64_t call_open_raw_ptr(X64MutInstance *inst, uint64_t ptr) {
    IntegratedWideCall c;
    memset(&c, 0, sizeof(c));
    c.arg_count = 7;
    c.arg[0] = ptr;
    c.arg[1] = GENERIC_READ;
    c.arg[2] = FILE_SHARE_READ;
    c.arg[3] = 0;
    c.arg[4] = OPEN_EXISTING;
    c.arg[5] = FILE_ATTRIBUTE_NORMAL;
    c.arg[6] = 0;
    vf_open(inst, &c);
    return c.rax;
}

static uint32_t call_read(X64MutInstance *inst, uint64_t h, uint8_t *out, uint32_t req,
                          uint32_t *out_n, uint64_t ovl) {
    uint8_t buf[4096];
    memset(buf, 0, sizeof(buf));
    IntegratedWideCall c;
    memset(&c, 0, sizeof(c));
    c.arg_count = 5;
    c.arg[0] = h;
    c.arg[1] = BUF_ADDR + 16;
    c.arg[2] = req;
    c.arg[3] = out_n ? BUF_ADDR : 0ULL;
    c.arg[4] = ovl;
    c.buffer = buf;
    c.buffer_size = (req + 16u <= sizeof(buf)) ? (req + 16u) : (uint32_t)sizeof(buf);
    vf_read(inst, &c);
    if (out_n) memcpy(out_n, buf, 4);
    if (out && req > 0 && req + 16u <= sizeof(buf)) memcpy(out, buf + 16, req);
    return (uint32_t)c.rax;
}

static uint32_t call_size(X64MutInstance *inst, uint64_t h, int64_t *out_sz) {
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));
    IntegratedWideCall c;
    memset(&c, 0, sizeof(c));
    c.arg_count = 2;
    c.arg[0] = h;
    c.arg[1] = out_sz ? BUF_ADDR : 0ULL;
    c.buffer = buf;
    c.buffer_size = 16;
    vf_size(inst, &c);
    if (out_sz) memcpy(out_sz, buf, 8);
    return (uint32_t)c.rax;
}

static uint32_t call_seek(X64MutInstance *inst, uint64_t h, int64_t dist, int64_t *out_pos, uint32_t method) {
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));
    IntegratedWideCall c;
    memset(&c, 0, sizeof(c));
    c.arg_count = 4;
    c.arg[0] = h;
    c.arg[1] = (uint64_t)dist;
    c.arg[2] = out_pos ? BUF_ADDR : 0ULL;
    c.arg[3] = method;
    c.buffer = buf;
    c.buffer_size = 16;
    vf_seek(inst, &c);
    if (out_pos) memcpy(out_pos, buf, 8);
    return (uint32_t)c.rax;
}

static uint32_t call_close(X64MutInstance *inst, uint64_t h) {
    IntegratedWideCall c;
    memset(&c, 0, sizeof(c));
    c.arg_count = 1;
    c.arg[0] = h;
    vf_close(inst, &c);
    return (uint32_t)c.rax;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PE_PATH [trap_bad_ptr|trap_rdata_buf]\n", argv[0]);
        return 2;
    }
    X64MutInstance inst1, inst2;
    char err[256] = {0};
    if (instance_init_file(&inst1, argv[1], err, sizeof(err)) != 0) {
        fprintf(stderr, "init1: %s\n", err);
        return 2;
    }

    if (argc >= 3 && strcmp(argv[2], "trap_bad_ptr") == 0) {
        (void)call_open_raw_ptr(&inst1, 0x00000000DEAD0000ULL);
        instance_free(&inst1);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "trap_rdata_buf") == 0) {
        static const uint8_t d[] = "hello";
        vfs_add_file(&inst1, "a.bin", d, 5);
        uint64_t h = call_open(&inst1, "a.bin", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
        IntegratedWideCall c;
        memset(&c, 0, sizeof(c));
        c.arg_count = 5;
        c.arg[0] = h;
        c.arg[1] = 0x0000000000001000ULL; /* unmapped/non-writable guest address */
        c.arg[2] = 4;
        c.arg[3] = 0;
        c.arg[4] = 0;
        vf_read(&inst1, &c);
        instance_free(&inst1);
        return 0;
    }

    /* 1. Default empty VFS -> FILE_NOT_FOUND */
    check(vfs_file_count(&inst1) == 0, "empty_vfs_count");
    check(vfs_open_handles(&inst1) == 0, "empty_vfs_handles");
    uint64_t h0 = call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    check(h0 == X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_FILE_NOT_FOUND, "empty_open_not_found");

    /* 2. Mount immutable files + reject duplicates & bad host paths */
    const uint8_t payload[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const size_t plen = sizeof(payload) - 1u;
    check(vfs_add_file(&inst1, "assets/Hello.txt", payload, plen) == ERR_OK, "mount_hello");
    check(vfs_add_file(&inst1, "ASSETS\\hello.txt", payload, plen) == ERR_ALREADY_EXISTS, "mount_dup_ci_slash");
    check(vfs_add_file(&inst1, "empty.bin", NULL, 0) == ERR_OK, "mount_empty_file");
    check(vfs_add_file(&inst1, "null_data.bin", NULL, 4) == ERR_INVALID_PARAM, "mount_null_data_nonzero");
    check(vfs_add_file(&inst1, "../escape.txt", payload, 4) == ERR_ACCESS_DENIED, "mount_reject_dotdot");
    check(vfs_add_file(&inst1, "C:\\win.ini", payload, 4) == ERR_INVALID_NAME, "mount_reject_drive");
    check(vfs_add_file(&inst1, "COM1.txt", payload, 4) == ERR_ACCESS_DENIED, "mount_reject_reserved");
    check(vfs_file_count(&inst1) == 2, "vfs_count_2");

    /* 3. Case-insensitive + backslash-normalized open, opaque synthetic handle */
    uint64_t h = call_open(&inst1, "ASSETS\\HELLO.TXT", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL, 0);
    check(h != X64_VFS_INVALID_HANDLE && h != 0 && h != X64_WIN32_PROCESS_HEAP && get_err(&inst1) == ERR_OK,
          "open_ok_ci_backslash");
    check(vfs_open_handles(&inst1) == 1, "open_handles_1");

    /* 4. GetFileSizeEx */
    int64_t sz = -1;
    check(call_size(&inst1, h, &sz) == 1 && sz == (int64_t)plen && get_err(&inst1) == ERR_OK, "get_file_size");
    check(call_size(&inst1, h, NULL) == 0 && get_err(&inst1) == ERR_INVALID_PARAM, "get_file_size_null");

    /* 5. ReadFile partial + remainder + EOF semantics (TRUE with 0 bytes!) */
    uint8_t out[128];
    uint32_t got = 999;
    memset(out, 0xCC, sizeof(out));
    check(call_read(&inst1, h, out, 10, &got, 0) == 1 && got == 10 && memcmp(out, payload, 10) == 0 &&
          get_err(&inst1) == ERR_OK, "read_first_10");
    check(call_read(&inst1, h, out, 100, &got, 0) == 1 && got == (uint32_t)(plen - 10) &&
          memcmp(out, payload + 10, plen - 10) == 0 && get_err(&inst1) == ERR_OK, "read_rest_to_eof");
    got = 999;
    check(call_read(&inst1, h, out, 16, &got, 0) == 1 && got == 0 && get_err(&inst1) == ERR_OK, "read_at_eof");

    /* 6. SetFilePointerEx BEGIN / CURRENT / END / negative seek / bad method / seek past EOF */
    int64_t pos = -1;
    check(call_seek(&inst1, h, 5, &pos, FILE_BEGIN) == 1 && pos == 5 && get_err(&inst1) == ERR_OK, "seek_begin_5");
    check(call_seek(&inst1, h, -2, &pos, FILE_CURRENT) == 1 && pos == 3, "seek_cur_neg2");
    check(call_read(&inst1, h, out, 4, &got, 0) == 1 && got == 4 && memcmp(out, payload + 3, 4) == 0, "read_after_seek");
    check(call_seek(&inst1, h, -5, &pos, FILE_END) == 1 && pos == (int64_t)(plen - 5), "seek_end_neg5");
    check(call_read(&inst1, h, out, 10, &got, 0) == 1 && got == 5 && memcmp(out, payload + plen - 5, 5) == 0,
          "read_last_5");
    check(call_seek(&inst1, h, -1, &pos, FILE_BEGIN) == 0 && get_err(&inst1) == ERR_NEGATIVE_SEEK, "seek_neg_begin");
    check(call_seek(&inst1, h, -100, &pos, FILE_END) == 0 && get_err(&inst1) == ERR_NEGATIVE_SEEK, "seek_neg_end");
    check(call_seek(&inst1, h, 0, &pos, 99) == 0 && get_err(&inst1) == ERR_INVALID_PARAM, "seek_bad_method");
    check(call_seek(&inst1, h, 50, &pos, FILE_END) == 1 && pos == (int64_t)(plen + 50), "seek_past_eof");
    check(call_read(&inst1, h, out, 8, &got, 0) == 1 && got == 0 && get_err(&inst1) == ERR_OK, "read_past_eof");

    /* 7. ReadFile with NULL lpNumberOfBytesRead & 0-byte read & empty file */
    check(call_seek(&inst1, h, 0, NULL, FILE_BEGIN) == 1, "seek_null_out");
    check(call_read(&inst1, h, out, 4, NULL, 0) == 1 && memcmp(out, payload, 4) == 0, "read_null_out_n");
    check(call_read(&inst1, h, out, 0, &got, 0) == 1 && got == 0, "read_zero_bytes");
    uint64_t he = call_open(&inst1, "empty.bin", FILE_READ_DATA, 0, 0, OPEN_EXISTING, 0, 0);
    check(he != X64_VFS_INVALID_HANDLE, "open_empty_file");
    check(call_size(&inst1, he, &sz) == 1 && sz == 0, "size_empty_file");
    check(call_read(&inst1, he, out, 8, &got, 0) == 1 && got == 0 && get_err(&inst1) == ERR_OK, "read_empty_file");
    check(call_close(&inst1, he) == 1, "close_empty_file");

    /* 8. Multi-chunk end-to-end guest workflow */
    {
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        put_utf16(buf, "assets/hello.txt");
        IntegratedWideCall c;
        memset(&c, 0, sizeof(c));
        c.arg_count = 4;
        c.arg[0] = BUF_ADDR;
        c.arg[1] = BUF_ADDR + 64;
        c.arg[2] = 128;
        c.arg[3] = BUF_ADDR + 200;
        c.buffer = buf;
        c.buffer_size = 220;
        vf_workflow(&inst1, &c);
        uint32_t wtotal = 0;
        memcpy(&wtotal, buf + 200, 4);
        check(c.rax == plen && wtotal == plen && memcmp(buf + 64, payload, plen) == 0, "workflow_multichunk");
    }

    /* 9. CloseHandle & stale generation safety */
    check(call_close(&inst1, h) == 1 && get_err(&inst1) == ERR_OK, "close_ok");
    check(vfs_open_handles(&inst1) == 0, "open_handles_0");
    check(call_close(&inst1, h) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "double_close_fail");
    check(call_read(&inst1, h, out, 4, &got, 0) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "read_closed_fail");
    check(call_size(&inst1, h, &sz) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "size_closed_fail");
    check(call_seek(&inst1, h, 0, &pos, FILE_BEGIN) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "seek_closed_fail");
    uint64_t h_new = call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING,
                               FILE_ATTRIBUTE_READONLY, 0);
    check(h_new != X64_VFS_INVALID_HANDLE && h_new != h, "reopen_new_generation_handle");
    check(call_close(&inst1, h) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "stale_handle_rejected");
    check(call_close(&inst1, h_new) == 1, "close_new_ok");

    /* Invalid handles in CloseHandle */
    check(call_close(&inst1, 0) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "close_null");
    check(call_close(&inst1, X64_VFS_INVALID_HANDLE) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "close_invalid_val");
    check(call_close(&inst1, X64_WIN32_PROCESS_HEAP) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "close_process_heap");

    /* 10. Negative CreateFileW / ReadFile checks (fail closed) */
    check(call_open(&inst1, "assets/hello.txt", GENERIC_WRITE, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_generic_write");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ | FILE_WRITE_DATA, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_read_plus_write");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_EXECUTE, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_execute");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_ALL, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_generic_all");
    check(call_open(&inst1, "assets/hello.txt", 0, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_zero_access");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, CREATE_NEW, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_create_new");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_create_always");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_open_always");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, TRUNCATE_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_ACCESS_DENIED, "reject_truncate");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, 99, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_INVALID_PARAM, "reject_bad_disp");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_NOT_SUPPORTED, "reject_overlapped_flag");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0x1000, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_NOT_SUPPORTED, "reject_sec_attr");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0x1000) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_NOT_SUPPORTED, "reject_template_handle");
    check(call_open(&inst1, "assets/hello.txt", GENERIC_READ, 0x80, 0, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_INVALID_PARAM, "reject_bad_share");
    check(call_open_raw_ptr(&inst1, 0) == X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_INVALID_PARAM,
          "reject_null_path");

    /* Bad path traversal / host paths / device names */
    const char *bad_paths[] = {
        "",
        "../secret.txt",
        "assets/../hello.txt",
        "assets/..",
        "./assets/hello.txt",
        "/etc/passwd",
        "\\windows\\system32\\kernel32.dll",
        "\\\\server\\share\\file.txt",
        "\\\\.\\PhysicalDrive0",
        "\\\\?\\C:\\file.txt",
        "C:\\assets\\hello.txt",
        "assets/hello.txt:ads",
        "assets//hello.txt",
        "assets/hello.txt/",
        "assets/hello.txt ",
        "assets/hello.txt.",
        "CON",
        "assets/NUL.bin",
        "LPT1",
        "COM9.dat",
        "bad*name.txt",
        "bad?name.txt",
    };
    int bad_ok = 1;
    for (size_t i = 0; i < sizeof(bad_paths)/sizeof(bad_paths[0]); i++) {
        uint64_t bh = call_open(&inst1, bad_paths[i], GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
        if (bh != X64_VFS_INVALID_HANDLE) {
            printf("  FAIL bad path accepted: '%s'\n", bad_paths[i]);
            bad_ok = 0;
        }
    }
    check(bad_ok, "reject_all_bad_paths");

    /* Overlong path (> 260 chars) */
    {
        char longp[280];
        memset(longp, 'a', 265);
        longp[265] = '\0';
        check(call_open(&inst1, longp, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0) ==
              X64_VFS_INVALID_HANDLE && get_err(&inst1) == ERR_FILENAME_RANGE, "reject_overlong_path");
    }

    /* ReadFile with non-NULL lpOverlapped or NULL lpBuffer with nonzero count */
    {
        uint64_t hr = call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
        check(call_read(&inst1, hr, out, 4, &got, BUF_ADDR) == 0 && get_err(&inst1) == ERR_NOT_SUPPORTED,
              "read_reject_overlapped");
        IntegratedWideCall c;
        memset(&c, 0, sizeof(c));
        c.arg_count = 5;
        c.arg[0] = hr;
        c.arg[1] = 0;
        c.arg[2] = 4;
        c.arg[3] = 0;
        c.arg[4] = 0;
        vf_read(&inst1, &c);
        check(c.rax == 0 && get_err(&inst1) == ERR_INVALID_PARAM, "read_reject_null_buf_nonzero");
        call_close(&inst1, hr);
    }

    /* 11. Per-instance isolation */
    if (instance_init_file(&inst2, argv[1], err, sizeof(err)) != 0) {
        fprintf(stderr, "init2: %s\n", err);
        return 2;
    }
    check(vfs_file_count(&inst2) == 0, "inst2_empty");
    check(call_open(&inst2, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0) ==
          X64_VFS_INVALID_HANDLE && get_err(&inst2) == ERR_FILE_NOT_FOUND, "inst2_cannot_see_inst1_files");
    uint64_t h1 = call_open(&inst1, "assets/hello.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    check(call_close(&inst2, h1) == 0 && get_err(&inst2) == ERR_INVALID_HANDLE, "inst2_cannot_close_inst1_handle");
    instance_free(&inst2);

    /* 12. instance_reset clears files and open handles */
    check(instance_reset(&inst1) == 0, "instance_reset_ok");
    check(vfs_file_count(&inst1) == 0 && vfs_open_handles(&inst1) == 0, "instance_reset_clears_vfs");
    check(call_close(&inst1, h1) == 0 && get_err(&inst1) == ERR_INVALID_HANDLE, "post_reset_handle_invalid");

    instance_free(&inst1);
    printf("RESULT: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail != 0;
}
