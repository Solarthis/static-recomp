/* Native ARM64 harness verifying synthetic FH4 cleanup-only metadata execution.
 * Tests normal return, throwing unwind across NoUW/DtorWithObj/DtorWithPtrToObj/RVA in exact
 * reverse construction order, and fail-closed runtime traps (unhandled, NULL dtor ptr, throw-in-cleanup).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include TRANSLATED_H

static int g_pass = 0, g_fail = 0;
static void check(int ok, const char *name) {
    if (ok) { g_pass++; }
    else { g_fail++; printf("  FAIL %s\n", name); }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PE_PATH [trap_unhandled|trap_null_ptr|trap_throw_in_cleanup]\n", argv[0]);
        return 2;
    }
    X64MutInstance inst;
    char err[256] = {0};
    if (instance_init_file(&inst, argv[1], err, sizeof(err)) != 0) {
        fprintf(stderr, "init: %s\n", err);
        return 2;
    }

    if (argc >= 3 && strcmp(argv[2], "trap_unhandled") == 0) {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 1; /* do_throw */
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        fh4_demo(&inst, &c); /* non-try entry: must stop before any cleanup! */
        instance_free(&inst);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "trap_null_ptr") == 0) {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        try_fh4_null_ptr_dtor(&inst, &c, &e);
        instance_free(&inst);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "trap_throw_in_cleanup") == 0) {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        try_fh4_throw_in_cleanup(&inst, &c, &e);
        instance_free(&inst);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "trap_noexcept_direct") == 0) {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 1; /* direct throw inside noexcept */
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        try_fh4_outer_calls_noexcept(&inst, &c, &e); /* MUST terminate, never catch or run outer cleanup! */
        fprintf(stderr, "ERROR: outer try caught noexcept escape!\n");
        instance_free(&inst);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "trap_noexcept_nested") == 0) {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 2; /* nested throw inside fh4_demo called by noexcept */
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        try_fh4_outer_calls_noexcept(&inst, &c, &e); /* MUST terminate, never catch or run outer cleanup! */
        fprintf(stderr, "ERROR: outer try caught nested noexcept escape!\n");
        instance_free(&inst);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "trap_noexcept_leaf_try") == 0) {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 1;
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        try_fh4_noexcept_callee(&inst, &c, &e); /* direct host try_ boundary around noexcept */
        fprintf(stderr, "ERROR: host try caught noexcept escape!\n");
        instance_free(&inst);
        return 0;
    }

    /* 1. Normal return (no exception thrown): no cleanup runs */
    {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 0; /* no throw */
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        int threw = try_fh4_demo(&inst, &c, &e);
        uint32_t count = 0;
        memcpy(&count, logbuf, 4);
        check(threw == 0 && e.caught == 0 && c.rax == 0x1234ULL && count == 0u, "fh4_normal_return_no_cleanup");
    }

    /* 2. Throwing unwind: exact reverse order RVA(0x303) -> DtorWithPtrToObj(0x202) -> DtorWithObj(0x101) -> NoUW */
    {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 1; /* throw int 0x42 */
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        int threw = try_fh4_demo(&inst, &c, &e);
        uint32_t log[5] = {0};
        memcpy(log, logbuf, sizeof(log));
        int val = 0;
        memcpy(&val, e.bytes, 4);
        check(threw == 1 && e.caught == 1, "fh4_throw_caught");
        check(e.cleanups == 3u, "fh4_throw_3_cleanups");
        check(e.size == 4u && val == 0x42 && strcmp(e.type, ".H") == 0, "fh4_throw_payload_int_0x42");
        check(log[0] == 3u && log[1] == 0x303u && log[2] == 0x202u && log[3] == 0x101u,
              "fh4_exact_reverse_cleanup_order");
    }

    /* 3. Second throw after instance_reset confirms clean per-instance state */
    check(instance_reset(&inst) == 0, "instance_reset_ok");
    {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 1;
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        int threw = try_fh4_demo(&inst, &c, &e);
        uint32_t log[5] = {0};
        memcpy(log, logbuf, sizeof(log));
        check(threw == 1 && log[0] == 3u && log[1] == 0x303u && log[2] == 0x202u && log[3] == 0x101u,
              "fh4_post_reset_repeat");
    }

    /* 4. Simple FH4 noexcept normal return (both direct and via outer FH4 caller) */
    {
        uint8_t logbuf[64] = {0};
        IntegratedCall c;
        memset(&c, 0, sizeof(c));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 0;
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        X64EhException e;
        int threw = try_fh4_noexcept_callee(&inst, &c, &e);
        uint32_t count = 0;
        memcpy(&count, logbuf, 4);
        check(threw == 0 && e.caught == 0 && c.rax == 0x5566ULL && count == 0u, "fh4_noexcept_direct_normal");

        memset(&c, 0, sizeof(c));
        memset(logbuf, 0, sizeof(logbuf));
        c.arg[0] = INTEGRATED_BUFFER;
        c.arg[1] = 0;
        c.buffer = logbuf;
        c.buffer_size = sizeof(logbuf);
        threw = try_fh4_outer_calls_noexcept(&inst, &c, &e);
        memcpy(&count, logbuf, 4);
        check(threw == 0 && e.caught == 0 && c.rax == 0x5566ULL && count == 0u, "fh4_noexcept_outer_normal");
    }

    instance_free(&inst);
    printf("RESULT: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail != 0;
}
