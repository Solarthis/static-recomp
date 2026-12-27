/*
 * Read-only bounded offline x86-64 PE32+ .pdata full-range census scanner.
 *
 * Security / hygiene contract:
 *   - Opens the PE file strictly read-only (O_RDONLY) using pread() into a
 *     reusable buffer. Never writes, maps RWX, links, or executes target bytes.
 *   - Receives validated PE section metadata, IAT RVA range, and sorted .pdata
 *     (begin_rva, end_rva, flags) strictly on stdin (never stored on disk).
 *   - Emits strictly aggregate integer counts, bitmask histograms, and x86-64
 *     mnemonic frequencies as JSON on stdout. NEVER emits game bytes, RVAs,
 *     addresses, file offsets, operands, or disassembly text.
 *   - Optionally, with --emit-sample-status K, emits strictly
 *     (slot, accepted_0_1, insn_count, pilot_mask) integers for cross-check
 *     against static-recomp/pilot/lift_x86_64.py's probe_bytes.
 */

#include <capstone/capstone.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ---------------- Binary stdin protocol ---------------- */

#define CENSUS_MAGIC 0x43454E31u /* "CEN1" */

enum SectionKind {
    SEC_OTHER = 0,
    SEC_TEXT = 1,
    SEC_RDATA = 2,
    SEC_DATA = 3,
    SEC_PDATA = 4,
    SEC_TLS = 5,
    SEC_RELOC = 6,
    SEC_VOLTBL = 7,
    SEC_XBLD = 8,
    SEC_COUNT = 9
};

typedef struct {
    uint32_t magic;
    uint32_t num_sections;
    uint32_t num_ranges;
    uint32_t size_of_image;
    uint32_t iat_rva;
    uint32_t iat_size;
    uint32_t reserved0;
    uint32_t reserved1;
} StdinHeader;

typedef struct {
    uint32_t va;
    uint32_t vsize;
    uint32_t raw_ptr;
    uint32_t raw_size;
    uint32_t is_exec;
    uint32_t kind; /* enum SectionKind */
} SectionDesc;

typedef struct {
    uint32_t begin_rva;
    uint32_t end_rva;
    uint32_t flags; /* bit0: ehandler, bit1: uhandler, bit2: chaininfo, bit3: chained_lsb */
} RangeDesc;

/* ---------------- Blocker bitmasks ---------------- */

/* Exact 15-bit Pilot compatibility blocker mask (matches pilot/lift_x86_64.py probe_bytes) */
enum PilotBit {
    PB_DCALL_INT = 0,        /* direct call rel32 -> exact .pdata begin_rva */
    PB_DCALL_UNRES = 1,      /* direct call rel32 -> NOT exact .pdata begin_rva */
    PB_RIP_RDATA = 2,        /* RIP-relative operand -> .rdata */
    PB_RIP_OTHER = 3,        /* RIP-relative operand -> non-.rdata */
    PB_IND_CALL = 4,         /* indirect call */
    PB_IND_JMP = 5,          /* indirect jmp (or non-imm jcc) */
    PB_SIMD_SCALAR = 6,      /* scalar FP SSE/AVX (*ss and *sd) */
    PB_SIMD_128 = 7,         /* 128-bit XMM vector / crypto / misc */
    PB_SIMD_256_PLUS = 8,    /* 256-bit YMM / FMA / AVX-512 */
    PB_BRANCH_OOR = 9,       /* direct jmp/jcc outside range or mid-insn */
    PB_GPR_MISC = 10,        /* unsupported GPR/misc/x87/ret-imm/operand form */
    PB_LOCK_REP = 11,        /* 0xF0 / 0xF2 / 0xF3 on non-nop */
    PB_SEG_OVERRIDE = 12,    /* segment override (gs:/fs:/etc.) */
    PB_SYS_FENCE_TRAP = 13,  /* system / fence / trap / cache / Zen2 special */
    PB_DECODE_GAP = 14,      /* invalid / undecoded / gap / empty */
    PB_COUNT = 15
};

#define PILOT_BUCKETS (1u << PB_COUNT) /* 32768 */

static const char *const PILOT_BIT_NAMES[PB_COUNT] = {
    "direct_call_internal_start",
    "direct_call_unresolved",
    "rip_rel_rdata",
    "rip_rel_other",
    "indirect_call",
    "indirect_jmp",
    "simd_scalar_fp",
    "simd_vec_128",
    "simd_vec_256_fma_512",
    "branch_out_of_range_or_mid_insn",
    "unsupported_gpr_or_misc",
    "lock_or_rep_prefix",
    "segment_override",
    "system_or_fence_or_trap",
    "decode_invalid_or_gap"
};

/* 11-bit Planner Axis mask (includes general non-RIP heap/pointer memory!) */
enum PlannerBit {
    PL_DCALL_INT = 0,
    PL_DCALL_UNRES = 1,
    PL_RIP_RDATA = 2,
    PL_RIP_RW_OTHER = 3,
    PL_HEAP_MEM = 4,       /* non-rsp/rbp base or indexed dereference (not LEA) */
    PL_IND_CALL = 5,
    PL_SIMD_SCALAR = 6,
    PL_SIMD_128 = 7,
    PL_SIMD_256_PLUS = 8,
    PL_CTRL_OTHER = 9,     /* branch OOR / mid-insn / indirect jmp */
    PL_ISA_OTHER = 10,     /* unsupported GPR/misc, lock/rep, seg, sys/trap, decode gap */
    PL_COUNT = 11
};

#define PLANNER_BUCKETS (1u << PLANNER_COUNT_DEF)
#define PLANNER_COUNT_DEF PL_COUNT

static const char *const PLANNER_BIT_NAMES[PL_COUNT] = {
    "direct_call_internal_start",
    "direct_call_unresolved",
    "rip_rel_rdata",
    "rip_rel_rw_other",
    "non_stack_ptr_memory",
    "indirect_call",
    "simd_scalar_fp",
    "simd_vec_128",
    "simd_vec_256_fma_512",
    "ctrl_oor_or_indirect_jmp",
    "other_isa_or_prefix_or_seg_or_sys"
};

/* SIMD detailed taxonomy (mutually exclusive primary category per SIMD/FP insn) */
enum SimdCat {
    SC_SCALAR_FP_SSE = 0,
    SC_SCALAR_FP_AVX = 1,
    SC_PACKED_FP_128_SSE = 2,
    SC_PACKED_FP_128_AVX = 3,
    SC_PACKED_FP_256_AVX = 4,
    SC_PACKED_INT_128_SSE = 5,
    SC_PACKED_INT_128_AVX = 6,
    SC_PACKED_INT_256_AVX2 = 7,
    SC_FMA_128 = 8,
    SC_FMA_256 = 9,
    SC_AVX512_ZMM_OR_MASK = 10,
    SC_CRYPTO_CRC_AES_SHA = 11,
    SC_SSE4A_ZEN2 = 12,
    SC_STATE_MISC = 13,
    SC_X87_MMX = 14,
    SC_OTHER_SIMD = 15,
    SC_COUNT = 16
};

static const char *const SIMD_CAT_NAMES[SC_COUNT] = {
    "scalar_fp_sse",
    "scalar_fp_avx",
    "packed_fp_128_sse",
    "packed_fp_128_avx",
    "packed_fp_256_avx",
    "packed_int_128_sse",
    "packed_int_128_avx",
    "packed_int_256_avx2",
    "fma_128",
    "fma_256",
    "avx512_zmm_or_mask",
    "crypto_crc_aes_sha_pclmul",
    "sse4a_zen2",
    "simd_state_misc",
    "x87_mmx",
    "simd_other"
};

/* Size buckets matching static-recomp/inventory/inventory.py */
#define NUM_SIZE_BUCKETS 9
static const char *const SIZE_BUCKET_NAMES[NUM_SIZE_BUCKETS] = {
    "1-15", "16-31", "32-63", "64-127", "128-255",
    "256-511", "512-1023", "1024-4095", "4096+"
};

static int size_bucket_index(uint32_t sz) {
    if (sz <= 15) return 0;
    if (sz <= 31) return 1;
    if (sz <= 63) return 2;
    if (sz <= 127) return 3;
    if (sz <= 255) return 4;
    if (sz <= 511) return 5;
    if (sz <= 1023) return 6;
    if (sz <= 4095) return 7;
    return 8;
}

/* ---------------- Aggregate structs ---------------- */

typedef struct {
    uint64_t ranges;
    uint64_t bytes;
    uint64_t insns;
} Triple;

/* Target classification */
enum TargetKind {
    TK_PDATA_START = 0,
    TK_PDATA_INTERIOR = 1,
    TK_EXEC_NON_PDATA = 2,
    TK_NONEXEC_OR_OOB = 3,
    TK_COUNT = 4
};

/* RIP-rel target section bucket (adds unbacked BSS and IAT!) */
enum RipSecCat {
    RS_IAT = 0,
    RS_RDATA = 1,
    RS_DATA_BACKED = 2,
    RS_DATA_BSS = 3,
    RS_TEXT_EXEC = 4,
    RS_TLS = 5,
    RS_PDATA = 6,
    RS_OTHER_SEC = 7,
    RS_OOB = 8,
    RS_COUNT = 9
};

static const char *const RIP_SEC_NAMES[RS_COUNT] = {
    "iat_slot", "rdata", "data_backed", "data_bss_unbacked",
    "text_exec", "tls", "pdata", "other_section", "out_of_image"
};

/* Fixed-size capped open-addressing hash set for unique uint32_t RVA counts (freed before exit) */
typedef struct {
    uint32_t *keys;
    uint8_t *used;
    size_t cap;   /* power of 2 */
    size_t count;
    bool overflow;
} U32Set;

static bool u32set_init(U32Set *s, size_t cap_pow2) {
    s->keys = calloc(cap_pow2, sizeof(uint32_t));
    s->used = calloc(cap_pow2, sizeof(uint8_t));
    if (!s->keys || !s->used) {
        free(s->keys);
        free(s->used);
        s->keys = NULL;
        s->used = NULL;
        s->cap = 0;
        s->count = 0;
        s->overflow = true;
        return false;
    }
    s->cap = cap_pow2;
    s->count = 0;
    s->overflow = false;
    return true;
}

static void u32set_free(U32Set *s) {
    free(s->keys);
    free(s->used);
    s->keys = NULL;
    s->used = NULL;
    s->cap = 0;
    s->count = 0;
}

static inline uint32_t mix32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

static void u32set_insert(U32Set *s, uint32_t key) {
    if (s->cap == 0) {
        s->overflow = true;
        return;
    }
    if (s->count * 4 >= s->cap * 3) {
        s->overflow = true;
        return;
    }
    size_t mask = s->cap - 1;
    size_t idx = mix32(key) & mask;
    while (s->used[idx]) {
        if (s->keys[idx] == key) return;
        idx = (idx + 1) & mask;
    }
    s->used[idx] = 1;
    s->keys[idx] = key;
    s->count++;
}

/* Open-addressing mnemonic counter map (never stores operands/addresses) */
#define MNEM_CAP 4096 /* power of 2 */
typedef struct {
    char key[24];
    uint64_t count;
    uint8_t used;
} MnemSlot;

typedef struct {
    MnemSlot slots[MNEM_CAP];
    size_t used_count;
    bool overflow;
} MnemTable;

static inline uint32_t fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) {
        h ^= (uint8_t)(*s++);
        h *= 16777619u;
    }
    return h;
}

static void mnem_add(MnemTable *t, const char *name) {
    uint32_t idx = fnv1a(name) & (MNEM_CAP - 1);
    for (size_t probe = 0; probe < MNEM_CAP; probe++) {
        MnemSlot *sl = &t->slots[idx];
        if (!sl->used) {
            if (t->used_count >= (MNEM_CAP * 3) / 4) {
                t->overflow = true;
                return;
            }
            strncpy(sl->key, name, sizeof(sl->key) - 1);
            sl->key[sizeof(sl->key) - 1] = '\0';
            sl->count = 1;
            sl->used = 1;
            t->used_count++;
            return;
        }
        if (strncmp(sl->key, name, sizeof(sl->key) - 1) == 0) {
            sl->count++;
            return;
        }
        idx = (idx + 1) & (MNEM_CAP - 1);
    }
    t->overflow = true;
}

static int cmp_mnem_slot_desc(const void *a, const void *b) {
    const MnemSlot *x = (const MnemSlot *)a;
    const MnemSlot *y = (const MnemSlot *)b;
    if (y->count != x->count) return (y->count > x->count) ? 1 : -1;
    return strcmp(x->key, y->key);
}

static void print_top_mnems(const MnemTable *t, size_t limit) {
    MnemSlot *arr = NULL;
    size_t n = 0;
    if (t->used_count > 0) {
        arr = malloc(t->used_count * sizeof(MnemSlot));
        if (arr) {
            for (size_t i = 0; i < MNEM_CAP; i++) {
                if (t->slots[i].used) arr[n++] = t->slots[i];
            }
            qsort(arr, n, sizeof(MnemSlot), cmp_mnem_slot_desc);
        }
    }
    printf("{");
    size_t emit = (n < limit) ? n : limit;
    for (size_t i = 0; i < emit; i++) {
        if (i > 0) printf(",");
        printf("\"%s\":%" PRIu64, arr[i].key, arr[i].count);
    }
    printf("}");
    free(arr);
}

/* ---------------- Pilot SUPPORTED_MNEMONICS (exact 131 entries) ---------------- */

static const char *const PILOT_MNEMS[] = {
    "adc", "add", "and", "call", "cbw", "cdq", "cdqe",
    "cmova", "cmovae", "cmovb", "cmovbe", "cmovc", "cmove", "cmovg", "cmovge",
    "cmovl", "cmovle", "cmovna", "cmovnae", "cmovnb", "cmovnbe", "cmovnc",
    "cmovne", "cmovng", "cmovnge", "cmovnl", "cmovnle", "cmovno", "cmovnp",
    "cmovns", "cmovnz", "cmovo", "cmovp", "cmovpe", "cmovpo", "cmovs", "cmovz",
    "cmp", "cqo", "cwd", "cwde", "dec", "div", "idiv", "imul", "inc",
    "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle", "jmp",
    "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle",
    "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz",
    "lea", "mov", "movabs", "movsx", "movsxd", "movzx", "mul", "neg", "nop",
    "not", "or", "pop", "push", "ret", "rol", "ror", "sal", "sar", "sbb",
    "seta", "setae", "setb", "setbe", "setc", "sete", "setg", "setge", "setl",
    "setle", "setna", "setnae", "setnb", "setnbe", "setnc", "setne", "setng",
    "setnge", "setnl", "setnle", "setno", "setnp", "setns", "setnz", "seto",
    "setp", "setpe", "setpo", "sets", "setz", "shl", "shr", "sub", "test", "xor"
};
static const size_t PILOT_MNEMS_LEN = sizeof(PILOT_MNEMS) / sizeof(PILOT_MNEMS[0]);

static int cmp_cstr(const void *key, const void *elem) {
    return strcmp((const char *)key, *(const char *const *)elem);
}

static inline bool is_pilot_mnemonic(const char *m) {
    return bsearch(m, PILOT_MNEMS, PILOT_MNEMS_LEN, sizeof(PILOT_MNEMS[0]), cmp_cstr) != NULL;
}

static inline bool is_jcc(const char *m) {
    if (m[0] != 'j' || m[1] == '\0' || strcmp(m, "jmp") == 0) return false;
    return is_pilot_mnemonic(m);
}

static inline bool is_cmovcc(const char *m) {
    return strncmp(m, "cmov", 4) == 0 && is_pilot_mnemonic(m);
}

static inline bool is_setcc(const char *m) {
    return strncmp(m, "set", 3) == 0 && is_pilot_mnemonic(m);
}

/* ---------------- Register classification ---------------- */

static inline bool is_gpr_reg(x86_reg r, int *bits, bool *is_high) {
    switch (r) {
    case X86_REG_RAX: case X86_REG_RBX: case X86_REG_RCX: case X86_REG_RDX:
    case X86_REG_RSI: case X86_REG_RDI: case X86_REG_RBP: case X86_REG_RSP:
    case X86_REG_R8:  case X86_REG_R9:  case X86_REG_R10: case X86_REG_R11:
    case X86_REG_R12: case X86_REG_R13: case X86_REG_R14: case X86_REG_R15:
        *bits = 64; *is_high = false; return true;
    case X86_REG_EAX: case X86_REG_EBX: case X86_REG_ECX: case X86_REG_EDX:
    case X86_REG_ESI: case X86_REG_EDI: case X86_REG_EBP: case X86_REG_ESP:
    case X86_REG_R8D: case X86_REG_R9D: case X86_REG_R10D: case X86_REG_R11D:
    case X86_REG_R12D: case X86_REG_R13D: case X86_REG_R14D: case X86_REG_R15D:
        *bits = 32; *is_high = false; return true;
    case X86_REG_AX: case X86_REG_BX: case X86_REG_CX: case X86_REG_DX:
    case X86_REG_SI: case X86_REG_DI: case X86_REG_BP: case X86_REG_SP:
    case X86_REG_R8W: case X86_REG_R9W: case X86_REG_R10W: case X86_REG_R11W:
    case X86_REG_R12W: case X86_REG_R13W: case X86_REG_R14W: case X86_REG_R15W:
        *bits = 16; *is_high = false; return true;
    case X86_REG_AL: case X86_REG_BL: case X86_REG_CL: case X86_REG_DL:
    case X86_REG_SIL: case X86_REG_DIL: case X86_REG_BPL: case X86_REG_SPL:
    case X86_REG_R8B: case X86_REG_R9B: case X86_REG_R10B: case X86_REG_R11B:
    case X86_REG_R12B: case X86_REG_R13B: case X86_REG_R14B: case X86_REG_R15B:
        *bits = 8; *is_high = false; return true;
    case X86_REG_AH: case X86_REG_BH: case X86_REG_CH: case X86_REG_DH:
        *bits = 8; *is_high = true; return true;
    default:
        *bits = 0; *is_high = false; return false;
    }
}

static inline bool is_xmm_reg(x86_reg r) {
    return (r >= X86_REG_XMM0 && r <= X86_REG_XMM31);
}
static inline bool is_ymm_reg(x86_reg r) {
    return (r >= X86_REG_YMM0 && r <= X86_REG_YMM31);
}
static inline bool is_zmm_reg(x86_reg r) {
    return (r >= X86_REG_ZMM0 && r <= X86_REG_ZMM31);
}
static inline bool is_k_reg(x86_reg r) {
    return (r >= X86_REG_K0 && r <= X86_REG_K7);
}
static inline bool is_x87_or_mmx_reg(x86_reg r) {
    return (r >= X86_REG_ST0 && r <= X86_REG_ST7) ||
           (r >= X86_REG_MM0 && r <= X86_REG_MM7);
}
static inline bool is_stack_base(x86_reg r) {
    return r == X86_REG_RSP || r == X86_REG_RBP ||
           r == X86_REG_ESP || r == X86_REG_EBP;
}

/* ---------------- Mnemonic helpers ---------------- */

static inline bool starts_with(const char *s, const char *p) {
    return strncmp(s, p, strlen(p)) == 0;
}

static inline bool ends_with(const char *s, const char *suf) {
    size_t ls = strlen(s), lp = strlen(suf);
    return ls >= lp && strcmp(s + ls - lp, suf) == 0;
}

static bool is_system_or_fence_or_trap(const char *m) {
    static const char *const EXACT[] = {
        "syscall", "sysenter", "sysexit", "sysret", "int", "int1", "int3", "into",
        "ud0", "ud1", "ud2", "cpuid", "rdtsc", "rdtscp", "rdmsr", "wrmsr",
        "xgetbv", "hlt", "cli", "sti", "pause", "lfence", "mfence", "sfence",
        "in", "out", "ins", "outs", "invd", "wbinvd", "lgdt", "lidt", "sldt",
        "str", "sgdt", "sidt", "swapgs", "iret", "iretq", "iretd",
        "clflush", "clflushopt", "clwb", "clzero", "monitorx", "mwaitx",
        "monitor", "mwait", "rdpru", "endbr64", "endbr32", "xsetbv",
        "rdpmc", "invlpg", "smsw", "lmsw", "wbinvd", "wbnoinvd"
    };
    if (starts_with(m, "prefetch")) return true;
    for (size_t i = 0; i < sizeof(EXACT) / sizeof(EXACT[0]); i++) {
        if (strcmp(m, EXACT[i]) == 0) return true;
    }
    return false;
}

static bool is_x87_mnemonic(const char *m) {
    static const char *const PREFIXES[] = {
        "fadd", "fsub", "fmul", "fdiv", "fld", "fst", "fcom", "fxch", "fnst",
        "fstp", "fldz", "fld1", "fchs", "fabs", "fsqrt", "finit", "fninit",
        "fclex", "fwait", "wait", "fild", "fist", "fiadd", "fisub", "fimul",
        "fidiv", "fucom", "fcmov", "fprem", "frndint", "fscale", "fxam", "ftst",
        "fdecstp", "fincstp", "ffree", "emms", "fldcw", "fnstcw"
    };
    for (size_t i = 0; i < sizeof(PREFIXES) / sizeof(PREFIXES[0]); i++) {
        if (starts_with(m, PREFIXES[i])) return true;
    }
    return false;
}

static bool is_bmi_bitmanip(const char *m) {
    static const char *const LIST[] = {
        "andn", "bextr", "blsi", "blsmsk", "blsr", "bzhi", "mulx",
        "pdep", "pext", "rorx", "sarx", "shlx", "shrx",
        "lzcnt", "tzcnt", "popcnt", "bsf", "bsr", "bswap", "movbe",
        "bt", "btc", "btr", "bts"
    };
    for (size_t i = 0; i < sizeof(LIST) / sizeof(LIST[0]); i++) {
        if (strcmp(m, LIST[i]) == 0) return true;
    }
    return false;
}

static bool is_crypto_mnemonic(const char *m) {
    return starts_with(m, "crc32") || starts_with(m, "aes") ||
           starts_with(m, "vaes") || starts_with(m, "sha") ||
           starts_with(m, "pclmul") || starts_with(m, "vpclmul");
}

static bool is_sse4a_mnemonic(const char *m) {
    return strcmp(m, "insertq") == 0 || strcmp(m, "extrq") == 0 ||
           strcmp(m, "movntss") == 0 || strcmp(m, "movntsd") == 0;
}

static bool is_simd_state_misc(const char *m) {
    return strcmp(m, "vzeroupper") == 0 || strcmp(m, "vzeroall") == 0 ||
           strcmp(m, "ldmxcsr") == 0 || strcmp(m, "stmxcsr") == 0 ||
           strcmp(m, "vldmxcsr") == 0 || strcmp(m, "vstmxcsr") == 0 ||
           strcmp(m, "fxsave") == 0 || strcmp(m, "fxsave64") == 0 ||
           strcmp(m, "fxrstor") == 0 || strcmp(m, "fxrstor64") == 0 ||
           strcmp(m, "xsave") == 0 || strcmp(m, "xsave64") == 0 ||
           strcmp(m, "xsavec") == 0 || strcmp(m, "xsaveopt") == 0 ||
           strcmp(m, "xrstor") == 0 || strcmp(m, "xrstor64") == 0 ||
           strcmp(m, "femms") == 0;
}

static bool is_fma_mnemonic(const char *m) {
    return starts_with(m, "vfmadd") || starts_with(m, "vfmsub") ||
           starts_with(m, "vfnmadd") || starts_with(m, "vfnmsub") ||
           starts_with(m, "vfmaddsub") || starts_with(m, "vfmsubadd");
}

static bool is_simd_mnemonic_prefix(const char *m) {
    if (m[0] == 'v') return true;
    static const char *const PREFIXES[] = {
        "movap", "movup", "movdq", "movss", "movsd", "movlh", "movhl",
        "movhp", "movlp", "movnt", "movmsk", "pmov", "pxor", "por", "pand",
        "padd", "psub", "pmul", "pcmp", "pshu", "psll", "psrl", "psra",
        "pmin", "pmax", "pabs", "pack", "punpck", "pblend", "pext", "pins",
        "ptest", "pavg", "psad", "addps", "addpd", "addss", "addsd", "subps",
        "subpd", "subss", "subsd", "mulps", "mulpd", "mulss", "mulsd",
        "divps", "divpd", "divss", "divsd", "sqrtps", "sqrtpd", "sqrtss",
        "sqrtsd", "minps", "minpd", "minss", "minsd", "maxps", "maxpd",
        "maxss", "maxsd", "xorps", "xorpd", "andps", "andpd", "andnps",
        "andnpd", "orps", "orpd", "cmpps", "cmppd", "cmpss", "cmpsd",
        "comiss", "comisd", "ucomiss", "ucomisd", "cvts", "cvtt", "cvtp",
        "cvtd", "shuf", "unpck", "blend", "round", "dpps", "dppd", "hadd",
        "hsub", "extractps", "insertps", "ldmxcsr", "stmxcsr", "mxcsr",
        "crc32", "aes", "sha", "pclmul", "rcpss", "rcpps", "rsqrt",
        "phadd", "phsub", "pmadd", "mpsad", "movs", "movd", "movq",
        "lddqu", "insertq", "extrq"
    };
    /* Note: movs/movd/movq must NOT match movsx/movsxd/movsb/movsq/movsw */
    if (strcmp(m, "movsb") == 0 || strcmp(m, "movsw") == 0 ||
        strcmp(m, "movsd") == 0 || strcmp(m, "movsq") == 0 ||
        strcmp(m, "movsx") == 0 || strcmp(m, "movsxd") == 0) {
        /* movsd with xmm operand is caught by reg check before here */
        return false;
    }
    for (size_t i = 0; i < sizeof(PREFIXES) / sizeof(PREFIXES[0]); i++) {
        if (starts_with(m, PREFIXES[i])) return true;
    }
    return false;
}

static bool is_scalar_fp_mnem(const char *m) {
    /* Scalar FP SSE/AVX mnemonics end in 'ss' or 'sd', or are comi/ucomi */
    if (strcmp(m, "movss") == 0 || strcmp(m, "movsd") == 0 ||
        strcmp(m, "vmovss") == 0 || strcmp(m, "vmovsd") == 0) return true;
    if (ends_with(m, "ss") || ends_with(m, "sd")) {
        if (strcmp(m, "movntss") == 0 || strcmp(m, "movntsd") == 0) return false;
        if (starts_with(m, "vbroadcast")) return false;
        return true;
    }
    if (strcmp(m, "comiss") == 0 || strcmp(m, "comisd") == 0 ||
        strcmp(m, "ucomiss") == 0 || strcmp(m, "ucomisd") == 0 ||
        strcmp(m, "vcomiss") == 0 || strcmp(m, "vucomiss") == 0 ||
        strcmp(m, "vcomisd") == 0 || strcmp(m, "vucomisd") == 0) return true;
    return false;
}

static bool is_packed_fp_mnem(const char *m) {
    const char *base = (m[0] == 'v') ? (m + 1) : m;
    if (ends_with(m, "ps") || ends_with(m, "pd")) return true;
    if (starts_with(base, "cvt") && (strstr(base, "ps") || strstr(base, "pd"))) return true;
    if (strcmp(base, "movq") == 0 || strcmp(base, "movd") == 0) return false;
    if (starts_with(base, "movh") || starts_with(base, "movl") ||
        starts_with(base, "movmsk") || starts_with(base, "extractps") ||
        starts_with(base, "insertps") || starts_with(base, "unpck") ||
        starts_with(base, "shuf") || starts_with(base, "blend") ||
        starts_with(base, "perm") || starts_with(base, "broadcast")) return true;
    return false;
}

/* Classify a SIMD/FP instruction into its mutually-exclusive SimdCat + PilotBit */
static enum SimdCat classify_simd(
    const cs_insn *insn,
    bool has_xmm,
    bool has_ymm,
    bool has_zmm_or_k,
    bool has_x87_mmx,
    int *pilot_bit_out
) {
    const char *m = insn->mnemonic;
    bool is_vex = (m[0] == 'v') && !is_system_or_fence_or_trap(m);

    if (has_x87_mmx || is_x87_mnemonic(m)) {
        *pilot_bit_out = PB_GPR_MISC; /* x87/mmx is non-SSE/AVX in pilot taxonomy */
        return SC_X87_MMX;
    }
    if (is_crypto_mnemonic(m)) {
        *pilot_bit_out = (has_ymm || has_zmm_or_k) ? PB_SIMD_256_PLUS : PB_SIMD_128;
        return SC_CRYPTO_CRC_AES_SHA;
    }
    if (is_sse4a_mnemonic(m)) {
        *pilot_bit_out = PB_SIMD_128;
        return SC_SSE4A_ZEN2;
    }
    if (is_simd_state_misc(m)) {
        *pilot_bit_out = PB_SIMD_128;
        return SC_STATE_MISC;
    }
    if (has_zmm_or_k) {
        *pilot_bit_out = PB_SIMD_256_PLUS;
        return SC_AVX512_ZMM_OR_MASK;
    }
    if (is_fma_mnemonic(m)) {
        *pilot_bit_out = PB_SIMD_256_PLUS;
        if (is_scalar_fp_mnem(m)) {
            return SC_FMA_128;
        }
        return has_ymm ? SC_FMA_256 : SC_FMA_128;
    }
    if (is_scalar_fp_mnem(m) && !has_ymm) {
        /* Note: movsd with no operands is string insn, caller handles */
        *pilot_bit_out = PB_SIMD_SCALAR;
        return is_vex ? SC_SCALAR_FP_AVX : SC_SCALAR_FP_SSE;
    }
    if (has_ymm) {
        *pilot_bit_out = PB_SIMD_256_PLUS;
        return is_packed_fp_mnem(m) ? SC_PACKED_FP_256_AVX : SC_PACKED_INT_256_AVX2;
    }
    if (has_xmm || is_vex || is_simd_mnemonic_prefix(m)) {
        *pilot_bit_out = PB_SIMD_128;
        if (is_packed_fp_mnem(m)) {
            return is_vex ? SC_PACKED_FP_128_AVX : SC_PACKED_FP_128_SSE;
        }
        return is_vex ? SC_PACKED_INT_128_AVX : SC_PACKED_INT_128_SSE;
    }
    *pilot_bit_out = PB_SIMD_128;
    return SC_OTHER_SIMD;
}

/* ---------------- Binary searches ---------------- */

static enum TargetKind classify_target_rva(
    uint64_t target,
    const RangeDesc *ranges,
    uint32_t num_ranges,
    const SectionDesc *secs,
    uint32_t num_secs,
    uint32_t size_of_image
) {
    if (target >= size_of_image) return TK_NONEXEC_OR_OOB;
    uint32_t t = (uint32_t)target;
    /* Binary search sorted non-overlapping ranges */
    uint32_t lo = 0, hi = num_ranges;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (ranges[mid].end_rva <= t) {
            lo = mid + 1;
        } else if (ranges[mid].begin_rva > t) {
            hi = mid;
        } else {
            return (t == ranges[mid].begin_rva) ? TK_PDATA_START : TK_PDATA_INTERIOR;
        }
    }
    for (uint32_t i = 0; i < num_secs; i++) {
        if (secs[i].is_exec && t >= secs[i].va && t < secs[i].va + secs[i].raw_size) {
            return TK_EXEC_NON_PDATA;
        }
    }
    return TK_NONEXEC_OR_OOB;
}

static enum RipSecCat classify_rip_target(
    uint64_t target,
    const SectionDesc *secs,
    uint32_t num_secs,
    uint32_t iat_rva,
    uint32_t iat_size,
    uint32_t size_of_image
) {
    if (target >= size_of_image) return RS_OOB;
    uint32_t t = (uint32_t)target;
    if (iat_size > 0 && t >= iat_rva && t < iat_rva + iat_size) {
        return RS_IAT;
    }
    for (uint32_t i = 0; i < num_secs; i++) {
        uint32_t span = (secs[i].vsize > secs[i].raw_size) ? secs[i].vsize : secs[i].raw_size;
        if (t >= secs[i].va && t < secs[i].va + span) {
            switch (secs[i].kind) {
            case SEC_RDATA: return RS_RDATA;
            case SEC_DATA:
                return (t < secs[i].va + secs[i].raw_size) ? RS_DATA_BACKED : RS_DATA_BSS;
            case SEC_TEXT: return RS_TEXT_EXEC;
            case SEC_TLS: return RS_TLS;
            case SEC_PDATA: return RS_PDATA;
            default: return RS_OTHER_SEC;
            }
        }
    }
    return RS_OOB;
}

static bool find_file_offset(
    const SectionDesc *secs,
    uint32_t num_secs,
    uint32_t begin_rva,
    uint32_t end_rva,
    uint64_t *file_off_out
) {
    for (uint32_t i = 0; i < num_secs; i++) {
        if (secs[i].is_exec && begin_rva >= secs[i].va && end_rva <= secs[i].va + secs[i].raw_size) {
            *file_off_out = (uint64_t)secs[i].raw_ptr + (uint64_t)(begin_rva - secs[i].va);
            return true;
        }
    }
    return false;
}

static bool bsearch_u32(const uint32_t *arr, size_t n, uint32_t val) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (arr[mid] == val) return true;
        if (arr[mid] < val) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

static bool read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        p += (size_t)r;
        n -= (size_t)r;
    }
    return true;
}

static bool pread_exact(int fd, void *buf, size_t n, off_t off) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = pread(fd, p, n, off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        p += (size_t)r;
        n -= (size_t)r;
        off += r;
    }
    return true;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

/* ---------------- Main ---------------- */

int main(int argc, char **argv) {
    const char *pe_path = NULL;
    uint32_t max_range_bytes = 4u * 1024u * 1024u;
    double max_seconds = 300.0;
    uint32_t sample_status_k = 0;
    FILE *sample_status_fp = NULL;
    const char *sample_status_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pe") == 0 && i + 1 < argc) {
            pe_path = argv[++i];
        } else if (strcmp(argv[i], "--max-range-bytes") == 0 && i + 1 < argc) {
            max_range_bytes = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-seconds") == 0 && i + 1 < argc) {
            max_seconds = strtod(argv[++i], NULL);
        } else if (strcmp(argv[i], "--sample-status-k") == 0 && i + 1 < argc) {
            sample_status_k = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--sample-status-fd") == 0 && i + 1 < argc) {
            sample_status_path = argv[++i];
        } else {
            fprintf(stderr, "usage: %s --pe <exe> [--max-range-bytes N] [--max-seconds S]\n", argv[0]);
            return 2;
        }
    }
    if (!pe_path) {
        fprintf(stderr, "error: --pe is required\n");
        return 2;
    }

    double t_start = now_sec();

    StdinHeader hdr;
    if (!read_exact(STDIN_FILENO, &hdr, sizeof(hdr))) {
        fprintf(stderr, "error: failed to read stdin header\n");
        return 1;
    }
    if (hdr.magic != CENSUS_MAGIC || hdr.num_sections == 0 || hdr.num_sections > 128) {
        fprintf(stderr, "error: invalid stdin header magic or section count\n");
        return 1;
    }

    SectionDesc *secs = calloc(hdr.num_sections, sizeof(SectionDesc));
    RangeDesc *ranges = calloc(hdr.num_ranges ? hdr.num_ranges : 1, sizeof(RangeDesc));
    Triple *pilot_combos = calloc(PILOT_BUCKETS, sizeof(Triple));
    Triple *planner_combos = calloc(PLANNER_BUCKETS, sizeof(Triple));
    if (!secs || !ranges || !pilot_combos || !planner_combos) {
        fprintf(stderr, "error: out of memory allocating metadata/tables\n");
        return 1;
    }

    if (!read_exact(STDIN_FILENO, secs, (size_t)hdr.num_sections * sizeof(SectionDesc))) {
        fprintf(stderr, "error: failed to read section descriptors\n");
        return 1;
    }
    if (hdr.num_ranges > 0 &&
        !read_exact(STDIN_FILENO, ranges, (size_t)hdr.num_ranges * sizeof(RangeDesc))) {
        fprintf(stderr, "error: failed to read range descriptors\n");
        return 1;
    }

    /* Validate sorted non-overlapping ranges & count any residual issue */
    uint64_t stdin_range_overlaps = 0;
    for (uint32_t i = 1; i < hdr.num_ranges; i++) {
        if (ranges[i].begin_rva < ranges[i - 1].end_rva) stdin_range_overlaps++;
    }

    int pe_fd = open(pe_path, O_RDONLY);
    if (pe_fd < 0) {
        fprintf(stderr, "error: open failed for PE: %s\n", strerror(errno));
        return 1;
    }
    struct stat st;
    if (fstat(pe_fd, &st) != 0) {
        fprintf(stderr, "error: fstat failed\n");
        close(pe_fd);
        return 1;
    }
    uint64_t pe_size = (uint64_t)st.st_size;

    if (sample_status_path && sample_status_k > 0) {
        sample_status_fp = fopen(sample_status_path, "w");
    }

    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        fprintf(stderr, "error: cs_open failed\n");
        close(pe_fd);
        return 1;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_insn *insn = cs_malloc(handle);
    if (!insn) {
        fprintf(stderr, "error: cs_malloc failed\n");
        cs_close(&handle);
        close(pe_fd);
        return 1;
    }

    /* Reusable scratch buffers */
    size_t code_cap = 262144;
    uint8_t *code_buf = malloc(code_cap);
    size_t addr_cap = 65536;
    uint32_t *insn_rvas = malloc(addr_cap * sizeof(uint32_t));
    if (!code_buf || !insn_rvas) {
        fprintf(stderr, "error: out of memory allocating scratch buffers\n");
        return 1;
    }

    /* Capped unique target sets (freed before exit; only integer counts emitted!) */
    U32Set u_dcall_start, u_dcall_interior, u_dcall_exec_nonpd, u_dcall_nonexec;
    U32Set u_rip_rdata, u_rip_data_backed, u_rip_data_bss, u_rip_iat, u_rip_other;
    U32Set u_jmp_oor_start, u_jmp_oor_other;
    u32set_init(&u_dcall_start, 1u << 19);      /* 524K slots (~4 MB) */
    u32set_init(&u_dcall_interior, 1u << 16);
    u32set_init(&u_dcall_exec_nonpd, 1u << 17);
    u32set_init(&u_dcall_nonexec, 1u << 14);
    u32set_init(&u_rip_rdata, 1u << 20);        /* 1M slots (~8 MB) */
    u32set_init(&u_rip_data_backed, 1u << 18);
    u32set_init(&u_rip_data_bss, 1u << 18);
    u32set_init(&u_rip_iat, 1u << 13);
    u32set_init(&u_rip_other, 1u << 19);        /* 524K slots (~4 MB) */
    u32set_init(&u_jmp_oor_start, 1u << 18);
    u32set_init(&u_jmp_oor_other, 1u << 18);

    /* Aggregate counters */
    uint64_t total_ranges = 0, total_bytes = 0, total_insns = 0;
    uint64_t skipped_oversized = 0, skipped_unmapped = 0;
    uint64_t decode_gap_ranges = 0, decode_gap_events = 0;
    uint64_t pilot_accepted_ranges = 0, pilot_accepted_bytes = 0, pilot_accepted_insns = 0;
    uint64_t stack_only_accepted_ranges = 0, stack_only_accepted_bytes = 0, stack_only_accepted_insns = 0;
    uint64_t pilot_accepted_no_mem_ranges = 0, pilot_accepted_no_mem_bytes = 0, pilot_accepted_no_mem_insns = 0;

    uint64_t timed_out = 0;

    /* Per-bit aggregate instruction counts */
    uint64_t pilot_bit_insns[PB_COUNT] = {0};
    uint64_t simd_cat_insns[SC_COUNT] = {0};
    uint64_t simd_cat_ranges[SC_COUNT] = {0};
    uint64_t simd_cat_bytes[SC_COUNT] = {0};

    /* Direct call / branch target counts */
    uint64_t dcall_sites[TK_COUNT] = {0};
    uint64_t dcall_ranges_with[TK_COUNT] = {0};
    uint64_t jmp_oor_sites[TK_COUNT] = {0};
    uint64_t jmp_mid_insn_sites = 0;
    uint64_t jcc_oor_sites[TK_COUNT] = {0};
    uint64_t jcc_mid_insn_sites = 0;
    uint64_t intra_jmp_sites = 0, intra_jcc_sites = 0;

    /* Indirect call / jmp breakdowns */
    uint64_t icall_rip_iat = 0, icall_rip_rdata = 0, icall_rip_data_other = 0;
    uint64_t icall_reg = 0, icall_mem_non_rip = 0;
    uint64_t ijmp_rip_iat = 0, ijmp_rip_other = 0, ijmp_indexed_mem = 0;
    uint64_t ijmp_mem_non_rip = 0, ijmp_reg = 0;

    /* RIP-relative breakdown */
    uint64_t rip_sec_sites[RS_COUNT] = {0};
    uint64_t rip_sec_ranges[RS_COUNT] = {0};
    uint64_t rip_kind_lea = 0, rip_kind_load = 0, rip_kind_store = 0, rip_kind_rmw = 0, rip_kind_ind_cf = 0;
    uint64_t rip_ranges_any = 0, rip_ranges_rdata_only = 0, rip_ranges_has_rw = 0, rip_ranges_has_bss = 0;
    uint64_t rip_ranges_has_iat = 0, rip_ranges_has_tls_sec = 0, rip_ranges_has_text = 0;

    /* Non-RIP memory breakdown (excluding implicit push/pop/ret/call) */
    uint64_t mem_insn_stack_deref = 0, mem_insn_general_ptr_deref = 0, mem_insn_indexed_deref = 0;
    uint64_t mem_insn_lea_stack = 0, mem_insn_lea_non_stack = 0;
    uint64_t mem_ranges_stack_deref = 0, mem_ranges_general_ptr = 0, mem_ranges_indexed = 0;
    uint64_t mem_ranges_no_explicit_deref = 0;

    /* Segment overrides */
    uint64_t seg_gs_0x58 = 0, seg_gs_other = 0, seg_fs = 0, seg_other = 0;
    uint64_t seg_ranges_gs_0x58 = 0, seg_ranges_gs_other = 0, seg_ranges_fs = 0;

    /* Lock / rep prefixes */
    uint64_t pfx_lock = 0, pfx_rep = 0, pfx_repne = 0;
    uint64_t pfx_ranges_lock = 0, pfx_ranges_rep = 0;

    /* GPR/misc sub-categories */
    uint64_t misc_ret_imm16 = 0, misc_bmi_bitmanip = 0, misc_x87_mmx = 0;
    uint64_t misc_atomic_no_lock = 0, misc_string_no_rep = 0, misc_other_gpr = 0;
    uint64_t misc_bad_op_form = 0;

    /* Size bucket histograms */
    uint64_t sz_all[NUM_SIZE_BUCKETS] = {0};
    uint64_t sz_pilot_acc[NUM_SIZE_BUCKETS] = {0};
    uint64_t sz_stack_acc[NUM_SIZE_BUCKETS] = {0};

    /* Pairwise exact totals for bytes/insns per range-level bit */
    Triple pilot_bit_range_totals[PB_COUNT] = {{0}};
    Triple planner_bit_range_totals[PL_COUNT] = {{0}};

    /* Mnemonic frequency tables (aggregate only!) */
    MnemTable *mn_accepted = calloc(1, sizeof(MnemTable));
    MnemTable *mn_simd = calloc(1, sizeof(MnemTable));
    MnemTable *mn_gpr_misc = calloc(1, sizeof(MnemTable));
    MnemTable *mn_sys = calloc(1, sizeof(MnemTable));
    MnemTable *mn_lock_rep = calloc(1, sizeof(MnemTable));
    MnemTable *mn_seg = calloc(1, sizeof(MnemTable));
    MnemTable *mn_rip = calloc(1, sizeof(MnemTable));
    if (!mn_accepted || !mn_simd || !mn_gpr_misc || !mn_sys || !mn_lock_rep || !mn_seg || !mn_rip) {
        fprintf(stderr, "error: out of memory allocating mnemonic tables\n");
        return 1;
    }

    /* Deterministic sample slot tracking for cross-validation */
    uint32_t next_sample_i = 0;
    uint32_t next_sample_idx = (sample_status_k > 0 && hdr.num_ranges > 0) ? 0 : UINT32_MAX;

    /* Loop over ALL ranges */
    for (uint32_t ri = 0; ri < hdr.num_ranges; ri++) {
        if ((ri & 4095u) == 0 && (now_sec() - t_start) > max_seconds) {
            timed_out = 1;
            break;
        }
        uint32_t begin_rva = ranges[ri].begin_rva;
        uint32_t end_rva = ranges[ri].end_rva;
        if (end_rva <= begin_rva) continue;
        uint32_t sz = end_rva - begin_rva;
        total_ranges++;
        total_bytes += sz;
        int sbi = size_bucket_index(sz);
        sz_all[sbi]++;

        uint32_t pilot_mask = 0;
        uint32_t planner_mask = 0;
        uint32_t simd_mask = 0;
        uint32_t rip_sec_mask = 0;
        uint32_t dcall_tk_mask = 0;
        bool has_stack_deref = false;
        bool has_general_ptr = false;
        bool has_indexed_deref = false;
        bool has_gs_0x58 = false, has_gs_other = false, has_fs = false;
        bool has_lock = false, has_rep = false;
        uint64_t range_insns = 0;
        bool range_decode_ok = true;

        if (sz > max_range_bytes) {
            skipped_oversized++;
            pilot_mask |= (1u << PB_DECODE_GAP);
            planner_mask |= (1u << PL_ISA_OTHER);
            range_decode_ok = false;
        } else {
            uint64_t foff = 0;
            if (!find_file_offset(secs, hdr.num_sections, begin_rva, end_rva, &foff) ||
                foff + sz > pe_size) {
                skipped_unmapped++;
                pilot_mask |= (1u << PB_DECODE_GAP);
                planner_mask |= (1u << PL_ISA_OTHER);
                range_decode_ok = false;
            } else {
                if (sz > code_cap) {
                    size_t new_cap = code_cap;
                    while (new_cap < sz) new_cap *= 2;
                    uint8_t *nb = realloc(code_buf, new_cap);
                    if (!nb) {
                        fprintf(stderr, "error: realloc code_buf failed\n");
                        return 1;
                    }
                    code_buf = nb;
                    code_cap = new_cap;
                }
                if (!pread_exact(pe_fd, code_buf, sz, (off_t)foff)) {
                    skipped_unmapped++;
                    pilot_mask |= (1u << PB_DECODE_GAP);
                    planner_mask |= (1u << PL_ISA_OTHER);
                    range_decode_ok = false;
                }
            }
        }

        if (range_decode_ok) {
            /* Pass 1: decode instruction stream once & check exact coverage */
            if (sz > addr_cap) {
                /* Worst case 1 byte per insn */
                size_t new_acap = addr_cap;
                while (new_acap < sz) new_acap *= 2;
                uint32_t *na = realloc(insn_rvas, new_acap * sizeof(uint32_t));
                if (!na) {
                    fprintf(stderr, "error: realloc insn_rvas failed\n");
                    return 1;
                }
                insn_rvas = na;
                addr_cap = new_acap;
            }

            /* Single-pass collect instruction boundaries */
            const uint8_t *p = code_buf;
            size_t left = sz;
            uint64_t addr = begin_rva;
            size_t n_insns = 0;
            while (left > 0) {
                uint64_t prev_addr = addr;
                if (!cs_disasm_iter(handle, &p, &left, &addr, insn)) {
                    range_decode_ok = false;
                    decode_gap_events++;
                    break;
                }
                if (insn->address != prev_addr) {
                    range_decode_ok = false;
                    decode_gap_events++;
                    break;
                }
                insn_rvas[n_insns++] = (uint32_t)insn->address;
            }

            if (!range_decode_ok || n_insns == 0) {
                decode_gap_ranges++;
                pilot_mask |= (1u << PB_DECODE_GAP);
                planner_mask |= (1u << PL_ISA_OTHER);
                pilot_bit_insns[PB_DECODE_GAP]++;
            } else {
                /* Pass 2: re-walk with detail for exact classification (exact parity with pilot.probe_bytes) */
                const uint8_t *p2 = code_buf;
                size_t left2 = sz;
                uint64_t addr2 = begin_rva;
                while (cs_disasm_iter(handle, &p2, &left2, &addr2, insn)) {
                    range_insns++;
                    const cs_x86 *x = &insn->detail->x86;
                    const char *m = insn->mnemonic;
                    uint8_t pfx0 = x->prefix[0];
                    bool is_nop = (strcmp(m, "nop") == 0);

                    /* Track true prefix flags */
                    bool insn_has_lock_rep = (!is_nop && (pfx0 == 0xF0 || pfx0 == 0xF2 || pfx0 == 0xF3));
                    if (insn_has_lock_rep) {
                        if (pfx0 == 0xF0) { pfx_lock++; has_lock = true; }
                        else if (pfx0 == 0xF3) { pfx_rep++; has_rep = true; }
                        else { pfx_repne++; has_rep = true; }
                        pilot_mask |= (1u << PB_LOCK_REP);
                        planner_mask |= (1u << PL_ISA_OTHER);
                        pilot_bit_insns[PB_LOCK_REP]++;
                        mnem_add(mn_lock_rep, m);
                        /* Note: in pilot, prefix[0] rejects immediately before checking mnemonic;
                           still inspect memory/RIP/indirect? Match pilot: continue to next insn
                           for pilot_mask, wait — for planner awareness let's still skip only
                           if no other feature is masked? Actually check memory operands on locked
                           ops too so planner sees non-stack pointer deref! */
                        bool is_lea = false;
                        (void)is_lea;
                        for (uint8_t oi = 0; oi < x->op_count; oi++) {
                            const cs_x86_op *op = &x->operands[oi];
                            if (op->type == X86_OP_MEM) {
                                if (op->mem.segment != X86_REG_INVALID) {
                                    /* counted separately? Don't pollute pilot_mask */
                                } else if (op->mem.base == X86_REG_RIP) {
                                    uint64_t tgt = (uint64_t)((int64_t)(insn->address + insn->size) + op->mem.disp);
                                    enum RipSecCat rc = classify_rip_target(tgt, secs, hdr.num_sections, hdr.iat_rva, hdr.iat_size, hdr.size_of_image);
                                    planner_mask |= (rc == RS_RDATA) ? (1u << PL_RIP_RDATA) : (1u << PL_RIP_RW_OTHER);
                                } else if (op->mem.index != X86_REG_INVALID ||
                                           (op->mem.base != X86_REG_INVALID && !is_stack_base(op->mem.base))) {
                                    has_general_ptr = true;
                                    planner_mask |= (1u << PL_HEAP_MEM);
                                }
                            }
                        }
                        continue;
                    }

                    /* Scan operand characteristics once */
                    bool has_xmm = false, has_ymm = false, has_zmm_or_k = false, has_x87_mmx = false;
                    for (uint8_t oi = 0; oi < x->op_count; oi++) {
                        const cs_x86_op *op = &x->operands[oi];
                        if (op->type == X86_OP_REG) {
                            if (is_xmm_reg(op->reg)) has_xmm = true;
                            else if (is_ymm_reg(op->reg)) has_ymm = true;
                            else if (is_zmm_reg(op->reg) || is_k_reg(op->reg)) has_zmm_or_k = true;
                            else if (is_x87_or_mmx_reg(op->reg)) has_x87_mmx = true;
                        }
                    }

                    /* Check if mnemonic is outside pilot's 131-mnemonic subset */
                    if (!is_pilot_mnemonic(m)) {
                        if (is_system_or_fence_or_trap(m)) {
                            pilot_mask |= (1u << PB_SYS_FENCE_TRAP);
                            planner_mask |= (1u << PL_ISA_OTHER);
                            pilot_bit_insns[PB_SYS_FENCE_TRAP]++;
                            mnem_add(mn_sys, m);
                        } else if (has_x87_mmx || is_x87_mnemonic(m)) {
                            pilot_mask |= (1u << PB_GPR_MISC);
                            planner_mask |= (1u << PL_ISA_OTHER);
                            pilot_bit_insns[PB_GPR_MISC]++;
                            misc_x87_mmx++;
                            simd_mask |= (1u << SC_X87_MMX);
                            simd_cat_insns[SC_X87_MMX]++;
                            mnem_add(mn_gpr_misc, m);
                        } else if (has_xmm || has_ymm || has_zmm_or_k || is_simd_mnemonic_prefix(m)) {
                            int pb = PB_SIMD_128;
                            enum SimdCat sc = classify_simd(insn, has_xmm, has_ymm, has_zmm_or_k, has_x87_mmx, &pb);
                            pilot_mask |= (1u << pb);
                            if (pb == PB_SIMD_SCALAR) planner_mask |= (1u << PL_SIMD_SCALAR);
                            else if (pb == PB_SIMD_256_PLUS) planner_mask |= (1u << PL_SIMD_256_PLUS);
                            else planner_mask |= (1u << PL_SIMD_128);
                            pilot_bit_insns[pb]++;
                            simd_mask |= (1u << sc);
                            simd_cat_insns[sc]++;
                            mnem_add(mn_simd, m);
                        } else {
                            pilot_mask |= (1u << PB_GPR_MISC);
                            planner_mask |= (1u << PL_ISA_OTHER);
                            pilot_bit_insns[PB_GPR_MISC]++;
                            if (is_bmi_bitmanip(m)) misc_bmi_bitmanip++;
                            else if (strcmp(m, "xchg") == 0 || strcmp(m, "cmpxchg") == 0 ||
                                     strcmp(m, "cmpxchg8b") == 0 || strcmp(m, "cmpxchg16b") == 0 ||
                                     strcmp(m, "xadd") == 0) misc_atomic_no_lock++;
                            else if (starts_with(m, "movs") || starts_with(m, "stos") ||
                                     starts_with(m, "lods") || starts_with(m, "scas") ||
                                     starts_with(m, "cmps")) misc_string_no_rep++;
                            else misc_other_gpr++;
                            mnem_add(mn_gpr_misc, m);
                        }
                        /* Also inspect memory operands on non-pilot insns for planner RIP/heap visibility! */
                        bool is_mem_rw_insn = true;
                        (void)is_mem_rw_insn;
                        for (uint8_t oi = 0; oi < x->op_count; oi++) {
                            const cs_x86_op *op = &x->operands[oi];
                            if (op->type == X86_OP_MEM) {
                                if (op->mem.segment != X86_REG_INVALID) {
                                    /* segment override counted in non-pilot too? Only planner mask */
                                    if (op->mem.segment == X86_REG_GS && op->mem.base == X86_REG_INVALID && op->mem.disp == 0x58) {
                                        has_gs_0x58 = true; seg_gs_0x58++;
                                    } else if (op->mem.segment == X86_REG_GS) {
                                        has_gs_other = true; seg_gs_other++;
                                    } else if (op->mem.segment == X86_REG_FS) {
                                        has_fs = true; seg_fs++;
                                    } else {
                                        seg_other++;
                                    }
                                    planner_mask |= (1u << PL_ISA_OTHER);
                                } else if (op->mem.base == X86_REG_RIP) {
                                    uint64_t tgt = (uint64_t)((int64_t)(insn->address + insn->size) + op->mem.disp);
                                    enum RipSecCat rc = classify_rip_target(tgt, secs, hdr.num_sections, hdr.iat_rva, hdr.iat_size, hdr.size_of_image);
                                    rip_sec_sites[rc]++;
                                    rip_sec_mask |= (1u << rc);
                                    if (rc == RS_RDATA) { u32set_insert(&u_rip_rdata, (uint32_t)tgt); planner_mask |= (1u << PL_RIP_RDATA); }
                                    else if (rc == RS_DATA_BACKED) { u32set_insert(&u_rip_data_backed, (uint32_t)tgt); planner_mask |= (1u << PL_RIP_RW_OTHER); }
                                    else if (rc == RS_DATA_BSS) { u32set_insert(&u_rip_data_bss, (uint32_t)tgt); planner_mask |= (1u << PL_RIP_RW_OTHER); }
                                    else if (rc == RS_IAT) { u32set_insert(&u_rip_iat, (uint32_t)tgt); planner_mask |= (1u << PL_RIP_RW_OTHER); }
                                    else { if (tgt < hdr.size_of_image) u32set_insert(&u_rip_other, (uint32_t)tgt); planner_mask |= (1u << PL_RIP_RW_OTHER); }
                                    if ((op->access & CS_AC_READ) && (op->access & CS_AC_WRITE)) rip_kind_rmw++;
                                    else if (op->access & CS_AC_WRITE) rip_kind_store++;
                                    else rip_kind_load++;
                                } else if (op->mem.index != X86_REG_INVALID ||
                                           (op->mem.base != X86_REG_INVALID && !is_stack_base(op->mem.base))) {
                                    mem_insn_general_ptr_deref++;
                                    has_general_ptr = true;
                                    planner_mask |= (1u << PL_HEAP_MEM);
                                    if (op->mem.index != X86_REG_INVALID) { mem_insn_indexed_deref++; has_indexed_deref = true; }
                                } else {
                                    mem_insn_stack_deref++;
                                    has_stack_deref = true;
                                }
                            }
                        }
                        continue;
                    }

                    /* From here on: mnemonic IS in pilot's 131-mnemonic subset */
                    if (is_nop) {
                        mnem_add(mn_accepted, m);
                        continue;
                    }

                    if (strcmp(m, "ret") == 0) {
                        if (x->op_count == 0) {
                            mnem_add(mn_accepted, m);
                        } else {
                            pilot_mask |= (1u << PB_GPR_MISC);
                            planner_mask |= (1u << PL_ISA_OTHER);
                            pilot_bit_insns[PB_GPR_MISC]++;
                            misc_ret_imm16++;
                            mnem_add(mn_gpr_misc, m);
                        }
                        continue;
                    }

                    if (strcmp(m, "call") == 0) {
                        if (x->op_count == 1 && x->operands[0].type == X86_OP_IMM) {
                            uint64_t tgt = (uint64_t)x->operands[0].imm;
                            enum TargetKind tk = classify_target_rva(tgt, ranges, hdr.num_ranges, secs, hdr.num_sections, hdr.size_of_image);
                            dcall_sites[tk]++;
                            dcall_tk_mask |= (1u << tk);
                            if (tk == TK_PDATA_START) {
                                u32set_insert(&u_dcall_start, (uint32_t)tgt);
                                pilot_mask |= (1u << PB_DCALL_INT);
                                planner_mask |= (1u << PL_DCALL_INT);
                                pilot_bit_insns[PB_DCALL_INT]++;
                            } else {
                                if (tk == TK_PDATA_INTERIOR) u32set_insert(&u_dcall_interior, (uint32_t)tgt);
                                else if (tk == TK_EXEC_NON_PDATA) u32set_insert(&u_dcall_exec_nonpd, (uint32_t)tgt);
                                else if (tgt < hdr.size_of_image) u32set_insert(&u_dcall_nonexec, (uint32_t)tgt);
                                pilot_mask |= (1u << PB_DCALL_UNRES);
                                planner_mask |= (1u << PL_DCALL_UNRES);
                                pilot_bit_insns[PB_DCALL_UNRES]++;
                            }
                        } else {
                            /* Indirect call */
                            pilot_mask |= (1u << PB_IND_CALL);
                            planner_mask |= (1u << PL_IND_CALL);
                            pilot_bit_insns[PB_IND_CALL]++;
                            if (x->op_count == 1 && x->operands[0].type == X86_OP_REG) {
                                icall_reg++;
                            } else if (x->op_count == 1 && x->operands[0].type == X86_OP_MEM) {
                                const cs_x86_op *op = &x->operands[0];
                                if (op->mem.base == X86_REG_RIP) {
                                    uint64_t tgt = (uint64_t)((int64_t)(insn->address + insn->size) + op->mem.disp);
                                    enum RipSecCat rc = classify_rip_target(tgt, secs, hdr.num_sections, hdr.iat_rva, hdr.iat_size, hdr.size_of_image);
                                    rip_sec_sites[rc]++;
                                    rip_sec_mask |= (1u << rc);
                                    rip_kind_ind_cf++;
                                    if (rc == RS_IAT) {
                                        icall_rip_iat++;
                                        u32set_insert(&u_rip_iat, (uint32_t)tgt);
                                        planner_mask |= (1u << PL_RIP_RW_OTHER);
                                    } else if (rc == RS_RDATA) {
                                        icall_rip_rdata++;
                                        u32set_insert(&u_rip_rdata, (uint32_t)tgt);
                                        planner_mask |= (1u << PL_RIP_RDATA);
                                    } else {
                                        icall_rip_data_other++;
                                        planner_mask |= (1u << PL_RIP_RW_OTHER);
                                    }
                                    /* Pilot reports indirect call first, not RIP-rel, so keep pilot_mask faithful */
                                } else {
                                    icall_mem_non_rip++;
                                    if (op->mem.segment != X86_REG_INVALID) {
                                        if (op->mem.segment == X86_REG_GS) { has_gs_other = true; seg_gs_other++; }
                                        else if (op->mem.segment == X86_REG_FS) { has_fs = true; seg_fs++; }
                                        else seg_other++;
                                        planner_mask |= (1u << PL_ISA_OTHER);
                                    } else if (op->mem.index != X86_REG_INVALID ||
                                               (op->mem.base != X86_REG_INVALID && !is_stack_base(op->mem.base))) {
                                        has_general_ptr = true;
                                        planner_mask |= (1u << PL_HEAP_MEM);
                                        mem_insn_general_ptr_deref++;
                                        if (op->mem.index != X86_REG_INVALID) { mem_insn_indexed_deref++; has_indexed_deref = true; }
                                    } else {
                                        has_stack_deref = true;
                                        mem_insn_stack_deref++;
                                    }
                                }
                            } else {
                                icall_reg++;
                            }
                        }
                        continue;
                    }

                    bool is_jmp = (strcmp(m, "jmp") == 0);
                    bool is_jcc_insn = is_jcc(m);
                    if (is_jmp || is_jcc_insn) {
                        if (x->op_count != 1 || x->operands[0].type != X86_OP_IMM) {
                            pilot_mask |= (1u << PB_IND_JMP);
                            planner_mask |= (1u << PL_CTRL_OTHER);
                            pilot_bit_insns[PB_IND_JMP]++;
                            if (x->op_count == 1 && x->operands[0].type == X86_OP_MEM) {
                                const cs_x86_op *op = &x->operands[0];
                                if (op->mem.base == X86_REG_RIP) {
                                    uint64_t tgt = (uint64_t)((int64_t)(insn->address + insn->size) + op->mem.disp);
                                    enum RipSecCat rc = classify_rip_target(tgt, secs, hdr.num_sections, hdr.iat_rva, hdr.iat_size, hdr.size_of_image);
                                    rip_sec_sites[rc]++;
                                    rip_sec_mask |= (1u << rc);
                                    rip_kind_ind_cf++;
                                    if (rc == RS_IAT) { ijmp_rip_iat++; u32set_insert(&u_rip_iat, (uint32_t)tgt); }
                                    else ijmp_rip_other++;
                                } else if (op->mem.index != X86_REG_INVALID) {
                                    ijmp_indexed_mem++;
                                    has_indexed_deref = true;
                                    has_general_ptr = true;
                                    planner_mask |= (1u << PL_HEAP_MEM);
                                } else {
                                    ijmp_mem_non_rip++;
                                    if (op->mem.base != X86_REG_INVALID && !is_stack_base(op->mem.base)) {
                                        has_general_ptr = true;
                                        planner_mask |= (1u << PL_HEAP_MEM);
                                    }
                                }
                            } else {
                                ijmp_reg++;
                            }
                        } else {
                            uint64_t tgt = (uint64_t)x->operands[0].imm;
                            bool in_range = (tgt >= begin_rva && tgt < end_rva);
                            bool on_boundary = in_range && bsearch_u32(insn_rvas, n_insns, (uint32_t)tgt);
                            if (on_boundary) {
                                if (is_jmp) intra_jmp_sites++; else intra_jcc_sites++;
                                mnem_add(mn_accepted, m);
                            } else {
                                pilot_mask |= (1u << PB_BRANCH_OOR);
                                planner_mask |= (1u << PL_CTRL_OTHER);
                                pilot_bit_insns[PB_BRANCH_OOR]++;
                                if (in_range) {
                                    if (is_jmp) jmp_mid_insn_sites++; else jcc_mid_insn_sites++;
                                } else {
                                    enum TargetKind tk = classify_target_rva(tgt, ranges, hdr.num_ranges, secs, hdr.num_sections, hdr.size_of_image);
                                    if (is_jmp) {
                                        jmp_oor_sites[tk]++;
                                        if (tk == TK_PDATA_START) u32set_insert(&u_jmp_oor_start, (uint32_t)tgt);
                                        else if (tgt < hdr.size_of_image) u32set_insert(&u_jmp_oor_other, (uint32_t)tgt);
                                    } else {
                                        jcc_oor_sites[tk]++;
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    /* General supported integer mnemonic: validate operands exactly as pilot does */
                    bool insn_ok = true;
                    bool is_lea = (strcmp(m, "lea") == 0);
                    bool is_push_pop = (strcmp(m, "push") == 0 || strcmp(m, "pop") == 0);
                    bool is_cmov = is_cmovcc(m);
                    bool is_set = is_setcc(m);

                    if (is_push_pop && (x->op_count != 1 || x->operands[0].size != 8)) {
                        pilot_mask |= (1u << PB_GPR_MISC);
                        planner_mask |= (1u << PL_ISA_OTHER);
                        pilot_bit_insns[PB_GPR_MISC]++;
                        misc_bad_op_form++;
                        mnem_add(mn_gpr_misc, m);
                        insn_ok = false;
                    } else if (is_lea && (x->op_count != 2 || x->operands[0].type != X86_OP_REG ||
                                          x->operands[1].type != X86_OP_MEM)) {
                        pilot_mask |= (1u << PB_GPR_MISC);
                        planner_mask |= (1u << PL_ISA_OTHER);
                        pilot_bit_insns[PB_GPR_MISC]++;
                        misc_bad_op_form++;
                        mnem_add(mn_gpr_misc, m);
                        insn_ok = false;
                    } else if (is_cmov && (x->op_count != 2 || x->operands[0].type != X86_OP_REG ||
                                           (x->operands[0].size != 2 && x->operands[0].size != 4 && x->operands[0].size != 8))) {
                        pilot_mask |= (1u << PB_GPR_MISC);
                        planner_mask |= (1u << PL_ISA_OTHER);
                        pilot_bit_insns[PB_GPR_MISC]++;
                        misc_bad_op_form++;
                        mnem_add(mn_gpr_misc, m);
                        insn_ok = false;
                    } else if (is_set && (x->op_count != 1 || x->operands[0].size != 1)) {
                        pilot_mask |= (1u << PB_GPR_MISC);
                        planner_mask |= (1u << PL_ISA_OTHER);
                        pilot_bit_insns[PB_GPR_MISC]++;
                        misc_bad_op_form++;
                        mnem_add(mn_gpr_misc, m);
                        insn_ok = false;
                    }

                    if (!insn_ok) continue;

                    for (uint8_t oi = 0; oi < x->op_count; oi++) {
                        const cs_x86_op *op = &x->operands[oi];
                        if (op->type == X86_OP_REG) {
                            int rbits = 0; bool rhigh = false;
                            if (!is_gpr_reg(op->reg, &rbits, &rhigh)) {
                                insn_ok = false;
                                if (is_xmm_reg(op->reg) || is_ymm_reg(op->reg) || is_zmm_reg(op->reg) || is_k_reg(op->reg)) {
                                    int pb = is_ymm_reg(op->reg) || is_zmm_reg(op->reg) || is_k_reg(op->reg) ? PB_SIMD_256_PLUS : PB_SIMD_128;
                                    pilot_mask |= (1u << pb);
                                    planner_mask |= (pb == PB_SIMD_256_PLUS) ? (1u << PL_SIMD_256_PLUS) : (1u << PL_SIMD_128);
                                    pilot_bit_insns[pb]++;
                                    mnem_add(mn_simd, m);
                                } else {
                                    pilot_mask |= (1u << PB_GPR_MISC);
                                    planner_mask |= (1u << PL_ISA_OTHER);
                                    pilot_bit_insns[PB_GPR_MISC]++;
                                    if (is_x87_or_mmx_reg(op->reg)) misc_x87_mmx++;
                                    else misc_bad_op_form++;
                                    mnem_add(mn_gpr_misc, m);
                                }
                                break;
                            }
                            if (is_lea && oi == 0 && (rbits != 16 && rbits != 32 && rbits != 64)) {
                                insn_ok = false;
                                pilot_mask |= (1u << PB_GPR_MISC);
                                planner_mask |= (1u << PL_ISA_OTHER);
                                pilot_bit_insns[PB_GPR_MISC]++;
                                misc_bad_op_form++;
                                mnem_add(mn_gpr_misc, m);
                                break;
                            }
                        } else if (op->type == X86_OP_MEM) {
                            if (!is_lea && op->size != 1 && op->size != 2 && op->size != 4 && op->size != 8) {
                                insn_ok = false;
                                pilot_mask |= (1u << PB_GPR_MISC);
                                planner_mask |= (1u << PL_ISA_OTHER);
                                pilot_bit_insns[PB_GPR_MISC]++;
                                misc_bad_op_form++;
                                mnem_add(mn_gpr_misc, m);
                                break;
                            }
                            if (op->mem.segment != X86_REG_INVALID) {
                                insn_ok = false;
                                pilot_mask |= (1u << PB_SEG_OVERRIDE);
                                planner_mask |= (1u << PL_ISA_OTHER);
                                pilot_bit_insns[PB_SEG_OVERRIDE]++;
                                mnem_add(mn_seg, m);
                                if (op->mem.segment == X86_REG_GS && op->mem.base == X86_REG_INVALID && op->mem.disp == 0x58) {
                                    seg_gs_0x58++; has_gs_0x58 = true;
                                } else if (op->mem.segment == X86_REG_GS) {
                                    seg_gs_other++; has_gs_other = true;
                                } else if (op->mem.segment == X86_REG_FS) {
                                    seg_fs++; has_fs = true;
                                } else {
                                    seg_other++;
                                }
                                break;
                            }
                            if (op->mem.base == X86_REG_RIP) {
                                insn_ok = false;
                                uint64_t tgt = (uint64_t)((int64_t)(insn->address + insn->size) + op->mem.disp);
                                enum RipSecCat rc = classify_rip_target(tgt, secs, hdr.num_sections, hdr.iat_rva, hdr.iat_size, hdr.size_of_image);
                                rip_sec_sites[rc]++;
                                rip_sec_mask |= (1u << rc);
                                mnem_add(mn_rip, m);
                                if (rc == RS_RDATA) {
                                    pilot_mask |= (1u << PB_RIP_RDATA);
                                    planner_mask |= (1u << PL_RIP_RDATA);
                                    pilot_bit_insns[PB_RIP_RDATA]++;
                                    u32set_insert(&u_rip_rdata, (uint32_t)tgt);
                                } else {
                                    pilot_mask |= (1u << PB_RIP_OTHER);
                                    planner_mask |= (1u << PL_RIP_RW_OTHER);
                                    pilot_bit_insns[PB_RIP_OTHER]++;
                                    if (rc == RS_DATA_BACKED) u32set_insert(&u_rip_data_backed, (uint32_t)tgt);
                                    else if (rc == RS_DATA_BSS) u32set_insert(&u_rip_data_bss, (uint32_t)tgt);
                                    else if (rc == RS_IAT) u32set_insert(&u_rip_iat, (uint32_t)tgt);
                                    else if (tgt < hdr.size_of_image) u32set_insert(&u_rip_other, (uint32_t)tgt);
                                }
                                if (is_lea) rip_kind_lea++;
                                else if ((op->access & CS_AC_READ) && (op->access & CS_AC_WRITE)) rip_kind_rmw++;
                                else if (op->access & CS_AC_WRITE) rip_kind_store++;
                                else rip_kind_load++;
                                break;
                            }
                            if (op->mem.base != X86_REG_INVALID) {
                                int bb = 0; bool bh = false;
                                if (!is_gpr_reg(op->mem.base, &bb, &bh) || bh || (bb != 32 && bb != 64)) {
                                    insn_ok = false;
                                    pilot_mask |= (1u << PB_GPR_MISC);
                                    planner_mask |= (1u << PL_ISA_OTHER);
                                    pilot_bit_insns[PB_GPR_MISC]++;
                                    misc_bad_op_form++;
                                    mnem_add(mn_gpr_misc, m);
                                    break;
                                }
                            }
                            if (op->mem.index != X86_REG_INVALID) {
                                int ib = 0; bool ih = false;
                                if (!is_gpr_reg(op->mem.index, &ib, &ih) || ih || (ib != 32 && ib != 64)) {
                                    insn_ok = false;
                                    pilot_mask |= (1u << PB_GPR_MISC);
                                    planner_mask |= (1u << PL_ISA_OTHER);
                                    pilot_bit_insns[PB_GPR_MISC]++;
                                    misc_bad_op_form++;
                                    mnem_add(mn_gpr_misc, m);
                                    break;
                                }
                            }
                            /* Valid non-RIP memory operand: track stack vs general ptr for planner */
                            if (is_lea) {
                                if (op->mem.index == X86_REG_INVALID &&
                                    (op->mem.base == X86_REG_INVALID || is_stack_base(op->mem.base))) {
                                    mem_insn_lea_stack++;
                                } else {
                                    mem_insn_lea_non_stack++;
                                }
                            } else {
                                if (op->mem.index != X86_REG_INVALID ||
                                    (op->mem.base != X86_REG_INVALID && !is_stack_base(op->mem.base))) {
                                    mem_insn_general_ptr_deref++;
                                    has_general_ptr = true;
                                    planner_mask |= (1u << PL_HEAP_MEM);
                                    if (op->mem.index != X86_REG_INVALID) {
                                        mem_insn_indexed_deref++;
                                        has_indexed_deref = true;
                                    }
                                } else {
                                    mem_insn_stack_deref++;
                                    has_stack_deref = true;
                                }
                            }
                        } else if (op->type != X86_OP_IMM) {
                            insn_ok = false;
                            pilot_mask |= (1u << PB_GPR_MISC);
                            planner_mask |= (1u << PL_ISA_OTHER);
                            pilot_bit_insns[PB_GPR_MISC]++;
                            misc_bad_op_form++;
                            mnem_add(mn_gpr_misc, m);
                            break;
                        }
                    }

                    if (insn_ok) {
                        mnem_add(mn_accepted, m);
                    }
                }
            }
        }

        total_insns += range_insns;

        /* Update exact combination tables */
        pilot_combos[pilot_mask].ranges++;
        pilot_combos[pilot_mask].bytes += sz;
        pilot_combos[pilot_mask].insns += range_insns;

        planner_combos[planner_mask].ranges++;
        planner_combos[planner_mask].bytes += sz;
        planner_combos[planner_mask].insns += range_insns;

        for (int b = 0; b < PB_COUNT; b++) {
            if (pilot_mask & (1u << b)) {
                pilot_bit_range_totals[b].ranges++;
                pilot_bit_range_totals[b].bytes += sz;
                pilot_bit_range_totals[b].insns += range_insns;
            }
        }
        for (int b = 0; b < PL_COUNT; b++) {
            if (planner_mask & (1u << b)) {
                planner_bit_range_totals[b].ranges++;
                planner_bit_range_totals[b].bytes += sz;
                planner_bit_range_totals[b].insns += range_insns;
            }
        }
        for (int sc = 0; sc < SC_COUNT; sc++) {
            if (simd_mask & (1u << sc)) {
                simd_cat_ranges[sc]++;
                simd_cat_bytes[sc] += sz;
            }
        }
        for (int tk = 0; tk < TK_COUNT; tk++) {
            if (dcall_tk_mask & (1u << tk)) dcall_ranges_with[tk]++;
        }
        for (int rc = 0; rc < RS_COUNT; rc++) {
            if (rip_sec_mask & (1u << rc)) rip_sec_ranges[rc]++;
        }
        if (rip_sec_mask != 0) {
            rip_ranges_any++;
            if (rip_sec_mask == (1u << RS_RDATA)) rip_ranges_rdata_only++;
            if (rip_sec_mask & ((1u << RS_DATA_BACKED) | (1u << RS_DATA_BSS))) rip_ranges_has_rw++;
            if (rip_sec_mask & (1u << RS_DATA_BSS)) rip_ranges_has_bss++;
            if (rip_sec_mask & (1u << RS_IAT)) rip_ranges_has_iat++;
            if (rip_sec_mask & (1u << RS_TLS)) rip_ranges_has_tls_sec++;
            if (rip_sec_mask & (1u << RS_TEXT_EXEC)) rip_ranges_has_text++;
        }

        if (has_stack_deref) mem_ranges_stack_deref++;
        if (has_general_ptr) mem_ranges_general_ptr++;
        if (has_indexed_deref) mem_ranges_indexed++;
        if (!has_stack_deref && !has_general_ptr) mem_ranges_no_explicit_deref++;

        if (has_gs_0x58) seg_ranges_gs_0x58++;
        if (has_gs_other) seg_ranges_gs_other++;
        if (has_fs) seg_ranges_fs++;
        if (has_lock) pfx_ranges_lock++;
        if (has_rep) pfx_ranges_rep++;

        if (pilot_mask == 0) {
            pilot_accepted_ranges++;
            pilot_accepted_bytes += sz;
            pilot_accepted_insns += range_insns;
            sz_pilot_acc[sbi]++;
            if (!has_general_ptr) {
                stack_only_accepted_ranges++;
                stack_only_accepted_bytes += sz;
                stack_only_accepted_insns += range_insns;
                sz_stack_acc[sbi]++;
                if (!has_stack_deref) {
                    pilot_accepted_no_mem_ranges++;
                    pilot_accepted_no_mem_bytes += sz;
                    pilot_accepted_no_mem_insns += range_insns;
                }
            }
        }

        if (sample_status_fp && ri == next_sample_idx) {
            fprintf(sample_status_fp, "%u %d %" PRIu64 " %u\n",
                    next_sample_i, (pilot_mask == 0) ? 1 : 0, range_insns, pilot_mask);
            next_sample_i++;
            if (next_sample_i < sample_status_k && sample_status_k > 1) {
                next_sample_idx = (uint32_t)(((uint64_t)next_sample_i * (hdr.num_ranges - 1)) / (sample_status_k - 1));
            } else {
                next_sample_idx = UINT32_MAX;
            }
        }
    }

    double elapsed = now_sec() - t_start;
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    uint64_t max_rss_bytes = (uint64_t)ru.ru_maxrss; /* macOS reports bytes */

    /* Snapshot unique counts before freeing sets */
    size_t cnt_u_dcall_start = u_dcall_start.count; bool ov_u_dcall_start = u_dcall_start.overflow;
    size_t cnt_u_dcall_interior = u_dcall_interior.count; bool ov_u_dcall_interior = u_dcall_interior.overflow;
    size_t cnt_u_dcall_exec_nonpd = u_dcall_exec_nonpd.count; bool ov_u_dcall_exec_nonpd = u_dcall_exec_nonpd.overflow;
    size_t cnt_u_dcall_nonexec = u_dcall_nonexec.count; bool ov_u_dcall_nonexec = u_dcall_nonexec.overflow;
    size_t cnt_u_rip_rdata = u_rip_rdata.count; bool ov_u_rip_rdata = u_rip_rdata.overflow;
    size_t cnt_u_rip_data_backed = u_rip_data_backed.count; bool ov_u_rip_data_backed = u_rip_data_backed.overflow;
    size_t cnt_u_rip_data_bss = u_rip_data_bss.count; bool ov_u_rip_data_bss = u_rip_data_bss.overflow;
    size_t cnt_u_rip_iat = u_rip_iat.count; bool ov_u_rip_iat = u_rip_iat.overflow;
    size_t cnt_u_rip_other = u_rip_other.count; bool ov_u_rip_other = u_rip_other.overflow;
    size_t cnt_u_jmp_oor_start = u_jmp_oor_start.count; bool ov_u_jmp_oor_start = u_jmp_oor_start.overflow;
    size_t cnt_u_jmp_oor_other = u_jmp_oor_other.count; bool ov_u_jmp_oor_other = u_jmp_oor_other.overflow;

    /* Free all RVA-bearing memory immediately */
    u32set_free(&u_dcall_start);
    u32set_free(&u_dcall_interior);
    u32set_free(&u_dcall_exec_nonpd);
    u32set_free(&u_dcall_nonexec);
    u32set_free(&u_rip_rdata);
    u32set_free(&u_rip_data_backed);
    u32set_free(&u_rip_data_bss);
    u32set_free(&u_rip_iat);
    u32set_free(&u_rip_other);
    u32set_free(&u_jmp_oor_start);
    u32set_free(&u_jmp_oor_other);
    free(ranges);
    free(secs);
    free(code_buf);
    free(insn_rvas);
    cs_free(insn, 1);
    cs_close(&handle);
    close(pe_fd);
    if (sample_status_fp) fclose(sample_status_fp);

    /* Emit strictly aggregate JSON to stdout */
    printf("{\n");
    printf("  \"elapsed_seconds\": %.3f,\n", elapsed);
    printf("  \"max_rss_bytes\": %" PRIu64 ",\n", max_rss_bytes);
    printf("  \"timed_out\": %s,\n", timed_out ? "true" : "false");
    printf("  \"capstone_version\": \"%d.%d\",\n", CS_API_MAJOR, CS_API_MINOR);
    printf("  \"stdin_range_overlaps\": %" PRIu64 ",\n", stdin_range_overlaps);
    printf("  \"max_range_bytes_cap\": %u,\n", max_range_bytes);
    printf("  \"totals\": {\n");
    printf("    \"ranges_scanned\": %" PRIu64 ",\n", total_ranges);
    printf("    \"bytes_scanned\": %" PRIu64 ",\n", total_bytes);
    printf("    \"instructions_decoded\": %" PRIu64 ",\n", total_insns);
    printf("    \"skipped_oversized_ranges\": %" PRIu64 ",\n", skipped_oversized);
    printf("    \"skipped_unmapped_ranges\": %" PRIu64 ",\n", skipped_unmapped);
    printf("    \"decode_gap_ranges\": %" PRIu64 ",\n", decode_gap_ranges);
    printf("    \"decode_gap_events\": %" PRIu64 ",\n", decode_gap_events);
    printf("    \"pilot_accepted_ranges\": %" PRIu64 ",\n", pilot_accepted_ranges);
    printf("    \"pilot_accepted_bytes\": %" PRIu64 ",\n", pilot_accepted_bytes);
    printf("    \"pilot_accepted_insns\": %" PRIu64 ",\n", pilot_accepted_insns);
    printf("    \"pilot_accepted_stack_only_ranges\": %" PRIu64 ",\n", stack_only_accepted_ranges);
    printf("    \"pilot_accepted_stack_only_bytes\": %" PRIu64 ",\n", stack_only_accepted_bytes);
    printf("    \"pilot_accepted_stack_only_insns\": %" PRIu64 ",\n", stack_only_accepted_insns);
    printf("    \"pilot_accepted_no_explicit_mem_ranges\": %" PRIu64 ",\n", pilot_accepted_no_mem_ranges);
    printf("    \"pilot_accepted_no_explicit_mem_bytes\": %" PRIu64 ",\n", pilot_accepted_no_mem_bytes);
    printf("    \"pilot_accepted_no_explicit_mem_insns\": %" PRIu64 "\n", pilot_accepted_no_mem_insns);
    printf("  },\n");

    printf("  \"pilot_bit_names\": [");
    for (int i = 0; i < PB_COUNT; i++) printf("%s\"%s\"", i ? "," : "", PILOT_BIT_NAMES[i]);
    printf("],\n");
    printf("  \"planner_bit_names\": [");
    for (int i = 0; i < PL_COUNT; i++) printf("%s\"%s\"", i ? "," : "", PLANNER_BIT_NAMES[i]);
    printf("],\n");

    printf("  \"pilot_bit_range_totals\": {\n");
    for (int i = 0; i < PB_COUNT; i++) {
        printf("    \"%s\": {\"ranges\": %" PRIu64 ", \"bytes\": %" PRIu64 ", \"range_insns\": %" PRIu64 ", \"blocker_insns\": %" PRIu64 "}%s\n",
               PILOT_BIT_NAMES[i], pilot_bit_range_totals[i].ranges,
               pilot_bit_range_totals[i].bytes, pilot_bit_range_totals[i].insns,
               pilot_bit_insns[i], (i + 1 < PB_COUNT) ? "," : "");
    }
    printf("  },\n");

    printf("  \"planner_bit_range_totals\": {\n");
    for (int i = 0; i < PL_COUNT; i++) {
        printf("    \"%s\": {\"ranges\": %" PRIu64 ", \"bytes\": %" PRIu64 ", \"range_insns\": %" PRIu64 "}%s\n",
               PLANNER_BIT_NAMES[i], planner_bit_range_totals[i].ranges,
               planner_bit_range_totals[i].bytes, planner_bit_range_totals[i].insns,
               (i + 1 < PL_COUNT) ? "," : "");
    }
    printf("  },\n");

    printf("  \"direct_calls_and_branches\": {\n");
    printf("    \"direct_call_sites\": {\"pdata_start\": %" PRIu64 ", \"pdata_interior\": %" PRIu64 ", \"exec_outside_pdata\": %" PRIu64 ", \"nonexec_or_oob\": %" PRIu64 "},\n",
           dcall_sites[0], dcall_sites[1], dcall_sites[2], dcall_sites[3]);
    printf("    \"direct_call_ranges_with\": {\"pdata_start\": %" PRIu64 ", \"pdata_interior\": %" PRIu64 ", \"exec_outside_pdata\": %" PRIu64 ", \"nonexec_or_oob\": %" PRIu64 "},\n",
           dcall_ranges_with[0], dcall_ranges_with[1], dcall_ranges_with[2], dcall_ranges_with[3]);
    printf("    \"direct_call_unique_targets\": {\"pdata_start\": %zu, \"pdata_interior\": %zu, \"exec_outside_pdata\": %zu, \"nonexec_or_oob\": %zu, \"any_overflow\": %s},\n",
           cnt_u_dcall_start, cnt_u_dcall_interior, cnt_u_dcall_exec_nonpd, cnt_u_dcall_nonexec,
           (ov_u_dcall_start || ov_u_dcall_interior || ov_u_dcall_exec_nonpd || ov_u_dcall_nonexec) ? "true" : "false");
    printf("    \"direct_jmp_oor_sites\": {\"pdata_start\": %" PRIu64 ", \"pdata_interior\": %" PRIu64 ", \"exec_outside_pdata\": %" PRIu64 ", \"nonexec_or_oob\": %" PRIu64 ", \"mid_insn_in_range\": %" PRIu64 "},\n",
           jmp_oor_sites[0], jmp_oor_sites[1], jmp_oor_sites[2], jmp_oor_sites[3], jmp_mid_insn_sites);
    printf("    \"direct_jmp_oor_unique_targets\": {\"pdata_start\": %zu, \"other_in_image\": %zu, \"any_overflow\": %s},\n",
           cnt_u_jmp_oor_start, cnt_u_jmp_oor_other,
           (ov_u_jmp_oor_start || ov_u_jmp_oor_other) ? "true" : "false");
    printf("    \"direct_jcc_oor_sites\": {\"pdata_start\": %" PRIu64 ", \"pdata_interior\": %" PRIu64 ", \"exec_outside_pdata\": %" PRIu64 ", \"nonexec_or_oob\": %" PRIu64 ", \"mid_insn_in_range\": %" PRIu64 "},\n",
           jcc_oor_sites[0], jcc_oor_sites[1], jcc_oor_sites[2], jcc_oor_sites[3], jcc_mid_insn_sites);
    printf("    \"intra_range_direct_branches\": {\"jmp\": %" PRIu64 ", \"jcc\": %" PRIu64 "},\n",
           intra_jmp_sites, intra_jcc_sites);
    printf("    \"indirect_call_sites\": {\"rip_rel_iat\": %" PRIu64 ", \"rip_rel_rdata_non_iat\": %" PRIu64 ", \"rip_rel_data_or_other\": %" PRIu64 ", \"mem_non_rip_vtable_or_ptr\": %" PRIu64 ", \"reg_indirect\": %" PRIu64 "},\n",
           icall_rip_iat, icall_rip_rdata, icall_rip_data_other, icall_mem_non_rip, icall_reg);
    printf("    \"indirect_jmp_sites\": {\"rip_rel_iat_thunk\": %" PRIu64 ", \"rip_rel_other\": %" PRIu64 ", \"indexed_mem_jumptable_like\": %" PRIu64 ", \"mem_non_rip_unindexed\": %" PRIu64 ", \"reg_indirect\": %" PRIu64 "}\n",
           ijmp_rip_iat, ijmp_rip_other, ijmp_indexed_mem, ijmp_mem_non_rip, ijmp_reg);
    printf("  },\n");

    printf("  \"rip_relative\": {\n");
    printf("    \"ranges_any\": %" PRIu64 ",\n", rip_ranges_any);
    printf("    \"ranges_rdata_only\": %" PRIu64 ",\n", rip_ranges_rdata_only);
    printf("    \"ranges_has_data_or_bss\": %" PRIu64 ",\n", rip_ranges_has_rw);
    printf("    \"ranges_has_bss\": %" PRIu64 ",\n", rip_ranges_has_bss);
    printf("    \"ranges_has_iat\": %" PRIu64 ",\n", rip_ranges_has_iat);
    printf("    \"ranges_has_tls_section\": %" PRIu64 ",\n", rip_ranges_has_tls_sec);
    printf("    \"ranges_has_text_exec\": %" PRIu64 ",\n", rip_ranges_has_text);
    printf("    \"by_access_kind\": {\"lea\": %" PRIu64 ", \"load\": %" PRIu64 ", \"store\": %" PRIu64 ", \"rmw\": %" PRIu64 ", \"indirect_call_or_jmp\": %" PRIu64 "},\n",
           rip_kind_lea, rip_kind_load, rip_kind_store, rip_kind_rmw, rip_kind_ind_cf);
    printf("    \"by_section_sites\": {");
    for (int i = 0; i < RS_COUNT; i++) printf("%s\"%s\":%" PRIu64, i ? "," : "", RIP_SEC_NAMES[i], rip_sec_sites[i]);
    printf("},\n");
    printf("    \"by_section_ranges\": {");
    for (int i = 0; i < RS_COUNT; i++) printf("%s\"%s\":%" PRIu64, i ? "," : "", RIP_SEC_NAMES[i], rip_sec_ranges[i]);
    printf("},\n");
    printf("    \"unique_targets\": {\"rdata\": %zu, \"data_backed\": %zu, \"data_bss_unbacked\": %zu, \"iat_slot\": %zu, \"other_in_image\": %zu, \"any_overflow\": %s}\n",
           cnt_u_rip_rdata, cnt_u_rip_data_backed, cnt_u_rip_data_bss, cnt_u_rip_iat, cnt_u_rip_other,
           (ov_u_rip_rdata || ov_u_rip_data_backed || ov_u_rip_data_bss || ov_u_rip_iat || ov_u_rip_other) ? "true" : "false");
    printf("  },\n");

    printf("  \"memory_profile_non_rip\": {\n");
    printf("    \"insns_stack_deref\": %" PRIu64 ",\n", mem_insn_stack_deref);
    printf("    \"insns_general_ptr_deref\": %" PRIu64 ",\n", mem_insn_general_ptr_deref);
    printf("    \"insns_indexed_deref\": %" PRIu64 ",\n", mem_insn_indexed_deref);
    printf("    \"insns_lea_stack\": %" PRIu64 ",\n", mem_insn_lea_stack);
    printf("    \"insns_lea_non_stack\": %" PRIu64 ",\n", mem_insn_lea_non_stack);
    printf("    \"ranges_with_stack_deref\": %" PRIu64 ",\n", mem_ranges_stack_deref);
    printf("    \"ranges_with_general_ptr_deref\": %" PRIu64 ",\n", mem_ranges_general_ptr);
    printf("    \"ranges_with_indexed_deref\": %" PRIu64 ",\n", mem_ranges_indexed);
    printf("    \"ranges_no_explicit_non_rip_deref\": %" PRIu64 "\n", mem_ranges_no_explicit_deref);
    printf("  },\n");

    printf("  \"simd_taxonomy\": {\n");
    for (int i = 0; i < SC_COUNT; i++) {
        printf("    \"%s\": {\"insns\": %" PRIu64 ", \"ranges\": %" PRIu64 ", \"bytes\": %" PRIu64 "}%s\n",
               SIMD_CAT_NAMES[i], simd_cat_insns[i], simd_cat_ranges[i], simd_cat_bytes[i],
               (i + 1 < SC_COUNT) ? "," : "");
    }
    printf("  },\n");

    printf("  \"segments_and_prefixes\": {\n");
    printf("    \"seg_gs_0x58_tls_sites\": %" PRIu64 ",\n", seg_gs_0x58);
    printf("    \"seg_gs_0x58_tls_ranges\": %" PRIu64 ",\n", seg_ranges_gs_0x58);
    printf("    \"seg_gs_other_sites\": %" PRIu64 ",\n", seg_gs_other);
    printf("    \"seg_gs_other_ranges\": %" PRIu64 ",\n", seg_ranges_gs_other);
    printf("    \"seg_fs_sites\": %" PRIu64 ",\n", seg_fs);
    printf("    \"seg_fs_ranges\": %" PRIu64 ",\n", seg_ranges_fs);
    printf("    \"seg_other_sites\": %" PRIu64 ",\n", seg_other);
    printf("    \"lock_prefix_sites\": %" PRIu64 ",\n", pfx_lock);
    printf("    \"lock_prefix_ranges\": %" PRIu64 ",\n", pfx_ranges_lock);
    printf("    \"rep_prefix_sites\": %" PRIu64 ",\n", pfx_rep);
    printf("    \"repne_prefix_sites\": %" PRIu64 ",\n", pfx_repne);
    printf("    \"rep_or_repne_ranges\": %" PRIu64 "\n", pfx_ranges_rep);
    printf("  },\n");

    printf("  \"gpr_misc_subcategories\": {\n");
    printf("    \"ret_imm16\": %" PRIu64 ",\n", misc_ret_imm16);
    printf("    \"bmi_and_bitmanip\": %" PRIu64 ",\n", misc_bmi_bitmanip);
    printf("    \"x87_and_mmx\": %" PRIu64 ",\n", misc_x87_mmx);
    printf("    \"atomic_rmw_no_lock\": %" PRIu64 ",\n", misc_atomic_no_lock);
    printf("    \"string_ops_no_rep\": %" PRIu64 ",\n", misc_string_no_rep);
    printf("    \"other_gpr_mnemonics\": %" PRIu64 ",\n", misc_other_gpr);
    printf("    \"unsupported_operand_form_on_pilot_mnem\": %" PRIu64 "\n", misc_bad_op_form);
    printf("  },\n");

    printf("  \"size_buckets\": {\n");
    printf("    \"all_ranges\": {");
    for (int i = 0; i < NUM_SIZE_BUCKETS; i++) printf("%s\"%s\":%" PRIu64, i ? "," : "", SIZE_BUCKET_NAMES[i], sz_all[i]);
    printf("},\n");
    printf("    \"pilot_accepted\": {");
    for (int i = 0; i < NUM_SIZE_BUCKETS; i++) printf("%s\"%s\":%" PRIu64, i ? "," : "", SIZE_BUCKET_NAMES[i], sz_pilot_acc[i]);
    printf("},\n");
    printf("    \"pilot_accepted_stack_only\": {");
    for (int i = 0; i < NUM_SIZE_BUCKETS; i++) printf("%s\"%s\":%" PRIu64, i ? "," : "", SIZE_BUCKET_NAMES[i], sz_stack_acc[i]);
    printf("}\n  },\n");

    printf("  \"top_mnemonics\": {\n");
    printf("    \"accepted\": "); print_top_mnems(mn_accepted, 35); printf(",\n");
    printf("    \"simd\": "); print_top_mnems(mn_simd, 40); printf(",\n");
    printf("    \"gpr_misc\": "); print_top_mnems(mn_gpr_misc, 30); printf(",\n");
    printf("    \"system_fence_trap\": "); print_top_mnems(mn_sys, 25); printf(",\n");
    printf("    \"lock_or_rep\": "); print_top_mnems(mn_lock_rep, 20); printf(",\n");
    printf("    \"segment_override\": "); print_top_mnems(mn_seg, 15); printf(",\n");
    printf("    \"rip_relative\": "); print_top_mnems(mn_rip, 20); printf("\n");
    printf("  },\n");

    /* Emit sparse exact bitmask histograms: [mask, ranges, bytes, insns] */
    printf("  \"pilot_combos_sparse\": [");
    bool first = true;
    for (uint32_t m = 0; m < PILOT_BUCKETS; m++) {
        if (pilot_combos[m].ranges == 0) continue;
        printf("%s[%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "]",
               first ? "" : ",", m, pilot_combos[m].ranges, pilot_combos[m].bytes, pilot_combos[m].insns);
        first = false;
    }
    printf("],\n");

    printf("  \"planner_combos_sparse\": [");
    first = true;
    for (uint32_t m = 0; m < PLANNER_BUCKETS; m++) {
        if (planner_combos[m].ranges == 0) continue;
        printf("%s[%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "]",
               first ? "" : ",", m, planner_combos[m].ranges, planner_combos[m].bytes, planner_combos[m].insns);
        first = false;
    }
    printf("]\n}\n");

    free(mn_accepted); free(mn_simd); free(mn_gpr_misc); free(mn_sys);
    free(mn_lock_rep); free(mn_seg); free(mn_rip);
    free(pilot_combos);
    free(planner_combos);
    return 0;
}
