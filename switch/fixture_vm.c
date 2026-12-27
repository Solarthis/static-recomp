/* Original fixture for adapter.py, plain C: a small virtual machine whose registers, counters and log are writable globals.
 *   vm_run -> switch over opcodes (jump table) -> bit operations, note() -> digest(), .data, .bss, .rdata, caller buffers
 *   vm_tick -> switch over a mode kept in a global    vm_event -> switch over signed event numbers */
#include <stdint.h>
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((noinline))
#endif
#define INTERNAL __attribute__((noinline)) static
#define LOG_SIZE (8u << 20)

static const uint64_t k_mix[8] = {0x9E3779B97F4A7C15u, 0xBF58476D1CE4E5B9u, 0x94D049BB133111EBu, 0xD6E8FEB86659FD93u,
                                  0xA0761D6478BD642Fu, 0xE7037ED1A0B428DBu, 0x8EBC6AF09C88C6E3u, 0x589965CC75374CC3u};
static uint64_t g_reg[4] = {1, 0x8000000000000001u, 0xF0F0F0F0F0F0F0F0u, 42};      /* .data */
static uint32_t g_steps = 7, g_mode = 2, g_bad, g_events[4];
static uint8_t g_log[LOG_SIZE];                                                    /* .bss, 8 MiB */

static inline uint64_t ror64(uint64_t x, unsigned n) { return x >> (n & 63) | x << (-n & 63); }
INTERNAL uint64_t digest(uint64_t a, uint64_t b) {
    unsigned __int128 p = (unsigned __int128)(a ^ k_mix[b & 7]) * (b | 1);          /* mulx */
    return (uint64_t)(p >> 64) ^ (uint64_t)p;
}
INTERNAL void note(uint64_t where, uint64_t v) {
    uint64_t at = where % (LOG_SIZE - 8);
    __builtin_memcpy(g_log + at, &v, 8);                                           /* unaligned, may cross pages */
    g_steps++;
}
API uint32_t vm_run(const uint8_t *code, uint32_t n, uint64_t *out) {
    uint32_t pc = 0, fuel = 300;
    while (pc + 2 <= n && fuel--) {
        uint32_t op = code[pc], arg = code[pc + 1];
        uint64_t *d = &g_reg[arg & 3], s = g_reg[arg >> 2 & 3];
        unsigned k = arg >> 4;
        pc += 2;
        switch (op) {
        case 0: *d = ror64(s, 37); break;                                          /* rorx */
        case 1: *d = s << (g_reg[3] & 63); break;                                  /* shlx */
        case 2: *d = s >> (g_reg[2] & 63); break;                                  /* shrx */
        case 3: *d &= ~s; break;                                                   /* andn */
        case 4: *d = s & (s - 1); break;                                           /* blsr */
        case 5: *d += s ? (uint64_t)__builtin_ctzll(s) : 64; break;                /* tzcnt */
        case 6: *d += (uint64_t)__builtin_popcountll(s); break;                    /* popcnt */
        case 7: *d = __builtin_bswap64(s); break;                                  /* bswap */
        case 8: *d = digest(*d, s); break;
        case 9: note(s ^ k_mix[k & 7], *d); break;
        case 10: *d |= 1ull << (s & 63); break;                                    /* bts */
        case 11: *d &= ~(1ull << (s & 63)); break;                                 /* btr */
        case 12: if (*d >> (s & 63) & 1) pc += k & 2; break;                       /* bt + branch */
        case 13: *d = s & ((1ull << (g_reg[1] & 63)) - 1); break;                  /* bzhi */
        case 14: *d = s + k_mix[k & 7]; break;
        case 17: out[0] = digest(s, k); return pc;
        default: g_bad++; *d ^= op;
        }
    }
    for (int i = 0; i < 4; i++) out[i] = __builtin_bswap64(g_reg[i]);              /* movbe or bswap to the caller */
    return pc;
}
API uint32_t vm_tick(uint32_t x) {
    switch (g_mode) {
    case 0: g_mode = x & 7; break;              case 1: g_mode = (uint32_t)__builtin_popcount(x) & 7; break;
    case 2: g_reg[0] ^= x; g_mode = 5; break;   case 3: note(x, g_reg[0]); g_mode = 6; break;
    case 4: g_events[x & 3]++; g_mode = 1; break;
    case 5: g_mode = x ? (uint32_t)__builtin_ctz(x) : 9; break;                    /* can leave the table's range */
    case 6: g_reg[1] = digest(g_reg[1], x); g_mode = 0; break;
    default: g_bad += g_mode; g_mode = 3;
    }
    return g_mode;
}
API uint64_t vm_event(int32_t kind, uint64_t v) {
    switch (kind) {
    case -3: g_reg[0] = v; break;               case -2: g_reg[1] = ror64(v, 13); break;
    case -1: g_events[v & 3] += 5; break;       case 0: g_steps = 0; break;
    case 1: g_reg[2] = digest(v, g_steps); break; case 2: note(v, ~v); break;
    case 3: g_bad = (uint32_t)__builtin_popcountll(v); break;
    case 4: g_mode = (uint32_t)v; break;
    default: return ~v;
    }
    return g_reg[0] ^ g_reg[1] ^ g_reg[2] ^ g_steps;
}
API uint64_t vm_state(uint32_t i) { return i < 4 ? g_reg[i] : i < 8 ? g_events[i & 3] : i == 8 ? g_steps : i == 9 ? g_mode : g_bad; }
/* unchecked on purpose, for the runtime bounds tests */
API uint64_t vm_peek(uint64_t at) { uint64_t v; __builtin_memcpy(&v, g_log + at, 8); return v; }
API void vm_poke(uint64_t at, uint64_t v) { __builtin_memcpy(g_log + at, &v, 8); }
API void vm_poke_const(uint64_t i, uint64_t v) { ((volatile uint64_t *)(uintptr_t)k_mix)[i] = v; }
