#include <stdint.h>

/* Original small integer test functions for static x86-64 -> arm64 recompilation pilot. */

int64_t add_sub_mix(int64_t a, int64_t b, int64_t c) {
    uint64_t ua = (uint64_t)a;
    uint64_t ub = (uint64_t)b;
    uint64_t uc = (uint64_t)c;
    uint64_t t = (ua + ub * 3u) - uc;
    return (int64_t)(t + (uint64_t)(-(int64_t)(uc ^ ub)));
}

uint64_t bitwise_mix(uint64_t a, uint64_t b) {
    uint64_t x = (a & b) ^ (~a | b);
    uint64_t y = (a ^ 0xA5A5A5A55A5A5A5AULL) & (b | 0x0F0F0F0FULL);
    return x ^ (y + 0x13579BDFU);
}

uint64_t shift_mix(uint64_t x, uint32_t n) {
    uint32_t s = n & 63u;
    uint64_t l = x << s;
    uint64_t r = x >> ((64u - s) & 63u);
    int64_t ar = ((int64_t)x) >> (n & 31u);
    return l ^ r ^ (uint64_t)ar;
}

int64_t branch_clamp(int64_t x, int64_t lo, int64_t hi) {
    if (lo > hi) {
        int64_t tmp = lo;
        lo = hi;
        hi = tmp;
    }
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

uint32_t u32_ops(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t prod = a * b + c;
    if (prod < a) {
        return (prod ^ c) + 17u;
    }
    if (a == b) {
        return prod - c;
    }
    return (prod >> 3) | (a << 5);
}

uint64_t mul_hash64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

uint32_t popcount64_loop(uint64_t x) {
    uint32_t count = 0;
    while (x != 0) {
        x &= (x - 1u);
        count++;
    }
    return count;
}

uint64_t gcd_u64(uint64_t a, uint64_t b) {
    while (b != 0) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

int64_t signed_div_mod_mix(int64_t a, int64_t b) {
    if (b == 0) {
        return a ^ 0x55AA55AA55AA55AAULL;
    }
    if (a == INT64_MIN && b == -1) {
        return INT64_MIN;
    }
    int64_t q = a / b;
    int64_t r = a % b;
    return (int64_t)((uint64_t)q * 3u + (uint64_t)r);
}

uint32_t collatz_steps(uint32_t n, uint32_t max_steps) {
    uint32_t steps = 0;
    uint64_t v = (uint64_t)n;
    if (v == 0) {
        return 0;
    }
    while (v != 1u && steps < max_steps) {
        if ((v & 1u) == 0) {
            v >>= 1;
        } else {
            v = v * 3u + 1u;
        }
        steps++;
    }
    return steps;
}

__attribute__((noinline))
int64_t helper_step(int64_t x, int64_t y) {
    uint64_t ux = (uint64_t)x;
    uint64_t uy = (uint64_t)y;
    return (int64_t)((ux ^ (uy << 7)) + (uy >> 3) * 11u);
}

int64_t nested_eval(int64_t a, int64_t b, int64_t c) {
    int64_t t = helper_step(a, b);
    int64_t u = helper_step(t, c);
    return (int64_t)((uint64_t)u - (uint64_t)t);
}

int64_t signed_ext_mix(int32_t a, int16_t b, uint8_t c) {
    int64_t sa = (int64_t)a;
    int64_t sb = (int64_t)b;
    uint64_t uc = (uint64_t)c;
    return (int64_t)((uint64_t)sa + ((uint64_t)sb << 4) - (uc * 13u));
}

int64_t stack_frame_mix(int64_t a, int64_t b, int64_t c, int64_t d) {
    volatile int64_t arr[4];
    arr[0] = a ^ b;
    arr[1] = b + c;
    arr[2] = c - d;
    arr[3] = d ^ a;
    uint64_t acc = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t v = (uint64_t)arr[i];
        acc = (acc << 5) - acc + v;
    }
    return (int64_t)acc;
}
