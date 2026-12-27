/* Windows x64 fixture (own code only) for automatic COFF RIP-relative .rdata resolution. */
#include <stdint.h>

const int32_t k_weights[8] = {3, 7, -5, 11, 13, -17, 23, 29};

int32_t table_score(int32_t idx, int32_t bias) {
    if ((uint32_t)idx >= 8u) {
        return bias;
    }
    return k_weights[idx] + bias;
}
