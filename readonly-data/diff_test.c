/* Native ARM64 differential test comparing translated table_score vs C reference. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

static const int32_t ref_weights[8] = {3, 7, -5, 11, 13, -17, 23, 29};

static int32_t table_score_ref(int32_t idx, int32_t bias) {
    if ((uint32_t)idx >= 8u) return bias;
    return (int32_t)((uint32_t)ref_weights[idx] + (uint32_t)bias);
}

extern int32_t table_score_translated(int32_t idx, int32_t bias);

int main(void) {
    const int32_t idxs[] = {INT_MIN, -100, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 100, INT_MAX};
    const int32_t biases[] = {INT_MIN, -1000, -1, 0, 1, 42, 1000, INT_MAX};
    size_t total = 0, mismatches = 0;

    for (size_t i = 0; i < sizeof(idxs) / sizeof(idxs[0]); i++) {
        for (size_t j = 0; j < sizeof(biases) / sizeof(biases[0]); j++) {
            int32_t got = table_score_translated(idxs[i], biases[j]);
            int32_t ref = table_score_ref(idxs[i], biases[j]);
            total++;
            if (got != ref) {
                fprintf(stderr, "MISMATCH idx=%d bias=%d got=%d ref=%d\n",
                        idxs[i], biases[j], got, ref);
                mismatches++;
            }
        }
    }
    printf("Differential test: %zu cases, %zu mismatches\n", total, mismatches);
    return mismatches ? 1 : 0;
}
