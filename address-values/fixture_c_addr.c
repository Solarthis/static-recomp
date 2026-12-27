/* Original compiler-built C fixture demonstrating real GCC-generated non-.pdata
 * code-label values (computed-goto labels-as-values `&&lbl`), refused by frozen
 * vector-extra/ with code_address and accepted by hardened address_values.py v1.1.
 */
#include <stdint.h>

#define EXPORT __declspec(dllexport)

EXPORT int64_t c_label_diff(int x) {
    if (x == 99) return -1;
lbl_a:
    __asm__ volatile("nop; nop; nop; nop");
lbl_b:
    __asm__ volatile("" ::: "memory");
    return (int64_t)((const char *)&&lbl_b - (const char *)&&lbl_a);
}

EXPORT int c_label_cmp(const void *p, int x) {
    if (x == 99) return -1;
lbl_1:
    __asm__ volatile("nop; nop; nop; nop");
lbl_2:
    {
        const void *q = x ? &&lbl_2 : &&lbl_1;
        return (p == q) ? 1 : 0;
    }
}
