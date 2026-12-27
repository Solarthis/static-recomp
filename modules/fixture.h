/* Shared by fixture.c and harness.c: the same functions, translated one object per function or built for arm64. */
#include <stdint.h>
#ifdef _WIN32
#define API __declspec(dllexport) __attribute__((noinline))
#else
#define API __attribute__((noinline))
#endif
typedef struct { uint32_t key, left, right; float weight; } Node;            /* a tree in the caller's buffer, links are indexes */
API uint64_t md_mix(uint64_t x);
API uint32_t md_even(uint32_t n);
API uint32_t md_odd(uint32_t n);
API double md_tree(Node *t, uint32_t root, uint32_t *order);
API float md_curve(float x, double y, uint32_t n);
API uint64_t md_table(uint32_t i, uint64_t x);
API uint64_t md_tail(uint64_t x, uint32_t k);
API uint64_t md_eight(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h);
API uint64_t md_nine(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i);
API double md_state(uint32_t i);
API void md_reset(void);
API uint64_t start(void);            /* entry point of the .exe: uses everything above, returns a digest */
API uint64_t md_query(uint32_t mode, uint64_t x);      /* also calls a function that is not translatable (cpuid) */
