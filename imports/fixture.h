/* Shared by fixture.c and harness.c: the same functions, translated from a Win64 .exe or built for arm64. */
#include <stdint.h>
#ifdef _WIN32
#define API __declspec(dllexport) __attribute__((noinline))
#else
#define API __attribute__((noinline))
#endif
typedef struct { double pos[3], len; uint32_t id; float w; } Item;           /* 40 bytes */
API double im_math1(uint32_t f, double x);                  /* every one-argument function, called directly */
API float im_math1f(uint32_t f, float x);
API double im_math2(uint32_t f, double x, double y);
API float im_math2f(uint32_t f, float x, float y);
API double im_parts(double x, int n, uint32_t *bits);       /* frexp, ldexp, modf, modff: results through the stack */
API double im_wave(double phase, uint32_t n, float *out);
API uint32_t im_norm(Item *v, uint32_t n);
API uint64_t im_history(const uint8_t *p, uint32_t n);      /* memcpy, memmove with overlap, memset, memcmp on globals */
API uint32_t im_sort(Item *v, uint32_t n);                  /* structure copies through the stack */
API uint64_t im_text(uint8_t *p, uint32_t n, uint32_t c);   /* strlen, memchr, memmove inside the caller's buffer */
API double im_tail(double x, double y);                     /* tail calls */
API uint64_t im_state(uint32_t i);
API void im_reset(void);
API uint64_t start(void);                                   /* entry point of the .exe */
/* the imports themselves, for bad pointers */
API void *im_copy(void *d, const void *s, uint64_t n);
API void *im_move(void *d, const void *s, uint64_t n);
API void *im_fill(void *d, int v, uint64_t n);
API int im_compare(const void *a, const void *b, uint64_t n);
API const void *im_find(const void *p, int v, uint64_t n);
API uint64_t im_length(const char *s);
API double im_split(double x, int *e);
/* never translated: imports without a mapping */
API int im_unknown(int c);
API uint64_t im_unknown_mixed(uint8_t *p, uint32_t n);
