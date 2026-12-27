/* Shared by fixture.cpp and harness.c. The same prototypes serve the arm64 reference and the translated program. */
#include <stdint.h>
#ifdef _WIN32
#define API extern "C" __declspec(dllexport)
#elif defined(__cplusplus)
#define API extern "C" __attribute__((noinline))
#else
#define API
#endif
typedef double (*Callback)(double, double);
typedef int32_t (*Compare)(const uint32_t *, const uint32_t *);
typedef struct { Callback fn; double weight; uint32_t uses, tag; } Listener;     /* a callback in a caller-owned object field */

/* callbacks a user can choose */
API double cb_add(double, double);
API double cb_mul(double, double);
API double cb_blend(double, double);      /* uses and changes a global */
API double cb_nested(double, double);     /* calls the registered callback of slot 0 */
API double cb_other(double, double);      /* never in the allowed set */
API int32_t cmp_up(const uint32_t *, const uint32_t *);
API int32_t cmp_down(const uint32_t *, const uint32_t *);
API int32_t cmp_low_byte(const uint32_t *, const uint32_t *);

/* not provable: need rules */
API double dp_apply(Callback f, double a, double b);
API uint32_t dp_register(uint32_t slot, Callback f);
API double dp_fire(uint32_t slot, double x);
API double dp_notify(Listener *l, uint32_t n, double x);
API void dp_sort(uint32_t *v, uint32_t n, Compare c);
API uint32_t dp_spawn(uint32_t kind, double size);
API double dp_step(double dt);
API double dp_object(uint32_t i, uint32_t what);
API double dp_mixed(uint32_t i, Callback f, double x);

/* provable from the file */
API double st_checked(Callback f, double a, double b);
API double st_fold(uint32_t kind, const double *v, uint32_t n);
API double st_methods(uint32_t kind, double a);
API void st_reset(void);
API double st_state(uint32_t i);
API uint32_t start(void);                 /* the program's entry point: runs everything and returns a digest */
