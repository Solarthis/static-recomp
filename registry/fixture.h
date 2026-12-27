/* Shared by fixture.cpp and harness.c. The same prototypes serve the arm64 reference and the translated program. */
#include <stdint.h>
#ifdef _WIN32
#define API extern "C" __declspec(dllexport) __attribute__((noinline))
#elif defined(__cplusplus)
#define API extern "C" __attribute__((noinline))
#else
#define API
#endif
typedef double (*Unary)(double);
typedef uint32_t (*Handler)(void *self, uint32_t event, double amount);
typedef struct { uint32_t key, tag; double weight; } Row;
typedef int32_t (*Compare)(const Row *, const Row *);
/* callbacks the host can pass by guest address */
API uint32_t cb_count(void *self, uint32_t event, double amount);
API uint32_t cb_nested(void *self, uint32_t event, double amount);    /* publishes another event from inside a callback */
API int32_t cmp_weight(const Row *, const Row *);
API double un_half(double);

/* events: subscriber objects on the heap, each with its own callback */
API uint32_t rg_subscribe(uint32_t kind, double gain);                 /* the callback is an internal function chosen by kind */
API uint32_t rg_subscribe_with(Handler f, double gain);                /* or given by the caller */
API uint32_t rg_unsubscribe(uint32_t id);
API uint32_t rg_publish(uint32_t event, double amount);
API double rg_subscriber(uint32_t id);
/* sorting with a chosen comparison */
API uint32_t rg_sort(Row *v, uint32_t n, uint32_t order);
API uint32_t rg_sort_with(Row *v, uint32_t n, Compare c);
/* a scene of polymorphic objects made with new and removed with delete */
API uint32_t rg_spawn(uint32_t kind, double size);
API uint32_t rg_remove(uint32_t i);
API double rg_update(double dt);
API double rg_measure(uint32_t i, uint32_t what);
/* pointers in writable data, tail calls, library functions as callbacks, many arguments */
API uint32_t rg_select(uint32_t slot, uint32_t f);
API double rg_apply(uint32_t slot, double x);                          /* tail call through a writable table */
API double rg_filter(double x);                                        /* a writable pointer with a start value */
API double rg_library(uint32_t f, double x, uint32_t n);
API double rg_seven(uint32_t f, const double *v);
API double rg_kernel(uint32_t f, const float *v, uint32_t n);
API uint32_t rg_live(void);
API void rg_clear(void);
API uint64_t start(void);
/* calls what it is given */
API double rg_call(Unary f, double x);
API double rg_tail(Unary f, double x);
