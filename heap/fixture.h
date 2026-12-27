/* Shared by fixture.c and harness.c: the same functions, translated from a Win64 .exe or built for arm64. */
#include <stdint.h>
#ifdef _WIN32
#define API __declspec(dllexport) __attribute__((noinline))
#else
#define API __attribute__((noinline))
#endif
/* a hash table of separately allocated nodes that grows */
API uint32_t hp_put(uint32_t key, double value);
API double hp_get(uint32_t key);
API uint32_t hp_remove(uint32_t key);
API uint64_t hp_table_digest(void);
API void hp_table_clear(void);
/* arrays that grow and shrink with realloc */
API uint32_t hp_push(int32_t v);
API uint32_t hp_filter(int32_t limit);
API uint64_t hp_array_digest(void);
API void hp_array_clear(void);
/* everything allocated and freed inside one call, by several functions */
API double hp_matrix(uint32_t n, double seed);
API uint64_t hp_text(const uint8_t *words, uint32_t n);
API uint64_t hp_tree(uint32_t n, uint32_t seed);
/* 64 blocks owned by globals: operation 0 malloc, 1 calloc, 2 realloc, 3 free, 4 write, 5 copy from another slot */
API uint64_t hp_slot(uint32_t op, uint32_t i, uint32_t n, uint64_t seed);
API uint64_t hp_slot_digest(uint32_t i);
API uint64_t start(void);                                   /* entry point of the .exe */
/* the functions themselves and single accesses */
API void *hp_malloc(uint64_t n);
API void *hp_calloc(uint64_t c, uint64_t n);
API void *hp_realloc(void *p, uint64_t n);
API void hp_free(void *p);
API uint64_t hp_peek(const void *p, uint32_t size);         /* 1, 2, 4, 8 bytes; 16 and 32 use vector registers where available */
API void hp_poke(void *p, uint64_t v, uint32_t size);
API void *hp_fill(void *p, int v, uint64_t n);
API void *hp_copy(void *d, const void *s, uint64_t n);
API uint64_t hp_length(const char *p);
API uint64_t hp_exhaust(uint64_t size, uint64_t limit);     /* a chain of blocks until malloc fails; count, then all freed */
#ifdef EXTRA
API uint64_t hp_vector(uint32_t n, uint32_t seed);          /* masked and other AVX2 accesses to heap memory */
API uint64_t hp_atomic(uint32_t n);                         /* interlocked operations on heap memory */
API uint64_t hp_atomic_at(uint64_t *p);
#endif
