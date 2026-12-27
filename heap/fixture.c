/* Original fixture for heap.py: ordinary C with dynamic memory from the C runtime. */
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "fixture.h"
#if defined(EXTRA) && defined(__AVX2__)
#include <immintrin.h>
#endif
#define INTERNAL __attribute__((noinline)) static
typedef struct Entry { struct Entry *next; double value; uint32_t key, len; char name[]; } Entry;
static Entry **g_buckets;
static uint32_t g_nbuckets, g_entries;
static int32_t *g_array;
static uint32_t g_count, g_cap;
static struct { uint8_t *p; uint32_t n; } g_slot[64];

static uint64_t mix(uint64_t h, uint64_t v) { h = (h ^ v) * 0x9E3779B97F4A7C15ull; return h ^ h >> 29; }
INTERNAL uint64_t hash_bytes(const void *p, size_t n) {
    const uint8_t *b = p;
    uint64_t h = n;
    for (size_t i = 0; i < n; i++) h = mix(h, b[i]);
    return h;
}
/* ---- table ---- */
INTERNAL Entry *new_entry(uint32_t key, double value) {
    char text[12];
    uint32_t len = 0;
    for (uint32_t k = key; len < 11 && (k || !len); k /= 10) text[len++] = (char)('0' + k % 10);
    text[len] = 0;
    Entry *e = malloc(sizeof *e + len + 1);
    if (!e) return 0;
    e->next = 0; e->key = key; e->value = value; e->len = len;
    memcpy(e->name, text, len + 1);
    return e;
}
INTERNAL int grow_table(void) {
    uint32_t n = g_nbuckets ? g_nbuckets * 2 : 8;
    Entry **b = calloc(n, sizeof *b);
    if (!b) return 0;
    for (uint32_t i = 0; i < g_nbuckets; i++)
        for (Entry *e = g_buckets[i], *next; e; e = next) { next = e->next; e->next = b[e->key % n]; b[e->key % n] = e; }
    free(g_buckets);
    g_buckets = b; g_nbuckets = n;
    return 1;
}
INTERNAL Entry **find_entry(uint32_t key) {
    if (!g_nbuckets) return 0;
    Entry **at = &g_buckets[key % g_nbuckets];
    while (*at && (*at)->key != key) at = &(*at)->next;
    return at;
}
API uint32_t hp_put(uint32_t key, double value) {
    Entry **at = find_entry(key);
    if (at && *at) { (*at)->value += value; return 2; }
    if (g_entries >= g_nbuckets && !grow_table()) return 0;
    Entry *e = new_entry(key, value);
    if (!e) return 0;
    e->next = g_buckets[key % g_nbuckets];
    g_buckets[key % g_nbuckets] = e;
    g_entries++;
    return 1;
}
API double hp_get(uint32_t key) { Entry **at = find_entry(key); return at && *at ? sqrt(fabs((*at)->value)) + (double)strlen((*at)->name) : -1.0; }
API uint32_t hp_remove(uint32_t key) {
    Entry **at = find_entry(key), *e = at ? *at : 0;
    if (!e) return 0;
    *at = e->next;
    free(e);
    g_entries--;
    return 1;
}
API uint64_t hp_table_digest(void) {
    uint64_t h = g_entries;
    for (uint32_t i = 0; i < g_nbuckets; i++)
        for (Entry *e = g_buckets[i]; e; e = e->next) { uint64_t v; memcpy(&v, &e->value, 8); h = mix(mix(h, v), hash_bytes(e->name, e->len + 1)); }
    return h;
}
API void hp_table_clear(void) {
    for (uint32_t i = 0; i < g_nbuckets; i++)
        for (Entry *e = g_buckets[i], *next; e; e = next) { next = e->next; free(e); }
    free(g_buckets);
    g_buckets = 0; g_nbuckets = g_entries = 0;
}
/* ---- array ---- */
API uint32_t hp_push(int32_t v) {
    if (g_count == g_cap) {
        uint32_t cap = g_cap + g_cap / 2 + 3;
        int32_t *p = realloc(g_array, cap * sizeof *p);
        if (!p) return 0;
        g_array = p; g_cap = cap;
    }
    g_array[g_count++] = v;
    return g_count;
}
API uint32_t hp_filter(int32_t limit) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < g_count; i++) if (g_array[i] < limit) g_array[n++] = g_array[i] ^ 5;
    g_count = n;
    if (n && n < g_cap / 2) { int32_t *p = realloc(g_array, n * sizeof *p); if (p) { g_array = p; g_cap = n; } }
    return n;
}
API uint64_t hp_array_digest(void) {
    int64_t sum = 0; int32_t top = 0;
    for (uint32_t i = 0; i < g_count; i++) { sum += g_array[i]; top = g_array[i] > top ? g_array[i] : top; }      /* vectorized at O3 */
    return mix((uint64_t)sum, (uint32_t)top) + g_count;
}
API void hp_array_clear(void) { free(g_array); g_array = 0; g_count = g_cap = 0; }
/* ---- matrices: rows of pointers in the heap ---- */
INTERNAL double **new_matrix(uint32_t n) {
    double **m = calloc(n, sizeof *m);
    for (uint32_t i = 0; m && i < n; i++) m[i] = calloc(n, sizeof **m);
    return m;
}
INTERNAL void free_matrix(double **m, uint32_t n) { for (uint32_t i = 0; m && i < n; i++) free(m[i]); free(m); }
INTERNAL void multiply(double **r, double **a, double **b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) for (uint32_t k = 0; k < n; k++) for (uint32_t j = 0; j < n; j++) r[i][j] += a[i][k] * b[k][j];
}
API double hp_matrix(uint32_t n, double seed) {
    double **a = new_matrix(n), **b = new_matrix(n), **r = new_matrix(n), sum = 0;
    for (uint32_t i = 0; i < n; i++) for (uint32_t j = 0; j < n; j++) { a[i][j] = sin(seed + (double)(i * 3 + j)); b[j][i] = (double)(i ^ j) - seed; }
    multiply(r, a, b, n);
    for (uint32_t i = 0; i < n; i++) { double *t = r[i]; r[i] = r[n - 1 - i]; r[n - 1 - i] = t; }
    for (uint32_t i = 0; i < n; i++) sum = sum * 0.5 + r[i][i] * r[i][n - 1 - i];
    free_matrix(r, n); free_matrix(a, n); free_matrix(b, n);
    return sqrt(fabs(sum));
}
/* ---- text ---- */
INTERNAL char *append(char *s, size_t *len, const char *w, size_t n) {
    char *t = realloc(s, *len + n + 1);
    if (!t) { free(s); return 0; }
    memcpy(t + *len, w, n);
    t[*len += n] = 0;
    return t;
}
API uint64_t hp_text(const uint8_t *words, uint32_t n) {
    static const char *const k_word[4] = {"heap", "x", "translated ", "pointer-free "};
    size_t len = 0;
    char *s = 0;
    for (uint32_t i = 0; i < n; i++) {
        const char *w = words[i] & 1 ? "alpha, " : words[i] & 2 ? "be" : "gamma-delta-epsilon; ";
        s = append(s, &len, w, strlen(w));
        if (s && words[i] % 7 == 0) { memmove(s + 2, s, len - 2); s[0] = '<'; s[1] = (char)('a' + words[i] % 26); }
    }
    if (!s) return 0;
    uint64_t h = hash_bytes(s, strlen(s) + 1) + (memchr(s, '<', len) ? 1 : 0) + (k_word[0] == 0);
    char *copy = malloc(len + 1);
    if (copy) { memcpy(copy, s, len + 1); h += (uint64_t)(memcmp(copy, s, len + 1) == 0) << 8; }
    free(s);
    h = copy ? mix(h, hash_bytes(copy, len)) : 0;
    free(copy);
    return h;
}
/* ---- tree, freed recursively ---- */
typedef struct Tree { struct Tree *l, *r; uint32_t key, n; } Tree;
INTERNAL Tree *insert(Tree *t, uint32_t key) {
    if (!t) { t = malloc(sizeof *t); if (t) { t->l = t->r = 0; t->key = key; t->n = 1; } return t; }
    if (key == t->key) t->n++;
    else if (key < t->key) t->l = insert(t->l, key);
    else t->r = insert(t->r, key);
    return t;
}
INTERNAL uint64_t consume(Tree *t, uint64_t h) {
    if (!t) return h;
    h = consume(t->l, h);
    h = mix(h, (uint64_t)t->key << 8 | (t->n & 255));
    Tree *r = t->r;
    free(t);
    return consume(r, h);
}
API uint64_t hp_tree(uint32_t n, uint32_t seed) {
    Tree *t = 0;
    for (uint32_t i = 0; i < n; i++) { seed = seed * 1664525 + 1013904223; t = insert(t, seed >> 20); }
    return consume(t, n);
}
/* ---- slots ---- */
INTERNAL void pattern(uint8_t *p, uint32_t from, uint32_t to, uint64_t seed) { for (uint32_t i = from; i < to; i++) p[i] = (uint8_t)(mix(seed, i) >> 11); }
API uint64_t hp_slot(uint32_t op, uint32_t i, uint32_t n, uint64_t seed) {
    uint8_t *p = g_slot[i &= 63].p;
    uint32_t old = g_slot[i].n;
    switch (op) {
    case 0: case 1:
        free(p);
        g_slot[i].p = p = op ? calloc(n / 4 + 1, 4) : malloc(n);
        g_slot[i].n = n;
        if (p && !op) pattern(p, 0, n, seed);
        return p != 0;
    case 2:
        if (!n) n = 1;                             /* realloc(p, 0) differs between systems */
        if (!p) old = 0;
        p = realloc(p, n);
        if (!p) return 0;
        g_slot[i].p = p; g_slot[i].n = n;
        if (n > old) pattern(p, old, n, seed);
        return 1;
    case 3: free(p); g_slot[i].p = 0; g_slot[i].n = 0; return p != 0;
    case 4: if (p && old) pattern(p, n % old, old, seed); return old;
    default: {
        uint32_t j = n & 63, m = old < g_slot[j].n ? old : g_slot[j].n;
        if (!p || !g_slot[j].p) return 0;
        memmove(p + (old - m), g_slot[j].p, m);
        return m;
    } }
}
API uint64_t hp_slot_digest(uint32_t i) { i &= 63; return g_slot[i].p ? hash_bytes(g_slot[i].p, g_slot[i].n) : 0; }
API uint64_t start(void) {
    uint8_t words[24];
    uint64_t h = 7;
    for (uint32_t i = 0; i < 24; i++) words[i] = (uint8_t)(i * 37 + 11);
    for (uint32_t i = 0; i < 300; i++) { hp_put(i * i % 211, (double)i * 0.75); hp_push((int32_t)(i * 7919 % 1000) - 400); if (i % 3 == 0) hp_remove(i * 5 % 211); }
    h = mix(h, hp_table_digest()) + hp_filter(100);
    h = mix(h, hp_array_digest());
    for (uint32_t i = 0; i < 200; i++) h = mix(h, hp_slot(i % 6, i * 7, i * 13 % 700, i));
    for (uint32_t i = 0; i < 64; i++) { h = mix(h, hp_slot_digest(i)); hp_slot(3, i, 0, 0); }
    double d = hp_matrix(9, 0.3) + hp_get(4);
    uint64_t v;
    memcpy(&v, &d, 8);
    h = mix(h, v) + hp_text(words, 24) + hp_tree(100, 5);
    hp_table_clear(); hp_array_clear();
    return h;
}
API void *hp_malloc(uint64_t n) { return malloc(n); }
API void *hp_calloc(uint64_t c, uint64_t n) { return calloc(c, n); }
API void *hp_realloc(void *p, uint64_t n) { return realloc(p, n); }
API void hp_free(void *p) { free(p); }
API uint64_t hp_peek(const void *p, uint32_t size) {
    typedef struct { uint64_t v[2]; } B16; typedef struct { uint64_t v[4]; } B32;
    if (size == 1) return *(const uint8_t *)p;
    if (size == 2) return *(const uint16_t *)p;
    if (size == 4) return *(const uint32_t *)p;
    if (size == 8) return *(const uint64_t *)p;
    if (size == 16) { B16 b = *(const B16 *)p; volatile B16 k = b; return k.v[0] ^ k.v[1]; }
    B32 b = *(const B32 *)p; volatile B32 k = b; return k.v[0] ^ k.v[3];
}
API void hp_poke(void *p, uint64_t v, uint32_t size) {
    if (size == 1) *(uint8_t *)p = (uint8_t)v;
    else if (size == 2) *(uint16_t *)p = (uint16_t)v;
    else if (size == 4) *(uint32_t *)p = (uint32_t)v;
    else *(uint64_t *)p = v;
}
API void *hp_fill(void *p, int v, uint64_t n) { return memset(p, v, n); }
API void *hp_copy(void *d, const void *s, uint64_t n) { return memcpy(d, s, n); }
API uint64_t hp_length(const char *p) { return strlen(p); }
API uint64_t hp_exhaust(uint64_t size, uint64_t limit) {
    uint64_t **list = 0, **p, n = 0;
    while (n < limit && (p = malloc(size))) { p[0] = (uint64_t *)list; p[1] = (uint64_t *)(uintptr_t)(n * 3 + 1); list = p; n++; }
    for (uint64_t left = n; list; left--) {
        p = (uint64_t **)list[0];
        if ((uintptr_t)list[1] != (left - 1) * 3 + 1) return 0;
        free(list);
        list = p;
    }
    return n;
}
#ifdef EXTRA
INTERNAL uint64_t vector_part(const int32_t *p, const uint8_t *q, uint32_t n) {
#ifdef __AVX2__
    __m256i sum = _mm256_setzero_si256(), sad = _mm256_setzero_si256(), index = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
    for (uint32_t i = 0; i < n; i += 8) {          /* the last mask stops exactly at the end of the block */
        __m256i mask = _mm256_cmpgt_epi32(_mm256_set1_epi32((int)(n - i)), index);
        sum = _mm256_add_epi32(sum, _mm256_maskload_epi32(p + i, mask));
    }
    for (uint32_t i = 0; i + 32 <= n; i += 32)
        sad = _mm256_add_epi64(sad, _mm256_sad_epu8(_mm256_loadu_si256((const void *)(q + i)), _mm256_set1_epi8(77)));
    uint32_t s[8]; uint64_t d[4];
    _mm256_storeu_si256((void *)s, sum); _mm256_storeu_si256((void *)d, sad);
    return (uint64_t)(s[0] + s[1] + s[2] + s[3] + s[4] + s[5] + s[6] + s[7]) << 32 ^ (d[0] + d[1] + d[2] + d[3]);
#else
    uint32_t s = 0; uint64_t d = 0;
    for (uint32_t i = 0; i < n; i++) s += (uint32_t)p[i];
    for (uint32_t i = 0; i < n / 32 * 32; i++) d += (uint64_t)(q[i] > 77 ? q[i] - 77 : 77 - q[i]);
    return (uint64_t)s << 32 ^ d;
#endif
}
API uint64_t hp_vector(uint32_t n, uint32_t seed) {
    int32_t *p = malloc(n * sizeof *p);
    uint8_t *q = malloc(n);
    for (uint32_t i = 0; i < n; i++) { seed = seed * 1664525 + 1013904223; p[i] = (int32_t)seed; q[i] = (uint8_t)(seed >> 9); }
    uint64_t h = vector_part(p, q, n);
    free(p); free(q);
    return h;
}
API uint64_t hp_atomic(uint32_t n) {
    uint64_t *c = calloc(3, 8), h = 0;
    for (uint32_t i = 0; i < n; i++) { h += __atomic_fetch_add(c + 1, i + 3, __ATOMIC_SEQ_CST); h ^= __atomic_exchange_n(c + 2, h, __ATOMIC_SEQ_CST); }
    uint64_t want = c[1];
    h += (uint64_t)__atomic_compare_exchange_n(c + 1, &want, 5, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) + c[1] + c[0];
    free(c);
    return h;
}
API uint64_t hp_atomic_at(uint64_t *p) { return __atomic_fetch_add(p, 1, __ATOMIC_SEQ_CST); }
#endif
