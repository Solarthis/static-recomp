// Original fixture for leaf_entries.py: small functions that compilers leave out of .pdata, reached only through pointers.
#include <stdint.h>
#ifdef _WIN32
#define API extern "C" __declspec(dllexport)
#else
#define API extern "C"
#endif
#define NOINLINE __attribute__((noinline))
#define HIDE(p) asm volatile("" : "+r"(p) : : "memory")       // the compiler no longer knows what p points to
inline void *operator new(decltype(sizeof 0), void *p) noexcept { return p; }
typedef uint64_t (*Op)(uint64_t, uint64_t);
struct Job { uint64_t seed; Op first, second; };

// leaves.cpp: leaf functions
uint64_t leaf_add(uint64_t, uint64_t), leaf_mix(uint64_t, uint64_t), leaf_max(uint64_t, uint64_t), leaf_sum(uint64_t, uint64_t);
uint64_t leaf_thunk(uint64_t, uint64_t);                      // ends in a jump to heavy()
Op leaf_choose(uint64_t);                                     // a leaf that returns the address of another leaf
void leaf_tick(Job *);
double leaf_scale(double, double);
// fixture.cpp
uint64_t heavy(uint64_t, uint64_t);                           // not a leaf

struct Counter {
    uint64_t x;
    explicit Counter(uint64_t v) : x(v) {}
    virtual uint64_t get() const;                             // return x + 1
    virtual void bump(uint64_t);
    virtual uint64_t both(uint64_t) const;
};
struct Twice : Counter {
    uint64_t y;
    Twice(uint64_t v, uint64_t w) : Counter(v), y(w) {}
    uint64_t get() const override;
    void bump(uint64_t) override;
    uint64_t both(uint64_t) const override;                   // ends in a jump to heavy()
};
