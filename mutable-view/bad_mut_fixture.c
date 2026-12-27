/* Negative Win64 DLL fixtures that mutable_view.py MUST reject. */
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#define IMPORT __declspec(dllimport)
#else
#define EXPORT
#define IMPORT
#endif

/* 1. Loader-relocated pointer inside .data (triggers DIR_BASERELOC) */
uint64_t g_target = 0x1234ULL;
uint64_t *g_reloc_ptr = &g_target;

EXPORT uint64_t bad_reloc_ptr_read(void) {
    return (uint64_t)(uintptr_t)g_reloc_ptr;
}

/* 2. External imported function call */
IMPORT uint64_t external_imported_fn(uint64_t x);

EXPORT uint64_t bad_import_call(uint64_t x) {
    return external_imported_fn(x) + 1ULL;
}

/* 3. Indirect function pointer call */
EXPORT uint64_t bad_indirect_call(uint64_t (*fn)(uint64_t), uint64_t x) {
    return fn(x);
}

/* 4. Direct RIP-relative write into const .rdata */
const uint32_t k_const_val = 7U;
EXPORT void bad_const_write(void) {
    __asm__ volatile("movl $99, k_const_val(%%rip)" ::: "memory");
}

/* 5. Unsupported floating-point / SSE instruction */
EXPORT float bad_float_op(float a, float b) {
    return a * b + 1.0f;
}
