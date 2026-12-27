/* Negative Win64 DLL with invalid segment / gs:[...] forms (MUST be refused). */
#include <stdint.h>

#define EXPORT __declspec(dllexport)

EXPORT uint64_t bad_gs_teb_self(void) {
    uint64_t p;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(p));
    return p;
}

EXPORT uint64_t bad_gs_peb(void) {
    uint64_t p;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(p));
    return p;
}

EXPORT void bad_gs_write_tls(uint64_t v) {
    __asm__ volatile("movq %0, %%gs:0x58" :: "r"(v));
}

EXPORT uint64_t bad_gs_indexed(uint64_t idx) {
    uint64_t p;
    __asm__ volatile("movq %%gs:0x58(%1), %0" : "=r"(p) : "r"(idx));
    return p;
}

EXPORT uint32_t bad_gs_32bit(void) {
    uint32_t p;
    __asm__ volatile("movl %%gs:0x58, %0" : "=r"(p));
    return p;
}

EXPORT uint64_t bad_fs_read(void) {
    uint64_t p;
    __asm__ volatile("movq %%fs:0x0, %0" : "=r"(p));
    return p;
}

EXPORT uint64_t bad_gs_rsp(void) {
    uint64_t p;
    __asm__ volatile("movq %%gs:0x58, %%rsp" : "=r"(p));
    return p;
}
