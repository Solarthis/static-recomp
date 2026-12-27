/* Standard Win64 PE TLS directory stub (empty callback list, SizeOfZeroFill = 64).
 * _tls_index is intentionally initialized to 0xFFFFFFFF (MSVC pre-loader placeholder)
 * to verify thread_local.py masks raw unallocated _tls_index reads to 0 cleanly.
 */
#include <stdint.h>

uint32_t _tls_index = 0xFFFFFFFFU;

__attribute__((section(".tls"))) char _tls_start = 0;
__attribute__((section(".tls$ZZZ"))) char _tls_end = 0;
__attribute__((section(".CRT$XLA"))) void *__xl_a = 0;
__attribute__((section(".CRT$XLZ"))) void *__xl_z = 0;

struct IMAGE_TLS_DIRECTORY64 {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;
};

const struct IMAGE_TLS_DIRECTORY64 _tls_used = {
    (uint64_t)&_tls_start,
    (uint64_t)&_tls_end,
    (uint64_t)&_tls_index,
    (uint64_t)&__xl_a,
    64U,  /* explicit SizeOfZeroFill tail */
    0x00500000U, /* 16-byte alignment */
};
