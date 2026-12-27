/* Shared by the Win64 fixtures and their native arm64 reference. In the reference all state is per host thread, so each
 * thread is one isolated "process", like one guest instance. */
#include <stdint.h>
typedef uint64_t u64;
#ifdef REFERENCE
#define API(name) u64 ref_##name
#define TLS _Thread_local
#define GLOBAL static _Thread_local
#else
#define API(name) __declspec(dllexport) u64 name
#define TLS __declspec(thread)
#define GLOBAL static
#endif
#define KEEP __attribute__((noinline))
#define IMAGE_BASE 0x180000000ull
