/* Shared by the fixtures: Win64 code when compiled for x86-64, the native reference when compiled for ARM64. */
#pragma once
typedef unsigned long long u64;
typedef unsigned int u32;
#define NI __attribute__((noinline))
#ifdef __cplusplus
#define C_API extern "C"
#else
#define C_API
#endif
#ifdef __aarch64__
C_API __attribute__((noreturn)) void guest_trap(const char *);
#define EX C_API
#define TRAP() guest_trap("ud2")
#define BREAK() guest_trap("int3")
#else
#define EX C_API __declspec(dllexport)
#define TRAP() __builtin_trap()
#ifdef _MSC_VER
#define BREAK() __debugbreak()
#else
#define BREAK() __asm__ __volatile__("int3")            /* __debugbreak() of MinGW's headers */
#endif
#endif
