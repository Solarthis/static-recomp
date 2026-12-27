#include <stdint.h>
#ifdef _WIN32
#define API extern "C" __declspec(dllexport)
#else
#define API extern "C"
#endif
inline void *operator new(decltype(sizeof 0), void *p) noexcept { return p; }
