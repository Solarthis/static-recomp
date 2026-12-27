/* The same fixture built for this Mac: its own C++ runtime decides what is destroyed, in which order, and what is caught. */
#include "fixture_eh.cpp"
extern "C" int native_try(u64 (*f)(u64 *, u64, u64, u64), u64 *m, const u64 *v, u64 *result, char *type, unsigned char *bytes, u32 *size) {
#define CAUGHT(T, name) catch (T e) { __builtin_strcpy(type, name); __builtin_memcpy(bytes, &e, *size = sizeof e); return 1; }
    try { *result = f(m, v[1], v[2], v[3]); return 0; }
    CAUGHT(int, ".H") CAUGHT(u64, "._K") CAUGHT(double, ".N") CAUGHT(unsigned char, ".E") CAUGHT(Pair, ".?AUPair@@")
    /* anything else is not expected and ends the test */
}
