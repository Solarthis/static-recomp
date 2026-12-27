/* Shared by fixture.cpp and host.m. The same prototypes serve the arm64 reference and the translated program. */
#include <stdint.h>
#ifdef _WIN32
#define API extern "C" __declspec(dllexport) __attribute__((noinline))
#elif defined(__cplusplus)
#define API extern "C" __attribute__((noinline))
#else
#define API
#endif
enum { VIEW = 256, FIELD = 16, MAX_QUADS = 160, MAX_VERTICES = MAX_QUADS * 4, MAX_INDICES = MAX_QUADS * 6 };
enum { FR_OK = 1, FR_BAD_HANDLE = -1, FR_BAD_VALUE = -2, FR_BAD_ORDER = -3, FR_BAD_RANGE = -4 };
enum { READ_HEADER, READ_VERTICES, READ_INDICES, READ_FIELD };
typedef struct { float move_x, move_y; uint32_t buttons, wheel; } Input;                 /* buttons: 1 fire, 2 boost, 4 next colour curve */
typedef struct { float x, y, z, w, u, v, r, g, b, a; } Vertex;                            /* x, y: multiples of 1/16 pixel in clip space */
typedef struct { uint32_t frame, vertices, solid_indices, glow_indices; float tint[4]; uint32_t entities, hits, spawned, curve; } Header;
API uint64_t fr_create(uint32_t seed, uint32_t movers);        /* 0 if a value is out of range */
API int32_t fr_update(uint64_t engine, const Input *in, float dt);
API int32_t fr_draw(uint64_t engine);                          /* once after each update */
API int32_t fr_read(uint64_t engine, uint32_t what, uint32_t offset, void *to, uint32_t size);
API uint64_t fr_state(uint64_t engine);                        /* hash of all simulation state */
API int32_t fr_destroy(uint64_t engine);
API int32_t fr_break(uint64_t engine, uint32_t kind, uint64_t value);   /* damages the engine on purpose, for the regression tests */
API uint64_t start(void);
