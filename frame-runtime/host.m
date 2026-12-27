/* Headless frame loop: the translated program updates and draws, Metal renders offscreen, and every step is compared
 * with the same source built for arm64 and with a CPU rasterizer. No window, no AppKit. */
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <math.h>
#include <sys/sysctl.h>
#include <time.h>
#include "fixture.h"
#include TRANSLATED_H
_Static_assert(sizeof(Vertex) == 40 && sizeof(Header) == 48 && sizeof(Input) == 16, "layout");
enum { SLOTS = 3, PIXELS = VIEW * VIEW, FIELD_BYTES = FIELD * FIELD * 4, TOLERANCE = 1 };
typedef struct { Header h; Vertex v[MAX_VERTICES]; uint16_t i[MAX_INDICES]; uint8_t field[FIELD_BYTES]; } Frame;

static unsigned long total, failed;
#define expect(ok, ...) do { total++; if (!(ok) && failed++ < 10) { printf("  FAIL line %d: ", __LINE__); printf(__VA_ARGS__); puts(""); } } while (0)
static uint64_t now(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static Input input(uint32_t n) {                              /* synthetic, a function of the frame number only */
    uint64_t z = (n / 6 + 1) * 0x9E3779B97F4A7C15ull; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z ^= z >> 27;
    Input in = {(float)(int32_t)(z % 5) * 0.5f - 1.0f, (float)(int32_t)(z / 5 % 5) * 0.5f - 1.0f, (n % 8 == 3) | (z >> 20 & 2) | (n % 50 == 20 ? 4 : 0), n / 16};
    return in;
}
/* ---- the translated program. Pointers it gets are guest addresses of a buffer that is copied in and out. */
static X64MutInstance inst;
static _Alignas(16) uint8_t box[INTEGRATED_BUFFER_SIZE];
typedef void Entry(X64MutInstance *, IntegratedCall *);
static IntegratedCall call(X64MutInstance *m, Entry *f, uint64_t a, uint64_t b, uint64_t c, uint32_t bytes) {
    IntegratedCall k = {0};
    k.arg[0] = a; k.arg[1] = b; k.arg[2] = c; k.buffer = box; k.buffer_size = bytes;
    f(m, &k);
    return k;
}
static int32_t t_update(X64MutInstance *m, uint64_t e, const Input *in, float dt) {
    IntegratedCall k = {0};
    if (in) memcpy(box, in, sizeof *in);
    k.arg[0] = e; k.arg[1] = in ? INTEGRATED_BUFFER : 0; k.ymm[2][0] = dt; k.buffer = box; k.buffer_size = sizeof *in;
    tr_fr_update(m, &k);
    return (int32_t)k.rax;
}
static int32_t t_draw(X64MutInstance *m, uint64_t e) { return (int32_t)call(m, tr_fr_draw, e, 0, 0, 0).rax; }
static int32_t t_read(X64MutInstance *m, uint64_t e, uint32_t what, uint32_t offset, void *to, uint32_t size) {
    int32_t r = FR_OK;
    for (uint32_t at = 0; r == FR_OK && (at < size || !at); at += sizeof box) {
        uint32_t n = size - at < sizeof box ? size - at : (uint32_t)sizeof box;
        IntegratedCall k = {0};
        k.arg[0] = e; k.arg[1] = what; k.arg[2] = offset + at; k.arg[3] = INTEGRATED_BUFFER; k.arg[4] = n; k.buffer = box; k.buffer_size = n;
        tr_fr_read(m, &k);
        r = (int32_t)k.rax;
        if (r == FR_OK) memcpy((uint8_t *)to + at, box, n);
    }
    return r;
}
static int32_t n_read(X64MutInstance *m, uint64_t e, uint32_t what, uint32_t offset, void *to, uint32_t size) { (void)m; return fr_read(e, what, offset, to, size); }
typedef int32_t Read(X64MutInstance *, uint64_t, uint32_t, uint32_t, void *, uint32_t);
/* Nothing is taken over before the header is known to fit the fixed buffers. */
static const char *check_header(const Header *h, uint32_t frame) {
    if (h->frame != frame) return "stale frame";
    if (h->vertices < 4 || h->vertices > MAX_VERTICES || h->vertices % 4) return "vertex count";
    if (h->solid_indices > MAX_INDICES || h->glow_indices > MAX_INDICES || (uint64_t)h->solid_indices + h->glow_indices + 6 != h->vertices / 4 * 6ull) return "index count";
    for (int k = 0; k < 4; k++) if (!(h->tint[k] >= 0 && h->tint[k] <= 1)) return "tint";
    return 0;
}
static const char *check_data(const Frame *f) {
    for (uint32_t k = 0; k < f->h.vertices; k++) {
        const Vertex *v = &f->v[k];
        const float *c = &v->r;
        if (!(fabsf(v->x) <= 2 && fabsf(v->y) <= 2 && v->z > 0 && v->z < 1 && v->w == 1 && fabsf(v->u) <= 1 && fabsf(v->v) <= 1)) return "vertex position";
        if (v->x * 2048 != rintf(v->x * 2048) || v->y * 2048 != rintf(v->y * 2048)) return "vertex off the 1/16 pixel grid";
        for (int n = 0; n < 4; n++) if (!(c[n] >= 0 && c[n] <= 1)) return "vertex colour";
    }
    for (uint32_t k = 0; k < f->h.vertices / 4 * 6; k++) if (f->i[k] >= f->h.vertices) return "index";
    return 0;
}
static const char *load(Read *rd, uint64_t e, Frame *f, uint32_t frame) {
    const char *bad;
    if (rd(&inst, e, READ_HEADER, 0, &f->h, sizeof f->h) != FR_OK) return "header not available";
    if ((bad = check_header(&f->h, frame))) return bad;
    if (rd(&inst, e, READ_VERTICES, 0, f->v, f->h.vertices * (uint32_t)sizeof(Vertex)) != FR_OK || rd(&inst, e, READ_INDICES, 0, f->i, f->h.vertices * 3) != FR_OK
        || rd(&inst, e, READ_FIELD, 0, f->field, FIELD_BYTES) != FR_OK) return "draw data not available";
    return check_data(f);
}
/* ---- expected pixels, from the arm64 build's draw data: whole numbers for coverage (1/16 pixel), doubles for colour */
static uint8_t to8(double c) { return c <= 0 ? 0 : c >= 1 ? 255 : (uint8_t)(c * 255 + 0.5); }
static int64_t edge(const int64_t *a, const int64_t *b, int64_t x, int64_t y) { return (b[0] - a[0]) * (y - a[1]) - (b[1] - a[1]) * (x - a[0]); }
static int owns(const int64_t *a, const int64_t *b) { return b[1] < a[1] || (b[1] == a[1] && b[0] > a[0]); }   /* left or top edge */
static void rasterize(const Frame *f, uint8_t *out) {
    static float depth[PIXELS];
    for (int k = 0; k < PIXELS; k++) { depth[k] = 1; memcpy(out + 4 * k, "\0\0\0\xff", 4); }
    for (uint32_t t = 0; t < f->h.vertices / 4 * 6; t += 3) {
        const Vertex *v[3]; int64_t p[3][2], lo[2] = {VIEW, VIEW}, hi[2] = {0, 0};
        int pass = t < 6 ? 0 : t < 6 + f->h.solid_indices ? 1 : 2;
        for (int k = 0; k < 3; k++) v[k] = &f->v[f->i[t + k]];
        for (int k = 0; k < 3; k++) { p[k][0] = llrint((v[k]->x + 1.0) * 2048); p[k][1] = llrint((1.0 - v[k]->y) * 2048); }
        int64_t area = edge(p[0], p[1], p[2][0], p[2][1]);
        if (!area) continue;
        if (area < 0) { const Vertex *s = v[1]; v[1] = v[2]; v[2] = s; for (int d = 0; d < 2; d++) { int64_t c = p[1][d]; p[1][d] = p[2][d]; p[2][d] = c; } area = -area; }
        for (int k = 0; k < 3; k++) for (int d = 0; d < 2; d++) { int64_t c = p[k][d] >> 4; if (c < lo[d]) lo[d] = c; if (c + 1 > hi[d]) hi[d] = c + 1; }
        for (int d = 0; d < 2; d++) { if (lo[d] < 0) lo[d] = 0; if (hi[d] > VIEW) hi[d] = VIEW; }
        for (int64_t y = lo[1]; y < hi[1]; y++) for (int64_t x = lo[0]; x < hi[0]; x++) {
            int64_t e[3]; int in = 1;
            for (int k = 0; k < 3; k++) { const int64_t *a = p[(k + 1) % 3], *b = p[(k + 2) % 3]; e[k] = edge(a, b, 16 * x + 8, 16 * y + 8); in &= e[k] > 0 || (e[k] == 0 && owns(a, b)); }
            float *z = &depth[y * VIEW + x];
            if (!in || !(v[0]->z < *z)) continue;
            double c[6] = {0};                                 /* u v r g b a */
            for (int k = 0; k < 3; k++) for (int n = 0; n < 6; n++) c[n] += (double)e[k] / (double)area * (&v[k]->u)[n];
            uint8_t *o = out + 4 * (y * VIEW + x);
            double d = c[0] * c[0] + c[1] * c[1], a = c[5] * fmin(1, fmax(0, 1 - 0.5 * d));
            for (int n = 0; n < 3; n++) {
                double s = c[2 + n] * f->h.tint[n];
                if (pass == 0) s *= f->field[4 * ((y >> 4) * FIELD + (x >> 4)) + n] / 255.0;
                else if (pass == 1) s *= 1 - 0.375 * d;
                o[n] = to8(pass == 2 ? s * a + o[n] / 255.0 * (1 - a) : s);
            }
            o[3] = to8(pass == 2 ? a + o[3] / 255.0 * (1 - a) : 1);
            if (pass < 2) *z = v[0]->z;
        }
    }
}
typedef struct { uint32_t differ, over; int worst; } Diff;
static Diff compare(const uint8_t *a, const uint8_t *b) {
    Diff d = {0, 0, 0};
    for (int k = 0; k < PIXELS; k++) {
        int m = 0;
        for (int n = 0; n < 4; n++) { int e = abs(a[4 * k + n] - b[4 * k + n]); if (e > m) m = e; }
        d.differ += m > 0; d.over += m > TOLERANCE; if (m > d.worst) d.worst = m;
    }
    return d;
}
static uint64_t hash(const void *p, size_t n) { const uint8_t *b = p; uint64_t h = 0xCBF29CE484222325ull; while (n--) h = (h ^ *b++) * 0x100000001B3ull; return h; }
/* ---- Metal: everything is made once and used again by every frame */
typedef struct { __unsafe_unretained id<MTLBuffer> vertices, indices, tint; __unsafe_unretained id<MTLTexture> field, color; } Slot;
static Slot slot[SLOTS];
static NSMutableArray *keep;
static id<MTLCommandQueue> queue;
static id<MTLTexture> depth_texture;
static id<MTLRenderPipelineState> state[3];
static id<MTLDepthStencilState> depth_state[2];
static NSUInteger vertex_slot, tint_slot, field_slot;
static unsigned long made;
static id own(id o) { if (!o) { printf("Metal could not create an object\n"); exit(4); } [keep addObject:o]; made++; return o; }
static id<MTLFunction> shader(id<MTLDevice> dev, NSDictionary *all, NSString *dir, NSString *name) {
    NSError *err = nil;
    NSString *text = [NSString stringWithContentsOfFile:[dir stringByAppendingPathComponent:all[name][@"msl_path"]] encoding:NSUTF8StringEncoding error:&err];
    MTLCompileOptions *o = [MTLCompileOptions new];
    o.mathMode = MTLMathModeSafe;
    id<MTLLibrary> lib = text ? [dev newLibraryWithSource:text options:o error:&err] : nil;
    if (!lib) { printf("shader %s: %s\n", name.UTF8String, err.localizedDescription.UTF8String); exit(4); }
    return own([lib newFunctionWithName:name]);
}
static NSUInteger binding(NSDictionary *s, NSString *kind) { NSArray *a = s[kind]; if (a.count != 1) { printf("unexpected shader bindings\n"); exit(4); } return [a[0][@"slot"] unsignedIntegerValue]; }
static void setup(NSString *manifest) {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    keep = [NSMutableArray new];
    if (!dev) { printf("no Metal device\n"); exit(4); }
    NSDictionary *all = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:manifest] options:0 error:nil][@"shaders"];
    NSString *dir = manifest.stringByDeletingLastPathComponent;
    vertex_slot = [all[@"vs_main"][@"vertex_buffer_slot"] unsignedIntegerValue];
    tint_slot = binding(all[@"vs_main"], @"buffers"); field_slot = binding(all[@"ps_back"], @"textures");
    MTLRenderPipelineDescriptor *p = [MTLRenderPipelineDescriptor new];
    p.vertexFunction = shader(dev, all, dir, @"vs_main");
    MTLVertexFormat format[3] = {MTLVertexFormatFloat4, MTLVertexFormatFloat2, MTLVertexFormatFloat4};
    for (int k = 0; k < 3; k++) { p.vertexDescriptor.attributes[k].format = format[k]; p.vertexDescriptor.attributes[k].offset = (NSUInteger[]){0, 16, 24}[k]; p.vertexDescriptor.attributes[k].bufferIndex = vertex_slot; }
    p.vertexDescriptor.layouts[vertex_slot].stride = sizeof(Vertex);
    p.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA8Unorm;
    p.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    NSArray *names = @[@"ps_back", @"ps_solid", @"ps_glow"];
    for (int k = 0; k < 3; k++) {
        NSError *err = nil;
        p.fragmentFunction = shader(dev, all, dir, names[k]);
        p.colorAttachments[0].blendingEnabled = k == 2;
        p.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorSourceAlpha; p.colorAttachments[0].destinationRGBBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
        p.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorOne; p.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
        state[k] = own([dev newRenderPipelineStateWithDescriptor:p error:&err]);
    }
    for (int k = 0; k < 2; k++) { MTLDepthStencilDescriptor *d = [MTLDepthStencilDescriptor new]; d.depthCompareFunction = MTLCompareFunctionLess; d.depthWriteEnabled = k == 0; depth_state[k] = own([dev newDepthStencilStateWithDescriptor:d]); }
    queue = own([dev newCommandQueue]);
    for (int k = 0; k < SLOTS; k++) {
        slot[k].vertices = own([dev newBufferWithLength:sizeof(Vertex) * MAX_VERTICES options:MTLResourceStorageModeShared]);
        slot[k].indices = own([dev newBufferWithLength:2 * MAX_INDICES options:MTLResourceStorageModeShared]);
        slot[k].tint = own([dev newBufferWithLength:16 options:MTLResourceStorageModeShared]);
        MTLTextureDescriptor *t = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:FIELD height:FIELD mipmapped:NO];
        t.storageMode = MTLStorageModeShared;
        slot[k].field = own([dev newTextureWithDescriptor:t]);
        t.width = t.height = VIEW; t.usage = MTLTextureUsageRenderTarget;
        slot[k].color = own([dev newTextureWithDescriptor:t]);
    }
    MTLTextureDescriptor *t = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float width:VIEW height:VIEW mipmapped:NO];
    t.storageMode = MTLStorageModePrivate; t.usage = MTLTextureUsageRenderTarget;
    depth_texture = own([dev newTextureWithDescriptor:t]);
}
static void upload(const Slot *s, const Frame *f, int poison) {
    if (poison) { memset(s->vertices.contents, 0xFF, s->vertices.length); memset(s->indices.contents, 0xFF, s->indices.length); }   /* leftovers cannot help */
    memcpy(s->vertices.contents, f->v, f->h.vertices * sizeof(Vertex));
    memcpy(s->indices.contents, f->i, f->h.vertices * 3);
    memcpy(s->tint.contents, f->h.tint, 16);
    [s->field replaceRegion:MTLRegionMake2D(0, 0, FIELD, FIELD) mipmapLevel:0 withBytes:f->field bytesPerRow:4 * FIELD];
}
static id<MTLCommandBuffer> render(const Slot *s, const Header *h) {
    MTLRenderPassDescriptor *r = [MTLRenderPassDescriptor renderPassDescriptor];
    r.colorAttachments[0].texture = s->color; r.colorAttachments[0].loadAction = MTLLoadActionClear; r.colorAttachments[0].storeAction = MTLStoreActionStore;
    r.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 0, 1);
    r.depthAttachment.texture = depth_texture; r.depthAttachment.loadAction = MTLLoadActionClear; r.depthAttachment.clearDepth = 1; r.depthAttachment.storeAction = MTLStoreActionDontCare;
    id<MTLCommandBuffer> c = [queue commandBuffer];
    id<MTLRenderCommandEncoder> e = [c renderCommandEncoderWithDescriptor:r];
    [e setVertexBuffer:s->vertices offset:0 atIndex:vertex_slot];
    [e setVertexBuffer:s->tint offset:0 atIndex:tint_slot];
    [e setFragmentTexture:s->field atIndex:field_slot];
    const uint32_t first[3] = {0, 6, 6 + h->solid_indices}, count[3] = {6, h->solid_indices, h->glow_indices};
    for (int k = 0; k < 3; k++) {
        if (!count[k]) continue;
        [e setRenderPipelineState:state[k]];
        [e setDepthStencilState:depth_state[k == 2]];
        [e drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:count[k] indexType:MTLIndexTypeUInt16 indexBuffer:s->indices indexBufferOffset:2 * first[k]];
    }
    [e endEncoding];
    return c;
}
static int finish(id<MTLCommandBuffer> c) { [c waitUntilCompleted]; return c.status == MTLCommandBufferStatusCompleted && !c.error; }
static void read_back(const Slot *s, uint8_t *to) { [s->color getBytes:to bytesPerRow:4 * VIEW fromRegion:MTLRegionMake2D(0, 0, VIEW, VIEW) mipmapLevel:0]; }

/* ---- */
enum { MOVERS = 28 };
static const uint32_t SEED = 20261227;
static Frame want, got, scratch;
static uint8_t gpu[4 * PIXELS], cpu[4 * PIXELS], last[4 * PIXELS];
static int by_value(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
static double median(uint64_t *v, int n) { qsort(v, (size_t)n, 8, by_value); return (double)v[n / 2] * 1e-3; }
static uint64_t t_create(X64MutInstance *m, uint32_t seed, uint32_t movers) { return call(m, tr_fr_create, seed, movers, 0, 0).rax; }

static void verify(uint32_t frames, NSString *dump) {
    uint64_t n = fr_create(SEED, MOVERS), t = t_create(&inst, SEED, MOVERS), previous = 0, all = 0;
    uint32_t changed = 0, glows = 0, most = 0; unsigned long exact = 0, off = 0; int worst = 0;
    unsigned long before = made;
    expect(n && t, "create");
    for (uint32_t f = 1; f <= frames; f++) @autoreleasepool {
        Input in = input(f);
        const char *bad;
        expect(fr_update(n, &in, 1.0f / 60) == FR_OK && t_update(&inst, t, &in, 1.0f / 60) == FR_OK, "update %u", f);
        uint64_t hn = fr_state(n), ht = call(&inst, tr_fr_state, t, 0, 0, 0).rax;
        expect(hn == ht && hn != previous, "state after update %u", f);
        previous = hn;
        expect(fr_draw(n) == FR_OK && t_draw(&inst, t) == FR_OK, "draw %u", f);
        bad = load(n_read, n, &want, f); expect(!bad, "native frame %u: %s", f, bad);
        bad = load(t_read, t, &got, f); expect(!bad, "translated frame %u: %s", f, bad);
        if (bad) return;
        expect(!memcmp(&want.h, &got.h, sizeof want.h) && !memcmp(want.v, got.v, want.h.vertices * sizeof(Vertex)) && !memcmp(want.i, got.i, want.h.vertices * 3)
               && !memcmp(want.field, got.field, FIELD_BYTES), "draw data of frame %u", f);
        const Slot *s = &slot[f % SLOTS];
        upload(s, &got, 1);
        id<MTLCommandBuffer> c = render(s, &got.h);
        [c commit];
        expect(finish(c), "Metal frame %u", f);
        read_back(s, gpu);
        rasterize(&want, cpu);
        Diff d = compare(gpu, cpu);
        expect(!d.over, "pixels of frame %u: %u over the tolerance, largest difference %d", f, d.over, d.worst);
        exact += d.differ == 0; off += d.differ; if (d.worst > worst) worst = d.worst;
        d = compare(gpu, last); expect(d.over > 50, "frame %u looks like the one before", f); changed += d.over > 50;
        memcpy(last, gpu, sizeof last);
        all = all * 31 + hash(gpu, sizeof gpu);
        glows += got.h.glow_indices > 0; if (got.h.vertices / 4 > most) most = got.h.vertices / 4;
    }
    expect(got.h.hits > 20 && got.h.spawned > 100 && glows > frames / 2 && got.h.curve > 0, "the scene is busy: %u hits, %u spawned", got.h.hits, got.h.spawned);
    expect(made == before && call(&inst, tr_fr_destroy, t, 0, 0, 0).rax == FR_OK && fr_destroy(n) == FR_OK, "reuse and destroy");
    expect(tr_instance_heap_blocks(&inst) == 0 && tr_instance_heap_check(&inst) == 0, "every guest block is freed");
    expect(call(&inst, tr_start, 0, 0, 0, 0).rax == start(), "start: the 120 frames the program runs by itself");
    if (dump) { NSMutableData *o = [NSMutableData dataWithBytes:"P6 256 256 255\n" length:15]; for (int k = 0; k < PIXELS; k++) [o appendBytes:gpu + 4 * k length:3]; [o writeToFile:dump atomically:NO]; }
    printf("    %u updates: %u changed the picture, up to %u quads, %u collisions, %u particles; %lu Metal objects for all frames\n", frames, changed, most, got.h.hits, got.h.spawned, made);
    printf("    pixels: %lu of %lu differ, by at most %d of 255 (%lu frames exact), pixel hash %016llx\n", off, (unsigned long)frames * PIXELS, worst, exact, all);
}
static void refusals(const char *image) {
    Input in = input(1), bad = in; float dt = 1.0f / 60; X64MutInstance *m = &inst;
    static X64MutInstance second; char err[256];
    uint64_t e = t_create(m, 5, 9), n = fr_create(5, 9);
    expect(!t_create(m, 5, 0) && !t_create(m, 5, 41), "create with bad values");
    expect(t_draw(m, e) == FR_BAD_ORDER && t_read(m, e, READ_HEADER, 0, &scratch, 48) == FR_BAD_ORDER, "nothing to draw yet");
    expect(t_update(m, e, &in, dt) == FR_OK && fr_update(n, &in, dt) == FR_OK, "update");
    uint64_t h = fr_state(n);
#define SAME expect(call(m, tr_fr_state, e, 0, 0, 0).rax == h, "a refused call changed the state")
    expect(t_update(m, e, &in, dt) == FR_BAD_ORDER && fr_update(n, &in, dt) == FR_BAD_ORDER, "second update without draw"); SAME;
    expect(t_draw(m, e) == FR_OK && fr_draw(n) == FR_OK, "draw"); h = fr_state(n); SAME;
    const float steps[] = {0, -1, 0.11f, NAN, INFINITY};
    for (int k = 0; k < 5; k++) { expect(t_update(m, e, &in, steps[k]) == FR_BAD_VALUE && fr_update(n, &in, steps[k]) == FR_BAD_VALUE, "time step %d", k); SAME; }
    bad.move_x = NAN; expect(t_update(m, e, &bad, dt) == FR_BAD_VALUE, "NaN input"); SAME;
    bad.move_x = 1.5f; expect(t_update(m, e, &bad, dt) == FR_BAD_VALUE, "input out of range"); SAME;
    expect(t_update(m, e, 0, dt) == FR_BAD_VALUE, "no input"); SAME;
    const uint64_t handles[] = {0, 1, e + 16, n, (uint64_t)(uintptr_t)&in, INTEGRATED_BUFFER, tr_addr_fr_update};
    for (int k = 0; k < 7; k++) expect(t_update(m, handles[k], &in, dt) == FR_BAD_HANDLE && t_draw(m, handles[k]) == FR_BAD_HANDLE && t_read(m, handles[k], 0, 0, &scratch, 48) == FR_BAD_HANDLE, "handle %d", k);
    SAME;
    expect(t_read(m, e, 9, 0, &scratch, 4) == FR_BAD_VALUE && t_read(m, e, READ_FIELD, 1000, &scratch, 25) == FR_BAD_RANGE && t_read(m, e, READ_FIELD, 1025, &scratch, 1) == FR_BAD_RANGE
           && t_read(m, e, READ_VERTICES, 0xFFFFFFFFu, &scratch, 2) == FR_BAD_RANGE, "read range");
    /* the host side: damaged draw data never reaches Metal */
    const char *why = load(t_read, e, &got, 1); expect(!why, "good frame: %s", why);
    expect(load(t_read, e, &scratch, 2), "a stale frame");
#define DAMAGE(change) do { scratch = got; change; expect(check_header(&scratch.h, 1) || check_data(&scratch), "accepted: " #change); } while (0)
    DAMAGE(scratch.h.vertices = MAX_VERTICES + 4); DAMAGE(scratch.h.vertices = 0); DAMAGE(scratch.h.vertices -= 4); DAMAGE(scratch.h.solid_indices = 0xFFFFFFFAu); DAMAGE(scratch.h.glow_indices += 3);
    DAMAGE(scratch.h.tint[1] = NAN); DAMAGE(scratch.v[5].x = NAN); DAMAGE(scratch.v[5].y = INFINITY); DAMAGE(scratch.v[6].x += 1.0f / 4096); DAMAGE(scratch.v[6].w = 0);
    DAMAGE(scratch.v[7].z = 1); DAMAGE(scratch.v[7].g = -0.1f); DAMAGE(scratch.i[7] = (uint16_t)got.h.vertices);
    /* the comparison itself notices one pixel and one quad */
    rasterize(&got, cpu); memcpy(gpu, cpu, sizeof gpu);
    gpu[4000] ^= 1; Diff d = compare(gpu, cpu); expect(d.differ == 1 && !d.over, "one level");
    gpu[4000] = (uint8_t)(cpu[4000] ^ 2); d = compare(gpu, cpu); expect(d.over == 1, "two levels");
    scratch = got; for (int k = 4; k < 8; k++) scratch.v[k].x += 1.0f / 128;
    rasterize(&scratch, gpu); d = compare(gpu, cpu); expect(d.over > 5, "a quad moved by one pixel");
    scratch = got; upload(&slot[0], &scratch, 1); id<MTLCommandBuffer> c = render(&slot[0], &scratch.h); [c commit]; expect(finish(c), "render"); read_back(&slot[0], gpu);
    d = compare(gpu, cpu); expect(!d.over, "the same frame through Metal");
    /* instances do not share engines, and a destroyed engine is gone */
    expect(!tr_instance_init_file(&second, image, err, sizeof err) && t_draw(&second, e) == FR_BAD_HANDLE, "another instance");
    expect(call(m, tr_fr_destroy, e, 0, 0, 0).rax == FR_OK && (int32_t)call(m, tr_fr_destroy, e, 0, 0, 0).rax == FR_BAD_HANDLE && t_update(m, e, &in, dt) == FR_BAD_HANDLE, "destroyed engine");
    e = t_create(m, 5, 9); expect(!tr_instance_reset(m) && t_update(m, e, &in, dt) == FR_BAD_HANDLE && tr_instance_heap_blocks(m) == 0, "reset");
    tr_instance_free(&second); fr_destroy(n);
}
enum { MIN_VERIFY = 240, MAX_VERIFY = 100000, MIN_TIME = 100, MAX_TIME = 4096 };
static void timing(int frames) {
    static uint64_t a[MAX_TIME], b[MAX_TIME], g[MAX_TIME], r[MAX_TIME]; static uint64_t hashes[SLOTS];
    __block _Atomic int broken = 0;
    uint64_t n = fr_create(SEED, MOVERS), t = t_create(&inst, SEED, MOVERS);
    for (int f = 1; f <= frames; f++) @autoreleasepool {      /* each frame alone: program, then Metal until finished */
        Input in = input((uint32_t)f); const char *bad;
        uint64_t t0 = now();
        fr_update(n, &in, 1.0f / 60); fr_draw(n); bad = load(n_read, n, &want, (uint32_t)f);
        uint64_t t1 = now();
        t_update(&inst, t, &in, 1.0f / 60); t_draw(&inst, t); uint64_t tr = now(); if (!bad) bad = load(t_read, t, &got, (uint32_t)f);
        uint64_t t2 = now();
        if (bad) { expect(0, "timing frame %d: %s", f, bad); return; }
        upload(&slot[f % SLOTS], &got, 0); id<MTLCommandBuffer> c = render(&slot[f % SLOTS], &got.h); [c commit]; expect(finish(c), "Metal");
        uint64_t t3 = now();
        a[f - 1] = t1 - t0; b[f - 1] = t2 - t1; r[f - 1] = t2 - tr; g[f - 1] = t3 - t2;
        if (f > frames - SLOTS) { read_back(&slot[f % SLOTS], gpu); hashes[f % SLOTS] = hash(gpu, sizeof gpu); }
    }
    double ma = median(a, frames), mb = median(b, frames), mg = median(g, frames), mr = median(r, frames);
    printf("    median per frame: program native %.1f us, translated %.1f us (%.0fx; %.1f us of it copying draw data out; 99%%: %.1f us); Metal submit to finish %.0f us\n", ma, mb, mb / ma, mr, (double)b[frames * 99 / 100] * 1e-3, mg);
    call(&inst, tr_fr_destroy, t, 0, 0, 0); fr_destroy(n);
    t = t_create(&inst, SEED, MOVERS);
    dispatch_semaphore_t room = dispatch_semaphore_create(SLOTS);
    id<MTLCommandBuffer> c = nil;
    uint64_t t0 = now();
    for (int f = 1; f <= frames; f++) @autoreleasepool {      /* overlapping: a slot is written again only after its frame is finished */
        Input in = input((uint32_t)f);
        t_update(&inst, t, &in, 1.0f / 60); t_draw(&inst, t);
        const char *bad = load(t_read, t, &got, (uint32_t)f);
        if (bad) { expect(0, "timing frame %d: %s", f, bad); break; }
        dispatch_semaphore_wait(room, DISPATCH_TIME_FOREVER);
        upload(&slot[f % SLOTS], &got, 0);
        c = render(&slot[f % SLOTS], &got.h);
        [c addCompletedHandler:^(id<MTLCommandBuffer> x) { if (x.error) broken++; dispatch_semaphore_signal(room); }];
        [c commit];
    }
    [c waitUntilCompleted];
    double s = (double)(now() - t0) * 1e-9;
    for (int k = 0; k < SLOTS; k++) dispatch_semaphore_wait(room, DISPATCH_TIME_FOREVER);
    for (int k = 0; k < SLOTS; k++) { read_back(&slot[k], gpu); expect(hash(gpu, sizeof gpu) == hashes[k], "overlapping frames, slot %d", k); dispatch_semaphore_signal(room); }
    expect(!broken, "Metal errors");
    printf("    overlapping, %d slots: %d frames in %.3f s = %.0f frames per second, offscreen 256x256\n", SLOTS, frames, s, frames / s);
    call(&inst, tr_fr_destroy, t, 0, 0, 0);
}
/* What runs this process: arm64 code and system libraries only. macOS maps its own /usr/lib/libRosetta.dylib into every
 * process, native ones too, so emulation is judged by proc_translated and the architecture, not by that name. */
static void surroundings(void) {
    int translated = 0; size_t n = sizeof translated;
    if (sysctlbyname("sysctl.proc_translated", &translated, &n, 0, 0)) translated = 0;
#if !defined(__arm64__)
    translated = 1;
#endif
    expect(!translated, "not a native arm64 process");
    uint32_t count = _dyld_image_count(), foreign = 0;
    for (uint32_t k = 1; k < count; k++) { const char *p = _dyld_get_image_name(k); foreign += strncmp(p, "/usr/lib/", 9) && strncmp(p, "/System/", 8) && !strstr(p, "libclang_rt."); }
    expect(!foreign, "%u loaded libraries are not from the system", foreign);
    for (uint32_t k = 0; k < count; k++) { const char *p = _dyld_get_image_name(k); expect(!strcasestr(p, "wine") && !strcasestr(p, "d3dmetal") && !strcasestr(p, "moltenvk"), "loaded: %s", p); }
}
/* The whole text must be one number without sign or spaces (decimal, or 0x...) from lo to hi. */
static int number(const char *t, uint64_t lo, uint64_t hi, uint64_t *out) {
    const int hex = t[0] == '0' && (t[1] == 'x' || t[1] == 'X');
    const char *digits = hex ? t + 2 : t;
    if (!*digits || digits[strspn(digits, hex ? "0123456789abcdefABCDEF" : "0123456789")]) return 0;
    errno = 0;
    *out = strtoull(digits, 0, hex ? 16 : 10);
    return !errno && *out >= lo && *out <= hi;
}
static int usage(const char *why) {
    fprintf(stderr, "%s\nusage: host x.exe shaders.json verify [%d..%d [picture.ppm]]\n"
            "       host x.exe shaders.json time [%d..%d]\n       host x.exe shaders.json break 0..3 host|heap|NUMBER\n", why, MIN_VERIFY, MAX_VERIFY, MIN_TIME, MAX_TIME);
    return 64;
}
int main(int argc, char **argv) {
    @autoreleasepool {
        char err[256] = "";
        /* every argument is checked before the image is loaded or Metal is touched */
        uint64_t n = 240, value = 0;
        if (argc < 4) return usage("too few arguments");
        const char *mode = argv[3];
        const int verifying = !strcmp(mode, "verify"), timed = !strcmp(mode, "time"), breaking = !strcmp(mode, "break");
        if (!verifying && !timed && !breaking) return usage("unknown mode");
        if (argc > (timed ? 5 : 6)) return usage("too many arguments");
        if (breaking && argc < 6) return usage("break needs a kind and a value");
        if (argc > 4 && !number(argv[4], breaking ? 0 : timed ? MIN_TIME : MIN_VERIFY, breaking ? 3 : timed ? MAX_TIME : MAX_VERIFY, &n)) return usage(breaking ? "bad kind" : "bad number of frames");
        if (breaking && strcmp(argv[5], "host") && strcmp(argv[5], "heap") && !number(argv[5], 0, UINT64_MAX, &value)) return usage("bad value");
        if (verifying && argc > 5 && !*argv[5]) return usage("empty picture name");
        if (tr_instance_init_file(&inst, argv[1], err, sizeof err)) { printf("init: %s\n", err); return 2; }
        if (breaking) {                                        /* damage the engine, then run a frame */
            Input in = input(1);
            uint64_t e = t_create(&inst, 5, 9), v = !strcmp(argv[5], "host") ? (uint64_t)(uintptr_t)main : !strcmp(argv[5], "heap") ? e : value;
            int32_t r = (int32_t)call(&inst, tr_fr_break, e, n, v, 0).rax;
            if (r != FR_OK) return 3;
            t_update(&inst, e, &in, 1.0f / 60); t_draw(&inst, e);
            printf("survived\n");
            return 0;
        }
        setup([NSString stringWithUTF8String:argv[2]]);
        if (verifying) { refusals(argv[1]); verify((uint32_t)n, argc > 5 ? [NSString stringWithUTF8String:argv[5]] : nil); }
        else timing((int)n);
        surroundings();
        tr_instance_free(&inst);
        printf("  %s %s: %lu/%lu passed\n", strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0], mode, total - failed, total);
        return failed != 0;
    }
}
