/* Native macOS Objective-C/Metal host for static-recomp/shader-bridge/.
 *
 * Fixes & hardening:
 *  - Exact top-left rasterization rule in double precision + exact constant-depth
 *    preservation in cpu_draw (eliminates shared-diagonal double-blending that caused
 *    the 8 Pass-5 alpha mismatches of 32 LSB: 255 -> 191 -> 159).
 *  - Zero over-tolerance mismatches required across ALL 6 passes (over_tol_px == 0).
 *  - Passes 0..3 require RGBA byte-exact (byte_diff_px == 0, max_err == 0).
 *  - Passes 4..5 explicitly distinguish 1-LSB float rounding (over_tol_px == 0, max_err <= 1).
 *  - Regression self-test proves the tightened check catches the previous Pass-5
 *    double-blend error (alpha 159 vs 191, max_err=32).
 *  - Resolves relative MSL paths against the manifest directory (no hardcoded paths).
 *  - Validates all Metal/heap allocations and NULL frame guards cleanly.
 */
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include TRANSLATED_H

#define MB_IDX_MAGIC 0x4D424931u
#define MB_MAX_VERTS 64u
#define MB_MAX_INDICES 192u
#define TEX_W 128u
#define TEX_H 128u
#define TOL_LSB 2

typedef struct MbIndexedHeader {
    uint32_t magic;
    uint32_t scene_id;
    uint32_t vertex_count;
    uint32_t index_count;
    uint32_t vertex_stride;
    uint32_t reserved;
} MbIndexedHeader;

typedef struct MbTexVertex {
    float x, y, z, w;
    float u, v;
    uint32_t tex_tint_tag;
    uint32_t pad;
} MbTexVertex;

typedef struct SceneParamsCB {
    float tint_a[4];
    float tint_b[4];
    float uv_scale_bias[4];
} SceneParamsCB;

typedef struct MixParamsCB {
    float mix_ctrl[4];  /* x = blend, y = alpha */
    float uv_shift[4];  /* xy = secondary UV shift */
} MixParamsCB;

typedef struct TagParamsCB {
    float tint0[4];
    float tint1[4];
} TagParamsCB;

_Static_assert(sizeof(MbIndexedHeader) == 24, "MbIndexedHeader layout");
_Static_assert(sizeof(MbTexVertex) == 32, "MbTexVertex layout");
_Static_assert(sizeof(SceneParamsCB) == 48, "SceneParamsCB layout");
_Static_assert(sizeof(MixParamsCB) == 32, "MixParamsCB layout");
_Static_assert(sizeof(TagParamsCB) == 32, "TagParamsCB layout");

/* Primary nonuniform asymmetric 4x4 RGBA8Unorm texture (all 16 texels distinct). */
static const uint8_t kTexPrimary[4][4][4] = {
    { {255,  40,  40, 255}, {220,  80,  40, 255}, { 40, 255,  40, 255}, { 40, 220,  80, 255} },
    { {200,  20,  60, 255}, {180,  60,  20, 255}, { 20, 200,  60, 255}, { 60, 180,  20, 255} },
    { { 40,  40, 255, 255}, { 80,  40, 220, 255}, {255, 255,  40, 255}, {220, 220,  80, 255} },
    { { 20,  60, 200, 255}, { 60,  20, 180, 255}, {200, 200,  20, 255}, {255,   0, 255, 255} },
};

/* Secondary distinct 4x4 RGBA8Unorm texture (high-contrast asymmetric bands). */
static const uint8_t kTexSecondary[4][4][4] = {
    { { 10, 240, 240, 255}, {240,  10, 240, 255}, {250, 120,  20, 255}, { 20, 120, 250, 255} },
    { {120, 250,  20, 255}, { 20,  40, 160, 255}, {240, 240, 240, 255}, { 30,  30,  30, 255} },
    { {255, 160, 100, 255}, { 60, 210, 140, 255}, {140,  60, 210, 255}, {200, 180,  90, 255} },
    { { 90,  20,  70, 255}, { 15, 190, 210, 255}, {190,  15,  90, 255}, { 50, 255, 160, 255} },
};

typedef struct RgbaDiff {
    uint32_t byte_diff_px; /* any R/G/B/A differs by >= 1 */
    uint32_t over_tol_px;  /* any R/G/B/A differs by > TOL_LSB */
    int max_err;           /* max |gpu[c] - ref[c]| across R,G,B,A */
    int max_channel;       /* 0=R, 1=G, 2=B, 3=A */
} RgbaDiff;

static RgbaDiff compare_rgba(const uint8_t *gpu, const uint8_t *ref, size_t pixels) {
    RgbaDiff d = {0, 0, 0, -1};
    if (!gpu || !ref) { d.over_tol_px = (uint32_t)pixels; d.max_err = 255; return d; }
    for (size_t i = 0; i < pixels; i++) {
        int px_max = 0;
        for (int c = 0; c < 4; c++) {
            int e = abs((int)gpu[i * 4 + c] - (int)ref[i * 4 + c]);
            if (e > px_max) px_max = e;
            if (e > d.max_err) { d.max_err = e; d.max_channel = c; }
        }
        if (px_max >= 1) d.byte_diff_px++;
        if (px_max > TOL_LSB) d.over_tol_px++;
    }
    return d;
}

static int compare_pass_pairs(uint8_t *const *gpu_px, int count, int *out_ok) {
    int ok = 0, total = 0;
    for (int i = 0; i < count; i++) {
        for (int j = i + 1; j < count; j++) {
            total++;
            if (!gpu_px[i] || !gpu_px[j]) continue;
            RgbaDiff pd = compare_rgba(gpu_px[i], gpu_px[j], TEX_W * TEX_H);
            if (pd.byte_diff_px > 500u) ok++;
        }
    }
    if (out_ok) *out_ok = ok;
    return total;
}

static int run_self_tests(void) {
    uint8_t base[16 * 4], mod[16 * 4];
    for (size_t i = 0; i < sizeof(base); i++) base[i] = (uint8_t)(i * 3u + 17u);
    int fails = 0;

    /* 1. 1-LSB alpha -> byte_diff_px=1, over_tol_px=0, max_err=1(A) */
    memcpy(mod, base, sizeof(base));
    mod[4 * 4 + 3] = (uint8_t)(base[4 * 4 + 3] + 1);
    RgbaDiff d1 = compare_rgba(mod, base, 16);
    if (d1.byte_diff_px != 1 || d1.over_tol_px != 0 || d1.max_err != 1 || d1.max_channel != 3) fails++;

    /* 2. 2-LSB red -> byte_diff_px=1, over_tol_px=0, max_err=2(R) */
    memcpy(mod, base, sizeof(base));
    mod[2 * 4 + 0] = (uint8_t)(base[2 * 4 + 0] + 2);
    RgbaDiff d2 = compare_rgba(mod, base, 16);
    if (d2.byte_diff_px != 1 || d2.over_tol_px != 0 || d2.max_err != 2 || d2.max_channel != 0) fails++;

    /* 3. 3-LSB green -> byte_diff_px=1, over_tol_px=1, max_err=3(G) */
    memcpy(mod, base, sizeof(base));
    mod[7 * 4 + 1] = (uint8_t)(base[7 * 4 + 1] + 3);
    RgbaDiff d3 = compare_rgba(mod, base, 16);
    if (d3.byte_diff_px != 1 || d3.over_tol_px != 1 || d3.max_err != 3 || d3.max_channel != 1) fails++;

    /* 4. Pass-5 double-blend regression check: alpha 159 vs 191 MUST fail tightened over_tol==0 / max_err<=1! */
    uint8_t gpu_diag[4] = {24, 157, 85, 191};
    uint8_t old_bug_ref[4] = {28, 175, 98, 159};
    RgbaDiff d4 = compare_rgba(gpu_diag, old_bug_ref, 1);
    if (d4.over_tol_px != 1 || d4.max_err != 32 || d4.max_channel != 3) fails++;

    /* 5. NULL frame guard in pairwise comparison */
    uint8_t *arr[2] = {base, NULL};
    int okp = 0, totp = compare_pass_pairs(arr, 2, &okp);
    if (totp != 1 || okp != 0) fails++;

    printf("Self-tests (1/2/3-LSB RGBA, Pass-5 double-blend regression, NULL frame guard): %s\n",
           fails == 0 ? "5/5 PASS" : "FAIL");
    return fails;
}

/* ---- Independent pure-C reference geometry (never reads guest bytes) ---- */
static void ref_build_indexed_scene(uint32_t scene_id, MbIndexedHeader *hdr,
                                    MbTexVertex verts[8], uint16_t idx[12]) {
    hdr->magic = MB_IDX_MAGIC;
    hdr->scene_id = scene_id;
    hdr->vertex_count = 8u;
    hdr->index_count = 12u;
    hdr->vertex_stride = (uint32_t)sizeof(MbTexVertex);
    hdr->reserved = 0u;
    float z0 = (scene_id == 0u) ? 0.25f : 0.75f;
    float z1 = (scene_id == 0u) ? 0.75f : 0.25f;
    verts[0] = (MbTexVertex){ -0.70f, -0.70f, z0, 1.0f, 0.0f, 1.0f, 0u, 0u };
    verts[1] = (MbTexVertex){  0.30f, -0.70f, z0, 1.0f, 1.0f, 1.0f, 0u, 0u };
    verts[2] = (MbTexVertex){  0.30f,  0.30f, z0, 1.0f, 1.0f, 0.0f, 0u, 0u };
    verts[3] = (MbTexVertex){ -0.70f,  0.30f, z0, 1.0f, 0.0f, 0.0f, 0u, 0u };
    verts[4] = (MbTexVertex){ -0.30f, -0.30f, z1, 1.0f, 0.0f, 1.0f, 1u, 0u };
    verts[5] = (MbTexVertex){  0.70f, -0.30f, z1, 1.0f, 1.0f, 1.0f, 1u, 0u };
    verts[6] = (MbTexVertex){  0.70f,  0.70f, z1, 1.0f, 1.0f, 0.0f, 1u, 0u };
    verts[7] = (MbTexVertex){ -0.30f,  0.70f, z1, 1.0f, 0.0f, 0.0f, 1u, 0u };
    const uint16_t k[12] = { 0, 1, 2, 0, 2, 3, 4, 5, 6, 4, 6, 7 };
    memcpy(idx, k, sizeof(k));
}

static int validate_and_verify_guest_indexed(const uint8_t *buf, uint64_t reported_len, size_t cap,
                                             uint32_t scene_id, const MbIndexedHeader *rh,
                                             const MbTexVertex rv[8], const uint16_t ri[12],
                                             const MbIndexedHeader **out_hdr,
                                             const MbTexVertex **out_v, const uint16_t **out_i,
                                             char *err, size_t errcap) {
    if (!buf || reported_len > (uint64_t)cap || reported_len < sizeof(MbIndexedHeader)) {
        snprintf(err, errcap, "invalid reported len %llu (cap=%zu)", (unsigned long long)reported_len, cap);
        return -1;
    }
    const MbIndexedHeader *h = (const MbIndexedHeader *)buf;
    if (h->magic != rh->magic || h->scene_id != scene_id || h->vertex_count != rh->vertex_count ||
        h->index_count != rh->index_count || h->vertex_stride != rh->vertex_stride) {
        snprintf(err, errcap, "header mismatch"); return -1;
    }
    size_t vb = (size_t)h->vertex_count * sizeof(MbTexVertex);
    size_t ib = (size_t)h->index_count * sizeof(uint16_t);
    if (sizeof(MbIndexedHeader) + vb + ib > (size_t)reported_len) {
        snprintf(err, errcap, "truncated payload"); return -1;
    }
    const MbTexVertex *v = (const MbTexVertex *)(buf + sizeof(MbIndexedHeader));
    const uint16_t *idx = (const uint16_t *)(buf + sizeof(MbIndexedHeader) + vb);
    for (uint32_t k = 0; k < rh->vertex_count; k++) {
        if (fabsf(v[k].x - rv[k].x) > 1e-5f || fabsf(v[k].y - rv[k].y) > 1e-5f ||
            fabsf(v[k].z - rv[k].z) > 1e-5f || fabsf(v[k].w - rv[k].w) > 1e-5f ||
            fabsf(v[k].u - rv[k].u) > 1e-5f || fabsf(v[k].v - rv[k].v) > 1e-5f ||
            v[k].tex_tint_tag != rv[k].tex_tint_tag) {
            snprintf(err, errcap, "vertex %u mismatch vs independent ref", k); return -1;
        }
    }
    if (memcmp(idx, ri, ib) != 0) { snprintf(err, errcap, "index buffer mismatch"); return -1; }
    *out_hdr = h; *out_v = v; *out_i = idx;
    return 0;
}

static uint8_t to_u8(float x) {
    if (x <= 0.0f) return 0;
    if (x >= 1.0f) return 255;
    return (uint8_t)(x * 255.0f + 0.5f);
}

static void sample_tex(const uint8_t tex[4][4][4], float u, float v, float out[3]) {
    if (u < 0.0f) u = 0.0f;
    if (u > 1.0f) u = 1.0f;
    if (v < 0.0f) v = 0.0f;
    if (v > 1.0f) v = 1.0f;
    int tx = (int)(u * 4.0f); if (tx > 3) tx = 3;
    int ty = (int)(v * 4.0f); if (ty > 3) ty = 3;
    out[0] = tex[ty][tx][0] / 255.0f;
    out[1] = tex[ty][tx][1] / 255.0f;
    out[2] = tex[ty][tx][2] / 255.0f;
}

static int is_top_left_edge(double ax, double ay, double bx, double by) {
    double dx = bx - ax, dy = by - ay;
    /* Screen Y increases downward, normalized area > 0 (CW in Y-down):
     *   top edge: dy == 0 && dx > 0
     *   left edge: dy < 0
     */
    return (dy == 0.0 && dx > 0.0) || (dy < 0.0);
}

static double edge_fn(double ax, double ay, double bx, double by, double px, double py) {
    return (bx - ax) * (py - ay) - (by - ay) * (px - ax);
}

static void cpu_draw(const MbTexVertex *verts, const uint16_t *idx, uint32_t icount,
                     const float tint_a[4], const float tint_b[4],
                     float uvs_x, float uvs_y, float uvb_x, float uvb_y,
                     int mode, float blend_f, float shift_u, float shift_v, float out_alpha,
                     int alpha_composite, float depth[TEX_W * TEX_H], uint8_t *out_px) {
    for (uint32_t t = 0; t < icount; t += 3) {
        const MbTexVertex *v0 = &verts[idx[t]];
        const MbTexVertex *v1 = &verts[idx[t + 1]];
        const MbTexVertex *v2 = &verts[idx[t + 2]];
        double x0 = ((double)v0->x * 0.5 + 0.5) * TEX_W, y0 = (0.5 - (double)v0->y * 0.5) * TEX_H;
        double x1 = ((double)v1->x * 0.5 + 0.5) * TEX_W, y1 = (0.5 - (double)v1->y * 0.5) * TEX_H;
        double x2 = ((double)v2->x * 0.5 + 0.5) * TEX_W, y2 = (0.5 - (double)v2->y * 0.5) * TEX_H;
        double area = edge_fn(x0, y0, x1, y1, x2, y2);
        if (fabs(area) < 1e-9) continue;
        /* Normalize winding so area > 0 for consistent top-left edge ownership. */
        if (area < 0.0) {
            const MbTexVertex *tv = v1; v1 = v2; v2 = tv;
            double tx = x1; x1 = x2; x2 = tx;
            double ty = y1; y1 = y2; y2 = ty;
            area = -area;
        }
        int tl0 = is_top_left_edge(x1, y1, x2, y2);
        int tl1 = is_top_left_edge(x2, y2, x0, y0);
        int tl2 = is_top_left_edge(x0, y0, x1, y1);
        double inv_a = 1.0 / area;
        int const_z = (v0->z == v1->z && v1->z == v2->z);
        const float *tint = (v0->tex_tint_tag == 0u) ? tint_a : tint_b;
        const double edge_eps = 1e-9; /* snaps exact floating diagonal equality only */

        for (uint32_t py = 0; py < TEX_H; py++) {
            double cy = (double)py + 0.5;
            for (uint32_t px = 0; px < TEX_W; px++) {
                double cx = (double)px + 0.5;
                double e0 = edge_fn(x1, y1, x2, y2, cx, cy);
                double e1 = edge_fn(x2, y2, x0, y0, cx, cy);
                double e2 = edge_fn(x0, y0, x1, y1, cx, cy);
                /* Exact top-left rule: shared-edge pixel belongs to EXACTLY ONE triangle! */
                int in0 = (e0 > edge_eps) || (fabs(e0) <= edge_eps && tl0);
                int in1 = (e1 > edge_eps) || (fabs(e1) <= edge_eps && tl1);
                int in2 = (e2 > edge_eps) || (fabs(e2) <= edge_eps && tl2);
                if (in0 && in1 && in2) {
                    float w0 = (float)(e0 * inv_a);
                    float w1 = (float)(e1 * inv_a);
                    float w2 = (float)(e2 * inv_a);
                    /* Preserve exact constant depth (prevents 1-ULP interpolation dip -> double blend). */
                    float z = const_z ? v0->z : (w0 * v0->z + w1 * v1->z + w2 * v2->z);
                    uint32_t pi = py * TEX_W + px;
                    if (z < depth[pi]) {
                        depth[pi] = z;
                        float u = (w0 * v0->u + w1 * v1->u + w2 * v2->u);
                        float v = (w0 * v0->v + w1 * v1->v + w2 * v2->v);
                        float sr = 0, sg = 0, sb = 0, sa = 1.0f;
                        if (mode == 0 || mode == 1) {
                            float tc[3];
                            sample_tex(kTexPrimary, u * uvs_x + uvb_x, v * uvs_y + uvb_y, tc);
                            sr = (mode == 1 ? tc[2] : tc[0]) * tint[0];
                            sg = tc[1] * tint[1];
                            sb = (mode == 1 ? tc[0] : tc[2]) * tint[2];
                            sa = 1.0f;
                        } else {
                            float ta[3], tb[3];
                            sample_tex(kTexPrimary, u, v, ta);
                            sample_tex(kTexSecondary, u + shift_u, v + shift_v, tb);
                            sr = (ta[0] * (1.0f - blend_f) + tb[0] * blend_f) * tint[0];
                            sg = (ta[1] * (1.0f - blend_f) + tb[1] * blend_f) * tint[1];
                            sb = (ta[2] * (1.0f - blend_f) + tb[2] * blend_f) * tint[2];
                            sa = out_alpha;
                        }
                        uint8_t *p = out_px + pi * 4;
                        if (alpha_composite) {
                            float dr = p[0] / 255.0f, dg = p[1] / 255.0f, db = p[2] / 255.0f, da = p[3] / 255.0f;
                            p[0] = to_u8(sr * sa + dr * (1.0f - sa));
                            p[1] = to_u8(sg * sa + dg * (1.0f - sa));
                            p[2] = to_u8(sb * sa + db * (1.0f - sa));
                            p[3] = to_u8(sa * sa + da * (1.0f - sa));
                        } else {
                            p[0] = to_u8(sr); p[1] = to_u8(sg); p[2] = to_u8(sb); p[3] = to_u8(sa);
                        }
                    }
                }
            }
        }
    }
}

/* ---- Reflection helpers (resolve relative paths against manifest directory) ---- */
static int lookup_slot(NSDictionary *shader, NSString *listKey, NSString *matchKey, NSString *want) {
    for (NSDictionary *item in shader[listKey]) {
        if ([item[matchKey] isEqualToString:want]) return [item[@"slot"] intValue];
    }
    return -1;
}

static id<MTLLibrary> load_msl_from_manifest(id<MTLDevice> dev, NSString *manifestDir, NSDictionary *shader) {
    NSError *err = nil;
    NSString *rel = shader[@"msl_path"];
    NSString *full = [rel isAbsolutePath] ? rel : [manifestDir stringByAppendingPathComponent:rel];
    NSString *src = [NSString stringWithContentsOfFile:full encoding:NSUTF8StringEncoding error:&err];
    if (!src) { fprintf(stderr, "FAIL read %s: %s\n", full.UTF8String, err.localizedDescription.UTF8String); return nil; }
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
    if (!lib) { fprintf(stderr, "FAIL compile %s: %s\n", full.UTF8String, err.localizedDescription.UTF8String); return nil; }
    return lib;
}

static id<MTLRenderPipelineState> make_pso(id<MTLDevice> dev, id<MTLFunction> vs, id<MTLFunction> fs,
                                           int vbuf_slot, BOOL alpha_blend) {
    if (!vs || !fs) return nil;
    MTLVertexDescriptor *vd = [[MTLVertexDescriptor alloc] init];
    vd.attributes[0].format = MTLVertexFormatFloat4; vd.attributes[0].offset = 0;  vd.attributes[0].bufferIndex = (NSUInteger)vbuf_slot;
    vd.attributes[1].format = MTLVertexFormatFloat2; vd.attributes[1].offset = 16; vd.attributes[1].bufferIndex = (NSUInteger)vbuf_slot;
    vd.attributes[2].format = MTLVertexFormatUInt;   vd.attributes[2].offset = 24; vd.attributes[2].bufferIndex = (NSUInteger)vbuf_slot;
    vd.layouts[(NSUInteger)vbuf_slot].stride = sizeof(MbTexVertex);
    vd.layouts[(NSUInteger)vbuf_slot].stepFunction = MTLVertexStepFunctionPerVertex;

    MTLRenderPipelineDescriptor *pdesc = [[MTLRenderPipelineDescriptor alloc] init];
    pdesc.vertexFunction = vs;
    pdesc.fragmentFunction = fs;
    pdesc.vertexDescriptor = vd;
    pdesc.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA8Unorm;
    if (alpha_blend) {
        pdesc.colorAttachments[0].blendingEnabled = YES;
        pdesc.colorAttachments[0].rgbBlendOperation = MTLBlendOperationAdd;
        pdesc.colorAttachments[0].alphaBlendOperation = MTLBlendOperationAdd;
        pdesc.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorSourceAlpha;
        pdesc.colorAttachments[0].destinationRGBBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
        pdesc.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorSourceAlpha;
        pdesc.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
    }
    pdesc.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    NSError *err = nil;
    id<MTLRenderPipelineState> pso = [dev newRenderPipelineStateWithDescriptor:pdesc error:&err];
    if (!pso) fprintf(stderr, "FAIL PSO: %s\n", err.localizedDescription.UTF8String);
    return pso;
}

static int probe_rgba(const char *label, const uint8_t *gpu, const uint8_t *ref, uint32_t x, uint32_t y, int max_allow) {
    const uint8_t *g = gpu + (y * TEX_W + x) * 4;
    const uint8_t *r = ref + (y * TEX_W + x) * 4;
    int maxe = 0;
    for (int c = 0; c < 4; c++) { int e = abs((int)g[c] - (int)r[c]); if (e > maxe) maxe = e; }
    int ok = (maxe <= max_allow);
    printf("    probe %-14s (%3u,%3u): gpu=(%3u,%3u,%3u,%3u) ref=(%3u,%3u,%3u,%3u) max_err=%d %s\n",
           label, x, y, g[0], g[1], g[2], g[3], r[0], r[1], r[2], r[3], maxe, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *dll = (argc > 1) ? argv[1] : "build/fixture_scene.dll";
        const char *manifest_path = (argc > 2) ? argv[2] : "build/shaders_manifest.json";

        if (run_self_tests() != 0) return 1;

        NSString *mpath = [NSString stringWithUTF8String:manifest_path];
        NSString *mdir = [mpath stringByDeletingLastPathComponent];
        if (mdir.length == 0) mdir = @".";

        NSError *jerr = nil;
        NSData *jdata = [NSData dataWithContentsOfFile:mpath options:0 error:&jerr];
        if (!jdata) { fprintf(stderr, "FAIL read manifest %s\n", manifest_path); return 1; }
        NSDictionary *manifest = [NSJSONSerialization JSONObjectWithData:jdata options:0 error:&jerr];
        NSDictionary *shaders = manifest[@"shaders"];
        if (!shaders) { fprintf(stderr, "FAIL malformed manifest\n"); return 1; }

        NSDictionary *m_vs_main = shaders[@"vs_main"];
        NSDictionary *m_ps_tex  = shaders[@"ps_textured"];
        NSDictionary *m_ps_alt  = shaders[@"ps_alt"];
        NSDictionary *m_vs_mul  = shaders[@"vs_multi"];
        NSDictionary *m_ps_mul  = shaders[@"ps_blend_two_tex"];

        int vs_main_cb   = lookup_slot(m_vs_main, @"buffers", @"struct_name", @"SceneParams");
        int vs_main_vbuf = [m_vs_main[@"vertex_buffer_slot"] intValue];
        int ps_tex_t0    = lookup_slot(m_ps_tex, @"textures", @"name", @"g_tex");
        int ps_tex_s0    = lookup_slot(m_ps_tex, @"samplers", @"name", @"g_samp");
        int ps_alt_t0    = lookup_slot(m_ps_alt, @"textures", @"name", @"g_tex");
        int ps_alt_s0    = lookup_slot(m_ps_alt, @"samplers", @"name", @"g_samp");
        int vs_mul_mix   = lookup_slot(m_vs_mul, @"buffers", @"struct_name", @"MixParams");
        int vs_mul_tag   = lookup_slot(m_vs_mul, @"buffers", @"struct_name", @"TagParams");
        int vs_mul_vbuf  = [m_vs_mul[@"vertex_buffer_slot"] intValue];
        int ps_mul_tA    = lookup_slot(m_ps_mul, @"textures", @"name", @"g_tex_primary");
        int ps_mul_tB    = lookup_slot(m_ps_mul, @"textures", @"name", @"g_tex_secondary");
        int ps_mul_sA    = lookup_slot(m_ps_mul, @"samplers", @"name", @"g_samp_primary");
        int ps_mul_sB    = lookup_slot(m_ps_mul, @"samplers", @"name", @"g_samp_secondary");
        if (vs_main_cb < 0 || ps_tex_t0 < 0 || ps_tex_s0 < 0 || ps_alt_t0 < 0 || ps_alt_s0 < 0 ||
            vs_mul_mix < 0 || vs_mul_tag < 0 || ps_mul_tA < 0 || ps_mul_tB < 0 || ps_mul_sA < 0 || ps_mul_sB < 0) {
            fprintf(stderr, "FAIL missing reflected binding slot\n");
            return 1;
        }
        printf("Reflected bindings: vs_main(cb=%d,vbuf=%d) vs_multi(mix=%d,tag=%d,vbuf=%d) "
               "ps_blend(tA=%d,tB=%d,sA=%d,sB=%d)\n",
               vs_main_cb, vs_main_vbuf, vs_mul_mix, vs_mul_tag, vs_mul_vbuf,
               ps_mul_tA, ps_mul_tB, ps_mul_sA, ps_mul_sB);

        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) { fprintf(stderr, "BLOCKER: no Metal device available\n"); return 3; }
        printf("Metal device: %s\n", dev.name.UTF8String);

        NSError *neg_err = nil;
        if ([dev newLibraryWithSource:@"vertex float4 broken(" options:nil error:&neg_err] != nil) return 1;
        printf("Metal invalid-MSL negative check: PASS\n");

        id<MTLLibrary> l_vs_main = load_msl_from_manifest(dev, mdir, m_vs_main);
        id<MTLLibrary> l_ps_tex  = load_msl_from_manifest(dev, mdir, m_ps_tex);
        id<MTLLibrary> l_ps_alt  = load_msl_from_manifest(dev, mdir, m_ps_alt);
        id<MTLLibrary> l_vs_mul  = load_msl_from_manifest(dev, mdir, m_vs_mul);
        id<MTLLibrary> l_ps_mul  = load_msl_from_manifest(dev, mdir, m_ps_mul);
        if (!l_vs_main || !l_ps_tex || !l_ps_alt || !l_vs_mul || !l_ps_mul) return 3;

        id<MTLRenderPipelineState> pso_tex = make_pso(dev,
            [l_vs_main newFunctionWithName:@"vs_main"], [l_ps_tex newFunctionWithName:@"ps_textured"], vs_main_vbuf, NO);
        id<MTLRenderPipelineState> pso_alt = make_pso(dev,
            [l_vs_main newFunctionWithName:@"vs_main"], [l_ps_alt newFunctionWithName:@"ps_alt"], vs_main_vbuf, NO);
        id<MTLRenderPipelineState> pso_mul = make_pso(dev,
            [l_vs_mul newFunctionWithName:@"vs_multi"], [l_ps_mul newFunctionWithName:@"ps_blend_two_tex"], vs_mul_vbuf, NO);
        id<MTLRenderPipelineState> pso_mul_blend = make_pso(dev,
            [l_vs_mul newFunctionWithName:@"vs_multi"], [l_ps_mul newFunctionWithName:@"ps_blend_two_tex"], vs_mul_vbuf, YES);
        if (!pso_tex || !pso_alt || !pso_mul || !pso_mul_blend) return 3;

        MTLDepthStencilDescriptor *dd = [[MTLDepthStencilDescriptor alloc] init];
        dd.depthCompareFunction = MTLCompareFunctionLess; dd.depthWriteEnabled = YES;
        id<MTLDepthStencilState> dss = [dev newDepthStencilStateWithDescriptor:dd];
        id<MTLCommandQueue> queue = [dev newCommandQueue];
        MTLTextureDescriptor *ctd = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:TEX_W height:TEX_H mipmapped:NO];
        ctd.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead; ctd.storageMode = MTLStorageModeShared;
        id<MTLTexture> color_tex = [dev newTextureWithDescriptor:ctd];
        MTLTextureDescriptor *dtd = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float width:TEX_W height:TEX_H mipmapped:NO];
        dtd.usage = MTLTextureUsageRenderTarget; dtd.storageMode = MTLStorageModePrivate;
        id<MTLTexture> depth_tex = [dev newTextureWithDescriptor:dtd];
        MTLTextureDescriptor *ptd = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:4 height:4 mipmapped:NO];
        ptd.usage = MTLTextureUsageShaderRead; ptd.storageMode = MTLStorageModeShared;
        id<MTLTexture> tex_primary = [dev newTextureWithDescriptor:ptd];
        id<MTLTexture> tex_secondary = [dev newTextureWithDescriptor:ptd];
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        sd.minFilter = MTLSamplerMinMagFilterNearest; sd.magFilter = MTLSamplerMinMagFilterNearest;
        sd.sAddressMode = MTLSamplerAddressModeClampToEdge; sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
        id<MTLSamplerState> samp0 = [dev newSamplerStateWithDescriptor:sd];
        id<MTLSamplerState> samp1 = [dev newSamplerStateWithDescriptor:sd];
        if (!dss || !queue || !color_tex || !depth_tex || !tex_primary || !tex_secondary || !samp0 || !samp1) return 3;
        [tex_primary replaceRegion:MTLRegionMake2D(0, 0, 4, 4) mipmapLevel:0 withBytes:kTexPrimary bytesPerRow:16];
        [tex_secondary replaceRegion:MTLRegionMake2D(0, 0, 4, 4) mipmapLevel:0 withBytes:kTexSecondary bytesPerRow:16];

        X64MutInstance inst;
        char err[256] = {0};
        if (mb_instance_init_file(&inst, dll, err, sizeof(err)) != 0) {
            fprintf(stderr, "init failed: %s\n", err); return 2;
        }

        const uint8_t clear_u8[4] = { 10, 15, 25, 255 };
        uint8_t *gpu_px[6] = {0};
        uint8_t *ref_px = (uint8_t *)malloc(TEX_W * TEX_H * 4);
        float *ref_depth = (float *)malloc(TEX_W * TEX_H * sizeof(float));
        if (!ref_px || !ref_depth) { free(ref_px); free(ref_depth); mb_instance_free(&inst); return 2; }
        int fails = 0;

        MbIndexedHeader rh[2]; MbTexVertex rv[2][8]; uint16_t ri[2][12];
        id<MTLBuffer> vbufs[2] = {nil, nil}, ibufs[2] = {nil, nil};
        for (uint32_t s = 0; s < 2u; s++) {
            ref_build_indexed_scene(s, &rh[s], rv[s], ri[s]);
            uint8_t cbuf[512] = {0};
            IntegratedCall c = {0}; c.buffer = cbuf; c.buffer_size = sizeof(cbuf);
            c.arg[0] = s; c.arg[1] = INTEGRATED_BUFFER; c.arg[2] = sizeof(cbuf);
            mb_mb_build_indexed_scene(&inst, &c);
            const MbIndexedHeader *gh = NULL; const MbTexVertex *gv = NULL; const uint16_t *gi = NULL;
            if (validate_and_verify_guest_indexed(cbuf, c.rax, sizeof(cbuf), s, &rh[s], rv[s], ri[s], &gh, &gv, &gi, err, sizeof(err)) != 0) {
                fprintf(stderr, "FAIL scene %u verify: %s\n", s, err); fails++; continue;
            }
            vbufs[s] = [dev newBufferWithBytes:gv length:(NSUInteger)(gh->vertex_count * sizeof(MbTexVertex)) options:MTLResourceStorageModeShared];
            ibufs[s] = [dev newBufferWithBytes:gi length:(NSUInteger)(gh->index_count * sizeof(uint16_t)) options:MTLResourceStorageModeShared];
            if (!vbufs[s] || !ibufs[s]) fails++;
        }
        if (fails) { free(ref_px); free(ref_depth); mb_instance_free(&inst); return 1; }

        const SceneParamsCB cb0 = {{1.0f, 1.0f, 1.0f, 1.0f}, {0.8f, 0.6f, 1.0f, 1.0f}, {1.0f, 1.0f, 0.0f, 0.0f}};
        const SceneParamsCB cb_zoom = {{1.0f, 1.0f, 1.0f, 1.0f}, {0.8f, 0.6f, 1.0f, 1.0f}, {0.5f, 0.5f, 0.5f, 0.5f}};
        const MixParamsCB mix_op = {{0.5f, 0.75f, 0.0f, 0.0f}, {0.25f, 0.50f, 0.0f, 0.0f}};
        const MixParamsCB mix_bl = {{0.5f, 0.50f, 0.0f, 0.0f}, {0.25f, 0.50f, 0.0f, 0.0f}};
        const TagParamsCB tag_cb = {{1.0f, 1.0f, 1.0f, 1.0f}, {0.9f, 0.85f, 1.0f, 1.0f}};
        const char *pass_names[6] = {
            "scene0_ps_textured", "scene1_depth_flip", "scene0_ps_alt_bgr",
            "scene0_cb_uv_zoom", "scene0_multi_two_tex", "multi_draw_alpha_comp",
        };

        for (int p = 0; p < 6; p++) {
            MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
            rpd.colorAttachments[0].texture = color_tex;
            rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
            rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
            rpd.colorAttachments[0].clearColor = MTLClearColorMake(10.0/255.0, 15.0/255.0, 25.0/255.0, 1.0);
            rpd.depthAttachment.texture = depth_tex;
            rpd.depthAttachment.loadAction = MTLLoadActionClear;
            rpd.depthAttachment.storeAction = MTLStoreActionDontCare;
            rpd.depthAttachment.clearDepth = 1.0;

            id<MTLCommandBuffer> cmd = [queue commandBuffer];
            id<MTLRenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rpd];
            if (!cmd || !enc) { fails++; continue; }
            [enc setDepthStencilState:dss];
            for (uint32_t i = 0; i < TEX_W * TEX_H; i++) { memcpy(ref_px + i * 4, clear_u8, 4); ref_depth[i] = 1.0f; }

            if (p <= 3) {
                uint32_t s = (p == 1) ? 1u : 0u;
                const SceneParamsCB *cb = (p == 3) ? &cb_zoom : &cb0;
                int is_alt = (p == 2);
                id<MTLBuffer> cbb = [dev newBufferWithBytes:cb length:sizeof(SceneParamsCB) options:MTLResourceStorageModeShared];
                if (!cbb) { [enc endEncoding]; fails++; continue; }
                [enc setRenderPipelineState:(is_alt ? pso_alt : pso_tex)];
                [enc setVertexBuffer:cbb offset:0 atIndex:(NSUInteger)vs_main_cb];
                [enc setVertexBuffer:vbufs[s] offset:0 atIndex:(NSUInteger)vs_main_vbuf];
                [enc setFragmentTexture:tex_primary atIndex:(NSUInteger)(is_alt ? ps_alt_t0 : ps_tex_t0)];
                [enc setFragmentSamplerState:samp0 atIndex:(NSUInteger)(is_alt ? ps_alt_s0 : ps_tex_s0)];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[s] indexBufferOffset:0];
                cpu_draw(rv[s], ri[s], 12, cb->tint_a, cb->tint_b, cb->uv_scale_bias[0], cb->uv_scale_bias[1],
                         cb->uv_scale_bias[2], cb->uv_scale_bias[3], is_alt ? 1 : 0, 0, 0, 0, 1.0f, 0, ref_depth, ref_px);
            } else if (p == 4) {
                id<MTLBuffer> mb = [dev newBufferWithBytes:&mix_op length:sizeof(MixParamsCB) options:MTLResourceStorageModeShared];
                id<MTLBuffer> tb = [dev newBufferWithBytes:&tag_cb length:sizeof(TagParamsCB) options:MTLResourceStorageModeShared];
                if (!mb || !tb) { [enc endEncoding]; fails++; continue; }
                [enc setRenderPipelineState:pso_mul];
                [enc setVertexBuffer:mb offset:0 atIndex:(NSUInteger)vs_mul_mix];
                [enc setVertexBuffer:tb offset:0 atIndex:(NSUInteger)vs_mul_tag];
                [enc setVertexBuffer:vbufs[0] offset:0 atIndex:(NSUInteger)vs_mul_vbuf];
                [enc setFragmentTexture:tex_primary atIndex:(NSUInteger)ps_mul_tA];
                [enc setFragmentTexture:tex_secondary atIndex:(NSUInteger)ps_mul_tB];
                [enc setFragmentSamplerState:samp0 atIndex:(NSUInteger)ps_mul_sA];
                [enc setFragmentSamplerState:samp1 atIndex:(NSUInteger)ps_mul_sB];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[0] indexBufferOffset:0];
                cpu_draw(rv[0], ri[0], 12, tag_cb.tint0, tag_cb.tint1, 1, 1, 0, 0, 2,
                         mix_op.mix_ctrl[0], mix_op.uv_shift[0], mix_op.uv_shift[1], mix_op.mix_ctrl[1], 0, ref_depth, ref_px);
            } else {
                id<MTLBuffer> cbb = [dev newBufferWithBytes:&cb0 length:sizeof(SceneParamsCB) options:MTLResourceStorageModeShared];
                id<MTLBuffer> mb = [dev newBufferWithBytes:&mix_bl length:sizeof(MixParamsCB) options:MTLResourceStorageModeShared];
                id<MTLBuffer> tb = [dev newBufferWithBytes:&tag_cb length:sizeof(TagParamsCB) options:MTLResourceStorageModeShared];
                if (!cbb || !mb || !tb) { [enc endEncoding]; fails++; continue; }
                [enc setRenderPipelineState:pso_tex];
                [enc setVertexBuffer:cbb offset:0 atIndex:(NSUInteger)vs_main_cb];
                [enc setVertexBuffer:vbufs[0] offset:0 atIndex:(NSUInteger)vs_main_vbuf];
                [enc setFragmentTexture:tex_primary atIndex:(NSUInteger)ps_tex_t0];
                [enc setFragmentSamplerState:samp0 atIndex:(NSUInteger)ps_tex_s0];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[0] indexBufferOffset:0];
                cpu_draw(rv[0], ri[0], 12, cb0.tint_a, cb0.tint_b, 1, 1, 0, 0, 0, 0, 0, 0, 1.0f, 0, ref_depth, ref_px);

                [enc setRenderPipelineState:pso_mul_blend];
                [enc setVertexBuffer:mb offset:0 atIndex:(NSUInteger)vs_mul_mix];
                [enc setVertexBuffer:tb offset:0 atIndex:(NSUInteger)vs_mul_tag];
                [enc setVertexBuffer:vbufs[1] offset:0 atIndex:(NSUInteger)vs_mul_vbuf];
                [enc setFragmentTexture:tex_primary atIndex:(NSUInteger)ps_mul_tA];
                [enc setFragmentTexture:tex_secondary atIndex:(NSUInteger)ps_mul_tB];
                [enc setFragmentSamplerState:samp0 atIndex:(NSUInteger)ps_mul_sA];
                [enc setFragmentSamplerState:samp1 atIndex:(NSUInteger)ps_mul_sB];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[1] indexBufferOffset:0];
                cpu_draw(rv[1], ri[1], 12, tag_cb.tint0, tag_cb.tint1, 1, 1, 0, 0, 2,
                         mix_bl.mix_ctrl[0], mix_bl.uv_shift[0], mix_bl.uv_shift[1], mix_bl.mix_ctrl[1], 1, ref_depth, ref_px);
            }
            [enc endEncoding];
            [cmd commit];
            [cmd waitUntilCompleted];
            if (cmd.status != MTLCommandBufferStatusCompleted) {
                fprintf(stderr, "FAIL pass %d status=%ld\n", p, (long)cmd.status); fails++; continue;
            }
            gpu_px[p] = (uint8_t *)malloc(TEX_W * TEX_H * 4);
            if (!gpu_px[p]) { fails++; continue; }
            [color_tex getBytes:gpu_px[p] bytesPerRow:TEX_W * 4 fromRegion:MTLRegionMake2D(0, 0, TEX_W, TEX_H) mipmapLevel:0];

            RgbaDiff diff = compare_rgba(gpu_px[p], ref_px, TEX_W * TEX_H);
            const char *chn = (diff.max_channel == 0 ? "R" : diff.max_channel == 1 ? "G" : diff.max_channel == 2 ? "B" : diff.max_channel == 3 ? "A" : "-");
            /* Strict zero over-tolerance across ALL 6 passes:
             *   Passes 0..3: byte-exact (max_err == 0)
             *   Passes 4..5: <= 1 LSB float rounding ONLY (over_tol_px == 0, max_err <= 1)
             */
            int max_allow = (p <= 3) ? 0 : 1;
            int pass_ok = (diff.over_tol_px == 0u && diff.max_err <= max_allow);
            printf("Pass %d (%-21s): byte_diff_px=%u over_tol_px=%u max_err=%d(%s) [allow<=%d] %s\n",
                   p, pass_names[p], diff.byte_diff_px, diff.over_tol_px, diff.max_err, chn, max_allow,
                   pass_ok ? "PASS" : "FAIL");
            int pf = pass_ok ? 0 : 1;
            pf += probe_rgba("bg_clear",      gpu_px[p], ref_px,  4,   4, max_allow);
            pf += probe_rgba("q0_uv_tl",      gpu_px[p], ref_px, 27,  52, max_allow);
            pf += probe_rgba("q0_uv_br",      gpu_px[p], ref_px, 75, 100, max_allow);
            pf += probe_rgba("overlap_depth", gpu_px[p], ref_px, 64,  64, max_allow);
            pf += probe_rgba("q1_uv_tr",      gpu_px[p], ref_px, 99,  28, max_allow);
            /* Explicitly probe one of the formerly double-blended Pass-5 diagonal pixels (92, 35)! */
            if (p == 5) pf += probe_rgba("p5_diag(92,35)", gpu_px[p], ref_px, 92, 35, max_allow);
            fails += pf;
        }

        int pair_ok = 0;
        int pair_tot = compare_pass_pairs(gpu_px, 6, &pair_ok);
        printf("Distinct pass pairs: %d/%d\n", pair_ok, pair_tot);
        if (pair_ok != pair_tot) fails++;

        for (int p = 0; p < 6; p++) free(gpu_px[p]);
        free(ref_px); free(ref_depth);
        mb_instance_free(&inst);
        return (fails == 0) ? 0 : 1;
    }
}
