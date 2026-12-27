/* Headless Metal + independent pure-C CPU reference engine for ARM64 Render Test.
 * Zero AppKit/window/display/audio dependencies; zero hardcoded checkout paths.
 */
#import "render_engine.h"
#import <Metal/Metal.h>

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include TRANSLATED_H

#define MB_IDX_MAGIC 0x4D424931u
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
    float mix_ctrl[4];
    float uv_shift[4];
} MixParamsCB;

typedef struct TagParamsCB {
    float tint0[4];
    float tint1[4];
} TagParamsCB;

static const uint8_t kTexPrimary[4][4][4] = {
    { {255,  40,  40, 255}, {220,  80,  40, 255}, { 40, 255,  40, 255}, { 40, 220,  80, 255} },
    { {200,  20,  60, 255}, {180,  60,  20, 255}, { 20, 200,  60, 255}, { 60, 180,  20, 255} },
    { { 40,  40, 255, 255}, { 80,  40, 220, 255}, {255, 255,  40, 255}, {220, 220,  80, 255} },
    { { 20,  60, 200, 255}, { 60,  20, 180, 255}, {200, 200,  20, 255}, {255,   0, 255, 255} },
};

static const uint8_t kTexSecondary[4][4][4] = {
    { { 10, 240, 240, 255}, {240,  10, 240, 255}, {250, 120,  20, 255}, { 20, 120, 250, 255} },
    { {120, 250,  20, 255}, { 20,  40, 160, 255}, {240, 240, 240, 255}, { 30,  30,  30, 255} },
    { {255, 160, 100, 255}, { 60, 210, 140, 255}, {140,  60, 210, 255}, {200, 180,  90, 255} },
    { { 90,  20,  70, 255}, { 15, 190, 210, 255}, {190,  15,  90, 255}, { 50, 255, 160, 255} },
};

typedef struct RgbaDiff {
    uint32_t byte_diff_px;
    uint32_t over_tol_px;
    int max_err;
    int max_ch;
} RgbaDiff;

static RgbaDiff compare_rgba(const uint8_t *gpu, const uint8_t *ref, size_t pixels) {
    RgbaDiff d = {0, 0, 0, -1};
    if (!gpu || !ref) { d.over_tol_px = (uint32_t)pixels; d.max_err = 255; return d; }
    for (size_t i = 0; i < pixels; i++) {
        int pm = 0;
        for (int c = 0; c < 4; c++) {
            int e = abs((int)gpu[i * 4 + c] - (int)ref[i * 4 + c]);
            if (e > pm) pm = e;
            if (e > d.max_err) { d.max_err = e; d.max_ch = c; }
        }
        if (pm >= 1) d.byte_diff_px++;
        if (pm > TOL_LSB) d.over_tol_px++;
    }
    return d;
}

static int compare_pairs(const DemoPassResult *passes, int count, int *out_ok) {
    int ok = 0, tot = 0;
    for (int i = 0; i < count; i++) {
        for (int j = i + 1; j < count; j++) {
            tot++;
            if (!passes[i].gpu_rgba || !passes[j].gpu_rgba) continue;
            RgbaDiff pd = compare_rgba(passes[i].gpu_rgba, passes[j].gpu_rgba, DEMO_TEX_W * DEMO_TEX_H);
            if (pd.byte_diff_px > 500u) ok++;
        }
    }
    if (out_ok) *out_ok = ok;
    return tot;
}

static void run_self_tests(int *out_pass, int *out_total) {
    uint8_t base[16 * 4], mod[16 * 4];
    for (size_t i = 0; i < sizeof(base); i++) base[i] = (uint8_t)(i * 3u + 17u);
    int p = 0, t = 5;

    memcpy(mod, base, sizeof(base)); mod[4 * 4 + 3] += 1;
    RgbaDiff d1 = compare_rgba(mod, base, 16);
    if (d1.byte_diff_px == 1 && d1.over_tol_px == 0 && d1.max_err == 1 && d1.max_ch == 3) p++;

    memcpy(mod, base, sizeof(base)); mod[2 * 4 + 0] += 2;
    RgbaDiff d2 = compare_rgba(mod, base, 16);
    if (d2.byte_diff_px == 1 && d2.over_tol_px == 0 && d2.max_err == 2 && d2.max_ch == 0) p++;

    memcpy(mod, base, sizeof(base)); mod[7 * 4 + 1] += 3;
    RgbaDiff d3 = compare_rgba(mod, base, 16);
    if (d3.byte_diff_px == 1 && d3.over_tol_px == 1 && d3.max_err == 3 && d3.max_ch == 1) p++;

    uint8_t g_diag[4] = {24, 157, 85, 191}, b_diag[4] = {28, 175, 98, 159};
    RgbaDiff d4 = compare_rgba(g_diag, b_diag, 1);
    if (d4.over_tol_px == 1 && d4.max_err == 32 && d4.max_ch == 3) p++;

    DemoPassResult tmp[2]; memset(tmp, 0, sizeof(tmp)); tmp[0].gpu_rgba = base;
    int okp = 0, totp = compare_pairs(tmp, 2, &okp);
    if (totp == 1 && okp == 0) p++;

    *out_pass = p;
    *out_total = t;
}

static void ref_build_scene(uint32_t scene_id, MbIndexedHeader *hdr, MbTexVertex verts[8], uint16_t idx[12]) {
    hdr->magic = MB_IDX_MAGIC; hdr->scene_id = scene_id;
    hdr->vertex_count = 8u; hdr->index_count = 12u;
    hdr->vertex_stride = (uint32_t)sizeof(MbTexVertex); hdr->reserved = 0u;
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

static int verify_guest_indexed(const uint8_t *buf, uint64_t rlen, size_t cap,
                                uint32_t sid, const MbIndexedHeader *rh,
                                const MbTexVertex rv[8], const uint16_t ri[12],
                                const MbTexVertex **ov, const uint16_t **oi) {
    if (!buf || rlen > (uint64_t)cap || rlen < sizeof(MbIndexedHeader)) return -1;
    const MbIndexedHeader *h = (const MbIndexedHeader *)buf;
    if (h->magic != rh->magic || h->scene_id != sid || h->vertex_count != rh->vertex_count ||
        h->index_count != rh->index_count || h->vertex_stride != rh->vertex_stride) return -1;
    size_t vb = (size_t)h->vertex_count * sizeof(MbTexVertex);
    size_t ib = (size_t)h->index_count * sizeof(uint16_t);
    if (sizeof(MbIndexedHeader) + vb + ib > (size_t)rlen) return -1;
    const MbTexVertex *v = (const MbTexVertex *)(buf + sizeof(MbIndexedHeader));
    const uint16_t *idx = (const uint16_t *)(buf + sizeof(MbIndexedHeader) + vb);
    for (uint32_t k = 0; k < 8u; k++) {
        if (fabsf(v[k].x - rv[k].x) > 1e-5f || fabsf(v[k].y - rv[k].y) > 1e-5f ||
            fabsf(v[k].z - rv[k].z) > 1e-5f || fabsf(v[k].w - rv[k].w) > 1e-5f ||
            fabsf(v[k].u - rv[k].u) > 1e-5f || fabsf(v[k].v - rv[k].v) > 1e-5f ||
            v[k].tex_tint_tag != rv[k].tex_tint_tag) return -1;
    }
    if (memcmp(idx, ri, ib) != 0) return -1;
    *ov = v; *oi = idx;
    return 0;
}

static uint8_t to_u8(float x) {
    if (x <= 0.0f) return 0;
    if (x >= 1.0f) return 255;
    return (uint8_t)(x * 255.0f + 0.5f);
}

static void sample_tex(const uint8_t tex[4][4][4], float u, float v, float out[3]) {
    if (u < 0.0f) u = 0.0f; else if (u > 1.0f) u = 1.0f;
    if (v < 0.0f) v = 0.0f; else if (v > 1.0f) v = 1.0f;
    int tx = (int)(u * 4.0f); if (tx > 3) tx = 3;
    int ty = (int)(v * 4.0f); if (ty > 3) ty = 3;
    out[0] = tex[ty][tx][0] / 255.0f;
    out[1] = tex[ty][tx][1] / 255.0f;
    out[2] = tex[ty][tx][2] / 255.0f;
}

static double edge_fn(double ax, double ay, double bx, double by, double px, double py) {
    return (bx - ax) * (py - ay) - (by - ay) * (px - ax);
}

static int is_tl(double ax, double ay, double bx, double by) {
    double dx = bx - ax, dy = by - ay;
    return (dy == 0.0 && dx > 0.0) || (dy < 0.0);
}

static void cpu_draw(const MbTexVertex *verts, const uint16_t *idx, uint32_t icount,
                     const float ta[4], const float tb[4], float usx, float usy, float ubx, float uby,
                     int mode, float bf, float su, float sv, float oa, int comp,
                     float depth[DEMO_TEX_W * DEMO_TEX_H], uint8_t *out_px) {
    for (uint32_t t = 0; t < icount; t += 3) {
        const MbTexVertex *v0 = &verts[idx[t]], *v1 = &verts[idx[t + 1]], *v2 = &verts[idx[t + 2]];
        double x0 = ((double)v0->x * 0.5 + 0.5) * DEMO_TEX_W, y0 = (0.5 - (double)v0->y * 0.5) * DEMO_TEX_H;
        double x1 = ((double)v1->x * 0.5 + 0.5) * DEMO_TEX_W, y1 = (0.5 - (double)v1->y * 0.5) * DEMO_TEX_H;
        double x2 = ((double)v2->x * 0.5 + 0.5) * DEMO_TEX_W, y2 = (0.5 - (double)v2->y * 0.5) * DEMO_TEX_H;
        double area = edge_fn(x0, y0, x1, y1, x2, y2);
        if (fabs(area) < 1e-9) continue;
        if (area < 0.0) {
            const MbTexVertex *tv = v1; v1 = v2; v2 = tv;
            double tx = x1; x1 = x2; x2 = tx;
            double ty = y1; y1 = y2; y2 = ty;
            area = -area;
        }
        int tl0 = is_tl(x1, y1, x2, y2), tl1 = is_tl(x2, y2, x0, y0), tl2 = is_tl(x0, y0, x1, y1);
        double inv_a = 1.0 / area;
        int const_z = (v0->z == v1->z && v1->z == v2->z);
        const float *tint = (v0->tex_tint_tag == 0u) ? ta : tb;
        const double eps = 1e-9;

        for (uint32_t py = 0; py < DEMO_TEX_H; py++) {
            double cy = (double)py + 0.5;
            for (uint32_t px = 0; px < DEMO_TEX_W; px++) {
                double cx = (double)px + 0.5;
                double e0 = edge_fn(x1, y1, x2, y2, cx, cy);
                double e1 = edge_fn(x2, y2, x0, y0, cx, cy);
                double e2 = edge_fn(x0, y0, x1, y1, cx, cy);
                if (((e0 > eps) || (fabs(e0) <= eps && tl0)) &&
                    ((e1 > eps) || (fabs(e1) <= eps && tl1)) &&
                    ((e2 > eps) || (fabs(e2) <= eps && tl2))) {
                    float w0 = (float)(e0 * inv_a), w1 = (float)(e1 * inv_a), w2 = (float)(e2 * inv_a);
                    float z = const_z ? v0->z : (w0 * v0->z + w1 * v1->z + w2 * v2->z);
                    uint32_t pi = py * DEMO_TEX_W + px;
                    if (z < depth[pi]) {
                        depth[pi] = z;
                        float u = w0 * v0->u + w1 * v1->u + w2 * v2->u;
                        float v = w0 * v0->v + w1 * v1->v + w2 * v2->v;
                        float sr, sg, sb, sa;
                        if (mode == 0 || mode == 1) {
                            float tc[3];
                            sample_tex(kTexPrimary, u * usx + ubx, v * usy + uby, tc);
                            sr = (mode == 1 ? tc[2] : tc[0]) * tint[0];
                            sg = tc[1] * tint[1];
                            sb = (mode == 1 ? tc[0] : tc[2]) * tint[2];
                            sa = 1.0f;
                        } else {
                            float c0[3], c1[3];
                            sample_tex(kTexPrimary, u, v, c0);
                            sample_tex(kTexSecondary, u + su, v + sv, c1);
                            sr = (c0[0] * (1.0f - bf) + c1[0] * bf) * tint[0];
                            sg = (c0[1] * (1.0f - bf) + c1[1] * bf) * tint[1];
                            sb = (c0[2] * (1.0f - bf) + c1[2] * bf) * tint[2];
                            sa = oa;
                        }
                        uint8_t *p = out_px + pi * 4;
                        if (comp) {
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

static int lookup_slot(NSDictionary *shader, NSString *listKey, NSString *matchKey, NSString *want) {
    for (NSDictionary *item in shader[listKey]) {
        if ([item[matchKey] isEqualToString:want]) return [item[@"slot"] intValue];
    }
    return -1;
}

static id<MTLLibrary> load_msl(id<MTLDevice> dev, NSString *dir, NSDictionary *shader) {
    NSError *err = nil;
    NSString *full = [dir stringByAppendingPathComponent:shader[@"msl_path"]];
    NSString *src = [NSString stringWithContentsOfFile:full encoding:NSUTF8StringEncoding error:&err];
    if (!src) return nil;
    return [dev newLibraryWithSource:src options:nil error:&err];
}

static id<MTLRenderPipelineState> make_pso(id<MTLDevice> dev, id<MTLFunction> vs, id<MTLFunction> fs,
                                           int vbuf_slot, BOOL blend) {
    if (!vs || !fs) return nil;
    MTLVertexDescriptor *vd = [[MTLVertexDescriptor alloc] init];
    vd.attributes[0].format = MTLVertexFormatFloat4; vd.attributes[0].offset = 0;  vd.attributes[0].bufferIndex = (NSUInteger)vbuf_slot;
    vd.attributes[1].format = MTLVertexFormatFloat2; vd.attributes[1].offset = 16; vd.attributes[1].bufferIndex = (NSUInteger)vbuf_slot;
    vd.attributes[2].format = MTLVertexFormatUInt;   vd.attributes[2].offset = 24; vd.attributes[2].bufferIndex = (NSUInteger)vbuf_slot;
    vd.layouts[(NSUInteger)vbuf_slot].stride = sizeof(MbTexVertex);
    vd.layouts[(NSUInteger)vbuf_slot].stepFunction = MTLVertexStepFunctionPerVertex;

    MTLRenderPipelineDescriptor *pd = [[MTLRenderPipelineDescriptor alloc] init];
    pd.vertexFunction = vs; pd.fragmentFunction = fs; pd.vertexDescriptor = vd;
    pd.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA8Unorm;
    if (blend) {
        pd.colorAttachments[0].blendingEnabled = YES;
        pd.colorAttachments[0].rgbBlendOperation = MTLBlendOperationAdd;
        pd.colorAttachments[0].alphaBlendOperation = MTLBlendOperationAdd;
        pd.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorSourceAlpha;
        pd.colorAttachments[0].destinationRGBBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
        pd.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorSourceAlpha;
        pd.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
    }
    pd.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    NSError *err = nil;
    return [dev newRenderPipelineStateWithDescriptor:pd error:&err];
}

void demo_free_suite(DemoSuiteResult *r) {
    if (!r) return;
    for (int i = 0; i < DEMO_PASS_COUNT; i++) {
        free(r->passes[i].gpu_rgba); r->passes[i].gpu_rgba = NULL;
        free(r->passes[i].ref_rgba); r->passes[i].ref_rgba = NULL;
    }
}

int demo_run_suite(NSString *res_dir, DemoSuiteResult *out) {
    @autoreleasepool {
        memset(out, 0, sizeof(*out));
        static const char *kNames[DEMO_PASS_COUNT] = {
            "Scene 0 Textured", "Scene 1 Depth Flip", "Channel Swizzle (BGR)",
            "CBuffer UV Zoom", "Dual Texture + Alpha", "Multi-Draw Alpha Comp",
        };
        static const char *kDescs[DEMO_PASS_COUNT] = {
            "Indexed overlapping quads (z0=0.25 < z1=0.75), primary 4x4 asymmetric texture",
            "Same draw order with flipped depths (z1=0.25 < z0=0.75), proves Depth32Float rejection",
            "Distinct HLSL fragment shader (ps_alt) swapping R<->B channels on identical geometry",
            "HLSL cbuffer UV transform (scale=0.5, bias=0.5) zooming into bottom-right quadrant",
            "Moved HLSL bindings (b3/b5/t5/t9/s4/s7), 2 distinct textures, non-opaque alpha=0.75",
            "Two indexed draws in one pass composited with SourceAlpha / OneMinusSourceAlpha",
        };
        for (int i = 0; i < DEMO_PASS_COUNT; i++) {
            out->passes[i].name = kNames[i];
            out->passes[i].description = kDescs[i];
            out->passes[i].max_allow = (i <= 3) ? 0 : 1;
        }

        run_self_tests(&out->self_tests_passed, &out->self_tests_total);

        NSString *dll_path = [res_dir stringByAppendingPathComponent:@"fixture_scene.dll"];
        NSString *mpath = [res_dir stringByAppendingPathComponent:@"shaders_manifest.json"];
        NSData *jdata = [NSData dataWithContentsOfFile:mpath];
        if (!jdata) { snprintf(out->error_msg, sizeof(out->error_msg), "missing shaders_manifest.json"); return 1; }
        NSDictionary *manifest = [NSJSONSerialization JSONObjectWithData:jdata options:0 error:nil];
        NSDictionary *shaders = manifest[@"shaders"];
        if (!shaders) { snprintf(out->error_msg, sizeof(out->error_msg), "malformed manifest"); return 1; }

        NSDictionary *m_vsm = shaders[@"vs_main"], *m_pst = shaders[@"ps_textured"], *m_psa = shaders[@"ps_alt"];
        NSDictionary *m_vsl = shaders[@"vs_multi"], *m_psl = shaders[@"ps_blend_two_tex"];
        int vsm_cb = lookup_slot(m_vsm, @"buffers", @"struct_name", @"SceneParams");
        int vsm_vb = [m_vsm[@"vertex_buffer_slot"] intValue];
        int pst_t = lookup_slot(m_pst, @"textures", @"name", @"g_tex");
        int pst_s = lookup_slot(m_pst, @"samplers", @"name", @"g_samp");
        int psa_t = lookup_slot(m_psa, @"textures", @"name", @"g_tex");
        int psa_s = lookup_slot(m_psa, @"samplers", @"name", @"g_samp");
        int vsl_m = lookup_slot(m_vsl, @"buffers", @"struct_name", @"MixParams");
        int vsl_t = lookup_slot(m_vsl, @"buffers", @"struct_name", @"TagParams");
        int vsl_vb = [m_vsl[@"vertex_buffer_slot"] intValue];
        int psl_tA = lookup_slot(m_psl, @"textures", @"name", @"g_tex_primary");
        int psl_tB = lookup_slot(m_psl, @"textures", @"name", @"g_tex_secondary");
        int psl_sA = lookup_slot(m_psl, @"samplers", @"name", @"g_samp_primary");
        int psl_sB = lookup_slot(m_psl, @"samplers", @"name", @"g_samp_secondary");
        if (vsm_cb < 0 || pst_t < 0 || pst_s < 0 || psa_t < 0 || psa_s < 0 ||
            vsl_m < 0 || vsl_t < 0 || psl_tA < 0 || psl_tB < 0 || psl_sA < 0 || psl_sB < 0) {
            snprintf(out->error_msg, sizeof(out->error_msg), "missing reflected binding"); return 1;
        }
        snprintf(out->bindings_summary, sizeof(out->bindings_summary),
                 "vs_main(cb=%d,vb=%d) vs_multi(mix=%d,tag=%d,vb=%d) ps_blend(t=%d,%d s=%d,%d)",
                 vsm_cb, vsm_vb, vsl_m, vsl_t, vsl_vb, psl_tA, psl_tB, psl_sA, psl_sB);

        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) { snprintf(out->error_msg, sizeof(out->error_msg), "no Metal device"); return 3; }
        snprintf(out->device_name, sizeof(out->device_name), "%s", dev.name.UTF8String);

        NSError *neg_err = nil;
        out->invalid_msl_rejected = ([dev newLibraryWithSource:@"vertex float4 broken(" options:nil error:&neg_err] == nil);

        id<MTLLibrary> lvsm = load_msl(dev, res_dir, m_vsm);
        id<MTLLibrary> lpst = load_msl(dev, res_dir, m_pst);
        id<MTLLibrary> lpsa = load_msl(dev, res_dir, m_psa);
        id<MTLLibrary> lvsl = load_msl(dev, res_dir, m_vsl);
        id<MTLLibrary> lpsl = load_msl(dev, res_dir, m_psl);
        if (!lvsm || !lpst || !lpsa || !lvsl || !lpsl) {
            snprintf(out->error_msg, sizeof(out->error_msg), "failed compiling bundled MSL"); return 3;
        }
        id<MTLRenderPipelineState> pso_tex = make_pso(dev, [lvsm newFunctionWithName:@"vs_main"], [lpst newFunctionWithName:@"ps_textured"], vsm_vb, NO);
        id<MTLRenderPipelineState> pso_alt = make_pso(dev, [lvsm newFunctionWithName:@"vs_main"], [lpsa newFunctionWithName:@"ps_alt"], vsm_vb, NO);
        id<MTLRenderPipelineState> pso_mul = make_pso(dev, [lvsl newFunctionWithName:@"vs_multi"], [lpsl newFunctionWithName:@"ps_blend_two_tex"], vsl_vb, NO);
        id<MTLRenderPipelineState> pso_mbl = make_pso(dev, [lvsl newFunctionWithName:@"vs_multi"], [lpsl newFunctionWithName:@"ps_blend_two_tex"], vsl_vb, YES);
        if (!pso_tex || !pso_alt || !pso_mul || !pso_mbl) {
            snprintf(out->error_msg, sizeof(out->error_msg), "failed creating Metal PSO"); return 3;
        }

        MTLDepthStencilDescriptor *dd = [[MTLDepthStencilDescriptor alloc] init];
        dd.depthCompareFunction = MTLCompareFunctionLess; dd.depthWriteEnabled = YES;
        id<MTLDepthStencilState> dss = [dev newDepthStencilStateWithDescriptor:dd];
        id<MTLCommandQueue> queue = [dev newCommandQueue];
        MTLTextureDescriptor *ctd = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:DEMO_TEX_W height:DEMO_TEX_H mipmapped:NO];
        ctd.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead; ctd.storageMode = MTLStorageModeShared;
        id<MTLTexture> color_tex = [dev newTextureWithDescriptor:ctd];
        MTLTextureDescriptor *dtd = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float width:DEMO_TEX_W height:DEMO_TEX_H mipmapped:NO];
        dtd.usage = MTLTextureUsageRenderTarget; dtd.storageMode = MTLStorageModePrivate;
        id<MTLTexture> depth_tex = [dev newTextureWithDescriptor:dtd];
        MTLTextureDescriptor *ptd = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:4 height:4 mipmapped:NO];
        ptd.usage = MTLTextureUsageShaderRead; ptd.storageMode = MTLStorageModeShared;
        id<MTLTexture> texA = [dev newTextureWithDescriptor:ptd];
        id<MTLTexture> texB = [dev newTextureWithDescriptor:ptd];
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        sd.minFilter = MTLSamplerMinMagFilterNearest; sd.magFilter = MTLSamplerMinMagFilterNearest;
        sd.sAddressMode = MTLSamplerAddressModeClampToEdge; sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
        id<MTLSamplerState> s0 = [dev newSamplerStateWithDescriptor:sd];
        id<MTLSamplerState> s1 = [dev newSamplerStateWithDescriptor:sd];
        if (!dss || !queue || !color_tex || !depth_tex || !texA || !texB || !s0 || !s1) {
            snprintf(out->error_msg, sizeof(out->error_msg), "Metal resource allocation failed"); return 3;
        }
        [texA replaceRegion:MTLRegionMake2D(0, 0, 4, 4) mipmapLevel:0 withBytes:kTexPrimary bytesPerRow:16];
        [texB replaceRegion:MTLRegionMake2D(0, 0, 4, 4) mipmapLevel:0 withBytes:kTexSecondary bytesPerRow:16];

        X64MutInstance inst;
        char err[256] = {0};
        if (mb_instance_init_file(&inst, dll_path.UTF8String, err, sizeof(err)) != 0) {
            snprintf(out->error_msg, sizeof(out->error_msg), "guest init failed: %s", err); return 2;
        }

        MbIndexedHeader rh[2]; MbTexVertex rv[2][8]; uint16_t ri[2][12];
        id<MTLBuffer> vbufs[2] = {nil, nil}, ibufs[2] = {nil, nil};
        for (uint32_t s = 0; s < 2u; s++) {
            ref_build_scene(s, &rh[s], rv[s], ri[s]);
            uint8_t cbuf[512] = {0};
            IntegratedCall c = {0}; c.buffer = cbuf; c.buffer_size = sizeof(cbuf);
            c.arg[0] = s; c.arg[1] = INTEGRATED_BUFFER; c.arg[2] = sizeof(cbuf);
            mb_mb_build_indexed_scene(&inst, &c);
            const MbTexVertex *gv = NULL; const uint16_t *gi = NULL;
            if (verify_guest_indexed(cbuf, c.rax, sizeof(cbuf), s, &rh[s], rv[s], ri[s], &gv, &gi) != 0) {
                mb_instance_free(&inst);
                snprintf(out->error_msg, sizeof(out->error_msg), "guest geometry mismatch scene %u", s); return 1;
            }
            vbufs[s] = [dev newBufferWithBytes:gv length:8 * sizeof(MbTexVertex) options:MTLResourceStorageModeShared];
            ibufs[s] = [dev newBufferWithBytes:gi length:12 * sizeof(uint16_t) options:MTLResourceStorageModeShared];
            if (!vbufs[s] || !ibufs[s]) { mb_instance_free(&inst); return 3; }
        }

        const uint8_t clr[4] = {10, 15, 25, 255};
        const SceneParamsCB cb0 = {{1.0f, 1.0f, 1.0f, 1.0f}, {0.8f, 0.6f, 1.0f, 1.0f}, {1.0f, 1.0f, 0.0f, 0.0f}};
        const SceneParamsCB cbz = {{1.0f, 1.0f, 1.0f, 1.0f}, {0.8f, 0.6f, 1.0f, 1.0f}, {0.5f, 0.5f, 0.5f, 0.5f}};
        const MixParamsCB mxo = {{0.5f, 0.75f, 0.0f, 0.0f}, {0.25f, 0.50f, 0.0f, 0.0f}};
        const MixParamsCB mxb = {{0.5f, 0.50f, 0.0f, 0.0f}, {0.25f, 0.50f, 0.0f, 0.0f}};
        const TagParamsCB tcb = {{1.0f, 1.0f, 1.0f, 1.0f}, {0.9f, 0.85f, 1.0f, 1.0f}};

        float *depth = (float *)malloc(DEMO_TEX_W * DEMO_TEX_H * sizeof(float));
        if (!depth) { mb_instance_free(&inst); return 2; }
        int fails = 0;

        for (int p = 0; p < DEMO_PASS_COUNT; p++) {
            size_t nbytes = DEMO_TEX_W * DEMO_TEX_H * 4;
            out->passes[p].gpu_rgba = (uint8_t *)malloc(nbytes);
            out->passes[p].ref_rgba = (uint8_t *)malloc(nbytes);
            if (!out->passes[p].gpu_rgba || !out->passes[p].ref_rgba) { fails++; continue; }
            for (uint32_t i = 0; i < DEMO_TEX_W * DEMO_TEX_H; i++) {
                memcpy(out->passes[p].ref_rgba + i * 4, clr, 4); depth[i] = 1.0f;
            }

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

            if (p <= 3) {
                uint32_t s = (p == 1) ? 1u : 0u;
                const SceneParamsCB *cb = (p == 3) ? &cbz : &cb0;
                int alt = (p == 2);
                id<MTLBuffer> cbb = [dev newBufferWithBytes:cb length:sizeof(SceneParamsCB) options:MTLResourceStorageModeShared];
                [enc setRenderPipelineState:(alt ? pso_alt : pso_tex)];
                [enc setVertexBuffer:cbb offset:0 atIndex:(NSUInteger)vsm_cb];
                [enc setVertexBuffer:vbufs[s] offset:0 atIndex:(NSUInteger)vsm_vb];
                [enc setFragmentTexture:texA atIndex:(NSUInteger)(alt ? psa_t : pst_t)];
                [enc setFragmentSamplerState:s0 atIndex:(NSUInteger)(alt ? psa_s : pst_s)];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[s] indexBufferOffset:0];
                cpu_draw(rv[s], ri[s], 12, cb->tint_a, cb->tint_b, cb->uv_scale_bias[0], cb->uv_scale_bias[1],
                         cb->uv_scale_bias[2], cb->uv_scale_bias[3], alt ? 1 : 0, 0, 0, 0, 1.0f, 0, depth, out->passes[p].ref_rgba);
            } else if (p == 4) {
                id<MTLBuffer> mb = [dev newBufferWithBytes:&mxo length:sizeof(MixParamsCB) options:MTLResourceStorageModeShared];
                id<MTLBuffer> tb = [dev newBufferWithBytes:&tcb length:sizeof(TagParamsCB) options:MTLResourceStorageModeShared];
                [enc setRenderPipelineState:pso_mul];
                [enc setVertexBuffer:mb offset:0 atIndex:(NSUInteger)vsl_m];
                [enc setVertexBuffer:tb offset:0 atIndex:(NSUInteger)vsl_t];
                [enc setVertexBuffer:vbufs[0] offset:0 atIndex:(NSUInteger)vsl_vb];
                [enc setFragmentTexture:texA atIndex:(NSUInteger)psl_tA];
                [enc setFragmentTexture:texB atIndex:(NSUInteger)psl_tB];
                [enc setFragmentSamplerState:s0 atIndex:(NSUInteger)psl_sA];
                [enc setFragmentSamplerState:s1 atIndex:(NSUInteger)psl_sB];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[0] indexBufferOffset:0];
                cpu_draw(rv[0], ri[0], 12, tcb.tint0, tcb.tint1, 1, 1, 0, 0, 2,
                         mxo.mix_ctrl[0], mxo.uv_shift[0], mxo.uv_shift[1], mxo.mix_ctrl[1], 0, depth, out->passes[p].ref_rgba);
            } else {
                id<MTLBuffer> cbb = [dev newBufferWithBytes:&cb0 length:sizeof(SceneParamsCB) options:MTLResourceStorageModeShared];
                id<MTLBuffer> mb = [dev newBufferWithBytes:&mxb length:sizeof(MixParamsCB) options:MTLResourceStorageModeShared];
                id<MTLBuffer> tb = [dev newBufferWithBytes:&tcb length:sizeof(TagParamsCB) options:MTLResourceStorageModeShared];
                [enc setRenderPipelineState:pso_tex];
                [enc setVertexBuffer:cbb offset:0 atIndex:(NSUInteger)vsm_cb];
                [enc setVertexBuffer:vbufs[0] offset:0 atIndex:(NSUInteger)vsm_vb];
                [enc setFragmentTexture:texA atIndex:(NSUInteger)pst_t];
                [enc setFragmentSamplerState:s0 atIndex:(NSUInteger)pst_s];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[0] indexBufferOffset:0];
                cpu_draw(rv[0], ri[0], 12, cb0.tint_a, cb0.tint_b, 1, 1, 0, 0, 0, 0, 0, 0, 1.0f, 0, depth, out->passes[p].ref_rgba);

                [enc setRenderPipelineState:pso_mbl];
                [enc setVertexBuffer:mb offset:0 atIndex:(NSUInteger)vsl_m];
                [enc setVertexBuffer:tb offset:0 atIndex:(NSUInteger)vsl_t];
                [enc setVertexBuffer:vbufs[1] offset:0 atIndex:(NSUInteger)vsl_vb];
                [enc setFragmentTexture:texA atIndex:(NSUInteger)psl_tA];
                [enc setFragmentTexture:texB atIndex:(NSUInteger)psl_tB];
                [enc setFragmentSamplerState:s0 atIndex:(NSUInteger)psl_sA];
                [enc setFragmentSamplerState:s1 atIndex:(NSUInteger)psl_sB];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:12 indexType:MTLIndexTypeUInt16 indexBuffer:ibufs[1] indexBufferOffset:0];
                cpu_draw(rv[1], ri[1], 12, tcb.tint0, tcb.tint1, 1, 1, 0, 0, 2,
                         mxb.mix_ctrl[0], mxb.uv_shift[0], mxb.uv_shift[1], mxb.mix_ctrl[1], 1, depth, out->passes[p].ref_rgba);
            }
            [enc endEncoding];
            [cmd commit];
            [cmd waitUntilCompleted];
            if (cmd.status != MTLCommandBufferStatusCompleted) { fails++; continue; }
            [color_tex getBytes:out->passes[p].gpu_rgba bytesPerRow:DEMO_TEX_W * 4
                     fromRegion:MTLRegionMake2D(0, 0, DEMO_TEX_W, DEMO_TEX_H) mipmapLevel:0];

            RgbaDiff d = compare_rgba(out->passes[p].gpu_rgba, out->passes[p].ref_rgba, DEMO_TEX_W * DEMO_TEX_H);
            out->passes[p].byte_diff_px = d.byte_diff_px;
            out->passes[p].over_tol_px = d.over_tol_px;
            out->passes[p].max_err = d.max_err;
            out->passes[p].max_channel = (d.max_ch == 0 ? 'R' : d.max_ch == 1 ? 'G' : d.max_ch == 2 ? 'B' : d.max_ch == 3 ? 'A' : '-');
            out->passes[p].passed = (d.over_tol_px == 0u && d.max_err <= out->passes[p].max_allow);
            if (!out->passes[p].passed) fails++;
        }

        out->total_pairs = compare_pairs(out->passes, DEMO_PASS_COUNT, &out->distinct_pairs);
        out->all_passed = (fails == 0 &&
                           out->self_tests_passed == out->self_tests_total &&
                           out->invalid_msl_rejected &&
                           out->distinct_pairs == out->total_pairs);
        free(depth);
        mb_instance_free(&inst);
        return out->all_passed ? 0 : 1;
    }
}
