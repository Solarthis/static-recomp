/* Native macOS Objective-C/Metal offscreen renderer host for static-recomp/metal-bridge/.
 *
 * 1. Validates guest reported byte length against actual output buffer capacity BEFORE
 *    any payload access (including 64-bit c.rax overflow/wraparound).
 * 2. Independently computes expected geometry/colors/headers from MbParams in pure C,
 *    verifies guest output matches (with negative perturbation self-test), and drives
 *    the CPU reference rasterizer from the INDEPENDENT geometry (never guest bytes).
 * 3. Handles missing/NULL frames and Metal allocation/command/encoder failures gracefully.
 * 4. Runs the prior 4-frame transformed/colored render test AND an indexed, textured,
 *    depth-tested overlapping 2-quad scene with deterministic known pixel probes.
 */
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <CommonCrypto/CommonDigest.h>

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include TRANSLATED_H

#define MB_MAGIC 0x4D425631u
#define MB_IDX_MAGIC 0x4D424931u
#define MB_MAX_VERTS 64u
#define MB_MAX_INDICES 192u
#define TEX_W 128u
#define TEX_H 128u

typedef struct MbParams {
    float tx, ty, sx, sy, cos_a, sin_a;
    float r0, g0, b0, a0;
    uint32_t frame_id;
    uint32_t tri_count;
} MbParams;

typedef struct MbDrawHeader {
    uint32_t magic;
    uint32_t frame_id;
    uint32_t vertex_count;
    uint32_t stride;
} MbDrawHeader;

typedef struct MbVertex {
    float x, y, z, w;
    float r, g, b, a;
} MbVertex;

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

_Static_assert(sizeof(MbParams) == 48, "MbParams layout");
_Static_assert(sizeof(MbDrawHeader) == 16, "MbDrawHeader layout");
_Static_assert(sizeof(MbVertex) == 32, "MbVertex layout");
_Static_assert(sizeof(MbIndexedHeader) == 24, "MbIndexedHeader layout");
_Static_assert(sizeof(MbTexVertex) == 32, "MbTexVertex layout");

static NSString *const kMSLSource = @
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "struct MbVertexIn { float4 pos; float4 col; };\n"
    "struct VSOut { float4 position [[position]]; float4 color; };\n"
    "vertex VSOut mb_vs(uint vid [[vertex_id]], const device MbVertexIn *verts [[buffer(0)]]) {\n"
    "    VSOut o; o.position = verts[vid].pos; o.color = verts[vid].col; return o;\n"
    "}\n"
    "fragment float4 mb_fs(VSOut in [[stage_in]]) { return in.color; }\n"
    "\n"
    "struct MbTexVertexIn { float4 pos; float2 uv; uint tag; uint pad; };\n"
    "struct TexVSOut { float4 position [[position]]; float2 uv; uint tag [[flat]]; };\n"
    "vertex TexVSOut mb_tex_vs(uint vid [[vertex_id]], const device MbTexVertexIn *verts [[buffer(0)]]) {\n"
    "    TexVSOut o; o.position = verts[vid].pos; o.uv = verts[vid].uv; o.tag = verts[vid].tag; return o;\n"
    "}\n"
    "fragment float4 mb_tex_fs(TexVSOut in [[stage_in]], texture2d<float> tex [[texture(0)]]) {\n"
    "    constexpr sampler s(coord::normalized, address::clamp_to_edge, filter::nearest);\n"
    "    float4 c = tex.sample(s, in.uv);\n"
    "    if (in.tag == 0u) return float4(c.r, c.g * 0.5, c.b * 0.5, 1.0);\n"
    "    return float4(c.r * 0.5, c.g * 0.5, c.b, 1.0);\n"
    "}\n";

/* ---- Strict native host-boundary validators ---- */
static int mb_validate_draw(const uint8_t *buf, uint64_t reported_len, size_t buf_cap,
                            uint32_t max_verts, const MbDrawHeader **out_hdr,
                            const MbVertex **out_verts, char *err, size_t errcap) {
    if (!buf || reported_len > (uint64_t)buf_cap) {
        snprintf(err, errcap, "reported length %llu exceeds actual buffer capacity %zu",
                 (unsigned long long)reported_len, buf_cap);
        return -1;
    }
    size_t buf_len = (size_t)reported_len;
    if (buf_len < sizeof(MbDrawHeader)) {
        snprintf(err, errcap, "draw buffer smaller than header");
        return -1;
    }
    const MbDrawHeader *hdr = (const MbDrawHeader *)buf;
    if (hdr->magic != MB_MAGIC) {
        snprintf(err, errcap, "bad draw magic 0x%08x", hdr->magic);
        return -1;
    }
    if (hdr->stride != sizeof(MbVertex)) {
        snprintf(err, errcap, "bad vertex stride %u", hdr->stride);
        return -1;
    }
    if (hdr->vertex_count == 0 || hdr->vertex_count > max_verts || (hdr->vertex_count % 3u) != 0u) {
        snprintf(err, errcap, "invalid vertex_count %u", hdr->vertex_count);
        return -1;
    }
    size_t avail_verts = (buf_len - sizeof(MbDrawHeader)) / sizeof(MbVertex);
    if ((size_t)hdr->vertex_count > avail_verts) {
        snprintf(err, errcap, "truncated vertex payload (%u verts, %zu avail)",
                 hdr->vertex_count, avail_verts);
        return -1;
    }
    const MbVertex *verts = (const MbVertex *)(buf + sizeof(MbDrawHeader));
    for (uint32_t i = 0; i < hdr->vertex_count; i++) {
        const MbVertex *v = &verts[i];
        if (!isfinite(v->x) || !isfinite(v->y) || !isfinite(v->z) || !isfinite(v->w)) {
            snprintf(err, errcap, "non-finite position at vertex %u", i);
            return -1;
        }
        if (v->w <= 0.0f || fabsf(v->x) > 2.0f || fabsf(v->y) > 2.0f || fabsf(v->z) > 1.0f) {
            snprintf(err, errcap, "out-of-bounds clip position at vertex %u", i);
            return -1;
        }
        if (!isfinite(v->r) || !isfinite(v->g) || !isfinite(v->b) || !isfinite(v->a) ||
            v->r < 0.0f || v->r > 1.0f || v->g < 0.0f || v->g > 1.0f ||
            v->b < 0.0f || v->b > 1.0f || v->a < 0.0f || v->a > 1.0f) {
            snprintf(err, errcap, "invalid color channel at vertex %u", i);
            return -1;
        }
    }
    if (out_hdr) *out_hdr = hdr;
    if (out_verts) *out_verts = verts;
    return 0;
}

static int mb_validate_indexed(const uint8_t *buf, uint64_t reported_len, size_t buf_cap,
                               const MbIndexedHeader **out_hdr,
                               const MbTexVertex **out_verts,
                               const uint16_t **out_idx,
                               char *err, size_t errcap) {
    if (!buf || reported_len > (uint64_t)buf_cap) {
        snprintf(err, errcap, "indexed reported length %llu exceeds capacity %zu",
                 (unsigned long long)reported_len, buf_cap);
        return -1;
    }
    size_t len = (size_t)reported_len;
    if (len < sizeof(MbIndexedHeader)) {
        snprintf(err, errcap, "indexed buffer smaller than header");
        return -1;
    }
    const MbIndexedHeader *hdr = (const MbIndexedHeader *)buf;
    if (hdr->magic != MB_IDX_MAGIC || hdr->vertex_stride != sizeof(MbTexVertex)) {
        snprintf(err, errcap, "bad indexed header magic/stride");
        return -1;
    }
    if (hdr->vertex_count == 0 || hdr->vertex_count > MB_MAX_VERTS ||
        hdr->index_count == 0 || hdr->index_count > MB_MAX_INDICES || (hdr->index_count % 3u) != 0u) {
        snprintf(err, errcap, "invalid indexed counts v=%u i=%u", hdr->vertex_count, hdr->index_count);
        return -1;
    }
    size_t vbytes = (size_t)hdr->vertex_count * sizeof(MbTexVertex);
    size_t ibytes = (size_t)hdr->index_count * sizeof(uint16_t);
    if (vbytes > len - sizeof(MbIndexedHeader) || ibytes > len - sizeof(MbIndexedHeader) - vbytes) {
        snprintf(err, errcap, "truncated indexed payload");
        return -1;
    }
    const MbTexVertex *verts = (const MbTexVertex *)(buf + sizeof(MbIndexedHeader));
    const uint16_t *idx = (const uint16_t *)(buf + sizeof(MbIndexedHeader) + vbytes);
    for (uint32_t i = 0; i < hdr->vertex_count; i++) {
        const MbTexVertex *v = &verts[i];
        if (!isfinite(v->x) || !isfinite(v->y) || !isfinite(v->z) || !isfinite(v->w) ||
            !isfinite(v->u) || !isfinite(v->v) || v->w <= 0.0f ||
            fabsf(v->x) > 1.5f || fabsf(v->y) > 1.5f || v->z < 0.0f || v->z > 1.0f ||
            v->u < 0.0f || v->u > 1.0f || v->v < 0.0f || v->v > 1.0f || v->tex_tint_tag > 1u) {
            snprintf(err, errcap, "invalid tex vertex %u", i);
            return -1;
        }
    }
    for (uint32_t i = 0; i < hdr->index_count; i++) {
        if (idx[i] >= hdr->vertex_count) {
            snprintf(err, errcap, "index %u out of range (%u >= %u)", i, idx[i], hdr->vertex_count);
            return -1;
        }
    }
    if (out_hdr) *out_hdr = hdr;
    if (out_verts) *out_verts = verts;
    if (out_idx) *out_idx = idx;
    return 0;
}

/* ---- Independent native scalar reference geometry & color computation ---- */
static float ref_clamp01(float v) {
    if (v < 0.0f) return 0.0f;
    if (v > 1.0f) return 1.0f;
    return v;
}

static void ref_build_scene(const MbParams *p, MbDrawHeader *hdr, MbVertex *verts) {
    static const float k_tri0[3][4] = {
        {  0.00f,  0.65f, 0.0f, 1.0f },
        { -0.60f, -0.50f, 0.0f, 1.0f },
        {  0.60f, -0.50f, 0.0f, 1.0f },
    };
    static const float k_tri1[3][4] = {
        {  0.25f,  0.75f, 0.0f, 1.0f },
        {  0.75f,  0.75f, 0.0f, 1.0f },
        {  0.55f,  0.20f, 0.0f, 1.0f },
    };
    uint32_t vcount = p->tri_count * 3u;
    hdr->magic = MB_MAGIC;
    hdr->frame_id = p->frame_id;
    hdr->vertex_count = vcount;
    hdr->stride = (uint32_t)sizeof(MbVertex);
    for (uint32_t i = 0; i < 3u; i++) {
        float x = k_tri0[i][0] * p->sx;
        float y = k_tri0[i][1] * p->sy;
        verts[i].x = x * p->cos_a - y * p->sin_a + p->tx;
        verts[i].y = x * p->sin_a + y * p->cos_a + p->ty;
        verts[i].z = k_tri0[i][2];
        verts[i].w = k_tri0[i][3];
        verts[i].r = ref_clamp01(p->r0 + (float)(i % 3u) * 0.10f);
        verts[i].g = ref_clamp01(p->g0 + (float)((i + 1u) % 3u) * 0.08f);
        verts[i].b = ref_clamp01(p->b0 + (float)((i + 2u) % 3u) * 0.08f);
        verts[i].a = ref_clamp01(p->a0);
    }
    if (p->tri_count == 2u) {
        for (uint32_t i = 0; i < 3u; i++) {
            uint32_t vi = 3u + i;
            verts[vi].x = k_tri1[i][0] + p->tx;
            verts[vi].y = k_tri1[i][1] + p->ty;
            verts[vi].z = 0.0f;
            verts[vi].w = 1.0f;
            verts[vi].r = ref_clamp01(p->r0 + (float)(vi % 3u) * 0.10f);
            verts[vi].g = ref_clamp01(p->g0 + (float)((vi + 1u) % 3u) * 0.08f);
            verts[vi].b = ref_clamp01(p->b0 + (float)((vi + 2u) % 3u) * 0.08f);
            verts[vi].a = ref_clamp01(p->a0);
        }
    }
}

static int mb_verify_against_ref(const MbDrawHeader *got_h, const MbVertex *got_v,
                                 const MbDrawHeader *ref_h, const MbVertex *ref_v,
                                 char *err, size_t errcap) {
    if (got_h->magic != ref_h->magic || got_h->frame_id != ref_h->frame_id ||
        got_h->vertex_count != ref_h->vertex_count || got_h->stride != ref_h->stride) {
        snprintf(err, errcap, "header mismatch (got frame=%u verts=%u, exp frame=%u verts=%u)",
                 got_h->frame_id, got_h->vertex_count, ref_h->frame_id, ref_h->vertex_count);
        return -1;
    }
    const float eps = 1e-5f;
    for (uint32_t i = 0; i < ref_h->vertex_count; i++) {
        const MbVertex *g = &got_v[i], *r = &ref_v[i];
        if (fabsf(g->x - r->x) > eps || fabsf(g->y - r->y) > eps ||
            fabsf(g->z - r->z) > eps || fabsf(g->w - r->w) > eps) {
            snprintf(err, errcap, "position mismatch at vertex %u", i);
            return -1;
        }
        if (fabsf(g->r - r->r) > eps || fabsf(g->g - r->g) > eps ||
            fabsf(g->b - r->b) > eps || fabsf(g->a - r->a) > eps) {
            snprintf(err, errcap, "color mismatch at vertex %u", i);
            return -1;
        }
    }
    return 0;
}

typedef struct FrameStats {
    uint32_t lit_pixels;
    uint32_t min_x, max_x, min_y, max_y;
    double cx, cy;
    double mean_r, mean_g, mean_b;
    uint8_t sha256[32];
} FrameStats;

static uint8_t to_unorm8(float v) {
    if (v <= 0.0f) return 0;
    if (v >= 1.0f) return 255;
    return (uint8_t)(v * 255.0f + 0.5f);
}

static void cpu_raster_ref(const MbVertex *verts, uint32_t vcount,
                           const float clear_rgba[4], uint8_t *out_px) {
    uint8_t clr[4] = {
        to_unorm8(clear_rgba[0]), to_unorm8(clear_rgba[1]),
        to_unorm8(clear_rgba[2]), to_unorm8(clear_rgba[3]),
    };
    for (uint32_t i = 0; i < TEX_W * TEX_H; i++) memcpy(out_px + i * 4, clr, 4);
    for (uint32_t t = 0; t < vcount; t += 3) {
        const MbVertex *v0 = &verts[t], *v1 = &verts[t + 1], *v2 = &verts[t + 2];
        float x0 = (v0->x * 0.5f + 0.5f) * TEX_W, y0 = (0.5f - v0->y * 0.5f) * TEX_H;
        float x1 = (v1->x * 0.5f + 0.5f) * TEX_W, y1 = (0.5f - v1->y * 0.5f) * TEX_H;
        float x2 = (v2->x * 0.5f + 0.5f) * TEX_W, y2 = (0.5f - v2->y * 0.5f) * TEX_H;
        float area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
        if (fabsf(area) < 1e-6f) continue;
        float inv_a = 1.0f / area;
        for (uint32_t py = 0; py < TEX_H; py++) {
            float cy = (float)py + 0.5f;
            for (uint32_t px = 0; px < TEX_W; px++) {
                float cx = (float)px + 0.5f;
                float w0 = ((x1 - cx) * (y2 - cy) - (y1 - cy) * (x2 - cx)) * inv_a;
                float w1 = ((x2 - cx) * (y0 - cy) - (y2 - cy) * (x0 - cx)) * inv_a;
                float w2 = 1.0f - w0 - w1;
                if (w0 >= 0.0f && w1 >= 0.0f && w2 >= 0.0f) {
                    uint8_t *p = out_px + (py * TEX_W + px) * 4;
                    p[0] = to_unorm8(w0 * v0->r + w1 * v1->r + w2 * v2->r);
                    p[1] = to_unorm8(w0 * v0->g + w1 * v1->g + w2 * v2->g);
                    p[2] = to_unorm8(w0 * v0->b + w1 * v1->b + w2 * v2->b);
                    p[3] = to_unorm8(w0 * v0->a + w1 * v1->a + w2 * v2->a);
                }
            }
        }
    }
}

static FrameStats compute_stats(const uint8_t *px, const uint8_t clr[4]) {
    FrameStats s;
    memset(&s, 0, sizeof(s));
    s.min_x = TEX_W; s.min_y = TEX_H;
    double sx = 0, sy = 0, sr = 0, sg = 0, sb = 0;
    for (uint32_t y = 0; y < TEX_H; y++) {
        for (uint32_t x = 0; x < TEX_W; x++) {
            const uint8_t *p = px + (y * TEX_W + x) * 4;
            int is_bg = (abs((int)p[0] - (int)clr[0]) <= 1 &&
                         abs((int)p[1] - (int)clr[1]) <= 1 &&
                         abs((int)p[2] - (int)clr[2]) <= 1);
            if (!is_bg) {
                s.lit_pixels++;
                if (x < s.min_x) s.min_x = x;
                if (x > s.max_x) s.max_x = x;
                if (y < s.min_y) s.min_y = y;
                if (y > s.max_y) s.max_y = y;
                sx += x; sy += y;
                sr += p[0]; sg += p[1]; sb += p[2];
            }
        }
    }
    if (s.lit_pixels > 0) {
        s.cx = sx / s.lit_pixels; s.cy = sy / s.lit_pixels;
        s.mean_r = sr / s.lit_pixels; s.mean_g = sg / s.lit_pixels; s.mean_b = sb / s.lit_pixels;
    }
    CC_SHA256(px, (CC_LONG)(TEX_W * TEX_H * 4), s.sha256);
    return s;
}

static int compare_frame_pairs(uint8_t *const *gpu_px, const FrameStats *stats, int count, int *out_ok) {
    int ok = 0, total = 0;
    for (int i = 0; i < count; i++) {
        for (int j = i + 1; j < count; j++) {
            total++;
            if (!gpu_px[i] || !gpu_px[j]) {
                fprintf(stderr, "FAIL missing frame buffer in pair (%d, %d)\n", i, j);
                continue;
            }
            uint32_t diff = 0;
            for (uint32_t p = 0; p < TEX_W * TEX_H; p++) {
                if (memcmp(gpu_px[i] + p * 4, gpu_px[j] + p * 4, 4) != 0) diff++;
            }
            if (memcmp(stats[i].sha256, stats[j].sha256, 32) != 0 && diff > 500u) ok++;
            else fprintf(stderr, "FAIL frames %d and %d too similar (diff=%u)\n", i, j, diff);
        }
    }
    if (out_ok) *out_ok = ok;
    return total;
}

static int run_boundary_negative_tests(void) {
    char err[160];
    int pass = 0, total = 0;
    MbDrawHeader good_h = { MB_MAGIC, 0, 3, sizeof(MbVertex) };
    MbVertex good_v[3] = {
        { 0.0f, 0.5f, 0.0f, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f },
        { -0.5f, -0.5f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, 1.0f },
        { 0.5f, -0.5f, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f, 1.0f },
    };
    uint8_t buf[sizeof(MbDrawHeader) + sizeof(good_v)];
    memcpy(buf, &good_h, sizeof(good_h));
    memcpy(buf + sizeof(good_h), good_v, sizeof(good_v));

    #define NEG(label, expr) do { \
        total++; \
        if ((expr) != 0) pass++; \
        else fprintf(stderr, "FAIL negative test '%s' unexpectedly accepted\n", (label)); \
    } while (0)

    NEG("null_buffer", mb_validate_draw(NULL, sizeof(buf), sizeof(buf), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    NEG("oversized_len", mb_validate_draw(buf, sizeof(buf) + 1u, sizeof(buf), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    NEG("uint64_wrap_len", mb_validate_draw(buf, 0x100000000ULL + sizeof(buf), sizeof(buf), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    NEG("truncated_header", mb_validate_draw(buf, 8, sizeof(buf), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    NEG("truncated_payload", mb_validate_draw(buf, sizeof(buf) - 1, sizeof(buf), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));

    uint8_t bad[sizeof(buf)];
    memcpy(bad, buf, sizeof(buf)); ((MbDrawHeader *)bad)->magic = 0xDEADBEEFu;
    NEG("bad_magic", mb_validate_draw(bad, sizeof(bad), sizeof(bad), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    memcpy(bad, buf, sizeof(buf)); ((MbDrawHeader *)bad)->stride = 16;
    NEG("bad_stride", mb_validate_draw(bad, sizeof(bad), sizeof(bad), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    memcpy(bad, buf, sizeof(buf)); ((MbDrawHeader *)bad)->vertex_count = 0;
    NEG("zero_verts", mb_validate_draw(bad, sizeof(bad), sizeof(bad), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    memcpy(bad, buf, sizeof(buf)); ((MbDrawHeader *)bad)->vertex_count = 4;
    NEG("non_mult3_verts", mb_validate_draw(bad, sizeof(bad), sizeof(bad), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    memcpy(bad, buf, sizeof(buf)); ((MbDrawHeader *)bad)->vertex_count = 99;
    NEG("exceeds_max_verts", mb_validate_draw(bad, sizeof(bad), sizeof(bad), 6, NULL, NULL, err, sizeof(err)));
    memcpy(bad, buf, sizeof(buf)); ((MbVertex *)(bad + sizeof(MbDrawHeader)))[1].x = NAN;
    NEG("nan_position", mb_validate_draw(bad, sizeof(bad), sizeof(bad), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));
    memcpy(bad, buf, sizeof(buf)); ((MbVertex *)(bad + sizeof(MbDrawHeader)))[2].r = 1.5f;
    NEG("oob_color", mb_validate_draw(bad, sizeof(bad), sizeof(bad), MB_MAX_VERTS, NULL, NULL, err, sizeof(err)));

    /* Negative reference-geometry perturbation tests (must catch wrong vertex, color, frame_id) */
    MbVertex pv[3]; memcpy(pv, good_v, sizeof(good_v)); pv[1].x += 0.05f;
    NEG("ref_catches_bad_vertex", mb_verify_against_ref(&good_h, pv, &good_h, good_v, err, sizeof(err)));
    memcpy(pv, good_v, sizeof(good_v)); pv[0].r += 0.05f;
    NEG("ref_catches_bad_color", mb_verify_against_ref(&good_h, pv, &good_h, good_v, err, sizeof(err)));
    MbDrawHeader ph = good_h; ph.frame_id = 7u;
    NEG("ref_catches_bad_frame_id", mb_verify_against_ref(&ph, good_v, &good_h, good_v, err, sizeof(err)));

    /* Negative indexed draw tests (oversized length, OOB index, non-mult3 index_count) */
    uint8_t ibuf[sizeof(MbIndexedHeader) + 3 * sizeof(MbTexVertex) + 3 * sizeof(uint16_t)];
    memset(ibuf, 0, sizeof(ibuf));
    MbIndexedHeader ih = { MB_IDX_MAGIC, 0, 3, 3, sizeof(MbTexVertex), 0 };
    memcpy(ibuf, &ih, sizeof(ih));
    MbTexVertex tv[3] = {
        { -0.5f, -0.5f, 0.25f, 1.0f, 0.0f, 1.0f, 0, 0 },
        {  0.5f, -0.5f, 0.25f, 1.0f, 1.0f, 1.0f, 0, 0 },
        {  0.0f,  0.5f, 0.25f, 1.0f, 0.5f, 0.0f, 0, 0 },
    };
    memcpy(ibuf + sizeof(ih), tv, sizeof(tv));
    uint16_t ti[3] = { 0, 1, 2 };
    memcpy(ibuf + sizeof(ih) + sizeof(tv), ti, sizeof(ti));
    NEG("idx_oversized_len", mb_validate_indexed(ibuf, sizeof(ibuf) + 4u, sizeof(ibuf), NULL, NULL, NULL, err, sizeof(err)));
    uint16_t bad_ti[3] = { 0, 1, 9 };
    memcpy(ibuf + sizeof(ih) + sizeof(tv), bad_ti, sizeof(bad_ti));
    NEG("idx_oob_index", mb_validate_indexed(ibuf, sizeof(ibuf), sizeof(ibuf), NULL, NULL, NULL, err, sizeof(err)));
    ((MbIndexedHeader *)ibuf)->index_count = 4;
    NEG("idx_non_mult3", mb_validate_indexed(ibuf, sizeof(ibuf), sizeof(ibuf), NULL, NULL, NULL, err, sizeof(err)));

    /* NULL frame pointer must NOT crash pairwise comparison */
    total++;
    {
        uint8_t dummy[16] = {0};
        uint8_t *arr[2] = { dummy, NULL };
        FrameStats ds[2]; memset(ds, 0, sizeof(ds));
        int okp = 0;
        /* Suppress expected stderr line during self-test */
        FILE *orig = stderr; stderr = fopen("/dev/null", "w");
        int totp = compare_frame_pairs(arr, ds, 2, &okp);
        fclose(stderr); stderr = orig;
        if (totp == 1 && okp == 0) pass++;
        else fprintf(stderr, "FAIL null_frame_pair_guard tot=%d ok=%d\n", totp, okp);
    }

    #undef NEG
    printf("Host boundary & ref negative checks: %d/%d passed cleanly\n", pass, total);
    return (pass == total) ? 0 : 1;
}

static int run_indexed_textured_depth_test(id<MTLDevice> dev, id<MTLCommandQueue> queue,
                                           id<MTLLibrary> lib, id<MTLTexture> color_tex,
                                           X64MutInstance *inst) {
    NSError *ns_err = nil;
    id<MTLFunction> vs = [lib newFunctionWithName:@"mb_tex_vs"];
    id<MTLFunction> fs = [lib newFunctionWithName:@"mb_tex_fs"];
    if (!vs || !fs) { fprintf(stderr, "FAIL missing textured shader functions\n"); return 1; }

    MTLRenderPipelineDescriptor *pdesc = [[MTLRenderPipelineDescriptor alloc] init];
    pdesc.vertexFunction = vs;
    pdesc.fragmentFunction = fs;
    pdesc.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA8Unorm;
    pdesc.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    id<MTLRenderPipelineState> pso = [dev newRenderPipelineStateWithDescriptor:pdesc error:&ns_err];
    if (!pso) { fprintf(stderr, "FAIL depth PSO: %s\n", ns_err.localizedDescription.UTF8String); return 1; }

    MTLDepthStencilDescriptor *ddesc = [[MTLDepthStencilDescriptor alloc] init];
    ddesc.depthCompareFunction = MTLCompareFunctionLess;
    ddesc.depthWriteEnabled = YES;
    id<MTLDepthStencilState> dss = [dev newDepthStencilStateWithDescriptor:ddesc];
    if (!dss) { fprintf(stderr, "FAIL depth stencil state\n"); return 1; }

    MTLTextureDescriptor *dt = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float width:TEX_W height:TEX_H mipmapped:NO];
    dt.usage = MTLTextureUsageRenderTarget;
    dt.storageMode = MTLStorageModePrivate;
    id<MTLTexture> depth_tex = [dev newTextureWithDescriptor:dt];
    if (!depth_tex) { fprintf(stderr, "FAIL depth texture alloc\n"); return 1; }

    /* Deterministic 4x4 RGBA8Unorm texture: bright white everywhere (255,255,255,255)
     * so tint tag cleanly isolates front vs back quad:
     *   tag 0 (Quad 0): (255, 128, 128, 255) -> warm red
     *   tag 1 (Quad 1): (128, 128, 255, 255) -> cool blue
     */
    MTLTextureDescriptor *ptd = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:4 height:4 mipmapped:NO];
    ptd.usage = MTLTextureUsageShaderRead;
    ptd.storageMode = MTLStorageModeShared;
    id<MTLTexture> pat_tex = [dev newTextureWithDescriptor:ptd];
    if (!pat_tex) { fprintf(stderr, "FAIL pattern texture alloc\n"); return 1; }
    uint8_t texels[4 * 4 * 4];
    for (int i = 0; i < 16; i++) {
        texels[i * 4 + 0] = 255; texels[i * 4 + 1] = 255; texels[i * 4 + 2] = 255; texels[i * 4 + 3] = 255;
    }
    [pat_tex replaceRegion:MTLRegionMake2D(0, 0, 4, 4) mipmapLevel:0 withBytes:texels bytesPerRow:16];

    uint8_t *px[2] = {NULL, NULL};
    int fails = 0;
    char err[256] = {0};

    for (uint32_t s = 0; s < 2u; s++) {
        uint8_t cbuf[512];
        memset(cbuf, 0, sizeof(cbuf));
        IntegratedCall c = {0};
        c.buffer = cbuf; c.buffer_size = sizeof(cbuf);
        c.arg[0] = s;
        c.arg[1] = INTEGRATED_BUFFER;
        c.arg[2] = sizeof(cbuf);
        mb_mb_build_indexed_scene(inst, &c);

        const MbIndexedHeader *hdr = NULL;
        const MbTexVertex *verts = NULL;
        const uint16_t *idx = NULL;
        if (mb_validate_indexed(cbuf, c.rax, sizeof(cbuf), &hdr, &verts, &idx, err, sizeof(err)) != 0) {
            fprintf(stderr, "FAIL indexed scene %u validation: %s\n", s, err);
            fails++; continue;
        }
        id<MTLBuffer> vbuf = [dev newBufferWithBytes:verts length:(NSUInteger)(hdr->vertex_count * sizeof(MbTexVertex))
                                             options:MTLResourceStorageModeShared];
        id<MTLBuffer> ibuf = [dev newBufferWithBytes:idx length:(NSUInteger)(hdr->index_count * sizeof(uint16_t))
                                             options:MTLResourceStorageModeShared];
        if (!vbuf || !ibuf) { fprintf(stderr, "FAIL buffer alloc\n"); fails++; continue; }

        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
        rpd.colorAttachments[0].texture = color_tex;
        rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
        rpd.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 1.0);
        rpd.depthAttachment.texture = depth_tex;
        rpd.depthAttachment.loadAction = MTLLoadActionClear;
        rpd.depthAttachment.storeAction = MTLStoreActionDontCare;
        rpd.depthAttachment.clearDepth = 1.0;

        id<MTLCommandBuffer> cmd = [queue commandBuffer];
        if (!cmd) { fprintf(stderr, "FAIL commandBuffer nil\n"); fails++; continue; }
        id<MTLRenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rpd];
        if (!enc) { fprintf(stderr, "FAIL encoder nil\n"); fails++; continue; }
        [enc setRenderPipelineState:pso];
        [enc setDepthStencilState:dss];
        [enc setVertexBuffer:vbuf offset:0 atIndex:0];
        [enc setFragmentTexture:pat_tex atIndex:0];
        [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle
                        indexCount:hdr->index_count
                         indexType:MTLIndexTypeUInt16
                       indexBuffer:ibuf
                 indexBufferOffset:0];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if (cmd.status != MTLCommandBufferStatusCompleted) {
            fprintf(stderr, "FAIL indexed scene %u status=%ld\n", s, (long)cmd.status);
            fails++; continue;
        }
        px[s] = (uint8_t *)malloc(TEX_W * TEX_H * 4);
        if (!px[s]) { fails++; continue; }
        [color_tex getBytes:px[s] bytesPerRow:TEX_W * 4 fromRegion:MTLRegionMake2D(0, 0, TEX_W, TEX_H) mipmapLevel:0];

        /* Deterministic pixel probes:
         *   (4, 4)    -> clear black (0, 0, 0)
         *   (32, 96)  -> Quad 0 only -> warm red (255, 128, 128)
         *   (96, 32)  -> Quad 1 only -> cool blue (128, 128, 255)
         *   (64, 64)  -> overlap center:
         *                  scene 0 (Quad 0 z=0.25 < Quad 1 z=0.75) -> warm red!
         *                  scene 1 (Quad 1 z=0.25 < Quad 0 z=0.75) -> cool blue!
         */
        const uint8_t *bg = px[s] + (4 * TEX_W + 4) * 4;
        const uint8_t *q0 = px[s] + (96 * TEX_W + 32) * 4;
        const uint8_t *q1 = px[s] + (32 * TEX_W + 96) * 4;
        const uint8_t *ov = px[s] + (64 * TEX_W + 64) * 4;
        int ok = (bg[0] == 0 && bg[1] == 0 && bg[2] == 0 &&
                  abs(q0[0] - 255) <= 1 && abs(q0[1] - 128) <= 1 && abs(q0[2] - 128) <= 1 &&
                  abs(q1[0] - 128) <= 1 && abs(q1[1] - 128) <= 1 && abs(q1[2] - 255) <= 1);
        if (s == 0u) ok = ok && (abs(ov[0] - 255) <= 1 && abs(ov[2] - 128) <= 1);
        else         ok = ok && (abs(ov[0] - 128) <= 1 && abs(ov[2] - 255) <= 1);
        printf("Indexed/textured/depth scene %u: bg=(%u,%u,%u) q0=(%u,%u,%u) q1=(%u,%u,%u) overlap=(%u,%u,%u) %s\n",
               s, bg[0], bg[1], bg[2], q0[0], q0[1], q0[2], q1[0], q1[1], q1[2], ov[0], ov[1], ov[2],
               ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }
    if (px[0] && px[1]) {
        int differs = (memcmp(px[0] + (64 * TEX_W + 64) * 4, px[1] + (64 * TEX_W + 64) * 4, 4) != 0);
        printf("Depth order flip verified at overlap (64,64): %s\n", differs ? "PASS" : "FAIL");
        if (!differs) fails++;
    } else {
        fails++;
    }
    free(px[0]); free(px[1]);
    return fails;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *dll = (argc > 1) ? argv[1] : "build/fixture_scene.dll";

        if (run_boundary_negative_tests() != 0) return 1;

        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) { fprintf(stderr, "BLOCKER: no Metal device available\n"); return 3; }
        printf("Metal device: %s\n", dev.name.UTF8String);

        NSError *ns_err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:kMSLSource options:nil error:&ns_err];
        if (!lib) { fprintf(stderr, "MSL compile failed: %s\n", ns_err.localizedDescription.UTF8String); return 3; }
        id<MTLFunction> vs = [lib newFunctionWithName:@"mb_vs"];
        id<MTLFunction> fs = [lib newFunctionWithName:@"mb_fs"];
        if (!vs || !fs) { fprintf(stderr, "Missing shader functions\n"); return 3; }
        MTLRenderPipelineDescriptor *pdesc = [[MTLRenderPipelineDescriptor alloc] init];
        pdesc.vertexFunction = vs;
        pdesc.fragmentFunction = fs;
        pdesc.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA8Unorm;
        id<MTLRenderPipelineState> pso = [dev newRenderPipelineStateWithDescriptor:pdesc error:&ns_err];
        if (!pso) { fprintf(stderr, "PSO creation failed: %s\n", ns_err.localizedDescription.UTF8String); return 3; }
        id<MTLCommandQueue> queue = [dev newCommandQueue];
        if (!queue) { fprintf(stderr, "CommandQueue nil\n"); return 3; }
        MTLTextureDescriptor *tdesc = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:TEX_W height:TEX_H mipmapped:NO];
        tdesc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
        tdesc.storageMode = MTLStorageModeShared;
        id<MTLTexture> tex = [dev newTextureWithDescriptor:tdesc];
        if (!tex) { fprintf(stderr, "Color texture nil\n"); return 3; }

        X64MutInstance inst;
        char err[256] = {0};
        if (mb_instance_init_file(&inst, dll, err, sizeof(err)) != 0) {
            fprintf(stderr, "instance init failed: %s\n", err);
            return 2;
        }

        static const float clear_rgba[4] = { 0.05f, 0.08f, 0.12f, 1.0f };
        const uint8_t clear_u8[4] = {
            to_unorm8(clear_rgba[0]), to_unorm8(clear_rgba[1]),
            to_unorm8(clear_rgba[2]), to_unorm8(clear_rgba[3]),
        };
        const MbParams frames[4] = {
            {  0.00f,  0.00f, 1.00f, 1.00f,  1.000000f,  0.000000f, 0.78f, 0.22f, 0.20f, 1.0f, 0u, 1u },
            {  0.18f, -0.10f, 0.85f, 0.85f,  0.798636f,  0.601815f, 0.15f, 0.55f, 0.78f, 1.0f, 1u, 1u },
            { -0.35f,  0.32f, 0.55f, 0.55f,  0.939693f, -0.342020f, 0.80f, 0.72f, 0.12f, 1.0f, 2u, 1u },
            { -0.12f, -0.05f, 0.65f, 0.65f,  0.965926f,  0.258819f, 0.70f, 0.18f, 0.74f, 1.0f, 3u, 2u },
        };

        uint8_t *gpu_px[4] = {NULL, NULL, NULL, NULL};
        uint8_t *ref_px = (uint8_t *)malloc(TEX_W * TEX_H * 4);
        if (!ref_px) { mb_instance_free(&inst); return 2; }
        FrameStats gpu_stats[4];
        memset(gpu_stats, 0, sizeof(gpu_stats));
        int fails = 0;

        for (int f = 0; f < 4; f++) {
            uint8_t call_buf[512];
            memset(call_buf, 0, sizeof(call_buf));
            const size_t out_off = 64u;
            const size_t out_cap = sizeof(call_buf) - out_off; /* 448 bytes */
            memcpy(call_buf, &frames[f], sizeof(MbParams));
            IntegratedCall c = {0};
            c.buffer = call_buf; c.buffer_size = sizeof(call_buf);
            c.arg[0] = INTEGRATED_BUFFER;
            c.arg[1] = INTEGRATED_BUFFER + out_off;
            c.arg[2] = out_cap;

            mb_mb_build_scene(&inst, &c);
            /* Validate FULL 64-bit guest c.rax against actual output buffer capacity BEFORE payload access! */
            if (c.rax > (uint64_t)out_cap) {
                fprintf(stderr, "FAIL frame %d guest reported %llu > out_cap %zu\n",
                        f, (unsigned long long)c.rax, out_cap);
                fails++; continue;
            }
            const MbDrawHeader *hdr = NULL;
            const MbVertex *verts = NULL;
            if (mb_validate_draw(call_buf + out_off, c.rax, out_cap, MB_MAX_VERTS, &hdr, &verts, err, sizeof(err)) != 0) {
                fprintf(stderr, "FAIL frame %d validation: %s\n", f, err);
                fails++; continue;
            }

            /* Independent native scalar calculation from input MbParams ONLY! */
            MbDrawHeader ref_hdr;
            MbVertex ref_verts[6];
            memset(ref_verts, 0, sizeof(ref_verts));
            ref_build_scene(&frames[f], &ref_hdr, ref_verts);
            if (mb_verify_against_ref(hdr, verts, &ref_hdr, ref_verts, err, sizeof(err)) != 0) {
                fprintf(stderr, "FAIL frame %d guest-vs-ref geometry mismatch: %s\n", f, err);
                fails++; continue;
            }

            id<MTLBuffer> vbuf = [dev newBufferWithBytes:verts
                                                  length:(NSUInteger)(hdr->vertex_count * sizeof(MbVertex))
                                                 options:MTLResourceStorageModeShared];
            if (!vbuf) { fprintf(stderr, "FAIL frame %d vbuf nil\n", f); fails++; continue; }
            MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
            rpd.colorAttachments[0].texture = tex;
            rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
            rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
            rpd.colorAttachments[0].clearColor = MTLClearColorMake(clear_rgba[0], clear_rgba[1], clear_rgba[2], clear_rgba[3]);
            id<MTLCommandBuffer> cmd = [queue commandBuffer];
            if (!cmd) { fprintf(stderr, "FAIL frame %d cmd nil\n", f); fails++; continue; }
            id<MTLRenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rpd];
            if (!enc) { fprintf(stderr, "FAIL frame %d enc nil\n", f); fails++; continue; }
            [enc setRenderPipelineState:pso];
            [enc setVertexBuffer:vbuf offset:0 atIndex:0];
            [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:hdr->vertex_count];
            [enc endEncoding];
            [cmd commit];
            [cmd waitUntilCompleted];
            if (cmd.status != MTLCommandBufferStatusCompleted) {
                fprintf(stderr, "FAIL frame %d Metal status=%ld\n", f, (long)cmd.status);
                fails++; continue;
            }
            gpu_px[f] = (uint8_t *)malloc(TEX_W * TEX_H * 4);
            if (!gpu_px[f]) { fails++; continue; }
            [tex getBytes:gpu_px[f] bytesPerRow:TEX_W * 4 fromRegion:MTLRegionMake2D(0, 0, TEX_W, TEX_H) mipmapLevel:0];

            /* Rasterize INDEPENDENT native reference geometry (never guest bytes!). */
            cpu_raster_ref(ref_verts, ref_hdr.vertex_count, clear_rgba, ref_px);
            gpu_stats[f] = compute_stats(gpu_px[f], clear_u8);
            FrameStats ref_s = compute_stats(ref_px, clear_u8);

            uint32_t mismatch_px = 0;
            for (uint32_t i = 0; i < TEX_W * TEX_H; i++) {
                const uint8_t *g = gpu_px[f] + i * 4, *r = ref_px + i * 4;
                if (abs((int)g[0] - (int)r[0]) > 2 || abs((int)g[1] - (int)r[1]) > 2 ||
                    abs((int)g[2] - (int)r[2]) > 2 || abs((int)g[3] - (int)r[3]) > 2) mismatch_px++;
            }
            int lit_diff = abs((int)gpu_stats[f].lit_pixels - (int)ref_s.lit_pixels);
            double dc = hypot(gpu_stats[f].cx - ref_s.cx, gpu_stats[f].cy - ref_s.cy);
            int bbox_ok = (abs((int)gpu_stats[f].min_x - (int)ref_s.min_x) <= 1 &&
                           abs((int)gpu_stats[f].max_x - (int)ref_s.max_x) <= 1 &&
                           abs((int)gpu_stats[f].min_y - (int)ref_s.min_y) <= 1 &&
                           abs((int)gpu_stats[f].max_y - (int)ref_s.max_y) <= 1);
            int ok = (gpu_stats[f].lit_pixels > 500u && lit_diff <= 24 && mismatch_px <= 24 &&
                      dc <= 0.5 && fabs(gpu_stats[f].mean_r - ref_s.mean_r) <= 2.0 &&
                      fabs(gpu_stats[f].mean_g - ref_s.mean_g) <= 2.0 &&
                      fabs(gpu_stats[f].mean_b - ref_s.mean_b) <= 2.0 && bbox_ok);
            printf("Frame %d (verts=%u, ref_verified=1): gpu_lit=%u ref_lit=%u diff_px=%u "
                   "bbox=[%u..%u,%u..%u] centroid=(%.2f,%.2f) mean_rgb=(%.1f,%.1f,%.1f) %s\n",
                   f, hdr->vertex_count, gpu_stats[f].lit_pixels, ref_s.lit_pixels, mismatch_px,
                   gpu_stats[f].min_x, gpu_stats[f].max_x, gpu_stats[f].min_y, gpu_stats[f].max_y,
                   gpu_stats[f].cx, gpu_stats[f].cy,
                   gpu_stats[f].mean_r, gpu_stats[f].mean_g, gpu_stats[f].mean_b,
                   ok ? "PASS" : "FAIL");
            if (!ok) fails++;
        }

        int pair_ok = 0;
        int pair_total = compare_frame_pairs(gpu_px, gpu_stats, 4, &pair_ok);
        printf("Distinct frame pairs: %d/%d\n", pair_ok, pair_total);
        if (pair_ok != pair_total) fails++;

        fails += run_indexed_textured_depth_test(dev, queue, lib, tex, &inst);

        for (int f = 0; f < 4; f++) free(gpu_px[f]);
        free(ref_px);
        mb_instance_free(&inst);
        return (fails == 0) ? 0 : 1;
    }
}
