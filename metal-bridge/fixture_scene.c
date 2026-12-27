/* Original freestanding Win64 C fixture:
 *   1. Original 4-frame transformed/shaded geometry (mb_apply_transform, mb_shade_color, mb_build_scene)
 *      using AVX vmaskmovps.
 *   2. Indexed, textured, depth-tested overlapping 2-quad scene (mb_build_indexed_scene)
 *      where draw order intentionally puts the far quad AFTER the near quad so Metal
 *      depth testing must reject occluded fragments.
 */
#include <stdint.h>

#define EXPORT __declspec(dllexport)
#define MB_MAGIC 0x4D425631u     /* "MBV1" */
#define MB_IDX_MAGIC 0x4D424931u /* "MBI1" */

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
    uint32_t tex_tint_tag; /* 0 = quad A (warm tint), 1 = quad B (cool tint) */
    uint32_t pad;
} MbTexVertex;

/* Separate exported/callable function so modules/ emits multiple Mach-O units. */
EXPORT __attribute__((noinline)) void mb_apply_transform(const float *in_xyzw, const MbParams *p, float *out_xyzw) {
    float x = in_xyzw[0] * p->sx;
    float y = in_xyzw[1] * p->sy;
    float rx = x * p->cos_a - y * p->sin_a + p->tx;
    float ry = x * p->sin_a + y * p->cos_a + p->ty;
    float tmp[4] = { rx, ry, in_xyzw[2], in_xyzw[3] };
    static const uint32_t full_mask[4] = { 0x80000000u, 0x80000000u, 0x80000000u, 0x80000000u };
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmovups (%0), %%xmm0\n\t"
        "vmaskmovps %%xmm0, %%xmm1, (%2)\n\t"
        "vzeroupper"
        :: "r"(tmp), "r"(full_mask), "r"(out_xyzw)
        : "xmm0", "xmm1", "memory"
    );
}

static float mb_clamp01(float v) {
    if (v < 0.0f) return 0.0f;
    if (v > 1.0f) return 1.0f;
    return v;
}

EXPORT __attribute__((noinline)) void mb_shade_color(uint32_t v_idx, const MbParams *p, float *out_rgba) {
    float dr = (float)(v_idx % 3U) * 0.10f;
    float dg = (float)((v_idx + 1U) % 3U) * 0.08f;
    float db = (float)((v_idx + 2U) % 3U) * 0.08f;
    float rgba[4] = {
        mb_clamp01(p->r0 + dr),
        mb_clamp01(p->g0 + dg),
        mb_clamp01(p->b0 + db),
        mb_clamp01(p->a0),
    };
    static const uint32_t rgb_mask[4] = { 0x80000000u, 0x80000000u, 0x80000000u, 0x00000000u };
    out_rgba[3] = rgba[3];
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmovups (%0), %%xmm0\n\t"
        "vmaskmovps %%xmm0, %%xmm1, (%2)\n\t"
        "vzeroupper"
        :: "r"(rgba), "r"(rgb_mask), "r"(out_rgba)
        : "xmm0", "xmm1", "memory"
    );
}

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

EXPORT uint32_t mb_build_scene(const MbParams *p, uint8_t *out_buf, uint32_t out_cap) {
    if (!p || !out_buf || (p->tri_count != 1U && p->tri_count != 2U)) {
        return 0U;
    }
    uint32_t vcount = p->tri_count * 3U;
    uint32_t need = (uint32_t)sizeof(MbDrawHeader) + vcount * (uint32_t)sizeof(MbVertex);
    if (out_cap < need) {
        return 0U;
    }
    MbDrawHeader *hdr = (MbDrawHeader *)out_buf;
    hdr->magic = MB_MAGIC;
    hdr->frame_id = p->frame_id;
    hdr->vertex_count = vcount;
    hdr->stride = (uint32_t)sizeof(MbVertex);

    MbVertex *verts = (MbVertex *)(out_buf + sizeof(MbDrawHeader));
    for (uint32_t i = 0; i < 3U; i++) {
        mb_apply_transform(k_tri0[i], p, &verts[i].x);
        mb_shade_color(i, p, &verts[i].r);
    }
    if (p->tri_count == 2U) {
        for (uint32_t i = 0; i < 3U; i++) {
            verts[3U + i].x = k_tri1[i][0] + p->tx;
            verts[3U + i].y = k_tri1[i][1] + p->ty;
            verts[3U + i].z = 0.0f;
            verts[3U + i].w = 1.0f;
            mb_shade_color(3U + i, p, &verts[3U + i].r);
        }
    }
    return need;
}

/* Indexed, textured, overlapping 2-quad scene:
 *   Quad 0 (verts 0..3): [-0.70..+0.30, -0.70..+0.30], tag=0
 *   Quad 1 (verts 4..7): [-0.30..+0.70, -0.30..+0.70], tag=1
 * Drawn in order: Quad 0 FIRST, Quad 1 SECOND.
 *   scene_id == 0: Quad 0 is NEAR (z=0.25), Quad 1 is FAR (z=0.75) -> overlap MUST show Quad 0!
 *   scene_id == 1: Quad 0 is FAR  (z=0.75), Quad 1 is NEAR (z=0.25) -> overlap MUST show Quad 1!
 */
EXPORT uint32_t mb_build_indexed_scene(uint32_t scene_id, uint8_t *out_buf, uint32_t out_cap) {
    if (!out_buf || scene_id > 1U) {
        return 0U;
    }
    const uint32_t vcount = 8U;
    const uint32_t icount = 12U;
    const uint32_t need = (uint32_t)sizeof(MbIndexedHeader) +
                          vcount * (uint32_t)sizeof(MbTexVertex) +
                          icount * (uint32_t)sizeof(uint16_t);
    if (out_cap < need) {
        return 0U;
    }
    MbIndexedHeader *hdr = (MbIndexedHeader *)out_buf;
    hdr->magic = MB_IDX_MAGIC;
    hdr->scene_id = scene_id;
    hdr->vertex_count = vcount;
    hdr->index_count = icount;
    hdr->vertex_stride = (uint32_t)sizeof(MbTexVertex);
    hdr->reserved = 0U;

    float z0 = (scene_id == 0U) ? 0.25f : 0.75f;
    float z1 = (scene_id == 0U) ? 0.75f : 0.25f;

    MbTexVertex *v = (MbTexVertex *)(out_buf + sizeof(MbIndexedHeader));
    /* Quad 0: lower-left square [-0.70, +0.30]^2 */
    v[0] = (MbTexVertex){ -0.70f, -0.70f, z0, 1.0f, 0.0f, 1.0f, 0U, 0U };
    v[1] = (MbTexVertex){  0.30f, -0.70f, z0, 1.0f, 1.0f, 1.0f, 0U, 0U };
    v[2] = (MbTexVertex){  0.30f,  0.30f, z0, 1.0f, 1.0f, 0.0f, 0U, 0U };
    v[3] = (MbTexVertex){ -0.70f,  0.30f, z0, 1.0f, 0.0f, 0.0f, 0U, 0U };
    /* Quad 1: upper-right square [-0.30, +0.70]^2 */
    v[4] = (MbTexVertex){ -0.30f, -0.30f, z1, 1.0f, 0.0f, 1.0f, 1U, 0U };
    v[5] = (MbTexVertex){  0.70f, -0.30f, z1, 1.0f, 1.0f, 1.0f, 1U, 0U };
    v[6] = (MbTexVertex){  0.70f,  0.70f, z1, 1.0f, 1.0f, 0.0f, 1U, 0U };
    v[7] = (MbTexVertex){ -0.30f,  0.70f, z1, 1.0f, 0.0f, 0.0f, 1U, 0U };

    uint16_t *idx = (uint16_t *)(out_buf + sizeof(MbIndexedHeader) + vcount * sizeof(MbTexVertex));
    static const uint16_t k_idx[12] = {
        0, 1, 2,  0, 2, 3,
        4, 5, 6,  4, 6, 7,
    };
    for (uint32_t i = 0; i < icount; i++) {
        idx[i] = k_idx[i];
    }
    return need;
}
