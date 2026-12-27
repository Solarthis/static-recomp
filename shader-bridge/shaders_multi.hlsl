// Original multi-texture HLSL shader variant with MOVED register bindings
// and explicit constant-buffer blend & alpha output (no D3D runtime or DXIL).

cbuffer MixParams : register(b3) {
    float4 g_mix_ctrl;   // x = blend factor [0..1], y = output alpha [0..1], zw = unused
    float4 g_uv_shift;   // xy = secondary UV shift, zw = unused
};

cbuffer TagParams : register(b5) {
    float4 g_tint0;
    float4 g_tint1;
};

Texture2D<float4> g_tex_primary : register(t5);
Texture2D<float4> g_tex_secondary : register(t9);
SamplerState g_samp_primary : register(s4);
SamplerState g_samp_secondary : register(s7);

struct VSIn {
    float4 pos : POSITION;
    float2 uv  : TEXCOORD0;
    uint   tag : TEXCOORD1;
};

struct VSOut {
    float4 pos  : SV_POSITION;
    float2 uv0  : TEXCOORD0;
    float2 uv1  : TEXCOORD1;
    float4 tint : COLOR0;
    float2 ctrl : TEXCOORD2; // x = blend, y = alpha
};

VSOut vs_multi(VSIn input) {
    VSOut o;
    o.pos = input.pos;
    o.uv0 = input.uv;
    o.uv1 = input.uv + g_uv_shift.xy;
    o.tint = (input.tag == 0u) ? g_tint0 : g_tint1;
    o.ctrl = g_mix_ctrl.xy;
    return o;
}

float4 ps_blend_two_tex(VSOut input) : SV_TARGET {
    float4 a = g_tex_primary.Sample(g_samp_primary, input.uv0);
    float4 b = g_tex_secondary.Sample(g_samp_secondary, input.uv1);
    float3 mixed = lerp(a.rgb, b.rgb, input.ctrl.x) * input.tint.rgb;
    return float4(mixed, saturate(input.ctrl.y));
}
