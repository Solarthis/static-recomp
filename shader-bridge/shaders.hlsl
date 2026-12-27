// Original HLSL shaders compiled offline via:
//   glslangValidator (-D -V) -> spirv-val -> MoltenVKShaderConverter (-Iv) -> Metal MSL.
// No D3D runtime or DXIL support is claimed.

cbuffer SceneParams : register(b0) {
    float4 g_tint_a;
    float4 g_tint_b;
    float4 g_uv_scale_bias; // xy = scale, zw = bias
};

Texture2D<float4> g_tex : register(t1);
SamplerState g_samp : register(s2);

struct VSInput {
    float4 pos : POSITION;
    float2 uv  : TEXCOORD0;
    uint   tag : TEXCOORD1;
};

struct VSOutput {
    float4 pos  : SV_POSITION;
    float2 uv   : TEXCOORD0;
    float4 tint : COLOR0;
};

VSOutput vs_main(VSInput input) {
    VSOutput o;
    o.pos = input.pos;
    o.uv = input.uv * g_uv_scale_bias.xy + g_uv_scale_bias.zw;
    o.tint = (input.tag == 0u) ? g_tint_a : g_tint_b;
    return o;
}

float4 ps_textured(VSOutput input) : SV_TARGET {
    float4 texel = g_tex.Sample(g_samp, input.uv);
    return float4(texel.rgb * input.tint.rgb, 1.0);
}

float4 ps_alt(VSOutput input) : SV_TARGET {
    float4 texel = g_tex.Sample(g_samp, input.uv);
    return float4(texel.bgr * input.tint.rgb, 1.0);
}
