// Original shaders for frame-runtime, compiled offline through ../shader-bridge/hlsl_pipeline.py.
cbuffer Frame : register(b0) { float4 g_tint; };
Texture2D<float4> g_field : register(t1);
struct VSInput { float4 pos : POSITION; float2 uv : TEXCOORD0; float4 color : COLOR0; };
struct VSOutput { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; float4 color : COLOR0; };
VSOutput vs_main(VSInput i) {
    VSOutput o;
    o.pos = i.pos;
    o.uv = i.uv;
    o.color = float4(i.color.rgb * g_tint.rgb, i.color.a);
    return o;
}
// 16x16 texels over the view: the texel is chosen half a pixel or more away from its border
float4 ps_back(VSOutput i) : SV_TARGET { return float4(g_field.Load(int3(int2(floor(i.uv * 8.0 + 8.0)), 0)).rgb * i.color.rgb, 1.0); }
float4 ps_solid(VSOutput i) : SV_TARGET { return float4(i.color.rgb * (1.0 - 0.375 * dot(i.uv, i.uv)), 1.0); }
float4 ps_glow(VSOutput i) : SV_TARGET { return float4(i.color.rgb, i.color.a * saturate(1.0 - 0.5 * dot(i.uv, i.uv))); }
