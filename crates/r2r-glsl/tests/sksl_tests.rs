use r2r_core::Domain;
use r2r_glsl::emit_sksl::sksl_type_name;
use r2r_glsl::{compile, emit_files, emit_sksl, GlslDomain, GlslType, Target};
use std::path::PathBuf;

fn r2rkernel_org_shaders_dir() -> Option<PathBuf> {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    [
        manifest.join("../../r2rkernel_org/shaders"),
        manifest.join("../../../r2rkernel_org/shaders"),
    ]
    .into_iter()
    .find(|p| p.is_dir())
}

#[test]
fn target_sksl_emits_only_sksl_and_metadata_files() {
    let src = r#"
shader "sksl_only_demo" do
  target :sksl
  uniform :u_time, :float, default: 0.0
  uniform :u_audio, :vec3, default: [0.0, 0.0, 0.0]
  fragment do
    uv = v_uv
    col = vec3(uv.x, uv.y, 0.5 + 0.5 * sin(u_time + u_audio.x))
    vec4(col, 1.0)
  end
end
"#;
    let ir = compile("sksl_only_demo.rbst", src).expect("compile target :sksl");
    assert_eq!(ir.targets, vec![Target::Sksl]);

    let files = emit_files(&ir).expect("emit_files");
    assert!(files.contains_key("shader.sksl"));
    assert!(files.contains_key("manifest.json"));
    assert!(files.contains_key("shader.mjs"));
    assert!(files.contains_key("uniforms.rs"));
    assert!(!files.contains_key("shader.wgsl"));
    assert!(!files.contains_key("shader.frag.glsl"));
    assert!(!files.contains_key("shader.vert.glsl"));

    let sksl = files.get("shader.sksl").unwrap();
    assert!(sksl.contains("uniform float3 iResolution;"));
    assert!(sksl.contains("uniform float iTime;"));
    assert!(sksl.contains("uniform float3 u_audio;"));
    assert!(!sksl.contains("iTimeDelta"));
    assert!(!sksl.contains("iFrame"));
    assert!(sksl.contains("half4 main(float2 coord) {"));
    assert!(sksl.contains("return half4(float4(col, 1.0));"));

    let mf: serde_json::Value = serde_json::from_str(files.get("manifest.json").unwrap()).unwrap();
    assert_eq!(mf["targets"], serde_json::json!(["sksl"]));

    let mjs = files.get("shader.mjs").unwrap();
    assert!(mjs.contains("export const VERT_GLSL = null;"));
    assert!(mjs.contains("export const FRAG_GLSL = null;"));
    assert!(mjs.contains("export const WGSL = null;"));
    assert!(mjs.contains("export const SKSL = "));
}

#[test]
fn omitted_target_defaults_to_glsl_and_wgsl_and_invalid_target_mentions_sksl() {
    let src = r#"
shader "default_targets" do
  fragment do
    vec4(v_uv, 0.0, 1.0)
  end
end
"#;
    let ir = compile("default_targets.rbst", src).expect("compile default targets");
    assert_eq!(ir.targets, vec![Target::GlslEs300, Target::Wgsl]);
    let files = emit_files(&ir).expect("emit_files");
    assert!(!files.contains_key("shader.sksl"));
    assert!(files.contains_key("shader.wgsl"));
    assert!(files.contains_key("shader.frag.glsl"));

    let bad = r#"
shader "bad_target" do
  target :metal
  fragment do
    vec4(1.0, 0.0, 0.0, 1.0)
  end
end
"#;
    let err = compile("bad_target.rbst", bad).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GLSL-TARGET"));
    assert!(err.diagnostics[0].message.contains(":sksl"));
}

#[test]
fn image_and_shader_uniforms_with_sample_lower_to_sksl_eval() {
    assert!(GlslType::Shader.is_shader());
    assert_eq!(GlslType::Shader.rust_uniform_type(), None);
    assert_eq!(sksl_type_name(&GlslType::Shader), "shader");
    assert_eq!(GlslType::from_builtin("image"), Some(GlslType::Shader));
    assert_eq!(GlslType::from_builtin("shader"), Some(GlslType::Shader));

    let src = r#"
shader "image_filter" do
  target :sksl
  uniform :u_src, :image
  uniform :u_lut, :shader
  uniform :u_gain, :float, default: 1.0, range: 0.0..4.0

  fn :fetch_shifted, p: :vec2, returns: :vec4 do
    sample(u_src, p + vec2(2.0, 0.0))
  end

  fragment do
    c0 = fetch_shifted(frag_coord.xy)
    c1 = sample(u_lut, v_uv)
    vec4(c0.rgb * c1.rgb * u_gain, c0.a)
  end
end
"#;
    let ir = compile("image_filter.rbst", src).expect("compile image_filter");
    let files = emit_files(&ir).expect("emit_files");
    let sksl = files.get("shader.sksl").unwrap();

    assert!(sksl.contains("uniform shader u_src;"));
    assert!(sksl.contains("uniform shader u_lut;"));
    assert!(sksl.contains("uniform float u_gain;"));
    assert!(sksl.contains("float4(u_src.eval(p + float2(2.0, 0.0)))"));
    assert!(sksl.contains("float4(u_lut.eval((coord / max(iResolution.xy, float2(1.0)))))"));

    // Uniform buffer layout must skip shader uniforms (only u_gain = 4 bytes -> rounded to 16).
    let uniforms_rs = files.get("uniforms.rs").unwrap();
    assert!(uniforms_rs.contains("pub u_gain: f32,"));
    assert!(!uniforms_rs.contains("u_src"));
    assert!(!uniforms_rs.contains("u_lut"));
    assert!(uniforms_rs.contains("size_of::<Uniforms>() == 16"));
}

#[test]
fn glass_refraction_backdrop_shader_compiles_cleanly_under_sksl() {
    let src = r#"
shader "glass_refract" do
  target :sksl
  uniform :uBackdrop, :image
  uniform :u_res, :vec2, default: [1920.0, 1080.0]
  uniform :u_time, :float, default: 0.0
  uniform :u_ior, :float, default: 1.35, range: 1.0..2.5
  uniform :u_tint, :vec3, default: [0.85, 0.95, 1.0]

  fragment do
    p = frag_coord.xy
    uv = v_uv
    ripple = vec2(sin(uv.y * 18.0 + u_time * 2.0), cos(uv.x * 18.0 - u_time * 1.5))
    disp = ripple * (u_ior - 1.0) * 14.0
    r = sample(uBackdrop, p + disp * 1.08).r
    g = sample(uBackdrop, p + disp).g
    b = sample(uBackdrop, p + disp * 0.92).b
    col = vec3(r, g, b) * u_tint
    vec4(col, 1.0)
  end
end
"#;
    let files = GlslDomain
        .emit("glass_refract.rbst", src)
        .expect("glass_refract emits");
    let sksl = files.get("shader.sksl").expect("shader.sksl");
    assert!(sksl.contains("uniform shader uBackdrop;"));
    assert!(sksl.contains("uniform float u_ior;"));
    assert!(sksl.contains("uniform float3 u_tint;"));
    assert!(!sksl.contains("uniform float2 u_res;"));
    assert!(!sksl.contains("uniform float u_time;"));
    assert!(sksl.contains("float4(uBackdrop.eval(p + disp * 1.08)).r"));
    assert!(sksl.contains("float4(uBackdrop.eval(p + disp)).g"));
    assert!(sksl.contains("float4(uBackdrop.eval(p + disp * 0.92)).b"));
    assert!(sksl.contains("return half4(float4(col, 1.0));"));
}

#[test]
fn refuses_image_uniform_without_exclusive_sksl_target() {
    let no_target = r#"
shader "missing_sksl_target" do
  uniform :u_src, :image
  fragment do
    sample(u_src, frag_coord.xy)
  end
end
"#;
    let err = compile("missing_sksl_target.rbst", no_target).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GLSL-SKSL-ONLY"));
    assert!(err.diagnostics[0].message.contains("target :sksl"));

    let mixed_target = r#"
shader "mixed_sksl_target" do
  target :glsl_es300, :sksl
  uniform :u_src, :image
  fragment do
    sample(u_src, frag_coord.xy)
  end
end
"#;
    let err2 = compile("mixed_sksl_target.rbst", mixed_target).unwrap_err();
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-GLSL-SKSL-ONLY"));

    let wgsl_only = r#"
shader "wgsl_shader_uniform" do
  target :wgsl
  uniform :u_src, :shader
  fragment do
    sample(u_src, frag_coord.xy)
  end
end
"#;
    let err3 = compile("wgsl_shader_uniform.rbst", wgsl_only).unwrap_err();
    assert_eq!(err3.diagnostics[0].code.as_deref(), Some("E-GLSL-SKSL-ONLY"));
}

#[test]
fn refuses_shader_type_outside_uniforms_and_invalid_sample_calls() {
    let bad_const = r#"
shader "bad_const_img" do
  target :sksl
  const :IMG, :image, 0.0
  fragment do
    vec4(1.0)
  end
end
"#;
    let e = compile("bad_const_img.rbst", bad_const).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE"));

    let bad_struct = r#"
shader "bad_struct_img" do
  target :sksl
  struct :Pack do
    field :tex, :image
  end
  fragment do
    vec4(1.0)
  end
end
"#;
    let e = compile("bad_struct_img.rbst", bad_struct).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE"));

    let bad_fn_ret = r#"
shader "bad_fn_ret_img" do
  target :sksl
  uniform :u_src, :image
  fn :get_src, returns: :image do
    u_src
  end
  fragment do
    vec4(1.0)
  end
end
"#;
    let e = compile("bad_fn_ret_img.rbst", bad_fn_ret).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE"));

    let bad_local = r#"
shader "bad_local_img" do
  target :sksl
  uniform :u_src, :image
  fragment do
    s = u_src
    sample(s, frag_coord.xy)
  end
end
"#;
    let e = compile("bad_local_img.rbst", bad_local).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE"));

    let bad_varying = r#"
shader "bad_varying_img" do
  target :sksl
  varying :v_img, :image
  fragment do
    vec4(1.0)
  end
end
"#;
    let e = compile("bad_varying_img.rbst", bad_varying).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-VARYING"));

    let bad_sample_arg0 = r#"
shader "bad_sample_arg0" do
  target :sksl
  uniform :u_val, :float, default: 0.0
  fragment do
    sample(u_val, v_uv)
  end
end
"#;
    let e = compile("bad_sample_arg0.rbst", bad_sample_arg0).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE-MISMATCH"));

    let bad_sample_arg1 = r#"
shader "bad_sample_arg1" do
  target :sksl
  uniform :u_src, :image
  fragment do
    sample(u_src, vec3(0.0))
  end
end
"#;
    let e = compile("bad_sample_arg1.rbst", bad_sample_arg1).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE-MISMATCH"));

    let bad_sample_vertex = r#"
shader "bad_sample_vertex" do
  target :sksl
  uniform :u_src, :image
  vertex do
    sample(u_src, vec2(0.0))
  end
  fragment do
    vec4(1.0)
  end
end
"#;
    let e = compile("bad_sample_vertex.rbst", bad_sample_vertex).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-STAGE"));

    let bad_ternary_img = r#"
shader "bad_ternary_img" do
  target :sksl
  uniform :u_a, :image
  uniform :u_b, :image
  uniform :u_flag, :bool, default: true
  fragment do
    sample(u_flag ? u_a : u_b, v_uv)
  end
end
"#;
    let e = compile("bad_ternary_img.rbst", bad_ternary_img).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE-MISMATCH"));
}

#[test]
fn maps_time_delta_and_frame_builtin_uniform_aliases_without_duplicates() {
    let src = r#"
shader "frame_clock" do
  target :sksl
  uniform :u_time, :float, default: 0.0
  uniform :u_time_delta, :float, default: 0.016
  uniform :u_frame, :int, default: 0
  fragment do
    pulse = sin(u_time + u_time_delta * float(u_frame))
    vec4(vec3(0.5 + 0.5 * pulse), 1.0)
  end
end
"#;
    let ir = compile("frame_clock.rbst", src).expect("compile frame_clock");
    let sksl = emit_sksl(&ir);

    assert!(sksl.contains("uniform float iTimeDelta;"));
    assert!(sksl.contains("uniform int iFrame;"));
    assert!(!sksl.contains("uniform float u_time_delta;"));
    assert!(!sksl.contains("uniform int u_frame;"));
    assert!(sksl.contains("iTime + iTimeDelta * float(iFrame)"));
    assert_eq!(sksl.matches("uniform float iTimeDelta;").count(), 1);
    assert_eq!(sksl.matches("uniform int iFrame;").count(), 1);
}

#[test]
fn real_acid_fbm_and_vibe_bg_shaders_emit_valid_sksl() {
    let Some(shaders_dir) = r2rkernel_org_shaders_dir() else {
        return;
    };
    for name in ["acid_fbm.rbst", "vibe_bg.rbst"] {
        let rel = format!("r2rkernel_org/shaders/{name}");
        let shader_path = shaders_dir.join(name);
        let src = std::fs::read_to_string(&shader_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", shader_path.display()));
        let path = shader_path.display().to_string();
        let ir = compile(&path, &src)
            .unwrap_or_else(|e| panic!("{rel} failed:\n{}", e.render(Some(&src))));
        let sksl = emit_sksl(&ir);
        assert!(sksl.contains("uniform float3 iResolution;"), "{rel}: iResolution");
        assert!(sksl.contains("uniform float iTime;"), "{rel}: iTime");
        assert!(sksl.contains("half4 main(float2 coord) {"), "{rel}: main");
        assert!(!sksl.contains("uniform float u_time;"), "{rel}: no dup u_time");
        assert!(!sksl.contains("uniform float2 u_res;"), "{rel}: no dup u_res");
        assert!(!sksl.contains("dFdx("), "{rel}: no raw dFdx");
        assert!(!sksl.contains("dFdy("), "{rel}: no raw dFdy");
        assert!(sksl.contains("return half4("), "{rel}: half4 return");
    }
}

#[test]
fn target_sksl_rejects_bitwise_ops_compound_assigns_and_bitcount() {
    let cases = [
        ("bit_and", "x = u_i & 1"),
        ("bit_or", "x = u_i | 1"),
        ("bit_xor", "x = u_i ^ 1"),
        ("shl", "x = u_i << 1"),
        ("shr", "x = u_i >> 1"),
        ("bit_not", "x = ~u_i"),
        ("and_assign", "x = u_i\n    x &= 1"),
        ("or_assign", "x = u_i\n    x |= 1"),
        ("xor_assign", "x = u_i\n    x ^= 1"),
        ("shl_assign", "x = u_i\n    x <<= 1"),
        ("shr_assign", "x = u_i\n    x >>= 1"),
        ("bit_count", "x = bitCount(u_i)"),
    ];
    for (name, stmt) in cases {
        let src = format!(
            "shader \"{name}\" do\n  target :sksl\n  uniform :u_i, :int\n  fragment do\n    {stmt}\n    vec4(float(x), 0.0, 0.0, 1.0)\n  end\nend\n"
        );
        let err = compile(&format!("{name}.rbst"), &src).unwrap_err();
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-GLSL-SKSL-BITWISE"),
            "{name}: {:?}",
            err.diagnostics
        );
    }

    let multi = r#"
shader "multi_sksl_bit" do
  target :glsl_es300, :sksl
  uniform :u_i, :int
  fragment do
    x = u_i & 1
    vec4(float(x), 0.0, 0.0, 1.0)
  end
end
"#;
    let err = compile("multi_sksl_bit.rbst", multi).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GLSL-SKSL-BITWISE"));
}
