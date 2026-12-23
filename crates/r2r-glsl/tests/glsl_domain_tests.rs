use r2r_core::{CompilePolicy, Domain, DomainRegistry, InvariantSuite, Profiler};
use r2r_glsl::{compile, emit_files, GlslDomain};
use std::path::PathBuf;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures")
}

fn load_file(rel: &str) -> (String, String) {
    let path = fixtures_root().join(rel);
    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    (path.display().to_string(), src)
}

fn r2rkernel_org_shaders_dir() -> Option<PathBuf> {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    [
        manifest.join("../../r2rkernel_org/shaders"),
        manifest.join("../../../r2rkernel_org/shaders"),
    ]
    .into_iter()
    .find(|p| p.is_dir())
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

#[test]
fn parses_and_emits_glsl_dsl_examples() {
    let domain = GlslDomain;

    // 1. acid_fbm.rbst
    let (acid_path, acid_src) = load_file("glsl_dsl/examples/acid_fbm.rbst");
    let mut prof = Profiler::new(&acid_path, acid_src.len());
    let (refl, files) = domain
        .compile_emit(&acid_path, &acid_src, &mut prof)
        .unwrap_or_else(|e| panic!("acid_fbm failed:\n{}", e.render(Some(&acid_src))));

    assert_eq!(refl.compiler, "r2r-glsl");
    assert_eq!(refl.domain, "gpu");
    assert_eq!(refl.root_keyword, "shader");
    assert_eq!(refl.unit_name, "acid_fbm");
    assert!(refl.schema_fp.starts_with("r2r1:"));
    assert_eq!(refl.entrypoints.len(), 2);
    assert_eq!(refl.helpers.len(), 6);

    let vert = files.get("shader.vert.glsl").expect("shader.vert.glsl");
    let frag = files.get("shader.frag.glsl").expect("shader.frag.glsl");
    let wgsl = files.get("shader.wgsl").expect("shader.wgsl");
    let manifest = files.get("manifest.json").expect("manifest.json");
    assert!(files.contains_key("shader.mjs"));
    assert!(files.contains_key("uniforms.rs"));

    assert_eq!(first_line(vert), "#version 300 es");
    assert_eq!(first_line(frag), "#version 300 es");
    assert!(frag.contains("glsl_dsl_safe_pow"));
    assert!(frag.contains("glsl_dsl_safe_atan"));
    assert!(frag.contains("dFdx("));
    assert!(frag.contains("dFdy("));
    assert!(wgsl.contains("@vertex"));
    assert!(wgsl.contains("@fragment"));
    assert!(wgsl.contains("fn glsl_dsl_safe_pow_f32"));
    assert!(wgsl.contains("fn glsl_dsl_safe_pow_vec3"));
    assert!(wgsl.contains("fn glsl_dsl_safe_atan("));
    assert!(wgsl.contains("dpdx("));
    assert!(wgsl.contains("dpdy("));

    let mf: serde_json::Value = serde_json::from_str(manifest).expect("valid manifest.json");
    assert_eq!(mf["name"], "acid_fbm");
    assert_eq!(mf["uniforms"].as_array().unwrap().len(), 6);
    assert!(mf["uniform_buffer_size"].as_u64().unwrap() >= 32);

    // 2. gem_sdf.rbst
    let (gem_path, gem_src) = load_file("glsl_dsl/examples/gem_sdf.rbst");
    let mut prof2 = Profiler::new(&gem_path, gem_src.len());
    let (gem_refl, gem_files) = domain
        .compile_emit(&gem_path, &gem_src, &mut prof2)
        .unwrap_or_else(|e| panic!("gem_sdf failed:\n{}", e.render(Some(&gem_src))));

    assert_eq!(gem_refl.unit_name, "gem_sdf");
    assert!(gem_refl.types.iter().any(|t| t.name == "Hit" && t.kind == "struct"));
    let gem_frag = gem_files.get("shader.frag.glsl").unwrap();
    let gem_wgsl = gem_files.get("shader.wgsl").unwrap();
    assert_eq!(first_line(gem_frag), "#version 300 es");
    assert!(gem_frag.contains("inout float best_d"));
    assert!(gem_frag.contains("struct Hit {"));
    assert!(gem_wgsl.contains("best_d: ptr<function, f32>"));
    assert!(gem_wgsl.contains("fn glsl_dsl_mod_f32"));
}

#[test]
fn parses_and_emits_all_r2rkernel_org_shaders() {
    let domain = GlslDomain;
    let Some(shaders_dir) = r2rkernel_org_shaders_dir() else {
        return;
    };
    let mut shaders: Vec<(String, PathBuf)> = std::fs::read_dir(&shaders_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", shaders_dir.display()))
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rbst") {
                let name = path.file_name()?.to_str()?;
                Some((format!("r2rkernel_org/shaders/{name}"), path))
            } else {
                None
            }
        })
        .collect();
    shaders.sort_by(|a, b| a.0.cmp(&b.0));

    assert!(
        shaders.iter().any(|(rel, _)| rel.ends_with("acid_fbm.rbst")),
        "expected acid_fbm.rbst in {}, found: {shaders:?}",
        shaders_dir.display()
    );
    assert!(
        shaders.iter().any(|(rel, _)| rel.ends_with("vibe_bg.rbst")),
        "expected vibe_bg.rbst in {}, found: {shaders:?}",
        shaders_dir.display()
    );

    for (rel, shader_path) in &shaders {
        let src = std::fs::read_to_string(shader_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", shader_path.display()));
        let path = shader_path.display().to_string();
        let mut prof = Profiler::new(&path, src.len());
        let (refl, files) = domain
            .compile_emit(&path, &src, &mut prof)
            .unwrap_or_else(|e| panic!("{rel} failed:\n{}", e.render(Some(&src))));

        assert!(!refl.unit_name.is_empty(), "{rel}: unit_name");
        let vert = files.get("shader.vert.glsl").expect("vert");
        let frag = files.get("shader.frag.glsl").expect("frag");
        let wgsl = files.get("shader.wgsl").expect("wgsl");
        let manifest = files.get("manifest.json").expect("manifest");

        assert_eq!(first_line(vert), "#version 300 es", "{rel}: vert #version");
        assert_eq!(first_line(frag), "#version 300 es", "{rel}: frag #version");
        assert!(wgsl.contains("@vertex"), "{rel}: wgsl @vertex");
        assert!(wgsl.contains("@fragment"), "{rel}: wgsl @fragment");

        let mf: serde_json::Value =
            serde_json::from_str(manifest).unwrap_or_else(|e| panic!("{rel} manifest JSON: {e}"));
        assert_eq!(mf["name"], refl.unit_name);

        if rel.ends_with("ruby_crab.rbst") {
            assert!(
                wgsl.contains("var<private> CARAPACE_PLANES: array<vec4<f32>, 13>"),
                "{rel}: dynamic const array must lower to var<private>"
            );
            assert!(
                wgsl.contains("let _swz_"),
                "{rel}: multi-component swizzle assign must lower to _swz_ temp"
            );
        }
    }
}

#[test]
fn starter_template_with_gl_fragcoord_compiles_and_emits() {
    let src = r#"# frozen_string_literal: true

shader "starter_demo" do
  precision :highp
  target :glsl_es300, :wgsl

  uniform :u_res,  :vec2,  default: [1280.0, 720.0]
  uniform :u_time, :float, default: 0.0

  fragment do
    uv = gl_FragCoord.xy / u_res
    col = vec3(uv.x, uv.y, 0.5 + 0.5 * sin(u_time))
    vec4(col, 1.0)
  end
end
"#;
    let domain = GlslDomain;
    let files = domain.emit("starter_demo.rbst", src).expect("starter emits");
    let frag = files.get("shader.frag.glsl").unwrap();
    let wgsl = files.get("shader.wgsl").unwrap();
    assert_eq!(first_line(frag), "#version 300 es");
    assert!(frag.contains("gl_FragCoord.xy / u_res"));
    assert!(wgsl.contains("in.pos.xy / u.u_res"));
}

#[test]
fn wgsl_lowers_unary_neg_matrix_and_dual_const_arrays() {
    let src = r#"
shader "wgsl_lowering" do
  precision :highp
  target :glsl_es300, :wgsl

  uniform :u_idx, :int, default: 0

  const :BASE_ARR, array(:float, 3), [1.0, 2.0, 3.0]
  const :DERIVED, :float, BASE_ARR[0] + 1.0

  fragment do
    m = mat2(1.0, 0.0, 0.0, 1.0)
    neg_m = -m
    v = neg_m * vec2(BASE_ARR[u_idx], DERIVED)
    vec4(v.x, v.y, 0.0, 1.0)
  end
end
"#;
    let files = GlslDomain.emit("wgsl_lowering.rbst", src).expect("emit");
    let wgsl = files.get("shader.wgsl").unwrap();
    assert!(
        wgsl.contains("const _const_BASE_ARR: array<f32, 3>"),
        "dual const array should emit _const_ copy:\n{wgsl}"
    );
    assert!(
        wgsl.contains("var<private> BASE_ARR: array<f32, 3> = _const_BASE_ARR;"),
        "dual const array should emit var<private>:\n{wgsl}"
    );
    assert!(
        wgsl.contains("const DERIVED: f32 = _const_BASE_ARR[0i] + 1.0;"),
        "const initializer should read _const_BASE_ARR:\n{wgsl}"
    );
    assert!(
        wgsl.contains("(m * -1.0)"),
        "unary minus on matrix must lower to (m * -1.0) in WGSL:\n{wgsl}"
    );
}

#[test]
fn refuses_discard_in_vertex_directly_and_transitively() {
    let direct = r#"
shader "bad_vert_discard" do
  vertex do
    discard
    vec4(0.0, 0.0, 0.0, 1.0)
  end
  fragment do
    vec4(1.0, 0.0, 0.0, 1.0)
  end
end
"#;
    let err = compile("bad_vert_discard.rbst", direct).unwrap_err();
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-GLSL-DISCARD-VERTEX")
    );

    let transitive = r#"
shader "bad_vert_discard_fn" do
  fn :maybe_kill, x: :float, returns: :void do
    if x < 0.0
      discard
    end
  end
  vertex do
    maybe_kill(1.0)
    vec4(0.0, 0.0, 0.0, 1.0)
  end
  fragment do
    vec4(1.0, 0.0, 0.0, 1.0)
  end
end
"#;
    let err2 = compile("bad_vert_discard_fn.rbst", transitive).unwrap_err();
    assert_eq!(
        err2.diagnostics[0].code.as_deref(),
        Some("E-GLSL-DISCARD-VERTEX")
    );
}

#[test]
fn refuses_derivatives_in_non_uniform_and_post_discard_control_flow() {
    let in_branch = r#"
shader "bad_deriv_branch" do
  fragment do
    x = v_uv.x
    if x > 0.5
      g = dFdx(x)
      return vec4(g, 0.0, 0.0, 1.0)
    end
    vec4(0.0, 0.0, 0.0, 1.0)
  end
end
"#;
    let err = compile("bad_deriv_branch.rbst", in_branch).unwrap_err();
    assert_eq!(
        err.diagnostics[0].code.as_deref(),
        Some("E-GLSL-DERIV-CONTROL")
    );

    let post_discard = r#"
shader "bad_deriv_post_discard" do
  fragment do
    if v_uv.x < 0.1
      discard
    end
    g = fwidth(v_uv.y)
    vec4(g, 0.0, 0.0, 1.0)
  end
end
"#;
    let err2 = compile("bad_deriv_post_discard.rbst", post_discard).unwrap_err();
    assert_eq!(
        err2.diagnostics[0].code.as_deref(),
        Some("E-GLSL-DERIV-CONTROL")
    );
}

#[test]
fn refuses_type_errors_bad_swizzles_ub_and_duplicates() {
    // 1. int/float mix
    let mix_src = r#"
shader "bad_mix" do
  fragment do
    x = 1 + 1.0
    vec4(x, 0.0, 0.0, 1.0)
  end
end
"#;
    let e = compile("bad_mix.rbst", mix_src).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-TYPE-MIX"));

    // 2. type mismatch
    let mismatch_src = r#"
shader "bad_mismatch" do
  fragment do
    vec3(1.0, 0.0, 0.0)
  end
end
"#;
    let e = compile("bad_mismatch.rbst", mismatch_src).unwrap_err();
    assert_eq!(
        e.diagnostics[0].code.as_deref(),
        Some("E-GLSL-TYPE-MISMATCH")
    );

    // 3. bad swizzle (out of range & duplicate lvalue)
    let bad_swz = r#"
shader "bad_swz" do
  fragment do
    z = v_uv.z
    vec4(z, 0.0, 0.0, 1.0)
  end
end
"#;
    let e = compile("bad_swz.rbst", bad_swz).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-SWIZZLE"));

    let dup_lval_swz = r#"
shader "bad_lval_swz" do
  fragment do
    p = vec2(0.0)
    p.xx = vec2(1.0, 2.0)
    vec4(p, 0.0, 1.0)
  end
end
"#;
    let e = compile("bad_lval_swz.rbst", dup_lval_swz).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-SWIZZLE"));

    // 4. pow negative & smoothstep reversed
    let bad_pow = r#"
shader "bad_pow" do
  uniform :u_x, :float, default: 0.5
  fragment do
    y = pow(u_x, 2.0)
    vec4(y, 0.0, 0.0, 1.0)
  end
end
"#;
    let e = compile("bad_pow.rbst", bad_pow).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-POW-NEGATIVE"));

    let bad_ss = r#"
shader "bad_ss" do
  fragment do
    y = smoothstep(1.0, 0.0, v_uv.x)
    vec4(y, 0.0, 0.0, 1.0)
  end
end
"#;
    let e = compile("bad_ss.rbst", bad_ss).unwrap_err();
    assert_eq!(
        e.diagnostics[0].code.as_deref(),
        Some("E-GLSL-SMOOTHSTEP-ORDER")
    );

    // 5. duplicate uniform
    let dup_u = r#"
shader "dup_u" do
  uniform :u_t, :float
  uniform :u_t, :float
  fragment do
    vec4(u_t, 0.0, 0.0, 1.0)
  end
end
"#;
    let e = compile("dup_u.rbst", dup_u).unwrap_err();
    assert_eq!(e.diagnostics[0].code.as_deref(), Some("E-GLSL-DUP"));
}

#[test]
fn policy_settings_and_schema_fp_sensitivity_and_registry_dispatch() {
    let base_src = r#"
shader "policy_test", version: "1.2.3" do
  set :rust, :none
  set :fips, :off
  set :pqc, :off
  uniform :u_t, :float, default: 0.0
  fragment do
    vec4(u_t, 0.0, 0.0, 1.0)
  end
end
"#;
    let fips_src = base_src.replace("set :fips, :off", "set :fips, :strict");
    let pqc_src = base_src.replace("set :pqc, :off", "set :pqc, :strict");

    let domain = GlslDomain;
    let mut p1 = Profiler::new("base.rbst", base_src.len());
    let r_base = domain.compile_check("base.rbst", base_src, &mut p1).unwrap();
    assert_eq!(r_base.version, "1.2.3");
    assert!(r_base.pure_dsl);
    assert!(!r_base.fips_strict);
    assert!(!r_base.pqc_strict);

    let mut p2 = Profiler::new("base.rbst", fips_src.len());
    let r_fips = domain.compile_check("base.rbst", &fips_src, &mut p2).unwrap();
    assert!(r_fips.fips_strict);
    assert!(!r_fips.pqc_strict);
    assert_ne!(r_fips.schema_fp, r_base.schema_fp);

    let mut p3 = Profiler::new("base.rbst", pqc_src.len());
    let r_pqc = domain.compile_check("base.rbst", &pqc_src, &mut p3).unwrap();
    assert!(!r_pqc.fips_strict);
    assert!(r_pqc.pqc_strict);
    assert_ne!(r_pqc.schema_fp, r_base.schema_fp);
    assert_ne!(r_pqc.schema_fp, r_fips.schema_fp);

    // DomainRegistry dispatch + profiler phase check
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(GlslDomain)).unwrap();
    assert_eq!(
        DomainRegistry::detect_root(base_src).unwrap().as_deref(),
        Some("shader")
    );
    assert!(reg.get_by_root("shader").is_some());
    assert!(reg.get_by_domain("gpu").is_some());

    let unit = reg
        .emit_unit(
            "policy_test.rbst",
            &pqc_src,
            &CompilePolicy::default(),
            &InvariantSuite::default_universal(),
        )
        .unwrap();
    assert_eq!(unit.reflection.compiler, "r2r-glsl");
    assert!(unit.reflection.pqc_strict);
    let phase_names: Vec<&str> = unit
        .profile
        .phases
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert!(phase_names.contains(&"parse_and_read"));
    assert!(phase_names.contains(&"analyze"));
    assert!(phase_names.contains(&"reflect"));
    assert!(phase_names.contains(&"emit_code"));
}

#[test]
fn bitwise_ops_bitcount_compound_assigns_and_pitch_class_mask() {
    let src = r#"
shader "pitch_mask" do
  uniform :u_mask, :uint, default: 2741
  uniform :u_pc, :int, default: 0, range: 0..11
  fragment do
    pc = u_pc
    active = ((u_mask >> pc) & uint(1)) != uint(0)
    bits = u_mask
    bits &= uint(4095)
    bits |= uint(1) << pc
    bits ^= uint(15)
    bits <<= 1
    bits >>= uint(1)
    inv = ~bits
    v4 = ivec4(1, 2, 3, 4) & 3
    v4 |= 1
    uv2 = uvec2(u_mask, inv)
    uv2 >>= pc
    n_u = bitCount(u_mask)
    n_i = bitCount(pc)
    n_iv = bitCount(v4)
    n_uv = bitCount(uv2)
    bright = active ? 1.0 : 0.0
    vec4(bright, float(n_u + n_i + n_iv.x + n_uv.x) / 32.0, 0.0, 1.0)
  end
end
"#;
    let ir = compile("pitch_mask.rbst", src).expect("compile pitch_mask");
    let files = emit_files(&ir).expect("emit pitch_mask");
    let glsl = &files["shader.frag.glsl"];
    let wgsl = &files["shader.wgsl"];

    assert!(glsl.contains("(u_mask >> pc & uint(1)) != uint(0)"), "glsl:\n{glsl}");
    assert!(glsl.contains("bits &= uint(4095);"), "glsl:\n{glsl}");
    assert!(glsl.contains("bits |= uint(1) << pc;"), "glsl:\n{glsl}");
    assert!(glsl.contains("bits ^= uint(15);"), "glsl:\n{glsl}");
    assert!(glsl.contains("bits <<= 1;"), "glsl:\n{glsl}");
    assert!(glsl.contains("bits >>= uint(1);"), "glsl:\n{glsl}");
    assert!(glsl.contains("uint inv = ~bits;"), "glsl:\n{glsl}");
    assert!(glsl.contains("bitCount(u_mask)"), "glsl:\n{glsl}");
    assert!(glsl.contains("bitCount(pc)"), "glsl:\n{glsl}");
    assert!(glsl.contains("bitCount(uv2)"), "glsl:\n{glsl}");

    assert!(
        wgsl.contains("((u.u_mask >> u32(pc)) & u32(1i)) != u32(0i)"),
        "wgsl:\n{wgsl}"
    );
    assert!(wgsl.contains("bits &= u32(4095i);"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("bits |= u32(1i) << u32(pc);"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("bits ^= u32(15i);"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("bits <<= u32(1i);"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("bits >>= u32(1i);"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("var inv: u32 = ~bits;"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("vec4<i32>(1i, 2i, 3i, 4i) & vec4<i32>(3i)"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("v4 |= vec4<i32>(1i);"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("uv2 >>= vec2<u32>(u32(pc));"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("i32(countOneBits(u.u_mask))"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("countOneBits(pc)"), "wgsl:\n{wgsl}");
    assert!(wgsl.contains("vec2<i32>(countOneBits(uv2))"), "wgsl:\n{wgsl}");
}

#[test]
fn bitwise_const_eval_folding_and_checked_shifts() {
    let ok_src = r#"
shader "const_bits" do
  const :N, :int, (1 << 2) | (3 ^ 1)
  const :U, :uint, (uint(15) >> 1) & uint(7)
  const :BC, :int, bitCount(uint(15))
  fragment do
    acc = 0
    (0...BC).each do |i|
      acc += i
    end
    big = 1 << 32
    vec4(float(acc + N + big + int(U)), 0.0, 0.0, 1.0)
  end
end
"#;
    let ir = compile("const_bits.rbst", ok_src).expect("compile const_bits");
    let files = emit_files(&ir).expect("emit const_bits");
    assert!(files["shader.frag.glsl"].contains("for (int i = 0; i < 4; i += 1)"));

    for (name, expr, code) in [
        ("div_and", "10 / (1 & 2)", "E-GLSL-DIV-ZERO"),
        ("div_shr_u", "uint(10) / (uint(4) >> 3)", "E-GLSL-DIV-ZERO"),
        ("div_not", "10 / (~(-1))", "E-GLSL-DIV-ZERO"),
        ("div_bc", "10 / bitCount(0)", "E-GLSL-DIV-ZERO"),
    ] {
        let src = format!(
            "shader \"{name}\" do\n  fragment do\n    x = {expr}\n    vec4(float(x), 0.0, 0.0, 1.0)\n  end\nend\n"
        );
        let err = compile(&format!("{name}.rbst"), &src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some(code), "{name}");
    }

    let oob_src = r#"
shader "oob_bit" do
  const :ARR, array(:float, 3), [1.0, 2.0, 3.0]
  fragment do
    vec4(ARR[(1 << 2) | 1], 0.0, 0.0, 1.0)
  end
end
"#;
    let err = compile("oob_bit.rbst", oob_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GLSL-INDEX-OOB"));
}

#[test]
fn bitwise_negative_type_errors() {
    for (name, body) in [
        ("float_and", "x = u_f & 1.0\n    vec4(x, 0.0, 0.0, 1.0)"),
        ("float_not", "x = ~u_f\n    vec4(x, 0.0, 0.0, 1.0)"),
        ("float_shl", "x = u_f << 1\n    vec4(x, 0.0, 0.0, 1.0)"),
        ("float_bc", "x = bitCount(u_f)\n    vec4(float(x), 0.0, 0.0, 1.0)"),
        ("bool_and", "x = u_b & true\n    vec4(x ? 1.0 : 0.0, 0.0, 0.0, 1.0)"),
        ("bool_not", "x = ~u_b\n    vec4(x ? 1.0 : 0.0, 0.0, 0.0, 1.0)"),
        ("signed_unsigned_mix", "x = u_i & u_u\n    vec4(float(x), 0.0, 0.0, 1.0)"),
        ("vec_signed_unsigned", "x = ivec2(1) | uvec2(uint(1))\n    vec4(float(x.x), 0.0, 0.0, 1.0)"),
        ("scalar_shift_by_vec", "x = u_i << ivec2(1, 2)\n    vec4(float(x), 0.0, 0.0, 1.0)"),
    ] {
        let src = format!(
            "shader \"{name}\" do\n  uniform :u_f, :float\n  uniform :u_b, :bool\n  uniform :u_i, :int\n  uniform :u_u, :uint\n  fragment do\n    {body}\n  end\nend\n"
        );
        let err = compile(&format!("{name}.rbst"), &src).unwrap_err();
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-GLSL-TYPE-MISMATCH"),
            "{name}: {:?}",
            err.diagnostics
        );
    }
}

#[test]
fn escapes_glsl_es300_reserved_identifiers() {
    let src = r#"
shader "kw_escape" do
  precision :highp
  target :glsl_es300, :wgsl

  uniform :u_time, :float, default: 0.0

  struct :Tap do
    field :output, :float
    field :half, :vec2
  end

  fn :ink_join, acc: :vec4, cand: :vec4, input: :float, returns: :vec4 do
    double = clamp(input, 0.0, 1.0)
    r2r_kw_out = mix(acc, cand, double * 0.5)
    out = mix(r2r_kw_out, cand, double)
    out
  end

  fragment do
    acc = vec4(0.0, 0.0, 0.0, 1.0)
    cand = vec4(1.0, 0.5, 0.25, 1.0)
    tap = Tap(0.5, vec2(0.2, 0.4))
    sum = 0.0
    (0...3).each do |sample|
      sum += float(sample) * tap.output + tap.half.x
    end
    ink_join(acc, cand, clamp(sum * 0.1 + u_time * 0.0, 0.0, 1.0))
  end
end
"#;
    let ir = compile("kw_escape.rbst", src).expect("compile kw_escape");
    let files = emit_files(&ir).expect("emit kw_escape");
    let frag = files.get("shader.frag.glsl").expect("shader.frag.glsl");
    assert!(frag.contains("float r2r_kw_double ="), "frag:\n{frag}");
    assert!(frag.contains("vec4 r2r_kw_r2r_kw_out ="), "r2r_kw_* must escape to avoid collision:\n{frag}");
    assert!(frag.contains("vec4 r2r_kw_out ="), "frag:\n{frag}");
    assert!(frag.contains("return r2r_kw_out;"), "frag:\n{frag}");
    assert!(frag.contains("float r2r_kw_input"), "frag:\n{frag}");
    assert!(frag.contains("float r2r_kw_output;"), "frag:\n{frag}");
    assert!(frag.contains("vec2 r2r_kw_half;"), "frag:\n{frag}");
    assert!(frag.contains("for (int r2r_kw_sample = 0; r2r_kw_sample < 3; r2r_kw_sample += 1)"), "frag:\n{frag}");
    assert!(frag.contains("tap.r2r_kw_output"), "frag:\n{frag}");
    assert!(frag.contains("tap.r2r_kw_half.x"), "frag:\n{frag}");
    assert!(!frag.contains("vec4 out ="), "bare `vec4 out =` must not appear:\n{frag}");
    assert!(!frag.contains("return out;"), "bare `return out;` must not appear:\n{frag}");
    assert!(frag.contains("vec4 acc"), "non-reserved `acc` must not be prefixed:\n{frag}");
    assert!(frag.contains("vec4 cand"), "non-reserved `cand` must not be prefixed:\n{frag}");
    assert!(frag.contains("uniform float u_time;"), "uniform `u_time` must not be prefixed:\n{frag}");
}

#[test]
fn glsl_es300_sampler2d_texture_emission() {
    let src = r#"
shader "sdf_glyph" do
  target :glsl_es300
  uniform :u_sdf, :image
  uniform :u_ink, :vec3, default: [0.1, 0.1, 0.1]
  varying :v_uv, :vec2
  fragment do
    d = sample(u_sdf, v_uv).r
    a = smoothstep(0.45, 0.55, d)
    vec4(u_ink, a)
  end
end
"#;
    let ir = compile("sdf_glyph.rbst", src).expect("compile target :glsl_es300 with :image");
    let files = emit_files(&ir).expect("emit_files");
    let frag = files.get("shader.frag.glsl").expect("shader.frag.glsl");
    assert!(frag.contains("uniform sampler2D u_sdf;"), "frag:\n{frag}");
    assert!(frag.contains("texture(u_sdf, v_uv)"), "frag:\n{frag}");
    assert!(!files.contains_key("shader.wgsl"));
}

#[test]
fn glsl_es300_emits_domain_pure_webgl2_runner_js() {
    let src = r#"
shader "hero_wave" do
  target :glsl_es300
  uniform :u_time, :float, default: 0.0
  uniform :u_dark, :float, default: 0.0
  uniform :u_intensity, :float, default: 0.75
  uniform :u_sdf, :image
  varying :v_uv, :vec2
  fragment do
    out = sample(u_sdf, v_uv).r * u_intensity + 0.0 * (u_time + u_dark)
    vec4(out, out, out, 1.0)
  end
end
"#;
    let ir = compile("hero_wave.rbst", src).expect("compile hero_wave");
    let files = emit_files(&ir).expect("emit_files");
    let js = files.get("shader.js").expect("GLSL ES 3.00 must emit shader.js");
    assert!(js.starts_with("// Generated by r2r-glsl — do not edit.\n"), "bad header: {}", first_line(js));
    assert!(js.contains("const STEM = \"hero_wave\";"), "expected STEM = hero_wave");
    assert!(!js.contains("MOUNT"), "shader.js must not contain HTTP MOUNT");
    assert!(!js.contains("LEAF"), "shader.js must not contain HTTP LEAF");
    assert!(js.contains("canvas[data-r2r-shader=\"${STEM}\"]"), "expected domain-pure canvas selector");
    assert!(js.contains("window.r2rShaders"));
    assert!(js.contains("data-r2r-shader-ready"));
    assert!(js.contains("r2r:shader-ready"));
    assert!(js.contains("getShaderInfoLog"));
    assert!(js.contains("u_intensity"));
    assert!(js.contains("u_sdf"));
    assert!(js.contains("data-texture-sdf-"));
    assert!(!js.contains("float out ="), "reserved GLSL `out` must be escaped in shader.js");
    assert!(!js.contains("vec4 out ="), "reserved GLSL `out` must be escaped in shader.js");
}

#[test]
fn wgsl_and_sksl_only_shaders_do_not_emit_webgl2_runner_js() {
    let wgsl_src = r#"
shader "wgsl_only" do
  target :wgsl
  fragment do
    vec4(1.0, 0.0, 0.0, 1.0)
  end
end
"#;
    let wgsl_ir = compile("wgsl_only.rbst", wgsl_src).expect("compile wgsl_only");
    let wgsl_files = emit_files(&wgsl_ir).expect("emit wgsl_only");
    assert!(!wgsl_files.contains_key("shader.js"), "WGSL-only must not emit shader.js");

    let sksl_src = r#"
shader "sksl_only" do
  target :sksl
  fragment do
    vec4(0.0, 1.0, 0.0, 1.0)
  end
end
"#;
    let sksl_ir = compile("sksl_only.rbst", sksl_src).expect("compile sksl_only");
    let sksl_files = emit_files(&sksl_ir).expect("emit sksl_only");
    assert!(!sksl_files.contains_key("shader.js"), "SkSL-only must not emit shader.js");
}
