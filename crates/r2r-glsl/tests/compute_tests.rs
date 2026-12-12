use r2r_core::{Domain, Profiler};
use r2r_glsl::compute_eval::{dispatch, BufferData, ComputeInputs, Value};
use r2r_glsl::{compile, emit_files, GlslDomain};
use std::collections::{BTreeMap, BTreeSet};

fn assert_balanced_delims(src: &str, label: &str) {
    let mut stack = Vec::new();
    for line in src.lines() {
        let code = line.split("//").next().unwrap_or("");
        for ch in code.chars() {
            match ch {
                '{' | '(' | '[' => stack.push(ch),
                '}' => assert_eq!(stack.pop(), Some('{'), "{label}: unbalanced '{ch}'"),
                ')' => assert_eq!(stack.pop(), Some('('), "{label}: unbalanced '{ch}'"),
                ']' => assert_eq!(stack.pop(), Some('['), "{label}: unbalanced '{ch}'"),
                _ => {}
            }
        }
    }
    assert!(stack.is_empty(), "{label}: unclosed delimiters: {stack:?}");
}

fn validate_wgsl_compute(
    wgsl: &str,
    wg: [u32; 3],
    expect_wg_var: bool,
    expect_barrier: bool,
    expect_array_len: bool,
) {
    assert_balanced_delims(wgsl, "WGSL");
    assert!(
        wgsl.contains(&format!("@compute @workgroup_size({}, {}, {})", wg[0], wg[1], wg[2])),
        "missing @compute @workgroup_size in:\n{wgsl}"
    );
    assert!(wgsl.contains("fn cs_main("), "missing fn cs_main in:\n{wgsl}");
    assert!(!wgsl.contains("vs_main"), "unexpected vs_main in compute WGSL");
    assert!(!wgsl.contains("fs_main"), "unexpected fs_main in compute WGSL");
    assert!(!wgsl.contains("VsOut"), "unexpected VsOut in compute WGSL");
    assert!(
        wgsl.contains("var<storage, read>") || wgsl.contains("var<storage, read_write>"),
        "missing var<storage, ...> in:\n{wgsl}"
    );
    let mut bindings = BTreeSet::new();
    for line in wgsl.lines() {
        if let Some(rest) = line.trim().strip_prefix("@group(") {
            let (g_str, after_g) = rest.split_once(") @binding(").expect("binding syntax");
            let (b_str, _) = after_g.split_once(')').expect("binding close");
            let pair = (g_str.parse::<u32>().unwrap(), b_str.parse::<u32>().unwrap());
            assert!(bindings.insert(pair), "duplicate WGSL @group/@binding {pair:?}");
        }
    }
    assert!(!bindings.is_empty(), "expected at least one WGSL binding");
    if expect_wg_var {
        assert!(wgsl.contains("var<workgroup>"), "missing var<workgroup> in:\n{wgsl}");
    }
    if expect_barrier {
        assert!(wgsl.contains("workgroupBarrier()"), "missing workgroupBarrier() in:\n{wgsl}");
    }
    if expect_array_len {
        assert!(wgsl.contains("arrayLength(&"), "missing arrayLength(&...) in:\n{wgsl}");
    }
}

fn validate_msl_compute(
    msl: &str,
    wg: [u32; 3],
    expect_wg_var: bool,
    expect_barrier: bool,
    expect_lengths_slot: Option<u32>,
) {
    assert_balanced_delims(msl, "MSL");
    assert!(msl.contains("#include <metal_stdlib>"), "missing metal_stdlib include");
    assert!(msl.contains("using namespace metal;"), "missing using namespace metal");
    assert!(
        msl.contains(&format!("// @workgroup_size({}, {}, {})", wg[0], wg[1], wg[2])),
        "missing MSL @workgroup_size comment"
    );
    assert!(msl.contains("kernel void cs_main("), "missing kernel void cs_main");
    assert!(
        msl.contains("device const ") || msl.contains("device "),
        "missing device storage qualifier in MSL"
    );
    assert!(
        msl.contains("[[thread_position_in_grid]]"),
        "missing [[thread_position_in_grid]] in MSL"
    );
    let mut slots = BTreeSet::new();
    for line in msl.lines() {
        if let Some((_, tail)) = line.split_once("[[buffer(") {
            let (num, _) = tail.split_once(")]]").expect("buffer slot close");
            let slot = num.parse::<u32>().unwrap();
            assert!(slots.insert(slot), "duplicate MSL [[buffer({slot})]]");
        }
    }
    assert!(!slots.is_empty(), "expected at least one MSL buffer slot");
    if expect_wg_var {
        assert!(msl.contains("threadgroup "), "missing threadgroup var in MSL");
    }
    if expect_barrier {
        assert!(
            msl.contains("threadgroup_barrier(mem_flags::mem_threadgroup)"),
            "missing threadgroup_barrier in MSL"
        );
    }
    if let Some(slot) = expect_lengths_slot {
        assert!(msl.contains("struct _R2rBufferLengths"), "missing _R2rBufferLengths");
        assert!(
            msl.contains(&format!("constant _R2rBufferLengths& _r2r_lengths [[buffer({slot})]]")),
            "expected _r2r_lengths at [[buffer({slot})]] in:\n{msl}"
        );
    }
}

#[test]
fn saxpy_e2e_wgsl_msl_manifest_reflection_and_eval() {
    let src = r#"
shader "saxpy" do
  target :wgsl, :msl
  uniform :alpha, :float
  storage :x, array(:float), access: :read
  storage :y, array(:float), access: :read_write
  compute workgroup_size: [16, 1, 1] do
    i = global_invocation_id.x
    if i < array_length(y)
      y[i] = alpha * x[i] + y[i]
    end
  end
end
"#;
    let ir = compile("saxpy.rbst", src).expect("saxpy compiles");
    let n = 53usize;
    let alpha = 2.5f32;
    let x: Vec<f32> = (0..n).map(|i| (i as f32) * 0.25 - 3.0).collect();
    let y: Vec<f32> = (0..n).map(|i| (i as f32) * 1.5 + 1.0).collect();
    let expected: Vec<f32> = x.iter().zip(&y).map(|(&xi, &yi)| alpha * xi + yi).collect();

    let mut inputs = ComputeInputs::default();
    inputs.uniforms.insert("alpha".into(), Value::Float(alpha));
    inputs.buffers.insert("x".into(), BufferData::f32(x));
    inputs.buffers.insert("y".into(), BufferData::f32(y));
    let res = dispatch(&ir, [4, 1, 1], inputs).expect("saxpy dispatch");
    assert_eq!(res.invocations, 64);
    assert_eq!(res.barriers_hit, 0);
    let got = res.buffers["y"].as_f32().unwrap();
    assert_eq!(got.len(), n);
    for (i, (&g, &e)) in got.iter().zip(&expected).enumerate() {
        assert!((g - e).abs() < 1e-6, "saxpy[{i}]: got {g}, expected {e}");
    }

    let domain = GlslDomain;
    let mut prof = Profiler::new("saxpy.rbst", src.len());
    let (refl, files) = domain.compile_emit("saxpy.rbst", src, &mut prof).expect("compile_emit");
    assert_eq!(refl.entrypoints.len(), 1);
    assert_eq!(refl.entrypoints[0].name, "cs_main");
    assert_eq!(refl.entrypoints[0].kind, "compute");
    let sb = refl.types.iter().find(|t| t.name == "StorageBuffers").expect("StorageBuffers");
    assert_eq!(sb.fields.len(), 2);
    assert_eq!((sb.fields[0].name.as_str(), sb.fields[0].kind.as_str()), ("x", "read"));
    assert_eq!((sb.fields[1].name.as_str(), sb.fields[1].kind.as_str()), ("y", "read_write"));

    assert!(!files.contains_key("shader.vert.glsl"));
    assert!(!files.contains_key("shader.frag.glsl"));
    let wgsl = &files["shader.wgsl"];
    let msl = &files["shader.metal"];
    let mjs = &files["shader.mjs"];
    assert!(mjs.contains("export const WGSL = "));
    assert!(mjs.contains("export const MSL = "));

    let manifest: serde_json::Value = serde_json::from_str(&files["manifest.json"]).unwrap();
    assert_eq!(manifest["stage"], "compute");
    assert_eq!(manifest["workgroup_size"], serde_json::json!([16, 1, 1]));
    assert_eq!(manifest["storages"].as_array().unwrap().len(), 2);
    let lengths_slot = manifest["msl_lengths_buffer"].as_u64().expect("msl_lengths_buffer") as u32;
    assert_eq!(lengths_slot, 3);

    validate_wgsl_compute(wgsl, [16, 1, 1], false, false, true);
    validate_msl_compute(msl, [16, 1, 1], false, false, Some(lengths_slot));
}

#[test]
fn workgroup_neighbor_swap_and_anti_tautology() {
    let swap_src = r#"
shader "neighbor_swap" do
  target :wgsl, :msl
  storage :src, array(:float), access: :read
  storage :dst, array(:float), access: :read_write
  workgroup :tile, array(:float, 16)
  compute workgroup_size: [16, 1, 1] do
    gid = global_invocation_id.x
    lid = local_invocation_id.x
    tile[lid] = src[gid]
    workgroup_barrier()
    dst[gid] = tile[(lid + uint(1)) % uint(16)]
  end
end
"#;
    let ir = compile("swap.rbst", swap_src).expect("swap compiles");
    let src_data: Vec<f32> = (0..32).map(|i| (i + 1) as f32).collect();
    let mut expected = vec![0.0f32; 32];
    for wg in 0..2 {
        for l in 0..16 {
            expected[wg * 16 + l] = src_data[wg * 16 + ((l + 1) % 16)];
        }
    }
    let mut inputs = ComputeInputs::default();
    inputs.buffers.insert("src".into(), BufferData::f32(src_data.clone()));
    inputs.buffers.insert("dst".into(), BufferData::f32(vec![0.0; 32]));
    let res = dispatch(&ir, [2, 1, 1], inputs).expect("swap dispatch");
    assert_eq!(res.barriers_hit, 2);
    assert_eq!(res.buffers["dst"].as_f32().unwrap(), expected.as_slice());

    let files = emit_files(&ir).expect("emit");
    validate_wgsl_compute(&files["shader.wgsl"], [16, 1, 1], true, true, false);
    validate_msl_compute(&files["shader.metal"], [16, 1, 1], true, true, None);

    // Anti-tautology 1: removing workgroup_barrier() MUST fail to match reference.
    let no_barrier_src = swap_src.replace("workgroup_barrier()", "");
    let nb_ir = compile("swap_nobar.rbst", &no_barrier_src).expect("no-barrier compiles");
    let mut nb_in = ComputeInputs::default();
    nb_in.buffers.insert("src".into(), BufferData::f32(src_data));
    nb_in.buffers.insert("dst".into(), BufferData::f32(vec![0.0; 32]));
    let nb_res = dispatch(&nb_ir, [2, 1, 1], nb_in).expect("no-barrier runs");
    assert_eq!(nb_res.barriers_hit, 0);
    assert_ne!(
        nb_res.buffers["dst"].as_f32().unwrap(),
        expected.as_slice(),
        "without barrier, thread 0 must observe zero-init tile[1] instead of src[1]"
    );

    // Anti-tautology 2: divergent barrier MUST error in compute_eval.
    let div_src = r#"
shader "div_barrier" do
  target :wgsl
  storage :dst, array(:uint), access: :read_write
  compute workgroup_size: [16, 1, 1] do
    if local_invocation_id.x < uint(8)
      workgroup_barrier()
    end
    dst[global_invocation_id.x] = local_invocation_id.x
  end
end
"#;
    let div_ir = compile("div.rbst", div_src).expect("div compiles");
    let mut div_in = ComputeInputs::default();
    div_in.buffers.insert("dst".into(), BufferData::u32(vec![0; 16]));
    let err = dispatch(&div_ir, [1, 1, 1], div_in).expect_err("divergent barrier must fail");
    assert!(err.contains("divergent"), "expected divergent barrier error, got: {err}");
}

#[test]
fn workgroup_tree_reduction_64x3() {
    let src = r#"
shader "reduce64" do
  target :wgsl, :msl
  storage :inp, array(:float), access: :read
  storage :out, array(:float), access: :read_write
  workgroup :tile, array(:float, 64)
  compute workgroup_size: [64, 1, 1] do
    gid = global_invocation_id.x
    lid = local_invocation_index
    tile[lid] = inp[gid]
    workgroup_barrier()
    (0...6).each do |step|
      stride = uint(32) >> uint(step)
      if lid < stride
        tile[lid] += tile[lid + stride]
      end
      workgroup_barrier()
    end
    if lid == uint(0)
      out[workgroup_id.x] = tile[0]
    end
  end
end
"#;
    let ir = compile("reduce64.rbst", src).expect("reduce64 compiles");
    let data: Vec<f32> = (0..192).map(|i| ((i % 17) as f32) * 0.5 - 2.0).collect();
    let expected: Vec<f32> = (0..3)
        .map(|wg| data[wg * 64..(wg + 1) * 64].iter().copied().sum())
        .collect();
    let mut inputs = ComputeInputs::default();
    inputs.buffers.insert("inp".into(), BufferData::f32(data));
    inputs.buffers.insert("out".into(), BufferData::f32(vec![0.0; 3]));
    let res = dispatch(&ir, [3, 1, 1], inputs).expect("reduce64 dispatch");
    assert_eq!(res.invocations, 192);
    assert_eq!(res.barriers_hit, 21);
    let got = res.buffers["out"].as_f32().unwrap();
    for (wg, (&g, &e)) in got.iter().zip(&expected).enumerate() {
        assert!((g - e).abs() < 1e-4, "wg {wg}: got {g}, expected {e}");
    }
    let files = emit_files(&ir).expect("emit");
    validate_wgsl_compute(&files["shader.wgsl"], [64, 1, 1], true, true, false);
    validate_msl_compute(&files["shader.metal"], [64, 1, 1], true, true, None);
}

#[test]
fn slm_gemv_kernel_matches_scalar_rust() {
    let src = r#"
shader "gemv_8x16" do
  target :wgsl, :msl
  storage :w, array(:float), access: :read
  storage :x, array(:float), access: :read
  storage :y, array(:float), access: :read_write
  compute workgroup_size: 8 do
    row = global_invocation_id.x
    acc = 0.0
    (0...16).each do |col|
      acc += w[row * uint(16) + uint(col)] * x[uint(col)]
    end
    y[row] = acc
  end
end
"#;
    let ir = compile("gemv.rbst", src).expect("gemv compiles");
    let (rows, cols) = (8usize, 16usize);
    let w: Vec<f32> = (0..rows * cols).map(|i| ((i as f32) * 0.13).sin()).collect();
    let x: Vec<f32> = (0..cols).map(|c| (c as f32) * 0.25 - 1.5).collect();
    let expected: Vec<f32> = (0..rows)
        .map(|r| (0..cols).map(|c| w[r * cols + c] * x[c]).sum())
        .collect();
    let mut inputs = ComputeInputs::default();
    inputs.buffers.insert("w".into(), BufferData::f32(w));
    inputs.buffers.insert("x".into(), BufferData::f32(x));
    inputs.buffers.insert("y".into(), BufferData::f32(vec![0.0; rows]));
    let res = dispatch(&ir, [1, 1, 1], inputs).expect("gemv dispatch");
    for (r, (&g, &e)) in res.buffers["y"].as_f32().unwrap().iter().zip(&expected).enumerate() {
        assert!((g - e).abs() < 1e-5, "gemv row {r}: got {g}, expected {e}");
    }
    let files = emit_files(&ir).expect("emit");
    validate_wgsl_compute(&files["shader.wgsl"], [8, 1, 1], false, false, false);
    validate_msl_compute(&files["shader.metal"], [8, 1, 1], false, false, None);
}

#[test]
fn slm_q4_packed_nibble_unpack_and_dot() {
    let src = r#"
shader "q4_dot" do
  target :wgsl, :msl
  uniform :scale, :float, default: 0.125
  storage :packed, array(:uint), access: :read
  storage :x, array(:float), access: :read
  storage :out, array(:float), access: :read_write
  fn :dequant_nibble, word: :uint, shift: :uint, s: :float, returns: :float do
    q = (word >> shift) & uint(15)
    (float(q) - 8.0) * s
  end
  compute workgroup_size: 4 do
    row = global_invocation_id.x
    acc = 0.0
    (0...2).each do |widx|
      word = packed[row * uint(2) + uint(widx)]
      (0...8).each do |k|
        w_val = dequant_nibble(word, uint(k * 4), scale)
        acc += w_val * x[uint(widx * 8 + k)]
      end
    end
    out[row] = acc
  end
end
"#;
    let ir = compile("q4_dot.rbst", src).expect("q4_dot compiles");
    let scale = 0.125f32;
    let packed: Vec<u32> = vec![
        0x0123_4567, 0x89AB_CDEF,
        0xFEDC_BA98, 0x7654_3210,
        0x0F0F_5A5A, 0xA5A5_F0F0,
        0x1122_3344, 0x5566_7788,
    ];
    let x: Vec<f32> = (0..16).map(|i| (i as f32) * 0.2 - 1.0).collect();
    let mut expected = vec![0.0f32; 4];
    for row in 0..4 {
        let mut acc = 0.0f32;
        for widx in 0..2 {
            let word = packed[row * 2 + widx];
            for k in 0..8 {
                let q = (word >> (k * 4)) & 15;
                acc += ((q as f32) - 8.0) * scale * x[widx * 8 + k];
            }
        }
        expected[row] = acc;
    }
    let mut inputs = ComputeInputs::default(); // omits scale to exercise UniformSpec::default
    inputs.buffers.insert("packed".into(), BufferData::u32(packed));
    inputs.buffers.insert("x".into(), BufferData::f32(x));
    inputs.buffers.insert("out".into(), BufferData::f32(vec![0.0; 4]));
    let res = dispatch(&ir, [1, 1, 1], inputs).expect("q4_dot dispatch");
    for (r, (&g, &e)) in res.buffers["out"].as_f32().unwrap().iter().zip(&expected).enumerate() {
        assert!((g - e).abs() < 1e-5, "q4_dot row {r}: got {g}, expected {e}");
    }
    let files = emit_files(&ir).expect("emit");
    let (wgsl, msl) = (&files["shader.wgsl"], &files["shader.metal"]);
    validate_wgsl_compute(wgsl, [4, 1, 1], false, false, false);
    validate_msl_compute(msl, [4, 1, 1], false, false, None);
    assert!(wgsl.contains(">>") && wgsl.contains("&"), "WGSL missing bitwise ops:\n{wgsl}");
    assert!(msl.contains(">>") && msl.contains("&"), "MSL missing bitwise ops:\n{msl}");
}

#[test]
fn eval_helpers_inout_structs_swizzles_math_and_runtime_errors() {
    let src = r#"
shader "misc_ops" do
  target :wgsl
  const :BIAS, :float, 0.5
  struct :Pair do
    field :a, :float
    field :b, :float
  end
  storage :inp, array(:float), access: :read
  storage :out, array(:float), access: :read_write
  fn :bump, v: inout(:float), returns: :void do
    v += BIAS
  end
  compute workgroup_size: [2, 1, 1] do
    i = global_invocation_id.x
    v = vec2(inp[i], 3.0)
    v.y = 4.0
    p = Pair(v.x, v.y)
    acc = dot(v, vec2(1.0, 1.0)) + length(vec2(p.a, p.b)) + float(bitCount(uint(15)))
    acc = clamp(acc, 0.0, 100.0) + inversesqrt(4.0) + tanh(0.0) + mod(5.5, 2.0)
    bump(acc)
    out[i] = acc
  end
end
"#;
    let ir = compile("misc.rbst", src).expect("misc compiles");
    let mut inputs = ComputeInputs::default();
    inputs.buffers.insert("inp".into(), BufferData::f32(vec![3.0, 0.0]));
    inputs.buffers.insert("out".into(), BufferData::f32(vec![0.0, 0.0]));
    let res = dispatch(&ir, [1, 1, 1], inputs).expect("misc dispatch");
    let got = res.buffers["out"].as_f32().unwrap();
    // i=0: dot((3,4),(1,1))=7 + len(3,4)=5 + bitCount(15)=4 => 16 + 0.5 + 0 + 1.5 + 0.5 = 18.5
    // i=1: dot((0,4),(1,1))=4 + len(0,4)=4 + 4 => 12 + 0.5 + 0 + 1.5 + 0.5 = 14.5
    assert!((got[0] - 18.5).abs() < 1e-5, "got[0]={}", got[0]);
    assert!((got[1] - 14.5).abs() < 1e-5, "got[1]={}", got[1]);

    // Runtime error paths:
    let gfx = compile("gfx.rbst", r#"shader "g" do fragment do vec4(1.0) end end"#).unwrap();
    assert!(dispatch(&gfx, [1, 1, 1], ComputeInputs::default()).is_err());
    assert!(dispatch(&ir, [0, 1, 1], ComputeInputs::default()).is_err());
    assert!(dispatch(&ir, [1, 1, 1], ComputeInputs::default()).is_err()); // missing buffers
    let mut oob = ComputeInputs::default();
    oob.buffers.insert("inp".into(), BufferData::f32(vec![1.0])); // len 1 < 2 threads
    oob.buffers.insert("out".into(), BufferData::f32(vec![0.0, 0.0]));
    assert!(dispatch(&ir, [1, 1, 1], oob).unwrap_err().contains("out of bounds"));
    let _ = BTreeMap::<String, Value>::new();
}

#[test]
fn negative_compile_time_compute_diagnostics() {
    let cases = [
        ("E-GLSL-IMMUTABLE", r#"shader "ro" do storage :a, array(:float), access: :read; compute workgroup_size: [1] do a[0] = 1.0 end end"#),
        ("E-GLSL-STAGE", r#"shader "cv" do vertex do vec4(0.0) end; compute workgroup_size: [1] do end end"#),
        ("E-GLSL-STAGE", r#"shader "cf" do fragment do vec4(1.0) end; compute workgroup_size: [1] do end end"#),
        ("E-GLSL-STAGE", r#"shader "cvar" do varying :v, :vec2; compute workgroup_size: [1] do end end"#),
        ("E-GLSL-STAGE", r#"shader "st_no_c" do storage :a, array(:float); fragment do vec4(1.0) end end"#),
        ("E-GLSL-STAGE", r#"shader "wg_no_c" do workgroup :w, array(:float, 4); fragment do vec4(1.0) end end"#),
        ("E-GLSL-TARGET", r#"shader "c_es" do target :glsl_es300; compute workgroup_size: [1] do end end"#),
        ("E-GLSL-TARGET", r#"shader "c_sk" do target :sksl; compute workgroup_size: [1] do end end"#),
        ("E-GLSL-TARGET", r#"shader "g_msl" do target :msl; fragment do vec4(1.0) end end"#),
        ("E-GLSL-BINDING", r#"shader "dup_b" do storage :a, array(:float), group: 0, binding: 1; storage :b, array(:float), group: 0, binding: 1; compute workgroup_size: [1] do end end"#),
        ("E-GLSL-BINDING", r#"shader "u_col" do uniform :u, :float; storage :a, array(:float), group: 0, binding: 0; compute workgroup_size: [1] do end end"#),
        ("E-GLSL-COMPUTE", r#"shader "wg0" do compute workgroup_size: [0, 1, 1] do end end"#),
        ("E-GLSL-COMPUTE", r#"shader "wg_hi" do compute workgroup_size: [64, 64, 1] do end end"#),
        ("E-GLSL-STAGE", r#"shader "f_bar" do fragment do workgroup_barrier(); vec4(1.0) end end"#),
        ("E-GLSL-STAGE", r#"shader "f_gid" do fragment do g = global_invocation_id; vec4(float(g.x)) end end"#),
        ("E-GLSL-STAGE", r#"shader "c_disc" do compute workgroup_size: [1] do discard end end"#),
        ("E-GLSL-STAGE", r#"shader "c_fc" do compute workgroup_size: [1] do x = frag_coord.x end end"#),
        ("E-GLSL-DERIV-CONTROL", r#"shader "c_df" do compute workgroup_size: [1] do x = dFdx(1.0) end end"#),
        ("E-GLSL-UNIFORM", r#"shader "u_rt" do uniform :u, array(:float); compute workgroup_size: [1] do end end"#),
        ("E-GLSL-TYPE", r#"shader "w_rt" do workgroup :w, array(:float); compute workgroup_size: [1] do end end"#),
        ("E-GLSL-TYPE-MISMATCH", r#"shader "al_fix" do storage :a, array(:float, 4); compute workgroup_size: [1] do n = array_length(a) end end"#),
        ("E-GLSL-TYPE-MISMATCH", r#"shader "al_loc" do compute workgroup_size: [1] do a = [1.0, 2.0]; n = array_length(a) end end"#),
        ("E-GLSL-IMMUTABLE", r#"shader "ro_add" do storage :a, array(:float), access: :read; compute workgroup_size: [1] do a[0] += 1.0 end end"#),
        ("E-GLSL-INOUT-LVALUE", r#"shader "ro_io" do storage :a, array(:float), access: :read; fn :inc, x: inout(:float), returns: :void do x += 1.0 end; compute workgroup_size: [1] do inc(a[0]) end end"#),
        ("E-GLSL-DERIV-CONTROL", r#"shader "fn_df" do fn :g, x: :float, returns: :float do dFdx(x) end; compute workgroup_size: [1] do v = g(1.0) end end"#),
        ("E-GLSL-TYPE", r#"shader "st_bool_arr" do storage :a, array(:bool, 4); compute workgroup_size: [1] do end end"#),
        ("E-GLSL-TYPE", r#"shader "st_bool_s" do struct :Flag do field :ok, :bool end; storage :a, array(:Flag); compute workgroup_size: [1] do end end"#),
    ];
    for (code, src) in cases {
        let err = compile("neg.rbst", src)
            .expect_err(&format!("expected compile error {code} for:\n{src}"));
        assert!(
            err.to_string().contains(code),
            "expected error code {code}, got: {err}\nfor:\n{src}"
        );
    }
}

#[test]
fn msl_uniform_vec3_packing_single_eval_mod_and_non_array_storage_eval() {
    let src = r#"
shader "pack_vec3" do
  target :wgsl, :msl
  uniform :dir, :vec3
  uniform :gain, :float
  uniform :flag, :bool
  storage :cfg, :vec4, access: :read_write
  compute workgroup_size: [1, 1, 1] do
    base = mix(dir, vec3(1.0, 2.0, 3.0), bvec3(flag))
    blend = mix(base, vec3(0.0, 0.0, 0.0), 0.5)
    cfg[2] = mod(blend.x * gain * 2.0 + cfg[0], 5.0)
  end
end
"#;
    let ir = compile("pack_vec3.rbst", src).expect("pack_vec3 compiles");
    let files = emit_files(&ir).expect("emit_files");
    let msl = &files["shader.metal"];
    assert!(msl.contains("  packed_float3 dir;"), "MSL must pack vec3 uniform:\n{msl}");
    assert!(msl.contains("  float gain;"), "{msl}");
    assert!(msl.contains("  uint flag;"), "{msl}");
    assert!(msl.contains("  uint _pad_end[3];"), "MSL must match 32-byte Uniforms size:\n{msl}");
    assert!(msl.contains("float3(u.dir)"), "MSL must widen packed_float3 on read:\n{msl}");
    assert!(msl.contains("glsl_dsl_mod_f32("), "MSL must use single-eval mod helper:\n{msl}");
    assert!(msl.contains("select(float3(u.dir), float3(1.0f, 2.0f, 3.0f), bool3((u.flag != 0u)))"), "{msl}");
    assert!(msl.contains("mix(base, float3(0.0f, 0.0f, 0.0f), float3(0.5f))"), "MSL must splat scalar mix factor:\n{msl}");

    let mut inputs = ComputeInputs::default();
    inputs.uniforms.insert("dir".into(), Value::Vec3([2.0, 0.0, 0.0]));
    inputs.uniforms.insert("gain".into(), Value::Float(3.0));
    inputs.uniforms.insert("flag".into(), Value::Bool(false));
    inputs.buffers.insert("cfg".into(), BufferData::values(vec![Value::Vec4([1.5, 0.0, 0.0, 1.0])]));
    let res = dispatch(&ir, [1, 1, 1], inputs).expect("non-array vec4 storage dispatch");
    assert_eq!(res.buffers["cfg"], BufferData::values(vec![Value::Vec4([1.5, 0.0, 2.5, 1.0])]));
}
