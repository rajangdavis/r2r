#![forbid(unsafe_code)]
//! Executable-oracle tests for SLM GPU compute kernel lowering via `r2r-glsl`.

use r2r_glsl::compute_eval::{dispatch, BufferData, ComputeInputs, Value};
use r2r_slm::gpu_parity::verify_gpu_kernels;
use r2r_slm::gpu_shaders::{
    compile_gpu_kernels, CompiledGpuKernel, DEFAULT_RMSNORM_EPS, GEMM_WG_X, GEMM_WG_Y,
    GPU_KERNEL_NAMES, GPU_WORKGROUP_SIZE,
};
use r2r_slm::ir::ModelLawKind;
use r2r_slm::laws::eval_slm_laws;
use r2r_slm::{compile, emit_files};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("r2r_slm_gpu_{tag}_{}_{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
    fn path(&self) -> &Path { &self.0 }
}
impl Drop for TempDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

const DENSE_SPEC: &str = r#"slm "gpu_dense", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: false, rope_theta: 10000.0
    ffn :swiglu, hidden: 64
  end
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

const HYBRID_MOE_SPEC: &str = r#"slm "gpu_hybrid_moe", version: "0.2.0" do
  target chip: :cpu_scalar, sram_budget: 16.mb, dram_budget: 2.gb
  arch dim: 128, layers: 2, vocab: 128, max_seq: 32, quant: :q4_0_f16, tie_embeddings: true do
    attention heads: 8, kv_heads: 4, head_dim: 16, qk_norm: true, rope_theta: 500000.0
    hybrid_schedule [
      { every: 2, kind: :gqa },
      { otherwise: :gated_deltanet, state_dim: 16 }
    ]
    moe_ffn experts: 4, active: 2, hidden: 256, fuse_in_sram: true
  end
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

const DRIVER_SRC: &str = r#"
use model::gpu::{
    dispatch_1d, dispatch_gemm, dispatch_rmsnorm, dispatch_rope, pack_q4_0_ssbo, pack_q8_0_ssbo,
    GpuPackError,
};
use model::kernels::{gemm_f32_scalar, rmsnorm, rope_apply, swiglu};
use model::quant::{gemv_q4_0, gemv_q8_0, quantize_q4_0, quantize_q8_0, BlockQ4_0, BlockQ8_0};

fn gen_vec(mut s: u64, n: usize, scale: f32) -> Vec<f32> {
    (0..n).map(|_| {
        s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (((z ^ (z >> 31)) >> 40) as f32 / ((1u32 << 24) as f32) * 2.0 - 1.0) * scale
    }).collect()
}
fn emit_f32(k: &str, xs: &[f32]) {
    let s: Vec<String> = xs.iter().map(|v| format!("{:08x}", v.to_bits())).collect();
    println!("{k}={}", s.join(","));
}
fn emit_u32(k: &str, xs: &[u32]) {
    let s: Vec<String> = xs.iter().map(|v| format!("{v:08x}")).collect();
    println!("{k}={}", s.join(","));
}
fn main() {
    assert_eq!(model::GPU_SCHEMA_FP, model::SCHEMA_FP);
    assert_eq!(model::GPU_KERNELS.len(), 7);
    for k in ["gemv_f32", "gemv_q8_0", "gemv_q4_0", "gemm_f32", "rmsnorm", "rope", "swiglu"] {
        assert!(model::gpu_kernel(k).is_some(), "missing {k}");
    }
    assert!(model::gpu_kernel("unknown").is_none());
    assert_eq!(dispatch_1d(0, 64), [0, 1, 1]);
    assert_eq!(dispatch_1d(1, 64), [1, 1, 1]);
    assert_eq!(dispatch_1d(64, 64), [1, 1, 1]);
    assert_eq!(dispatch_1d(65, 64), [2, 1, 1]);
    assert_eq!(dispatch_1d(10, 0), [0, 1, 1]);
    assert_eq!(dispatch_gemm(17, 5), [2, 2, 1]);
    assert_eq!(dispatch_gemm(0, 5), [0, 2, 1]);
    assert_eq!(dispatch_rmsnorm(3), [3, 1, 1]);
    assert_eq!(dispatch_rope(4, 8), [1, 1, 1]);
    assert_eq!(dispatch_rope(4, 9), [0, 1, 1]);
    assert_eq!(dispatch_rope(4, 0), [0, 1, 1]);
    assert_eq!(dispatch_rope(4, 1), [0, 1, 1]);
    assert_eq!(dispatch_rope(20, 8), [2, 1, 1]);
    if let Some(shader_dir) = std::env::args().nth(1) {
        for k in ["gemv_f32", "gemv_q8_0", "gemv_q4_0", "gemm_f32", "rmsnorm", "rope", "swiglu"] {
            let spec = model::gpu_kernel(k).expect("missing kernel");
            assert_eq!(spec.wgsl, std::fs::read_to_string(format!("{shader_dir}/{k}.wgsl")).unwrap());
            assert_eq!(spec.msl, std::fs::read_to_string(format!("{shader_dir}/{k}.metal")).unwrap());
            assert_eq!(spec.manifest_json, std::fs::read_to_string(format!("{shader_dir}/{k}.json")).unwrap());
        }
    }

    let (rows, cols, batch) = (6usize, 64usize, 3usize);
    let nblk = rows * (cols / 32);
    let mut w = gen_vec(0x101, rows * cols, 2.25);
    w[0] = -3.5; w[15] = 0.0; w[31] = 3.5; w[32] = -0.01;
    let x = gen_vec(0x102, cols, 1.25);
    let x_batch = gen_vec(0x103, batch * cols, 1.1);

    let mut q8_blks = vec![BlockQ8_0 { d: 0, qs: [0; 32] }; nblk];
    assert_eq!(quantize_q8_0(&w, &mut q8_blks), nblk);
    let mut q4_blks = vec![BlockQ4_0 { d: 0, qs: [0; 16] }; nblk];
    assert_eq!(quantize_q4_0(&w, &mut q4_blks), nblk);

    let (mut bad_s, mut ok_s) = (vec![0.0f32; nblk - 1], vec![0.0f32; nblk]);
    let (mut ok_q8, mut bad_q8) = (vec![0u32; nblk * 8], vec![0u32; nblk * 8 - 1]);
    let (mut ok_q4, mut bad_q4) = (vec![0u32; nblk * 4], vec![0u32; nblk * 4 - 1]);
    assert_eq!(pack_q8_0_ssbo(&q8_blks, &mut bad_s, &mut ok_q8), Err(GpuPackError::ScalesTooSmall));
    assert_eq!(pack_q4_0_ssbo(&q4_blks, &mut bad_s, &mut ok_q4), Err(GpuPackError::ScalesTooSmall));
    assert_eq!(pack_q8_0_ssbo(&q8_blks, &mut ok_s, &mut bad_q8), Err(GpuPackError::QuantsTooSmall));
    assert_eq!(pack_q4_0_ssbo(&q4_blks, &mut ok_s, &mut bad_q4), Err(GpuPackError::QuantsTooSmall));

    let (mut q8_scales, mut q8_quants) = (vec![0.0f32; nblk], vec![0u32; nblk * 8]);
    pack_q8_0_ssbo(&q8_blks, &mut q8_scales, &mut q8_quants).unwrap();
    let (mut q4_scales, mut q4_quants) = (vec![0.0f32; nblk], vec![0u32; nblk * 4]);
    pack_q4_0_ssbo(&q4_blks, &mut q4_scales, &mut q4_quants).unwrap();

    let (mut ref_gemv, mut ref_q8, mut ref_q4) = (vec![0.0; rows], vec![0.0; rows], vec![0.0; rows]);
    let mut ref_gemm = vec![0.0f32; batch * rows];
    assert_eq!(gemm_f32_scalar(&w, &x, &mut ref_gemv, rows, cols, 1), 1);
    assert_eq!(gemv_q8_0(&q8_blks, &x, &mut ref_q8, rows, cols), rows);
    assert_eq!(gemv_q4_0(&q4_blks, &x, &mut ref_q4, rows, cols), rows);
    assert_eq!(gemm_f32_scalar(&w, &x_batch, &mut ref_gemm, rows, cols, batch), batch);

    let (rms_rows, rms_dim) = (3usize, 32usize);
    let (rms_x, rms_w) = (gen_vec(0x201, rms_rows * rms_dim, 2.0), gen_vec(0x202, rms_dim, 1.5));
    let mut ref_rms = vec![0.0f32; rms_rows * rms_dim];
    for r in 0..rms_rows {
        let s = r * rms_dim;
        rmsnorm(&mut ref_rms[s..s + rms_dim], &rms_x[s..s + rms_dim], &rms_w, 1e-5);
    }
    let (n_heads, head_dim, pos) = (4usize, 8usize, 7usize);
    let rope_in = gen_vec(0x301, n_heads * head_dim, 2.0);
    let mut ref_rope = rope_in.clone();
    for h in 0..n_heads {
        let s = h * head_dim;
        rope_apply(&mut ref_rope[s..s + head_dim], head_dim, pos, 10000.0);
    }
    let swi_len = 64usize;
    let mut gate = gen_vec(0x401, swi_len, 4.0);
    gate[0] = -5.5; gate[1] = 0.0; gate[2] = 5.5;
    let up = gen_vec(0x402, swi_len, 2.0);
    let mut ref_swi = vec![0.0f32; swi_len];
    swiglu(&mut ref_swi, &gate, &up);

    for (k, v) in [
        ("w", &w[..]), ("x", &x), ("x_batch", &x_batch), ("q8_scales", &q8_scales),
        ("q4_scales", &q4_scales), ("ref_gemv", &ref_gemv), ("ref_q8", &ref_q8),
        ("ref_q4", &ref_q4), ("ref_gemm", &ref_gemm), ("rms_x", &rms_x), ("rms_w", &rms_w),
        ("ref_rms", &ref_rms), ("rope_in", &rope_in), ("ref_rope", &ref_rope),
        ("gate", &gate), ("up", &up), ("ref_swi", &ref_swi),
    ] { emit_f32(k, v); }
    emit_u32("q8_quants", &q8_quants);
    emit_u32("q4_quants", &q4_quants);
}
"#;

fn parse_kv(stdout: &str) -> HashMap<String, Vec<u32>> {
    stdout.lines().filter_map(|line| {
        let (k, v) = line.split_once('=')?;
        let vals = v.split(',').map(|h| u32::from_str_radix(h, 16).expect("hex u32")).collect();
        Some((k.to_string(), vals))
    }).collect()
}

fn get_f32(map: &HashMap<String, Vec<u32>>, k: &str) -> Vec<f32> {
    map[k].iter().map(|&b| f32::from_bits(b)).collect()
}

fn make_inputs<const U: usize, const B: usize>(
    uniforms: [(&str, Value); U],
    buffers: [(&str, BufferData); B],
) -> ComputeInputs {
    ComputeInputs {
        uniforms: BTreeMap::from(uniforms.map(|(k, v)| (k.to_string(), v))),
        buffers: BTreeMap::from(buffers.map(|(k, v)| (k.to_string(), v))),
    }
}

fn max_diff(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).fold(0.0f32, |m, (&x, &y)| {
        assert!(x.is_finite() && y.is_finite(), "non-finite output: {x} vs {y}");
        m.max((x - y).abs())
    })
}

fn kfind<'a>(kernels: &'a [CompiledGpuKernel], name: &str) -> &'a CompiledGpuKernel {
    kernels.iter().find(|k| k.name == name).unwrap_or_else(|| panic!("missing {name}"))
}

fn run_rustc(args: &[&str], label: &str) {
    let out = Command::new("rustc").args(args).output().expect("spawn rustc");
    assert!(
        out.status.success(),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn generated_crate_live_rustc_oracle_and_cross_binary_gpu_parity() {
    let ir = compile("gpu_dense.rbst", DENSE_SPEC).expect("compile dense spec");
    let files = emit_files(&ir);
    assert!(!files["src/gpu.rs"].contains("include_str!"), "src/gpu.rs must embed shaders inline");
    let tmp = TempDir::new("oracle");
    // Write only non-shader files first to prove compilation works without shaders/ (r2r compose).
    for (path, content) in files.iter().filter(|(p, _)| !p.starts_with("shaders/")) {
        let dst = tmp.path().join(path);
        if let Some(parent) = dst.parent() { std::fs::create_dir_all(parent).expect("mkdir"); }
        std::fs::write(&dst, content).expect("write emitted file");
    }

    let lib_rs = tmp.path().join("src/lib.rs");
    let (out_no_std, out_std) = (tmp.path().join("out_no_std"), tmp.path().join("out_std"));
    std::fs::create_dir_all(&out_no_std).expect("mkdir out_no_std");
    std::fs::create_dir_all(&out_std).expect("mkdir out_std");

    run_rustc(&[
        "--edition", "2021", "--crate-type", "lib", "--crate-name", "model",
        "-D", "warnings", lib_rs.to_str().unwrap(), "--out-dir", out_no_std.to_str().unwrap(),
    ], "rustc no_std lib");
    run_rustc(&[
        "--edition", "2021", "--crate-type", "lib", "--crate-name", "model",
        "-D", "warnings", "--cfg", "feature=\"std\"", "--cfg", "feature=\"parallel\"",
        lib_rs.to_str().unwrap(), "--out-dir", out_std.to_str().unwrap(),
    ], "rustc std+parallel lib");

    let (driver_rs, driver_bin) = (tmp.path().join("driver.rs"), tmp.path().join("driver_bin"));
    std::fs::write(&driver_rs, DRIVER_SRC).expect("write driver");
    let extern_arg = format!("model={}", out_no_std.join("libmodel.rlib").display());
    run_rustc(&[
        "--edition", "2021", "-D", "warnings", driver_rs.to_str().unwrap(),
        "--extern", &extern_arg, "-o", driver_bin.to_str().unwrap(),
    ], "rustc driver bin");

    for (path, content) in files.iter().filter(|(p, _)| p.starts_with("shaders/")) {
        let dst = tmp.path().join(path);
        if let Some(parent) = dst.parent() { std::fs::create_dir_all(parent).expect("mkdir"); }
        std::fs::write(&dst, content).expect("write shader file");
    }
    let run = Command::new(&driver_bin).arg(tmp.path().join("shaders")).output().expect("run driver");
    assert!(run.status.success(), "driver failed: {}", String::from_utf8_lossy(&run.stderr));
    let kv = parse_kv(&String::from_utf8_lossy(&run.stdout));
    let kernels = compile_gpu_kernels(&ir).expect("compile gpu kernels");
    let (tol, rows, cols, batch, bpr) = (1e-4f32, 6u32, 64u32, 3u32, 2u32);
    let g1 = [rows.div_ceil(GPU_WORKGROUP_SIZE), 1, 1];

    let r_gemv = dispatch(&kfind(&kernels, "gemv_f32").ir, g1, make_inputs(
        [("rows", Value::Uint(rows)), ("cols", Value::Uint(cols))],
        [("w", BufferData::f32(get_f32(&kv, "w"))), ("x", BufferData::f32(get_f32(&kv, "x"))), ("out", BufferData::f32(vec![0.0; rows as usize]))],
    )).expect("gemv_f32");
    assert!(max_diff(r_gemv.buffers["out"].as_f32().unwrap(), &get_f32(&kv, "ref_gemv")) <= tol);

    let r_q8 = dispatch(&kfind(&kernels, "gemv_q8_0").ir, g1, make_inputs(
        [("rows", Value::Uint(rows)), ("blocks_per_row", Value::Uint(bpr))],
        [("scales", BufferData::f32(get_f32(&kv, "q8_scales"))), ("quants", BufferData::u32(kv["q8_quants"].clone())), ("x", BufferData::f32(get_f32(&kv, "x"))), ("out", BufferData::f32(vec![0.0; rows as usize]))],
    )).expect("gemv_q8_0");
    assert!(max_diff(r_q8.buffers["out"].as_f32().unwrap(), &get_f32(&kv, "ref_q8")) <= tol);

    let r_q4 = dispatch(&kfind(&kernels, "gemv_q4_0").ir, g1, make_inputs(
        [("rows", Value::Uint(rows)), ("blocks_per_row", Value::Uint(bpr))],
        [("scales", BufferData::f32(get_f32(&kv, "q4_scales"))), ("quants", BufferData::u32(kv["q4_quants"].clone())), ("x", BufferData::f32(get_f32(&kv, "x"))), ("out", BufferData::f32(vec![0.0; rows as usize]))],
    )).expect("gemv_q4_0");
    assert!(max_diff(r_q4.buffers["out"].as_f32().unwrap(), &get_f32(&kv, "ref_q4")) <= tol);

    let r_gemm = dispatch(&kfind(&kernels, "gemm_f32").ir, [rows.div_ceil(GEMM_WG_X), batch.div_ceil(GEMM_WG_Y), 1], make_inputs(
        [("rows", Value::Uint(rows)), ("cols", Value::Uint(cols)), ("batch", Value::Uint(batch))],
        [("w", BufferData::f32(get_f32(&kv, "w"))), ("x", BufferData::f32(get_f32(&kv, "x_batch"))), ("out", BufferData::f32(vec![0.0; (rows * batch) as usize]))],
    )).expect("gemm_f32");
    assert!(max_diff(r_gemm.buffers["out"].as_f32().unwrap(), &get_f32(&kv, "ref_gemm")) <= tol);

    let r_rms = dispatch(&kfind(&kernels, "rmsnorm").ir, [3, 1, 1], make_inputs(
        [("rows", Value::Uint(3)), ("dim", Value::Uint(32)), ("eps", Value::Float(DEFAULT_RMSNORM_EPS))],
        [("x", BufferData::f32(get_f32(&kv, "rms_x"))), ("w", BufferData::f32(get_f32(&kv, "rms_w"))), ("out", BufferData::f32(vec![0.0; 3 * 32]))],
    )).expect("rmsnorm");
    assert!(r_rms.barriers_hit > 0, "rmsnorm must hit workgroup barriers");
    assert!(max_diff(r_rms.buffers["out"].as_f32().unwrap(), &get_f32(&kv, "ref_rms")) <= tol);

    let r_rope = dispatch(&kfind(&kernels, "rope").ir, [(4u32 * 4).div_ceil(GPU_WORKGROUP_SIZE), 1, 1], make_inputs(
        [("n_heads", Value::Uint(4)), ("head_dim", Value::Uint(8)), ("pos", Value::Uint(7)), ("theta", Value::Float(10000.0))],
        [("data", BufferData::f32(get_f32(&kv, "rope_in")))],
    )).expect("rope");
    assert!(max_diff(r_rope.buffers["data"].as_f32().unwrap(), &get_f32(&kv, "ref_rope")) <= tol);

    let r_swi = dispatch(&kfind(&kernels, "swiglu").ir, [64u32.div_ceil(GPU_WORKGROUP_SIZE), 1, 1], make_inputs(
        [("len", Value::Uint(64))],
        [("gate", BufferData::f32(get_f32(&kv, "gate"))), ("up", BufferData::f32(get_f32(&kv, "up"))), ("out", BufferData::f32(vec![0.0; 64]))],
    )).expect("swiglu");
    assert!(max_diff(r_swi.buffers["out"].as_f32().unwrap(), &get_f32(&kv, "ref_swi")) <= tol);
}

#[test]
fn structural_wgsl_msl_and_schema_fp_pinned_manifests_across_specs() {
    let mut seen_fps = Vec::new();
    for (fname, src, exp_theta) in [("dense.rbst", DENSE_SPEC, 10000.0f64), ("hybrid.rbst", HYBRID_MOE_SPEC, 500000.0f64)] {
        let ir = compile(fname, src).expect("compile spec");
        let fp_hex = format!("{:016x}", ir.layout.as_ref().expect("layout").schema_fp);
        seen_fps.push(fp_hex.clone());
        let files = emit_files(&ir);
        assert!(files.contains_key("src/gpu.rs"), "missing src/gpu.rs for {fname}");
        let mut shader_count = 0usize;
        for k in GPU_KERNEL_NAMES {
            let wgsl = files.get(&format!("shaders/{k}.wgsl")).expect("wgsl");
            let msl = files.get(&format!("shaders/{k}.metal")).expect("msl");
            let json_s = files.get(&format!("shaders/{k}.json")).expect("json");
            shader_count += 3;
            assert!(wgsl.contains("@compute") && wgsl.contains("@workgroup_size") && wgsl.contains("fn cs_main"));
            assert!(msl.contains("kernel void cs_main"));
            if k == "rmsnorm" {
                assert!(wgsl.contains("workgroupBarrier()"), "rmsnorm WGSL missing barrier");
                assert!(msl.contains("threadgroup_barrier"), "rmsnorm MSL missing barrier");
            }
            let manifest: serde_json::Value = serde_json::from_str(json_s).expect("valid manifest JSON");
            assert_eq!(manifest["slm_schema_fp"].as_str(), Some(fp_hex.as_str()));
            assert_eq!(manifest["slm_unit"].as_str(), Some(ir.name.as_str()));
            if k == "rope" {
                let theta = manifest["uniforms"].as_array().unwrap().iter()
                    .find(|u| u["name"].as_str() == Some("theta"))
                    .and_then(|u| u["default"].as_f64());
                assert_eq!(theta, Some(exp_theta), "rope theta default mismatch for {fname}");
            }
        }
        assert_eq!(shader_count, 21);
    }
    assert_ne!(seen_fps[0], seen_fps[1], "distinct specs must pin distinct schema_fp");
}

#[test]
fn law_kernel_matches_scalar_ref_e2e_anti_tautology_and_boundaries() {
    let ir = compile("gpu_dense.rbst", DENSE_SPEC).expect("compile dense");
    let report = eval_slm_laws(&ir);
    assert!(report.passed, "laws failed: {:?}", report.laws);
    let law = report.laws.iter().find(|l| l.name == "kernel_matches_scalar_ref").unwrap();
    assert!(law.passed && law.detail.contains("gpu_kernels=7/7"), "detail={}", law.detail);

    // Anti-tautology #1: perturbing an input changes output by > 1e-2 across all 7 kernels.
    let kernels = compile_gpu_kernels(&ir).expect("compile gpu kernels");
    let (mut base_v, ones) = (vec![0.5f32; 64], vec![1.0f32; 64]);
    let mut pert_v = base_v.clone();
    pert_v[3] += 1.5;
    let (q8_words, q4_words) = (vec![0x0101_0101u32; 16], vec![0x1111_1111u32; 8]);
    let check_live = |name: &str, a: ComputeInputs, b: ComputeInputs, out_k: &str| {
        let k = kfind(&kernels, name);
        let ra = dispatch(&k.ir, [1, 1, 1], a).expect("base dispatch");
        let rb = dispatch(&k.ir, [1, 1, 1], b).expect("pert dispatch");
        let diff = max_diff(ra.buffers[out_k].as_f32().unwrap(), rb.buffers[out_k].as_f32().unwrap());
        assert!(diff > 1e-2, "kernel `{name}` insensitive to perturbation: diff={diff}");
    };
    check_live("gemv_f32",
        make_inputs([("rows", Value::Uint(1)), ("cols", Value::Uint(64))], [("w", BufferData::f32(base_v.clone())), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        make_inputs([("rows", Value::Uint(1)), ("cols", Value::Uint(64))], [("w", BufferData::f32(pert_v.clone())), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        "out");
    check_live("gemv_q8_0",
        make_inputs([("rows", Value::Uint(1)), ("blocks_per_row", Value::Uint(2))], [("scales", BufferData::f32(vec![0.5, 0.5])), ("quants", BufferData::u32(q8_words.clone())), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        make_inputs([("rows", Value::Uint(1)), ("blocks_per_row", Value::Uint(2))], [("scales", BufferData::f32(vec![2.0, 0.5])), ("quants", BufferData::u32(q8_words)), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        "out");
    check_live("gemv_q4_0",
        make_inputs([("rows", Value::Uint(1)), ("blocks_per_row", Value::Uint(2))], [("scales", BufferData::f32(vec![0.5, 0.5])), ("quants", BufferData::u32(q4_words.clone())), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        make_inputs([("rows", Value::Uint(1)), ("blocks_per_row", Value::Uint(2))], [("scales", BufferData::f32(vec![2.0, 0.5])), ("quants", BufferData::u32(q4_words)), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        "out");
    check_live("gemm_f32",
        make_inputs([("rows", Value::Uint(1)), ("cols", Value::Uint(64)), ("batch", Value::Uint(1))], [("w", BufferData::f32(base_v.clone())), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        make_inputs([("rows", Value::Uint(1)), ("cols", Value::Uint(64)), ("batch", Value::Uint(1))], [("w", BufferData::f32(pert_v.clone())), ("x", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0]))]),
        "out");
    check_live("rmsnorm",
        make_inputs([("rows", Value::Uint(1)), ("dim", Value::Uint(64)), ("eps", Value::Float(DEFAULT_RMSNORM_EPS))], [("x", BufferData::f32(base_v.clone())), ("w", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0; 64]))]),
        make_inputs([("rows", Value::Uint(1)), ("dim", Value::Uint(64)), ("eps", Value::Float(DEFAULT_RMSNORM_EPS))], [("x", BufferData::f32(pert_v.clone())), ("w", BufferData::f32(ones.clone())), ("out", BufferData::f32(vec![0.0; 64]))]),
        "out");
    base_v[0] = 1.0; pert_v[0] = 2.5;
    check_live("rope",
        make_inputs([("n_heads", Value::Uint(1)), ("head_dim", Value::Uint(8)), ("pos", Value::Uint(3)), ("theta", Value::Float(10000.0))], [("data", BufferData::f32(base_v[..8].to_vec()))]),
        make_inputs([("n_heads", Value::Uint(1)), ("head_dim", Value::Uint(8)), ("pos", Value::Uint(3)), ("theta", Value::Float(10000.0))], [("data", BufferData::f32(pert_v[..8].to_vec()))]),
        "data");
    check_live("swiglu",
        make_inputs([("len", Value::Uint(64))], [("gate", BufferData::f32(base_v)), ("up", BufferData::f32(ones)), ("out", BufferData::f32(vec![0.0; 64]))]),
        make_inputs([("len", Value::Uint(64))], [("gate", BufferData::f32(pert_v)), ("up", BufferData::f32(vec![1.0; 64])), ("out", BufferData::f32(vec![0.0; 64]))]),
        "out");

    // Anti-tautology #2: impossible tolerance fails cleanly with kernel attribution.
    let tight_gpu = verify_gpu_kernels(&ir, 1e-12).expect("tight gpu verify");
    assert!(!tight_gpu.passed && tight_gpu.kernels.iter().any(|k| !k.passed));
    assert!(verify_gpu_kernels(&ir, -1.0).is_err() && verify_gpu_kernels(&ir, f32::NAN).is_err());
    let mut tight_ir = ir.clone();
    for l in &mut tight_ir.laws {
        if let ModelLawKind::KernelMatchesScalarRef { tol } = &mut l.kind { *tol = 1e-12; }
    }
    let tight_law = eval_slm_laws(&tight_ir);
    assert!(!tight_law.passed);
    let kl = tight_law.laws.iter().find(|l| l.name == "kernel_matches_scalar_ref").unwrap();
    assert!(!kl.passed && kl.detail.contains("failed_gpu=["), "detail={}", kl.detail);

    // Boundary shapes: non-workgroup-aligned rows (5 and 65 across 2 workgroups) + tail sentinels.
    let sentinel = -999.25f32;
    for rows in [5usize, 65usize] {
        let (cols, bpr) = (32usize, 1usize);
        let x: Vec<f32> = (0..cols).map(|c| (c as f32 + 1.0) * 0.05).collect();
        let x_sum: f32 = x.iter().sum();
        let grid = [(rows as u32).div_ceil(GPU_WORKGROUP_SIZE), 1, 1];

        let w: Vec<f32> = (0..rows).flat_map(|r| std::iter::repeat((r as f32 + 1.0) * 0.1).take(cols)).collect();
        let exp_f32: Vec<f32> = (0..rows).map(|r| (r as f32 + 1.0) * 0.1 * x_sum).collect();
        let r1 = dispatch(&kfind(&kernels, "gemv_f32").ir, grid, make_inputs(
            [("rows", Value::Uint(rows as u32)), ("cols", Value::Uint(cols as u32))],
            [("w", BufferData::f32(w)), ("x", BufferData::f32(x.clone())), ("out", BufferData::f32(vec![sentinel; rows + 4]))],
        )).expect("boundary gemv_f32");
        let o1 = r1.buffers["out"].as_f32().unwrap();
        assert!(max_diff(&o1[..rows], &exp_f32) <= 1e-4 && o1[rows..].iter().all(|&v| v == sentinel));

        let scales: Vec<f32> = (0..rows).map(|r| (r as f32 + 1.0) * 0.25).collect();
        let exp_q: Vec<f32> = scales.iter().map(|&s| s * x_sum).collect();
        let r2 = dispatch(&kfind(&kernels, "gemv_q8_0").ir, grid, make_inputs(
            [("rows", Value::Uint(rows as u32)), ("blocks_per_row", Value::Uint(bpr as u32))],
            [("scales", BufferData::f32(scales.clone())), ("quants", BufferData::u32(vec![0x0101_0101u32; rows * 8])), ("x", BufferData::f32(x.clone())), ("out", BufferData::f32(vec![sentinel; rows + 4]))],
        )).expect("boundary gemv_q8_0");
        let o2 = r2.buffers["out"].as_f32().unwrap();
        assert!(max_diff(&o2[..rows], &exp_q) <= 1e-4 && o2[rows..].iter().all(|&v| v == sentinel));

        let r3 = dispatch(&kfind(&kernels, "gemv_q4_0").ir, grid, make_inputs(
            [("rows", Value::Uint(rows as u32)), ("blocks_per_row", Value::Uint(bpr as u32))],
            [("scales", BufferData::f32(scales)), ("quants", BufferData::u32(vec![0x1111_1111u32; rows * 4])), ("x", BufferData::f32(x)), ("out", BufferData::f32(vec![sentinel; rows + 4]))],
        )).expect("boundary gemv_q4_0");
        let o3 = r3.buffers["out"].as_f32().unwrap();
        assert!(max_diff(&o3[..rows], &exp_q) <= 1e-4 && o3[rows..].iter().all(|&v| v == sentinel));
    }

    // Edge guards: odd/zero head_dim leaves rope data untouched; dim==0 leaves rmsnorm out untouched.
    let rope_orig = vec![1.25f32, -0.5, 2.0, 0.75, -1.5, 3.0, 0.25, -2.5, 4.0];
    for bad_hd in [0u32, 9u32] {
        let rr = dispatch(&kfind(&kernels, "rope").ir, [1, 1, 1], make_inputs(
            [("n_heads", Value::Uint(1)), ("head_dim", Value::Uint(bad_hd)), ("pos", Value::Uint(5)), ("theta", Value::Float(10000.0))],
            [("data", BufferData::f32(rope_orig.clone()))],
        )).expect("rope bad head_dim");
        assert_eq!(rr.buffers["data"].as_f32().unwrap(), &rope_orig[..], "head_dim={bad_hd} must be no-op");
    }
    let rms_zero = dispatch(&kfind(&kernels, "rmsnorm").ir, [1, 1, 1], make_inputs(
        [("rows", Value::Uint(1)), ("dim", Value::Uint(0)), ("eps", Value::Float(DEFAULT_RMSNORM_EPS))],
        [("x", BufferData::f32(vec![1.0])), ("w", BufferData::f32(vec![1.0])), ("out", BufferData::f32(vec![sentinel]))],
    )).expect("rmsnorm dim=0");
    assert!(rms_zero.barriers_hit > 0 && rms_zero.buffers["out"].as_f32().unwrap()[0] == sentinel);

    // Multi-step rmsnorm (dim=96 > workgroup_size=64) on wide hybrid model (rmsnorm_steps >= 2).
    let hybrid_ir = compile("hybrid.rbst", HYBRID_MOE_SPEC).expect("compile hybrid");
    let hybrid_k = compile_gpu_kernels(&hybrid_ir).expect("compile hybrid kernels");
    let dim96 = 96usize;
    let x96: Vec<f32> = (0..dim96).map(|i| ((i as f32 * 0.37).sin()) * 1.5).collect();
    let w96: Vec<f32> = (0..dim96).map(|i| 0.5 + (i as f32 * 0.13).cos() * 0.5).collect();
    let mean_sq: f32 = x96.iter().map(|v| v * v).sum::<f32>() / (dim96 as f32);
    let inv96 = 1.0 / (mean_sq + DEFAULT_RMSNORM_EPS).sqrt();
    let exp96: Vec<f32> = x96.iter().zip(w96.iter()).map(|(&x, &w)| x * w * inv96).collect();
    let r96 = dispatch(&kfind(&hybrid_k, "rmsnorm").ir, [1, 1, 1], make_inputs(
        [("rows", Value::Uint(1)), ("dim", Value::Uint(dim96 as u32)), ("eps", Value::Float(DEFAULT_RMSNORM_EPS))],
        [("x", BufferData::f32(x96)), ("w", BufferData::f32(w96)), ("out", BufferData::f32(vec![0.0; dim96]))],
    )).expect("rmsnorm dim=96");
    assert!(r96.barriers_hit > 0 && max_diff(r96.buffers["out"].as_f32().unwrap(), &exp96) <= 1e-4);
}
