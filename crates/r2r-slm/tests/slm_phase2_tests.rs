//! Executable-oracle & adversarial tests for SLM Phase 2:
//! no_std quantized engine, multi-core std::thread::scope + SIMD parity, and CLI inspect/verify.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use r2r_slm::packer::{
    build_weight_manifest, hf_alias, pack_safetensors_to_r2rmodel, parse_schema_fp_hex,
    PackQuantMode,
};
use r2r_slm::safetensors::{encode_safetensors, SafeDtype};

static SEQ: AtomicU64 = AtomicU64::new(0);

const GQA_ALIGNED: &str = r#"slm "phase2_gqa", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: false, rope_theta: 10000.0
    ffn :swiglu, hidden: 64
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

const HYBRID_MOE: &str = r#"slm "phase2_hybrid", version: "0.1.0" do
  target chip: :intel_avx2
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: true, rope_theta: 10000.0
    hybrid_schedule [
      { every: 2, kind: :gqa },
      { otherwise: :gated_deltanet, state_dim: 32 }
    ]
    moe_ffn experts: 2, active: 2, hidden: 64, fuse_in_sram: true
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

const DRIVER_QUANT_PACK: &str = r#"
use model::bpe::Vocab;
use model::engine::{DecodeBuffers, EngineError, LayerWeights, Model, ModelWeights};
use model::format::{verify_and_decode_f32_model, verify_and_decode_q4_0_model, verify_and_decode_q8_0_model};
use model::grammar::{GbnfGrammar, GbnfMaskBridge};
use model::quant::{BlockQ4_0, BlockQ8_0};
use model::quant_engine::{QuantLayerWeights, QuantModelWeights};
use model::sampler::{Sampler, SamplerConfig};

const F32_P: &str = __F32__;
const Q8_P: &str = __Q8__;
const Q4_P: &str = __Q4__;

fn max_diff(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).map(|(x, y)| (x - y).abs()).fold(0.0f32, f32::max)
}
fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (&x, &y) in a.iter().zip(b.iter()) { dot += x * y; na += x * x; nb += y * y; }
    dot / (na.sqrt() * nb.sqrt()).max(1e-12)
}
fn bufs() -> (Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>) {
    (vec![0.0; model::ARENA_WORDS], vec![0.0; model::KV_CACHE_WORDS],
     vec![0.0; model::KV_CACHE_WORDS], vec![0.0; model::DELTANET_STATE_WORDS])
}

#[test]
fn q8_q4_packed_models_run_no_std_and_fail_closed() {
    let total = ModelWeights::flat_f32_len();
    let n_blocks = total / 32;
    let mut flat = vec![0.0f32; total];
    let (_, c) = verify_and_decode_f32_model(&std::fs::read(F32_P).unwrap(), model::SCHEMA_FP, &mut flat).unwrap();
    assert_eq!(c, total);
    let mut lbuf_f = vec![LayerWeights::empty(); model::LAYERS];
    let w_f32 = ModelWeights::from_flat_f32(&flat, &mut lbuf_f).unwrap();
    let (mut a, mut k, mut v, mut d) = bufs();
    let mut mf = Model::new(&mut a, &mut k, &mut v, &mut d).unwrap();
    let mut f32_logits = Vec::new();
    for tok in [1u32, 2, 3] { f32_logits = mf.forward_token(tok, &w_f32, None).unwrap().to_vec(); }
    assert!(f32_logits.iter().all(|x| x.is_finite()));

    let mut b8 = vec![BlockQ8_0 { d: 0, qs: [0i8; 32] }; n_blocks];
    let (_, c8) = verify_and_decode_q8_0_model(&std::fs::read(Q8_P).unwrap(), model::SCHEMA_FP, &mut b8).unwrap();
    assert_eq!(c8, n_blocks);
    let mut q8_l = vec![QuantLayerWeights::empty(); model::LAYERS];
    let mut q8_n = vec![0.0f32; QuantModelWeights::norm_f32_len()];
    let w_q8 = QuantModelWeights::from_q8_0_blocks(&b8, &mut q8_l, &mut q8_n).unwrap();
    let (mut a1, mut k1, mut v1, mut d1) = bufs();
    let mut m_seq = Model::new(&mut a1, &mut k1, &mut v1, &mut d1).unwrap();
    let mut q8_seq = Vec::new();
    for tok in [1u32, 2, 3] { q8_seq = m_seq.forward_token_quant(tok, &w_q8, None).unwrap().to_vec(); }
    let q8_next_seq = m_seq.forward_token_quant(4, &w_q8, None).unwrap().to_vec();
    assert!(q8_seq.iter().all(|x| x.is_finite()) && q8_seq.iter().any(|x| (x - q8_seq[0]).abs() > 1e-5));
    assert!(max_diff(&q8_seq, &f32_logits) < 0.5 && cosine(&q8_seq, &f32_logits) > 0.90);

    let (mut a2, mut k2, mut v2, mut d2) = bufs();
    let mut m_bat = Model::new(&mut a2, &mut k2, &mut v2, &mut d2).unwrap();
    let mut scratch = vec![0.0f32; model::prefill_scratch_words(2)];
    let q8_bat = m_bat.prefill_batch_quant(&[1, 2, 3], &w_q8, &mut scratch, 2).unwrap().to_vec();
    let q8_next_bat = m_bat.forward_token_quant(4, &w_q8, None).unwrap().to_vec();
    assert!(max_diff(&q8_bat, &q8_seq) <= 1e-4 && max_diff(&q8_next_bat, &q8_next_seq) <= 1e-4);

    let mut b4 = vec![BlockQ4_0 { d: 0, qs: [0u8; 16] }; n_blocks];
    let (_, c4) = verify_and_decode_q4_0_model(&std::fs::read(Q4_P).unwrap(), model::SCHEMA_FP, &mut b4).unwrap();
    assert_eq!(c4, n_blocks);
    let mut q4_l = vec![QuantLayerWeights::empty(); model::LAYERS];
    let mut q4_n = vec![0.0f32; QuantModelWeights::norm_f32_len()];
    let w_q4 = QuantModelWeights::from_q4_0_blocks(&b4, &mut q4_l, &mut q4_n).unwrap();
    let (mut a3, mut k3, mut v3, mut d3) = bufs();
    let mut m_q4 = Model::new(&mut a3, &mut k3, &mut v3, &mut d3).unwrap();
    let mut snap = vec![0.0f32; model::DELTANET_STATE_WORDS];
    let q4_pref = m_q4.prefill_and_pin_batch_quant(&[1, 2, 3], &w_q4, &mut snap, &mut scratch, 2).unwrap().to_vec();
    assert!(q4_pref.iter().all(|x| x.is_finite()));
    let q4_t4 = m_q4.forward_token_quant(4, &w_q4, None).unwrap().to_vec();
    let _ = m_q4.forward_token_quant(5, &w_q4, None).unwrap();
    m_q4.reset_to_prefix(&snap).unwrap();
    let q4_rep = m_q4.forward_token_quant(4, &w_q4, None).unwrap().to_vec();
    assert!(max_diff(&q4_t4, &q4_rep) <= 1e-6);

    let pieces: [&[u8]; 11] = [b"slm", b" ", b"\"a\"", b"do", b"\n", b"end", b"b", b"eval", b"class", b"bad", b""];
    let vocab = Vocab::new(&pieces, &[], None, Some(10), None);
    let grammar = GbnfGrammar::parse(model::DEFAULT_GBNF_GRAMMAR).unwrap();
    let mut bridge = GbnfMaskBridge::new(&grammar).unwrap();
    let (mut a4, mut k4, mut v4, mut d4) = bufs();
    let mut m_gen = Model::new(&mut a4, &mut k4, &mut v4, &mut d4).unwrap();
    let (mut mb, mut pr, mut ix) = (vec![0u64; model::LOGIT_MASK_WORDS], vec![0.0; model::VOCAB], vec![0usize; model::VOCAB]);
    let mut buffers = DecodeBuffers::new(&mut mb, &mut pr, &mut ix);
    let mut sampler = Sampler::new(SamplerConfig::default());
    let mut out = vec![0u32; 12];
    let gen = m_gen.generate_constrained_quant(&[6], &w_q4, &mut sampler, &vocab, Some(&mut bridge), &mut buffers, &mut out).unwrap();
    assert!(bridge.is_accepting(), "out={:?}", &out[..gen]);
    assert!(out[..gen].iter().all(|&t| t != 7 && t != 8 && t != 9));

    { let (mut bl, mut bn) = (vec![QuantLayerWeights::empty(); model::LAYERS], vec![0.0f32; QuantModelWeights::norm_f32_len()]);
      assert_eq!(QuantModelWeights::from_q8_0_blocks(&b8[..n_blocks - 1], &mut bl, &mut bn).err(), Some(EngineError::WeightCountMismatch)); }
    { let (mut bl, mut bn) = (vec![QuantLayerWeights::empty(); model::LAYERS], vec![0.0f32; QuantModelWeights::norm_f32_len()]);
      assert_eq!(QuantModelWeights::from_q4_0_blocks(&b4[..n_blocks - 1], &mut bl, &mut bn).err(), Some(EngineError::WeightCountMismatch)); }
    let (mut ae, mut ke, mut ve, mut de) = bufs();
    let mut m_err = Model::new(&mut ae, &mut ke, &mut ve, &mut de).unwrap();
    assert_eq!(m_err.forward_token_quant(model::VOCAB as u32, &w_q8, None).err(), Some(EngineError::TokenOutOfRange));
    for i in 0..model::MAX_SEQ { m_err.forward_token_quant((i % model::VOCAB) as u32, &w_q8, None).unwrap(); }
    assert_eq!(m_err.forward_token_quant(0, &w_q8, None).err(), Some(EngineError::SeqOverflow));
}
"#;

const DRIVER_HYBRID: &str = r#"
use model::engine::{LayerWeights, Model, ModelWeights};
use model::quant::{BlockQ4_0, BlockQ8_0};
use model::quant_engine::{QuantLayerWeights, QuantModelWeights};

fn fill_flat(n: usize) -> Vec<f32> {
    let mut st: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..n).map(|_| {
        st ^= st >> 12; st ^= st << 25; st ^= st >> 27;
        let u = ((st.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 40) as f32) / 16_777_216.0;
        0.05 + (u * 2.0 - 1.0) * 0.25
    }).collect()
}
fn max_diff(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| (x - y).abs()).fold(0.0f32, f32::max)
}
fn bufs() -> (Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>) {
    (vec![0.0; model::ARENA_WORDS], vec![0.0; model::KV_CACHE_WORDS],
     vec![0.0; model::KV_CACHE_WORDS], vec![0.0; model::DELTANET_STATE_WORDS])
}
fn check_hybrid(qw: &QuantModelWeights<'_>, label: &str) {
    let (mut a1, mut k1, mut v1, mut d1) = bufs();
    let mut seq = Model::new(&mut a1, &mut k1, &mut v1, &mut d1).unwrap();
    let mut seq_p = Vec::new();
    for tok in [1u32, 2, 3, 4] { seq_p = seq.forward_token_quant(tok, qw, None).unwrap().to_vec(); }
    let seq_n = seq.forward_token_quant(5, qw, None).unwrap().to_vec();

    let (mut a2, mut k2, mut v2, mut d2) = bufs();
    let mut bat = Model::new(&mut a2, &mut k2, &mut v2, &mut d2).unwrap();
    let mut scratch = vec![0.0f32; model::prefill_scratch_words(2)];
    let mut snap = vec![0.0f32; model::DELTANET_STATE_WORDS];
    let bat_p = bat.prefill_and_pin_batch_quant(&[1, 2, 3, 4], qw, &mut snap, &mut scratch, 2).unwrap().to_vec();
    assert!(bat_p.iter().all(|x| x.is_finite()), "{label}");
    assert!(max_diff(&bat_p, &seq_p) <= 1e-4, "{label} prefill");
    let bat_n = bat.forward_token_quant(5, qw, None).unwrap().to_vec();
    assert!(max_diff(&bat_n, &seq_n) <= 1e-4, "{label} next");
    let _ = bat.forward_token_quant(6, qw, None).unwrap();
    let _ = bat.forward_token_quant(7, qw, None).unwrap();
    bat.reset_to_prefix(&snap).unwrap();
    let rep = bat.forward_token_quant(5, qw, None).unwrap().to_vec();
    assert!(max_diff(&bat_n, &rep) <= 1e-6, "{label} reset");
}

#[test]
fn hybrid_deltanet_moe_quantized_q8_and_q4_match_sequential() {
    let flat = fill_flat(ModelWeights::flat_f32_len());
    let mut lbuf = vec![LayerWeights::empty(); model::LAYERS];
    let w = ModelWeights::from_flat_f32(&flat, &mut lbuf).unwrap();
    let nblk = QuantModelWeights::proj_block_len();
    assert!(nblk > 0);
    let mut q8_l = vec![QuantLayerWeights::empty(); model::LAYERS];
    let mut q8_b = vec![BlockQ8_0 { d: 0, qs: [0i8; 32] }; nblk];
    check_hybrid(&QuantModelWeights::quantize_q8_0_from_f32(&w, &mut q8_l, &mut q8_b).unwrap(), "q8");
    let mut q4_l = vec![QuantLayerWeights::empty(); model::LAYERS];
    let mut q4_b = vec![BlockQ4_0 { d: 0, qs: [0u8; 16] }; nblk];
    check_hybrid(&QuantModelWeights::quantize_q4_0_from_f32(&w, &mut q4_l, &mut q4_b).unwrap(), "q4");
}
"#;

const DRIVER_PARALLEL: &str = r#"
use model::engine::{LayerWeights, Model, ModelWeights};
use model::parity::{compare_slices, ParityError};
use model::quant::{BlockQ4_0, BlockQ8_0};
use model::quant_engine::{QuantLayerWeights, QuantModelWeights};

fn fill_flat(n: usize) -> Vec<f32> {
    let mut st: u64 = 0x517c_c1b7_2722_0a95;
    (0..n).map(|_| {
        st ^= st >> 12; st ^= st << 25; st ^= st >> 27;
        let u = ((st.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 40) as f32) / 16_777_216.0;
        0.05 + (u * 2.0 - 1.0) * 0.2
    }).collect()
}
fn max_diff(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| (x - y).abs()).fold(0.0f32, f32::max)
}
fn bufs() -> (Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>) {
    (vec![0.0; model::ARENA_WORDS], vec![0.0; model::KV_CACHE_WORDS],
     vec![0.0; model::KV_CACHE_WORDS], vec![0.0; model::DELTANET_STATE_WORDS])
}
fn run_f32_par(w: &ModelWeights<'_>, threads: usize) -> (Vec<f32>, Vec<f32>) {
    let (mut a, mut k, mut v, mut d) = bufs();
    let mut m = Model::new(&mut a, &mut k, &mut v, &mut d).unwrap();
    let mut sc = vec![0.0; model::prefill_scratch_words(2)];
    let p = m.prefill_batch_par(&[1, 2, 3], w, &mut sc, 2, threads).unwrap().to_vec();
    let f = m.forward_token_par(4, w, None, threads).unwrap().to_vec();
    (p, f)
}
fn run_quant_par(w: &QuantModelWeights<'_>, threads: usize) -> (Vec<f32>, Vec<f32>) {
    let (mut a, mut k, mut v, mut d) = bufs();
    let mut m = Model::new(&mut a, &mut k, &mut v, &mut d).unwrap();
    let mut sc = vec![0.0; model::prefill_scratch_words(2)];
    let p = m.prefill_batch_quant_par(&[1, 2, 3], w, &mut sc, 2, threads).unwrap().to_vec();
    let f = m.forward_token_quant_par(4, w, None, threads).unwrap().to_vec();
    (p, f)
}

#[test]
fn multi_core_parallel_parity_and_anti_tautology() {
    assert_eq!(model::active_parallel_backend(), "std_thread_scope");
    assert!(model::default_threads() >= 1);
    let rep = model::verify_parallel_kernel_parity(1e-3, 4).unwrap();
    assert_eq!(rep.backend, "std_thread_scope");
    assert!(rep.max_abs_err <= rep.tol);
    assert!(matches!(model::verify_parallel_kernel_parity(0.0, 4), Err(ParityError::InvalidTolerance)));

    let (w_mat, x_vec) = (fill_flat(6 * 64), fill_flat(64));
    let (mut par_out, mut ref_out) = ([0.0f32; 6], [0.0f32; 6]);
    model::parallel::gemv_f32_par(&mut par_out, &w_mat, &x_vec, 6, 64, 4);
    for r in 0..6 { ref_out[r] = model::kernels::dot_f32_scalar(&w_mat[r * 64..(r + 1) * 64], &x_vec); }
    compare_slices("clean_par", &par_out, &ref_out, 1e-3).unwrap();
    par_out[0] += 2.0 * 1e-3;
    assert!(matches!(compare_slices("perturbed", &par_out, &ref_out, 1e-3), Err(ParityError::ToleranceExceeded { .. })));

    let flat = fill_flat(ModelWeights::flat_f32_len());
    let mut lbuf = vec![LayerWeights::empty(); model::LAYERS];
    let w = ModelWeights::from_flat_f32(&flat, &mut lbuf).unwrap();
    let (mut a, mut k, mut v, mut d) = bufs();
    let mut ms = Model::new(&mut a, &mut k, &mut v, &mut d).unwrap();
    let mut sp = Vec::new();
    for tok in [1u32, 2, 3] { sp = ms.forward_token(tok, &w, None).unwrap().to_vec(); }
    let sn = ms.forward_token(4, &w, None).unwrap().to_vec();
    let (p1, f1) = run_f32_par(&w, 1);
    assert!(max_diff(&p1, &sp) <= 1e-4 && max_diff(&f1, &sn) <= 1e-4);
    for th in [0usize, 2, 4, 128] {
        let (pt, ft) = run_f32_par(&w, th);
        assert!(max_diff(&pt, &p1) <= 1e-5 && max_diff(&ft, &f1) <= 1e-5);
    }

    let nblk = QuantModelWeights::proj_block_len();
    let mut q8_l = vec![QuantLayerWeights::empty(); model::LAYERS];
    let mut q8_b = vec![BlockQ8_0 { d: 0, qs: [0i8; 32] }; nblk];
    let w_q8 = QuantModelWeights::quantize_q8_0_from_f32(&w, &mut q8_l, &mut q8_b).unwrap();
    let (mut aq, mut kq, mut vq, mut dq) = bufs();
    let mut mq = Model::new(&mut aq, &mut kq, &mut vq, &mut dq).unwrap();
    let mut qsp = Vec::new();
    for tok in [1u32, 2, 3] { qsp = mq.forward_token_quant(tok, &w_q8, None).unwrap().to_vec(); }
    let qsn = mq.forward_token_quant(4, &w_q8, None).unwrap().to_vec();
    let (qp1, qf1) = run_quant_par(&w_q8, 1);
    assert!(max_diff(&qp1, &qsp) <= 1e-4 && max_diff(&qf1, &qsn) <= 1e-4);
    for th in [0usize, 2, 4, 128] {
        let (qpt, qft) = run_quant_par(&w_q8, th);
        assert!(max_diff(&qpt, &qp1) <= 1e-5 && max_diff(&qft, &qf1) <= 1e-5);
    }

    let mut q4_l = vec![QuantLayerWeights::empty(); model::LAYERS];
    let mut q4_b = vec![BlockQ4_0 { d: 0, qs: [0u8; 16] }; nblk];
    let w_q4 = QuantModelWeights::quantize_q4_0_from_f32(&w, &mut q4_l, &mut q4_b).unwrap();
    let (q4p1, q4f1) = run_quant_par(&w_q4, 1);
    for th in [0usize, 2, 4, 128] {
        let (q4pt, q4ft) = run_quant_par(&w_q4, th);
        assert!(max_diff(&q4pt, &q4p1) <= 1e-5 && max_diff(&q4ft, &q4f1) <= 1e-5);
    }
}
"#;

const DRIVER_PAR_AVX2: &str = r#"
#[test]
fn combined_avx2_and_std_thread_scope_parity() {
    assert_eq!(model::active_simd_backend(), "avx2");
    assert_eq!(model::active_parallel_backend(), "std_thread_scope");
    assert_eq!(model::verify_kernel_parity(1e-3).unwrap().backend, "avx2");
    let p_rep = model::verify_parallel_kernel_parity(1e-3, 4).unwrap();
    assert_eq!(p_rep.backend, "std_thread_scope");
    assert!(p_rep.max_abs_err <= p_rep.tol);
}
"#;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let dir = base.join("r2r-slm-phase2-tests").join(format!("{label}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
    fn path(&self) -> &Path { &self.0 }
}
impl Drop for TempDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

fn s(v: &str) -> String { v.to_string() }
fn rustc(args: &[String], label: &str) {
    let out = Command::new("rustc").args(args).output().unwrap_or_else(|e| panic!("rustc {label}: {e}"));
    assert!(out.status.success(), "{label} rustc failed:\n{}", String::from_utf8_lossy(&out.stderr));
}
fn emit_ir(dir: &Path, src: &str) -> r2r_slm::SlmIr {
    let ir = r2r_slm::compile("spec.rbst", src).expect("compile spec");
    for (rel, text) in r2r_slm::emit_files(&ir) {
        let full = dir.join(&rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).expect("mkdir"); }
        std::fs::write(&full, text).expect("write");
    }
    ir
}
fn build_lib(dir: &Path, name: &str, cfgs: &[&str], tfs: &[&str]) -> PathBuf {
    let out = dir.join(format!("lib{name}.rlib"));
    let mut args = vec![s("--edition"), s("2021"), s("--crate-type"), s("lib"), s("--crate-name"), s(name), s("-D"), s("warnings")];
    for c in cfgs { args.push(s("--cfg")); args.push(format!("feature=\"{c}\"")); }
    for t in tfs { args.push(s("-C")); args.push(format!("target-feature={t}")); }
    args.extend([dir.join("src/lib.rs").to_string_lossy().into_owned(), s("-o"), out.to_string_lossy().into_owned()]);
    rustc(&args, name);
    out
}
fn run_driver(dir: &Path, name: &str, src: &str, krate: &str, rlib: &Path) -> String {
    let drv = dir.join(format!("{name}.rs"));
    std::fs::write(&drv, src).expect("write drv");
    let bin = dir.join(format!("{name}_bin"));
    rustc(&[
        s("--edition"), s("2021"), s("--test"), s("-D"), s("warnings"), s("--crate-name"), s(name),
        s("--extern"), format!("{krate}={}", rlib.display()),
        drv.to_string_lossy().into_owned(), s("-o"), bin.to_string_lossy().into_owned(),
    ], name);
    let out = Command::new(&bin).output().expect("run driver");
    assert!(out.status.success(), "{name} failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}
fn build_weights_safetensors(manifest: &r2r_slm::packer::WeightManifest) -> Vec<u8> {
    let entries: Vec<(String, SafeDtype, Vec<usize>, Vec<u8>)> = manifest.tensors.iter().map(|t| {
        let name = hf_alias(&t.name).unwrap_or_else(|| t.name.clone());
        let mut raw = Vec::with_capacity((t.elements as usize) * 4);
        for i in 0..t.elements {
            let v = ((i.wrapping_mul(11).wrapping_add((t.offset + 3).wrapping_mul(17)) % 31) as f32) * 0.015 - 0.22;
            raw.extend_from_slice(&v.to_le_bytes());
        }
        (name, SafeDtype::F32, t.shape.clone(), raw)
    }).collect();
    let refs: Vec<(&str, SafeDtype, &[usize], &[u8])> = entries.iter().map(|(n, d, sh, b)| (n.as_str(), *d, sh.as_slice(), b.as_slice())).collect();
    encode_safetensors(&refs).expect("encode safetensors")
}

#[test]
fn no_std_forbid_unsafe_quantized_model_end_to_end_from_pack() {
    let dir = TempDir::new("quant_pack");
    let ir = emit_ir(dir.path(), GQA_ALIGNED);
    assert!(std::fs::read_to_string(dir.path().join("Cargo.toml")).unwrap().contains("parallel = [\"std\"]"));
    let manifest = build_weight_manifest(&ir).unwrap();
    assert_eq!(manifest.total_elements % 32, 0);
    let st = build_weights_safetensors(&manifest);
    let fp = parse_schema_fp_hex(&manifest.schema_fp).unwrap();
    let (f32_m, _) = pack_safetensors_to_r2rmodel(&manifest, &st, PackQuantMode::F32, Some(fp)).unwrap();
    let (q8_m, _) = pack_safetensors_to_r2rmodel(&manifest, &st, PackQuantMode::Q8_0, Some(fp)).unwrap();
    let (q4_m, _) = pack_safetensors_to_r2rmodel(&manifest, &st, PackQuantMode::Q4_0, Some(fp)).unwrap();
    let (f32_p, q8_p, q4_p) = (dir.path().join("f32.r2rmodel"), dir.path().join("q8.r2rmodel"), dir.path().join("q4.r2rmodel"));
    std::fs::write(&f32_p, &f32_m).unwrap();
    std::fs::write(&q8_p, &q8_m).unwrap();
    std::fs::write(&q4_p, &q4_m).unwrap();
    let rlib = build_lib(dir.path(), "model", &[], &[]);
    let drv = DRIVER_QUANT_PACK
        .replace("__F32__", &format!("{:?}", f32_p.to_str().unwrap()))
        .replace("__Q8__", &format!("{:?}", q8_p.to_str().unwrap()))
        .replace("__Q4__", &format!("{:?}", q4_p.to_str().unwrap()));
    assert!(run_driver(dir.path(), "quant_pack_drv", &drv, "model", &rlib).contains("test result: ok"));
}

#[test]
fn no_std_hybrid_deltanet_moe_quantized_prefill_and_reset() {
    let dir = TempDir::new("hybrid_q");
    emit_ir(dir.path(), HYBRID_MOE);
    let rlib = build_lib(dir.path(), "model", &[], &[]);
    assert!(run_driver(dir.path(), "hybrid_drv", DRIVER_HYBRID, "model", &rlib).contains("test result: ok"));
}

#[test]
fn multi_core_parallel_and_simd_parity_with_anti_tautology() {
    let dir = TempDir::new("par_simd");
    emit_ir(dir.path(), HYBRID_MOE);
    let unit_bin = dir.path().join("par_unit_bin");
    rustc(&[
        s("--edition"), s("2021"), s("--test"), s("-D"), s("warnings"), s("--crate-name"), s("model_par_unit"),
        s("--cfg"), s("feature=\"std\""), s("--cfg"), s("feature=\"parallel\""),
        dir.path().join("src/lib.rs").to_string_lossy().into_owned(), s("-o"), unit_bin.to_string_lossy().into_owned(),
    ], "emitted parallel unit harness");
    let uo = Command::new(&unit_bin).output().expect("run unit harness");
    let us = String::from_utf8_lossy(&uo.stdout);
    assert!(uo.status.success() && us.contains("declared_law_holds_for_parallel_kernels"), "{us}\n{}", String::from_utf8_lossy(&uo.stderr));

    let _ = build_lib(dir.path(), "model_par_nostd", &["parallel"], &[]);
    let rlib = build_lib(dir.path(), "model", &["std", "parallel"], &[]);
    assert!(run_driver(dir.path(), "par_drv", DRIVER_PARALLEL, "model", &rlib).contains("test result: ok"));

    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        let avx_rlib = build_lib(dir.path(), "model", &["std", "parallel", "simd_avx2"], &["+avx2"]);
        assert!(run_driver(dir.path(), "par_avx2_drv", DRIVER_PAR_AVX2, "model", &avx_rlib).contains("test result: ok"));
    }
}

#[test]
fn cli_inspect_and_verify_end_to_end_and_adversarial() {
    let dir = TempDir::new("cli_iv");
    let ir = emit_ir(dir.path(), GQA_ALIGNED);
    let manifest = build_weight_manifest(&ir).unwrap();
    let (spec_p, man_p, st_p) = (dir.path().join("spec.rbst"), dir.path().join("weight_manifest.json"), dir.path().join("w.safetensors"));
    std::fs::write(&spec_p, GQA_ALIGNED).unwrap();
    std::fs::write(&st_p, build_weights_safetensors(&manifest)).unwrap();
    let bin = env!("CARGO_BIN_EXE_r2r-slm");

    for q in ["f32", "q8_0", "q4_0"] {
        let out_p = dir.path().join(format!("m_{q}.r2rmodel"));
        let pack = Command::new(bin).args(["pack", spec_p.to_str().unwrap(), "--in", st_p.to_str().unwrap(), "--out", out_p.to_str().unwrap(), "--quant", q]).output().unwrap();
        assert!(pack.status.success(), "pack {q}: {}", String::from_utf8_lossy(&pack.stderr));

        let it = Command::new(bin).args(["inspect", out_p.to_str().unwrap(), "--format", "text"]).output().unwrap();
        assert!(it.status.success() && String::from_utf8_lossy(&it.stdout).contains("crc ok"));
        let ij = Command::new(bin).args(["inspect", out_p.to_str().unwrap(), "--format", "json"]).output().unwrap();
        assert!(ij.status.success());
        let v: serde_json::Value = serde_json::from_slice(&ij.stdout).unwrap();
        assert_eq!(v["quant"].as_str(), Some(q));
        assert_eq!(v["schema_fp"].as_str(), Some(manifest.schema_fp.as_str()));
        assert_eq!(v["tensor_count"].as_u64(), Some(manifest.tensors.len() as u64));
        assert_eq!(v["element_count"].as_u64(), Some(manifest.total_elements));
        assert_eq!((v["header_crc_ok"].as_bool(), v["payload_crc_ok"].as_bool()), (Some(true), Some(true)));

        let vt = Command::new(bin).args(["verify", spec_p.to_str().unwrap(), "--in", out_p.to_str().unwrap(), "--quant", q, "--format", "text"]).output().unwrap();
        assert!(vt.status.success() && String::from_utf8_lossy(&vt.stdout).contains("ok"));
        let vj = Command::new(bin).args(["verify", man_p.to_str().unwrap(), "--in", out_p.to_str().unwrap(), "--quant", q, "--format", "json"]).output().unwrap();
        assert!(vj.status.success());
        let vr: serde_json::Value = serde_json::from_slice(&vj.stdout).unwrap();
        assert_eq!((vr["ok"].as_bool(), vr["expected_quant"].as_str()), (Some(true), Some(q)));
        assert_eq!((vr["model"]["header_crc_ok"].as_bool(), vr["model"]["payload_crc_ok"].as_bool()), (Some(true), Some(true)));
    }

    let q8_p = dir.path().join("m_q8_0.r2rmodel");
    let valid = std::fs::read(&q8_p).unwrap();
    let fail = |args: &[&str], label: &str| {
        let o = Command::new(bin).args(args).output().expect(label);
        assert!(!o.status.success() && !o.stderr.is_empty(), "{label} should fail closed");
    };
    let mut bad_hdr = valid.clone(); bad_hdr[12] ^= 0x55;
    let p_hdr = dir.path().join("bad_hdr.r2rmodel"); std::fs::write(&p_hdr, &bad_hdr).unwrap();
    fail(&["inspect", p_hdr.to_str().unwrap()], "corrupted header");

    let mut bad_pay = valid.clone(); *bad_pay.last_mut().unwrap() ^= 0xAA;
    let p_pay = dir.path().join("bad_pay.r2rmodel"); std::fs::write(&p_pay, &bad_pay).unwrap();
    fail(&["inspect", p_pay.to_str().unwrap()], "corrupted payload");

    let wrong_fp = format!("{:016x}", parse_schema_fp_hex(&manifest.schema_fp).unwrap() ^ 1);
    fail(&["verify", spec_p.to_str().unwrap(), "--in", q8_p.to_str().unwrap(), "--schema-fp", &wrong_fp], "wrong schema_fp");
    fail(&["verify", spec_p.to_str().unwrap(), "--in", q8_p.to_str().unwrap(), "--quant", "q4_0"], "mismatched quant");

    let mut bad_magic = valid.clone(); bad_magic[0..4].copy_from_slice(b"NOPE");
    let p_mag = dir.path().join("bad_magic.r2rmodel"); std::fs::write(&p_mag, &bad_magic).unwrap();
    fail(&["inspect", p_mag.to_str().unwrap()], "bad magic");

    let p_tr = dir.path().join("trunc.r2rmodel");
    std::fs::write(&p_tr, &valid[..20]).unwrap();
    fail(&["inspect", p_tr.to_str().unwrap()], "truncated header");
    std::fs::write(&p_tr, &valid[..valid.len() - 4]).unwrap();
    fail(&["inspect", p_tr.to_str().unwrap()], "truncated payload");
}
