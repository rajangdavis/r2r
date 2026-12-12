//! Executable-oracle parity tests for the emitted SLM crate.
//!
//! These tests emit the real generated crate, compile it with rustc (no_std,
//! host SIMD, std test harness), and drive packer-to-runtime end-to-end flows.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use r2r_slm::packer::{
    build_weight_manifest, hf_alias, pack_engram_shard, pack_safetensors_to_r2rmodel,
    parse_schema_fp_hex, PackQuantMode,
};
use r2r_slm::safetensors::{encode_safetensors, SafeDtype};

static SEQ: AtomicU64 = AtomicU64::new(0);

const HYBRID: &str = r#"slm "parity_hybrid", version: "0.1.0" do
  target chip: :intel_avx2
  arch dim: 32, layers: 2, vocab: 32, max_seq: 16, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: false, rope_theta: 10000.0
    hybrid_schedule [
      { every: 2, kind: :gqa },
      { otherwise: :gated_deltanet, state_dim: 8 }
    ]
    moe_ffn experts: 2, active: 1, hidden: 64, fuse_in_sram: true
  end
  engram_table :facts do
    backing :direct_io, alignment: 4096, ram_budget: 0
    ngram_hashes 4
    entries 4
    dim 1024
    prefetch_ahead 2
    pin_schema_fp true
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

const PACK: &str = r#"slm "pack_rt", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: false, rope_theta: 10000.0
    ffn :swiglu, hidden: 64
  end
  engram_table :facts do
    backing :direct_io, alignment: 4096, ram_budget: 0
    ngram_hashes 4
    entries 4
    dim 1024
    prefetch_ahead 2
    pin_schema_fp true
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

const HOST_DRIVER: &str = r#"
use slm_gen::engine::{LayerWeights, Model, ModelWeights};
use slm_gen::layout::LAW_KERNEL_PARITY_TOL;
use slm_gen::parity::{compare_slices, ParityError};

fn fill_flat(n: usize) -> Vec<f32> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let r = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let u = ((r >> 40) as f32) / 16_777_216.0;
        out.push(0.1 + (u * 2.0 - 1.0) * 0.15);
    }
    out
}

#[test]
fn real_host_simd_parity_and_anti_tautology() {
    let report = slm_gen::verify_kernel_parity(LAW_KERNEL_PARITY_TOL).expect("kernel parity");
    assert!(report.max_abs_err <= report.tol, "max_abs_err {}", report.max_abs_err);
    assert!(report.kernels.iter().all(|k| k.max_abs_err <= report.tol));
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            assert_eq!(report.backend, "avx2", "expected real AVX2 backend, got {}", report.backend);
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        assert_eq!(report.backend, "neon", "expected real NEON backend, got {}", report.backend);
    }
    let tol = 1e-3f32;
    let injected = compare_slices("injected", &[1.0, -2.0], &[1.0, -2.0 + 2.0 * tol], tol);
    assert!(
        matches!(injected, Err(ParityError::ToleranceExceeded { .. })),
        "injected deviation must be rejected, got {injected:?}"
    );
    assert!(matches!(slm_gen::verify_kernel_parity(0.0), Err(ParityError::InvalidTolerance)));
    let nan_inf_blocks = [
        slm_gen::quant::BlockQ8_0 { d: 0x7c00, qs: [7; 32] },
        slm_gen::quant::BlockQ8_0 { d: 0x7e00, qs: [-3; 32] },
        slm_gen::quant::BlockQ8_0 { d: slm_gen::quant::f32_to_f16(0.25), qs: [4; 32] },
    ];
    let xs = [1.5f32; 96];
    let q8_simd = slm_gen::quant::dot_q8_0(&nan_inf_blocks, &xs);
    let q8_ref = slm_gen::quant::dot_q8_0_scalar(&nan_inf_blocks, &xs);
    assert!(q8_simd.is_finite() && (q8_simd - q8_ref).abs() <= 1e-5, "q8 nan/inf parity: {q8_simd} vs {q8_ref}");
}

#[test]
fn batched_prefill_matches_sequential_forward_token_on_hybrid_model() {
    let flat = fill_flat(ModelWeights::flat_f32_len());
    let mut lbuf = vec![LayerWeights::empty(); slm_gen::LAYERS];
    let weights = ModelWeights::from_flat_f32(&flat, &mut lbuf).expect("weights");
    weights.validate().expect("validate");
    let prompt = [1u32, 2, 3, 4, 5];
    let tile = 2usize;
    let mut scratch = vec![0.0f32; slm_gen::prefill_scratch_words(tile)];
    let mut snap_seq = vec![0.0f32; slm_gen::DELTANET_STATE_WORDS];
    let mut snap_batch = vec![0.0f32; slm_gen::DELTANET_STATE_WORDS];
    let mut arena_a = vec![0.0f32; slm_gen::ARENA_WORDS];
    let mut k_a = vec![0.0f32; slm_gen::KV_CACHE_WORDS];
    let mut v_a = vec![0.0f32; slm_gen::KV_CACHE_WORDS];
    let mut dn_a = vec![0.0f32; slm_gen::DELTANET_STATE_WORDS];
    let mut seq_model = Model::new(&mut arena_a, &mut k_a, &mut v_a, &mut dn_a).expect("seq model");
    let mut arena_b = vec![0.0f32; slm_gen::ARENA_WORDS];
    let mut k_b = vec![0.0f32; slm_gen::KV_CACHE_WORDS];
    let mut v_b = vec![0.0f32; slm_gen::KV_CACHE_WORDS];
    let mut dn_b = vec![0.0f32; slm_gen::DELTANET_STATE_WORDS];
    let mut batch_model = Model::new(&mut arena_b, &mut k_b, &mut v_b, &mut dn_b).expect("batch model");
    let seq_logits = seq_model
        .prefill_and_pin(&prompt, &weights, &mut snap_seq)
        .expect("seq prefill")
        .to_vec();
    let batch_logits = batch_model
        .prefill_and_pin_batch(&prompt, &weights, &mut snap_batch, &mut scratch, tile)
        .expect("batch prefill")
        .to_vec();
    for i in 0..seq_logits.len() {
        assert!(
            (seq_logits[i] - batch_logits[i]).abs() < 1e-4,
            "logit {i}: {} vs {}",
            seq_logits[i],
            batch_logits[i]
        );
    }
    for i in 0..snap_seq.len() {
        assert!(
            (snap_seq[i] - snap_batch[i]).abs() < 1e-4,
            "deltanet snapshot {i}: {} vs {}",
            snap_seq[i],
            snap_batch[i]
        );
    }
    assert!(batch_model.prefill_batch(&[], &weights, &mut scratch, tile).is_err());
    assert!(batch_model.prefill_batch(&[1], &weights, &mut scratch, 0).is_err());
    assert!(batch_model.prefill_batch(&[1], &weights, &mut scratch[..1], tile).is_err());
    assert!(batch_model.prefill_batch(&[slm_gen::VOCAB as u32], &weights, &mut scratch, tile).is_err());
    let next = 6u32;
    let seq_next = seq_model.forward_token(next, &weights, None).expect("seq next").to_vec();
    let batch_next = batch_model.forward_token(next, &weights, None).expect("batch next").to_vec();
    for i in 0..seq_next.len() {
        assert!(
            (seq_next[i] - batch_next[i]).abs() < 1e-4,
            "next logit {i}: {} vs {}",
            seq_next[i],
            batch_next[i]
        );
    }
}
"#;

const PACK_DRIVER: &str = r#"
use slm_pack::engine::{LayerWeights, Model, ModelWeights};
use slm_pack::engram::{engram_bucket_hashes, engram_lookup_into, DirectIoEngramFile};
use slm_pack::format::{
    verify_and_decode_f32_model, verify_and_decode_q4_0_model, verify_and_decode_q8_0_model,
    ModelFormatError,
};

const F32_P: &str = __F32__;
const Q8_P: &str = __Q8__;
const Q4_P: &str = __Q4__;
const ENG_P: &str = __ENG__;

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn count_at(bytes: &[u8]) -> usize {
    u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]) as usize
}

fn eng_value(bucket: usize, j: usize) -> f32 {
    (((bucket.wrapping_mul(13).wrapping_add(j.wrapping_mul(5))) % 17) as f32) * 0.1 - 0.8
}

#[test]
fn f32_model_runs_end_to_end() {
    let bytes = read(F32_P);
    let total = ModelWeights::flat_f32_len();
    let mut flat = vec![0.0f32; total];
    let (_header, count) =
        verify_and_decode_f32_model(&bytes, slm_pack::SCHEMA_FP, &mut flat).expect("decode f32");
    assert_eq!(count, total);
    let mut lbuf = vec![LayerWeights::empty(); slm_pack::LAYERS];
    let weights = ModelWeights::from_flat_f32(&flat, &mut lbuf).expect("weights");
    weights.validate().expect("validate");
    let tile = 2usize;
    let mut scratch = vec![0.0f32; slm_pack::prefill_scratch_words(tile)];
    let mut snap = vec![0.0f32; slm_pack::DELTANET_STATE_WORDS];
    let mut arena = vec![0.0f32; slm_pack::ARENA_WORDS];
    let mut k = vec![0.0f32; slm_pack::KV_CACHE_WORDS];
    let mut v = vec![0.0f32; slm_pack::KV_CACHE_WORDS];
    let mut dn = vec![0.0f32; slm_pack::DELTANET_STATE_WORDS];
    let mut model = Model::new(&mut arena, &mut k, &mut v, &mut dn).expect("model");
    let logits = model
        .prefill_and_pin_batch(&[1u32, 2, 3], &weights, &mut snap, &mut scratch, tile)
        .expect("prefill")
        .to_vec();
    let next = model.forward_token(4, &weights, None).expect("forward").to_vec();
    assert!(logits.iter().all(|x| x.is_finite()), "logits must be finite");
    assert!(next.iter().all(|x| x.is_finite()), "next logits must be finite");
    assert!(logits.iter().any(|x| (x - logits[0]).abs() > 1e-6), "logits must be non-constant");
    let mut sink = vec![0.0f32; total];
    assert_eq!(
        verify_and_decode_f32_model(&bytes, slm_pack::SCHEMA_FP ^ 1, &mut sink).unwrap_err(),
        ModelFormatError::SchemaFingerprintMismatch
    );
}

#[test]
fn q8_and_q4_verify_blocks_and_flags() {
    let q8 = read(Q8_P);
    let n8 = count_at(&q8);
    let mut b8 = vec![slm_pack::quant::BlockQ8_0 { d: 0, qs: [0i8; 32] }; n8];
    let (_h, c8) =
        verify_and_decode_q8_0_model(&q8, slm_pack::SCHEMA_FP, &mut b8).expect("decode q8");
    assert_eq!(c8, n8);
    assert!(b8.iter().all(|b| slm_pack::quant::f16_to_f32(b.d).is_finite()));
    let q4 = read(Q4_P);
    let n4 = count_at(&q4);
    let mut b4 = vec![slm_pack::quant::BlockQ4_0 { d: 0, qs: [0u8; 16] }; n4];
    let (_h, c4) =
        verify_and_decode_q4_0_model(&q4, slm_pack::SCHEMA_FP, &mut b4).expect("decode q4");
    assert_eq!(c4, n4);
    let f = read(F32_P);
    let mut dummy = vec![slm_pack::quant::BlockQ8_0 { d: 0, qs: [0i8; 32] }; 1];
    assert_eq!(
        verify_and_decode_q8_0_model(&f, slm_pack::SCHEMA_FP, &mut dummy).unwrap_err(),
        ModelFormatError::FormatMismatch
    );
    let mut f32_sink = vec![0.0f32; 1];
    assert_eq!(
        verify_and_decode_f32_model(&q8, slm_pack::SCHEMA_FP, &mut f32_sink).unwrap_err(),
        ModelFormatError::FormatMismatch
    );
}

#[test]
fn engram_lookup_matches_packed_bucket_mean() {
    let align = slm_pack::ENGRAM_ALIGNMENT;
    let dim = slm_pack::ENGRAM_DIM;
    let entries = slm_pack::ENGRAM_ENTRIES;
    let reader = DirectIoEngramFile::open(std::path::Path::new(ENG_P), align).expect("open engram");
    let record = dim * 4;
    let mut scratch = vec![0u8; record];
    let mut out = vec![0.0f32; dim];
    let tokens = [7u32];
    engram_lookup_into(&reader, &tokens, entries, record, &mut scratch, &mut out).expect("lookup");
    let mut buckets = [0u64; 1];
    engram_bucket_hashes(&tokens, entries, &mut buckets);
    let bucket = buckets[0] as usize;
    for j in 0..dim {
        let expected = eng_value(bucket, j);
        assert!((out[j] - expected).abs() < 1e-5, "engram {j}: {} vs {}", out[j], expected);
    }
}
"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base
            .join("r2r-slm-parity-tests")
            .join(format!("{label}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn s(v: &str) -> String {
    v.to_string()
}

fn rustc(args: &[String], label: &str) {
    let out = Command::new("rustc")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn rustc ({label}): {e}"));
    assert!(
        out.status.success(),
        "{label} rustc failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn emit_ir(dir: &Path, src: &str) -> r2r_slm::SlmIr {
    let ir = r2r_slm::compile("spec.rbst", src).expect("compile spec");
    for (rel, text) in r2r_slm::emit_files(&ir) {
        let full = dir.join(&rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create emitted dir");
        }
        std::fs::write(&full, text).expect("write emitted file");
    }
    ir
}

fn build_lib(dir: &Path, crate_name: &str, cfgs: &[&str], target_features: &[&str]) -> PathBuf {
    let lib = dir.join("src/lib.rs");
    let out = dir.join(format!("lib{crate_name}.rlib"));
    let mut args = vec![
        s("--edition"),
        s("2021"),
        s("--crate-type"),
        s("lib"),
        s("--crate-name"),
        s(crate_name),
        s("-D"),
        s("warnings"),
    ];
    for cfg in cfgs {
        args.push(s("--cfg"));
        args.push(format!("feature=\"{cfg}\""));
    }
    for tf in target_features {
        args.push(s("-C"));
        args.push(format!("target-feature={tf}"));
    }
    args.push(lib.to_string_lossy().into_owned());
    args.push(s("-o"));
    args.push(out.to_string_lossy().into_owned());
    rustc(&args, "emitted lib");
    out
}

fn build_driver(dir: &Path, name: &str, src: &str, krate: &str, rlib: &Path) -> PathBuf {
    let drv = dir.join(format!("{name}.rs"));
    std::fs::write(&drv, src).expect("write driver");
    let bin = dir.join(format!("{name}_bin"));
    let args = vec![
        s("--edition"),
        s("2021"),
        s("--test"),
        s("-D"),
        s("warnings"),
        s("--crate-name"),
        s(name),
        s("--extern"),
        format!("{krate}={}", rlib.display()),
        drv.to_string_lossy().into_owned(),
        s("-o"),
        bin.to_string_lossy().into_owned(),
    ];
    rustc(&args, "driver");
    bin
}

fn run_bin(bin: &Path) -> String {
    let out = Command::new(bin).output().expect("run driver");
    assert!(
        out.status.success(),
        "driver failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn lit(path: &Path) -> String {
    format!("{:?}", path.to_str().expect("utf8 temp path"))
}

fn deterministic_values(elements: u64, salt: u64) -> Vec<f32> {
    (0..elements)
        .map(|i| {
            let raw = i.wrapping_mul(7).wrapping_add(salt.wrapping_mul(13)) % 29;
            raw as f32 * 0.02 - 0.28
        })
        .collect()
}

fn f32_bytes(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 4);
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn encode_entries(entries: &[(String, SafeDtype, Vec<usize>, Vec<u8>)]) -> Vec<u8> {
    let refs: Vec<(&str, SafeDtype, &[usize], &[u8])> = entries
        .iter()
        .map(|(name, dtype, shape, raw)| (name.as_str(), *dtype, shape.as_slice(), raw.as_slice()))
        .collect();
    encode_safetensors(&refs).expect("encode safetensors")
}

fn eng_value(bucket: usize, j: usize) -> f32 {
    (((bucket.wrapping_mul(13).wrapping_add(j.wrapping_mul(5))) % 17) as f32) * 0.1 - 0.8
}

#[test]
fn emitted_crate_passes_law_scalar_no_std_and_forbid_unsafe() {
    let dir = TempDir::new("scalar");
    emit_ir(dir.path(), HYBRID);
    let cargo = std::fs::read_to_string(dir.path().join("Cargo.toml")).expect("Cargo.toml");
    for line in ["default = []", "std = []", "simd_avx2 = []", "simd_neon = []"] {
        assert!(cargo.contains(line), "Cargo.toml missing {line:?}: {cargo}");
    }
    // Pure no_std, zero features, forbid(unsafe_code): must compile clean.
    build_lib(dir.path(), "slm_gen", &[], &[]);
    // std test harness runs the generated kernel law tests.
    let lib = dir.path().join("src/lib.rs");
    let bin = dir.path().join("scalar_harness_bin");
    let args = vec![
        s("--edition"),
        s("2021"),
        s("--test"),
        s("-D"),
        s("warnings"),
        s("--crate-name"),
        s("scalar_harness"),
        s("--cfg"),
        s("feature=\"std\""),
        lib.to_string_lossy().into_owned(),
        s("-o"),
        bin.to_string_lossy().into_owned(),
    ];
    rustc(&args, "scalar law harness");
    let stdout = run_bin(&bin);
    assert!(
        stdout.contains("law_kernel_matches_scalar_ref_tests"),
        "generated law test did not run:\n{stdout}"
    );
    assert!(stdout.contains("test result: ok"), "{stdout}");
}

#[test]
fn emitted_crate_passes_law_real_host_simd_and_anti_tautology() {
    let dir = TempDir::new("simd");
    emit_ir(dir.path(), HYBRID);
    let host_simd = if cfg!(target_arch = "x86_64") {
        "simd_avx2"
    } else if cfg!(target_arch = "aarch64") {
        "simd_neon"
    } else {
        "simd_avx2"
    };
    let target_features: &[&str] = if cfg!(target_arch = "x86_64") {
        &["+avx2"]
    } else if cfg!(target_arch = "aarch64") {
        &["+neon"]
    } else {
        &[]
    };
    // #![no_std] SIMD leaf kernels must compile warning-free with the arch feature.
    build_lib(dir.path(), "slm_gen_nostd", &[host_simd], target_features);
    // std + host SIMD rlib dispatched at runtime by the driver.
    let rlib = build_lib(dir.path(), "slm_gen", &[host_simd, "std"], &[]);
    let bin = build_driver(dir.path(), "host_driver", HOST_DRIVER, "slm_gen", &rlib);
    let stdout = run_bin(&bin);
    assert!(stdout.contains("test result: ok"), "{stdout}");
}

#[test]
fn packer_to_runtime_end_to_end_f32_q8_q4_and_engram() {
    let dir = TempDir::new("pack");
    let ir = emit_ir(dir.path(), PACK);
    let manifest = build_weight_manifest(&ir).expect("manifest");
    assert_eq!(manifest.total_elements % 32, 0, "q8/q4 payload must be block aligned");
    let entries: Vec<(String, SafeDtype, Vec<usize>, Vec<u8>)> = manifest
        .tensors
        .iter()
        .map(|tensor| {
            let name = hf_alias(&tensor.name).unwrap_or_else(|| tensor.name.clone());
            let values = deterministic_values(tensor.elements, tensor.offset + 1);
            (name, SafeDtype::F32, tensor.shape.clone(), f32_bytes(&values))
        })
        .collect();
    let weights_st = encode_entries(&entries);
    let fp = parse_schema_fp_hex(&manifest.schema_fp).expect("schema_fp");
    let (f32_model, _) =
        pack_safetensors_to_r2rmodel(&manifest, &weights_st, PackQuantMode::F32, Some(fp))
            .expect("pack f32");
    let (q8_model, _) =
        pack_safetensors_to_r2rmodel(&manifest, &weights_st, PackQuantMode::Q8_0, Some(fp))
            .expect("pack q8");
    let (q4_model, _) =
        pack_safetensors_to_r2rmodel(&manifest, &weights_st, PackQuantMode::Q4_0, Some(fp))
            .expect("pack q4");
    let engram = manifest.engram.as_ref().expect("engram table");
    let mut table = Vec::with_capacity(engram.dim * engram.entries as usize);
    for bucket in 0..engram.entries as usize {
        for j in 0..engram.dim {
            table.push(eng_value(bucket, j));
        }
    }
    let eng_entries = vec![(
        "engram.table".to_string(),
        SafeDtype::F32,
        vec![engram.entries as usize, engram.dim],
        f32_bytes(&table),
    )];
    let eng_st = encode_entries(&eng_entries);
    let (eng_shard, _) =
        pack_engram_shard(&manifest, &eng_st, None, Some(fp)).expect("pack engram");

    let f32_path = dir.path().join("model_f32.r2rmodel");
    let q8_path = dir.path().join("model_q8.r2rmodel");
    let q4_path = dir.path().join("model_q4.r2rmodel");
    let eng_path = dir.path().join("table.engram");
    std::fs::write(&f32_path, &f32_model).expect("write f32 model");
    std::fs::write(&q8_path, &q8_model).expect("write q8 model");
    std::fs::write(&q4_path, &q4_model).expect("write q4 model");
    std::fs::write(&eng_path, &eng_shard).expect("write engram");

    let rlib = build_lib(dir.path(), "slm_pack", &["std"], &[]);
    let f32_lit = lit(&f32_path);
    let q8_lit = lit(&q8_path);
    let q4_lit = lit(&q4_path);
    let eng_lit = lit(&eng_path);
    let driver = PACK_DRIVER
        .replace("__F32__", f32_lit.as_str())
        .replace("__Q8__", q8_lit.as_str())
        .replace("__Q4__", q4_lit.as_str())
        .replace("__ENG__", eng_lit.as_str());
    let bin = build_driver(dir.path(), "pack_driver", &driver, "slm_pack", &rlib);
    let stdout = run_bin(&bin);
    assert!(stdout.contains("test result: ok"), "{stdout}");
}
