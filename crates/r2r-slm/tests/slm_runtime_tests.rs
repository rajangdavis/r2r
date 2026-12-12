use std::path::Path;
use std::process::Command;

const TINY: &str = r#"slm "tiny", version: "0.1.0" do
  target chip: :cpu_scalar, sram_budget: 8.mb, dram_budget: 1.gb
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :q8_0_f16, tie_embeddings: true do
    attention heads: 4, kv_heads: 2, head_dim: 8, qk_norm: true, rope_theta: 10000.0
    hybrid_schedule [
      { every: 2, kind: :gqa },
      { otherwise: :gated_deltanet, state_dim: 8 }
    ]
    moe_ffn experts: 2, active: 2, hidden: 64, fuse_in_sram: true
  end
  engram_table :mem do
    backing :direct_io, alignment: 512, ram_budget: 0
    ngram_hashes 4
    entries 4
    dim 128
    prefetch_ahead 2
    pin_schema_fp true
  end
  decoding grammar: :gbnf, vocab_mask: true
  law :sram_fits_fused_moe
  law :dram_fits_budget
  law :zero_dram_engram_residency
  law :kernel_matches_scalar_ref, tol: 1e-3
end
"#;

const HARNESS: &str = r#"#![allow(dead_code)]
extern crate model;

use model::format::{ModelFormatError, ModelHeader, HEADER_BYTES};
use model::grammar::{LogitMask, MaskError};
use model::kernels::{
    gated_deltanet_step, gqa_decode_step, moe_top_k_router, rmsnorm, rope_apply, sanitize_f32,
    silu, softmax_inplace, swiglu,
};
use model::quant::{
    dequantize_q4_0, dequantize_q8_0, gemv_q4_0, gemv_q8_0, quantize_q4_0, quantize_q8_0,
    BlockQ4_0, BlockQ8_0,
};

#[test]
fn q8_roundtrip_and_gemv() {
    let mut x = [0.0f32; 64];
    let mut i = 0;
    while i < 64 {
        x[i] = ((i as f32) * 0.37).sin() * 0.9;
        i += 1;
    }
    let mut blocks = [BlockQ8_0 { d: 0, qs: [0i8; 32] }; 2];
    assert_eq!(quantize_q8_0(&x, &mut blocks), 2);
    let mut y = [0.0f32; 64];
    dequantize_q8_0(&blocks, &mut y);
    for i in 0..64 {
        assert!((x[i] - y[i]).abs() < 0.05, "q8 error at {}: {} vs {}", i, x[i], y[i]);
    }
    let mut m = [0.0f32; 128];
    let mut i = 0;
    while i < 128 {
        m[i] = ((i as f32) * 0.11).cos() * 0.5;
        i += 1;
    }
    let mut mb = [BlockQ8_0 { d: 0, qs: [0i8; 32] }; 4];
    quantize_q8_0(&m, &mut mb);
    let mut xg = [0.0f32; 64];
    let mut i = 0;
    while i < 64 {
        xg[i] = 0.5 + ((i as f32) * 0.19).sin();
        i += 1;
    }
    let mut out = [0.0f32; 2];
    assert_eq!(gemv_q8_0(&mb, &xg, &mut out, 2, 64), 2);
    for row in 0..2 {
        let mut reference = 0.0f32;
        for c in 0..64 {
            reference += m[row * 64 + c] * xg[c];
        }
        assert!((out[row] - reference).abs() < 0.25, "gemv row {}: {} vs {}", row, out[row], reference);
    }
}

#[test]
fn q4_roundtrip_and_gemv() {
    let mut x = [0.0f32; 64];
    let mut i = 0;
    while i < 64 {
        x[i] = ((i as f32) * 0.29).sin() * 0.8;
        i += 1;
    }
    let mut blocks = [BlockQ4_0 { d: 0, qs: [0u8; 16] }; 2];
    assert_eq!(quantize_q4_0(&x, &mut blocks), 2);
    let mut y = [0.0f32; 64];
    dequantize_q4_0(&blocks, &mut y);
    for i in 0..64 {
        assert!((x[i] - y[i]).abs() < 0.4, "q4 error at {}: {} vs {}", i, x[i], y[i]);
    }
    let mut m = [0.0f32; 128];
    let mut i = 0;
    while i < 128 {
        m[i] = ((i as f32) * 0.07).cos() * 0.5;
        i += 1;
    }
    let mut mb = [BlockQ4_0 { d: 0, qs: [0u8; 16] }; 4];
    quantize_q4_0(&m, &mut mb);
    let mut xg = [0.0f32; 64];
    let mut i = 0;
    while i < 64 {
        xg[i] = 0.5 + ((i as f32) * 0.17).sin();
        i += 1;
    }
    let mut out = [0.0f32; 2];
    assert_eq!(gemv_q4_0(&mb, &xg, &mut out, 2, 64), 2);
    for row in 0..2 {
        let mut reference = 0.0f32;
        for c in 0..64 {
            reference += m[row * 64 + c] * xg[c];
        }
        assert!((out[row] - reference).abs() < 0.9, "q4 gemv row {}: {} vs {}", row, out[row], reference);
    }
}

#[test]
fn kernels_basic() {
    let mut x = [0.0f32; 8];
    let mut w = [1.0f32; 8];
    let mut i = 0;
    while i < 8 {
        x[i] = (i as f32) - 4.0;
        w[i] = 1.0 + i as f32 * 0.1;
        i += 1;
    }
    let mut out = [0.0f32; 8];
    rmsnorm(&mut out, &x, &w, 1e-5);
    for v in out {
        assert!(v.is_finite());
    }
    let mut logits = [0.2f32, -1.0, 3.0, 0.0, 1.5];
    softmax_inplace(&mut logits);
    let sum: f32 = logits.iter().sum();
    assert!((sum - 1.0).abs() < 1e-4);
    let gate = [1.0f32, -2.0, 0.5, 3.0];
    let up = [0.5f32, 1.0, -1.0, 2.0];
    let mut g = [0.0f32; 4];
    swiglu(&mut g, &gate, &up);
    for v in g {
        assert!(v.is_finite());
    }
    let mut r = [1.0f32, 0.0, 0.0, 1.0, 0.5, -0.5, 0.25, 0.75];
    rope_apply(&mut r, 8, 3, 10000.0);
    for v in r {
        assert!(v.is_finite());
    }
    assert!(silu(0.0).abs() < 1e-6);
    let big_rt = model::kernels::sqrt_f32(1e38);
    assert!((big_rt - 1e19).abs() / 1e19 < 1e-5, "sqrt(1e38)={}", big_rt);
    let mut gqa_out = [0.0f32; 8];
    let mut gqa_sc = [0.0f32; 4];
    gqa_decode_step(&mut gqa_out, &mut gqa_sc, &[0.0; 8], &[], &[], usize::MAX, 1, 1, 8, 1.0);
}

#[test]
fn attention_retrieval_and_routing() {
    let mut q = [0.0f32; 32];
    let mut i = 0;
    while i < 32 {
        q[i] = ((i as f32) * 0.21).sin();
        i += 1;
    }
    let mut kc = [0.0f32; 256];
    let mut vc = [0.0f32; 256];
    let mut i = 0;
    while i < 256 {
        kc[i] = ((i as f32) * 0.13).cos();
        vc[i] = ((i as f32) * 0.07).sin();
        i += 1;
    }
    let mut scores = [0.0f32; 16];
    let mut out = [0.0f32; 32];
    gqa_decode_step(&mut out, &mut scores, &q, &kc, &vc, 3, 4, 2, 8, 0.35);
    for v in out {
        assert!(v.is_finite());
    }

    let d = 8usize;
    let mut state = [0.0f32; 64];
    let mut k = [0.0f32; 8];
    k[0] = 1.0;
    let mut v = [0.0f32; 8];
    let mut j = 0;
    while j < 8 {
        v[j] = (j as f32) * 0.5 - 1.0;
        j += 1;
    }
    let mut outd = [0.0f32; 8];
    gated_deltanet_step(&mut state, &k, &k, &v, 1.0, 1.0, &mut outd, d);
    for j in 0..8 {
        assert!((outd[j] - v[j]).abs() < 1e-4, "retrieval {}: {} vs {}", j, outd[j], v[j]);
    }

    let logits = [0.1f32, 2.0, -1.0, 2.0, 0.5, -3.0];
    let mut idx = [0usize; 3];
    let mut wt = [0.0f32; 3];
    moe_top_k_router(&logits, &mut idx, &mut wt);
    let sum: f32 = wt.iter().sum();
    assert!((sum - 1.0).abs() < 1e-4);
    assert_eq!(idx[0], 1);
    assert_eq!(idx[1], 3);
    let mut idx2 = [0usize; 3];
    let mut wt2 = [0.0f32; 3];
    moe_top_k_router(&logits, &mut idx2, &mut wt2);
    assert_eq!(idx, idx2);
    let small = [1.0f32, 2.0];
    let mut ov_idx = [99usize; 4];
    let mut ov_wt = [1.0f32; 4];
    moe_top_k_router(&small, &mut ov_idx, &mut ov_wt);
    assert_eq!((ov_idx[0], ov_idx[1]), (1, 0));
    assert_eq!((ov_wt[2], ov_wt[3]), (0.0, 0.0));
    assert!((ov_wt[0] + ov_wt[1] - 1.0).abs() < 1e-4);
}

#[test]
fn adversarial_inputs_stay_finite() {
    let values = [
        f32::MAX,
        1e10,
        -1e10,
        1e-40,
        0.0,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ];
    for &bad in values.iter() {
        let mut x = [bad; 8];
        x[1] = 1.0;
        let w = [1.0f32; 8];
        let mut o = [0.0f32; 8];
        rmsnorm(&mut o, &x, &w, 1e-5);
        for v in o {
            assert!(v.is_finite());
        }
        let mut l = [bad, 0.0, 1.0, -1.0];
        softmax_inplace(&mut l);
        for v in l {
            assert!(v.is_finite());
        }
        let mut r = [bad, 1.0, -1.0, 0.5, 2.0, -2.0, 0.0, 0.1];
        rope_apply(&mut r, 8, 5, 10000.0);
        for v in r {
            assert!(v.is_finite());
        }
        let mut state = [bad; 64];
        let q = [bad; 8];
        let k = [1.0f32; 8];
        let v = [bad; 8];
        let mut outd = [0.0f32; 8];
        gated_deltanet_step(&mut state, &q, &k, &v, bad, bad, &mut outd, 8);
        for value in outd {
            assert!(value.is_finite());
        }
        let xq = [bad; 32];
        let mut b8 = [BlockQ8_0 { d: 0, qs: [0i8; 32] }; 1];
        quantize_q8_0(&xq, &mut b8);
        let mut dq8 = [0.0f32; 32];
        dequantize_q8_0(&b8, &mut dq8);
        for value in dq8 {
            assert!(value.is_finite());
        }
        let mut b4 = [BlockQ4_0 { d: 0, qs: [0u8; 16] }; 1];
        quantize_q4_0(&xq, &mut b4);
        let mut dq4 = [0.0f32; 32];
        dequantize_q4_0(&b4, &mut dq4);
        for value in dq4 {
            assert!(value.is_finite());
        }
        assert!(sanitize_f32(bad).is_finite());
    }
}

#[test]
fn format_roundtrip_and_fail_closed() {
    let header = ModelHeader { schema_fp: 0x0123_4567_89ab_cdef, tensor_count: 3, flags: 0 };
    let mut buf = [0u8; HEADER_BYTES];
    header.encode_into(&mut buf).unwrap();
    assert_eq!(ModelHeader::decode_and_verify(&buf, header.schema_fp).unwrap(), header);
    assert_eq!(
        ModelHeader::decode_and_verify(&buf[..10], header.schema_fp).unwrap_err(),
        ModelFormatError::Truncated
    );
    let mut bad_magic = buf;
    bad_magic[0] = b'X';
    assert_eq!(
        ModelHeader::decode_and_verify(&bad_magic, header.schema_fp).unwrap_err(),
        ModelFormatError::BadMagic
    );
    let mut bad_crc = buf;
    bad_crc[20] ^= 0xff;
    assert_eq!(
        ModelHeader::decode_and_verify(&bad_crc, header.schema_fp).unwrap_err(),
        ModelFormatError::CrcMismatch
    );
    let mut bad_version = buf;
    bad_version[4] = 9;
    assert_eq!(
        ModelHeader::decode_and_verify(&bad_version, header.schema_fp).unwrap_err(),
        ModelFormatError::UnsupportedVersion
    );
    assert_eq!(
        ModelHeader::decode_and_verify(&buf, 0).unwrap_err(),
        ModelFormatError::SchemaFingerprintMismatch
    );
    let mut small = [0u8; 4];
    assert_eq!(header.encode_into(&mut small).unwrap_err(), ModelFormatError::OutOfBounds);
}

#[test]
fn engram_aligned_lookup_and_refusals() {
    use model::engram::{engram_lookup_into, DirectIoEngramFile, EngramBlockReader, EngramError};
    use std::io::Write;
    let align = 64usize;
    let dim = 16usize;
    let record = dim * 4;
    let entries = 4u64;
    let mut path = std::env::temp_dir();
    path.push(format!("r2r_slm_engram_{}.bin", std::process::id()));
    let mut payload = [0.0f32; 16];
    let mut j = 0;
    while j < dim {
        payload[j] = j as f32 * 0.25 - 2.0;
        j += 1;
    }
    {
        let mut f = std::fs::File::create(&path).unwrap();
        let mut rec = Vec::with_capacity(record);
        for value in payload.iter() {
            rec.extend_from_slice(&value.to_bits().to_le_bytes());
        }
        let mut e = 0;
        while e < entries {
            f.write_all(&rec).unwrap();
            e += 1;
        }
        f.flush().unwrap();
    }
    let reader = DirectIoEngramFile::open(&path, align).unwrap();
    let tokens = [1u32, 7u32];
    let mut scratch = [0u8; 64];
    let mut out = [0.0f32; 16];
    engram_lookup_into(&reader, &tokens, entries, record, &mut scratch, &mut out).unwrap();
    for j in 0..dim {
        assert!((out[j] - payload[j]).abs() < 1e-5, "engram {}: {} vs {}", j, out[j], payload[j]);
    }
    assert_eq!(reader.read_aligned_block(1, &mut scratch).unwrap_err(), EngramError::UnalignedOffset);
    let mut small_scratch = [0u8; 32];
    assert_eq!(
        engram_lookup_into(&reader, &tokens, entries, record, &mut small_scratch, &mut out).unwrap_err(),
        EngramError::ScratchTooSmall
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn grammar_mask_allows_and_fails_closed() {
    let mut bits = [0u64; 1];
    {
        let mut mask = LogitMask::new(&mut bits);
        mask.allow(0);
        mask.allow(2);
    }
    let mut logits = [1.5f32, 2.5, 3.5];
    {
        let mask = LogitMask::new(&mut bits);
        mask.apply_to_logits(&mut logits).unwrap();
    }
    assert_eq!(logits[0], 1.5);
    assert_eq!(logits[1], f32::NEG_INFINITY);
    assert_eq!(logits[2], 3.5);
    let mut empty = [0u64; 1];
    let em = LogitMask::new(&mut empty);
    assert_eq!(em.apply_to_logits(&mut logits).unwrap_err(), MaskError::EmptyMask);
    let mut oor = [0u64; 2];
    {
        let mut om = LogitMask::new(&mut oor);
        om.allow(100);
        assert_eq!(om.apply_to_logits(&mut logits).unwrap_err(), MaskError::EmptyMask);
    }
}

#[test]
fn forward_layers_finite() {
    let mut buf = vec![0.0f32; model::ARENA_WORDS];
    let mut state = model::ModelState::new(&mut buf).unwrap();
    assert!(state.arena.x.len() >= model::DIM && state.arena.logits.len() >= model::VOCAB);
    let dim = model::DIM;
    let sd = model::DELTANET_STATE_DIM;
    let hidden = model::FFN_HIDDEN;
    let klen = model::KV_HEADS * model::HEAD_DIM;
    let embed: Vec<f32> = (0..dim).map(|i| i as f32 * 0.01 - 0.2).collect();
    let norm = vec![1.0f32; dim];
    let gate = vec![0.5f32; hidden];
    let up = vec![-0.5f32; hidden];
    let down = vec![1.0f32; dim];
    let q = vec![0.25f32; model::HEADS * model::HEAD_DIM];
    let kv = vec![0.1f32; 2 * klen];
    let router = vec![0.5f32; model::MOE_EXPERTS];
    let weights = model::Weights {
        norm: &norm,
        gate: &gate,
        up: &up,
        down: &down,
        q: &q,
        kv: &kv,
        router: &router,
        engram: Some(&embed),
    };
    let mut k_cache = vec![0.0f32; model::MAX_SEQ * klen];
    let mut v_cache = vec![0.0f32; model::MAX_SEQ * klen];
    let mut scores = vec![0.0f32; model::MAX_SEQ];
    let mut moe_idx = vec![0usize; model::MOE_ACTIVE];
    let mut moe_w = vec![0.0f32; model::MOE_ACTIVE];
    let mut dn_state = vec![0.0f32; sd * sd];
    let mut out = vec![0.0f32; dim];
    for layer in 0..model::LAYERS {
        let result = model::forward_layer_step(
            &mut state,
            layer,
            &embed,
            &mut dn_state,
            &mut k_cache,
            &mut v_cache,
            &mut scores,
            &mut moe_idx,
            &mut moe_w,
            &weights,
            &mut out,
        );
        assert!(result.is_ok(), "layer {} failed", layer);
        for value in out.iter() {
            assert!(value.is_finite());
        }
        assert!(state.pos > 0);
    }
    let overflow = model::forward_layer_step(
        &mut state,
        model::LAYERS,
        &embed,
        &mut dn_state,
        &mut k_cache,
        &mut v_cache,
        &mut scores,
        &mut moe_idx,
        &mut moe_w,
        &weights,
        &mut out,
    );
    assert!(overflow.is_err());
}
"#;

const HARNESS_S2: &str = r#"
use model::engine::{LayerWeights, Model, ModelWeights};
use model::sampler::{SampleError, Sampler, SamplerConfig};

fn s2_flat() -> Vec<f32> {
    let n = ModelWeights::flat_f32_len();
    let mut flat = Vec::with_capacity(n);
    for i in 0..n {
        flat.push(0.25 + 0.01 * ((i * 37 % 13) as f32));
    }
    flat
}

#[test]
fn s2_engine_forward_golden_is_finite_deterministic_and_distinct_per_sequence() {
    let flat = s2_flat();
    let mut layer_buf = vec![LayerWeights::empty(); model::LAYERS];
    let weights = ModelWeights::from_flat_f32(&flat, &mut layer_buf).unwrap();
    weights.validate().unwrap();

    let mut arena = vec![0.0f32; model::ARENA_WORDS];
    let mut k = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut v = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut dn = vec![0.0f32; model::DELTANET_STATE_WORDS];
    let mut a = Model::new(&mut arena, &mut k, &mut v, &mut dn).unwrap();
    let a1 = a.forward_token(1, &weights, None).unwrap().to_vec();
    let a2 = a.forward_token(2, &weights, None).unwrap().to_vec();

    let mut arena2 = vec![0.0f32; model::ARENA_WORDS];
    let mut k2 = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut v2 = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut dn2 = vec![0.0f32; model::DELTANET_STATE_WORDS];
    let mut b = Model::new(&mut arena2, &mut k2, &mut v2, &mut dn2).unwrap();
    let b1 = b.forward_token(1, &weights, None).unwrap().to_vec();
    let b2 = b.forward_token(2, &weights, None).unwrap().to_vec();

    assert!(a1.iter().all(|x| x.is_finite()), "logits must stay finite");
    assert!(a1.iter().any(|x| x.abs() > 1e-6), "logits must be non-zero");
    assert_eq!(a1, b1, "identical runs must be bit-exact");
    assert_eq!(a2, b2);
    assert!(a1 != a2, "different token sequences must yield distinct logits");
}

#[test]
fn s2_prefix_pinning_matches_fresh_replay() {
    let flat = s2_flat();
    let mut layer_buf = vec![LayerWeights::empty(); model::LAYERS];
    let weights = ModelWeights::from_flat_f32(&flat, &mut layer_buf).unwrap();
    let mut snap = vec![0.0f32; model::DELTANET_STATE_WORDS];

    let mut arena = vec![0.0f32; model::ARENA_WORDS];
    let mut k = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut v = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut dn = vec![0.0f32; model::DELTANET_STATE_WORDS];
    let mut pinned = Model::new(&mut arena, &mut k, &mut v, &mut dn).unwrap();
    pinned.prefill_and_pin(&[1, 2], &weights, &mut snap).unwrap();
    let turn_a = pinned.forward_token(3, &weights, None).unwrap().to_vec();
    assert!(turn_a.iter().all(|x| x.is_finite()));
    pinned.reset_to_prefix(&snap).unwrap();
    let turn_b = pinned.forward_token(4, &weights, None).unwrap().to_vec();

    let mut arena2 = vec![0.0f32; model::ARENA_WORDS];
    let mut k2 = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut v2 = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut dn2 = vec![0.0f32; model::DELTANET_STATE_WORDS];
    let mut fresh = Model::new(&mut arena2, &mut k2, &mut v2, &mut dn2).unwrap();
    fresh.forward_token(1, &weights, None).unwrap();
    fresh.forward_token(2, &weights, None).unwrap();
    let replay = fresh.forward_token(4, &weights, None).unwrap().to_vec();

    assert_eq!(turn_b.len(), replay.len());
    for i in 0..turn_b.len() {
        assert!(
            (turn_b[i] - replay[i]).abs() < 1e-5,
            "pinned turn B differs at {i}: {} vs {}",
            turn_b[i],
            replay[i]
        );
    }
}

#[test]
fn s2_sampler_is_deterministic_and_fails_closed() {
    assert_eq!(Sampler::sample_greedy(&[1.0, 1.0, 1.0], None).unwrap(), 0);
    let mut no_bits = [0u64; 1];
    let empty = model::grammar::LogitMask::new(&mut no_bits);
    assert_eq!(
        Sampler::sample_greedy(&[1.0], Some(&empty)).unwrap_err(),
        SampleError::EmptyMask
    );
    let nan_logits = [f32::NAN, f32::INFINITY];
    assert_eq!(
        Sampler::sample_greedy(&nan_logits, None).unwrap_err(),
        SampleError::NoFiniteLogits
    );

    let logits = [0.2f32, 0.4, 0.6, 0.8, 1.0, 1.2, 1.4, 1.6];
    let cfg = SamplerConfig { temperature: 1.0, top_k: 0, top_p: 1.0, seed: 7 };
    let mut probs = vec![0.0f32; logits.len()];
    let mut indices = vec![0usize; logits.len()];
    let mut first = Sampler::new(cfg);
    let mut second = Sampler::new(cfg);
    let mut third = Sampler::new(SamplerConfig { seed: 8, ..cfg });
    let mut seq_a = Vec::new();
    let mut seq_b = Vec::new();
    let mut seq_c = Vec::new();
    for _ in 0..32 {
        seq_a.push(first.sample(&logits, None, &mut probs, &mut indices).unwrap());
        seq_b.push(second.sample(&logits, None, &mut probs, &mut indices).unwrap());
        seq_c.push(third.sample(&logits, None, &mut probs, &mut indices).unwrap());
    }
    assert_eq!(seq_a, seq_b, "same seed must replay exactly");
    assert!(seq_a != seq_c, "different seeds must diverge");

    let bad_cfg = SamplerConfig { temperature: -1.0, ..cfg };
    let mut bad = Sampler::new(bad_cfg);
    assert_eq!(
        bad.sample(&logits, None, &mut probs, &mut indices).unwrap_err(),
        SampleError::InvalidConfig
    );
    let mut small = Sampler::new(cfg);
    let mut small_probs = [0.0f32; 2];
    let mut small_indices = [0usize; 2];
    assert_eq!(
        small
            .sample(&logits, None, &mut small_probs, &mut small_indices)
            .unwrap_err(),
        SampleError::BufferTooSmall
    );
}
"#;

const HARNESS_S2B: &str = r#"
use model::format::{
    encode_f32_model, expected_f32_model_bytes, verify_and_decode_f32_model,
};
use model::grammar::{GbnfGrammar, GbnfMaskBridge};

#[test]
fn s2_bpe_rank_priority_roundtrip_and_errors() {
    let pieces: [&[u8]; 6] = [b"a", b"b", b"c", b"ab", b"bc", b"abc"];
    let merges = [
        model::bpe::BpeMerge { left: 0, right: 1, merged: 3, rank: 1 },
        model::bpe::BpeMerge { left: 1, right: 2, merged: 4, rank: 0 },
        model::bpe::BpeMerge { left: 3, right: 2, merged: 5, rank: 5 },
    ];
    let vocab = model::bpe::Vocab::new(&pieces, &merges, None, None, None);
    let mut out = [0u32; 8];
    let mut scratch = [0u32; 8];
    let n = vocab.encode(b"abc", &mut out, &mut scratch).unwrap();
    assert_eq!(n, 2);
    assert_eq!(out[0], 0);
    assert_eq!(out[1], 4, "rank-0 bc merge must beat rank-1 ab merge");
    let mut bytes = [0u8; 8];
    let decoded = vocab.decode(&out[..n], &mut bytes).unwrap();
    assert_eq!(&bytes[..decoded], b"abc");

    let mut unknown_out = [0u32; 4];
    let mut unknown_scratch = [0u32; 4];
    assert_eq!(
        vocab
            .encode(&[0xff], &mut unknown_out, &mut unknown_scratch)
            .unwrap_err(),
        model::bpe::TokenizerError::UnknownByte
    );
    let mut empty_out: [u32; 0] = [];
    let mut one_scratch = [0u32; 1];
    assert_eq!(
        vocab.encode(b"a", &mut empty_out, &mut one_scratch).unwrap_err(),
        model::bpe::TokenizerError::OutputTooSmall
    );
}

#[test]
fn s2_grammar_bridge_blocks_illegal_tokens() {
    let total = ModelWeights::flat_f32_len();
    let dim = model::DIM;
    let mut flat = vec![0.0f32; total];
    let scales = [
        (0usize, 2.0f32),
        (1, 1.0),
        (2, 1.5),
        (3, 1.5),
        (4, 1.2),
        (5, 1.8),
        (6, 1.0),
        (10, 4.0),
        (7, 100.0),
        (8, 100.0),
        (9, 100.0),
    ];
    for (row, scale) in scales {
        flat[row * dim] = scale;
    }
    for w in flat[total - dim..].iter_mut() {
        *w = 1.0;
    }
    let mut layer_buf = vec![LayerWeights::empty(); model::LAYERS];
    let weights = ModelWeights::from_flat_f32(&flat, &mut layer_buf).unwrap();

    let pieces: [&[u8]; 11] = [
        b"slm", b" ", b"\"a\"", b"do", b"\n", b"end", b"b", b"eval", b"class", b"bad", b"",
    ];
    let vocab = model::bpe::Vocab::new(&pieces, &[], None, Some(10), None);
    assert!(model::DEFAULT_GBNF_GRAMMAR.contains("unit-body"), "must use real r2r-core GBNF");
    assert!(model::DEFAULT_GBNF_GRAMMAR.contains("decl-item"), "must use real r2r-core GBNF");
    let grammar = GbnfGrammar::parse(model::DEFAULT_GBNF_GRAMMAR).unwrap();
    assert!(grammar.rule_count() >= 40, "expected full core GBNF, got {} rules", grammar.rule_count());
    let mut bridge = GbnfMaskBridge::new(&grammar).unwrap();

    let mut arena = vec![0.0f32; model::ARENA_WORDS];
    let mut k = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut v = vec![0.0f32; model::KV_CACHE_WORDS];
    let mut dn = vec![0.0f32; model::DELTANET_STATE_WORDS];
    let mut m = Model::new(&mut arena, &mut k, &mut v, &mut dn).unwrap();
    let mut mask_bits = vec![0u64; model::LOGIT_MASK_WORDS];
    let mut probs = vec![0.0f32; model::VOCAB];
    let mut indices = vec![0usize; model::VOCAB];
    let mut buffers = model::engine::DecodeBuffers::new(&mut mask_bits, &mut probs, &mut indices);
    let mut sampler = Sampler::new(SamplerConfig::default());
    let mut out = vec![0u32; 12];
    let generated = m
        .generate_constrained(
            &[6],
            &weights,
            &mut sampler,
            &vocab,
            Some(&mut bridge),
            &mut buffers,
            &mut out,
        )
        .unwrap();
    assert!(bridge.is_accepting(), "final grammar state must accept EOS; tokens={:?}", &out[..generated]);
    for &token in &out[..generated] {
        assert!(token != 7 && token != 8 && token != 9, "illegal token {token} emitted");
    }
    let mut bytes = vec![0u8; 64];
    let decoded = vocab.decode(&out[..generated], &mut bytes).unwrap();
    let text = String::from_utf8_lossy(&bytes[..decoded]);
    assert_eq!(text.trim_end(), "slm \"a\" do\nend");

    let bad_pieces: [&[u8]; 2] = [b"eval", b"class"];
    let bad_vocab = model::bpe::Vocab::new(&bad_pieces, &[], None, None, None);
    let fresh = GbnfMaskBridge::new(&grammar).unwrap();
    let mut bad_bits = [0u64; 1];
    let mut bad_mask = LogitMask::new(&mut bad_bits);
    assert_eq!(
        fresh.fill_mask(&bad_vocab, &mut bad_mask).unwrap_err(),
        MaskError::EmptyMask
    );
}

#[test]
fn s2_model_payload_codec_fails_closed() {
    let weights = [0.5f32, -1.25, 2.0, 0.0, 3.5, -0.5, 1.0, 4.0];
    let header = ModelHeader { schema_fp: 0x0123_4567_89ab_cdef, tensor_count: 1, flags: 0 };
    let total = expected_f32_model_bytes(weights.len()).unwrap();
    let mut buf = vec![0u8; total];
    assert_eq!(encode_f32_model(&header, &weights, &mut buf).unwrap(), total);
    let mut back = vec![0.0f32; weights.len()];
    let (decoded_header, count) =
        verify_and_decode_f32_model(&buf, header.schema_fp, &mut back).unwrap();
    assert_eq!(decoded_header, header);
    assert_eq!(count, weights.len());
    assert_eq!(back, weights);

    let mut corrupt = buf.clone();
    corrupt[36] ^= 0x01;
    assert_eq!(
        verify_and_decode_f32_model(&corrupt, header.schema_fp, &mut back).unwrap_err(),
        ModelFormatError::CrcMismatch
    );
    assert_eq!(
        verify_and_decode_f32_model(&buf, header.schema_fp ^ 1, &mut back).unwrap_err(),
        ModelFormatError::SchemaFingerprintMismatch
    );
    let truncated = &buf[..buf.len() - 2];
    assert_eq!(
        verify_and_decode_f32_model(truncated, header.schema_fp, &mut back).unwrap_err(),
        ModelFormatError::Truncated
    );
}

#[test]
fn s2_infer_direct_generates_constrained_slm_unit() {
    let total = ModelWeights::flat_f32_len();
    let dim = model::DIM;
    let mut flat = vec![0.0f32; total];
    let scales = [
        (0usize, 2.0f32),
        (1, 1.0),
        (2, 1.3),
        (3, 1.5),
        (4, 1.05),
        (5, 1.5),
        (7, 1.0),
        (8, 1.0),
        (31, 4.0),
    ];
    for (row, scale) in scales {
        flat[row * dim] = scale;
    }
    for w in flat[total - dim..].iter_mut() {
        *w = 1.0;
    }
    let header = ModelHeader { schema_fp: model::SCHEMA_FP, tensor_count: 1, flags: 0 };
    let mut buf = vec![0u8; expected_f32_model_bytes(total).unwrap()];
    encode_f32_model(&header, &flat, &mut buf).unwrap();
    let dir = std::env::temp_dir().join(format!("r2r_slm_demo_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let model_path = dir.join("tiny.r2rmodel");
    std::fs::write(&model_path, &buf).unwrap();
    let engram_path = dir.join("engram.bin");
    let record = model::ENGRAM_DIM * 4;
    let mut record_bytes = Vec::with_capacity(record);
    for i in 0..model::ENGRAM_DIM {
        let value = 0.5f32 + (i % 5) as f32 * 0.1;
        record_bytes.extend_from_slice(&value.to_le_bytes());
    }
    let mut engram = Vec::with_capacity(record * model::ENGRAM_ENTRIES as usize);
    for _ in 0..model::ENGRAM_ENTRIES {
        engram.extend_from_slice(&record_bytes);
    }
    std::fs::write(&engram_path, &engram).unwrap();
    let out = model::infer_direct(
        model_path.to_string_lossy().into_owned(),
        engram_path.to_string_lossy().into_owned(),
        "hi".to_string(),
        16,
    )
    .unwrap();
    assert!(out.starts_with("slm "), "output was {out:?}");
    assert!(out.contains("do"));
    assert!(out.contains("end"));
    assert!(!out.contains("eval") && !out.contains("class"));

    let mut corrupt = buf.clone();
    corrupt[36] ^= 0x01;
    let bad_path = dir.join("bad.r2rmodel");
    std::fs::write(&bad_path, &corrupt).unwrap();
    assert!(model::infer_direct(
        bad_path.to_string_lossy().into_owned(),
        String::new(),
        "hi".to_string(),
        8,
    )
    .is_err());
    assert!(model::infer_direct(
        model_path.to_string_lossy().into_owned(),
        String::new(),
        String::new(),
        8,
    )
    .is_err());
    assert!(model::infer_direct(
        model_path.to_string_lossy().into_owned(),
        String::new(),
        "hi".to_string(),
        0,
    )
    .is_err());
    let mut bad_layers = vec![LayerWeights::empty(); model::LAYERS];
    assert!(ModelWeights::from_flat_f32(&flat[..total - 1], &mut bad_layers).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
"#;

fn run_rustc(args: &[String]) {
    let output = Command::new("rustc").args(args).output().expect("spawn rustc");
    assert!(
        output.status.success(),
        "rustc failed: {}\n{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn emit_crate(dir: &Path, src: &str) {
    let ir = r2r_slm::compile("tiny.slm", src).expect("compile tiny spec");
    let files = r2r_slm::emit_files(&ir);
    for (rel, text) in files {
        let full = dir.join(&rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create emitted dir");
        }
        std::fs::write(&full, text).expect("write emitted file");
    }
}

fn s(v: &str) -> String {
    v.to_string()
}

#[test]
fn generated_crate_compiles_no_std_and_passes_runtime_harness() {
    let base = std::env::temp_dir().join(format!("r2r_slm_{}", std::process::id()));
    let q8_dir = base.join("q8");
    let q4_dir = base.join("q4");
    std::fs::create_dir_all(&q8_dir).expect("q8 dir");
    std::fs::create_dir_all(&q4_dir).expect("q4 dir");
    emit_crate(&q8_dir, TINY);
    let q4_src = TINY
        .replace(":q8_0_f16", ":q4_0_f16")
        .replace("\"tiny\"", "\"tiny4\"");
    emit_crate(&q4_dir, &q4_src);

    for dir in [&q8_dir, &q4_dir] {
        let lib = dir.join("src/lib.rs");
        let out = dir.join("libmodel_nostd.rlib");
        run_rustc(&[
            s("--edition"),
            s("2021"),
            s("--crate-type"),
            s("lib"),
            s("--crate-name"),
            s("model"),
            s("-D"),
            s("warnings"),
            lib.to_string_lossy().to_string(),
            s("-o"),
            out.to_string_lossy().to_string(),
        ]);
    }

    let lib = q8_dir.join("src/lib.rs");
    let std_rlib = q8_dir.join("libmodel_std.rlib");
    run_rustc(&[
        s("--edition"),
        s("2021"),
        s("--crate-type"),
        s("lib"),
        s("--crate-name"),
        s("model"),
        s("-D"),
        s("warnings"),
        s("--cfg"),
        s("feature=\"std\""),
        lib.to_string_lossy().to_string(),
        s("-o"),
        std_rlib.to_string_lossy().to_string(),
    ]);

    let harness = q8_dir.join("harness.rs");
    let harness_src = format!("{HARNESS}\n{HARNESS_S2}\n{HARNESS_S2B}");
    std::fs::write(&harness, harness_src).expect("write harness");
    let bin = q8_dir.join("harness_bin");
    run_rustc(&[
        s("--edition"),
        s("2021"),
        s("--test"),
        s("-D"),
        s("warnings"),
        s("--crate-name"),
        s("harness_bin"),
        s("--extern"),
        format!("model={}", std_rlib.to_string_lossy()),
        harness.to_string_lossy().to_string(),
        s("-o"),
        bin.to_string_lossy().to_string(),
    ]);

    let output = Command::new(&bin).output().expect("run harness");
    assert!(
        output.status.success(),
        "harness failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("test result: ok"));
    let _ = std::fs::remove_dir_all(&base);
}
