use r2r_slm::packer::{
    build_weight_manifest, crc32, pack_engram_shard, pack_safetensors_to_r2rmodel,
    parse_schema_fp_hex, parse_weight_manifest_json, PackError, PackQuantMode, WeightManifest,
};
use r2r_slm::safetensors::{encode_safetensors, SafeDtype, SafeTensorsError, SafeTensorsFile};

const DENSE: &str = r#"slm "packer_dense", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :f32, tie_embeddings: true
  attention heads: 2, kv_heads: 1, head_dim: 16, qk_norm: false, rope_theta: 10000.0
  ffn :swiglu, hidden: 64
  decoding grammar: :gbnf, vocab_mask: true
end
"#;

const ALIAS: &str = r#"slm "packer_alias", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 32, layers: 2, vocab: 64, max_seq: 16, quant: :f32, tie_embeddings: true
  attention heads: 2, kv_heads: 1, head_dim: 16, qk_norm: true, rope_theta: 10000.0
  ffn :swiglu, hidden: 64
  decoding grammar: :gbnf, vocab_mask: true
end
"#;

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

const ENGRAM: &str = r#"slm "packer_engram", version: "0.1.0" do
  target chip: :cpu_scalar
  arch dim: 32, layers: 1, vocab: 64, max_seq: 16, quant: :f32, tie_embeddings: true
  attention heads: 2, kv_heads: 1, head_dim: 16, qk_norm: false, rope_theta: 10000.0
  ffn :swiglu, hidden: 64
  engram_table :facts do
    backing :direct_io, alignment: 4096, ram_budget: 0
    ngram_hashes 4
    entries 4
    dim 1024
    prefetch_ahead 2
    pin_schema_fp true
  end
  decoding grammar: :gbnf, vocab_mask: true
end
"#;

fn manifest_of(source: &str, path: &str) -> WeightManifest {
    let ir = r2r_slm::compile(path, source).expect("spec should compile");
    build_weight_manifest(&ir).expect("manifest should build")
}

fn f32_bytes(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 4);
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn deterministic_values(elements: u64, salt: u64) -> Vec<f32> {
    (0..elements)
        .map(|i| {
            let raw = i
                .wrapping_mul(7)
                .wrapping_add(salt.wrapping_mul(13))
                % 29;
            raw as f32 * 0.02 - 0.28
        })
        .collect()
}

fn entries_for(manifest: &WeightManifest, salt: u64) -> Vec<(String, SafeDtype, Vec<usize>, Vec<u8>)> {
    manifest
        .tensors
        .iter()
        .map(|tensor| {
            let values = deterministic_values(tensor.elements, salt + tensor.offset);
            (
                tensor.name.clone(),
                SafeDtype::F32,
                tensor.shape.clone(),
                f32_bytes(&values),
            )
        })
        .collect()
}

fn encode_entries(entries: &[(String, SafeDtype, Vec<usize>, Vec<u8>)]) -> Vec<u8> {
    let refs: Vec<(&str, SafeDtype, &[usize], &[u8])> = entries
        .iter()
        .map(|(name, dtype, shape, raw)| (name.as_str(), *dtype, shape.as_slice(), raw.as_slice()))
        .collect();
    encode_safetensors(&refs).expect("encode safetensors")
}

fn hf_name(canonical: &str) -> Option<String> {
    match canonical {
        "token_embeddings" => Some("model.embed_tokens.weight".to_string()),
        "final_norm" => Some("model.norm.weight".to_string()),
        "lm_head" => Some("lm_head.weight".to_string()),
        _ => {
            let rest = canonical.strip_prefix("layers.")?;
            let (index, suffix) = rest.split_once('.')?;
            let mapped = match suffix {
                "attn_norm" => "input_layernorm.weight",
                "ffn_norm" => "post_attention_layernorm.weight",
                "wq" => "self_attn.q_proj.weight",
                "wk" => "self_attn.k_proj.weight",
                "wv" => "self_attn.v_proj.weight",
                "wo" => "self_attn.o_proj.weight",
                "q_norm" => "self_attn.q_norm.weight",
                "k_norm" => "self_attn.k_norm.weight",
                "router" => "mlp.gate.weight",
                "w_gate" => "mlp.gate_proj.weight",
                "w_up" => "mlp.up_proj.weight",
                "w_down" => "mlp.down_proj.weight",
                _ => return None,
            };
            Some(format!("model.layers.{index}.{mapped}"))
        }
    }
}

#[test]
fn safetensors_roundtrip_all_dtypes() {
    let dense = [1.0f32, -2.0, 0.5, 0.0];
    let half = [0x3c00u16, 0xc000, 0x3800];
    let bf = [0x3f80u16, 0xc000, 0x3f00];
    let entries = vec![
        ("a".to_string(), SafeDtype::F32, vec![2, 2], f32_bytes(&dense)),
        (
            "b".to_string(),
            SafeDtype::F16,
            vec![3],
            half.iter().flat_map(|h| h.to_le_bytes()).collect(),
        ),
        (
            "c".to_string(),
            SafeDtype::BF16,
            vec![3],
            bf.iter().flat_map(|h| h.to_le_bytes()).collect(),
        ),
    ];
    let bytes = encode_entries(&entries);
    let file = SafeTensorsFile::parse(&bytes).expect("parse");
    assert_eq!(file.tensors().len(), 3);
    assert_eq!(file.decode_f32("a").unwrap(), dense.to_vec());
    assert_eq!(file.decode_f32("b").unwrap(), vec![1.0, -2.0, 0.5]);
    assert_eq!(file.decode_f32("c").unwrap(), vec![1.0, -2.0, 0.5]);
    assert!(r2r_slm::safetensors::f16_to_f32(0x0001).is_finite());
}

#[test]
fn safetensors_fails_closed() {
    assert!(matches!(
        SafeTensorsFile::parse(&[0u8; 3]),
        Err(SafeTensorsError::TooShort)
    ));

    let unknown = br#"{"x":{"dtype":"F64","shape":[1],"data_offsets":[0,8]}}"#;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(unknown.len() as u64).to_le_bytes());
    bytes.extend_from_slice(unknown);
    bytes.extend_from_slice(&[0u8; 8]);
    assert!(matches!(
        SafeTensorsFile::parse(&bytes),
        Err(SafeTensorsError::UnknownDtype { .. })
    ));

    let oob = br#"{"x":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}"#;
    let mut short = Vec::new();
    short.extend_from_slice(&(oob.len() as u64).to_le_bytes());
    short.extend_from_slice(oob);
    short.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        SafeTensorsFile::parse(&short),
        Err(SafeTensorsError::OffsetOutOfBounds { .. })
    ));

    let mismatch = br#"{"x":{"dtype":"F32","shape":[2],"data_offsets":[0,4]}}"#;
    let mut bad_size = Vec::new();
    bad_size.extend_from_slice(&(mismatch.len() as u64).to_le_bytes());
    bad_size.extend_from_slice(mismatch);
    bad_size.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        SafeTensorsFile::parse(&bad_size),
        Err(SafeTensorsError::SizeMismatch { .. })
    ));

    let nan = vec![("n".to_string(), SafeDtype::F32, vec![1], f32_bytes(&[f32::NAN]))];
    let nan_bytes = encode_entries(&nan);
    let nan_file = SafeTensorsFile::parse(&nan_bytes).unwrap();
    assert!(matches!(
        nan_file.decode_f32("n"),
        Err(SafeTensorsError::NonFiniteValue { .. })
    ));

    let mut truncated = Vec::new();
    truncated.extend_from_slice(&(100u64).to_le_bytes());
    truncated.extend_from_slice(br#"{}"#);
    assert!(matches!(
        SafeTensorsFile::parse(&truncated),
        Err(SafeTensorsError::HeaderOutOfBounds)
    ));
}

#[test]
fn manifest_matches_canonical_flat_order() {
    let manifest = manifest_of(DENSE, "dense.rbst");
    assert_eq!(manifest.tensors[0].name, "token_embeddings");
    assert_eq!(manifest.tensors[0].shape, vec![64, 32]);
    assert_eq!(manifest.tensors[0].offset, 0);
    let mut offset = 0u64;
    let mut total = 0u64;
    for tensor in &manifest.tensors {
        assert_eq!(tensor.offset, offset);
        assert_eq!(tensor.bytes, tensor.elements * 4);
        offset += tensor.bytes;
        total += tensor.elements;
    }
    assert_eq!(manifest.total_elements, total);
    assert_eq!(manifest.total_bytes, total * 4);
    let names: Vec<&str> = manifest.tensors.iter().map(|t| t.name.as_str()).collect();
    let expected = [
        "layers.0.attn_norm",
        "layers.0.ffn_norm",
        "layers.0.wq",
        "layers.0.wk",
        "layers.0.wv",
        "layers.0.wo",
        "layers.0.w_gate",
        "layers.0.w_up",
        "layers.0.w_down",
    ];
    for (index, name) in expected.iter().enumerate() {
        assert_eq!(names[index + 1], *name);
    }
    assert_eq!(manifest.schema_fp.len(), 16);
    assert!(parse_schema_fp_hex(&manifest.schema_fp).is_ok());
    assert!(manifest.engram.is_none());
}

#[test]
fn manifest_json_roundtrip_and_hex_parse() {
    let manifest = manifest_of(DENSE, "dense.rbst");
    let json = serde_json::to_string(&manifest).expect("serialize");
    let back = parse_weight_manifest_json(&json).expect("parse");
    assert_eq!(back, manifest);
    assert!(parse_weight_manifest_json("{}").is_err());
    assert!(parse_schema_fp_hex("not-a-fingerprint").is_err());
    assert!(parse_schema_fp_hex("0x1234").is_err());
}

#[test]
fn pack_roundtrip_f32_q8_q4() {
    let manifest = manifest_of(DENSE, "dense.rbst");
    let entries = entries_for(&manifest, 3);
    let safetensors = encode_entries(&entries);
    let fp = parse_schema_fp_hex(&manifest.schema_fp).unwrap();
    assert_eq!(manifest.total_elements % 32, 0);
    let mut expected_flat = Vec::new();
    for (_, _, _, raw) in &entries {
        for chunk in raw.chunks_exact(4) {
            expected_flat.push(f32::from_le_bytes(chunk.try_into().unwrap()));
        }
    }
    let modes = [
        (PackQuantMode::F32, 0u32, 4usize),
        (PackQuantMode::Q8_0, 1, 34),
        (PackQuantMode::Q4_0, 2, 18),
    ];
    for (mode, flags, block_bytes) in modes {
        let (bytes, receipt) =
            pack_safetensors_to_r2rmodel(&manifest, &safetensors, mode, Some(fp)).expect("pack");
        assert_eq!(&bytes[0..4], b"R2RM");
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), flags);
        assert_eq!(
            u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            crc32(&bytes[0..24])
        );
        assert_eq!(
            u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            manifest.tensors.len() as u32
        );
        assert_eq!(
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            fp
        );
        let count = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
        let expected_count = if flags == 0 {
            manifest.total_elements as usize
        } else {
            manifest.total_elements as usize / 32
        };
        assert_eq!(count, expected_count);
        let payload = &bytes[36..];
        assert_eq!(payload.len(), count * block_bytes);
        assert_eq!(
            u32::from_le_bytes(bytes[32..36].try_into().unwrap()),
            crc32(payload)
        );
        assert_eq!(receipt.element_count, manifest.total_elements);
        assert_eq!(receipt.payload_bytes, payload.len() as u64);
        assert_eq!(receipt.total_bytes, bytes.len() as u64);
        assert_eq!(receipt.header_crc32, crc32(&bytes[0..24]));
        assert_eq!(receipt.payload_crc32, crc32(payload));
        assert_eq!(receipt.tensor_count, manifest.tensors.len() as u32);
        if flags == 0 {
            let mut decoded = Vec::new();
            for chunk in payload.chunks_exact(4) {
                decoded.push(f32::from_le_bytes(chunk.try_into().unwrap()));
            }
            assert_eq!(decoded, expected_flat);
        }
    }
}

#[test]
fn pack_accepts_huggingface_aliases() {
    let manifest = manifest_of(ALIAS, "alias.rbst");
    let mut entries = Vec::new();
    for tensor in &manifest.tensors {
        let name = hf_name(&tensor.name).expect("alias mapping");
        let values = deterministic_values(tensor.elements, tensor.offset + 1);
        entries.push((name, SafeDtype::F32, tensor.shape.clone(), f32_bytes(&values)));
    }
    let safetensors = encode_entries(&entries);
    let fp = parse_schema_fp_hex(&manifest.schema_fp).unwrap();
    let (bytes, receipt) =
        pack_safetensors_to_r2rmodel(&manifest, &safetensors, PackQuantMode::F32, Some(fp))
            .expect("alias pack");
    assert_eq!(receipt.element_count, manifest.total_elements);
    assert_eq!(&bytes[0..4], b"R2RM");
}

#[test]
fn pack_fails_closed() {
    let manifest = manifest_of(DENSE, "dense.rbst");
    let entries = entries_for(&manifest, 5);
    let safetensors = encode_entries(&entries);
    let fp = parse_schema_fp_hex(&manifest.schema_fp).unwrap();
    assert!(matches!(
        pack_safetensors_to_r2rmodel(&manifest, &safetensors, PackQuantMode::F32, Some(fp ^ 1)),
        Err(PackError::SchemaFpMismatch { .. })
    ));

    let mut missing = entries.clone();
    missing.pop();
    let missing_bytes = encode_entries(&missing);
    assert!(matches!(
        pack_safetensors_to_r2rmodel(&manifest, &missing_bytes, PackQuantMode::F32, Some(fp)),
        Err(PackError::MissingTensor(_))
    ));

    let mut wrong = entries.clone();
    wrong[0].2 = vec![32, 64];
    let wrong_bytes = encode_entries(&wrong);
    assert!(matches!(
        pack_safetensors_to_r2rmodel(&manifest, &wrong_bytes, PackQuantMode::F32, Some(fp)),
        Err(PackError::ShapeMismatch { .. })
    ));

    let tiny = manifest_of(TINY, "tiny.rbst");
    assert_ne!(tiny.total_elements % 32, 0);
    let tiny_bytes = encode_entries(&entries_for(&tiny, 9));
    let tiny_fp = parse_schema_fp_hex(&tiny.schema_fp).unwrap();
    assert!(matches!(
        pack_safetensors_to_r2rmodel(&tiny, &tiny_bytes, PackQuantMode::Q8_0, Some(tiny_fp)),
        Err(PackError::InvalidBlockAlignment { .. })
    ));
}

#[test]
fn engram_shard_aligned_positive() {
    let manifest = manifest_of(ENGRAM, "engram.rbst");
    let engram = manifest.engram.as_ref().unwrap();
    assert_eq!(engram.entries, 4);
    assert_eq!(engram.dim, 1024);
    assert_eq!(engram.alignment, 4096);
    let values: Vec<f32> = (0..(engram.entries as usize * engram.dim))
        .map(|i| (i % 13) as f32 * 0.25 - 1.0)
        .collect();
    let entries = vec![(
        "engram.table".to_string(),
        SafeDtype::F32,
        vec![engram.entries as usize, engram.dim],
        f32_bytes(&values),
    )];
    let safetensors = encode_entries(&entries);
    let fp = parse_schema_fp_hex(&manifest.schema_fp).unwrap();
    let (shard, receipt) = pack_engram_shard(&manifest, &safetensors, None, Some(fp)).expect("engram");
    assert_eq!(shard.len(), 4 * 4096);
    assert_eq!(receipt.total_bytes, 16384);
    assert_eq!(receipt.record_bytes, 4096);
    assert_eq!(receipt.crc32, crc32(&shard));
    for bucket in 0..4usize {
        let offset = bucket * 4096;
        let first = f32::from_le_bytes(shard[offset..offset + 4].try_into().unwrap());
        let expected = ((bucket * engram.dim) % 13) as f32 * 0.25 - 1.0;
        assert_eq!(first, expected);
    }
}

#[test]
fn engram_unaligned_record_fails_closed() {
    let mut manifest = manifest_of(ENGRAM, "engram.rbst");
    let engram = manifest.engram.as_mut().unwrap();
    engram.entries = 1;
    engram.dim = 100;
    engram.record_bytes = 400;
    let entries = vec![(
        "engram.table".to_string(),
        SafeDtype::F32,
        vec![1, 100],
        f32_bytes(&vec![0.0f32; 100]),
    )];
    let safetensors = encode_entries(&entries);
    let fp = parse_schema_fp_hex(&manifest.schema_fp).unwrap();
    assert!(matches!(
        pack_engram_shard(&manifest, &safetensors, None, Some(fp)),
        Err(PackError::EngramAlignment { .. })
    ));
}

#[test]
fn cli_pack_end_to_end() {
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let base = target
        .join("r2r-slm-packer-tests")
        .join(format!("cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("temp dir");

    let spec = base.join("tiny.rbst");
    std::fs::write(&spec, TINY).expect("write spec");
    let ir = r2r_slm::compile("tiny.rbst", TINY).expect("compile tiny");
    let manifest = build_weight_manifest(&ir).expect("manifest");
    let weights = base.join("weights.safetensors");
    std::fs::write(&weights, encode_entries(&entries_for(&manifest, 11))).expect("weights");

    let engram = manifest.engram.as_ref().unwrap();
    let engram_values: Vec<f32> = (0..(engram.entries as usize * engram.dim))
        .map(|i| (i % 7) as f32 * 0.1)
        .collect();
    let engram_entries = vec![(
        "engram.table".to_string(),
        SafeDtype::F32,
        vec![engram.entries as usize, engram.dim],
        f32_bytes(&engram_values),
    )];
    let engram_in = base.join("engram.safetensors");
    std::fs::write(&engram_in, encode_entries(&engram_entries)).expect("engram weights");

    let model_out = base.join("tiny.r2rmodel");
    let engram_out = base.join("tiny.engram");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_r2r-slm"))
        .arg("pack")
        .arg(&spec)
        .arg("--in")
        .arg(&weights)
        .arg("--out")
        .arg(&model_out)
        .arg("--engram-in")
        .arg(&engram_in)
        .arg("--engram-out")
        .arg(&engram_out)
        .arg("--quant")
        .arg("f32")
        .arg("--format")
        .arg("json")
        .output()
        .expect("run cli");
    assert!(
        output.status.success(),
        "stdout: {}
stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(
        document["model"]["schema_fp"].as_str(),
        Some(manifest.schema_fp.as_str())
    );
    assert_eq!(document["model"]["quant"].as_str(), Some("f32"));
    assert_eq!(document["engram"]["entries"].as_u64(), Some(4));
    let model_bytes = std::fs::read(&model_out).expect("model written");
    assert_eq!(&model_bytes[0..4], b"R2RM");
    assert_eq!(
        model_bytes.len() as u64,
        document["model"]["total_bytes"].as_u64().unwrap()
    );
    let engram_bytes = std::fs::read(&engram_out).expect("engram written");
    assert_eq!(engram_bytes.len(), 4 * 512);

    let bad = std::process::Command::new(env!("CARGO_BIN_EXE_r2r-slm"))
        .arg("pack")
        .arg(&spec)
        .arg("--in")
        .arg(&weights)
        .arg("--out")
        .arg(&model_out)
        .arg("--quant")
        .arg("f32")
        .arg("--schema-fp")
        .arg("0000000000000000")
        .output()
        .expect("run cli bad");
    assert!(!bad.status.success());
    let help = std::process::Command::new(env!("CARGO_BIN_EXE_r2r-slm"))
        .arg("--help")
        .output()
        .expect("run cli help");
    assert!(help.status.success());

    let _ = std::fs::remove_dir_all(&base);
}
