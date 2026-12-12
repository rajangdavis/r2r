//! Canonical weight manifest, safetensors-to-r2rmodel packer, and aligned Engram shard builder.
//! Tensor order mirrors engine.tpl ModelWeights::from_flat_f32, framing mirrors format.tpl,
//! and q8_0/q4_0 quantization mirrors quant.tpl byte-for-byte.

use crate::ir::{FfnSpec, LayerKind, QuantFormat, SlmIr};
use crate::safetensors::{elem_count, f16_to_f32, SafeTensorsError, SafeTensorsFile};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const R2RM_MAGIC: [u8; 4] = *b"R2RM";
pub const FORMAT_VERSION: u32 = 1;
pub const HEADER_BYTES: usize = 28;
pub const PAYLOAD_HEADER_BYTES: usize = HEADER_BYTES + 8;

/// CRC-32 with the IEEE 0xEDB88320 polynomial.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        let mut i = 0;
        while i < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            i += 1;
        }
    }
    !crc
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestTensor {
    pub name: String,
    pub shape: Vec<usize>,
    pub elements: u64,
    pub offset: u64,
    pub bytes: u64,
    pub quant: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEngram {
    pub name: String,
    pub entries: u64,
    pub dim: usize,
    pub alignment: usize,
    pub record_bytes: usize,
    pub pin_schema_fp: bool,
}

/// Canonical per-tensor layout of the flat f32 source payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightManifest {
    pub compiler: String,
    pub unit: String,
    pub schema_fp: String,
    pub quant: String,
    pub total_elements: u64,
    pub total_bytes: u64,
    pub tensors: Vec<ManifestTensor>,
    #[serde(default)]
    pub engram: Option<ManifestEngram>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    MissingLayout,
    InvalidSchemaFp(String),
    SchemaFpMismatch { expected: u64, actual: u64 },
    MissingTensor(String),
    ShapeMismatch { name: String, expected: Vec<usize>, actual: Vec<usize> },
    ElementCountMismatch { name: String, expected: u64, actual: u64 },
    TotalElementsMismatch { manifest: u64, actual: u64 },
    NonFinite { name: String, index: usize },
    InvalidBlockAlignment { elements: u64, block: usize },
    InvalidQuantMode(String),
    Safetensors(String),
    EngramMissing,
    EngramShape { expected: Vec<usize>, actual: Vec<usize> },
    EngramAlignment { record_bytes: usize, alignment: usize },
    Overflow(&'static str),
    Json(String),
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLayout => write!(f, "IR has no computed layout; compile it first"),
            Self::InvalidSchemaFp(s) => write!(f, "invalid schema_fp hex '{s}'"),
            Self::SchemaFpMismatch { expected, actual } => write!(f, "schema_fp mismatch: expected {expected:016x}, packer has {actual:016x}"),
            Self::MissingTensor(name) => write!(f, "missing tensor '{name}'"),
            Self::ShapeMismatch { name, expected, actual } => write!(f, "tensor '{name}' shape {actual:?} does not match {expected:?}"),
            Self::ElementCountMismatch { name, expected, actual } => write!(f, "tensor '{name}' has {actual} elements, expected {expected}"),
            Self::TotalElementsMismatch { manifest, actual } => write!(f, "packed {actual} elements, manifest declares {manifest}"),
            Self::NonFinite { name, index } => write!(f, "tensor '{name}' value at index {index} is not finite"),
            Self::InvalidBlockAlignment { elements, block } => write!(f, "{elements} elements are not divisible into {block}-element quantization blocks"),
            Self::InvalidQuantMode(mode) => write!(f, "invalid quantization mode '{mode}'"),
            Self::Safetensors(e) => write!(f, "safetensors error: {e}"),
            Self::EngramMissing => write!(f, "manifest has no engram table"),
            Self::EngramShape { expected, actual } => write!(f, "engram tensor shape {actual:?} does not match {expected:?}"),
            Self::EngramAlignment { record_bytes, alignment } => write!(f, "engram record of {record_bytes} bytes is not a multiple of alignment {alignment}"),
            Self::Overflow(what) => write!(f, "{what} overflowed"),
            Self::Json(e) => write!(f, "manifest JSON error: {e}"),
        }
    }
}

impl std::error::Error for PackError {}

impl From<SafeTensorsError> for PackError {
    fn from(error: SafeTensorsError) -> Self {
        match error {
            SafeTensorsError::NonFiniteValue { name, index } => PackError::NonFinite { name, index },
            other => PackError::Safetensors(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackQuantMode {
    Auto,
    F32,
    Q8_0,
    Q4_0,
}

impl PackQuantMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "f32" => Some(Self::F32),
            "q8_0" | "q8" => Some(Self::Q8_0),
            "q4_0" | "q4" => Some(Self::Q4_0),
            _ => None,
        }
    }

    fn resolve(self, manifest_quant: &str) -> Result<QuantFormat, PackError> {
        match self {
            Self::F32 => Ok(QuantFormat::F32),
            Self::Q8_0 => Ok(QuantFormat::Q8_0F16),
            Self::Q4_0 => Ok(QuantFormat::Q4_0F16),
            Self::Auto => match manifest_quant {
                "f32" => Ok(QuantFormat::F32),
                "q8_0_f16" | "q8_0" => Ok(QuantFormat::Q8_0F16),
                "q4_0_f16" | "q4_0" => Ok(QuantFormat::Q4_0F16),
                other => Err(PackError::InvalidQuantMode(other.to_string())),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackReceipt {
    pub schema_fp: String,
    pub quant: String,
    pub tensor_count: u32,
    pub element_count: u64,
    pub payload_bytes: u64,
    pub total_bytes: u64,
    pub header_crc32: u32,
    pub payload_crc32: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngramPackReceipt {
    pub schema_fp: String,
    pub entries: u64,
    pub dim: usize,
    pub alignment: usize,
    pub record_bytes: usize,
    pub total_bytes: u64,
    pub crc32: u32,
}

fn quant_tag(quant: QuantFormat) -> &'static str {
    match quant {
        QuantFormat::F32 => "f32",
        QuantFormat::Q8_0F16 => "q8_0",
        QuantFormat::Q4_0F16 => "q4_0",
    }
}

/// Formats a schema fingerprint as 16 lowercase hexadecimal digits.
pub fn format_schema_fp(fp: u64) -> String {
    format!("{fp:016x}")
}

/// Parses a 16-digit hexadecimal schema fingerprint.
pub fn parse_schema_fp_hex(s: &str) -> Result<u64, PackError> {
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PackError::InvalidSchemaFp(s.to_string()));
    }
    u64::from_str_radix(s, 16).map_err(|_| PackError::InvalidSchemaFp(s.to_string()))
}

fn push_tensor(
    tensors: &mut Vec<ManifestTensor>,
    element_offset: &mut u64,
    total: &mut u64,
    name: &str,
    shape: Vec<usize>,
    quant: &str,
) -> Result<(), PackError> {
    let elements = elem_count(&shape).ok_or(PackError::Overflow("tensor element count"))?;
    let elements = u64::try_from(elements).map_err(|_| PackError::Overflow("tensor elements"))?;
    let offset = element_offset.checked_mul(4).ok_or(PackError::Overflow("tensor offset"))?;
    let bytes = elements.checked_mul(4).ok_or(PackError::Overflow("tensor bytes"))?;
    tensors.push(ManifestTensor { name: name.to_string(), shape, elements, offset, bytes, quant: quant.to_string() });
    *element_offset = element_offset.checked_add(elements).ok_or(PackError::Overflow("element offset"))?;
    *total = total.checked_add(elements).ok_or(PackError::Overflow("total elements"))?;
    Ok(())
}

/// Builds the canonical flat-f32 weight manifest for an analyzed SLM unit.
pub fn build_weight_manifest(ir: &SlmIr) -> Result<WeightManifest, PackError> {
    let layout = ir.layout.as_ref().ok_or(PackError::MissingLayout)?;
    let schedule = if ir.schedule.len() == ir.arch.layers && ir.arch.layers > 0 {
        ir.schedule.clone()
    } else {
        ir.resolve_schedule()
    };
    let dim = ir.arch.dim;
    let vocab = ir.arch.vocab;
    let head_dim = ir.attention.head_dim;
    let kv_dim = ir.attention.kv_heads.checked_mul(head_dim).ok_or(PackError::Overflow("kv_heads * head_dim"))?;
    let ffn_hidden = ir.ffn.hidden();
    let moe_experts = match ir.ffn {
        FfnSpec::Moe { experts, .. } => experts,
        FfnSpec::SwiGlu { .. } => 0,
    };
    let quant = ir.arch.quant.as_str().to_string();
    let mut tensors = Vec::new();
    let mut element_offset = 0u64;
    let mut total_elements = 0u64;

    push_tensor(&mut tensors, &mut element_offset, &mut total_elements, "token_embeddings", vec![vocab, dim], &quant)?;
    for (layer, kind) in schedule.iter().enumerate() {
        let (q_rows, kv_rows, o_cols, qk_len) = if kind.is_deltanet() {
            let state_dim = match kind {
                LayerKind::GatedDeltaNet { state_dim } => *state_dim,
                LayerKind::Gqa => 0,
            };
            (state_dim, state_dim, state_dim, 1usize)
        } else {
            (dim, kv_dim, dim, if ir.attention.qk_norm { head_dim } else { 0 })
        };
        let name = |suffix: &str| format!("layers.{layer}.{suffix}");
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("attn_norm"), vec![dim], &quant)?;
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("ffn_norm"), vec![dim], &quant)?;
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("wq"), vec![q_rows, dim], &quant)?;
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("wk"), vec![kv_rows, dim], &quant)?;
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("wv"), vec![kv_rows, dim], &quant)?;
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("wo"), vec![dim, o_cols], &quant)?;
        if qk_len > 0 {
            push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("q_norm"), vec![qk_len], &quant)?;
            push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("k_norm"), vec![qk_len], &quant)?;
        }
        if moe_experts > 0 {
            push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("router"), vec![moe_experts, dim], &quant)?;
        }
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("w_gate"), vec![ffn_hidden, dim], &quant)?;
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("w_up"), vec![ffn_hidden, dim], &quant)?;
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, &name("w_down"), vec![dim, ffn_hidden], &quant)?;
    }
    push_tensor(&mut tensors, &mut element_offset, &mut total_elements, "final_norm", vec![dim], &quant)?;
    if !ir.arch.tie_embeddings {
        push_tensor(&mut tensors, &mut element_offset, &mut total_elements, "lm_head", vec![vocab, dim], &quant)?;
    }
    let total_bytes = total_elements.checked_mul(4).ok_or(PackError::Overflow("total bytes"))?;
    let engram = ir.engram.as_ref().map(|e| ManifestEngram {
        name: e.name.clone(),
        entries: e.entries,
        dim: e.dim,
        alignment: e.alignment,
        record_bytes: e.dim.saturating_mul(4),
        pin_schema_fp: e.pin_schema_fp,
    });
    Ok(WeightManifest {
        compiler: "r2r-slm".to_string(),
        unit: ir.name.clone(),
        schema_fp: format_schema_fp(layout.schema_fp),
        quant,
        total_elements,
        total_bytes,
        tensors,
        engram,
    })
}

/// Parses a serialized weight manifest.
pub fn parse_weight_manifest_json(json: &str) -> Result<WeightManifest, PackError> {
    serde_json::from_str(json).map_err(|e| PackError::Json(e.to_string()))
}

/// Maps a canonical tensor name to its standard HuggingFace alias.
pub fn hf_alias(canonical: &str) -> Option<String> {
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

fn resolve_source(file: &SafeTensorsFile<'_>, canonical: &str) -> Option<String> {
    if file.tensor(canonical).is_some() {
        return Some(canonical.to_string());
    }
    let alias = hf_alias(canonical)?;
    if file.tensor(&alias).is_some() { Some(alias) } else { None }
}

fn sanitize(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    let a = if x < 0.0 { -x } else { x };
    if a != 0.0 && a < 1.175_494_4e-38 {
        return 0.0;
    }
    x
}

fn quant_round(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    if x >= 0.0 { (x + 0.5) as i32 as f32 } else { -(((-x) + 0.5) as i32 as f32) }
}

fn f32_to_f16(f: f32) -> u16 {
    let bits = f.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;
    if exp == 0xff {
        return sign | 0x7c00 | if mant != 0 { 0x0200 } else { 0 };
    }
    if exp == 0 {
        return sign;
    }
    let mut e = exp - 127 + 15;
    if e >= 0x1f {
        return sign | 0x7c00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let m = mant | 0x0080_0000;
        let shift = (14 - e) as u32;
        let half = 1u32 << (shift - 1);
        let mut val = m >> shift;
        let rem = m & ((1u32 << shift) - 1);
        if rem > half || (rem == half && (val & 1) == 1) {
            val += 1;
        }
        return sign | (val as u16);
    }
    let mut m = mant >> 13;
    let rem = mant & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (m & 1) == 1) {
        m += 1;
        if m == 0x400 {
            m = 0;
            e += 1;
            if e >= 0x1f {
                return sign | 0x7c00;
            }
        }
    }
    sign | (((e as u32) << 10) as u16) | (m as u16)
}

fn quantize_q8_0_stream(input: &[f32]) -> Vec<u8> {
    let blocks = input.len() / 32;
    let mut out = Vec::with_capacity(blocks * 34);
    for block in 0..blocks {
        let base = block * 32;
        let mut maxv = 0.0f32;
        for i in 0..32 {
            let v = sanitize(input[base + i]);
            let a = if v < 0.0 { -v } else { v };
            if a > maxv { maxv = a; }
        }
        let d = if maxv > 0.0 { (maxv / 127.0).min(65504.0) } else { 0.0 };
        let dh = f32_to_f16(d);
        let df = f16_to_f32(dh);
        out.extend_from_slice(&dh.to_le_bytes());
        for i in 0..32 {
            let v = sanitize(input[base + i]);
            let q = if df > 0.0 { quant_round(v / df) } else { 0.0 };
            let q = if q < -127.0 { -127.0 } else if q > 127.0 { 127.0 } else { q };
            out.push((q as i8) as u8);
        }
    }
    out
}

fn quantize_q4_0_stream(input: &[f32]) -> Vec<u8> {
    let blocks = input.len() / 32;
    let mut out = Vec::with_capacity(blocks * 18);
    for block in 0..blocks {
        let base = block * 32;
        let mut maxv = 0.0f32;
        for i in 0..32 {
            let v = sanitize(input[base + i]);
            let a = if v < 0.0 { -v } else { v };
            if a > maxv { maxv = a; }
        }
        let d = if maxv > 0.0 { (maxv / 7.0).min(65504.0) } else { 0.0 };
        let dh = f32_to_f16(d);
        let df = f16_to_f32(dh);
        out.extend_from_slice(&dh.to_le_bytes());
        for i in 0..16 {
            let v0 = sanitize(input[base + i]);
            let v1 = sanitize(input[base + i + 16]);
            let q0 = if df > 0.0 { quant_round(v0 / df) } else { 0.0 };
            let q1 = if df > 0.0 { quant_round(v1 / df) } else { 0.0 };
            let q0 = if q0 < -8.0 { -8.0 } else if q0 > 7.0 { 7.0 } else { q0 };
            let q1 = if q1 < -8.0 { -8.0 } else if q1 > 7.0 { 7.0 } else { q1 };
            out.push(((q0 as i8) as u8 & 0x0f) | ((((q1 as i8) as u8) & 0x0f) << 4));
        }
    }
    out
}

/// Packs a safetensors weight file into a canonical R2RM model buffer.
pub fn pack_safetensors_to_r2rmodel(
    manifest: &WeightManifest,
    safetensors_bytes: &[u8],
    quant_mode: PackQuantMode,
    expected_schema_fp: Option<u64>,
) -> Result<(Vec<u8>, PackReceipt), PackError> {
    let file = SafeTensorsFile::parse(safetensors_bytes)?;
    let mut flat: Vec<f32> = Vec::new();
    for tensor in &manifest.tensors {
        let source = resolve_source(&file, &tensor.name).ok_or_else(|| PackError::MissingTensor(tensor.name.clone()))?;
        let meta = file.tensor(&source).ok_or_else(|| PackError::MissingTensor(tensor.name.clone()))?;
        if meta.shape != tensor.shape {
            return Err(PackError::ShapeMismatch { name: tensor.name.clone(), expected: tensor.shape.clone(), actual: meta.shape.clone() });
        }
        let values = file.decode_f32(&source)?;
        if values.len() as u64 != tensor.elements {
            return Err(PackError::ElementCountMismatch { name: tensor.name.clone(), expected: tensor.elements, actual: values.len() as u64 });
        }
        flat.extend_from_slice(&values);
    }
    if flat.len() as u64 != manifest.total_elements {
        return Err(PackError::TotalElementsMismatch { manifest: manifest.total_elements, actual: flat.len() as u64 });
    }
    let manifest_fp = parse_schema_fp_hex(&manifest.schema_fp)?;
    if let Some(expected) = expected_schema_fp {
        if expected != manifest_fp {
            return Err(PackError::SchemaFpMismatch { expected, actual: manifest_fp });
        }
    }
    let quant = quant_mode.resolve(&manifest.quant)?;
    let flags = match quant {
        QuantFormat::F32 => 0u32,
        QuantFormat::Q8_0F16 => 1,
        QuantFormat::Q4_0F16 => 2,
    };
    let (count, payload) = match quant {
        QuantFormat::F32 => {
            let mut payload = Vec::with_capacity(flat.len() * 4);
            for value in &flat { payload.extend_from_slice(&value.to_le_bytes()); }
            (flat.len(), payload)
        }
        QuantFormat::Q8_0F16 => {
            if flat.len() % 32 != 0 {
                return Err(PackError::InvalidBlockAlignment { elements: flat.len() as u64, block: 32 });
            }
            (flat.len() / 32, quantize_q8_0_stream(&flat))
        }
        QuantFormat::Q4_0F16 => {
            if flat.len() % 32 != 0 {
                return Err(PackError::InvalidBlockAlignment { elements: flat.len() as u64, block: 32 });
            }
            (flat.len() / 32, quantize_q4_0_stream(&flat))
        }
    };
    let count = u32::try_from(count).map_err(|_| PackError::Overflow("block count"))?;
    let mut out = vec![0u8; PAYLOAD_HEADER_BYTES + payload.len()];
    out[0..4].copy_from_slice(&R2RM_MAGIC);
    out[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    out[8..16].copy_from_slice(&manifest_fp.to_le_bytes());
    out[16..20].copy_from_slice(&(manifest.tensors.len() as u32).to_le_bytes());
    out[20..24].copy_from_slice(&flags.to_le_bytes());
    let header_crc = crc32(&out[0..24]);
    out[24..28].copy_from_slice(&header_crc.to_le_bytes());
    out[28..32].copy_from_slice(&count.to_le_bytes());
    let payload_crc = crc32(&payload);
    out[32..36].copy_from_slice(&payload_crc.to_le_bytes());
    out[36..].copy_from_slice(&payload);
    let receipt = PackReceipt {
        schema_fp: format_schema_fp(manifest_fp),
        quant: quant_tag(quant).to_string(),
        tensor_count: manifest.tensors.len() as u32,
        element_count: flat.len() as u64,
        payload_bytes: payload.len() as u64,
        total_bytes: out.len() as u64,
        header_crc32: header_crc,
        payload_crc32: payload_crc,
    };
    Ok((out, receipt))
}

/// Packs an Engram tensor into an alignment-correct direct-IO shard.
pub fn pack_engram_shard(
    manifest: &WeightManifest,
    safetensors_bytes: &[u8],
    tensor_name: Option<&str>,
    expected_schema_fp: Option<u64>,
) -> Result<(Vec<u8>, EngramPackReceipt), PackError> {
    let engram = manifest.engram.as_ref().ok_or(PackError::EngramMissing)?;
    let manifest_fp = parse_schema_fp_hex(&manifest.schema_fp)?;
    if let Some(expected) = expected_schema_fp {
        if expected != manifest_fp {
            return Err(PackError::SchemaFpMismatch { expected, actual: manifest_fp });
        }
    }
    let file = SafeTensorsFile::parse(safetensors_bytes)?;
    let name = match tensor_name {
        Some(name) => name.to_string(),
        None => {
            if file.tensor("engram.table").is_some() { "engram.table".to_string() } else { engram.name.clone() }
        }
    };
    let meta = file.tensor(&name).ok_or_else(|| PackError::MissingTensor(name.clone()))?;
    let entries = usize::try_from(engram.entries).map_err(|_| PackError::Overflow("engram entries"))?;
    let expected_shape = vec![entries, engram.dim];
    if meta.shape != expected_shape {
        return Err(PackError::EngramShape { expected: expected_shape, actual: meta.shape.clone() });
    }
    let record_bytes = engram.dim.checked_mul(4).ok_or(PackError::Overflow("engram record bytes"))?;
    if engram.alignment < 512 || !engram.alignment.is_power_of_two() || record_bytes == 0 || record_bytes % engram.alignment != 0 {
        return Err(PackError::EngramAlignment { record_bytes, alignment: engram.alignment });
    }
    let values = file.decode_f32(&name)?;
    let expected_len = engram.entries.checked_mul(engram.dim as u64).ok_or(PackError::Overflow("engram elements"))?;
    if values.len() as u64 != expected_len {
        return Err(PackError::ElementCountMismatch { name: name.clone(), expected: expected_len, actual: values.len() as u64 });
    }
    let mut bytes = Vec::with_capacity(values.len() * 4);
    for value in &values { bytes.extend_from_slice(&value.to_le_bytes()); }
    let total_bytes = bytes.len() as u64;
    let checksum = crc32(&bytes);
    let receipt = EngramPackReceipt {
        schema_fp: format_schema_fp(manifest_fp),
        entries: engram.entries,
        dim: engram.dim,
        alignment: engram.alignment,
        record_bytes,
        total_bytes,
        crc32: checksum,
    };
    Ok((bytes, receipt))
}
