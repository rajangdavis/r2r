#![forbid(unsafe_code)]

//! Read-only inspection and manifest reconciliation for `.r2rmodel` artifacts.

use crate::packer::{crc32, format_schema_fp, parse_schema_fp_hex, PackQuantMode, WeightManifest};
use serde::{Deserialize, Serialize};
use std::fmt;

const HEADER_BYTES: usize = 36;
const MAGIC: [u8; 4] = *b"R2RM";
const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectError {
    TruncatedHeader { actual: usize, expected: usize },
    BadMagic([u8; 4]),
    UnsupportedVersion(u32),
    UnknownQuantFlags(u32),
    HeaderCrcMismatch { expected: u32, actual: u32 },
    PayloadLengthMismatch { expected: usize, actual: usize },
    PayloadCrcMismatch { expected: u32, actual: u32 },
    SchemaFpMismatch { expected: String, actual: String },
    TensorCountMismatch { expected: u32, actual: u32 },
    ElementCountMismatch { expected: u64, actual: u64 },
    QuantMismatch { expected: String, actual: String },
    InvalidSchemaFp(String),
    Overflow(&'static str),
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { actual, expected } => write!(f, "truncated header: {actual} bytes, need {expected}"),
            Self::BadMagic(magic) => write!(f, "bad magic {magic:?}, expected {MAGIC:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported format version {v}, expected {FORMAT_VERSION}"),
            Self::UnknownQuantFlags(flags) => write!(f, "unknown quantization flags {flags} (0=f32, 1=q8_0, 2=q4_0)"),
            Self::HeaderCrcMismatch { expected, actual } => write!(f, "header crc mismatch: expected {expected:08x}, actual {actual:08x}"),
            Self::PayloadLengthMismatch { expected, actual } => write!(f, "payload length mismatch: expected {expected} bytes, actual {actual}"),
            Self::PayloadCrcMismatch { expected, actual } => write!(f, "payload crc mismatch: expected {expected:08x}, actual {actual:08x}"),
            Self::SchemaFpMismatch { expected, actual } => write!(f, "schema_fp mismatch: expected {expected}, actual {actual}"),
            Self::TensorCountMismatch { expected, actual } => write!(f, "tensor count mismatch: expected {expected}, actual {actual}"),
            Self::ElementCountMismatch { expected, actual } => write!(f, "element count mismatch: expected {expected}, actual {actual}"),
            Self::QuantMismatch { expected, actual } => write!(f, "quant mismatch: expected {expected}, actual {actual}"),
            Self::InvalidSchemaFp(value) => write!(f, "invalid schema_fp '{value}'"),
            Self::Overflow(what) => write!(f, "{what} overflowed"),
        }
    }
}

impl std::error::Error for InspectError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInspectReport {
    pub format_version: u32,
    pub schema_fp: String,
    pub quant: String,
    pub tensor_count: u32,
    pub element_count: u64,
    pub block_count: u64,
    pub payload_bytes: u64,
    pub total_bytes: u64,
    pub header_crc32: u32,
    pub payload_crc32: u32,
    pub header_crc_ok: bool,
    pub payload_crc_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelVerifyReport {
    pub ok: bool,
    pub model: ModelInspectReport,
    pub expected_schema_fp: String,
    pub expected_quant: String,
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(buf)
}

/// Inspects an `.r2rmodel` buffer, failing closed on any framing defect.
pub fn inspect_r2rmodel_bytes(bytes: &[u8]) -> Result<ModelInspectReport, InspectError> {
    if bytes.len() < HEADER_BYTES {
        return Err(InspectError::TruncatedHeader { actual: bytes.len(), expected: HEADER_BYTES });
    }
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&bytes[0..4]);
    if magic != MAGIC {
        return Err(InspectError::BadMagic(magic));
    }
    let format_version = le_u32(bytes, 4);
    if format_version != FORMAT_VERSION {
        return Err(InspectError::UnsupportedVersion(format_version));
    }
    let schema_fp = le_u64(bytes, 8);
    let tensor_count = le_u32(bytes, 16);
    let flags = le_u32(bytes, 20);
    let header_crc32 = le_u32(bytes, 24);
    let unit_count = le_u32(bytes, 28);
    let payload_crc32 = le_u32(bytes, 32);
    let header_expected = crc32(&bytes[0..24]);
    if header_expected != header_crc32 {
        return Err(InspectError::HeaderCrcMismatch { expected: header_expected, actual: header_crc32 });
    }
    let (quant, unit_bytes, per_block) = match flags {
        0 => ("f32", 4u64, false),
        1 => ("q8_0", 34u64, true),
        2 => ("q4_0", 18u64, true),
        other => return Err(InspectError::UnknownQuantFlags(other)),
    };
    let payload = &bytes[HEADER_BYTES..];
    let expected_len = (unit_count as u64)
        .checked_mul(unit_bytes)
        .ok_or(InspectError::Overflow("payload length"))?;
    let expected_len =
        usize::try_from(expected_len).map_err(|_| InspectError::Overflow("payload length"))?;
    if payload.len() != expected_len {
        return Err(InspectError::PayloadLengthMismatch { expected: expected_len, actual: payload.len() });
    }
    let payload_expected = crc32(payload);
    if payload_expected != payload_crc32 {
        return Err(InspectError::PayloadCrcMismatch { expected: payload_expected, actual: payload_crc32 });
    }
    let element_count = if per_block {
        (unit_count as u64)
            .checked_mul(32)
            .ok_or(InspectError::Overflow("element count"))?
    } else {
        unit_count as u64
    };
    Ok(ModelInspectReport {
        format_version,
        schema_fp: format_schema_fp(schema_fp),
        quant: quant.to_string(),
        tensor_count,
        element_count,
        block_count: if per_block { unit_count as u64 } else { 0 },
        payload_bytes: payload.len() as u64,
        total_bytes: bytes.len() as u64,
        header_crc32,
        payload_crc32,
        header_crc_ok: true,
        payload_crc_ok: true,
    })
}

fn resolve_expected_quant(mode: PackQuantMode, manifest_quant: &str) -> Result<String, InspectError> {
    match mode {
        PackQuantMode::F32 => Ok("f32".to_string()),
        PackQuantMode::Q8_0 => Ok("q8_0".to_string()),
        PackQuantMode::Q4_0 => Ok("q4_0".to_string()),
        PackQuantMode::Auto => match manifest_quant {
            "f32" => Ok("f32".to_string()),
            "q8_0" | "q8_0_f16" => Ok("q8_0".to_string()),
            "q4_0" | "q4_0_f16" => Ok("q4_0".to_string()),
            other => Err(InspectError::QuantMismatch {
                expected: "auto|f32|q8_0|q4_0".to_string(),
                actual: other.to_string(),
            }),
        },
    }
}

/// Verifies an `.r2rmodel` buffer against a weight manifest and expectations.
pub fn verify_r2rmodel_against_manifest(
    bytes: &[u8],
    manifest: &WeightManifest,
    expected_schema_fp: Option<u64>,
    expected_quant: PackQuantMode,
) -> Result<ModelVerifyReport, InspectError> {
    let model = inspect_r2rmodel_bytes(bytes)?;
    let manifest_fp = parse_schema_fp_hex(&manifest.schema_fp)
        .map_err(|_| InspectError::InvalidSchemaFp(manifest.schema_fp.clone()))?;
    let expected_fp = match expected_schema_fp {
        Some(requested) if requested != manifest_fp => {
            return Err(InspectError::SchemaFpMismatch {
                expected: format_schema_fp(requested),
                actual: format_schema_fp(manifest_fp),
            });
        }
        Some(requested) => requested,
        None => manifest_fp,
    };
    let expected_schema_fp = format_schema_fp(expected_fp);
    if model.schema_fp != expected_schema_fp {
        return Err(InspectError::SchemaFpMismatch {
            expected: expected_schema_fp,
            actual: model.schema_fp,
        });
    }
    let expected_quant = resolve_expected_quant(expected_quant, &manifest.quant)?;
    let expected_tensors =
        u32::try_from(manifest.tensors.len()).map_err(|_| InspectError::Overflow("tensor count"))?;
    if model.tensor_count != expected_tensors {
        return Err(InspectError::TensorCountMismatch {
            expected: expected_tensors,
            actual: model.tensor_count,
        });
    }
    if model.element_count != manifest.total_elements {
        return Err(InspectError::ElementCountMismatch {
            expected: manifest.total_elements,
            actual: model.element_count,
        });
    }
    if model.quant != expected_quant {
        return Err(InspectError::QuantMismatch {
            expected: expected_quant,
            actual: model.quant,
        });
    }
    Ok(ModelVerifyReport {
        ok: true,
        model,
        expected_schema_fp,
        expected_quant,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(flags: u32, units: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_BYTES];
        out[0..4].copy_from_slice(&MAGIC);
        out[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
        out[16..20].copy_from_slice(&1u32.to_le_bytes());
        out[20..24].copy_from_slice(&flags.to_le_bytes());
        let header_crc = crc32(&out[0..24]);
        out[24..28].copy_from_slice(&header_crc.to_le_bytes());
        out[28..32].copy_from_slice(&units.to_le_bytes());
        out[32..36].copy_from_slice(&crc32(payload).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn triple(report: &ModelInspectReport) -> (&str, u64, u64) {
        (report.quant.as_str(), report.element_count, report.block_count)
    }

    #[test]
    fn inspects_all_quant_layouts() {
        assert_eq!(triple(&inspect_r2rmodel_bytes(&model(0, 2, &[0u8; 8])).unwrap()), ("f32", 2, 0));
        assert_eq!(triple(&inspect_r2rmodel_bytes(&model(1, 1, &[0u8; 34])).unwrap()), ("q8_0", 32, 1));
        assert_eq!(triple(&inspect_r2rmodel_bytes(&model(2, 1, &[0u8; 18])).unwrap()), ("q4_0", 32, 1));
    }

    #[test]
    fn rejects_malformed_frames() {
        let good = model(0, 1, &[0u8; 4]);
        assert!(matches!(inspect_r2rmodel_bytes(&good[..20]), Err(InspectError::TruncatedHeader { .. })));
        let mut magic = good.clone();
        magic[0] = b'X';
        assert!(matches!(inspect_r2rmodel_bytes(&magic), Err(InspectError::BadMagic(_))));
        let mut version = good.clone();
        version[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(inspect_r2rmodel_bytes(&version), Err(InspectError::UnsupportedVersion(2))));
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(inspect_r2rmodel_bytes(&trailing), Err(InspectError::PayloadLengthMismatch { .. })));
        let mut corrupt = good.clone();
        corrupt[36] ^= 0xff;
        assert!(matches!(inspect_r2rmodel_bytes(&corrupt), Err(InspectError::PayloadCrcMismatch { .. })));
    }
}
