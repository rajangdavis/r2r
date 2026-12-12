//! Minimal zero-dependency reader and writer for the safetensors container.
//!
//! Only the subset required by the offline weight packer is implemented: a
//! strict header parser, little-endian F32/F16/BF16 decoding to f32, and a
//! deterministic writer used by tests and fixture generation.

use serde_json::{Map, Value};
use std::fmt;

/// Largest accepted safetensors JSON header, as a defensive bound.
pub const MAX_HEADER_BYTES: usize = 64 * 1024 * 1024;

/// Scalar element types accepted by the safetensors header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeDtype {
    F32,
    F16,
    BF16,
}

impl SafeDtype {
    /// Parses a safetensors dtype token.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "F32" => Some(Self::F32),
            "F16" => Some(Self::F16),
            "BF16" => Some(Self::BF16),
            _ => None,
        }
    }

    /// Canonical safetensors dtype token.
    pub fn name(self) -> &'static str {
        match self {
            Self::F32 => "F32",
            Self::F16 => "F16",
            Self::BF16 => "BF16",
        }
    }

    /// Encoded byte width of one scalar element.
    pub fn byte_width(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F16 | Self::BF16 => 2,
        }
    }
}

/// One tensor descriptor parsed from a safetensors header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorMeta {
    pub name: String,
    pub dtype: SafeDtype,
    pub shape: Vec<usize>,
    pub data_offsets: (usize, usize),
}

/// Fail-closed safetensors parse and decode error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeTensorsError {
    TooShort,
    HeaderTooLarge,
    HeaderOutOfBounds,
    InvalidUtf8,
    InvalidJson,
    NotAnObject,
    MissingField { name: String, field: &'static str },
    BadFieldType { name: String, field: &'static str },
    UnknownDtype { name: String },
    ShapeOverflow { name: String },
    BadOffsets { name: String },
    OffsetOutOfBounds { name: String },
    SizeMismatch { name: String },
    TensorNotFound { name: String },
    NonFiniteValue { name: String, index: usize },
    EncodeMismatch { name: String },
}

impl fmt::Display for SafeTensorsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "safetensors buffer is shorter than 8 bytes"),
            Self::HeaderTooLarge => write!(f, "safetensors header exceeds the size limit"),
            Self::HeaderOutOfBounds => write!(f, "safetensors header extends past the buffer"),
            Self::InvalidUtf8 => write!(f, "safetensors header is not valid UTF-8"),
            Self::InvalidJson => write!(f, "safetensors header is not valid JSON"),
            Self::NotAnObject => write!(f, "safetensors header is not a JSON object"),
            Self::MissingField { name, field } => {
                write!(f, "tensor '{name}' is missing field '{field}'")
            }
            Self::BadFieldType { name, field } => {
                write!(f, "tensor '{name}' field '{field}' has the wrong type")
            }
            Self::UnknownDtype { name } => write!(f, "tensor '{name}' has an unknown dtype"),
            Self::ShapeOverflow { name } => write!(f, "tensor '{name}' shape overflows usize"),
            Self::BadOffsets { name } => write!(f, "tensor '{name}' has malformed data_offsets"),
            Self::OffsetOutOfBounds { name } => {
                write!(f, "tensor '{name}' data_offsets exceed the payload")
            }
            Self::SizeMismatch { name } => {
                write!(f, "tensor '{name}' byte length does not match its shape and dtype")
            }
            Self::TensorNotFound { name } => write!(f, "tensor '{name}' was not found"),
            Self::NonFiniteValue { name, index } => {
                write!(f, "tensor '{name}' value at index {index} is not finite")
            }
            Self::EncodeMismatch { name } => {
                write!(f, "tensor '{name}' raw byte length does not match its shape and dtype")
            }
        }
    }
}

impl std::error::Error for SafeTensorsError {}

/// Checked product of a tensor shape, or None on overflow.
pub fn elem_count(shape: &[usize]) -> Option<usize> {
    let mut n = 1usize;
    for &d in shape {
        n = n.checked_mul(d)?;
    }
    Some(n)
}

/// IEEE-754 binary16 bit pattern to f32 (including subnormal, inf and nan).
pub fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let mant = (h & 0x03ff) as u32;
    let bits = if exp == 0 {
        if mant == 0 {
            sign << 31
        } else {
            let m = (mant as f32) * (1.0 / 16_777_216.0);
            (sign << 31) | m.to_bits()
        }
    } else if exp == 0x1f {
        (sign << 31) | 0x7f80_0000 | if mant != 0 { 0x0040_0000 } else { 0 }
    } else {
        (sign << 31) | ((exp + 112) << 23) | (mant << 13)
    };
    f32::from_bits(bits)
}

/// bfloat16 bit pattern to f32 (the high 16 bits of an f32).
pub fn bf16_to_f32(h: u16) -> f32 {
    f32::from_bits((h as u32) << 16)
}

/// A parsed safetensors file borrowing the original byte buffer.
#[derive(Debug, Clone)]
pub struct SafeTensorsFile<'a> {
    bytes: &'a [u8],
    data_offset: usize,
    tensors: Vec<TensorMeta>,
}

impl<'a> SafeTensorsFile<'a> {
    /// Parses and validates a safetensors buffer, rejecting malformed headers.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SafeTensorsError> {
        if bytes.len() < 8 {
            return Err(SafeTensorsError::TooShort);
        }
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&bytes[..8]);
        let header_len = u64::from_le_bytes(prefix);
        if header_len > MAX_HEADER_BYTES as u64 {
            return Err(SafeTensorsError::HeaderTooLarge);
        }
        let header_len = header_len as usize;
        let header_end = 8usize
            .checked_add(header_len)
            .ok_or(SafeTensorsError::HeaderOutOfBounds)?;
        if header_end > bytes.len() {
            return Err(SafeTensorsError::HeaderOutOfBounds);
        }
        let header_str =
            std::str::from_utf8(&bytes[8..header_end]).map_err(|_| SafeTensorsError::InvalidUtf8)?;
        let value: Value =
            serde_json::from_str(header_str).map_err(|_| SafeTensorsError::InvalidJson)?;
        let object = value.as_object().ok_or(SafeTensorsError::NotAnObject)?;
        let data = &bytes[header_end..];
        let mut tensors = Vec::new();
        for (name, entry) in object {
            if name == "__metadata__" {
                continue;
            }
            let tensor = entry.as_object().ok_or_else(|| SafeTensorsError::BadFieldType {
                name: name.clone(),
                field: "tensor",
            })?;
            let dtype_str = tensor
                .get("dtype")
                .and_then(Value::as_str)
                .ok_or_else(|| SafeTensorsError::MissingField {
                    name: name.clone(),
                    field: "dtype",
                })?;
            let dtype = SafeDtype::from_name(dtype_str)
                .ok_or_else(|| SafeTensorsError::UnknownDtype { name: name.clone() })?;
            let shape_values = tensor
                .get("shape")
                .and_then(Value::as_array)
                .ok_or_else(|| SafeTensorsError::MissingField {
                    name: name.clone(),
                    field: "shape",
                })?;
            let mut shape = Vec::with_capacity(shape_values.len());
            for raw in shape_values {
                let dim = raw.as_u64().ok_or_else(|| SafeTensorsError::BadFieldType {
                    name: name.clone(),
                    field: "shape",
                })?;
                shape.push(usize::try_from(dim).map_err(|_| SafeTensorsError::ShapeOverflow {
                    name: name.clone(),
                })?);
            }
            let elements =
                elem_count(&shape).ok_or_else(|| SafeTensorsError::ShapeOverflow { name: name.clone() })?;
            let offsets = tensor
                .get("data_offsets")
                .and_then(Value::as_array)
                .ok_or_else(|| SafeTensorsError::MissingField {
                    name: name.clone(),
                    field: "data_offsets",
                })?;
            if offsets.len() != 2 {
                return Err(SafeTensorsError::BadOffsets { name: name.clone() });
            }
            let start = offsets[0]
                .as_u64()
                .ok_or_else(|| SafeTensorsError::BadOffsets { name: name.clone() })?;
            let end = offsets[1]
                .as_u64()
                .ok_or_else(|| SafeTensorsError::BadOffsets { name: name.clone() })?;
            let start = usize::try_from(start)
                .map_err(|_| SafeTensorsError::OffsetOutOfBounds { name: name.clone() })?;
            let end = usize::try_from(end)
                .map_err(|_| SafeTensorsError::OffsetOutOfBounds { name: name.clone() })?;
            if start > end {
                return Err(SafeTensorsError::BadOffsets { name: name.clone() });
            }
            if end > data.len() {
                return Err(SafeTensorsError::OffsetOutOfBounds { name: name.clone() });
            }
            let expected = elements
                .checked_mul(dtype.byte_width())
                .ok_or_else(|| SafeTensorsError::ShapeOverflow { name: name.clone() })?;
            if end - start != expected {
                return Err(SafeTensorsError::SizeMismatch { name: name.clone() });
            }
            tensors.push(TensorMeta {
                name: name.clone(),
                dtype,
                shape,
                data_offsets: (start, end),
            });
        }
        Ok(Self {
            bytes,
            data_offset: header_end,
            tensors,
        })
    }

    /// Parsed tensor descriptors in header order.
    pub fn tensors(&self) -> &[TensorMeta] {
        &self.tensors
    }

    /// Looks up a single tensor descriptor by name.
    pub fn tensor(&self, name: &str) -> Option<&TensorMeta> {
        self.tensors.iter().find(|t| t.name == name)
    }

    /// Decodes a tensor into f32 values, rejecting any non-finite element.
    pub fn decode_f32(&self, name: &str) -> Result<Vec<f32>, SafeTensorsError> {
        let meta = self
            .tensor(name)
            .ok_or_else(|| SafeTensorsError::TensorNotFound {
                name: name.to_string(),
            })?;
        let (start, end) = meta.data_offsets;
        let data = &self.bytes[self.data_offset + start..self.data_offset + end];
        let mut out = Vec::new();
        match meta.dtype {
            SafeDtype::F32 => {
                for (index, chunk) in data.chunks_exact(4).enumerate() {
                    let value = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    if !value.is_finite() {
                        return Err(SafeTensorsError::NonFiniteValue {
                            name: name.to_string(),
                            index,
                        });
                    }
                    out.push(value);
                }
            }
            SafeDtype::F16 => {
                for (index, chunk) in data.chunks_exact(2).enumerate() {
                    let value = f16_to_f32(u16::from_le_bytes([chunk[0], chunk[1]]));
                    if !value.is_finite() {
                        return Err(SafeTensorsError::NonFiniteValue {
                            name: name.to_string(),
                            index,
                        });
                    }
                    out.push(value);
                }
            }
            SafeDtype::BF16 => {
                for (index, chunk) in data.chunks_exact(2).enumerate() {
                    let value = bf16_to_f32(u16::from_le_bytes([chunk[0], chunk[1]]));
                    if !value.is_finite() {
                        return Err(SafeTensorsError::NonFiniteValue {
                            name: name.to_string(),
                            index,
                        });
                    }
                    out.push(value);
                }
            }
        }
        Ok(out)
    }
}

/// Deterministically encodes a safetensors container from raw little-endian
/// tensor payloads. Tensor order follows the input slice.
pub fn encode_safetensors(
    tensors: &[(&str, SafeDtype, &[usize], &[u8])],
) -> Result<Vec<u8>, SafeTensorsError> {
    let mut header = Map::new();
    let mut data: Vec<u8> = Vec::new();
    for &(name, dtype, shape, raw) in tensors {
        let elements = elem_count(shape).ok_or_else(|| SafeTensorsError::ShapeOverflow {
            name: name.to_string(),
        })?;
        let expected = elements
            .checked_mul(dtype.byte_width())
            .ok_or_else(|| SafeTensorsError::ShapeOverflow {
                name: name.to_string(),
            })?;
        if raw.len() != expected {
            return Err(SafeTensorsError::EncodeMismatch {
                name: name.to_string(),
            });
        }
        let start = data.len();
        data.extend_from_slice(raw);
        let end = data.len();
        let mut entry = Map::new();
        entry.insert("dtype".to_string(), Value::String(dtype.name().to_string()));
        entry.insert(
            "shape".to_string(),
            Value::Array(shape.iter().map(|&d| Value::from(d as u64)).collect()),
        );
        entry.insert(
            "data_offsets".to_string(),
            Value::Array(vec![Value::from(start as u64), Value::from(end as u64)]),
        );
        header.insert(name.to_string(), Value::Object(entry));
    }
    let mut json = serde_json::to_vec(&Value::Object(header))
        .map_err(|_| SafeTensorsError::InvalidJson)?;
    let pad = (8 - (json.len() % 8)) % 8;
    json.extend(std::iter::repeat(b' ').take(pad));
    let mut out = Vec::with_capacity(8 + json.len() + data.len());
    out.extend_from_slice(&(json.len() as u64).to_le_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(&data);
    Ok(out)
}
