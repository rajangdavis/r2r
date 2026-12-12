//! Zero-allocation `#![no_std]` Protobuf v3 wire codec.
//!
//! Outbound varints delegate to [`crate::wire::encode_uleb128`] for canonical
//! minimal-length encoding. Inbound varints follow standard Protobuf v3 wire
//! semantics, accepting 1..=10 byte varints (including non-canonical and
//! 10-byte negative two's-complement encodings).

use core::fmt;

use crate::wire::{encode_uleb128, WireError};

/// Maximum permitted submessage nesting depth in [`ProtoReader::read_submessage`].
pub const MAX_PROTO_DEPTH: usize = 32;

const MAX_FIELD_NUMBER: u32 = (1 << 29) - 1;
const RESERVED_FIELD_START: u32 = 19_000;
const RESERVED_FIELD_END: u32 = 19_999;

/// Protobuf v3 wire types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    Bytes = 2,
    Fixed32 = 5,
}

impl WireType {
    /// Converts a raw 3-bit wire type discriminator into a [`WireType`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Varint),
            1 => Some(Self::Fixed64),
            2 => Some(Self::Bytes),
            5 => Some(Self::Fixed32),
            _ => None,
        }
    }

    /// Returns the raw wire type numeric code.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Errors returned by Protobuf v3 wire encoding and decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoError {
    BufferTooSmall,
    Truncated,
    VarintOverflow,
    InvalidFieldNumber,
    InvalidWireType,
    LengthOverflow,
    MaxDepthExceeded,
    InvalidUtf8,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::BufferTooSmall => "output buffer too small",
            Self::Truncated => "truncated protobuf input",
            Self::VarintOverflow => "protobuf varint exceeds u64 range",
            Self::InvalidFieldNumber => "invalid protobuf field number",
            Self::InvalidWireType => "unsupported protobuf wire type",
            Self::LengthOverflow => "protobuf field length overflows usize",
            Self::MaxDepthExceeded => "protobuf submessage nesting depth exceeded",
            Self::InvalidUtf8 => "invalid UTF-8 in protobuf string field",
        };
        f.write_str(msg)
    }
}

/// Returns the canonical ULEB128 encoded byte length of `v` (`1..=10`).
pub const fn varint_len(mut v: u64) -> usize {
    let mut len = 1;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

/// Returns the encoded byte length of a Protobuf tag for `field`.
pub const fn tag_len(field: u32) -> usize {
    varint_len((field as u64) << 3)
}

/// Encodes `value` as a canonical Protobuf varint into `out`.
pub fn encode_varint(value: u64, out: &mut [u8]) -> Result<usize, ProtoError> {
    encode_uleb128(value, out).map_err(|err| match err {
        WireError::BufferTooSmall => ProtoError::BufferTooSmall,
        _ => ProtoError::BufferTooSmall,
    })
}

/// Decodes a Protobuf v3 inbound varint from `input`, returning `(value, bytes_consumed)`.
///
/// Accepts valid 1..=10 byte varints, including non-canonical and 10-byte
/// negative two's-complement encodings. Rejects truncated input with
/// [`ProtoError::Truncated`] and >10-byte varints or 10th byte `> 0x01` with
/// [`ProtoError::VarintOverflow`].
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), ProtoError> {
    let mut value = 0u64;
    let mut i = 0usize;

    while i < 10 {
        if i >= input.len() {
            return Err(ProtoError::Truncated);
        }
        let byte = input[i];

        if i == 9 {
            if (byte & 0x80) != 0 || byte > 0x01 {
                return Err(ProtoError::VarintOverflow);
            }
            value |= u64::from(byte) << 63;
            return Ok((value, 10));
        }

        let low = u64::from(byte & 0x7F);
        value |= low << (i * 7);
        if (byte & 0x80) == 0 {
            return Ok((value, i + 1));
        }
        i += 1;
    }

    Err(ProtoError::VarintOverflow)
}

/// ZigZag-encodes a signed 32-bit integer (`sint32`).
pub const fn zigzag_encode_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

/// ZigZag-decodes a 32-bit unsigned integer into a signed `i32` (`sint32`).
pub const fn zigzag_decode_i32(v: u32) -> i32 {
    ((v >> 1) as i32) ^ (-((v & 1) as i32))
}

/// ZigZag-encodes a signed 64-bit integer (`sint64`).
pub const fn zigzag_encode_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// ZigZag-decodes a 64-bit unsigned integer into a signed `i64` (`sint64`).
pub const fn zigzag_decode_i64(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

/// Encodes a Protobuf field tag into `out`.
///
/// Rejects field number `0`, reserved range `19000..=19999`, and values above
/// `536_870_911` (`(1 << 29) - 1`).
pub fn encode_tag(field_number: u32, wire_type: WireType, out: &mut [u8]) -> Result<usize, ProtoError> {
    if field_number == 0
        || (RESERVED_FIELD_START..=RESERVED_FIELD_END).contains(&field_number)
        || field_number > MAX_FIELD_NUMBER
    {
        return Err(ProtoError::InvalidFieldNumber);
    }
    let raw = (u64::from(field_number) << 3) | u64::from(wire_type.as_u8());
    encode_varint(raw, out)
}

/// Decodes a Protobuf field tag from `input`, returning `(field_number, wire_type, bytes_consumed)`.
pub fn decode_tag(input: &[u8]) -> Result<(u32, WireType, usize), ProtoError> {
    let (raw, consumed) = decode_varint(input)?;
    let field_u64 = raw >> 3;
    if field_u64 == 0 || field_u64 > u64::from(MAX_FIELD_NUMBER) {
        return Err(ProtoError::InvalidFieldNumber);
    }
    let wire_type = WireType::from_u8((raw & 0x07) as u8).ok_or(ProtoError::InvalidWireType)?;
    Ok((field_u64 as u32, wire_type, consumed))
}

/// Zero-allocation cursor for decoding Protobuf v3 wire messages.
#[derive(Debug, Clone)]
pub struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> ProtoReader<'a> {
    /// Creates a new top-level reader over `buf`.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0, depth: 0 }
    }

    /// Returns `true` when all input bytes have been consumed.
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Returns the number of unread bytes remaining.
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Returns the current byte offset from the start of the slice.
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Reads the next `(field_number, wire_type)` tag, or `Ok(None)` at EOF.
    pub fn read_tag(&mut self) -> Result<Option<(u32, WireType)>, ProtoError> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let (field, wire_type, n) = decode_tag(&self.buf[self.pos..])?;
        self.pos += n;
        Ok(Some((field, wire_type)))
    }

    /// Reads a Protobuf varint.
    pub fn read_varint(&mut self) -> Result<u64, ProtoError> {
        let (v, n) = decode_varint(&self.buf[self.pos..])?;
        self.pos += n;
        Ok(v)
    }

    /// Reads a Protobuf `bool` (`!= 0`).
    pub fn read_bool(&mut self) -> Result<bool, ProtoError> {
        Ok(self.read_varint()? != 0)
    }

    /// Reads a little-endian 32-bit fixed value.
    pub fn read_fixed32(&mut self) -> Result<u32, ProtoError> {
        let end = self.pos.checked_add(4).ok_or(ProtoError::Truncated)?;
        if end > self.buf.len() {
            return Err(ProtoError::Truncated);
        }
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Reads a little-endian 64-bit fixed value.
    pub fn read_fixed64(&mut self) -> Result<u64, ProtoError> {
        let end = self.pos.checked_add(8).ok_or(ProtoError::Truncated)?;
        if end > self.buf.len() {
            return Err(ProtoError::Truncated);
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Reads an IEEE-754 little-endian `f64` (`double`).
    pub fn read_f64(&mut self) -> Result<f64, ProtoError> {
        Ok(f64::from_bits(self.read_fixed64()?))
    }

    /// Reads a length-delimited byte slice without allocating.
    pub fn read_bytes(&mut self) -> Result<&'a [u8], ProtoError> {
        let (raw_len, n) = decode_varint(&self.buf[self.pos..])?;
        let start = self.pos + n;
        let len = usize::try_from(raw_len).map_err(|_| ProtoError::LengthOverflow)?;
        let end = start.checked_add(len).ok_or(ProtoError::LengthOverflow)?;
        if end > self.buf.len() {
            return Err(ProtoError::Truncated);
        }
        self.pos = end;
        Ok(&self.buf[start..end])
    }

    /// Reads a length-delimited UTF-8 string slice.
    pub fn read_str(&mut self) -> Result<&'a str, ProtoError> {
        let saved = self.pos;
        let bytes = self.read_bytes()?;
        match core::str::from_utf8(bytes) {
            Ok(s) => Ok(s),
            Err(_) => {
                self.pos = saved;
                Err(ProtoError::InvalidUtf8)
            }
        }
    }

    /// Reads a length-delimited embedded message as a child [`ProtoReader`].
    pub fn read_submessage(&mut self) -> Result<ProtoReader<'a>, ProtoError> {
        if self.depth >= MAX_PROTO_DEPTH {
            return Err(ProtoError::MaxDepthExceeded);
        }
        let bytes = self.read_bytes()?;
        Ok(ProtoReader {
            buf: bytes,
            pos: 0,
            depth: self.depth + 1,
        })
    }

    /// Skips a single field payload of the given [`WireType`].
    pub fn skip_field(&mut self, wire_type: WireType) -> Result<(), ProtoError> {
        match wire_type {
            WireType::Varint => {
                let _ = self.read_varint()?;
            }
            WireType::Fixed64 => {
                let _ = self.read_fixed64()?;
            }
            WireType::Bytes => {
                let _ = self.read_bytes()?;
            }
            WireType::Fixed32 => {
                let _ = self.read_fixed32()?;
            }
        }
        Ok(())
    }
}

/// Zero-allocation cursor for encoding Protobuf v3 wire messages into a caller buffer.
#[derive(Debug)]
pub struct ProtoWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> ProtoWriter<'a> {
    /// Creates a new writer targeting `buf`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the number of bytes written so far.
    pub const fn written(&self) -> usize {
        self.pos
    }

    /// Returns the written prefix of the output buffer.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// Writes a tagged varint field.
    pub fn write_varint(&mut self, field: u32, v: u64) -> Result<(), ProtoError> {
        let saved = self.pos;
        let n = encode_tag(field, WireType::Varint, &mut self.buf[self.pos..])?;
        self.pos += n;
        match encode_varint(v, &mut self.buf[self.pos..]) {
            Ok(m) => {
                self.pos += m;
                Ok(())
            }
            Err(err) => {
                self.pos = saved;
                Err(err)
            }
        }
    }

    /// Writes a tagged boolean field.
    pub fn write_bool(&mut self, field: u32, v: bool) -> Result<(), ProtoError> {
        self.write_varint(field, u64::from(v))
    }

    /// Writes a tagged little-endian 32-bit fixed field.
    pub fn write_fixed32(&mut self, field: u32, v: u32) -> Result<(), ProtoError> {
        let saved = self.pos;
        let n = encode_tag(field, WireType::Fixed32, &mut self.buf[self.pos..])?;
        let start = self.pos + n;
        let end = match start.checked_add(4) {
            Some(end) if end <= self.buf.len() => end,
            _ => {
                self.pos = saved;
                return Err(ProtoError::BufferTooSmall);
            }
        };
        self.buf[start..end].copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Ok(())
    }

    /// Writes a tagged little-endian 64-bit fixed field.
    pub fn write_fixed64(&mut self, field: u32, v: u64) -> Result<(), ProtoError> {
        let saved = self.pos;
        let n = encode_tag(field, WireType::Fixed64, &mut self.buf[self.pos..])?;
        let start = self.pos + n;
        let end = match start.checked_add(8) {
            Some(end) if end <= self.buf.len() => end,
            _ => {
                self.pos = saved;
                return Err(ProtoError::BufferTooSmall);
            }
        };
        self.buf[start..end].copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Ok(())
    }

    /// Writes a tagged IEEE-754 little-endian `f64` (`double`) field.
    pub fn write_f64(&mut self, field: u32, v: f64) -> Result<(), ProtoError> {
        self.write_fixed64(field, v.to_bits())
    }

    /// Writes a tagged length-delimited byte slice.
    pub fn write_bytes(&mut self, field: u32, data: &[u8]) -> Result<(), ProtoError> {
        let saved = self.pos;
        let n = encode_tag(field, WireType::Bytes, &mut self.buf[self.pos..])?;
        self.pos += n;
        let m = match encode_varint(data.len() as u64, &mut self.buf[self.pos..]) {
            Ok(m) => m,
            Err(err) => {
                self.pos = saved;
                return Err(err);
            }
        };
        let start = self.pos + m;
        let end = match start.checked_add(data.len()) {
            Some(end) if end <= self.buf.len() => end,
            _ => {
                self.pos = saved;
                return Err(ProtoError::BufferTooSmall);
            }
        };
        self.buf[start..end].copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    /// Writes a tagged length-delimited UTF-8 string field.
    pub fn write_str(&mut self, field: u32, s: &str) -> Result<(), ProtoError> {
        self.write_bytes(field, s.as_bytes())
    }
}
