//! Zero-allocation wire primitives: IEEE 802.3 CRC-32, FNV-1a-64,
//! canonical ULEB128 varints, and bounded `R2R1` frame encoding/decoding.

use core::fmt;

/// Four-byte magic prefix for `R2R1` framed records.
pub const R2R1_MAGIC: [u8; 4] = *b"R2R1";

/// Protocol version byte for `R2R1` frames.
pub const R2R1_VERSION: u8 = 1;

/// Maximum permitted payload length (16 MiB) for an `R2R1` frame.
pub const R2R1_MAX_PAYLOAD: usize = 16 * 1024 * 1024;

const CRC32_POLY: u32 = 0xEDB8_8320;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01B3;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Errors produced by canonical varint and `R2R1` frame codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    BufferTooSmall,
    Truncated,
    NonCanonicalVarint,
    VarintOverflow,
    BadMagic,
    UnsupportedVersion,
    PayloadTooLarge,
    BadChecksum,
    TrailingBytes,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::BufferTooSmall => "output buffer too small",
            Self::Truncated => "truncated wire input",
            Self::NonCanonicalVarint => "non-canonical varint encoding",
            Self::VarintOverflow => "varint exceeds u64 range",
            Self::BadMagic => "invalid R2R1 magic header",
            Self::UnsupportedVersion => "unsupported R2R1 protocol version",
            Self::PayloadTooLarge => "R2R1 payload exceeds maximum bound",
            Self::BadChecksum => "R2R1 CRC-32 checksum mismatch",
            Self::TrailingBytes => "unexpected trailing bytes after frame",
        };
        f.write_str(msg)
    }
}

/// Computes the standard IEEE 802.3 CRC-32 (reflected polynomial `0xEDB8_8320`).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < data.len() {
        let idx = ((crc ^ u32::from(data[i])) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
        i += 1;
    }
    !crc
}

/// Streaming 64-bit FNV-1a hasher supporting forward and reverse byte updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fnv1a64 {
    state: u64,
}

impl Fnv1a64 {
    /// Initializes an FNV-1a-64 hasher with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Absorbs `data` in forward byte order.
    pub fn update(&mut self, data: &[u8]) {
        let mut i = 0;
        while i < data.len() {
            self.state ^= u64::from(data[i]);
            self.state = self.state.wrapping_mul(FNV1A_64_PRIME);
            i += 1;
        }
    }

    /// Absorbs `data` in reverse byte order without allocating.
    pub fn update_rev(&mut self, data: &[u8]) {
        let mut i = data.len();
        while i > 0 {
            i -= 1;
            self.state ^= u64::from(data[i]);
            self.state = self.state.wrapping_mul(FNV1A_64_PRIME);
        }
    }

    /// Returns the finalized 64-bit FNV-1a hash value.
    pub const fn finish(self) -> u64 {
        self.state
    }
}

/// Computes a one-shot 64-bit FNV-1a hash with caller-supplied `seed`.
pub fn fnv1a_64(seed: u64, data: &[u8]) -> u64 {
    let mut hasher = Fnv1a64::new(seed);
    hasher.update(data);
    hasher.finish()
}

/// Encodes `value` as canonical minimal-length ULEB128 into `out`.
/// Returns the number of bytes written (`1..=10`).
pub fn encode_uleb128(mut value: u64, out: &mut [u8]) -> Result<usize, WireError> {
    let mut idx = 0;
    loop {
        if idx >= out.len() {
            return Err(WireError::BufferTooSmall);
        }
        let low = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out[idx] = low;
            return Ok(idx + 1);
        }
        out[idx] = low | 0x80;
        idx += 1;
    }
}

/// Decodes a canonical ULEB128 `u64` from `input`, returning `(value, bytes_consumed)`.
///
/// Rejects overlong (non-canonical) encodings with `WireError::NonCanonicalVarint`
/// and values exceeding `u64::MAX` with `WireError::VarintOverflow`.
pub fn decode_uleb128(input: &[u8]) -> Result<(u64, usize), WireError> {
    let mut value = 0u64;
    let mut i = 0usize;

    while i < 10 {
        if i >= input.len() {
            return Err(WireError::Truncated);
        }
        let byte = input[i];

        if i == 9 {
            if (byte & 0x80) != 0 || byte > 0x01 {
                return Err(WireError::VarintOverflow);
            }
            if byte == 0x00 {
                return Err(WireError::NonCanonicalVarint);
            }
            value |= 1u64 << 63;
            return Ok((value, 10));
        }

        let low = u64::from(byte & 0x7F);
        if (byte & 0x80) == 0 {
            if i > 0 && byte == 0 {
                return Err(WireError::NonCanonicalVarint);
            }
            value |= low << (i * 7);
            return Ok((value, i + 1));
        }

        value |= low << (i * 7);
        i += 1;
    }

    Err(WireError::VarintOverflow)
}

/// Encodes an `R2R1` frame into `out`, returning total bytes written.
///
/// Wire layout:
/// `R2R1` (4) || version `1` (1) || `flags` (1) || `uleb128(payload.len())`
/// || `payload` || `crc32(header..payload_end).to_be_bytes()` (4).
pub fn encode_r2r1_frame(flags: u8, payload: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    if payload.len() > R2R1_MAX_PAYLOAD {
        return Err(WireError::PayloadTooLarge);
    }

    let mut len_buf = [0u8; 10];
    let len_size = encode_uleb128(payload.len() as u64, &mut len_buf)?;

    let header_len = 6 + len_size;
    let payload_end = header_len
        .checked_add(payload.len())
        .ok_or(WireError::PayloadTooLarge)?;
    let total_len = payload_end
        .checked_add(4)
        .ok_or(WireError::PayloadTooLarge)?;

    if out.len() < total_len {
        return Err(WireError::BufferTooSmall);
    }

    out[0..4].copy_from_slice(&R2R1_MAGIC);
    out[4] = R2R1_VERSION;
    out[5] = flags;
    out[6..header_len].copy_from_slice(&len_buf[..len_size]);
    out[header_len..payload_end].copy_from_slice(payload);

    let checksum = crc32(&out[..payload_end]);
    out[payload_end..total_len].copy_from_slice(&checksum.to_be_bytes());
    Ok(total_len)
}

/// Decodes and authenticates an `R2R1` frame from the prefix of `input`.
///
/// Returns `(flags, payload_slice, bytes_consumed)`.
pub fn decode_r2r1_frame<'a>(input: &'a [u8]) -> Result<(u8, &'a [u8], usize), WireError> {
    if input.len() < 4 {
        return Err(WireError::Truncated);
    }
    if input[0..4] != R2R1_MAGIC {
        return Err(WireError::BadMagic);
    }
    if input.len() < 6 {
        return Err(WireError::Truncated);
    }
    if input[4] != R2R1_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let flags = input[5];

    let (payload_len_u64, len_size) = decode_uleb128(&input[6..])?;
    if payload_len_u64 > R2R1_MAX_PAYLOAD as u64 {
        return Err(WireError::PayloadTooLarge);
    }
    let payload_len = payload_len_u64 as usize;

    let header_len = 6 + len_size;
    let payload_end = header_len
        .checked_add(payload_len)
        .ok_or(WireError::PayloadTooLarge)?;
    let total_len = payload_end
        .checked_add(4)
        .ok_or(WireError::PayloadTooLarge)?;

    if input.len() < total_len {
        return Err(WireError::Truncated);
    }

    let expected_crc = u32::from_be_bytes([
        input[payload_end],
        input[payload_end + 1],
        input[payload_end + 2],
        input[payload_end + 3],
    ]);
    let actual_crc = crc32(&input[..payload_end]);
    if actual_crc != expected_crc {
        return Err(WireError::BadChecksum);
    }

    Ok((flags, &input[header_len..payload_end], total_len))
}
