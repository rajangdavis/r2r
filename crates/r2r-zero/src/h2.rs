//! RFC 9113 HTTP/2 (h2) frame codec, a bounded no-alloc HPACK-lite codec,
//! and gRPC 5-byte length-prefixed framing for the r2r TCB.
//!
//! The crate root already declares #![no_std] and #![forbid(unsafe_code)];
//! every routine here is a pure, slice-based function over caller buffers.

/// RFC 9113 client connection preface.
pub const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Default frame payload cap (16 KiB, the HTTP/2 initial SETTINGS value).
pub const MAX_H2_FRAME_PAYLOAD: usize = 16_384;
/// Hard frame payload cap accepted by this codec (RFC 9113 24-bit max: 2^24 - 1).
pub const MAX_H2_FRAME_PAYLOAD_HARD: usize = 0x00FF_FFFF;
/// Maximum number of decoded HPACK header fields.
pub const MAX_H2_HEADERS: usize = 64;
/// Fixed HTTP/2 frame header length.
pub const H2_FRAME_HEADER_LEN: usize = 9;
/// Fixed gRPC length-prefix size.
pub const GRPC_FRAME_HEADER_LEN: usize = 5;

pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;

pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;

/// Error type for all h2 codec operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2Error {
    Truncated,
    BufferTooSmall,
    FrameTooLarge,
    IntegerOverflow,
    InvalidFrame,
    InvalidIndex,
    HeaderCountExceeded,
    HuffmanUnsupported,
    UnsupportedRepresentation,
    UnsupportedCompression,
}

/// HTTP/2 frame header: 24-bit length, type, flags, R-bit and 31-bit stream id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2FrameHeader {
    pub length: u32,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
}

/// A decoded HPACK header field borrowing either the input block or the static table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2HeaderField<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

/// gRPC status codes carried in trailing grpc-status metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcStatus {
    Ok = 0,
    InvalidArgument = 3,
    PermissionDenied = 7,
    Unimplemented = 12,
    Internal = 13,
    Unauthenticated = 16,
}

impl GrpcStatus {
    pub const fn from_u32(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            3 => Self::InvalidArgument,
            7 => Self::PermissionDenied,
            12 => Self::Unimplemented,
            13 => Self::Internal,
            16 => Self::Unauthenticated,
            _ => return None,
        })
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Encodes an HTTP/2 frame header into a 9-byte buffer.
pub fn encode_frame_header(header: &H2FrameHeader, out: &mut [u8; H2_FRAME_HEADER_LEN]) -> Result<(), H2Error> {
    if header.length as usize > MAX_H2_FRAME_PAYLOAD_HARD {
        return Err(H2Error::FrameTooLarge);
    }
    let len = header.length & 0x00FF_FFFF;
    out[0] = ((len >> 16) & 0xFF) as u8;
    out[1] = ((len >> 8) & 0xFF) as u8;
    out[2] = (len & 0xFF) as u8;
    out[3] = header.frame_type;
    out[4] = header.flags;
    let sid = header.stream_id & 0x7FFF_FFFF;
    out[5] = ((sid >> 24) & 0xFF) as u8;
    out[6] = ((sid >> 16) & 0xFF) as u8;
    out[7] = ((sid >> 8) & 0xFF) as u8;
    out[8] = (sid & 0xFF) as u8;
    Ok(())
}

/// Decodes a 9-byte HTTP/2 frame header, masking the reserved stream-id bit.
pub fn decode_frame_header(input: &[u8]) -> Result<(H2FrameHeader, usize), H2Error> {
    if input.len() < H2_FRAME_HEADER_LEN {
        return Err(H2Error::Truncated);
    }
    let length = ((input[0] as u32) << 16) | ((input[1] as u32) << 8) | input[2] as u32;
    if length as usize > MAX_H2_FRAME_PAYLOAD_HARD {
        return Err(H2Error::FrameTooLarge);
    }
    let stream_id = (((input[5] as u32) << 24)
        | ((input[6] as u32) << 16)
        | ((input[7] as u32) << 8)
        | input[8] as u32)
        & 0x7FFF_FFFF;
    Ok((
        H2FrameHeader {
            length,
            frame_type: input[3],
            flags: input[4],
            stream_id,
        },
        H2_FRAME_HEADER_LEN,
    ))
}

/// RFC 7541 static table (1-based indices 1..=61).
pub const HPACK_STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""), (b":method", b"GET"), (b":method", b"POST"), (b":path", b"/"), (b":path", b"/index.html"),
    (b":scheme", b"http"), (b":scheme", b"https"), (b":status", b"200"), (b":status", b"204"), (b":status", b"206"),
    (b":status", b"304"), (b":status", b"400"), (b":status", b"404"), (b":status", b"500"), (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"), (b"accept-language", b""), (b"accept-ranges", b""), (b"accept", b""), (b"access-control-allow-origin", b""),
    (b"age", b""), (b"allow", b""), (b"authorization", b""), (b"cache-control", b""), (b"content-disposition", b""),
    (b"content-encoding", b""), (b"content-language", b""), (b"content-length", b""), (b"content-location", b""), (b"content-range", b""),
    (b"content-type", b""), (b"cookie", b""), (b"date", b""), (b"etag", b""), (b"expect", b""),
    (b"expires", b""), (b"from", b""), (b"host", b""), (b"if-match", b""), (b"if-modified-since", b""),
    (b"if-none-match", b""), (b"if-range", b""), (b"if-unmodified-since", b""), (b"last-modified", b""), (b"link", b""),
    (b"location", b""), (b"max-forwards", b""), (b"proxy-authenticate", b""), (b"proxy-authorization", b""), (b"range", b""),
    (b"referer", b""), (b"refresh", b""), (b"retry-after", b""), (b"server", b""), (b"set-cookie", b""),
    (b"strict-transport-security", b""), (b"transfer-encoding", b""), (b"user-agent", b""), (b"vary", b""), (b"via", b""),
    (b"www-authenticate", b""),
];

/// Looks up a 1-based static-table entry.
pub fn hpack_static_get(index: usize) -> Option<(&'static [u8], &'static [u8])> {
    if index == 0 || index > HPACK_STATIC_TABLE.len() {
        return None;
    }
    Some(HPACK_STATIC_TABLE[index - 1])
}

/// Finds the 1-based static-table index whose name and value both match exactly.
pub fn hpack_static_find(name: &[u8], value: &[u8]) -> Option<usize> {
    HPACK_STATIC_TABLE
        .iter()
        .position(|(n, v)| *n == name && *v == value)
        .map(|i| i + 1)
}

/// Strips RFC 9113 PADDED (DATA/HEADERS) and PRIORITY (HEADERS only) safely.
pub fn strip_h2_frame_payload(frame_type: u8, flags: u8, payload: &[u8]) -> Result<&[u8], H2Error> {
    let (mut start, mut end) = (0usize, payload.len());
    if (frame_type == FRAME_DATA || frame_type == FRAME_HEADERS) && (flags & FLAG_PADDED != 0) {
        let pad = *payload.first().ok_or(H2Error::InvalidFrame)? as usize;
        if pad >= payload.len() { return Err(H2Error::InvalidFrame); }
        start = 1;
        end = payload.len() - pad;
    }
    if frame_type == FRAME_HEADERS && (flags & FLAG_PRIORITY != 0) {
        let next = start.checked_add(5).ok_or(H2Error::InvalidFrame)?;
        if end < next { return Err(H2Error::InvalidFrame); }
        start = next;
    }
    payload.get(start..end).ok_or(H2Error::InvalidFrame)
}

/// Encodes an RFC 7541 prefixed integer into out, returning bytes written.
pub fn encode_hpack_prefixed_int(out: &mut [u8], first: u8, prefix_bits: u8, value: usize) -> Result<usize, H2Error> {
    if !(1..=8).contains(&prefix_bits) { return Err(H2Error::InvalidFrame); }
    if out.is_empty() { return Err(H2Error::BufferTooSmall); }
    let max = (1usize << prefix_bits) - 1;
    if value < max { out[0] = first | (value as u8); return Ok(1); }
    out[0] = first | (max as u8);
    let (mut rest, mut i) = (value - max, 1usize);
    while rest >= 0x80 {
        if i >= out.len() { return Err(H2Error::BufferTooSmall); }
        out[i] = ((rest & 0x7F) as u8) | 0x80;
        rest >>= 7;
        i += 1;
    }
    if i >= out.len() { return Err(H2Error::BufferTooSmall); }
    out[i] = rest as u8;
    Ok(i + 1)
}

/// Decodes an RFC 7541 prefixed integer from input[0], returning (value, bytes read).
pub fn decode_hpack_prefixed_int(input: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    if !(1..=8).contains(&prefix_bits) { return Err(H2Error::InvalidFrame); }
    let first = *input.first().ok_or(H2Error::Truncated)?;
    let max = (1usize << prefix_bits) - 1;
    let masked = (first as usize) & max;
    if masked < max { return Ok((masked, 1)); }
    let (mut value, mut shift, mut i) = (max, 0u32, 1usize);
    loop {
        let byte = *input.get(i).ok_or(H2Error::Truncated)?;
        i += 1;
        let low = (byte & 0x7F) as usize;
        let mult = 1usize.checked_shl(shift).ok_or(H2Error::IntegerOverflow)?;
        let add = low.checked_mul(mult).ok_or(H2Error::IntegerOverflow)?;
        value = value.checked_add(add).ok_or(H2Error::IntegerOverflow)?;
        if byte & 0x80 == 0 { return Ok((value, i)); }
        shift += 7;
        if i > 10 { return Err(H2Error::IntegerOverflow); }
    }
}

/// Encodes an HPACK string literal without Huffman coding.
pub fn encode_hpack_string(out: &mut [u8], value: &[u8]) -> Result<usize, H2Error> {
    let mut n = encode_hpack_prefixed_int(out, 0x00, 7, value.len())?;
    let end = n.checked_add(value.len()).ok_or(H2Error::IntegerOverflow)?;
    let slot = out.get_mut(n..end).ok_or(H2Error::BufferTooSmall)?;
    slot.copy_from_slice(value);
    n = end;
    Ok(n)
}

fn decode_hpack_string(input: &[u8]) -> Result<(&[u8], usize), H2Error> {
    let first = *input.first().ok_or(H2Error::Truncated)?;
    if first & 0x80 != 0 {
        return Err(H2Error::HuffmanUnsupported);
    }
    let (len, n) = decode_hpack_prefixed_int(input, 7)?;
    let end = n.checked_add(len).ok_or(H2Error::IntegerOverflow)?;
    let slice = input.get(n..end).ok_or(H2Error::Truncated)?;
    Ok((slice, end))
}

fn take_hpack_string<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a [u8], H2Error> {
    let tail = input.get(*pos..).ok_or(H2Error::Truncated)?;
    let (slice, used) = decode_hpack_string(tail)?;
    *pos += used;
    Ok(slice)
}

/// Encodes an indexed header field (0x80 | index).
pub fn hpack_encode_indexed(out: &mut [u8], index: usize) -> Result<usize, H2Error> {
    if index == 0 {
        return Err(H2Error::InvalidIndex);
    }
    encode_hpack_prefixed_int(out, 0x80, 7, index)
}

/// Encodes a literal header field without indexing, carrying a literal name (0x00).
pub fn hpack_encode_literal(
    out: &mut [u8],
    name: &[u8],
    value: &[u8],
) -> Result<usize, H2Error> {
    let mut n = encode_hpack_prefixed_int(out, 0x00, 4, 0)?;
    n += encode_hpack_string(&mut out[n..], name)?;
    n += encode_hpack_string(&mut out[n..], value)?;
    Ok(n)
}

/// Encodes a literal header field without indexing with an indexed name (0x10).
pub fn hpack_encode_literal_indexed_name(
    out: &mut [u8],
    name_index: usize,
    value: &[u8],
) -> Result<usize, H2Error> {
    if name_index == 0 {
        return Err(H2Error::InvalidIndex);
    }
    let mut n = encode_hpack_prefixed_int(out, 0x10, 4, name_index)?;
    n += encode_hpack_string(&mut out[n..], value)?;
    Ok(n)
}

/// Encodes one header field: indexed when an exact static match exists, literal otherwise.
pub fn hpack_encode_header(out: &mut [u8], name: &[u8], value: &[u8]) -> Result<usize, H2Error> {
    if let Some(index) = hpack_static_find(name, value) {
        return hpack_encode_indexed(out, index);
    }
    hpack_encode_literal(out, name, value)
}

/// Decodes a bounded HPACK-lite header block into out, returning the field count.
pub fn hpack_decode_headers<'a>(
    input: &'a [u8],
    out: &mut [H2HeaderField<'a>],
) -> Result<usize, H2Error> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < input.len() {
        if count >= out.len() || count >= MAX_H2_HEADERS {
            return Err(H2Error::HeaderCountExceeded);
        }
        let first = input[pos];
        if first & 0xE0 == 0x20 {
            if count != 0 { return Err(H2Error::UnsupportedRepresentation); }
            let (size, used) = decode_hpack_prefixed_int(&input[pos..], 5)?;
            if size != 0 { return Err(H2Error::UnsupportedRepresentation); }
            pos += used;
            continue;
        }
        let (name, value, consumed) = if first & 0x80 != 0 {
            let (index, used) = decode_hpack_prefixed_int(&input[pos..], 7)?;
            let (n, v) = hpack_static_get(index).ok_or(H2Error::InvalidIndex)?;
            (n, v, used)
        } else if first & 0x40 != 0 {
            return Err(H2Error::UnsupportedRepresentation);
        } else {
            let (index, used) = decode_hpack_prefixed_int(&input[pos..], 4)?;
            let mut p = pos + used;
            let n: &'a [u8] = if index == 0 {
                take_hpack_string(input, &mut p)?
            } else {
                hpack_static_get(index).ok_or(H2Error::InvalidIndex)?.0
            };
            let v = take_hpack_string(input, &mut p)?;
            (n, v, p - pos)
        };
        out[count] = H2HeaderField { name, value };
        count += 1;
        pos += consumed;
    }
    Ok(count)
}

/// Encodes a gRPC length-prefixed message (compressed=0, big-endian length).
pub fn encode_grpc_frame(out: &mut [u8], message: &[u8]) -> Result<usize, H2Error> {
    let len = u32::try_from(message.len()).map_err(|_| H2Error::FrameTooLarge)?;
    let end = GRPC_FRAME_HEADER_LEN
        .checked_add(message.len())
        .ok_or(H2Error::IntegerOverflow)?;
    let slot = out.get_mut(..end).ok_or(H2Error::BufferTooSmall)?;
    slot[0] = 0;
    slot[1] = ((len >> 24) & 0xFF) as u8;
    slot[2] = ((len >> 16) & 0xFF) as u8;
    slot[3] = ((len >> 8) & 0xFF) as u8;
    slot[4] = (len & 0xFF) as u8;
    slot[GRPC_FRAME_HEADER_LEN..].copy_from_slice(message);
    Ok(end)
}

/// Decodes one gRPC length-prefixed message, returning (message, bytes consumed).
pub fn decode_grpc_frame(input: &[u8]) -> Result<(&[u8], usize), H2Error> {
    if input.len() < GRPC_FRAME_HEADER_LEN {
        return Err(H2Error::Truncated);
    }
    if input[0] != 0 {
        return Err(H2Error::UnsupportedCompression);
    }
    let len = ((input[1] as usize) << 24)
        | ((input[2] as usize) << 16)
        | ((input[3] as usize) << 8)
        | input[4] as usize;
    if len > MAX_H2_FRAME_PAYLOAD_HARD {
        return Err(H2Error::FrameTooLarge);
    }
    let end = GRPC_FRAME_HEADER_LEN
        .checked_add(len)
        .ok_or(H2Error::IntegerOverflow)?;
    let message = input.get(GRPC_FRAME_HEADER_LEN..end).ok_or(H2Error::Truncated)?;
    Ok((message, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preface_is_rfc9113() {
        assert_eq!(H2_CLIENT_PREFACE.len(), 24);
        assert_eq!(&H2_CLIENT_PREFACE[..3], b"PRI");
        assert_eq!(&H2_CLIENT_PREFACE[18..], b"SM\r\n\r\n");
    }

    #[test]
    fn frame_header_round_trip() {
        let header = H2FrameHeader {
            length: 0x010203,
            frame_type: FRAME_HEADERS,
            flags: FLAG_END_HEADERS,
            stream_id: 7,
        };
        let mut buf = [0u8; H2_FRAME_HEADER_LEN];
        encode_frame_header(&header, &mut buf).unwrap();
        let (decoded, used) = decode_frame_header(&buf).unwrap();
        assert_eq!(used, H2_FRAME_HEADER_LEN);
        assert_eq!(decoded, header);
    }

    #[test]
    fn reserved_bit_is_masked() {
        let header = H2FrameHeader {
            length: 0,
            frame_type: FRAME_PING,
            flags: 0,
            stream_id: 0x8000_0001,
        };
        let mut buf = [0u8; H2_FRAME_HEADER_LEN];
        encode_frame_header(&header, &mut buf).unwrap();
        let (decoded, _) = decode_frame_header(&buf).unwrap();
        assert_eq!(decoded.stream_id, 1);
    }

    #[test]
    fn oversized_frame_rejected() {
        let header = H2FrameHeader {
            length: (MAX_H2_FRAME_PAYLOAD_HARD + 1) as u32,
            frame_type: FRAME_DATA,
            flags: 0,
            stream_id: 1,
        };
        let mut buf = [0u8; H2_FRAME_HEADER_LEN];
        assert_eq!(
            encode_frame_header(&header, &mut buf),
            Err(H2Error::FrameTooLarge)
        );
    }

    #[test]
    fn truncated_header_rejected() {
        assert_eq!(decode_frame_header(&[0u8; 8]), Err(H2Error::Truncated));
    }

    #[test]
    fn hpack_prefixed_int_round_trip() {
        let mut buf = [0u8; 8];
        let n = encode_hpack_prefixed_int(&mut buf, 0x80, 7, 300).unwrap();
        let (value, used) = decode_hpack_prefixed_int(&buf[..n], 7).unwrap();
        assert_eq!(value, 300);
        assert_eq!(used, n);
    }

    #[test]
    fn hpack_indexed_round_trip() {
        let mut buf = [0u8; 8];
        let n = hpack_encode_indexed(&mut buf, 3).unwrap();
        assert_eq!(&buf[..n], &[0x83]);
        let mut out = [H2HeaderField { name: b"", value: b"" }; 4];
        let count = hpack_decode_headers(&buf[..n], &mut out).unwrap();
        assert_eq!(count, 1);
        assert_eq!(out[0].name, b":method");
        assert_eq!(out[0].value, b"POST");
    }

    #[test]
    fn hpack_literal_round_trip() {
        let mut buf = [0u8; 128];
        let n = hpack_encode_header(&mut buf, b"content-type", b"application/grpc").unwrap();
        let mut out = [H2HeaderField { name: b"", value: b"" }; 4];
        let count = hpack_decode_headers(&buf[..n], &mut out).unwrap();
        assert_eq!(count, 1);
        assert_eq!(out[0].name, b"content-type");
        assert_eq!(out[0].value, b"application/grpc");
    }

    #[test]
    fn hpack_literal_indexed_name_round_trip() {
        let mut buf = [0u8; 64];
        let n = hpack_encode_literal_indexed_name(&mut buf, 31, b"application/grpc").unwrap();
        let mut out = [H2HeaderField { name: b"", value: b"" }; 2];
        let count = hpack_decode_headers(&buf[..n], &mut out).unwrap();
        assert_eq!(count, 1);
        assert_eq!(out[0].name, b"content-type");
        assert_eq!(out[0].value, b"application/grpc");
    }

    #[test]
    fn huffman_literal_rejected() {
        let block = [0x00u8, 0x81, b'a', 0x01, b'b'];
        let mut out = [H2HeaderField { name: b"", value: b"" }; 2];
        assert_eq!(
            hpack_decode_headers(&block, &mut out),
            Err(H2Error::HuffmanUnsupported)
        );
    }

    #[test]
    fn header_count_capped() {
        let block = [0x82u8; MAX_H2_HEADERS + 1];
        let mut out = [H2HeaderField { name: b"", value: b"" }; MAX_H2_HEADERS];
        assert_eq!(
            hpack_decode_headers(&block, &mut out),
            Err(H2Error::HeaderCountExceeded)
        );
    }

    #[test]
    fn hpack_truncated_value_rejected() {
        let block = [0x00u8, 0x01, b'a', 0x05, b'b'];
        let mut out = [H2HeaderField { name: b"", value: b"" }; 2];
        assert_eq!(
            hpack_decode_headers(&block, &mut out),
            Err(H2Error::Truncated)
        );
    }

    #[test]
    fn grpc_frame_round_trip() {
        let mut buf = [0u8; 32];
        let n = encode_grpc_frame(&mut buf, b"hello").unwrap();
        assert_eq!(n, 10);
        assert_eq!(&buf[..5], &[0, 0, 0, 0, 5]);
        let (message, used) = decode_grpc_frame(&buf[..n]).unwrap();
        assert_eq!(message, b"hello");
        assert_eq!(used, n);
    }

    #[test]
    fn grpc_compressed_rejected() {
        let mut buf = [0u8; 16];
        let n = encode_grpc_frame(&mut buf, b"abc").unwrap();
        buf[0] = 1;
        assert_eq!(
            decode_grpc_frame(&buf[..n]),
            Err(H2Error::UnsupportedCompression)
        );
    }

    #[test]
    fn grpc_truncated_rejected() {
        assert_eq!(decode_grpc_frame(&[0u8; 4]), Err(H2Error::Truncated));
        let mut buf = [0u8; 16];
        let n = encode_grpc_frame(&mut buf, b"abcdef").unwrap();
        assert_eq!(decode_grpc_frame(&buf[..n - 1]), Err(H2Error::Truncated));
    }

    #[test]
    fn grpc_status_round_trip() {
        for code in [0u32, 3, 7, 12, 13, 16] {
            assert_eq!(GrpcStatus::from_u32(code).map(GrpcStatus::as_u32), Some(code));
        }
        assert_eq!(GrpcStatus::from_u32(99), None);
    }

    #[test]
    fn adversarial_h2_bounds_and_padding() {
        let mut hb = [0u8; H2_FRAME_HEADER_LEN];
        let bad = H2FrameHeader { length: 0x0100_0000, frame_type: FRAME_DATA, flags: 0, stream_id: 1 };
        assert_eq!(encode_frame_header(&bad, &mut hb), Err(H2Error::FrameTooLarge));
        let ovf = [0x7Fu8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7E];
        assert_eq!(decode_hpack_prefixed_int(&ovf, 7), Err(H2Error::IntegerOverflow));
        assert_eq!(decode_hpack_prefixed_int(&[0x01], 0), Err(H2Error::InvalidFrame));
        assert_eq!(encode_hpack_prefixed_int(&mut hb, 0, 9, 1), Err(H2Error::InvalidFrame));
        let mut out = [H2HeaderField { name: b"", value: b"" }; 2];
        assert_eq!(hpack_decode_headers(&[0x20, 0x83], &mut out), Ok(1));
        assert_eq!(hpack_decode_headers(&[0x21, 0x83], &mut out), Err(H2Error::UnsupportedRepresentation));
        assert_eq!(hpack_decode_headers(&[0x83, 0x20], &mut out), Err(H2Error::UnsupportedRepresentation));
        assert_eq!(strip_h2_frame_payload(FRAME_DATA, FLAG_PADDED, &[]), Err(H2Error::InvalidFrame));
        assert_eq!(strip_h2_frame_payload(FRAME_DATA, FLAG_PADDED, &[3, 1, 2]), Err(H2Error::InvalidFrame));
        assert_eq!(strip_h2_frame_payload(FRAME_DATA, FLAG_PADDED | FLAG_PRIORITY, &[1, b'x', b'y', 0]), Ok(&b"xy"[..]));
        assert_eq!(strip_h2_frame_payload(FRAME_HEADERS, FLAG_PRIORITY, &[0, 0, 0, 0]), Err(H2Error::InvalidFrame));
        assert_eq!(strip_h2_frame_payload(FRAME_HEADERS, FLAG_PRIORITY, &[0, 0, 0, 0, 1, 0x83]), Ok(&[0x83][..]));
    }
}
