use r2r_zero::proto::{
    decode_tag, decode_varint, encode_tag, encode_varint, tag_len, varint_len, zigzag_decode_i32,
    zigzag_decode_i64, zigzag_encode_i32, zigzag_encode_i64, ProtoError, ProtoReader, ProtoWriter,
    WireType, MAX_PROTO_DEPTH,
};
use r2r_zero::encode_uleb128;

#[test]
fn varint_roundtrip_canonical_and_boundaries() {
    let values = [
        0u64,
        1,
        127,
        128,
        255,
        16_383,
        16_384,
        (1 << 21) - 1,
        1 << 21,
        u32::MAX as u64,
        i64::MAX as u64,
        (1 << 63),
        u64::MAX,
    ];
    for &v in &values {
        let mut buf = [0u8; 10];
        let mut ref_buf = [0u8; 10];
        let n = encode_varint(v, &mut buf).expect("encode_varint");
        let ref_n = encode_uleb128(v, &mut ref_buf).expect("encode_uleb128");
        assert_eq!(n, varint_len(v));
        assert_eq!(n, ref_n);
        assert_eq!(&buf[..n], &ref_buf[..ref_n]);
        let (decoded, consumed) = decode_varint(&buf[..n]).expect("decode_varint");
        assert_eq!(decoded, v);
        assert_eq!(consumed, n);
        let mut short = [0u8; 10];
        assert_eq!(encode_varint(v, &mut short[..n - 1]), Err(ProtoError::BufferTooSmall));
    }
    assert_eq!(encode_varint(0, &mut []), Err(ProtoError::BufferTooSmall));
}

#[test]
fn decode_varint_accepts_non_canonical_and_negative_twos_complement() {
    // Non-canonical overlong zeros and small ints
    assert_eq!(decode_varint(&[0x80, 0x00]), Ok((0, 2)));
    assert_eq!(decode_varint(&[0x81, 0x00]), Ok((1, 2)));
    assert_eq!(decode_varint(&[0x80, 0x80, 0x80, 0x00]), Ok((0, 4)));
    assert_eq!(
        decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
        Ok((0, 10))
    );
    // 10-byte negative int32/int64 two's complement (-1, -2, i64::MIN)
    let neg_one = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    assert_eq!(decode_varint(&neg_one), Ok((u64::MAX, 10)));
    let neg_two = [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    assert_eq!(decode_varint(&neg_two), Ok(((-2i64) as u64, 10)));
    let i64_min = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    assert_eq!(decode_varint(&i64_min), Ok((i64::MIN as u64, 10)));
}

#[test]
fn decode_varint_rejects_truncated_and_overflow() {
    assert_eq!(decode_varint(&[]), Err(ProtoError::Truncated));
    assert_eq!(decode_varint(&[0x80]), Err(ProtoError::Truncated));
    assert_eq!(decode_varint(&[0x80; 9]), Err(ProtoError::Truncated));
    assert_eq!(
        decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]),
        Err(ProtoError::VarintOverflow)
    );
    assert_eq!(
        decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7F]),
        Err(ProtoError::VarintOverflow)
    );
    assert_eq!(
        decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
        Err(ProtoError::VarintOverflow)
    );
}

#[test]
fn zigzag_i32_and_i64_vectors() {
    let i32_cases = [
        (0i32, 0u32),
        (-1, 1),
        (1, 2),
        (-2, 3),
        (2, 4),
        (i32::MAX, u32::MAX - 1),
        (i32::MIN, u32::MAX),
    ];
    for &(signed, encoded) in &i32_cases {
        assert_eq!(zigzag_encode_i32(signed), encoded);
        assert_eq!(zigzag_decode_i32(encoded), signed);
    }
    let i64_cases = [
        (0i64, 0u64),
        (-1, 1),
        (1, 2),
        (-2, 3),
        (i64::MAX, u64::MAX - 1),
        (i64::MIN, u64::MAX),
    ];
    for &(signed, encoded) in &i64_cases {
        assert_eq!(zigzag_encode_i64(signed), encoded);
        assert_eq!(zigzag_decode_i64(encoded), signed);
    }
}

#[test]
fn wire_type_and_tag_codec_boundaries() {
    for (raw, expected) in [
        (0u8, Some(WireType::Varint)),
        (1, Some(WireType::Fixed64)),
        (2, Some(WireType::Bytes)),
        (3, None),
        (4, None),
        (5, Some(WireType::Fixed32)),
        (6, None),
        (7, None),
        (255, None),
    ] {
        assert_eq!(WireType::from_u8(raw), expected);
        if let Some(wt) = expected {
            assert_eq!(wt.as_u8(), raw);
        }
    }

    let valid_fields = [1u32, 15, 16, 18_999, 20_000, 536_870_911];
    let wire_types = [WireType::Varint, WireType::Fixed64, WireType::Bytes, WireType::Fixed32];
    for &field in &valid_fields {
        for &wt in &wire_types {
            let mut buf = [0u8; 8];
            let n = encode_tag(field, wt, &mut buf).expect("encode_tag");
            assert_eq!(n, tag_len(field));
            assert_eq!(decode_tag(&buf[..n]), Ok((field, wt, n)));
        }
    }

    let mut buf = [0u8; 8];
    for bad in [0u32, 19_000, 19_500, 19_999, 536_870_912, u32::MAX] {
        assert_eq!(encode_tag(bad, WireType::Varint, &mut buf), Err(ProtoError::InvalidFieldNumber));
    }
    assert_eq!(decode_tag(&[0x00]), Err(ProtoError::InvalidFieldNumber));
    let n = encode_varint(536_870_912u64 << 3, &mut buf).unwrap();
    assert_eq!(decode_tag(&buf[..n]), Err(ProtoError::InvalidFieldNumber));
    for bad_wt in [3u64, 4, 6, 7] {
        let n = encode_varint((1u64 << 3) | bad_wt, &mut buf).unwrap();
        assert_eq!(decode_tag(&buf[..n]), Err(ProtoError::InvalidWireType));
    }
    // Wire spec allows decoding field numbers in 19000..=19999 (e.g., to skip)
    let n = encode_varint((19_000u64 << 3) | 2, &mut buf).unwrap();
    assert_eq!(decode_tag(&buf[..n]), Ok((19_000, WireType::Bytes, n)));
}

#[test]
fn writer_and_reader_full_roundtrip_and_skip() {
    let mut sub_buf = [0u8; 64];
    let mut sub_w = ProtoWriter::new(&mut sub_buf);
    sub_w.write_str(1, "otlp-span").unwrap();
    sub_w.write_varint(2, 42).unwrap();
    let sub_len = sub_w.written();
    let sub_bytes = sub_w.as_slice();

    let mut buf = [0u8; 256];
    let mut w = ProtoWriter::new(&mut buf);
    w.write_varint(1, 0xDEAD_BEEF_CAFE_BABEu64).unwrap();
    w.write_bool(2, true).unwrap();
    w.write_bool(3, false).unwrap();
    w.write_fixed32(4, 0x1234_5678).unwrap();
    w.write_fixed64(5, 0x0102_0304_0506_0708).unwrap();
    w.write_f64(6, -123.456_789).unwrap();
    w.write_bytes(7, &[0xAA, 0xBB, 0xCC]).unwrap();
    w.write_str(8, "sokuryu-λ-trace").unwrap();
    w.write_bytes(9, sub_bytes).unwrap();
    // Unknown fields of every wire type to exercise skip_field
    w.write_varint(100, 999_999).unwrap();
    w.write_fixed64(101, 12345).unwrap();
    w.write_bytes(102, b"skip-me").unwrap();
    w.write_fixed32(103, 54321).unwrap();
    w.write_varint(10, 7).unwrap();

    let encoded = w.as_slice();
    assert_eq!(encoded.len(), w.written());

    let mut r = ProtoReader::new(encoded);
    assert_eq!(r.position(), 0);
    assert_eq!(r.remaining(), encoded.len());
    assert!(!r.is_empty());

    assert_eq!(r.read_tag().unwrap(), Some((1, WireType::Varint)));
    assert_eq!(r.read_varint().unwrap(), 0xDEAD_BEEF_CAFE_BABEu64);
    assert_eq!(r.read_tag().unwrap(), Some((2, WireType::Varint)));
    assert!(r.read_bool().unwrap());
    assert_eq!(r.read_tag().unwrap(), Some((3, WireType::Varint)));
    assert!(!r.read_bool().unwrap());
    assert_eq!(r.read_tag().unwrap(), Some((4, WireType::Fixed32)));
    assert_eq!(r.read_fixed32().unwrap(), 0x1234_5678);
    assert_eq!(r.read_tag().unwrap(), Some((5, WireType::Fixed64)));
    assert_eq!(r.read_fixed64().unwrap(), 0x0102_0304_0506_0708);
    assert_eq!(r.read_tag().unwrap(), Some((6, WireType::Fixed64)));
    assert_eq!(r.read_f64().unwrap().to_bits(), (-123.456_789f64).to_bits());
    assert_eq!(r.read_tag().unwrap(), Some((7, WireType::Bytes)));
    assert_eq!(r.read_bytes().unwrap(), &[0xAA, 0xBB, 0xCC]);
    assert_eq!(r.read_tag().unwrap(), Some((8, WireType::Bytes)));
    assert_eq!(r.read_str().unwrap(), "sokuryu-λ-trace");
    assert_eq!(r.read_tag().unwrap(), Some((9, WireType::Bytes)));
    let mut sub_r = r.read_submessage().unwrap();
    assert_eq!(sub_r.remaining(), sub_len);
    assert_eq!(sub_r.read_tag().unwrap(), Some((1, WireType::Bytes)));
    assert_eq!(sub_r.read_str().unwrap(), "otlp-span");
    assert_eq!(sub_r.read_tag().unwrap(), Some((2, WireType::Varint)));
    assert_eq!(sub_r.read_varint().unwrap(), 42);
    assert_eq!(sub_r.read_tag().unwrap(), None);

    for expected_field in [100u32, 101, 102, 103] {
        let (field, wt) = r.read_tag().unwrap().unwrap();
        assert_eq!(field, expected_field);
        r.skip_field(wt).unwrap();
    }
    assert_eq!(r.read_tag().unwrap(), Some((10, WireType::Varint)));
    assert_eq!(r.read_varint().unwrap(), 7);
    assert!(r.is_empty());
    assert_eq!(r.remaining(), 0);
    assert_eq!(r.position(), encoded.len());
    assert_eq!(r.read_tag().unwrap(), None);
}

#[test]
fn reader_rejects_truncation_length_overflow_invalid_utf8_and_depth_bomb() {
    // Truncated fixed32 / fixed64 / bytes
    let mut r = ProtoReader::new(&[1, 2, 3]);
    assert_eq!(r.read_fixed32(), Err(ProtoError::Truncated));
    assert_eq!(r.read_fixed64(), Err(ProtoError::Truncated));
    let mut r = ProtoReader::new(&[5, 1, 2]);
    assert_eq!(r.read_bytes(), Err(ProtoError::Truncated));

    // Length overflow (u64::MAX length varint)
    let mut len_buf = [0u8; 10];
    let n = encode_varint(u64::MAX, &mut len_buf).unwrap();
    let mut r = ProtoReader::new(&len_buf[..n]);
    assert_eq!(r.read_bytes(), Err(ProtoError::LengthOverflow));

    // Invalid UTF-8 leaves reader position intact
    let mut r = ProtoReader::new(&[2, 0xFF, 0xFE]);
    assert_eq!(r.read_str(), Err(ProtoError::InvalidUtf8));
    assert_eq!(r.position(), 0);

    // Nesting depth limit: MAX_PROTO_DEPTH levels succeed, MAX_PROTO_DEPTH + 1 fails
    let mut nested: Vec<u8> = Vec::new();
    for _ in 0..=MAX_PROTO_DEPTH {
        let mut next = vec![0u8; nested.len() + 16];
        let mut w = ProtoWriter::new(&mut next);
        w.write_bytes(1, &nested).unwrap();
        let written = w.written();
        next.truncate(written);
        nested = next;
    }
    let mut cur = ProtoReader::new(&nested);
    for _ in 0..MAX_PROTO_DEPTH {
        assert_eq!(cur.read_tag().unwrap(), Some((1, WireType::Bytes)));
        cur = cur.read_submessage().expect("within depth limit");
    }
    assert_eq!(cur.read_tag().unwrap(), Some((1, WireType::Bytes)));
    assert_eq!(cur.read_submessage().unwrap_err(), ProtoError::MaxDepthExceeded);
}

#[test]
fn writer_buffer_too_small_is_atomic_and_display_messages_non_empty() {
    let mut buf = [0u8; 4];
    let mut w = ProtoWriter::new(&mut buf);
    w.write_varint(1, 5).unwrap(); // 2 bytes
    assert_eq!(w.written(), 2);
    // Each of these needs > 2 remaining bytes and must roll back position on failure
    assert_eq!(w.write_varint(2, 0x1_0000), Err(ProtoError::BufferTooSmall));
    assert_eq!(w.written(), 2);
    assert_eq!(w.write_fixed32(2, 1), Err(ProtoError::BufferTooSmall));
    assert_eq!(w.written(), 2);
    assert_eq!(w.write_fixed64(2, 1), Err(ProtoError::BufferTooSmall));
    assert_eq!(w.written(), 2);
    assert_eq!(w.write_bytes(2, b"abc"), Err(ProtoError::BufferTooSmall));
    assert_eq!(w.written(), 2);
    assert_eq!(w.write_varint(0, 1), Err(ProtoError::InvalidFieldNumber));
    assert_eq!(w.written(), 2);

    let all_errors = [
        ProtoError::BufferTooSmall,
        ProtoError::Truncated,
        ProtoError::VarintOverflow,
        ProtoError::InvalidFieldNumber,
        ProtoError::InvalidWireType,
        ProtoError::LengthOverflow,
        ProtoError::MaxDepthExceeded,
        ProtoError::InvalidUtf8,
    ];
    for err in all_errors {
        assert!(!err.to_string().is_empty());
    }
}
