//! Formal verification harnesses (`#[cfg(kani)]`) and exhaustive
//! finite-domain `#![no_std]` unit proofs (`#[cfg(test)]`).

#[cfg(kani)]
mod kani_proofs {
    use crate::effects::EffectMask;
    use crate::otp_wire::{OtpCursor, OtpEpoch, OtpError};
    use crate::sha256::{sha256, Sha256};
    use crate::wire::{decode_r2r1_frame, decode_uleb128, encode_r2r1_frame, encode_uleb128};

    #[kani::proof]
    #[kani::unwind(12)]
    fn proof_uleb128_roundtrip_and_canonical() {
        let v: u64 = kani::any();
        let mut buf = [0u8; 10];
        let written = encode_uleb128(v, &mut buf).expect("10 bytes fit any u64");
        assert!((1..=10).contains(&written));
        let (decoded, consumed) = decode_uleb128(&buf[..written]).expect("canonical roundtrip");
        assert_eq!(decoded, v);
        assert_eq!(consumed, written);

        let raw: [u8; 10] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 10);
        if let Ok((val, used)) = decode_uleb128(&raw[..len]) {
            let mut re = [0u8; 10];
            let re_len = encode_uleb128(val, &mut re).expect("re-encode succeeds");
            assert_eq!(re_len, used);
            assert_eq!(&re[..re_len], &raw[..used]);
        }
        kani::cover!(true, "non-vacuous kani harness proof_uleb128_roundtrip_and_canonical");
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn proof_r2r1_frame_roundtrip_and_panic_free() {
        let flags: u8 = kani::any();
        let payload: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 16);

        let mut frame = [0u8; 32];
        let written = encode_r2r1_frame(flags, &payload[..len], &mut frame).expect("frame fits");
        let (dec_flags, dec_payload, consumed) =
            decode_r2r1_frame(&frame[..written]).expect("valid frame decodes");
        assert_eq!(dec_flags, flags);
        assert_eq!(dec_payload, &payload[..len]);
        assert_eq!(consumed, written);

        let arbitrary: [u8; 20] = kani::any();
        let alen: usize = kani::any();
        kani::assume(alen <= 20);
        if let Ok((_, slice, used)) = decode_r2r1_frame(&arbitrary[..alen]) {
            assert!(used <= alen);
            assert!(slice.len() < used);
        }
        kani::cover!(true, "non-vacuous kani harness proof_r2r1_frame_roundtrip_and_panic_free");
    }

    #[kani::proof]
    #[kani::unwind(138)]
    fn proof_r2r1_frame_multibyte_varint_header() {
        let flags: u8 = kani::any();
        let payload = [0xA5u8; 128];
        let mut frame = [0u8; 144];
        let written = encode_r2r1_frame(flags, &payload, &mut frame).expect("128B frame fits");
        let (dec_flags, dec_payload, consumed) =
            decode_r2r1_frame(&frame[..written]).expect("128B frame decodes");
        assert_eq!(dec_flags, flags);
        assert_eq!(dec_payload, &payload[..]);
        assert_eq!(consumed, written);
        kani::cover!(dec_payload.len() >= 128, "r2r1 frame exercises multi-byte varint payload >= 128B");
    }

    #[kani::proof]
    fn proof_otp_cursor_strict_monotonicity_and_no_reuse() {
        let epoch = OtpEpoch {
            id: kani::any(),
            max_frame: kani::any(),
            pad_len: kani::any(),
        };
        let mut tx = OtpCursor::new(epoch);
        let len1: u32 = kani::any();
        let len2: u32 = kani::any();

        if let Ok(s1) = tx.reserve(len1) {
            assert!(s1.len > 0);
            assert_eq!(s1.epoch_id, epoch.id);
            let s1_end = s1.offset + u64::from(s1.len);
            assert!(s1_end <= epoch.pad_len);
            assert_eq!(tx.next_offset(), s1_end);

            let mut rx = OtpCursor::new(epoch);
            assert_eq!(rx.accept_remote(s1), Ok(()));
            assert_eq!(rx.accept_remote(s1), Err(OtpError::NonMonotonicOffset));

            if let Ok(s2) = tx.reserve(len2) {
                assert!(s2.len > 0);
                assert!(s1_end <= s2.offset);
                assert!(s2.offset + u64::from(s2.len) <= epoch.pad_len);
                assert_eq!(rx.accept_remote(s2), Ok(()));
            }
        }
        kani::cover!(true, "non-vacuous kani harness proof_otp_cursor_strict_monotonicity_and_no_reuse");
    }

    #[kani::proof]
    fn proof_effect_mask_lattice_laws() {
        let a = EffectMask::from_bits_truncate(kani::any());
        let b = EffectMask::from_bits_truncate(kani::any());
        let c = EffectMask::from_bits_truncate(kani::any());

        assert_eq!(a.union(b), b.union(a));
        assert_eq!(a.intersection(b), b.intersection(a));
        assert_eq!(a.union(b).union(c), a.union(b.union(c)));
        assert_eq!(a.union(a), a);
        assert_eq!(a.intersection(a), a);
        assert_eq!(a.union(EffectMask::EMPTY), a);
        assert_eq!(a.union(a.intersection(b)), a);
        if a.is_subset_of(b) {
            assert!(!a.has_side_effect() || b.has_side_effect());
            assert!(!a.is_impure_for_law() || b.is_impure_for_law());
        }
        kani::cover!(true, "non-vacuous kani harness proof_effect_mask_lattice_laws");
    }

    #[kani::proof]
    #[kani::unwind(68)]
    fn proof_sha256_streaming_split_invariance() {
        const DATA: [u8; 65] = {
            let mut d = [0u8; 65];
            let mut i = 0;
            while i < 65 {
                d[i] = (i as u8).wrapping_mul(31).wrapping_add(7);
                i += 1;
            }
            d
        };
        const LENS: [usize; 6] = [0usize, 55, 56, 63, 64, 65];
        let len_idx: usize = kani::any();
        kani::assume(len_idx < 6);
        let len = LENS[len_idx];
        let splits = [0usize, 1, 32, 55, 56, 63, 64, len];
        let split_idx: usize = kani::any();
        kani::assume(split_idx < 8);
        let split = splits[split_idx];
        kani::assume(split <= len);

        let mut h = Sha256::new();
        h.update(&DATA[..split]);
        h.update(&DATA[split..len]);
        assert_eq!(h.finalize(), sha256(&DATA[..len]));
        kani::cover!(true, "non-vacuous kani harness proof_sha256_streaming_split_invariance");
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_branchless_hex_matches_ascii_lowercase() {
        let digest: [u8; 32] = kani::any();
        let idx: usize = kani::any();
        kani::assume(idx < 32);
        let hex = crate::sha256::format_hex32(&digest);
        let b = digest[idx];
        let hi = b >> 4;
        let lo = b & 0x0f;
        assert_eq!(hex[idx * 2], if hi < 10 { b'0' + hi } else { b'a' + (hi - 10) });
        assert_eq!(hex[idx * 2 + 1], if lo < 10 { b'0' + lo } else { b'a' + (lo - 10) });
        kani::cover!(true, "non-vacuous kani harness proof_branchless_hex_matches_ascii_lowercase");
    }
}

#[cfg(test)]
mod tests {
    use crate::effects::{propagate_masks, propagate_masks_slice, EffectMask, EFFECT_COUNT};
    use crate::otp_wire::{OtpCursor, OtpEpoch, OtpError, OtpSlice};
    use crate::sha256::{format_hex32, sha256, sha256_hex_bytes, Sha256};
    use crate::sha384::{format_hex48, sha384, sha384_hex_bytes, Sha384};
    use crate::wire::{
        crc32, decode_r2r1_frame, decode_uleb128, encode_r2r1_frame, encode_uleb128, fnv1a_64,
        Fnv1a64, WireError, R2R1_MAX_PAYLOAD,
    };

    #[test]
    fn test_effect_mask_exhaustive_all_8192_states() {
        let limit: u16 = 1 << EFFECT_COUNT;
        assert_eq!(limit, 8192);
        assert_eq!(EffectMask::PROC.bits(), 1 << 10);
        assert_eq!(EffectMask::SECRET.bits(), 1 << 11);
        assert_eq!(EffectMask::CONSTANT_TIME.bits(), 1 << 12);
        assert!(EffectMask::PROC.has_side_effect());
        assert!(EffectMask::PROC.is_impure_for_law());
        assert!(!EffectMask::SECRET.is_pure());
        assert!(!EffectMask::SECRET.has_side_effect());
        assert!(!EffectMask::SECRET.is_impure_for_law());
        assert!(!EffectMask::CONSTANT_TIME.is_pure());
        assert!(!EffectMask::CONSTANT_TIME.has_side_effect());
        assert!(!EffectMask::CONSTANT_TIME.is_impure_for_law());

        for a_bits in 0..limit {
            let a = EffectMask::from_bits_truncate(a_bits);
            assert_eq!(a.bits(), a_bits);
            assert_eq!(EffectMask::from_bits_truncate(a_bits | 0xE000), a);
            assert_eq!(a.is_pure(), a_bits == 0);
            assert_eq!(a.count(), a_bits.count_ones());
            assert_eq!(a.union(EffectMask::EMPTY), a);
            assert_eq!(a.union(a), a);
            assert_eq!(a.intersection(a), a);

            for b_bits in 0..limit {
                let b = EffectMask::from_bits_truncate(b_bits);
                assert_eq!(a.union(b), b.union(a));
                assert_eq!(a.intersection(b), b.intersection(a));
                assert_eq!(a.union(a.intersection(b)), a);
                assert_eq!(a.intersection(a.union(b)), a);
                assert_eq!(a.is_subset_of(b), b.contains(a));
                if a.is_subset_of(b) {
                    assert!(!a.has_side_effect() || b.has_side_effect());
                    assert!(!a.is_impure_for_law() || b.is_impure_for_law());
                }
            }
        }
    }

    #[test]
    fn test_effect_propagation_dag_cycle_and_idempotence() {
        let direct = [
            EffectMask::EMPTY,
            EffectMask::FALLIBLE,
            EffectMask::IO,
            EffectMask::CRYPTO,
        ];
        let mut edges = [[false; 4]; 4];
        edges[0][1] = true;
        edges[1][2] = true;
        edges[2][3] = true;
        edges[3][1] = true;

        let closed = propagate_masks(&direct, &edges);
        let cycle_union = EffectMask::FALLIBLE
            .union(EffectMask::IO)
            .union(EffectMask::CRYPTO);
        assert_eq!(closed[0], cycle_union);
        assert_eq!(closed[1], cycle_union);
        assert_eq!(closed[2], cycle_union);
        assert_eq!(closed[3], cycle_union);
        assert_eq!(propagate_masks(&closed, &edges), closed);

        let mut masks = [
            EffectMask::EMPTY,
            EffectMask::EMPTY,
            EffectMask::EMPTY,
            EffectMask::NET,
            EffectMask::CLOCK,
        ];
        let edge_list = [
            (0, 1),
            (1, 2),
            (2, 3),
            (3, 2),
            (99, 0),
            (0, 99),
        ];
        propagate_masks_slice(&mut masks, &edge_list);
        assert_eq!(masks[0], EffectMask::NET);
        assert_eq!(masks[1], EffectMask::NET);
        assert_eq!(masks[2], EffectMask::NET);
        assert_eq!(masks[3], EffectMask::NET);
        assert_eq!(masks[4], EffectMask::CLOCK);

        let snapshot = masks;
        propagate_masks_slice(&mut masks, &edge_list);
        assert_eq!(masks, snapshot);
    }

    #[test]
    fn test_sha256_nist_kats_and_streaming_boundaries() {
        let kats: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];

        for &(input, expected_hex) in kats {
            let hex = sha256_hex_bytes(input);
            assert_eq!(core::str::from_utf8(&hex), Ok(expected_hex));
            assert_eq!(format_hex32(&sha256(input)), hex);
        }

        let mut buf = [0u8; 260];
        let mut i = 0;
        while i < buf.len() {
            buf[i] = (i as u8).wrapping_mul(31).wrapping_add(7);
            i += 1;
        }

        for len in 0..=260 {
            let slice = &buf[..len];
            let oneshot = sha256(slice);

            let mut by_byte = Sha256::default();
            for b in slice {
                by_byte.update(core::slice::from_ref(b));
            }
            assert_eq!(by_byte.finalize(), oneshot);

            let splits = [0, 1, len / 3, 55, 56, 63, 64, len / 2, len];
            for &s in &splits {
                if s <= len {
                    let mut h = Sha256::new();
                    h.update(&slice[..s]);
                    h.update(&slice[s..]);
                    assert_eq!(h.finalize(), oneshot);
                }
            }

            let s1 = len / 5;
            let s2 = (len * 3) / 5;
            let mut h3 = Sha256::new();
            h3.update(&slice[..s1]);
            h3.update(&slice[s1..s2]);
            h3.update(&slice[s2..]);
            assert_eq!(h3.finalize(), oneshot);
        }
    }

    #[test]
    fn test_sha384_nist_kats_and_streaming_boundaries() {
        let kats: &[(&[u8], &str)] = &[
            (
                b"",
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            ),
            (
                b"abc",
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
            ),
        ];

        for &(input, expected_hex) in kats {
            let hex = sha384_hex_bytes(input);
            assert_eq!(core::str::from_utf8(&hex), Ok(expected_hex));
            assert_eq!(format_hex48(&sha384(input)), hex);
        }

        let mut buf = [0u8; 260];
        let mut i = 0;
        while i < buf.len() {
            buf[i] = (i as u8).wrapping_mul(53).wrapping_add(11);
            i += 1;
        }

        for len in 0..=260 {
            let slice = &buf[..len];
            let oneshot = sha384(slice);

            let mut by_byte = Sha384::default();
            for b in slice {
                by_byte.update(core::slice::from_ref(b));
            }
            assert_eq!(by_byte.finalize(), oneshot);

            let splits = [0, 1, 111, 112, 127, 128, len / 2, len];
            for &s in &splits {
                if s <= len {
                    let mut h = Sha384::new();
                    h.update(&slice[..s]);
                    h.update(&slice[s..]);
                    assert_eq!(h.finalize(), oneshot);
                }
            }

            let s1 = len / 4;
            let s2 = (len * 3) / 4;
            let mut h3 = Sha384::new();
            h3.update(&slice[..s1]);
            h3.update(&slice[s1..s2]);
            h3.update(&slice[s2..]);
            assert_eq!(h3.finalize(), oneshot);
        }
    }

    #[test]
    fn test_uleb128_boundaries_and_non_canonical_rejection() {
        let cases: &[(u64, usize)] = &[
            (0, 1),
            (1, 1),
            (127, 1),
            (128, 2),
            (16_383, 2),
            (16_384, 3),
            ((1 << 21) - 1, 3),
            (1 << 21, 4),
            ((1 << 28) - 1, 4),
            (1 << 28, 5),
            (u32::MAX as u64, 5),
            ((1 << 35) - 1, 5),
            (1 << 35, 6),
            ((1 << 42) - 1, 6),
            (1 << 42, 7),
            ((1 << 49) - 1, 7),
            (1 << 49, 8),
            ((1 << 56) - 1, 8),
            (1 << 56, 9),
            ((1 << 63) - 1, 9),
            (1 << 63, 10),
            (u64::MAX, 10),
        ];

        for &(val, expected_len) in cases {
            let mut buf = [0u8; 10];
            let n = encode_uleb128(val, &mut buf).expect("encode fits");
            assert_eq!(n, expected_len);
            assert_eq!(decode_uleb128(&buf[..n]), Ok((val, n)));

            let mut small = [0u8; 10];
            assert_eq!(
                encode_uleb128(val, &mut small[..n - 1]),
                Err(WireError::BufferTooSmall)
            );
        }

        let overlong: &[&[u8]] = &[
            &[0x80, 0x00],
            &[0x81, 0x00],
            &[0xFF, 0x00],
            &[0x80, 0x80, 0x00],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
        ];
        for &bad in overlong {
            assert_eq!(decode_uleb128(bad), Err(WireError::NonCanonicalVarint));
        }

        let overflow: &[&[u8]] = &[
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
        ];
        for &bad in overflow {
            assert_eq!(decode_uleb128(bad), Err(WireError::VarintOverflow));
        }

        assert_eq!(decode_uleb128(&[]), Err(WireError::Truncated));
        assert_eq!(decode_uleb128(&[0x80]), Err(WireError::Truncated));
    }

    #[test]
    fn test_r2r1_frame_roundtrip_and_single_bit_flip_detection() {
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);

        let seed = 0xcbf2_9ce4_8422_2325u64;
        let mut f = Fnv1a64::new(seed);
        f.update(b"abc");
        f.update(b"def");
        assert_eq!(f.finish(), fnv1a_64(seed, b"abcdef"));
        let mut r = Fnv1a64::new(seed);
        r.update_rev(b"fedcba");
        assert_eq!(r.finish(), fnv1a_64(seed, b"abcdef"));

        let payload = b"r2r-zero-trusted-computing-base";
        let mut frame = [0u8; 64];
        let written = encode_r2r1_frame(0x5A, payload, &mut frame).expect("frame encodes");
        let (flags, decoded, consumed) =
            decode_r2r1_frame(&frame[..written]).expect("frame decodes");
        assert_eq!(flags, 0x5A);
        assert_eq!(decoded, payload);
        assert_eq!(consumed, written);

        for byte_idx in 0..written {
            for bit in 0..8 {
                let mut corrupted = frame;
                corrupted[byte_idx] ^= 1u8 << bit;
                assert!(
                    decode_r2r1_frame(&corrupted[..written]).is_err(),
                    "single-bit flip must be rejected"
                );
            }
        }

        let mut stream = [0u8; 200];
        let n1 = encode_r2r1_frame(1, b"", &mut stream).expect("empty frame");
        let big_payload = [0xABu8; 130];
        let n2 = encode_r2r1_frame(2, &big_payload, &mut stream[n1..]).expect("second frame");
        let (f1, p1, c1) = decode_r2r1_frame(&stream[..n1 + n2]).expect("decode first");
        assert_eq!((f1, p1, c1), (1, &b""[..], n1));
        let (f2, p2, c2) = decode_r2r1_frame(&stream[c1..n1 + n2]).expect("decode second");
        assert_eq!((f2, p2, c2), (2, &big_payload[..], n2));

        let mut oversized_hdr = [0u8; 20];
        oversized_hdr[0..4].copy_from_slice(b"R2R1");
        oversized_hdr[4] = 1;
        oversized_hdr[5] = 0;
        let vlen = encode_uleb128((R2R1_MAX_PAYLOAD as u64) + 1, &mut oversized_hdr[6..])
            .expect("varint fits");
        assert_eq!(
            decode_r2r1_frame(&oversized_hdr[..6 + vlen]),
            Err(WireError::PayloadTooLarge)
        );
    }

    #[test]
    fn test_otp_cursor_strict_monotonicity_exhaustion_and_no_reuse() {
        let epoch = OtpEpoch {
            id: 42,
            max_frame: 16,
            pad_len: 30,
        };
        let mut tx = OtpCursor::new(epoch);
        assert_eq!(tx.epoch(), epoch);
        assert_eq!(tx.next_offset(), 0);
        assert_eq!(tx.remaining(), 30);

        assert_eq!(tx.reserve(0), Err(OtpError::ZeroLength));
        assert_eq!(tx.reserve(17), Err(OtpError::FrameTooLarge));
        assert_eq!(tx.next_offset(), 0);

        let s1 = tx.reserve(16).expect("first slice");
        assert_eq!(s1, OtpSlice { epoch_id: 42, offset: 0, len: 16 });
        assert_eq!(tx.remaining(), 14);

        assert_eq!(tx.reserve(15), Err(OtpError::PadExhausted));
        assert_eq!(tx.next_offset(), 16);

        let s2 = tx.reserve(14).expect("exhaust exact remaining");
        assert_eq!(s2, OtpSlice { epoch_id: 42, offset: 16, len: 14 });
        assert_eq!(tx.remaining(), 0);
        assert_eq!(tx.reserve(1), Err(OtpError::PadExhausted));

        let mut rx = OtpCursor::new(epoch);
        assert_eq!(
            rx.accept_remote(OtpSlice { epoch_id: 99, offset: 0, len: 4 }),
            Err(OtpError::EpochMismatch)
        );
        assert_eq!(
            rx.accept_remote(OtpSlice { epoch_id: 42, offset: 0, len: 0 }),
            Err(OtpError::ZeroLength)
        );
        assert_eq!(
            rx.accept_remote(OtpSlice { epoch_id: 42, offset: 0, len: 17 }),
            Err(OtpError::FrameTooLarge)
        );

        let skipped_in = OtpSlice { epoch_id: 42, offset: 4, len: 8 };
        assert_eq!(rx.accept_remote(skipped_in), Ok(()));
        assert_eq!(rx.next_offset(), 12);

        assert_eq!(
            rx.accept_remote(OtpSlice { epoch_id: 42, offset: 0, len: 4 }),
            Err(OtpError::NonMonotonicOffset)
        );
        assert_eq!(
            rx.accept_remote(OtpSlice { epoch_id: 42, offset: 11, len: 2 }),
            Err(OtpError::NonMonotonicOffset)
        );
        assert_eq!(rx.accept_remote(skipped_in), Err(OtpError::NonMonotonicOffset));

        assert_eq!(
            rx.accept_remote(OtpSlice { epoch_id: 42, offset: u64::MAX, len: 1 }),
            Err(OtpError::Overflow)
        );
        assert_eq!(
            rx.accept_remote(OtpSlice { epoch_id: 42, offset: 20, len: 11 }),
            Err(OtpError::PadExhausted)
        );
        assert_eq!(rx.next_offset(), 12);
    }

    #[test]
    fn test_branchless_hex_exhaustive_all_256_bytes() {
        const REF: &[u8; 16] = b"0123456789abcdef";
        for chunk in 0u8..8 {
            let mut d32 = [0u8; 32];
            for i in 0..32 { d32[i] = chunk * 32 + (i as u8); }
            let h32 = format_hex32(&d32);
            for i in 0..32 {
                assert_eq!(h32[i * 2], REF[(d32[i] >> 4) as usize]);
                assert_eq!(h32[i * 2 + 1], REF[(d32[i] & 0x0f) as usize]);
            }
        }
        for chunk in 0u16..6 {
            let mut d48 = [0u8; 48];
            for i in 0..48 { d48[i] = ((chunk * 48 + (i as u16)) & 0xff) as u8; }
            let h48 = format_hex48(&d48);
            for i in 0..48 {
                assert_eq!(h48[i * 2], REF[(d48[i] >> 4) as usize]);
                assert_eq!(h48[i * 2 + 1], REF[(d48[i] & 0x0f) as usize]);
            }
        }
    }
}
