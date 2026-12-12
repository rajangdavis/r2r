#![no_std]
#![forbid(unsafe_code)]

//! Zero-dependency `#![no_std]`, no-alloc, `#![forbid(unsafe_code)]` trusted
//! computing base (TCB) for `r2r`.

pub mod effects;
pub mod h2;
pub mod otp_wire;
pub mod proofs;
pub mod proto;
pub mod sha256;
pub mod sha384;
pub mod wire;

pub use effects::{propagate_masks, propagate_masks_slice, EffectMask, EFFECT_COUNT};
pub use h2::{
    decode_frame_header, decode_grpc_frame, encode_frame_header, encode_grpc_frame,
    hpack_decode_headers, hpack_encode_header, strip_h2_frame_payload, GrpcStatus, H2Error,
    H2FrameHeader, H2HeaderField, H2_CLIENT_PREFACE, MAX_H2_FRAME_PAYLOAD,
    MAX_H2_FRAME_PAYLOAD_HARD, MAX_H2_HEADERS,
};
pub use otp_wire::{OtpCursor, OtpEpoch, OtpError, OtpSlice};
pub use proto::{
    decode_tag, decode_varint, encode_tag, encode_varint, tag_len, varint_len, zigzag_decode_i32,
    zigzag_decode_i64, zigzag_encode_i32, zigzag_encode_i64, ProtoError, ProtoReader, ProtoWriter,
    WireType, MAX_PROTO_DEPTH,
};
pub use sha256::{format_hex32, sha256, sha256_hex_bytes, Sha256};
pub use sha384::{format_hex48, sha384, sha384_hex_bytes, Sha384};
pub use wire::{
    crc32, decode_r2r1_frame, decode_uleb128, encode_r2r1_frame, encode_uleb128, fnv1a_64,
    Fnv1a64, WireError, R2R1_MAGIC, R2R1_MAX_PAYLOAD, R2R1_VERSION,
};
