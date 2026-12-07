#![no_std]
#![forbid(unsafe_code)]

//! Zero-dependency `#![no_std]`, no-alloc, `#![forbid(unsafe_code)]` trusted
//! computing base (TCB) for `r2r`.

pub mod effects;
pub mod otp_wire;
pub mod proofs;
pub mod sha256;
pub mod sha384;
pub mod wire;

pub use effects::{propagate_masks, propagate_masks_slice, EffectMask, EFFECT_COUNT};
pub use otp_wire::{OtpCursor, OtpEpoch, OtpError, OtpSlice};
pub use sha256::{format_hex32, sha256, sha256_hex_bytes, Sha256};
pub use sha384::{format_hex48, sha384, sha384_hex_bytes, Sha384};
pub use wire::{
    crc32, decode_r2r1_frame, decode_uleb128, encode_r2r1_frame, encode_uleb128, fnv1a_64,
    Fnv1a64, WireError, R2R1_MAGIC, R2R1_MAX_PAYLOAD, R2R1_VERSION,
};
