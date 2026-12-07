//! Bounded key-epoch and strictly monotonic, non-overlapping pad cursor TCB.
//!
//! Guarantees that no byte offset in a one-time pad epoch can ever be reserved
//! or accepted twice, even in the presence of skipped or replayed slices.

use core::fmt;

/// Errors enforced by [`OtpCursor`] to uphold strict non-reuse invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpError {
    ZeroLength,
    FrameTooLarge,
    PadExhausted,
    EpochMismatch,
    NonMonotonicOffset,
    Overflow,
}

impl fmt::Display for OtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::ZeroLength => "OTP slice length must be non-zero",
            Self::FrameTooLarge => "OTP slice exceeds epoch max_frame",
            Self::PadExhausted => "OTP epoch pad material exhausted",
            Self::EpochMismatch => "OTP slice epoch does not match cursor epoch",
            Self::NonMonotonicOffset => "OTP slice offset is behind cursor (reuse/replay)",
            Self::Overflow => "OTP offset arithmetic overflow",
        };
        f.write_str(msg)
    }
}

/// Immutable bounds describing a single one-time pad key epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtpEpoch {
    pub id: u64,
    pub max_frame: u32,
    pub pad_len: u64,
}

/// Half-open byte interval `[offset, offset + len)` within an [`OtpEpoch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtpSlice {
    pub epoch_id: u64,
    pub offset: u64,
    pub len: u32,
}

/// Strictly monotonic cursor tracking consumed pad offsets within one [`OtpEpoch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtpCursor {
    epoch: OtpEpoch,
    next_offset: u64,
}

impl OtpCursor {
    /// Creates a fresh cursor positioned at offset `0` of `epoch`.
    pub const fn new(epoch: OtpEpoch) -> Self {
        Self {
            epoch,
            next_offset: 0,
        }
    }

    /// Returns the immutable epoch descriptor bound to this cursor.
    pub const fn epoch(&self) -> OtpEpoch {
        self.epoch
    }

    /// Returns the next unused byte offset in the epoch pad.
    pub const fn next_offset(&self) -> u64 {
        self.next_offset
    }

    /// Returns the number of unconsumed pad bytes remaining in this epoch.
    pub const fn remaining(&self) -> u64 {
        self.epoch.pad_len.saturating_sub(self.next_offset)
    }

    /// Reserves the next `len` bytes for outbound transmission and strictly
    /// advances `next_offset`. On error, cursor state is unchanged.
    pub fn reserve(&mut self, len: u32) -> Result<OtpSlice, OtpError> {
        if len == 0 {
            return Err(OtpError::ZeroLength);
        }
        if len > self.epoch.max_frame {
            return Err(OtpError::FrameTooLarge);
        }
        let end = self
            .next_offset
            .checked_add(u64::from(len))
            .ok_or(OtpError::Overflow)?;
        if end > self.epoch.pad_len {
            return Err(OtpError::PadExhausted);
        }
        let offset = self.next_offset;
        self.next_offset = end;
        Ok(OtpSlice {
            epoch_id: self.epoch.id,
            offset,
            len,
        })
    }

    /// Validates an inbound `slice` and advances `next_offset` past
    /// `slice.offset + slice.len` so no pad byte can ever be reused or replayed.
    /// On error, cursor state is unchanged.
    pub fn accept_remote(&mut self, slice: OtpSlice) -> Result<(), OtpError> {
        if slice.epoch_id != self.epoch.id {
            return Err(OtpError::EpochMismatch);
        }
        if slice.len == 0 {
            return Err(OtpError::ZeroLength);
        }
        if slice.len > self.epoch.max_frame {
            return Err(OtpError::FrameTooLarge);
        }
        if slice.offset < self.next_offset {
            return Err(OtpError::NonMonotonicOffset);
        }
        let end = slice
            .offset
            .checked_add(u64::from(slice.len))
            .ok_or(OtpError::Overflow)?;
        if end > self.epoch.pad_len {
            return Err(OtpError::PadExhausted);
        }
        self.next_offset = end;
        Ok(())
    }
}
