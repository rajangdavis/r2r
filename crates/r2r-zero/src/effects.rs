//! Compact 13-bit static effect lattice and zero-allocation fixed-point
//! call-graph effect propagation.

/// Number of non-pure effect bits represented in [`EffectMask`].
pub const EFFECT_COUNT: usize = 13;

/// Compact bitmask of static entrypoint effects.
///
/// `Pure` is normalized to [`EffectMask::EMPTY`] (`0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EffectMask(u16);

impl EffectMask {
    pub const EMPTY: Self = Self(0);
    pub const FALLIBLE: Self = Self(1 << 0);
    pub const ASYNC: Self = Self(1 << 1);
    pub const EXTERN: Self = Self(1 << 2);
    pub const IO: Self = Self(1 << 3);
    pub const DB_READ: Self = Self(1 << 4);
    pub const DB_WRITE: Self = Self(1 << 5);
    pub const NET: Self = Self(1 << 6);
    pub const CLOCK: Self = Self(1 << 7);
    pub const ELICIT: Self = Self(1 << 8);
    pub const CRYPTO: Self = Self(1 << 9);
    pub const PROC: Self = Self(1 << 10);
    pub const SECRET: Self = Self(1 << 11);
    pub const CONSTANT_TIME: Self = Self(1 << 12);
    pub const ALL_VALID: Self = Self((1 << EFFECT_COUNT) - 1);

    const SIDE_EFFECT_BITS: u16 = Self::IO.0
        | Self::DB_READ.0
        | Self::DB_WRITE.0
        | Self::NET.0
        | Self::CLOCK.0
        | Self::ELICIT.0
        | Self::CRYPTO.0
        | Self::PROC.0
        | Self::EXTERN.0;

    const IMPURE_FOR_LAW_BITS: u16 =
        Self::IO.0 | Self::DB_WRITE.0 | Self::NET.0 | Self::ELICIT.0 | Self::PROC.0;

    /// Constructs a mask by truncating any reserved bits above [`Self::ALL_VALID`].
    pub const fn from_bits_truncate(bits: u16) -> Self {
        Self(bits & Self::ALL_VALID.0)
    }

    /// Returns the raw underlying 13-bit mask value.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` when no non-pure effect bits are set.
    pub const fn is_pure(self) -> bool {
        self.0 == 0
    }

    /// Returns the lattice join (`self ∪ other`).
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::ALL_VALID.0)
    }

    /// Returns the lattice meet (`self ∩ other`).
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns `true` if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if every bit in `self` is set in `other` (`self ⊆ other`).
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & other.0) == self.0
    }

    /// Returns `true` if any external/capability side-effect bit is set.
    pub const fn has_side_effect(self) -> bool {
        (self.0 & Self::SIDE_EFFECT_BITS) != 0
    }

    /// Returns `true` if any non-deterministic/external bit forbidden in
    /// deterministic `r2r-laws` verification is set.
    pub const fn is_impure_for_law(self) -> bool {
        (self.0 & Self::IMPURE_FOR_LAW_BITS) != 0
    }

    /// Returns the number of active non-pure effect bits.
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }
}

/// Computes the fixed-point transitive closure of `direct` masks over a
/// fixed-size call graph adjacency matrix where `edges[caller][callee]` means
/// `caller` invokes `callee`. Guaranteed to terminate in `<= N` passes.
pub fn propagate_masks<const N: usize>(
    direct: &[EffectMask; N],
    edges: &[[bool; N]; N],
) -> [EffectMask; N] {
    let mut out = *direct;
    let mut pass = 0;
    while pass < N {
        let mut changed = false;
        let mut caller = 0;
        while caller < N {
            let mut callee = 0;
            while callee < N {
                if edges[caller][callee] {
                    let merged = out[caller].union(out[callee]);
                    if merged != out[caller] {
                        out[caller] = merged;
                        changed = true;
                    }
                }
                callee += 1;
            }
            caller += 1;
        }
        if !changed {
            break;
        }
        pass += 1;
    }
    out
}

/// Computes the in-place fixed-point transitive closure of `masks` over
/// directed `(caller, callee)` edges with zero heap allocation.
/// Out-of-bounds indices are ignored. Guaranteed to terminate in `<= masks.len()` passes.
pub fn propagate_masks_slice(masks: &mut [EffectMask], edges: &[(usize, usize)]) {
    let n = masks.len();
    let mut pass = 0;
    while pass < n {
        let mut changed = false;
        let mut i = 0;
        while i < edges.len() {
            let (caller, callee) = edges[i];
            if caller < n && callee < n {
                let merged = masks[caller].union(masks[callee]);
                if merged != masks[caller] {
                    masks[caller] = merged;
                    changed = true;
                }
            }
            i += 1;
        }
        if !changed {
            break;
        }
        pass += 1;
    }
}
