/// Emit a standalone `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency stack-only
/// crypto module (`__r2r_crypto`) embedded in generated Zero-Core crates when `Crypto.*` is used.
pub(crate) fn emit_crypto_module() -> &'static str {
    r#"#[doc(hidden)]
#[allow(dead_code)]
pub mod __r2r_crypto {
    const SHA256_INIT: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];

    const SHA256_K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
        0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
        0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
        0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
        0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
        0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
        0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
        0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];

    #[allow(unexpected_cfgs)]
    #[cfg(feature = "ct-barriers")]
    #[inline(never)]
    pub fn scrub_bytes(buf: &mut [u8]) {
        zeroize::Zeroize::zeroize(buf);
    }

    #[allow(unexpected_cfgs)]
    #[cfg(not(feature = "ct-barriers"))]
    #[inline(never)]
    pub fn scrub_bytes(buf: &mut [u8]) {
        let mut i = 0;
        while i < buf.len() {
            buf[i] = core::hint::black_box(0u8);
            i += 1;
        }
        let _ = core::hint::black_box(&*buf);
    }

    #[allow(unexpected_cfgs)]
    #[cfg(feature = "ct-barriers")]
    #[inline]
    fn scrub_u32s(buf: &mut [u32]) {
        zeroize::Zeroize::zeroize(buf);
    }

    #[allow(unexpected_cfgs)]
    #[cfg(not(feature = "ct-barriers"))]
    #[inline]
    fn scrub_u32s(buf: &mut [u32]) {
        let mut i = 0;
        while i < buf.len() {
            buf[i] = core::hint::black_box(0u32);
            i += 1;
        }
        let _ = core::hint::black_box(&*buf);
    }

    /// Constant-time fixed 32-byte digest/MAC equality (no length branch).
    #[allow(unexpected_cfgs)]
    #[cfg(feature = "ct-barriers")]
    #[inline(never)]
    pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        use subtle::ConstantTimeEq as _;
        bool::from(a.ct_eq(b))
    }

    /// Constant-time fixed 32-byte digest/MAC equality (0-dep fallback).
    #[allow(unexpected_cfgs)]
    #[cfg(not(feature = "ct-barriers"))]
    #[inline(never)]
    pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff: u8 = 0;
        let mut i: usize = 0;
        while i < 32 {
            diff = core::hint::black_box(diff | core::hint::black_box(a[i] ^ b[i]));
            i += 1;
        }
        core::hint::black_box(diff) == 0
    }

    /// Constant-time byte slice equality backed by `subtle::ConstantTimeEq` when `ct-barriers` is enabled.
    #[allow(unexpected_cfgs)]
    #[cfg(feature = "ct-barriers")]
    #[inline(never)]
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        use subtle::ConstantTimeEq as _;
        let min_len = if a.len() < b.len() { a.len() } else { b.len() };
        let mut diff = (a.len() as u64).ct_ne(&(b.len() as u64));
        for (&av, &bv) in a[..min_len].iter().zip(b[..min_len].iter()) {
            diff |= av.ct_ne(&bv);
        }
        !bool::from(diff)
    }

    /// Constant-time byte slice equality (0-dep fallback when compiled directly via `rustc`).
    #[allow(unexpected_cfgs)]
    #[cfg(not(feature = "ct-barriers"))]
    #[inline(never)]
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        let min_len = if a.len() < b.len() { a.len() } else { b.len() };
        let mut diff: usize = a.len() ^ b.len();
        for (&av, &bv) in a[..min_len].iter().zip(b[..min_len].iter()) {
            diff |= core::hint::black_box((av ^ bv) as usize);
        }
        core::hint::black_box(diff) == 0
    }

    struct Sha256 {
        state: [u32; 8],
        buf: [u8; 64],
        buf_len: usize,
        total_bytes: u64,
    }

    impl Sha256 {
        const fn new() -> Self {
            Self {
                state: SHA256_INIT,
                buf: [0u8; 64],
                buf_len: 0,
                total_bytes: 0,
            }
        }

        fn update(&mut self, mut data: &[u8]) {
            self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
            if self.buf_len > 0 {
                let need = 64 - self.buf_len;
                if data.len() < need {
                    self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                    self.buf_len += data.len();
                    return;
                }
                self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
                compress(&mut self.state, &self.buf);
                self.buf_len = 0;
                data = &data[need..];
            }
            let mut chunks = data.chunks_exact(64);
            for chunk in &mut chunks {
                if let Ok(block) = <&[u8; 64]>::try_from(chunk) {
                    compress(&mut self.state, block);
                }
            }
            let rem = chunks.remainder();
            if !rem.is_empty() {
                self.buf[..rem.len()].copy_from_slice(rem);
                self.buf_len = rem.len();
            }
        }

        fn finalize(mut self) -> [u8; 32] {
            let bit_len = self.total_bytes.wrapping_mul(8);
            self.buf[self.buf_len] = 0x80;
            self.buf_len += 1;
            if self.buf_len > 56 {
                self.buf[self.buf_len..64].fill(0);
                compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
            self.buf[self.buf_len..56].fill(0);
            self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
            compress(&mut self.state, &self.buf);
            let mut out = [0u8; 32];
            let mut i = 0;
            while i < 8 {
                out[i * 4..(i + 1) * 4].copy_from_slice(&self.state[i].to_be_bytes());
                i += 1;
            }
            out
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0;
        while i < 16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        let mut r = 0;
        while r < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[r])
                .wrapping_add(w[r]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            r += 1;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
        scrub_u32s(&mut w);
    }

    impl Drop for Sha256 {
        fn drop(&mut self) {
            scrub_u32s(&mut self.state);
            scrub_bytes(&mut self.buf);
            self.buf_len = 0;
            self.total_bytes = 0;
        }
    }

    /// Pure `#![no_std]` stack-only FIPS 180-4 SHA-256.
    pub fn sha256(msg: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(msg);
        h.finalize()
    }

    /// Pure `#![no_std]` stack-only RFC 2104 / RFC 4231 HMAC-SHA256 with key/pad scrubbing.
    pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut k_block = [0u8; 64];
        if key.len() > 64 {
            let mut hashed = sha256(key);
            k_block[..32].copy_from_slice(&hashed);
            scrub_bytes(&mut hashed);
        } else {
            k_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        let mut i = 0;
        while i < 64 {
            ipad[i] ^= k_block[i];
            opad[i] ^= k_block[i];
            i += 1;
        }
        let mut inner = Sha256::new();
        inner.update(&ipad);
        inner.update(msg);
        let mut inner_hash = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(&opad);
        outer.update(&inner_hash);
        let tag = outer.finalize();
        scrub_bytes(&mut k_block);
        scrub_bytes(&mut ipad);
        scrub_bytes(&mut opad);
        scrub_bytes(&mut inner_hash);
        tag
    }
}

"#
}

/// Emit the `#![no_std]`, zero-`unsafe` `R2rZeroSecretBytes<const N: usize>` wrapper type.
pub(crate) fn emit_secret_bytes_type() -> &'static str {
    r#"#[allow(dead_code)]
pub struct R2rZeroSecretBytes<const N: usize>([u8; N]);

impl<const N: usize> R2rZeroSecretBytes<N> {
    #[allow(dead_code)]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    #[allow(dead_code)]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    #[allow(dead_code)]
    pub const fn len(&self) -> usize {
        N
    }

    #[allow(dead_code)]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

impl<const N: usize> Clone for R2rZeroSecretBytes<N> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl<const N: usize> core::fmt::Debug for R2rZeroSecretBytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<const N: usize> core::ops::Index<usize> for R2rZeroSecretBytes<N> {
    type Output = u8;

    fn index(&self, idx: usize) -> &u8 {
        &self.0[idx]
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
impl<const N: usize> kani::Arbitrary for R2rZeroSecretBytes<N> {
    fn any() -> Self {
        Self(kani::any::<[u8; N]>())
    }
}

impl<const N: usize> Drop for R2rZeroSecretBytes<N> {
    fn drop(&mut self) {
        __r2r_crypto::scrub_bytes(&mut self.0);
    }
}

"#
}
