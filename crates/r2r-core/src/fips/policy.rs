use serde::{Deserialize, Serialize};

/// FIPS 140-3 enforcement mode for a compilation unit or compile invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FipsMode {
    #[default]
    Off,
    Strict,
}

/// A non-FIPS cryptographic, hashing, or PRNG crate forbidden under `FipsMode::Strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannedCrate {
    pub name: &'static str,
    pub reason: &'static str,
    pub alternative: &'static str,
}

/// Curated list of crates implementing non-FIPS or non-CMVP-validated primitives.
pub const BANNED_NON_FIPS_CRATES: &[BannedCrate] = &[
    BannedCrate {
        name: "md5",
        reason: "MD5 is cryptographically broken and prohibited by FIPS 140-3",
        alternative: "SHA-256/SHA-384 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "md-5",
        reason: "MD5 is cryptographically broken and prohibited by FIPS 140-3",
        alternative: "SHA-256/SHA-384 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "sha1",
        reason: "SHA-1 is disallowed for digital signatures and general hashing under FIPS 140-3",
        alternative: "SHA-256/SHA-384/SHA-512 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "sha-1",
        reason: "SHA-1 is disallowed for digital signatures and general hashing under FIPS 140-3",
        alternative: "SHA-256/SHA-384/SHA-512 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "chacha20",
        reason: "ChaCha20 is not a FIPS 140-3 / NIST-approved symmetric cipher",
        alternative: "AES-256-GCM via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "chacha20poly1305",
        reason: "ChaCha20-Poly1305 is not a FIPS 140-3 / NIST-approved AEAD",
        alternative: "AES-256-GCM via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "xchacha20poly1305",
        reason: "XChaCha20-Poly1305 is not a FIPS 140-3 / NIST-approved AEAD",
        alternative: "AES-256-GCM via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "ed25519-dalek",
        reason: "ed25519-dalek is not a CMVP-validated cryptographic module",
        alternative: "ECDSA P-256/P-384 or validated Ed25519 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "x25519-dalek",
        reason: "X25519 via x25519-dalek is not a CMVP-validated key agreement module",
        alternative: "ECDH P-256/P-384 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "curve25519-dalek",
        reason: "curve25519-dalek is not a CMVP-validated cryptographic module",
        alternative: "NIST P-256/P-384 curves via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "blake2",
        reason: "BLAKE2 is not a FIPS 180-4 / FIPS 202 approved hash algorithm",
        alternative: "SHA-256/SHA-384/SHA3-256 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "blake3",
        reason: "BLAKE3 is not a FIPS 180-4 / FIPS 202 approved hash algorithm",
        alternative: "SHA-256/SHA-384/SHA3-256 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "poly1305",
        reason: "Poly1305 is not a FIPS 140-3 approved MAC algorithm",
        alternative: "HMAC-SHA-256 or AES-GCM via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "salsa20",
        reason: "Salsa20 is not a FIPS 140-3 approved symmetric cipher",
        alternative: "AES-256-GCM via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "rc4",
        reason: "RC4 is cryptographically broken and prohibited by FIPS 140-3",
        alternative: "AES-256-GCM via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "des",
        reason: "DES / 3DES is deprecated and disallowed under FIPS 140-3",
        alternative: "AES-256-GCM via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "ripemd",
        reason: "RIPEMD is not a FIPS 140-3 approved hash algorithm",
        alternative: "SHA-256/SHA-384 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "whirlpool",
        reason: "Whirlpool is not a FIPS 140-3 approved hash algorithm",
        alternative: "SHA-256/SHA-512 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "ring",
        reason: "ring does not carry a CMVP FIPS 140-3 validation certificate",
        alternative: "aws-lc-rs with aws-lc-fips-sys and rustls",
    },
    BannedCrate {
        name: "sodiumoxide",
        reason: "libsodium / sodiumoxide uses non-FIPS primitives and is not CMVP-validated",
        alternative: "aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "libsodium-sys",
        reason: "libsodium uses non-FIPS primitives and is not CMVP-validated",
        alternative: "aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "argon2",
        reason: "Argon2 is not a NIST SP 800-132 / FIPS 140-3 approved KDF",
        alternative: "PBKDF2-HMAC-SHA-256 or HKDF-SHA-256 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "scrypt",
        reason: "scrypt is not a NIST SP 800-132 / FIPS 140-3 approved KDF",
        alternative: "PBKDF2-HMAC-SHA-256 or HKDF-SHA-256 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "bcrypt",
        reason: "bcrypt is not a NIST SP 800-132 / FIPS 140-3 approved KDF",
        alternative: "PBKDF2-HMAC-SHA-256 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "fastrand",
        reason: "fastrand is a non-cryptographic PRNG forbidden where FIPS DRBG is required",
        alternative: "aws-lc-rs::rand (SP 800-90A DRBG via aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "oorandom",
        reason: "oorandom is a non-cryptographic PCG PRNG forbidden under FIPS 140-3",
        alternative: "aws-lc-rs::rand (SP 800-90A DRBG via aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "pcg",
        reason: "PCG is a non-cryptographic PRNG forbidden under FIPS 140-3",
        alternative: "aws-lc-rs::rand (SP 800-90A DRBG via aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "wyhash",
        reason: "wyhash is a non-FIPS hash/PRNG forbidden under FIPS 140-3 strict mode",
        alternative: "SHA-256 via aws-lc-rs (aws-lc-fips-sys)",
    },
    BannedCrate {
        name: "xxhash-rust",
        reason: "xxHash is a non-FIPS hash forbidden under FIPS 140-3 strict mode",
        alternative: "SHA-256 via aws-lc-rs (aws-lc-fips-sys)",
    },
];

/// Approved FIPS 140-3 / CMVP-aligned cryptographic provider crates.
pub const APPROVED_FIPS_PROVIDERS: &[&str] = &[
    "aws-lc-rs",
    "aws-lc-fips-sys",
    "rustls",
    "rustls-webpki",
    "webpki-roots",
    "fips203",
    "fips204",
];

/// A banned algorithm or non-DRNG token forbidden in emitted Rust under `FipsMode::Strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannedAlgoToken {
    pub token: &'static str,
    pub reason: &'static str,
    pub alternative: &'static str,
}

/// Emitted Rust tokens referencing disallowed non-FIPS algorithms or PRNGs.
pub const BANNED_ALGO_TOKENS: &[BannedAlgoToken] = &[
    BannedAlgoToken {
        token: "md5::",
        reason: "MD5 is prohibited by FIPS 140-3",
        alternative: "aws_lc_rs::digest::SHA256",
    },
    BannedAlgoToken {
        token: "Md5",
        reason: "MD5 is prohibited by FIPS 140-3",
        alternative: "aws_lc_rs::digest::SHA256",
    },
    BannedAlgoToken {
        token: "sha1::",
        reason: "SHA-1 is disallowed under FIPS 140-3",
        alternative: "aws_lc_rs::digest::SHA256",
    },
    BannedAlgoToken {
        token: "Sha1",
        reason: "SHA-1 is disallowed under FIPS 140-3",
        alternative: "aws_lc_rs::digest::SHA256",
    },
    BannedAlgoToken {
        token: "ChaCha20",
        reason: "ChaCha20 is not a FIPS 140-3 approved cipher",
        alternative: "aws_lc_rs::aead::AES_256_GCM",
    },
    BannedAlgoToken {
        token: "XChaCha20",
        reason: "XChaCha20 is not a FIPS 140-3 approved cipher",
        alternative: "aws_lc_rs::aead::AES_256_GCM",
    },
    BannedAlgoToken {
        token: "Poly1305",
        reason: "Poly1305 is not a FIPS 140-3 approved MAC",
        alternative: "aws_lc_rs::hmac::HMAC_SHA256 or AES_256_GCM",
    },
    BannedAlgoToken {
        token: "Ed25519",
        reason: "non-validated Ed25519 token in emitted Rust",
        alternative: "aws_lc_rs::signature (ECDSA P-256/P-384 via aws-lc-fips-sys)",
    },
    BannedAlgoToken {
        token: "X25519",
        reason: "non-validated X25519 key agreement token in emitted Rust",
        alternative: "aws_lc_rs::agreement (ECDH P-256/P-384 via aws-lc-fips-sys)",
    },
    BannedAlgoToken {
        token: "Blake2",
        reason: "BLAKE2 is not a FIPS 180-4 / FIPS 202 approved hash",
        alternative: "aws_lc_rs::digest::SHA256",
    },
    BannedAlgoToken {
        token: "Blake3",
        reason: "BLAKE3 is not a FIPS 180-4 / FIPS 202 approved hash",
        alternative: "aws_lc_rs::digest::SHA256",
    },
    BannedAlgoToken {
        token: "SmallRng",
        reason: "SmallRng is a non-cryptographic PRNG forbidden under FIPS 140-3",
        alternative: "aws_lc_rs::rand::SystemRandom (SP 800-90A DRBG)",
    },
    BannedAlgoToken {
        token: "StdRng",
        reason: "StdRng (ChaCha-based) is not a NIST SP 800-90A DRBG",
        alternative: "aws_lc_rs::rand::SystemRandom (SP 800-90A DRBG)",
    },
    BannedAlgoToken {
        token: "fastrand::",
        reason: "fastrand is a non-cryptographic PRNG forbidden under FIPS 140-3",
        alternative: "aws_lc_rs::rand::SystemRandom (SP 800-90A DRBG)",
    },
    BannedAlgoToken {
        token: "oorandom::",
        reason: "oorandom is a non-cryptographic PRNG forbidden under FIPS 140-3",
        alternative: "aws_lc_rs::rand::SystemRandom (SP 800-90A DRBG)",
    },
    BannedAlgoToken {
        token: "rc4::",
        reason: "RC4 is broken and prohibited by FIPS 140-3",
        alternative: "aws_lc_rs::aead::AES_256_GCM",
    },
    BannedAlgoToken {
        token: "Salsa20",
        reason: "Salsa20 is not a FIPS 140-3 approved cipher",
        alternative: "aws_lc_rs::aead::AES_256_GCM",
    },
    BannedAlgoToken {
        token: "Argon2",
        reason: "Argon2 is not a NIST SP 800-132 / FIPS 140-3 approved KDF",
        alternative: "aws_lc_rs::pbkdf2 (PBKDF2-HMAC-SHA-256)",
    },
    BannedAlgoToken {
        token: "Bcrypt",
        reason: "bcrypt is not a NIST SP 800-132 / FIPS 140-3 approved KDF",
        alternative: "aws_lc_rs::pbkdf2 (PBKDF2-HMAC-SHA-256)",
    },
    BannedAlgoToken {
        token: "Scrypt",
        reason: "scrypt is not a NIST SP 800-132 / FIPS 140-3 approved KDF",
        alternative: "aws_lc_rs::pbkdf2 (PBKDF2-HMAC-SHA-256)",
    },
    BannedAlgoToken {
        token: "ring::",
        reason: "ring does not carry a CMVP FIPS 140-3 validation certificate",
        alternative: "aws_lc_rs (via aws-lc-fips-sys)",
    },
    BannedAlgoToken {
        token: "HMAC_SHA1",
        reason: "HMAC-SHA-1 is disallowed for new/legacy FIPS 140-3 authentication",
        alternative: "aws_lc_rs::hmac::HMAC_SHA256",
    },
    BannedAlgoToken {
        token: "HMAC_SHA1_FOR_LEGACY_USE_ONLY",
        reason: "HMAC-SHA-1 is disallowed for FIPS 140-3 strict mode",
        alternative: "aws_lc_rs::hmac::HMAC_SHA256",
    },
    BannedAlgoToken {
        token: "PBKDF2_HMAC_SHA1",
        reason: "PBKDF2-HMAC-SHA-1 is disallowed under FIPS 140-3 strict mode",
        alternative: "aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256",
    },
];

pub(crate) fn normalize_crate_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

/// Looks up `name` in [`BANNED_NON_FIPS_CRATES`], normalizing `_` to `-` and ASCII case.
pub fn find_banned_crate(name: &str) -> Option<&'static BannedCrate> {
    let norm = normalize_crate_name(name);
    BANNED_NON_FIPS_CRATES.iter().find(|c| c.name == norm)
}

/// Returns `true` if `name` is an approved FIPS 140-3 provider crate (case/separator insensitive).
pub fn is_approved_fips_provider(name: &str) -> bool {
    let norm = normalize_crate_name(name);
    APPROVED_FIPS_PROVIDERS.iter().any(|&p| p == norm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_lookup_normalizes_separators_and_case() {
        assert!(find_banned_crate("md5").is_some());
        assert!(find_banned_crate("MD_5").is_some());
        assert!(find_banned_crate("ed25519_dalek").is_some());
        assert!(find_banned_crate("ed25519-dalek").is_some());
        assert!(find_banned_crate("XXHASH_RUST").is_some());
        assert!(find_banned_crate("aws-lc-rs").is_none());

        assert!(is_approved_fips_provider("aws-lc-rs"));
        assert!(is_approved_fips_provider("AWS_LC_FIPS_SYS"));
        assert!(is_approved_fips_provider("rustls_webpki"));
        assert!(!is_approved_fips_provider("ring"));
    }

    #[test]
    fn banned_algo_tokens_catch_ring_and_hmac_sha1_variants() {
        let src = concat!(
            "fn f() {\n",
            "    ring::pbkdf2::derive();\n",
            "    let _ = aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY;\n",
            "    let _ = aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA1;\n",
            "    let _ = HMAC_SHA1;\n",
            "}\n",
        );
        let hits = crate::fips::scan_rust_source_for_banned_algos(src);
        let tokens: Vec<&str> = hits.iter().map(|(_, t)| t.token).collect();
        assert!(tokens.contains(&"ring::"), "{tokens:?}");
        assert!(tokens.contains(&"HMAC_SHA1_FOR_LEGACY_USE_ONLY"), "{tokens:?}");
        assert!(tokens.contains(&"PBKDF2_HMAC_SHA1"), "{tokens:?}");
        assert!(tokens.contains(&"HMAC_SHA1"), "{tokens:?}");
    }
}
