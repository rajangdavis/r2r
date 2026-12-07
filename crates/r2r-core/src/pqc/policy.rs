use crate::fips::policy::normalize_crate_name;
use serde::{Deserialize, Serialize};

/// Post-Quantum Cryptography (CNSA 2.0 / NIST FIPS 203/204/205) enforcement mode
/// for a compilation unit or compile invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqcMode {
    #[default]
    Off,
    Strict,
}

/// A Shor-vulnerable or Grover-weakened/broken cryptographic crate forbidden under
/// `PqcMode::Strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannedPqcCrate {
    pub name: &'static str,
    pub reason: &'static str,
    pub alternative: &'static str,
}

/// Curated list of standalone classical asymmetric crates vulnerable to Shor's algorithm
/// plus broken or Grover-weakened legacy cryptographic crates forbidden under CNSA 2.0 / PQC strict mode.
pub const BANNED_NON_PQC_CRATES: &[BannedPqcCrate] = &[
    // Shor-vulnerable standalone classical asymmetric crates
    BannedPqcCrate {
        name: "rsa",
        reason: "RSA is vulnerable to Shor's algorithm and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "ML-KEM-1024 (fips203 / ml-kem) for KEM and ML-DSA-87 (fips204 / ml-dsa) for signatures",
    },
    BannedPqcCrate {
        name: "p256",
        reason: "Standalone NIST P-256 ECC is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) / ML-DSA-87 (fips204) or hybrid PQ TLS via aws-lc-rs + rustls",
    },
    BannedPqcCrate {
        name: "p384",
        reason: "Standalone NIST P-384 ECC is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) / ML-DSA-87 (fips204) or hybrid PQ TLS via aws-lc-rs + rustls",
    },
    BannedPqcCrate {
        name: "p521",
        reason: "Standalone NIST P-521 ECC is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) / ML-DSA-87 (fips204)",
    },
    BannedPqcCrate {
        name: "k256",
        reason: "secp256k1 ECC (k256) is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-DSA-87 (fips204 / ml-dsa) or SLH-DSA (fips205 / slh-dsa)",
    },
    BannedPqcCrate {
        name: "ecdsa",
        reason: "Standalone ECDSA is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-DSA-87 (fips204 / ml-dsa) or SLH-DSA (fips205 / slh-dsa)",
    },
    BannedPqcCrate {
        name: "ed25519",
        reason: "Standalone Ed25519 is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-DSA-87 (fips204 / ml-dsa) or SLH-DSA (fips205 / slh-dsa)",
    },
    BannedPqcCrate {
        name: "ed25519-dalek",
        reason: "Standalone Ed25519 (ed25519-dalek) is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-DSA-87 (fips204 / ml-dsa) or SLH-DSA (fips205 / slh-dsa)",
    },
    BannedPqcCrate {
        name: "ed25519-zebra",
        reason: "Standalone Ed25519 (ed25519-zebra) is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-DSA-87 (fips204 / ml-dsa) or SLH-DSA (fips205 / slh-dsa)",
    },
    BannedPqcCrate {
        name: "x25519-dalek",
        reason: "Standalone X25519 key agreement is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-KEM-1024 (fips203 / ml-kem) or hybrid X25519MLKEM768 via aws-lc-rs + rustls",
    },
    BannedPqcCrate {
        name: "curve25519-dalek",
        reason: "Standalone Curve25519 is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-KEM-1024 (fips203 / ml-kem) and ML-DSA-87 (fips204 / ml-dsa)",
    },
    BannedPqcCrate {
        name: "dsa",
        reason: "DSA is deprecated and vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-DSA-87 (fips204 / ml-dsa) or SLH-DSA (fips205 / slh-dsa)",
    },
    BannedPqcCrate {
        name: "secp256k1",
        reason: "secp256k1 ECC is vulnerable to Shor's algorithm under PQC strict mode",
        alternative: "ML-DSA-87 (fips204 / ml-dsa) or SLH-DSA (fips205 / slh-dsa)",
    },
    BannedPqcCrate {
        name: "elliptic-curve",
        reason: "Standalone classical elliptic-curve primitives are vulnerable to Shor's algorithm",
        alternative: "ML-KEM (fips203 / ml-kem) and ML-DSA (fips204 / ml-dsa)",
    },
    // Broken / Grover-weakened legacy crates
    BannedPqcCrate {
        name: "md5",
        reason: "MD5 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "md-5",
        reason: "MD5 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "sha1",
        reason: "SHA-1 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "sha-1",
        reason: "SHA-1 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "rc4",
        reason: "RC4 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "AES-256-GCM via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "des",
        reason: "DES / 3DES is broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "AES-256-GCM via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "salsa20",
        reason: "Salsa20 is not a CNSA 2.0 approved symmetric cipher",
        alternative: "AES-256-GCM via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "chacha20",
        reason: "ChaCha20 is not a CNSA 2.0 approved symmetric cipher",
        alternative: "AES-256-GCM via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "chacha20poly1305",
        reason: "ChaCha20-Poly1305 is not a CNSA 2.0 approved AEAD cipher",
        alternative: "AES-256-GCM via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "xchacha20poly1305",
        reason: "XChaCha20-Poly1305 is not a CNSA 2.0 approved AEAD cipher",
        alternative: "AES-256-GCM via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "ripemd",
        reason: "RIPEMD is not a CNSA 2.0 approved hash algorithm",
        alternative: "SHA-384 / SHA-512 via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "whirlpool",
        reason: "Whirlpool is not a CNSA 2.0 approved hash algorithm",
        alternative: "SHA-384 / SHA-512 via aws-lc-rs",
    },
    BannedPqcCrate {
        name: "sodiumoxide",
        reason: "libsodium / sodiumoxide uses Shor-vulnerable Curve25519 and non-CNSA 2.0 primitives",
        alternative: "fips203 / fips204 / aws-lc-rs",
    },
    BannedPqcCrate {
        name: "libsodium-sys",
        reason: "libsodium uses Shor-vulnerable Curve25519 and non-CNSA 2.0 primitives",
        alternative: "fips203 / fips204 / aws-lc-rs",
    },
];

/// Approved Post-Quantum Cryptography (FIPS 203/204/205 & hybrid PQ TLS 1.3) provider crates.
pub const APPROVED_PQC_PROVIDERS: &[&str] = &[
    "fips203",
    "fips204",
    "fips205",
    "ml-kem",
    "ml-dsa",
    "slh-dsa",
    "aws-lc-rs",
    "aws-lc-fips-sys",
    "rustls",
    "rustls-webpki",
    "webpki-roots",
];

/// Hybrid Post-Quantum key-exchange identifiers explicitly allowlisted during source scanning
/// so hybrid TLS 1.3 PQ groups such as `X25519MLKEM768` are not flagged as standalone classical
/// primitives.
pub const HYBRID_PQ_ALLOWLIST: &[&str] = &[
    "X25519MLKEM768",
    "X25519MlKem768",
    "X25519Kyber768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "P256MLKEM768",
    "P384MLKEM1024",
];

/// A source-level standalone Shor-vulnerable or Grover-weakened algorithm token forbidden
/// in emitted Rust under `PqcMode::Strict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannedPqcAlgoToken {
    pub token: &'static str,
    pub reason: &'static str,
    pub alternative: &'static str,
}

/// Curated list of standalone classical asymmetric and Grover-weakened/broken algorithm tokens
/// scanned in emitted Rust source files under `PqcMode::Strict`.
pub const BANNED_PQC_ALGO_TOKENS: &[BannedPqcAlgoToken] = &[
    BannedPqcAlgoToken {
        token: "Rsa",
        reason: "RSA is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) / ML-DSA-87 (fips204)",
    },
    BannedPqcAlgoToken {
        token: "rsa::",
        reason: "RSA is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) / ML-DSA-87 (fips204)",
    },
    BannedPqcAlgoToken {
        token: "Ecdsa",
        reason: "Standalone ECDSA is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-DSA-87 (fips204) / SLH-DSA (fips205)",
    },
    BannedPqcAlgoToken {
        token: "ecdsa::",
        reason: "Standalone ECDSA is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-DSA-87 (fips204) / SLH-DSA (fips205)",
    },
    BannedPqcAlgoToken {
        token: "Ed25519",
        reason: "Standalone Ed25519 is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-DSA-87 (fips204) / SLH-DSA (fips205)",
    },
    BannedPqcAlgoToken {
        token: "X25519",
        reason: "Standalone X25519 is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) or hybrid X25519MLKEM768",
    },
    BannedPqcAlgoToken {
        token: "Secp256k1",
        reason: "secp256k1 ECC is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-DSA-87 (fips204) / SLH-DSA (fips205)",
    },
    BannedPqcAlgoToken {
        token: "P256",
        reason: "Standalone P-256 ECC is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) / ML-DSA-87 (fips204) or hybrid P256MLKEM768",
    },
    BannedPqcAlgoToken {
        token: "P384",
        reason: "Standalone P-384 ECC is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-KEM-1024 (fips203) / ML-DSA-87 (fips204) or hybrid P384MLKEM1024",
    },
    BannedPqcAlgoToken {
        token: "Dsa",
        reason: "Classical DSA is vulnerable to Shor's algorithm under CNSA 2.0 / PQC strict mode",
        alternative: "ML-DSA-87 (fips204) / SLH-DSA (fips205)",
    },
    BannedPqcAlgoToken {
        token: "AES_128_GCM",
        reason: "AES-128 is Grover-weakened to 64-bit quantum security and fails CNSA 2.0 (requires AES-256)",
        alternative: "aws_lc_rs::aead::AES_256_GCM",
    },
    BannedPqcAlgoToken {
        token: "Aes128",
        reason: "AES-128 is Grover-weakened and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "AES-256-GCM (aws_lc_rs::aead::AES_256_GCM)",
    },
    BannedPqcAlgoToken {
        token: "aes128",
        reason: "AES-128 is Grover-weakened and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "AES-256-GCM (aws_lc_rs::aead::AES_256_GCM)",
    },
    BannedPqcAlgoToken {
        token: "SHA256",
        reason: "SHA-256 falls below CNSA 2.0 minimum hash strength (SHA-384 / SHA-512 required)",
        alternative: "SHA-384 / SHA-512 (aws_lc_rs::digest::SHA384)",
    },
    BannedPqcAlgoToken {
        token: "Sha256",
        reason: "SHA-256 falls below CNSA 2.0 minimum hash strength (SHA-384 / SHA-512 required)",
        alternative: "SHA-384 / SHA-512 (aws_lc_rs::digest::SHA384)",
    },
    BannedPqcAlgoToken {
        token: "sha256::",
        reason: "SHA-256 falls below CNSA 2.0 minimum hash strength (SHA-384 / SHA-512 required)",
        alternative: "SHA-384 / SHA-512 (aws_lc_rs::digest::SHA384)",
    },
    BannedPqcAlgoToken {
        token: "ChaCha20",
        reason: "ChaCha20 is not a CNSA 2.0 approved symmetric cipher",
        alternative: "aws_lc_rs::aead::AES_256_GCM",
    },
    BannedPqcAlgoToken {
        token: "Md5",
        reason: "MD5 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 (aws_lc_rs::digest::SHA384)",
    },
    BannedPqcAlgoToken {
        token: "md5::",
        reason: "MD5 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 (aws_lc_rs::digest::SHA384)",
    },
    BannedPqcAlgoToken {
        token: "Sha1",
        reason: "SHA-1 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 (aws_lc_rs::digest::SHA384)",
    },
    BannedPqcAlgoToken {
        token: "sha1::",
        reason: "SHA-1 is cryptographically broken and prohibited under CNSA 2.0 / PQC strict mode",
        alternative: "SHA-384 / SHA-512 (aws_lc_rs::digest::SHA384)",
    },
];

/// Looks up `name` in [`BANNED_NON_PQC_CRATES`], normalizing `_` to `-` and ASCII case.
pub fn find_banned_pqc_crate(name: &str) -> Option<&'static BannedPqcCrate> {
    let norm = normalize_crate_name(name);
    BANNED_NON_PQC_CRATES.iter().find(|c| c.name == norm)
}

/// Returns `true` if `name` is an approved PQC provider crate (case/separator insensitive).
pub fn is_approved_pqc_provider(name: &str) -> bool {
    let norm = normalize_crate_name(name);
    APPROVED_PQC_PROVIDERS.iter().any(|&p| p == norm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_mode_defaults_to_off_and_serde_roundtrips() {
        assert_eq!(PqcMode::default(), PqcMode::Off);
        assert_eq!(serde_json::to_string(&PqcMode::Off).unwrap(), "\"off\"");
        assert_eq!(
            serde_json::to_string(&PqcMode::Strict).unwrap(),
            "\"strict\""
        );
    }

    #[test]
    fn pqc_crate_lookup_normalizes_separators_and_case() {
        assert!(find_banned_pqc_crate("rsa").is_some());
        assert!(find_banned_pqc_crate("P256").is_some());
        assert!(find_banned_pqc_crate("ed25519_dalek").is_some());
        assert!(find_banned_pqc_crate("elliptic_curve").is_some());
        assert!(find_banned_pqc_crate("MD_5").is_some());
        assert!(find_banned_pqc_crate("chacha20poly1305").is_some());
        assert!(find_banned_pqc_crate("fips203").is_none());
        assert!(find_banned_pqc_crate("aws-lc-rs").is_none());

        assert!(is_approved_pqc_provider("fips203"));
        assert!(is_approved_pqc_provider("FIPS204"));
        assert!(is_approved_pqc_provider("ml_kem"));
        assert!(is_approved_pqc_provider("SLH_DSA"));
        assert!(is_approved_pqc_provider("aws_lc_rs"));
        assert!(is_approved_pqc_provider("rustls_webpki"));
        assert!(!is_approved_pqc_provider("rsa"));
        assert!(!is_approved_pqc_provider("p256"));
    }
}
