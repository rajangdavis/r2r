//! FIPS 140-3 policy, Cargo audit, source scanning, SHA-256, and self-test KATs.

pub(crate) mod cargo_audit;
pub(crate) mod policy;
mod self_test;
mod sha256;
pub(crate) mod source_scan;

pub use cargo_audit::{
    audit_cargo_lock, audit_cargo_lock_runtime, extract_cargo_lock_packages,
    extract_cargo_toml_deps, extract_cargo_toml_runtime_deps, CargoLockGraph, CryptoAuditFinding,
    FipsCryptoAudit,
};
pub use policy::{
    find_banned_crate, is_approved_fips_provider, BannedAlgoToken, BannedCrate, FipsMode,
    APPROVED_FIPS_PROVIDERS, BANNED_ALGO_TOKENS, BANNED_NON_FIPS_CRATES,
};
pub use self_test::{run_fips_self_test, FipsSelfTestReport, KatResult};
pub use sha256::{sha256, sha256_hex};
pub use source_scan::scan_rust_source_for_banned_algos;
