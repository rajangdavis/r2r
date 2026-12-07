//! Post-Quantum Cryptography (CNSA 2.0 / D10-PQC) policy, Cargo audit, source scanning,
//! SHA-384, and self-test KATs.

pub(crate) mod cargo_audit;
mod policy;
mod self_test;
mod sha384;
mod source_scan;

pub use cargo_audit::{
    audit_cargo_lock_pqc, audit_cargo_lock_pqc_runtime, PqcAuditFinding, PqcCryptoAudit,
};
pub use policy::{
    find_banned_pqc_crate, is_approved_pqc_provider, BannedPqcAlgoToken, BannedPqcCrate, PqcMode,
    APPROVED_PQC_PROVIDERS, BANNED_NON_PQC_CRATES, BANNED_PQC_ALGO_TOKENS, HYBRID_PQ_ALLOWLIST,
};
pub use self_test::{run_pqc_self_test, PqcSelfTestReport};
pub use sha384::{sha384, sha384_hex};
pub use source_scan::scan_rust_source_for_banned_pqc_algos;
