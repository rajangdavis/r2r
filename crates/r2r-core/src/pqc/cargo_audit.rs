use super::policy::{find_banned_pqc_crate, is_approved_pqc_provider};
use crate::fips::cargo_audit::{
    audit_packages_with, extract_cargo_lock_packages, resolve_runtime_lockfile_packages,
};
use serde::{Deserialize, Serialize};

/// A single CNSA 2.0 / PQC violation discovered during crate or lockfile auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcAuditFinding {
    pub crate_name: String,
    pub version: Option<String>,
    pub reason: String,
    pub alternative: String,
}

/// Summary of auditing a `Cargo.lock` dependency graph against CNSA 2.0 / PQC policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcCryptoAudit {
    pub passed: bool,
    pub packages_scanned: usize,
    pub approved_providers: Vec<String>,
    pub violations: Vec<PqcAuditFinding>,
}

pub(crate) fn audit_pqc_packages(packages: &[(String, String)]) -> PqcCryptoAudit {
    let (packages_scanned, approved_providers, violations) = audit_packages_with(
        packages,
        is_approved_pqc_provider,
        find_banned_pqc_crate,
        |crate_name, version, banned| PqcAuditFinding {
            crate_name,
            version,
            reason: banned.reason.to_string(),
            alternative: banned.alternative.to_string(),
        },
    );
    PqcCryptoAudit {
        passed: violations.is_empty(),
        packages_scanned,
        approved_providers,
        violations,
    }
}

/// Audits all packages in a `Cargo.lock` file against [`super::BANNED_NON_PQC_CRATES`]
/// and records detected [`super::APPROVED_PQC_PROVIDERS`].
pub fn audit_cargo_lock_pqc(lock_content: &str) -> PqcCryptoAudit {
    audit_pqc_packages(&extract_cargo_lock_packages(lock_content))
}

/// Audits ONLY the transitive runtime/build dependency closure in `Cargo.lock`
/// reachable from the `[dependencies]` / `[build-dependencies]` sections of `cargo_tomls`,
/// excluding `[dev-dependencies]`-only crates (such as `proptest` pulling `chacha20`
/// strictly for `cargo test`).
///
/// Fail-closed fallback: delegates to the shared runtime lockfile resolver in
/// `crate::fips::cargo_audit`, falling back to scanning all lockfile packages when
/// `cargo_tomls` is empty or `Cargo.lock` lacks dependency edges.
pub fn audit_cargo_lock_pqc_runtime(lock_content: &str, cargo_tomls: &[&str]) -> PqcCryptoAudit {
    audit_pqc_packages(&resolve_runtime_lockfile_packages(lock_content, cargo_tomls))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_cargo_lock_pqc_flags_shor_vulnerable_and_records_providers() {
        let lock = r#"
version = 4

[[package]]
name = "fips203"
version = "0.4.3"

[[package]]
name = "aws-lc-rs"
version = "1.12.0"

[[package]]
name = "rsa"
version = "0.9.6"

[[package]]
name = "p256"
version = "0.13.2"
"#;
        let audit = audit_cargo_lock_pqc(lock);
        assert!(!audit.passed);
        assert_eq!(audit.packages_scanned, 4);
        assert_eq!(
            audit.approved_providers,
            vec!["aws-lc-rs".to_string(), "fips203".to_string()]
        );
        let violated: Vec<&str> = audit
            .violations
            .iter()
            .map(|v| v.crate_name.as_str())
            .collect();
        assert_eq!(violated, vec!["p256", "rsa"]);
    }

    #[test]
    fn audit_cargo_lock_pqc_runtime_excludes_dev_only_and_catches_runtime_shor_dep() {
        let toml = r#"
[package]
name = "pqc-app"
version = "0.1.0"

[dependencies]
fips203 = "0.4"
fips204 = "0.4"

[dev-dependencies]
proptest = "1"
"#;
        let clean_lock = r#"
version = 4

[[package]]
name = "pqc-app"
version = "0.1.0"
dependencies = [
 "fips203",
 "fips204",
 "proptest",
]

[[package]]
name = "fips203"
version = "0.4.3"

[[package]]
name = "fips204"
version = "0.4.6"

[[package]]
name = "proptest"
version = "1.5.0"
dependencies = [
 "chacha20",
]

[[package]]
name = "chacha20"
version = "0.9.1"
"#;
        let full = audit_cargo_lock_pqc(clean_lock);
        assert!(!full.passed);

        let runtime = audit_cargo_lock_pqc_runtime(clean_lock, &[toml]);
        assert!(runtime.passed, "dev-only chacha20 must be excluded: {runtime:?}");
        assert_eq!(
            runtime.approved_providers,
            vec!["fips203".to_string(), "fips204".to_string()]
        );

        let bad_lock = r#"
version = 4

[[package]]
name = "pqc-app"
version = "0.1.0"
dependencies = [
 "fips203",
]

[[package]]
name = "fips203"
version = "0.4.3"
dependencies = [
 "p256",
]

[[package]]
name = "p256"
version = "0.13.2"
"#;
        let runtime_bad = audit_cargo_lock_pqc_runtime(bad_lock, &[toml]);
        assert!(!runtime_bad.passed);
        assert_eq!(runtime_bad.violations.len(), 1);
        assert_eq!(runtime_bad.violations[0].crate_name, "p256");
    }
}
