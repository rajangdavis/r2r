use super::sha256::sha256_hex;
use crate::invariants::{CompilePolicy, FipsStrictPass, InvariantPass};
use crate::reflect::{ReflectCrate, ReflectionTable, REFLECTION_SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Result of a single Known Answer Test (KAT) or FIPS policy-gate self-check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KatResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Aggregated report produced by [`run_fips_self_test`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FipsSelfTestReport {
    pub passed: bool,
    pub kat_passed: bool,
    pub policy_gates_passed: bool,
    pub checks: Vec<KatResult>,
}

fn synthetic_table(crates: Vec<ReflectCrate>) -> ReflectionTable {
    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-selftest".to_string(),
        domain: "selftest".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: "fips-selftest".to_string(),
        version: "0.1.0".to_string(),
        source: "<fips-selftest>".to_string(),
        pure_dsl: false,
        fips_strict: true,
        pqc_strict: false,
        rust_items_count: 0,
        types: Vec::new(),
        entrypoints: Vec::new(),
        helpers: Vec::new(),
        externs: Vec::new(),
        crates,
        laws: Vec::new(),
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

/// Executes NIST FIPS 180-4 SHA-256 Known Answer Tests and exercises the
/// [`FipsStrictPass`] fail-closed policy gates on synthetic fixtures.
pub fn run_fips_self_test() -> FipsSelfTestReport {
    let mut checks = Vec::new();

    // 1. NIST FIPS 180-4 SHA-256 Known Answer Tests
    let kat_vectors: &[(&str, &[u8], &str)] = &[
        (
            "sha256_kat_empty",
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "sha256_kat_abc",
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "sha256_kat_448bit",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];

    let mut kat_passed = true;
    for &(name, input, expected) in kat_vectors {
        let actual = sha256_hex(input);
        let ok = actual == expected;
        kat_passed &= ok;
        checks.push(KatResult {
            name: name.to_string(),
            passed: ok,
            detail: if ok {
                format!("digest matched {expected}")
            } else {
                format!("expected {expected}, got {actual}")
            },
        });
    }

    // 2. Fail-closed policy gate self-checks via FipsStrictPass
    let pass = FipsStrictPass;
    let strict_policy = CompilePolicy {
        fips_strict: true,
        ..CompilePolicy::default()
    };
    let mut policy_gates_passed = true;

    // 2a. Banned crate gate (E-FIPS-CRATE)
    let crate_table = synthetic_table(vec![ReflectCrate {
        name: "md5".to_string(),
        version: "0.7".to_string(),
    }]);
    let crate_ok = match pass.check(&crate_table, &BTreeMap::new(), &strict_policy) {
        Err(err) => err
            .diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-FIPS-CRATE")),
        Ok(()) => false,
    };
    policy_gates_passed &= crate_ok;
    checks.push(KatResult {
        name: "gate_banned_crate".to_string(),
        passed: crate_ok,
        detail: if crate_ok {
            "E-FIPS-CRATE refused banned crate md5".to_string()
        } else {
            "expected E-FIPS-CRATE for banned crate md5".to_string()
        },
    });

    // 2b. Banned lockfile gate (E-FIPS-LOCKFILE)
    let mut lock_files = BTreeMap::new();
    lock_files.insert(
        "Cargo.lock".to_string(),
        "[[package]]\nname = \"chacha20poly1305\"\nversion = \"0.10.1\"\n".to_string(),
    );
    let lock_ok = match pass.check(&synthetic_table(Vec::new()), &lock_files, &strict_policy) {
        Err(err) => err
            .diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-FIPS-LOCKFILE")),
        Ok(()) => false,
    };
    policy_gates_passed &= lock_ok;
    checks.push(KatResult {
        name: "gate_banned_lockfile".to_string(),
        passed: lock_ok,
        detail: if lock_ok {
            "E-FIPS-LOCKFILE refused banned lockfile package chacha20poly1305".to_string()
        } else {
            "expected E-FIPS-LOCKFILE for chacha20poly1305".to_string()
        },
    });

    // 2c. Banned algorithm/PRNG token gate (E-FIPS-ALGO)
    let mut algo_files = BTreeMap::new();
    algo_files.insert(
        "src/main.rs".to_string(),
        "fn main() { let _ = SmallRng::from_entropy(); }\n".to_string(),
    );
    let algo_ok = match pass.check(&synthetic_table(Vec::new()), &algo_files, &strict_policy) {
        Err(err) => err
            .diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-FIPS-ALGO")),
        Ok(()) => false,
    };
    policy_gates_passed &= algo_ok;
    checks.push(KatResult {
        name: "gate_banned_algo".to_string(),
        passed: algo_ok,
        detail: if algo_ok {
            "E-FIPS-ALGO refused banned token SmallRng".to_string()
        } else {
            "expected E-FIPS-ALGO for SmallRng".to_string()
        },
    });

    // 2d. Clean FIPS unit passes
    let mut clean_files = BTreeMap::new();
    clean_files.insert(
        "Cargo.toml".to_string(),
        "[package]\nname = \"clean\"\n[dependencies]\naws-lc-rs = \"1\"\n".to_string(),
    );
    clean_files.insert(
        "Cargo.lock".to_string(),
        "[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.10.0\"\n".to_string(),
    );
    clean_files.insert(
        "src/main.rs".to_string(),
        "// Generated clean unit\nfn main() {}\n".to_string(),
    );
    let clean_ok = pass
        .check(&synthetic_table(Vec::new()), &clean_files, &strict_policy)
        .is_ok();
    policy_gates_passed &= clean_ok;
    checks.push(KatResult {
        name: "gate_clean_unit".to_string(),
        passed: clean_ok,
        detail: if clean_ok {
            "clean FIPS unit accepted under fips_strict=true".to_string()
        } else {
            "clean FIPS unit unexpectedly rejected".to_string()
        },
    });

    FipsSelfTestReport {
        passed: kat_passed && policy_gates_passed,
        kat_passed,
        policy_gates_passed,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_self_test_passes_all_kats_and_policy_gates() {
        let report = run_fips_self_test();
        assert!(report.kat_passed, "KATs failed: {:?}", report.checks);
        assert!(
            report.policy_gates_passed,
            "policy gates failed: {:?}",
            report.checks
        );
        assert!(report.passed);
        assert_eq!(report.checks.len(), 7);
    }
}
