use super::sha384::sha384_hex;
use crate::fips::KatResult;
use crate::invariants::{CompilePolicy, InvariantPass, PqcStrictPass};
use crate::reflect::{ReflectCrate, ReflectionTable, REFLECTION_SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Aggregated report produced by [`run_pqc_self_test`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcSelfTestReport {
    pub passed: bool,
    pub kat_passed: bool,
    pub policy_gates_passed: bool,
    pub checks: Vec<KatResult>,
}

fn synthetic_pqc_table(crates: Vec<ReflectCrate>) -> ReflectionTable {
    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-selftest".to_string(),
        domain: "selftest".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: "pqc-selftest".to_string(),
        version: "0.1.0".to_string(),
        source: "<pqc-selftest>".to_string(),
        pure_dsl: false,
        fips_strict: false,
        pqc_strict: true,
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

/// Executes NIST FIPS 180-4 SHA-384 Known Answer Tests (CNSA 2.0 minimum hash strength)
/// and exercises the [`PqcStrictPass`] fail-closed policy gates on synthetic fixtures.
pub fn run_pqc_self_test() -> PqcSelfTestReport {
    let mut checks = Vec::new();

    // 1. NIST FIPS 180-4 SHA-384 Known Answer Tests
    let kat_vectors: &[(&str, &[u8], &str)] = &[
        (
            "sha384_kat_empty",
            b"",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        ),
        (
            "sha384_kat_abc",
            b"abc",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            "sha384_kat_896bit",
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        ),
    ];

    let mut kat_passed = true;
    for &(name, input, expected) in kat_vectors {
        let actual = sha384_hex(input);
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

    // 2. Fail-closed policy gate self-checks via PqcStrictPass
    let pass = PqcStrictPass;
    let strict_policy = CompilePolicy {
        pqc_strict: true,
        ..CompilePolicy::default()
    };
    let mut policy_gates_passed = true;

    // 2a. Banned Shor-vulnerable crate gate (E-PQC-CRATE)
    let crate_table = synthetic_pqc_table(vec![ReflectCrate {
        name: "rsa".to_string(),
        version: "0.9".to_string(),
    }]);
    let crate_ok = match pass.check(&crate_table, &BTreeMap::new(), &strict_policy) {
        Err(err) => err
            .diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-PQC-CRATE")),
        Ok(()) => false,
    };
    policy_gates_passed &= crate_ok;
    checks.push(KatResult {
        name: "gate_pqc_banned_crate".to_string(),
        passed: crate_ok,
        detail: if crate_ok {
            "E-PQC-CRATE refused Shor-vulnerable crate rsa".to_string()
        } else {
            "expected E-PQC-CRATE for banned crate rsa".to_string()
        },
    });

    // 2b. Banned lockfile package gate (E-PQC-LOCKFILE)
    let mut lock_files = BTreeMap::new();
    lock_files.insert(
        "Cargo.lock".to_string(),
        "[[package]]\nname = \"p256\"\nversion = \"0.13.2\"\n".to_string(),
    );
    let lock_ok = match pass.check(&synthetic_pqc_table(Vec::new()), &lock_files, &strict_policy) {
        Err(err) => err
            .diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-PQC-LOCKFILE")),
        Ok(()) => false,
    };
    policy_gates_passed &= lock_ok;
    checks.push(KatResult {
        name: "gate_pqc_banned_lockfile".to_string(),
        passed: lock_ok,
        detail: if lock_ok {
            "E-PQC-LOCKFILE refused Shor-vulnerable lockfile package p256".to_string()
        } else {
            "expected E-PQC-LOCKFILE for p256".to_string()
        },
    });

    // 2c. Banned Grover-weakened & standalone classical algorithm token gates (E-PQC-ALGO)
    for (gate_name, label, snippet) in [
        (
            "gate_pqc_banned_algo_aes128",
            "AES_128_GCM",
            "fn main() { let _ = AES_128_GCM; }\n",
        ),
        (
            "gate_pqc_banned_algo_sha256",
            "Sha256",
            "fn main() { let _ = Sha256::digest(b\"hi\"); }\n",
        ),
        (
            "gate_pqc_banned_algo_x25519",
            "X25519",
            "fn main() { let _ = X25519::diffie_hellman(); }\n",
        ),
    ] {
        let mut algo_files = BTreeMap::new();
        algo_files.insert("src/main.rs".to_string(), snippet.to_string());
        let algo_ok = match pass.check(&synthetic_pqc_table(Vec::new()), &algo_files, &strict_policy)
        {
            Err(err) => err
                .diagnostics
                .iter()
                .any(|d| d.code.as_deref() == Some("E-PQC-ALGO")),
            Ok(()) => false,
        };
        policy_gates_passed &= algo_ok;
        checks.push(KatResult {
            name: gate_name.to_string(),
            passed: algo_ok,
            detail: if algo_ok {
                format!("E-PQC-ALGO refused banned token {label}")
            } else {
                format!("expected E-PQC-ALGO for {label}")
            },
        });
    }

    // 2d. Clean PQC unit with approved providers & hybrid X25519MLKEM768 passes
    let clean_table = synthetic_pqc_table(vec![
        ReflectCrate {
            name: "fips203".to_string(),
            version: "0.4".to_string(),
        },
        ReflectCrate {
            name: "fips204".to_string(),
            version: "0.4".to_string(),
        },
        ReflectCrate {
            name: "aws-lc-rs".to_string(),
            version: "1".to_string(),
        },
    ]);
    let mut clean_files = BTreeMap::new();
    clean_files.insert(
        "Cargo.toml".to_string(),
        "[package]\nname = \"pqc-clean\"\n[dependencies]\nfips203 = \"0.4\"\nfips204 = \"0.4\"\naws-lc-rs = \"1\"\n".to_string(),
    );
    clean_files.insert(
        "Cargo.lock".to_string(),
        "[[package]]\nname = \"fips203\"\nversion = \"0.4.3\"\n\n[[package]]\nname = \"fips204\"\nversion = \"0.4.6\"\n\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.12.0\"\n".to_string(),
    );
    clean_files.insert(
        "src/main.rs".to_string(),
        "// Generated clean PQC unit\nfn main() { let _kx = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768; }\n".to_string(),
    );
    let clean_ok = pass
        .check(&clean_table, &clean_files, &strict_policy)
        .is_ok();
    policy_gates_passed &= clean_ok;
    checks.push(KatResult {
        name: "gate_pqc_clean_unit".to_string(),
        passed: clean_ok,
        detail: if clean_ok {
            "clean PQC unit (fips203, fips204, aws-lc-rs, X25519MLKEM768) accepted under pqc_strict=true".to_string()
        } else {
            "clean PQC unit unexpectedly rejected".to_string()
        },
    });

    PqcSelfTestReport {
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
    fn pqc_self_test_passes_all_kats_and_policy_gates() {
        let report = run_pqc_self_test();
        assert!(report.kat_passed, "SHA-384 KATs failed: {:?}", report.checks);
        assert!(
            report.policy_gates_passed,
            "PQC policy gates failed: {:?}",
            report.checks
        );
        assert!(report.passed);
        assert_eq!(report.checks.len(), 9);
    }
}
