use r2r_laws::ct_verify::{CtDisasmReport, DseDisasmReport};
use r2r_laws::{
    grade_epistemic_report, AnnealLedger, BoundaryLockSummary, CtReceipt, CtVerificationSummary,
    EpistemicTrustReport, EscapeHatchAxioms, KaniLedger, KaniRunStatus, LawsAccounting, PccLedger,
    Tier0Ledger, TrustGrade,
};
use std::collections::BTreeMap;

fn base_pcc(kani: Option<KaniLedger>, anneal: Option<AnnealLedger>) -> PccLedger {
    PccLedger {
        tier0: Tier0Ledger {
            total_laws: 2,
            property_laws: 2,
            total_cases: 32,
            non_vacuous: true,
            invariants_passed: vec!["roundtrip".into()],
        },
        kani,
        anneal,
    }
}

fn kani_ledger(status: KaniRunStatus, count: usize) -> KaniLedger {
    KaniLedger {
        harness_count: count,
        harness_names: (0..count).map(|i| format!("h_{i}")).collect(),
        harness_sha256: "aa".repeat(32),
        status: status.as_str().to_string(),
        assumptions: vec!["verify_h_0::x: i32 bounded by min=0, max=10".into()],
    }
}

fn anneal_ledger_with_proof(
    status: &str,
    untainted: bool,
    universal_proof: bool,
    emitted_source_sha256: Option<String>,
) -> AnnealLedger {
    AnnealLedger {
        schema_version: 3,
        profile: "v1_scalar".into(),
        roots: vec!["root_fn".into()],
        status: status.into(),
        untainted,
        elaboration_sandbox: Some("linux_landlock_seccomp".into()),
        taint_reasons: vec![],
        assumptions: vec![],
        spec_closure_sha256: Some("bb".repeat(32)),
        bundle_sha256: "cc".repeat(32),
        tool_version: Some("0.4.1".into()),
        universal_proof,
        emitted_source_sha256,
    }
}

fn anneal_ledger(status: &str, untainted: bool) -> AnnealLedger {
    anneal_ledger_with_proof(status, untainted, true, Some("dd".repeat(32)))
}

#[test]
fn declared_unexecuted_laws_remain_unverified() {
    let laws = LawsAccounting::new(3, 0, 0, 0, 0, 0, false);
    assert!(!laws.non_vacuous);
    assert_eq!(laws.unexecuted, 3);
    let (grade, reasons) = grade_epistemic_report(
        &laws,
        &EscapeHatchAxioms::default(),
        &base_pcc(None, None),
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(grade, TrustGrade::Unverified);
    assert!(reasons.iter().any(|r| r.contains("laws_declared > 0, laws_executed == 0")));
}

#[test]
fn example_only_tests_stay_unverified_and_require_forall_property_law() {
    let laws = LawsAccounting::new(3, 3, 3, 0, 0, 3, false);
    assert!(!laws.non_vacuous);
    let pcc = base_pcc(
        Some(kani_ledger(KaniRunStatus::Proved, 1)),
        Some(anneal_ledger("verified", true)),
    );
    let (grade, reasons) = grade_epistemic_report(
        &laws,
        &EscapeHatchAxioms::default(),
        &pcc,
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(grade, TrustGrade::Unverified);
    assert!(reasons.iter().any(|r| r.contains("property_laws_executed == 0")));
}

#[test]
fn stale_eval_is_unverified_and_failed_laws_fail() {
    let stale = LawsAccounting::new(2, 2, 2, 0, 2, 0, true);
    assert!(!stale.non_vacuous);
    let (g1, r1) = grade_epistemic_report(
        &stale,
        &EscapeHatchAxioms::default(),
        &base_pcc(Some(kani_ledger(KaniRunStatus::Proved, 1)), Some(anneal_ledger("verified", true))),
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(g1, TrustGrade::Unverified);
    assert!(r1.iter().any(|r| r.contains("stale_eval")));

    let failed = LawsAccounting::new(2, 2, 1, 1, 2, 0, false);
    let (g2, r2) = grade_epistemic_report(
        &failed,
        &EscapeHatchAxioms::default(),
        &base_pcc(Some(kani_ledger(KaniRunStatus::Proved, 1)), None),
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(g2, TrustGrade::Failed);
    assert!(r2.iter().any(|r| r.contains("failed")));
}

#[test]
fn kani_unproved_and_missing_never_reach_bounded_proved() {
    let laws = LawsAccounting::new(2, 2, 2, 0, 2, 0, false);
    for status in [KaniRunStatus::EmittedUnproved, KaniRunStatus::ToolchainMissing] {
        let (grade, _) = grade_epistemic_report(
            &laws,
            &EscapeHatchAxioms::default(),
            &base_pcc(Some(kani_ledger(status, 2)), Some(anneal_ledger("verified", true))),
            &CtVerificationSummary::default(),
            None,
        );
        assert_eq!(grade, TrustGrade::Tier0Checked);
    }
    let (proved, _) = grade_epistemic_report(
        &laws,
        &EscapeHatchAxioms::default(),
        &base_pcc(Some(kani_ledger(KaniRunStatus::Proved, 2)), None),
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(proved, TrustGrade::BoundedProved);
}

#[test]
fn synthetic_anneal_capped_at_bounded_proved_and_universal_reaches_formally_verified() {
    let laws = LawsAccounting::new(2, 2, 2, 0, 2, 0, false);
    let synthetic_no_univ = base_pcc(
        Some(kani_ledger(KaniRunStatus::Proved, 2)),
        Some(anneal_ledger_with_proof("verified", true, false, Some("dd".repeat(32)))),
    );
    let (g_no_univ, r_no_univ) = grade_epistemic_report(
        &laws,
        &EscapeHatchAxioms::default(),
        &synthetic_no_univ,
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(g_no_univ, TrustGrade::BoundedProved);
    assert!(r_no_univ.iter().any(|r| r.contains("Anneal receipt is not a universal proof bound to emitted_source_sha256")));

    let synthetic_no_hash = base_pcc(
        Some(kani_ledger(KaniRunStatus::Proved, 2)),
        Some(anneal_ledger_with_proof("verified", true, true, None)),
    );
    let (g_no_hash, r_no_hash) = grade_epistemic_report(
        &laws,
        &EscapeHatchAxioms::default(),
        &synthetic_no_hash,
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(g_no_hash, TrustGrade::BoundedProved);
    assert!(r_no_hash.iter().any(|r| r.contains("Anneal receipt is not a universal proof bound to emitted_source_sha256")));

    let universal = base_pcc(
        Some(kani_ledger(KaniRunStatus::Proved, 2)),
        Some(anneal_ledger_with_proof("verified", true, true, Some("ee".repeat(32)))),
    );
    let (g_univ, _) = grade_epistemic_report(
        &laws,
        &EscapeHatchAxioms::default(),
        &universal,
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(g_univ, TrustGrade::FormallyVerified);
}

#[test]
fn escape_hatch_axioms_cap_formally_verified_at_bounded_proved() {
    let laws = LawsAccounting::new(2, 2, 2, 0, 2, 0, false);
    let pcc = base_pcc(
        Some(kani_ledger(KaniRunStatus::Proved, 2)),
        Some(anneal_ledger("verified", true)),
    );
    let axioms = EscapeHatchAxioms::new(
        false,
        vec!["rust/helper.rs".into(), "rust/helper.rs".into()],
        1,
        vec![],
        vec![],
        vec!["std::mem::transmute".into()],
    );
    assert_eq!(axioms.total_axioms, 3);
    assert!(!axioms.is_axiom_free());
    let (capped, reasons) = grade_epistemic_report(&laws, &axioms, &pcc, &CtVerificationSummary::default(), None);
    assert_eq!(capped, TrustGrade::BoundedProved);
    assert!(reasons.iter().any(|r| r.contains("3 Rust escape-hatch axiom(s)")));

    let (formal, _) = grade_epistemic_report(
        &laws,
        &EscapeHatchAxioms::default(),
        &pcc,
        &CtVerificationSummary::default(),
        None,
    );
    assert_eq!(formal, TrustGrade::FormallyVerified);
}

#[test]
fn ct_receipt_roundtrip_and_tamper_rejection() {
    let mut prims = BTreeMap::new();
    prims.insert("ct_eq".into(), "subtle::ConstantTimeEq".into());
    let bin_sha = "11".repeat(32);
    let receipt = CtReceipt::new(
        "token.rbst",
        "x86_64",
        &bin_sha,
        "x86_64-unknown-linux-gnu",
        vec!["non_secret_init".into()],
        vec![CtDisasmReport {
            symbol: "ct_eq".into(),
            instruction_count: 14,
            forward_cond_branches: 0,
            backward_cond_branches: 0,
            in_loop_cond_branches: 0,
            var_time_div_insns: 0,
        }],
        vec![DseDisasmReport {
            symbol: "wipe_key".into(),
            instruction_count: 9,
            zero_store_evidence: 1,
        }],
        prims.clone(),
        true,
        true,
    );
    receipt.verify_self_digest().expect("valid self digest");
    let json = receipt.to_json_pretty().expect("serialize");
    let parsed = CtReceipt::from_json(&json).expect("roundtrip");
    assert_eq!(parsed, receipt);

    for tampered in [
        json.replace("\"token.rbst\"", "\"tampered.rbst\""),
        json.replace(&bin_sha, &"22".repeat(32)),
        json.replace("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"),
        json.replace("non_secret_init", "other_excl"),
    ] {
        assert!(CtReceipt::from_json(&tampered).is_err());
    }

    let sample_ct = vec![CtDisasmReport {
        symbol: "ct_eq".into(), instruction_count: 14, forward_cond_branches: 0,
        backward_cond_branches: 0, in_loop_cond_branches: 0, var_time_div_insns: 0,
    }];
    let sample_dse = vec![DseDisasmReport {
        symbol: "wipe_key".into(), instruction_count: 9, zero_store_evidence: 1,
    }];
    let bad_sha = CtReceipt::new(
        "token.rbst", "x86_64", "not-hex", "x86_64-unknown-linux-gnu", vec![],
        sample_ct.clone(), sample_dse.clone(), prims.clone(), true, true,
    );
    assert!(bad_sha.verify_self_digest().is_err());

    let empty_triple = CtReceipt::new(
        "token.rbst", "x86_64", &bin_sha, "   ", vec![],
        sample_ct.clone(), sample_dse.clone(), prims.clone(), true, true,
    );
    assert!(empty_triple.verify_self_digest().is_err());

    // Fail-closed vacuous / mismatched report rejections:
    let vacuous_true = CtReceipt::new(
        "token.rbst", "x86_64", &bin_sha, "x86_64-unknown-linux-gnu", vec![],
        vec![], vec![], prims.clone(), true, true,
    );
    assert!(vacuous_true.verify_self_digest().is_err());
    assert!(CtReceipt::from_json(&vacuous_true.to_json_pretty().unwrap()).is_err());

    let vacuous_false = CtReceipt::new(
        "token.rbst", "x86_64", &bin_sha, "x86_64-unknown-linux-gnu", vec![],
        vec![], vec![], prims.clone(), false, false,
    );
    assert!(vacuous_false.verify_self_digest().is_err());

    let empty_ct_claim = CtReceipt::new(
        "token.rbst", "x86_64", &bin_sha, "x86_64-unknown-linux-gnu", vec![],
        vec![], sample_dse.clone(), prims.clone(), true, true,
    );
    assert!(empty_ct_claim.verify_self_digest().is_err());

    let empty_dse_claim = CtReceipt::new(
        "token.rbst", "x86_64", &bin_sha, "x86_64-unknown-linux-gnu", vec![],
        sample_ct.clone(), vec![], prims.clone(), true, true,
    );
    assert!(empty_dse_claim.verify_self_digest().is_err());

    let failed_ct_report = CtReceipt::new(
        "token.rbst", "x86_64", &bin_sha, "x86_64-unknown-linux-gnu", vec![],
        vec![CtDisasmReport {
            symbol: "ct_eq".into(), instruction_count: 14, forward_cond_branches: 0,
            backward_cond_branches: 0, in_loop_cond_branches: 1, var_time_div_insns: 0,
        }],
        sample_dse, prims.clone(), true, true,
    );
    assert!(failed_ct_report.verify_self_digest().is_err());

    let failed_dse_report = CtReceipt::new(
        "token.rbst", "x86_64", &bin_sha, "x86_64-unknown-linux-gnu", vec![],
        sample_ct,
        vec![DseDisasmReport { symbol: "wipe_key".into(), instruction_count: 9, zero_store_evidence: 0 }],
        prims, true, true,
    );
    assert!(failed_dse_report.verify_self_digest().is_err());

    let bad_ct = CtVerificationSummary {
        receipt_present: true,
        receipt_valid: false,
        ..Default::default()
    };
    let (g, _) = grade_epistemic_report(
        &LawsAccounting::new(1, 1, 1, 0, 1, 0, false),
        &EscapeHatchAxioms::default(),
        &base_pcc(None, None),
        &bad_ct,
        None,
    );
    assert_eq!(g, TrustGrade::Failed);
}

#[test]
fn epistemic_report_digest_boundary_lock_and_format_text() {
    let laws = LawsAccounting::new(2, 2, 2, 0, 2, 1, false);
    let pcc = base_pcc(
        Some(kani_ledger(KaniRunStatus::Proved, 1)),
        Some(anneal_ledger("verified", true)),
    );
    let ct = CtVerificationSummary {
        receipt_present: true,
        receipt_valid: true,
        receipt_sha256: Some("dd".repeat(32)),
        binary_sha256: Some("11".repeat(32)),
        target_triple: Some("x86_64-unknown-linux-gnu".into()),
        exclusions: vec!["non_secret_init".into()],
        binary_ct_verified: true,
        anti_dse_verified: true,
        vetted_ct_primitives: BTreeMap::new(),
    };
    let bl_ok = BoundaryLockSummary {
        present: true,
        schema_version: Some(1),
        self_digest_valid: true,
        drifted: false,
        compose_fp: Some("ee".repeat(16)),
        ct_receipt_sha256: Some("dd".repeat(32)),
        error: None,
    };
    let mut report = EpistemicTrustReport::build(
        "app/main.rbst",
        "r2r-axum",
        "web",
        "main",
        true,
        laws.clone(),
        EscapeHatchAxioms::default(),
        pcc.clone(),
        ct.clone(),
        Some(bl_ok),
        Some("ff".repeat(32)),
    );
    assert_eq!(report.grade, TrustGrade::FormallyVerified);
    assert!(!ct.is_unconditionally_verified());
    assert!(report.grade_reasons.iter().any(|r| r.contains("with exclusions (not unconditional): non_secret_init")));
    let mut clean_ct = ct.clone();
    clean_ct.exclusions.clear();
    assert!(clean_ct.is_unconditionally_verified());
    report.verify_self_digest().expect("valid report digest");
    let txt = report.format_text();
    assert!(txt.contains("Grade: formally_verified"));
    assert!(txt.contains("Target: app/main.rbst"));
    assert!(txt.contains("Cache Bypassed: true"));
    assert!(txt.contains("property_laws=2 examples=1"));
    assert!(txt.contains("assumptions=1"));
    assert!(txt.contains(&format!("binary_sha256={}", "11".repeat(32))));
    assert!(txt.contains("target_triple=x86_64-unknown-linux-gnu"));
    assert!(txt.contains("CT Exclusions: non_secret_init"));
    assert!(txt.contains(&format!("Report SHA-256: {}", report.report_sha256)));

    report.target_path = "tampered.rbst".into();
    assert!(report.verify_self_digest().is_err());

    let bl_drifted = BoundaryLockSummary { present: true, self_digest_valid: true, drifted: true, ..Default::default() };
    let (g_drift, _) = grade_epistemic_report(&laws, &EscapeHatchAxioms::default(), &pcc, &ct, Some(&bl_drifted));
    assert_eq!(g_drift, TrustGrade::Failed);

    let bl_bad_sig = BoundaryLockSummary { present: true, self_digest_valid: false, drifted: false, ..Default::default() };
    let (g_sig, _) = grade_epistemic_report(&laws, &EscapeHatchAxioms::default(), &pcc, &ct, Some(&bl_bad_sig));
    assert_eq!(g_sig, TrustGrade::Failed);
}

#[test]
fn trust_grade_ordering_and_serde() {
    assert!(TrustGrade::Failed < TrustGrade::Unverified);
    assert!(TrustGrade::Unverified < TrustGrade::Tier0Checked);
    assert!(TrustGrade::Tier0Checked < TrustGrade::BoundedProved);
    assert!(TrustGrade::BoundedProved < TrustGrade::FormallyVerified);
    assert_eq!(TrustGrade::FormallyVerified.to_string(), "formally_verified");
}

#[test]
fn failing_ct_or_dse_receipt_fails_closed_even_when_proofs_pass() {
    let laws = LawsAccounting::new(2, 2, 2, 0, 2, 0, false);
    let pcc = base_pcc(
        Some(kani_ledger(KaniRunStatus::Proved, 2)),
        Some(anneal_ledger("verified", true)),
    );

    let bad_ct = CtVerificationSummary {
        receipt_present: true,
        receipt_valid: true,
        receipt_sha256: Some("aa".repeat(32)),
        binary_ct_verified: false,
        anti_dse_verified: true,
        vetted_ct_primitives: BTreeMap::new(),
        ..Default::default()
    };
    let (g1, r1) = grade_epistemic_report(&laws, &EscapeHatchAxioms::default(), &pcc, &bad_ct, None);
    assert_eq!(g1, TrustGrade::Failed);
    assert!(r1.iter().any(|r| r.contains("binary constant-time verification failed")));

    let bad_dse = CtVerificationSummary {
        receipt_present: true,
        receipt_valid: true,
        receipt_sha256: Some("bb".repeat(32)),
        binary_ct_verified: true,
        anti_dse_verified: false,
        vetted_ct_primitives: BTreeMap::new(),
        ..Default::default()
    };
    let (g2, r2) = grade_epistemic_report(&laws, &EscapeHatchAxioms::default(), &pcc, &bad_dse, None);
    assert_eq!(g2, TrustGrade::Failed);
    assert!(r2.iter().any(|r| r.contains("anti-DSE zeroization verification failed")));
}
