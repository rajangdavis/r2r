//! Fast, deterministic integration tests for the `r2r_core` -> `r2r_laws`
//! backwards-compatible re-export shims and the additive
//! `BuildManifest::pcc_ledger` field.
//!
//! Live `cargo-anneal` Profile v2 runs live in
//! `r2r/crates/r2r-laws/tests/anneal_v2_tests.rs`; every test here is
//! pure in-process and finishes in well under a second.

use r2r_core::manifest::BuildManifest;
use r2r_core::profile::Profiler;
use r2r_core::reflect::{ReflectLaw, ReflectionTable, REFLECTION_SCHEMA_VERSION};
use r2r_core::{
    audit_receipt_v3_for_profile, emit_request_json, emit_v2_proof_lean, emit_v2_spec_lean,
    estimate_mir_branch_budget, preflight_bundle, skip_live_anneal_requested, AnnealBundle,
    AnnealLedger, AnnealProfile, AnnealRunResult, AnnealRunStatus, CompilePolicy, CompiledUnit,
    KaniLedger, LawsWitness, PccLedger, ReceiptAudit, ReceiptV3, Tier0Ledger,
    MAX_LEAN_REC_BRANCHES,
};
use std::collections::BTreeMap;

const FRAME_HEADER_RUST: &str = "#![no_std]\n#![forbid(unsafe_code)]\n\npub fn frame_header_valid(buf: &[u8]) -> u64 {\n    if buf.is_empty() { 1 } else { 0 }\n}\n";

fn pure_policy() -> CompilePolicy {
    CompilePolicy {
        forbid_rust_escape: true,
        forbid_vacuous_laws: true,
        forbid_impure_laws: true,
        fips_strict: false,
        pqc_strict: false,
        release: false,
    }
}

fn sample_unit() -> CompiledUnit {
    let mut files = BTreeMap::new();
    files.insert(
        "Cargo.toml".to_string(),
        "[package]\nname = \"demo\"\n".to_string(),
    );
    files.insert(
        "src/lib.rs".to_string(),
        "pub fn frame_header_valid(buf: &[u8]) -> u64 { if buf.is_empty() { 1 } else { 0 } }\n"
            .to_string(),
    );
    let reflection = ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-zero".to_string(),
        domain: "zero".to_string(),
        root_keyword: "zero".to_string(),
        unit_name: "frame_header".to_string(),
        version: "0.1.0".to_string(),
        source: "frame_header.rbst".to_string(),
        pure_dsl: true,
        fips_strict: false,
        pqc_strict: false,
        rust_items_count: 0,
        types: Vec::new(),
        entrypoints: Vec::new(),
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws: vec![
            ReflectLaw {
                name: "unit_check".to_string(),
                line: 3,
                forall: None,
                cases: 1,
                is_property: false,
                target_effects: Vec::new(),
            },
            ReflectLaw {
                name: "prop_check".to_string(),
                line: 7,
                forall: Some("Input".to_string()),
                cases: 64,
                is_property: true,
                target_effects: Vec::new(),
            },
        ],
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp();
    let profile = Profiler::new("frame_header.rbst", 96).finish("r2r-zero", files.len(), 2);
    CompiledUnit {
        reflection,
        files,
        binary_files: BTreeMap::new(),
        profile,
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    }
}

fn compiled_manifest() -> BuildManifest {
    BuildManifest::from_unit(
        &sample_unit(),
        &pure_policy(),
        &["duplicate_symbols", "vacuous_laws"],
    )
}

fn sample_bundle() -> AnnealBundle {
    let roots = vec!["frame_header_valid".to_string()];
    AnnealBundle {
        unit_name: "frame_header".to_string(),
        crate_name: "r2r_frame".to_string(),
        profile: AnnealProfile::V2Memory,
        request_json: emit_request_json("r2r_frame", &roots),
        spec_lean: emit_v2_spec_lean("frameHeaderValid"),
        proof_lean: emit_v2_proof_lean("frameHeaderValid", 256),
        rust_source: FRAME_HEADER_RUST.to_string(),
        preflight_warnings: Vec::new(),
        roots,
    }
}

fn verified_receipt() -> ReceiptV3 {
    ReceiptV3 {
        schema_version: 3,
        status: "selected_unit_verified".to_string(),
        taint_reasons: Vec::new(),
        elaboration_sandbox: Some("linux_landlock_seccomp".to_string()),
        spec_closure_sha256: Some("11".repeat(32)),
        assumptions: vec!["experimental Profile v2 MIR semantics".to_string()],
    }
}

fn verified_run() -> AnnealRunResult {
    AnnealRunResult {
        status: AnnealRunStatus::Verified,
        tool_version: Some("0.4.1".to_string()),
        receipt: Some(verified_receipt()),
        audit: Some(ReceiptAudit {
            valid: true,
            untainted: true,
            status: "selected_unit_verified".to_string(),
            errors: Vec::new(),
        }),
        detail: "synthetic verified run".to_string(),
    }
}

fn ledger_for(bundle: &AnnealBundle, run: &AnnealRunResult) -> PccLedger {
    let witness = LawsWitness {
        total_laws: 2,
        property_laws: 1,
        total_cases: 65,
        non_vacuous: true,
    };
    PccLedger {
        tier0: Tier0Ledger::from_witness(&witness, &["duplicate_symbols".to_string()]),
        kani: Some(KaniLedger::from_source(
            "#[kani::proof]\nfn frame_header_valid_bounded() {\n    let _ = 1u64;\n}\n",
        )),
        anneal: Some(AnnealLedger::from_bundle_and_run(bundle, run)),
    }
}

#[test]
fn reexport_shims_keep_v1_v2_surface_in_process() {
    let scalar = "#![no_std]\n#![forbid(unsafe_code)]\npub fn v1_root() -> u64 { 1 }\n";
    assert_eq!(estimate_mir_branch_budget(scalar), 0);

    let bundle = sample_bundle();
    assert_eq!(preflight_bundle(&bundle), Ok(()));
    assert!(
        bundle.spec_lean.contains("SpecsV2"),
        "V2 spec emission must declare SpecsV2"
    );
    assert!(bundle.proof_lean.contains("frameHeaderValid"));
    assert_eq!(
        r2r_core::anneal_emit::MAX_LEAN_REC_BRANCHES,
        r2r_core::anneal_v2::MAX_LEAN_REC_BRANCHES
    );
    assert_eq!(
        r2r_core::anneal_emit::MAX_LEAN_REC_BRANCHES,
        MAX_LEAN_REC_BRANCHES
    );
    assert_eq!(
        r2r_core::skip_live_anneal_requested(),
        skip_live_anneal_requested()
    );

    let receipt_json = serde_json::to_string(&verified_receipt()).unwrap();
    let via_emit =
        r2r_core::anneal_emit::audit_receipt_v3_for_profile(&receipt_json, AnnealProfile::V2Memory);
    let via_v2 =
        r2r_core::anneal_v2::audit_receipt_v3_for_profile(&receipt_json, AnnealProfile::V2Memory);
    assert!(via_emit.valid && via_emit.untainted, "{via_emit:?}");
    assert_eq!(via_emit, via_v2);
    assert!(audit_receipt_v3_for_profile(&receipt_json, AnnealProfile::V1Scalar).valid);

    let mut oversized = String::from(
        "#![no_std]\n#![forbid(unsafe_code)]\npub fn v1_root() -> u64 {\n    let mut x = 1u64;\n",
    );
    for i in 0..=MAX_LEAN_REC_BRANCHES {
        oversized.push_str(&format!("    if x == {i} {{ x = x.wrapping_add(1); }}\n"));
    }
    oversized.push_str("    x\n}\n");
    let branches = estimate_mir_branch_budget(&oversized);
    assert!(branches > MAX_LEAN_REC_BRANCHES, "branches={branches}");
    let oversized_bundle = AnnealBundle {
        rust_source: oversized,
        ..bundle
    };
    let errors = preflight_bundle(&oversized_bundle).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains(&branches.to_string()) && e.contains("MAX_LEAN_REC_BRANCHES")),
        "{errors:?}"
    );
}

#[test]
fn build_manifest_legacy_json_defaults_pcc_ledger_to_none() {
    let manifest = compiled_manifest();
    assert!(manifest.pcc_ledger.is_none());
    let json = manifest.to_json_pretty().unwrap();
    assert!(
        !json.contains("pcc_ledger"),
        "manifests without an attached ledger must stay byte-identical"
    );
    assert!(json.contains("\"artifacts\""));
    let decoded: BuildManifest = serde_json::from_str(&json).unwrap();
    assert!(decoded.pcc_ledger.is_none());
    assert_eq!(decoded, manifest);
}

#[test]
fn pcc_ledger_round_trips_and_renders_receipt_v3_fields() {
    let bundle = sample_bundle();
    let mut ledger = ledger_for(&bundle, &verified_run());
    assert!(
        !ledger.is_anneal_verified(),
        "raw AnnealLedger::from_bundle_and_run must stay fail-closed without universal_proof + emitted_source_sha256"
    );
    assert!(ledger.has_unverified_anneal_failure());
    {
        let a = ledger.anneal.as_mut().expect("verified ledger carries anneal");
        a.universal_proof = true;
        a.emitted_source_sha256 = Some("33".repeat(32));
    }
    assert!(ledger.is_anneal_verified());
    assert!(!ledger.has_unverified_anneal_failure());
    let anneal = ledger.anneal.as_ref().expect("verified ledger carries anneal");
    assert_eq!(anneal.schema_version, 3);
    assert_eq!(anneal.profile, "v2_memory");
    assert_eq!(anneal.spec_closure_sha256, Some("11".repeat(32)));
    assert_eq!(anneal.bundle_sha256.len(), 64, "bundle_sha256 must be 64 hex chars");
    let bundle_sha = anneal.bundle_sha256.clone();

    let manifest = compiled_manifest().with_pcc_ledger(ledger.clone());
    let json_a = manifest.to_json_pretty().unwrap();
    let json_b = compiled_manifest().with_pcc_ledger(ledger).to_json_pretty().unwrap();
    assert_eq!(json_a, json_b, "ledger-bearing manifests must serialize deterministically");
    assert!(json_a.contains("\"pcc_ledger\""));
    assert!(json_a.contains("\"tier0\""));
    assert!(json_a.contains("\"anneal\""));
    let decoded: BuildManifest = serde_json::from_str(&json_a).unwrap();
    assert_eq!(decoded, manifest);

    let text = manifest.format_receipt();
    assert!(text.starts_with("=== r2r Verifiable Capability Receipt ==="));
    assert!(text.contains("=== Proof-Carrying Code Ledger ==="));
    assert!(text.contains("Tier-0 Laws: total=2 property=1 cases=65 non_vacuous=true"));
    assert!(text.contains("Kani Harnesses: count=1 status=emitted_unproved"));
    assert!(text.contains("Names: frame_header_valid_bounded"));
    assert!(text.contains("Anneal Receipt v3: verdict=VERIFIED"));
    assert!(text.contains("profile=v2_memory"));
    assert!(text.contains("Roots: frame_header_valid"));
    assert!(text.contains("Sandbox: linux_landlock_seccomp"));
    assert!(text.contains("Assumptions: experimental Profile v2 MIR semantics"));
    assert!(text.contains(&format!("Spec Closure SHA-256: {}", "11".repeat(32))));
    assert!(text.contains(&format!("Bundle SHA-256: {bundle_sha}")));
    assert!(text.contains("Artifacts (2):"));

    let html = manifest.format_receipt_html();
    assert!(html.contains("<span class=\"badge verified\">VERIFIED</span>"));
    assert!(html.contains("<section class=\"pcc-ledger\">"));
    assert!(html.contains("Tier-0 Laws"));
    assert!(html.contains("Kani Bounded Harnesses"));
    assert!(html.contains("Anneal Formal Proof (Receipt v3)"));
    assert!(html.contains("v2_memory"));
    assert!(html.contains("linux_landlock_seccomp"));
    assert!(html.contains("Bundle SHA-256"));
    assert!(html.contains("pcc-badge"));
    assert!(
        html.contains(".pcc-block dl { display: grid; grid-template-columns: minmax(160px, 220px) 1fr;"),
        "PCC ledger <dl> must use a 2-column dt/dd grid"
    );
    for needle in ["<script", "javascript:", "http://", "https://"] {
        assert!(!html.contains(needle), "receipt HTML must not contain {needle}");
    }
}

#[test]
fn pcc_ledger_html_escapes_xss_payloads() {
    let payload = "<script>alert(\"xss\")</script><img src=x onerror=alert(1)>";
    let ledger = PccLedger {
        tier0: Tier0Ledger {
            total_laws: 1,
            property_laws: 1,
            total_cases: 1,
            non_vacuous: true,
            invariants_passed: vec![payload.to_string()],
        },
        kani: Some(KaniLedger {
            harness_count: 1,
            harness_names: vec![payload.to_string()],
            harness_sha256: "ab".repeat(32),
            status: "emitted_unproved".to_string(),
            assumptions: vec![payload.to_string()],
        }),
        anneal: Some(AnnealLedger {
            schema_version: 3,
            profile: payload.to_string(),
            roots: vec![payload.to_string()],
            status: "verified".to_string(),
            untainted: true,
            elaboration_sandbox: Some("linux_landlock_seccomp".to_string()),
            taint_reasons: Vec::new(),
            assumptions: vec![payload.to_string()],
            spec_closure_sha256: Some("cd".repeat(32)),
            bundle_sha256: "ef".repeat(32),
            tool_version: Some(payload.to_string()),
            universal_proof: true,
            emitted_source_sha256: Some("01".repeat(32)),
        }),
    };
    let html = compiled_manifest().with_pcc_ledger(ledger).format_receipt_html();
    assert!(
        html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"),
        "payload must be HTML-escaped"
    );
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    for needle in ["<script", "<img", "javascript:", "http://", "https://"] {
        assert!(!html.contains(needle), "receipt HTML must not contain {needle}");
    }
}

#[test]
fn pcc_ledger_failed_or_tainted_anneal_downgrades_receipt_badge() {
    let bundle = sample_bundle();

    let failed_run = AnnealRunResult {
        status: AnnealRunStatus::Failed,
        tool_version: Some("0.4.1".to_string()),
        receipt: None,
        audit: None,
        detail: "synthetic mutant kill".to_string(),
    };
    let failed_ledger = ledger_for(&bundle, &failed_run);
    assert!(!failed_ledger.is_anneal_verified());
    assert!(failed_ledger.has_unverified_anneal_failure());
    let failed_manifest = compiled_manifest().with_pcc_ledger(failed_ledger);
    let failed_html = failed_manifest.format_receipt_html();
    assert!(
        failed_html.contains("<span class=\"badge unverified\">UNVERIFIED</span>"),
        "a failed Anneal run must downgrade the header badge"
    );
    assert!(failed_html.contains("FAILED"));
    assert!(failed_manifest.format_receipt().contains("verdict=FAILED"));

    let mut tainted_receipt = verified_receipt();
    tainted_receipt.taint_reasons = vec!["unsandboxed_elaboration".to_string()];
    let tainted_run = AnnealRunResult {
        status: AnnealRunStatus::Verified,
        tool_version: Some("0.4.1".to_string()),
        receipt: Some(tainted_receipt),
        audit: Some(ReceiptAudit {
            valid: false,
            untainted: false,
            status: "selected_unit_verified".to_string(),
            errors: vec!["receipt is tainted".to_string()],
        }),
        detail: "synthetic tainted run".to_string(),
    };
    let tainted_ledger = ledger_for(&bundle, &tainted_run);
    assert!(!tainted_ledger.is_anneal_verified());
    assert!(tainted_ledger.has_unverified_anneal_failure());
    let tainted_html = compiled_manifest().with_pcc_ledger(tainted_ledger).format_receipt_html();
    assert!(
        tainted_html.contains("<span class=\"badge unverified\">UNVERIFIED</span>"),
        "a tainted Anneal receipt must downgrade the header badge"
    );
    assert!(!tainted_html.contains("<span class=\"badge verified\">VERIFIED</span>"));
    assert!(tainted_html.contains("unsandboxed_elaboration"));
}

#[test]
fn build_manifest_self_digest_seals_detects_tamper_and_rejects_example_only_vacuity() {
    let m = compiled_manifest();
    assert!(m.manifest_sha256.is_some());
    m.verify_self_digest().expect("fresh manifest self-digest valid");

    let with_ledger = m.clone().with_pcc_ledger(ledger_for(&sample_bundle(), &verified_run()));
    assert_ne!(with_ledger.manifest_sha256, m.manifest_sha256);
    with_ledger.verify_self_digest().expect("with_pcc_ledger re-seals self-digest");

    let mut tampered = with_ledger.clone();
    tampered.unit_name = "tampered_unit".to_string();
    assert!(tampered.verify_self_digest().is_err());

    let mut missing = with_ledger;
    missing.manifest_sha256 = None;
    assert!(missing.verify_self_digest().is_err());

    let mut ex_unit = sample_unit();
    ex_unit.reflection.laws.retain(|l| !l.is_property);
    let ex_manifest = BuildManifest::from_unit(&ex_unit, &CompilePolicy::default(), &[]);
    assert_eq!(ex_manifest.laws_witness.total_laws, 1);
    assert_eq!(ex_manifest.laws_witness.property_laws, 0);
    assert!(!ex_manifest.laws_witness.non_vacuous, "example-only laws must be vacuous");
}

#[test]
fn deserialized_tampered_v2_manifest_without_assumption_downgrades_badge() {
    let mut base_ledger = ledger_for(&sample_bundle(), &verified_run());
    if let Some(a) = base_ledger.anneal.as_mut() {
        a.universal_proof = true;
        a.emitted_source_sha256 = Some("33".repeat(32));
    }
    let manifest = compiled_manifest().with_pcc_ledger(base_ledger);
    let mut val: serde_json::Value =
        serde_json::from_str(&manifest.to_json_pretty().unwrap()).unwrap();
    val["pcc_ledger"]["anneal"]["assumptions"] = serde_json::json!([]);
    let tampered: BuildManifest = serde_json::from_value(val).unwrap();
    let ledger = tampered.pcc_ledger.as_ref().unwrap();
    assert!(!ledger.is_anneal_verified());
    assert!(ledger.has_unverified_anneal_failure());
    let html = tampered.format_receipt_html();
    assert!(
        html.contains("<span class=\"badge unverified\">UNVERIFIED</span>"),
        "tampered v2_memory JSON without Profile v2 assumption must downgrade header badge"
    );
    assert!(!html.contains("<span class=\"badge verified\">VERIFIED</span>"));
}
