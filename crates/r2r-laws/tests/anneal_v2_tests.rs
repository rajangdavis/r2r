use r2r_laws::{
    AnnealLedger, LawsWitness, PccLedger, Tier0Ledger,
    audit_receipt_v3_for_profile, emit_request_json, emit_scalar_proof_lean,
    emit_scalar_spec_lean, emit_v2_proof_lean, emit_v2_spec_lean, estimate_mir_branch_budget,
    preflight_bundle, verify_bundle_with_cargo_anneal, AnnealBundle, AnnealProfile,
    AnnealRunStatus, MAX_LEAN_REC_BRANCHES,
};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_anneal_v2_{label}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

fn v2_frame_rust_source(corrupt: bool) -> String {
    let payload_len = if corrupt { 11 } else { 12 };
    format!(
r#"#![no_std]
#![forbid(unsafe_code)]

struct FrameHeader {{
    magic: [u8; 4],
    version: u8,
    payload_len: u32,
}}

pub fn v2_frame_header_valid(buf: &[u8]) -> u64 {{
    let hdr = FrameHeader {{
        magic: [b'R', b'2', b'R', 2],
        version: 2,
        payload_len: {payload_len},
    }};
    let len_bytes = hdr.payload_len.to_le_bytes();
    let decoded_len = u32::from_le_bytes(len_bytes);
    let magic_val = u32::from_le_bytes(hdr.magic);
    let expected_magic = u32::from_le_bytes([b'R', b'2', b'R', 2]);
    let header_ok = hdr.version == 2 && decoded_len == 12 && magic_val == expected_magic;
    if buf.len() == 0 {{
        if header_ok {{ 1 }} else {{ 0 }}
    }} else if header_ok {{
        1
    }} else {{
        0
    }}
}}
"#)
}

fn sample_v2_bundle(corrupt: bool) -> AnnealBundle {
    let roots = vec!["v2_frame_header_valid".to_string()];
    AnnealBundle {
        unit_name: "v2_frame_header".to_string(),
        crate_name: "r2r_v2_frame".to_string(),
        profile: AnnealProfile::V2Memory,
        roots: roots.clone(),
        rust_source: v2_frame_rust_source(corrupt),
        request_json: emit_request_json("r2r_v2_frame", &roots),
        spec_lean: emit_v2_spec_lean("frameHeaderValid"),
        proof_lean: emit_v2_proof_lean("frameHeaderValid", 256),
        preflight_warnings: Vec::new(),
    }
}

fn sample_v1_bundle(rust_source: String) -> AnnealBundle {
    let roots = vec!["v1_root".to_string()];
    AnnealBundle {
        unit_name: "v1_root".to_string(),
        crate_name: "r2r_v1_root".to_string(),
        profile: AnnealProfile::V1Scalar,
        roots: roots.clone(),
        rust_source,
        request_json: emit_request_json("r2r_v1_root", &roots),
        spec_lean: emit_scalar_spec_lean("v1Valid"),
        proof_lean: emit_scalar_proof_lean("v1Valid", 256),
        preflight_warnings: Vec::new(),
    }
}

#[test]
fn mir_branch_budget_preflight_fails_fast() {
    let clean = r##"#![no_std]
#![forbid(unsafe_code)]
// if match while for && || ?
/* outer if /* nested match && || ? */ for while */
pub fn v1_root() -> u64 {
    let _s = "if match while for && || ?";
    let _r = r#"if && || match ?"#;
    let _c = '?';
    let _ident_if_match_for_while = 1u64;
    if _ident_if_match_for_while == 1 && true { 1 } else { 0 }
}
"##;
    assert_eq!(estimate_mir_branch_budget(clean), 2);
    assert!(preflight_bundle(&sample_v1_bundle(clean.to_string())).is_ok());
    assert!(preflight_bundle(&sample_v2_bundle(false)).is_ok());

    let mut big = String::from(
        "#![no_std]\n#![forbid(unsafe_code)]\npub fn v1_root() -> u64 {\n    let mut x = 1u64;\n",
    );
    for i in 0..=MAX_LEAN_REC_BRANCHES {
        big.push_str(&format!("    if x == {i} {{ x = x.wrapping_add(1); }}\n"));
    }
    big.push_str("    1\n}\n");
    let observed = estimate_mir_branch_budget(&big);
    assert!(observed > MAX_LEAN_REC_BRANCHES, "observed={observed}");

    let t0 = Instant::now();
    let err_v1 = preflight_bundle(&sample_v1_bundle(big.clone())).unwrap_err();
    assert!(t0.elapsed().as_millis() < 500, "preflight branch budget check took {}ms", t0.elapsed().as_millis());
    assert!(err_v1.iter().any(|e| e.contains(&observed.to_string()) && e.contains("MAX_LEAN_REC_BRANCHES")));

    let mut v2_big = sample_v2_bundle(false);
    v2_big.rust_source = big;
    let err_v2 = preflight_bundle(&v2_big).unwrap_err();
    assert!(err_v2.iter().any(|e| e.contains(&observed.to_string()) && e.contains("MAX_LEAN_REC_BRANCHES")));
}

#[test]
fn preflight_v2_accepts_safe_memory_and_rejects_unsafe_or_raw_ptrs() {
    let good = sample_v2_bundle(false);
    assert!(preflight_bundle(&good).is_ok(), "{:?}", preflight_bundle(&good));

    let rust_cases: &[(&str, &str)] = &[
        ("unsafe", "#![no_std]\n#![forbid(unsafe_code)]\npub fn f() -> u64 { unsafe { 1 } }"),
        ("*const", "#![no_std]\n#![forbid(unsafe_code)]\npub fn f(p: *const u8) -> u64 { let _ = p; 1 }"),
        ("*mut", "#![no_std]\n#![forbid(unsafe_code)]\npub fn f(p: *mut u8) -> u64 { let _ = p; 1 }"),
        ("f64", "#![no_std]\n#![forbid(unsafe_code)]\npub fn f() -> u64 { let _x: f64 = 1.0; 1 }"),
        (".unwrap(", "#![no_std]\n#![forbid(unsafe_code)]\npub fn f() -> u64 { Some(1u64).unwrap() }"),
    ];
    for (label, bad_rust) in rust_cases {
        let mut b = good.clone();
        b.rust_source = (*bad_rust).to_string();
        assert!(preflight_bundle(&b).is_err(), "case {label} must fail preflight");
    }

    let mut missing_specs_v2 = good.clone();
    missing_specs_v2.spec_lean = emit_scalar_spec_lean("frameHeaderValid");
    assert!(preflight_bundle(&missing_specs_v2).is_err());

    let mut init_import = good.clone();
    init_import.spec_lean = format!("import Init\n{}", good.spec_lean);
    assert!(preflight_bundle(&init_import).is_err());

    let mut has_sorry = good.clone();
    has_sorry.proof_lean = format!("{}\n-- sorry", good.proof_lean);
    assert!(preflight_bundle(&has_sorry).is_err());

    let mut vacuous = good.clone();
    vacuous.spec_lean = good.spec_lean.replace("fun _ _ => True", "fun _ _ => False");
    assert!(preflight_bundle(&vacuous).is_err());
}

#[test]
fn receipt_v3_v2_profile_auditor_checks_assumptions_and_taint() {
    let valid_v2 = serde_json::json!({
        "schema_version": 3,
        "status": "selected_unit_verified",
        "taint_reasons": [],
        "elaboration_sandbox": "linux_landlock_seccomp",
        "assumptions": ["experimental Profile v2 MIR semantics"]
    }).to_string();
    let a = audit_receipt_v3_for_profile(&valid_v2, AnnealProfile::V2Memory);
    assert!(a.valid && a.untainted, "{a:?}");

    let missing_v2 = serde_json::json!({
        "schema_version": 3,
        "status": "selected_unit_verified",
        "taint_reasons": [],
        "elaboration_sandbox": "linux_landlock_seccomp",
        "assumptions": ["experimental pointer-free MIR semantics"]
    }).to_string();
    let b = audit_receipt_v3_for_profile(&missing_v2, AnnealProfile::V2Memory);
    assert!(!b.valid && b.untainted, "{b:?}");
    let b_v1 = audit_receipt_v3_for_profile(&missing_v2, AnnealProfile::V1Scalar);
    assert!(b_v1.valid && b_v1.untainted, "{b_v1:?}");

    let tainted_v2 = serde_json::json!({
        "schema_version": 3,
        "status": "selected_unit_verified",
        "taint_reasons": ["unsandboxed_elaboration"],
        "elaboration_sandbox": "linux_landlock_seccomp",
        "assumptions": ["experimental Profile v2 MIR semantics"]
    }).to_string();
    let c = audit_receipt_v3_for_profile(&tainted_v2, AnnealProfile::V2Memory);
    assert!(!c.valid && !c.untainted, "{c:?}");

    let no_sandbox = serde_json::json!({
        "schema_version": 3,
        "status": "selected_unit_verified",
        "taint_reasons": [],
        "elaboration_sandbox": "none",
        "assumptions": ["experimental Profile v2 MIR semantics"]
    }).to_string();
    let d = audit_receipt_v3_for_profile(&no_sandbox, AnnealProfile::V2Memory);
    assert!(!d.valid, "{d:?}");
}

#[test]
fn live_profile_v2_struct_array_slice_verified_and_mutant_killed() {
    if r2r_laws::anneal::skip_live_anneal_requested() {
        eprintln!("[skip] R2R_SKIP_LIVE_ANNEAL set; skipping live cargo-anneal Profile v2 verification");
        return;
    }
    let positive = sample_v2_bundle(false);
    let negative = sample_v2_bundle(true);
    assert!(preflight_bundle(&positive).is_ok());
    assert!(preflight_bundle(&negative).is_ok());

    // Executable rustc -D warnings oracle for both positive (1) and mutant (0).
    for (label, bundle, expected) in [("pos", &positive, 1u64), ("neg", &negative, 0u64)] {
        let dir = temp_dir(&format!("rustc_{label}"));
        let lib_rs = dir.0.join("lib.rs");
        let rlib = dir.0.join("libr2r_v2_frame.rlib");
        std::fs::write(&lib_rs, &bundle.rust_source).expect("write lib.rs");
        let rustc = Command::new("rustc")
            .args(["--crate-type", "lib", "--edition", "2021", "-D", "warnings", "--crate-name", "r2r_v2_frame", "-o"])
            .arg(&rlib)
            .arg(&lib_rs)
            .output()
            .expect("run rustc lib");
        assert!(rustc.status.success(), "{label} rustc lib failed: {}", String::from_utf8_lossy(&rustc.stderr));

        let main_rs = dir.0.join("main.rs");
        let bin = dir.0.join("driver");
        std::fs::write(
            &main_rs,
            format!("fn main() {{ assert_eq!(r2r_v2_frame::v2_frame_header_valid(&[]), {expected}); assert_eq!(r2r_v2_frame::v2_frame_header_valid(&[1, 2, 3]), {expected}); }}\n"),
        ).expect("write main.rs");
        let drv = Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings", "--extern"])
            .arg(format!("r2r_v2_frame={}", rlib.display()))
            .arg("-o").arg(&bin).arg(&main_rs)
            .output().expect("compile driver");
        assert!(drv.status.success(), "driver failed: {}", String::from_utf8_lossy(&drv.stderr));
        assert!(Command::new(&bin).output().expect("run driver").status.success());
    }

    let installed = Command::new("cargo").args(["anneal", "--version"]).output().map(|o| o.status.success()).unwrap_or(false);
    assert!(installed, "cargo-anneal must be installed in the dev environment for live Profile v2 verification");

    let pos_dir = temp_dir("v2_live_pos");
    let pos = verify_bundle_with_cargo_anneal(&positive, &pos_dir.0);
    assert_eq!(
        pos.status,
        AnnealRunStatus::Verified,
        "live Profile v2 positive failed (ver={:?}, receipt={:?}, audit={:?}):\n{}",
        pos.tool_version,
        pos.receipt,
        pos.audit,
        pos.detail
    );
    let audit = pos.audit.as_ref().expect("verified run must carry audit");
    assert!(audit.valid && audit.untainted, "{audit:?}");
    let receipt = pos.receipt.as_ref().expect("verified run must carry receipt");
    assert_eq!(receipt.schema_version, 3);
    assert_eq!(receipt.status, "selected_unit_verified");
    assert!(receipt.taint_reasons.is_empty());
    let sandbox = receipt.elaboration_sandbox.as_deref().unwrap_or("");
    assert!(!sandbox.is_empty() && sandbox != "none", "sandbox={sandbox:?}");
    assert!(
        receipt.assumptions.iter().any(|a| a.to_ascii_lowercase().contains("profile v2")),
        "expected Profile v2 assumption, got {:?}",
        receipt.assumptions
    );

    let pos_ledger = AnnealLedger::from_bundle_and_run(&positive, &pos);
    assert!(pos_ledger.untainted, "live verified bundle must produce untainted AnnealLedger: {pos_ledger:?}");
    assert_eq!(pos_ledger.schema_version, 3);
    assert!(pos_ledger.elaboration_sandbox.is_some());
    assert!(
        pos_ledger.assumptions.iter().any(|a| a.to_ascii_lowercase().contains("profile v2")),
        "expected profile v2 assumption in ledger: {:?}",
        pos_ledger.assumptions
    );
    assert_eq!(pos_ledger.spec_closure_sha256, receipt.spec_closure_sha256);
    assert_eq!(pos_ledger.bundle_sha256.len(), 64, "expected 64-hex bundle_sha256");
    let mut pcc_pos = PccLedger {
        tier0: Tier0Ledger::from_witness(
            &LawsWitness { total_laws: 1, property_laws: 1, total_cases: 1, non_vacuous: true },
            &["v2_frame_header_valid".to_string()],
        ),
        kani: None,
        anneal: Some(pos_ledger),
    };
    assert!(
        !pcc_pos.is_anneal_verified(),
        "raw AnnealLedger::from_bundle_and_run must stay fail-closed until universal_proof + emitted_source_sha256 are bound"
    );
    assert!(pcc_pos.has_unverified_anneal_failure());
    {
        let a = pcc_pos.anneal.as_mut().expect("anneal entry");
        a.universal_proof = true;
        a.emitted_source_sha256 = Some("33".repeat(32));
    }
    assert!(pcc_pos.is_anneal_verified());
    assert!(!pcc_pos.has_unverified_anneal_failure());

    let neg_dir = temp_dir("v2_live_neg");
    let neg = verify_bundle_with_cargo_anneal(&negative, &neg_dir.0);
    assert_eq!(neg.status, AnnealRunStatus::Failed, "negative mutant must fail: {}", neg.detail);
    let neg_ledger = AnnealLedger::from_bundle_and_run(&negative, &neg);
    assert!(!neg_ledger.untainted, "corrupted mutant must NOT be untainted: {neg_ledger:?}");
    let pcc_neg = PccLedger {
        tier0: pcc_pos.tier0,
        kani: None,
        anneal: Some(neg_ledger),
    };
    assert!(!pcc_neg.is_anneal_verified());
    assert!(pcc_neg.has_unverified_anneal_failure());
}
