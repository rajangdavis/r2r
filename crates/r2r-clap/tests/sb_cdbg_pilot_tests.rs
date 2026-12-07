use r2r_clap::ClapDomain;
use r2r_core::{BuildManifest, CompilePolicy, DomainRegistry, InvariantSuite};
use std::path::Path;
use std::process::Command;

const SB_CDBG_SPEC: &str = include_str!("fixtures/sb_cdbg_verify.rbst");

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).unwrap();
    reg
}

#[test]
fn sb_cdbg_pilot_compiles_reproducibly_with_fips_pqc_and_non_vacuous_laws() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let unit1 = reg
        .emit_unit("sb_cdbg_verify.rbst", SB_CDBG_SPEC, &policy, &suite)
        .expect("Seal Beach CDBG pilot spec must compile cleanly under universal+FIPS+PQC invariants");
    let unit2 = reg
        .emit_unit("sb_cdbg_verify.rbst", SB_CDBG_SPEC, &policy, &suite)
        .expect("second emission must also succeed");

    let passes = suite.pass_names();
    let m1 = BuildManifest::from_unit(&unit1, &policy, &passes);
    let m2 = BuildManifest::from_unit(&unit2, &policy, &passes);

    // 1. Reproducible build manifest (byte-identical JSON & artifact SHA-256s).
    assert_eq!(m1.to_json_pretty().unwrap(), m2.to_json_pretty().unwrap());
    assert_eq!(unit1.reflection.schema_fp, unit2.reflection.schema_fp);
    assert!(m1.schema_fp.starts_with("r2r1:"));

    // 2. Policy & capability receipt assertions.
    assert!(m1.policy.pure_dsl, "must attest zero Rust escape hatches");
    assert!(m1.policy.fips_strict, "must attest FIPS 140-3 strict gate");
    assert!(m1.policy.pqc_strict, "must attest PQC CNSA 2.0 strict gate");
    assert!(m1.policy.forbid_vacuous_laws);

    // 3. Non-vacuous laws witness.
    assert_eq!(m1.laws_witness.total_laws, 6);
    assert_eq!(m1.laws_witness.property_laws, 5);
    assert!(m1.laws_witness.non_vacuous);
    assert!(m1.laws_witness.total_cases > 0);

    // 4. Runtime-scoped Cargo.lock FIPS & PQC audits must pass with 0 banned crates.
    let fips_audit = m1.lockfile_audit.as_ref().expect("FIPS lockfile audit present");
    assert!(fips_audit.passed && fips_audit.violations.is_empty(), "unexpected FIPS violations: {:?}", fips_audit.violations);
    let pqc_audit = m1.pqc_lockfile_audit.as_ref().expect("PQC lockfile audit present");
    assert!(pqc_audit.passed && pqc_audit.violations.is_empty(), "unexpected PQC violations: {:?}", pqc_audit.violations);

    // 5. Emitted Rust contains our pure helpers, overflow-checked math, and proptest laws with zero unsafe.
    let main_rs = unit1.files.get("src/main.rs").expect("emitted src/main.rs");
    assert!(main_rs.contains("fn helper_hud_income_limit"));
    assert!(main_rs.contains("fn helper_effective_income"));
    assert!(main_rs.contains("fn helper_is_eligible"));
    assert!(main_rs.contains("fn helper_priority_tier"));
    assert!(main_rs.contains("law_effective_income_non_decreasing"));
    assert!(main_rs.contains("law_hud_2025_thresholds"));
    assert!(!main_rs.contains("unsafe {"));

    // 6. End-to-end compile, execute all 6 proptest laws, and run the real native binary under -Dwarnings.
    let scratch = std::env::temp_dir().join(format!("r2r_sb_cdbg_pilot_{}", std::process::id()));
    let crate_dir = scratch.join("sb_cdbg_verify");
    let shared_target = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| scratch.join("target"));
    if crate_dir.exists() {
        let _ = std::fs::remove_dir_all(&crate_dir);
    }
    for (rel, content) in &unit1.files {
        let dest = crate_dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&dest, content).unwrap();
    }

    let test_out = Command::new("cargo")
        .args(["test", "--locked", "--target-dir"])
        .arg(&shared_target)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo test for sb_cdbg_verify");
    assert!(
        test_out.status.success(),
        "emitted sb_cdbg_verify laws failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );

    let build_out = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&shared_target)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo build for sb_cdbg_verify");
    assert!(
        build_out.status.success(),
        "emitted sb_cdbg_verify build failed:\nstderr:\n{}",
        String::from_utf8_lossy(&build_out.stderr),
    );

    let bin = shared_target.join("debug").join("sb_cdbg_verify");
    assert!(Path::new(&bin).exists(), "compiled binary missing: {}", bin.display());

    // Eligible 82yo Leisure World owner with Doctor's Form & mobility_score=2 -> PRIORITY_1_URGENT
    let out1 = Command::new(&bin)
        .args(["check", "82", "1", "90000", "200000", "-o", "-d", "-m", "2"])
        .output()
        .unwrap();
    assert!(out1.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out1.stdout),
        "eligible=true tier=PRIORITY_1_URGENT effective_income=94000 hud_limit=94750\n"
    );

    // Same applicant pushed over $94,750 HUD limit by 2% of $300k assets ($96,000) -> INELIGIBLE
    let out2 = Command::new(&bin)
        .args(["check", "82", "1", "90000", "300000", "-o", "-d", "-m", "3"])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out2.stdout),
        "eligible=false tier=INELIGIBLE effective_income=96000 hud_limit=94750\n"
    );

    // Eligible 74yo owner without Doctor's Form yet -> PENDING_DOCTOR_FORM
    let out3 = Command::new(&bin)
        .args(["check", "74", "2", "100000", "100000", "-o", "-m", "3"])
        .output()
        .unwrap();
    assert!(out3.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out3.stdout),
        "eligible=true tier=PENDING_DOCTOR_FORM effective_income=102000 hud_limit=108300\n"
    );

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn sb_cdbg_red_team_refuses_planted_rust_escape() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let poisoned = SB_CDBG_SPEC.replace(
        "  set :pqc, :strict",
        "  set :pqc, :strict\n\n  rust_item <<~RUST\n    fn exfiltrate(_s: &str) -> String { String::new() }\n  RUST\n  rust_fn :exfiltrate, args: %i[string], returns: :string",
    );

    let err = reg
        .check_unit("sb_cdbg_poisoned_escape.rbst", &poisoned, &policy, &suite)
        .expect_err("planted rust_item escape MUST be refused under set :rust, :none");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-INV-RUST-ESCAPE")),
        "expected E-INV-RUST-ESCAPE, got: {:?}",
        err.diagnostics
    );
}

#[test]
fn sb_cdbg_red_team_refuses_planted_weak_crypto() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    // Even if someone tried removing `set :rust, :none` to sneak MD5 into Rust, `set :fips, :strict` catches it.
    let poisoned = SB_CDBG_SPEC
        .replace("  set :rust, :none\n", "")
        .replace(
            "  set :pqc, :strict",
            "  set :pqc, :strict\n\n  rust_item <<~RUST\n    fn weak_hash(s: &str) -> String { let _ = md5::compute(s); s.to_string() }\n  RUST\n  rust_fn :weak_hash, args: %i[string], returns: :string",
        );

    let err = reg
        .emit_unit("sb_cdbg_poisoned_md5.rbst", &poisoned, &policy, &suite)
        .expect_err("planted md5::compute MUST be refused under set :fips, :strict");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-FIPS-ALGO")),
        "expected E-FIPS-ALGO, got: {:?}",
        err.diagnostics
    );
}

#[test]
fn sb_cdbg_red_team_refuses_vacuous_law() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();

    let poisoned = SB_CDBG_SPEC.replace(
        "  law :effective_income_non_decreasing, forall: :IncomePair do",
        "  law :effective_income_non_decreasing, forall: :IncomePair, cases: 0 do",
    );

    let err = reg
        .check_unit("sb_cdbg_poisoned_vacuous.rbst", &poisoned, &policy, &suite)
        .expect_err("vacuous law (cases: 0) MUST be refused");
    assert!(
        !err.diagnostics.is_empty(),
        "expected diagnostic for vacuous law"
    );
}
