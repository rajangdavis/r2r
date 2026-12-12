use r2r_dsp::anneal::{
    emit_dsp_anneal_bundle, parse_and_audit_receipt_v3, preflight_bundle,
    verify_bundle_with_cargo_anneal, AnnealBundle, AnnealRunStatus,
};
use r2r_dsp::compile;
use r2r_dsp::laws::{eval_dsp_laws, format_dsp_law_report, DspLawOutcome, DspLawReport};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDirGuard {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_dsp_anneal_{label}_{}_{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
}

fn law<'a>(report: &'a DspLawReport, name: &str) -> &'a DspLawOutcome {
    report
        .laws
        .iter()
        .find(|l| l.name == name)
        .unwrap_or_else(|| panic!("missing law {name}: {:?}", report.laws))
}

const FULL_SPEC: &str = r#"
dsp "tier0_full", version: "0.1.0" do
  set :sample_rate, 48000
  set :channels, 2
  set :block_size, 128
  set :target, :embedded
  set :denormal_flush, true

  param :drive,  type: :float, min: 1.0,  max: 8.0,     default: 3.0,    unit: :linear, curve: :linear, smooth_ms: 5.0
  param :cutoff, type: :float, min: 100.0, max: 12000.0, default: 4000.0, unit: :hz,     curve: :log,    smooth_ms: 5.0
  param :bypass, type: :bool, default: false

  node :sat, :tanh_drive, drive: :drive
  node :dc,  :dc_block
  node :lpf, :lowpass,    cutoff: :cutoff, q: 0.707
  node :dly, :delay,      max_ms: 250.0, delay_ms: 40.0, feedback: 0.2, mix: 0.3
  node :ch,  :chorus,     max_ms: 40.0, rate_hz: 1.0, depth_ms: 3.0, mix: 0.25
  node :lim, :limiter,    threshold_db: -0.5, release_ms: 30.0

  chain [:input, :sat, :dc, :lpf, :dly, :ch, :lim, :output]

  law :no_nan_output
  law :bounded_output, max_abs: 1.2
  law :param_clamp
  law :dc_safe
  law :cross_rate_stable
  law :bypass_identity
end
"#;

const UNBOUNDED_SPEC: &str = r#"
dsp "unbounded_gain", version: "0.1.0" do
  set :sample_rate, 48000
  set :channels, 1
  set :block_size, 64
  set :target, :embedded
  set :denormal_flush, true

  param :gain, type: :float, min: 1.0, max: 20.0, default: 10.0, unit: :linear

  node :g, :gain, gain: :gain
  chain [:input, :g, :output]
  law :bounded_output, max_abs: 1.0
end
"#;

const NO_DC_SPEC: &str = r#"
dsp "no_dc_block", version: "0.1.0" do
  set :sample_rate, 48000
  set :channels, 1
  set :block_size, 64
  set :target, :embedded
  set :denormal_flush, true

  param :gain, type: :float, min: 0.5, max: 2.0, default: 1.0, unit: :linear

  node :g, :gain, gain: :gain
  chain [:input, :g, :output]
  law :dc_safe
end
"#;

const CONFIG_ONLY_SPEC: &str = r#"
dsp "config_only", version: "0.1.0" do
  set :sample_rate, 48000
  set :channels, 2
  set :block_size, 128
  set :target, :embedded
  set :denormal_flush, true

  param :gain, type: :float, min: 0.0, max: 1.0, default: 0.5, unit: :linear
  node :g, :gain, gain: :gain
  chain [:input, :g, :output]
end
"#;

fn full_bundle() -> AnnealBundle {
    let ir = compile("full.rbst", FULL_SPEC).expect("compile full");
    emit_dsp_anneal_bundle(&ir)
}

fn cargo_anneal_ready() -> bool {
    Command::new("cargo")
        .args(["anneal", "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn build_and_run_validity(lib_src: &str, crate_name: &str, expected: u64, label: &str) {
    let dir = temp_dir(label);
    let lib = dir.0.join("lib.rs");
    fs::write(&lib, lib_src).expect("write lib.rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", crate_name, "-D", "warnings", "--out-dir"])
        .arg(&dir.0)
        .arg(&lib)
        .output()
        .expect("rustc");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "rustc failed for {label}:\n{stderr}");
    assert!(stderr.trim().is_empty(), "rustc warnings for {label}:\n{stderr}");
    let rlib = dir.0.join(format!("lib{crate_name}.rlib"));
    assert!(rlib.exists(), "expected rlib for {label} at {}", rlib.display());
    let driver = dir.0.join("driver.rs");
    fs::write(&driver, format!("fn main() {{ assert_eq!({crate_name}::dsp_config_valid(), {expected}); }}\n")).expect("write driver");
    let out2 = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-L"])
        .arg(&dir.0)
        .arg("--extern")
        .arg(format!("{crate_name}={}", rlib.display()))
        .arg("-o")
        .arg(dir.0.join("driver"))
        .arg(&driver)
        .output()
        .expect("rustc driver");
    assert!(out2.status.success(), "driver build failed for {label}:\n{}", String::from_utf8_lossy(&out2.stderr));
    let run = Command::new(dir.0.join("driver")).output().expect("run driver");
    assert!(run.status.success(), "validity driver failed for {label}:\n{}", String::from_utf8_lossy(&run.stderr));
}

#[test]
fn full_graph_passes_all_six_laws_deterministically() {
    let ir = compile("full.rbst", FULL_SPEC).expect("compile full");
    let report = eval_dsp_laws(&ir, 0x1234_5678_9abc_def0, Some(32));
    assert!(report.passed, "laws failed: {:?}", report.laws);
    assert_eq!(report.laws.len(), 6);
    for name in [
        "no_nan_output",
        "bounded_output",
        "param_clamp",
        "dc_safe",
        "cross_rate_stable",
        "bypass_identity",
    ] {
        assert!(law(&report, name).passed, "{name}: {}", law(&report, name).detail);
    }
    let again = eval_dsp_laws(&ir, 0x1234_5678_9abc_def0, Some(32));
    let json_a = format_dsp_law_report("full.rbst", &report, "json").expect("json");
    let json_b = format_dsp_law_report("full.rbst", &again, "json").expect("json");
    assert_eq!(json_a, json_b, "seeded law evaluation must be deterministic");
    assert!(json_a.contains("\"passed\": true"));
    let text = format_dsp_law_report("full.rbst", &report, "text").expect("text");
    assert!(text.contains("PASS"));
    assert!(text.contains("laws (6/6)"));
    assert!(text.contains(&format!("seed:        0x{}", report.seed_hex)));
    assert!(format_dsp_law_report("full.rbst", &report, "yaml").is_ok());
}

#[test]
fn unbounded_high_gain_graph_fails_bounded_output() {
    let ir = compile("unbounded.rbst", UNBOUNDED_SPEC).expect("compile");
    let report = eval_dsp_laws(&ir, 7, Some(16));
    let bounded = law(&report, "bounded_output");
    assert!(!bounded.passed, "bounded_output must genuinely fail: {}", bounded.detail);
    assert!(bounded.detail.contains("overshoot_samples="), "detail={}", bounded.detail);
    assert!(bounded.detail.contains("max_abs=1.000000"), "detail={}", bounded.detail);
    assert!(!report.passed);
}

#[test]
fn graph_without_dc_block_fails_dc_safe() {
    let ir = compile("no_dc.rbst", NO_DC_SPEC).expect("compile");
    let report = eval_dsp_laws(&ir, 11, Some(16));
    let dc = law(&report, "dc_safe");
    assert!(!dc.passed, "dc_safe must genuinely fail: {}", dc.detail);
    assert!(dc.detail.contains("dc_blocking_stage=false"), "detail={}", dc.detail);
}

#[test]
fn param_clamp_rejects_inverted_bounds_and_out_of_range_defaults() {
    let mut inverted = compile("full.rbst", FULL_SPEC).expect("compile");
    inverted.params[0].min = 10.0;
    inverted.params[0].max = 2.0;
    let r_inv = eval_dsp_laws(&inverted, 3, Some(8));
    assert!(!law(&r_inv, "param_clamp").passed, "inverted min>max must fail param_clamp");

    let mut bad_default = compile("full.rbst", FULL_SPEC).expect("compile");
    bad_default.params[0].default_f64 = 99.0;
    let r_def = eval_dsp_laws(&bad_default, 3, Some(8));
    assert!(!law(&r_def, "param_clamp").passed, "out-of-range default must fail param_clamp");
}

#[test]
fn empty_laws_run_non_vacuous_config_invariants() {
    let ir = compile("config.rbst", CONFIG_ONLY_SPEC).expect("compile");
    let report = eval_dsp_laws(&ir, 1, None);
    assert_eq!(report.laws.len(), 1);
    assert_eq!(report.laws[0].name, "config_invariants");
    assert!(report.laws[0].passed);

    let mut broken = ir.clone();
    broken.sample_rate = 100;
    let bad = eval_dsp_laws(&broken, 1, None);
    assert!(!bad.laws[0].passed, "config_invariants must not be tautological");
    assert!(bad.laws[0].detail.contains("sample_rate=100"));
}

#[test]
fn emitted_profile_v1_crate_passes_rustc_oracle() {
    let bundle = full_bundle();
    assert!(bundle.rust_source.contains("DELAY_DLY_CAP"));
    assert!(bundle.rust_source.contains("DELAY_CH_CAP"));
    assert!(bundle.rust_source.contains("HAS_BYPASS: bool = true"));
    assert!(bundle.rust_source.starts_with("#![no_std]"));
    // Proof.lean soundness: valid Lean Nat constructor + dynamic fuel + single-body root.
    assert!(bundle.proof_lean.contains("| zero =>"), "Proof.lean must match Nat.zero");
    assert!(bundle.proof_lean.contains(" 640 "), "fuel must scale with delay/chorus nodes (512 + 2*64 = 640)");
    let root_body = bundle.rust_source.split("pub fn dsp_config_valid()").nth(1).expect("root fn");
    assert!(!root_body.contains("valid_sample_rate("), "dsp_config_valid must be self-contained (1 MIR body)");

    let dir = temp_dir("rustc_oracle");
    let lib = dir.0.join("lib.rs");
    fs::write(&lib, &bundle.rust_source).expect("write lib.rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "dsp_anneal", "-D", "warnings", "--out-dir"])
        .arg(&dir.0)
        .arg(&lib)
        .output()
        .expect("rustc is available");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "rustc failed:\n{stderr}");
    assert!(stderr.trim().is_empty(), "rustc warnings:\n{stderr}");

    let rlib = dir.0.join("libdsp_anneal.rlib");
    assert!(rlib.exists(), "expected rlib at {}", rlib.display());
    let driver = dir.0.join("driver.rs");
    fs::write(&driver, DRIVER).expect("write driver");
    let out2 = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-L"])
        .arg(&dir.0)
        .arg("--extern")
        .arg(format!("dsp_anneal={}", rlib.display()))
        .arg("-o")
        .arg(dir.0.join("driver"))
        .arg(&driver)
        .output()
        .expect("rustc driver");
    let stderr2 = String::from_utf8_lossy(&out2.stderr).to_string();
    assert!(out2.status.success(), "driver build failed:\n{stderr2}");
    let run = Command::new(dir.0.join("driver")).output().expect("run driver");
    assert!(run.status.success(), "driver failed: {}", String::from_utf8_lossy(&run.stderr));
}

#[test]
fn invalid_negative_dsp_config_still_compiles_and_returns_zero() {
    let mut bad_ir = compile("full.rbst", FULL_SPEC).expect("compile");
    bad_ir.sample_rate = -48_000;
    let bundle = emit_dsp_anneal_bundle(&bad_ir);
    assert!(preflight_bundle(&bundle).is_ok());

    let dir = temp_dir("rustc_invalid_cfg");
    let lib = dir.0.join("lib.rs");
    fs::write(&lib, &bundle.rust_source).expect("write lib.rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "bad_dsp", "-D", "warnings", "--out-dir"])
        .arg(&dir.0)
        .arg(&lib)
        .output()
        .expect("rustc");
    assert!(out.status.success(), "rustc failed: {}", String::from_utf8_lossy(&out.stderr));

    let driver = dir.0.join("driver.rs");
    fs::write(&driver, "fn main() { assert_eq!(bad_dsp::dsp_config_valid(), 0); }\n").expect("write driver");
    let out2 = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "-L"])
        .arg(&dir.0)
        .arg("--extern")
        .arg(format!("bad_dsp={}", dir.0.join("libbad_dsp.rlib").display()))
        .arg("-o")
        .arg(dir.0.join("driver"))
        .arg(&driver)
        .output()
        .expect("rustc driver");
    assert!(out2.status.success(), "driver build failed: {}", String::from_utf8_lossy(&out2.stderr));
    let run = Command::new(dir.0.join("driver")).output().expect("run driver");
    assert!(run.status.success(), "invalid config must return 0: {}", String::from_utf8_lossy(&run.stderr));
}

const DRIVER: &str = r#"
fn main() {
    assert_eq!(dsp_anneal::dsp_config_valid(), 1);
    assert_eq!(dsp_anneal::PARAM_COUNT, 3);
    assert!(dsp_anneal::HAS_BYPASS);
    assert!(dsp_anneal::DENORMAL_FLUSH);
    assert!(!dsp_anneal::valid_sample_rate(7_999));
    assert!(dsp_anneal::valid_sample_rate(8_000));
    assert!(dsp_anneal::valid_sample_rate(384_000));
    assert!(!dsp_anneal::valid_sample_rate(384_001));
    assert!(!dsp_anneal::valid_block_size(15));
    assert!(dsp_anneal::valid_block_size(16));
    assert!(!dsp_anneal::valid_block_size(17));
    assert!(dsp_anneal::valid_block_size(256));
    assert!(dsp_anneal::valid_block_size(8_192));
    assert!(!dsp_anneal::valid_block_size(8_193));
    assert!(!dsp_anneal::valid_channels(0));
    assert!(dsp_anneal::valid_channels(1));
    assert!(dsp_anneal::valid_channels(16));
    assert!(!dsp_anneal::valid_channels(17));
    assert!(dsp_anneal::valid_audio_block_header(64, 2, 48_000));
    assert!(!dsp_anneal::valid_audio_block_header(0, 2, 48_000));
    assert_eq!(dsp_anneal::delay_ring_wrap(0, 0), 0);
    assert_eq!(dsp_anneal::delay_ring_wrap(7, 4), 3);
    let cap = 13u32;
    assert!(dsp_anneal::delay_ring_wrap(10_000, cap) < cap);
    assert_eq!(dsp_anneal::next_frame_index(u64::MAX - 1, 4), u64::MAX);
    assert_eq!(dsp_anneal::next_frame_index(u64::MAX, 1), u64::MAX);
    assert!(dsp_anneal::next_frame_index(8, 8) > 8);
    assert!(!dsp_anneal::bypass_routes_dry(0));
    assert!(dsp_anneal::bypass_routes_dry(1));
}
"#;

#[test]
fn preflight_passes_emitted_bundle_and_targeted_init_import() {
    let mut bundle = full_bundle();
    if let Err(errors) = preflight_bundle(&bundle) {
        panic!("emitted bundle must pass preflight: {errors:?}");
    }
    bundle.spec_lean = bundle.spec_lean.replace(
        "public import Trusted.MirSemantics",
        "public import Trusted.MirSemantics\nimport Init.Data.BitVec",
    );
    assert!(preflight_bundle(&bundle).is_ok(), "targeted Init.* import must be permitted");
    assert!(bundle.request_json.contains("\"schema_version\": 1"));
    assert!(bundle.request_json.contains("Spec.lean"));
    assert!(bundle.spec_lean.contains("public import Trusted.MirSemantics"));
    assert!(bundle.proof_lean.contains("import Anneal.MirWp"));
    assert!(!bundle.spec_lean.contains("sorry"));
    assert!(!bundle.proof_lean.contains("sorry"));
}

#[test]
fn preflight_rejects_adversarial_bundles() {
    let bundle = full_bundle();
    let mut cases: Vec<(&str, AnnealBundle)> = Vec::new();

    let mut x = bundle.clone();
    x.spec_lean.push_str("\nimport Init\n");
    cases.push(("monolithic import Init", x));

    let mut x = bundle.clone();
    x.spec_lean.push_str("\nimport Init -- trailing comment\n");
    cases.push(("monolithic import Init with comment", x));

    let mut x = bundle.clone();
    x.proof_lean.push_str("\ntheorem cheat : True := by sorry\n");
    cases.push(("sorry", x));

    let mut x = bundle.clone();
    x.proof_lean.push_str("\naxiom\tcheat : False\n");
    cases.push(("tab axiom", x));

    let mut x = bundle.clone();
    x.spec_lean = x.spec_lean.replace("fun _ _ => True", "fun _ _ => False");
    cases.push(("vacuous safety", x));

    let mut x = bundle.clone();
    x.spec_lean.push_str("\nimport Anneal.MirWp\n");
    cases.push(("spec imports Anneal", x));

    let mut x = bundle.clone();
    x.rust_source.push_str("\npub fn bad(x_val: f32) -> f32 { x_val }\n");
    cases.push(("f32", x));

    let mut x = bundle.clone();
    x.rust_source.push_str("\npub fn bad_panic() { panic!(\"boom\") }\n");
    cases.push(("panic macro", x));

    let mut x = bundle.clone();
    x.rust_source.push_str("\npub unsafe fn bad2() {}\n");
    cases.push(("unsafe", x));

    let mut x = bundle.clone();
    x.rust_source.push_str("\npub fn bad3() -> u32 { let p: *const u32 = core::ptr::null(); *p }\n");
    cases.push(("raw pointer", x));

    let mut x = bundle.clone();
    x.request_json = "{\"schema_version\": 1}".to_string();
    cases.push(("malformed request", x));

    let mut x = bundle.clone();
    x.request_json = "{ not json".to_string();
    cases.push(("invalid json", x));

    for (label, case) in cases {
        assert!(preflight_bundle(&case).is_err(), "expected preflight failure: {label}");
    }
}

#[test]
fn receipt_v3_auditor_is_strict() {
    let good = r#"{"schema_version":3,"status":"selected_unit_verified","taint_reasons":[],"elaboration_sandbox":"bubblewrap","spec_closure_sha256":"abc","assumptions":[]}"#;
    let audit = parse_and_audit_receipt_v3(good);
    assert!(audit.valid && audit.untainted);
    assert_eq!(audit.status, "selected_unit_verified");
    assert!(audit.errors.is_empty());

    let tainted = good.replace("\"taint_reasons\":[]", "\"taint_reasons\":[\"sorry_in_proof\"]");
    let audit = parse_and_audit_receipt_v3(&tainted);
    assert!(!audit.valid && !audit.untainted);
    assert!(audit.errors.iter().any(|e| e.contains("tainted")), "{:?}", audit.errors);

    let wrong_schema = good.replace("\"schema_version\":3", "\"schema_version\":2");
    assert!(!parse_and_audit_receipt_v3(&wrong_schema).valid);

    let failed = good.replace("selected_unit_verified", "proof_failed");
    assert!(!parse_and_audit_receipt_v3(&failed).valid);

    let sandbox_none = good.replace("\"bubblewrap\"", "\"none\"");
    assert!(!parse_and_audit_receipt_v3(&sandbox_none).valid);

    let sandbox_upper_none = good.replace("\"bubblewrap\"", "\"NONE\"");
    assert!(!parse_and_audit_receipt_v3(&sandbox_upper_none).valid);

    let sandbox_empty = good.replace("\"bubblewrap\"", "\"\"");
    assert!(!parse_and_audit_receipt_v3(&sandbox_empty).valid);

    let sandbox_missing = r#"{"schema_version":3,"status":"selected_unit_verified","taint_reasons":[],"spec_closure_sha256":"abc","assumptions":[]}"#;
    assert!(!parse_and_audit_receipt_v3(sandbox_missing).valid);

    let missing_status = r#"{"schema_version":3}"#;
    assert!(!parse_and_audit_receipt_v3(missing_status).valid);

    let broken = parse_and_audit_receipt_v3("not json");
    assert!(!broken.valid && !broken.errors.is_empty());
}

#[test]
fn cargo_anneal_oracle_reports_honestly() {
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal verification");
        return;
    }
    let bundle = full_bundle();
    let dir = temp_dir("anneal_verify");
    let installed = cargo_anneal_ready();
    let result = verify_bundle_with_cargo_anneal(&bundle, &dir.0);
    if installed && result.status != AnnealRunStatus::SetupRequired {
        assert_eq!(
            result.status,
            AnnealRunStatus::Verified,
            "cargo-anneal is installed and set up but did not verify the canonical bundle: status={:?} detail={}",
            result.status,
            result.detail
        );
        let audit = result.audit.as_ref().expect("verified run must carry an audit");
        assert!(audit.valid && audit.untainted, "receipt audit must be clean: {:?}", audit);
        assert!(result.receipt.is_some());
    }
    if !installed {
        assert!(
            matches!(result.status, AnnealRunStatus::ToolchainMissing | AnnealRunStatus::SetupRequired),
            "missing cargo-anneal must never be reported as Verified: {:?} {}",
            result.status,
            result.detail
        );
        assert!(result.receipt.is_none());
    }
    assert!(dir.0.join("lib.rs").exists());
    assert!(dir.0.join("request.json").exists());
    assert!(dir.0.join("Spec.lean").exists());
    assert!(dir.0.join("Proof.lean").exists());
}

#[test]
fn negative_mutant_rejected_by_anneal_oracle() {
    let bundle = full_bundle();
    // Positive polarity: the canonical bundle compiles clean and returns 1.
    assert!(preflight_bundle(&bundle).is_ok(), "canonical bundle must preflight");
    build_and_run_validity(&bundle.rust_source, "dsp_pos", 1, "mutant_pos");

    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal verification");
        return;
    }

    let installed = cargo_anneal_ready();
    let pos_dir = temp_dir("mutant_pos_verify");
    let pos = verify_bundle_with_cargo_anneal(&bundle, &pos_dir.0);
    let live_ready = installed && pos.status != AnnealRunStatus::SetupRequired;
    if live_ready {
        assert_eq!(
            pos.status,
            AnnealRunStatus::Verified,
            "positive bundle must verify live: status={:?} detail={}",
            pos.status,
            pos.detail
        );
        let audit = pos.audit.as_ref().expect("live verify must carry an audit");
        assert!(audit.valid && audit.untainted, "live receipt must be untainted: {:?}", audit);
        assert!(pos.receipt.is_some());
    } else if !installed {
        assert!(
            matches!(pos.status, AnnealRunStatus::ToolchainMissing | AnnealRunStatus::SetupRequired),
            "missing cargo-anneal must stay honest: {:?} {}",
            pos.status,
            pos.detail
        );
    }

    // Mutant A: broken scalar invariant (sample_rate = 0) -> dsp_config_valid() == 0.
    let mut bad_ir = compile("full.rbst", FULL_SPEC).expect("compile");
    bad_ir.sample_rate = 0;
    let mutant_a = emit_dsp_anneal_bundle(&bad_ir);
    assert!(preflight_bundle(&mutant_a).is_ok(), "mutant A is structurally valid and must preflight");
    build_and_run_validity(&mutant_a.rust_source, "dsp_mut_a", 0, "mutant_a_compile");
    if live_ready {
        let a_dir = temp_dir("mutant_a_verify");
        let a = verify_bundle_with_cargo_anneal(&mutant_a, &a_dir.0);
        assert_eq!(a.status, AnnealRunStatus::Failed, "broken scalar invariant must be killed by the oracle: status={:?} detail={}", a.status, a.detail);
        if let Some(audit) = a.audit.as_ref() {
            assert!(!(audit.valid && audit.untainted), "a failing run must not carry an untainted valid receipt: {:?}", audit);
        }
    }

    // Mutant B1: tampered proof containing `sorry`.
    let mut proof_bad = bundle.clone();
    proof_bad.proof_lean.push_str("\ntheorem cheat : True := by sorry\n");
    assert!(preflight_bundle(&proof_bad).is_err(), "sorry proof must be rejected by preflight");
    let b_dir = temp_dir("mutant_b_sorry");
    let b = verify_bundle_with_cargo_anneal(&proof_bad, &b_dir.0);
    assert_eq!(b.status, AnnealRunStatus::Failed, "sorry proof must fail: status={:?} detail={}", b.status, b.detail);

    // Mutant B2: spec expects return value 2 instead of 1.
    let mut spec_bad = bundle.clone();
    spec_bad.spec_lean = spec_bad.spec_lean.replace("BitVec.ofNat 128 1", "BitVec.ofNat 128 2");
    assert_ne!(spec_bad.spec_lean, bundle.spec_lean, "spec mutation must change the text");
    assert!(preflight_bundle(&spec_bad).is_ok(), "wrong-but-structural spec still preflights");
    if live_ready {
        let b2_dir = temp_dir("mutant_b_spec");
        let b2 = verify_bundle_with_cargo_anneal(&spec_bad, &b2_dir.0);
        assert_eq!(b2.status, AnnealRunStatus::Failed, "wrong expected return must fail live: status={:?} detail={}", b2.status, b2.detail);
    }
}
