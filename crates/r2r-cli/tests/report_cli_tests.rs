use r2r_core::r2r_laws::ct_verify::{CtDisasmReport, DseDisasmReport};
use r2r_core::r2r_laws::{CtReceipt, EpistemicTrustReport, TrustGrade};
use r2r_core::BuildManifest;

fn sample_ct_report() -> CtDisasmReport {
    CtDisasmReport {
        symbol: "ct_op".to_string(),
        instruction_count: 16,
        forward_cond_branches: 0,
        backward_cond_branches: 0,
        in_loop_cond_branches: 0,
        var_time_div_insns: 0,
    }
}

fn sample_dse_report() -> DseDisasmReport {
    DseDisasmReport {
        symbol: "wipe_secret".to_string(),
        instruction_count: 8,
        zero_store_evidence: 1,
    }
}
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-cli-report-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn write_file(base: &Path, rel: &str, content: &str) -> PathBuf {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write fixture");
    full
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const CORE_WITH_LAW: &str = r#"core "pure_math", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :double_u64, returns: :u64 do
    param :x, :u64
    body do |x|
      x.saturating_add(x)
    end
  end

  law :double_ge_input, cases: 16 do
    forall :x, :u64, min: 0, max: 1000
    body do |x|
      double_u64(x) >= x
    end
  end
end
"#;

const CORE_NO_LAWS: &str = r#"core "no_laws", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :inc, returns: :u64 do
    param :x, :u64
    body do |x|
      x.saturating_add(1)
    end
  end
end
"#;

const CLI_BOUNDARY_PART: &str = r#"cli "edge_cli", version: "0.1.0" do
  command :ping do
    run do
      "pong"
    end
  end
end
"#;

const CORE_CRYPTO_PART: &str = r#"core "vault_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :add_vals, returns: :i64 do
    param :a, :i64
    param :b, :i64
    body do |a, b|
      a + b
    end
  end
end
"#;

const COMPOSE_DIRECT: &str = r#"compose :secure_app do
  shape :AddReq do
    field :a, :i64
    field :b, :i64
  end

  part :edge, dsl: :cli
  part :vault, dsl: :zero_core

  output :binary do
    entry :edge
    connect :edge, to: :vault, over: :direct do
      operation :add_vals, takes: :AddReq, gives: :i64, effects: [:pure]
    end
  end
end
"#;

#[test]
fn report_core_with_law_json_and_text_no_cache() {
    let dir = temp_dir("core-with-law");
    let spec = write_file(&dir, "pure_math.rbst", CORE_WITH_LAW);
    let spec_s = spec.to_str().unwrap();

    let (code, json_out, err) = run_r2r(&["report", spec_s, "--format", "json", "--no-cache"]);
    assert_eq!(code, 0, "report --format json failed: stderr={err}");

    let report: EpistemicTrustReport =
        serde_json::from_str(&json_out).expect("parse EpistemicTrustReport JSON");
    assert!(report.verify_self_digest().is_ok(), "self-digest must verify");
    assert!(report.cache_bypassed);
    assert!(report.laws.declared >= 1);
    assert!(report.laws.executed >= 1);
    assert_eq!(report.axioms.total_axioms, 0);
    assert_eq!(report.grade, TrustGrade::Tier0Checked);

    let v: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(v["grade"], "tier0_checked");

    let (tcode, text_out, terr) = run_r2r(&["report", spec_s, "--no-cache"]);
    assert_eq!(tcode, 0, "report text failed: stderr={terr}");
    assert!(text_out.contains("Epistemic Trust Report"), "out={text_out}");
    assert!(text_out.contains("Grade: tier0_checked"), "out={text_out}");
    assert!(text_out.contains("Laws: declared="), "out={text_out}");
}

#[test]
fn report_detects_escape_hatch_axioms_across_compose_parts() {
    let dir = temp_dir("escape-axioms");
    write_file(
        &dir,
        "rust/extra.rs",
        "pub fn extra_val() -> i64 { 42 }\n",
    );
    write_file(
        &dir,
        "bindings/extra_bind.rbst",
        r#"module ExtraBind
  crate "hex", "0.4"

  sig { params(raw: String).returns(String) }
  rust "hex::encode(raw)"
  def self.encode(raw); end
end
"#,
    );
    write_file(
        &dir,
        "edge.rbst",
        r#"cli "edge_cli", version: "0.1.0" do
  rust_item "fn _cli_escape() {}"
  command :ping do
    run do
      "ok"
    end
  end
end
"#,
    );
    write_file(
        &dir,
        "web_app.rbst",
        r#"application "web_app", version: "0.1.0" do
  rust_file "rust/extra.rs", as: :extra
  use_bindings :extra_bind
  get "/health" do
    render json: { ok: true }
  end
end
"#,
    );
    let compose = write_file(
        &dir,
        "compose.rbst",
        r#"compose :mixed_app do
  part :edge, dsl: :cli
  part :web_app, dsl: :web
  output :binary do
    entry :edge
    serve :web_app
  end
end
"#,
    );

    let (code, out, err) = run_r2r(&["report", compose.to_str().unwrap(), "--format", "json", "--no-cache"]);
    assert_eq!(code, 0, "report failed: stderr={err}");
    let report: EpistemicTrustReport =
        serde_json::from_str(&out).expect("valid EpistemicTrustReport");
    assert!(!report.axioms.pure_dsl);
    assert!(report.axioms.rust_items_count >= 1, "axioms={:?}", report.axioms);
    assert!(
        report.axioms.rust_files.iter().any(|f| f.contains("extra.rs")),
        "expected rust_file extra.rs in axioms: {:?}",
        report.axioms
    );
    assert!(
        report.axioms.use_bindings.iter().any(|b| b == "extra_bind"),
        "expected use_bindings extra_bind in axioms: {:?}",
        report.axioms
    );
    assert!(
        report.axioms.total_axioms >= 3,
        "expected total_axioms >= 3: {:?}",
        report.axioms
    );
}

#[test]
fn report_honest_zero_executed_laws_is_unverified() {
    let dir = temp_dir("zero-laws");
    let core_spec = write_file(&dir, "no_laws.rbst", CORE_NO_LAWS);
    let (code, out, err) = run_r2r(&["report", core_spec.to_str().unwrap(), "--format", "json", "--no-cache"]);
    assert_eq!(code, 0, "stderr={err}");
    let r1: EpistemicTrustReport = serde_json::from_str(&out).unwrap();
    assert_eq!(r1.laws.executed, 0);
    assert_eq!(r1.grade, TrustGrade::Unverified);

    let cli_with_declared_law = write_file(
        &dir,
        "cli_law.rbst",
        r#"cli "demo_cli", version: "0.1.0" do
  helper :id_fn, args: %i[string], returns: :string do |s|
    s
  end
  command :hi do
    run do
      "hi"
    end
  end
  law :id_roundtrip do
    id_fn("a") == "a"
  end
end
"#,
    );
    let (code2, out2, err2) = run_r2r(&[
        "report",
        cli_with_declared_law.to_str().unwrap(),
        "--format",
        "json",
        "--no-cache",
    ]);
    assert_eq!(code2, 0, "stderr={err2}");
    let r2: EpistemicTrustReport = serde_json::from_str(&out2).unwrap();
    assert!(r2.laws.declared >= 1);
    assert_eq!(r2.laws.executed, 0);
    assert_eq!(r2.grade, TrustGrade::Unverified);
}

#[test]
fn release_and_fips_builds_fail_closed_without_lock_and_tamper_fails_report() {
    let dir = temp_dir("boundary-lock-v2");
    write_file(&dir, "edge.rbst", CLI_BOUNDARY_PART);
    write_file(&dir, "vault.rbst", CORE_CRYPTO_PART);
    let compose = write_file(&dir, "compose.rbst", COMPOSE_DIRECT);
    let compose_s = compose.to_str().unwrap();

    let out_rel_missing = dir.join("out_rel_missing");
    let (code_rel, _out, err_rel) = run_r2r(&[
        "build",
        compose_s,
        "--release",
        "--emit-only",
        "-o",
        out_rel_missing.to_str().unwrap(),
    ]);
    assert_ne!(code_rel, 0, "release build without boundary.lock must fail");
    assert!(
        err_rel.contains("E-COMPOSE-BOUNDARY-LOCK-MISSING"),
        "expected E-COMPOSE-BOUNDARY-LOCK-MISSING in stderr: {err_rel}"
    );

    let out_fips_missing = dir.join("out_fips_missing");
    let (code_fips, _out, err_fips) = run_r2r(&[
        "build",
        compose_s,
        "--fips",
        "--emit-only",
        "-o",
        out_fips_missing.to_str().unwrap(),
    ]);
    assert_ne!(code_fips, 0, "fips build without boundary.lock must fail");
    assert!(
        err_fips.contains("E-COMPOSE-BOUNDARY-LOCK-MISSING"),
        "expected E-COMPOSE-BOUNDARY-LOCK-MISSING in stderr: {err_fips}"
    );

    let out_dev = dir.join("out_dev");
    let (code_dev, _out, err_dev) = run_r2r(&[
        "build",
        compose_s,
        "--emit-only",
        "-o",
        out_dev.to_str().unwrap(),
    ]);
    assert_eq!(code_dev, 0, "dev emit-only must succeed: stderr={err_dev}");
    let emitted_lock = fs::read_to_string(out_dev.join("boundary.lock")).expect("read emitted boundary.lock");
    write_file(&dir, "boundary.lock", &emitted_lock);

    let out_rel_ok = dir.join("out_rel_ok");
    let (code_ok, _out, err_ok) = run_r2r(&[
        "build",
        compose_s,
        "--release",
        "--emit-only",
        "-o",
        out_rel_ok.to_str().unwrap(),
    ]);
    assert_eq!(code_ok, 0, "release build with committed v2 boundary.lock must succeed: stderr={err_ok}");

    let (rc, rout, rerr) = run_r2r(&["report", compose_s, "--format", "json", "--no-cache"]);
    assert_eq!(rc, 0, "report with valid v2 lock failed: stderr={rerr}");
    let rep: EpistemicTrustReport = serde_json::from_str(&rout).unwrap();
    let bl = rep.boundary_lock.as_ref().expect("boundary_lock summary");
    assert!(bl.present);
    assert_eq!(bl.schema_version, Some(2));
    assert!(bl.self_digest_valid);
    assert!(!bl.drifted);

    let mut tampered_val: serde_json::Value = serde_json::from_str(&emitted_lock).unwrap();
    tampered_val["compose_name"] = serde_json::Value::String("evil_compose".to_string());
    write_file(&dir, "boundary.lock", &serde_json::to_string_pretty(&tampered_val).unwrap());

    let out_tamper = dir.join("out_tamper");
    let (code_t, _out, err_t) = run_r2r(&[
        "build",
        compose_s,
        "--release",
        "--emit-only",
        "-o",
        out_tamper.to_str().unwrap(),
    ]);
    assert_ne!(code_t, 0, "tampered boundary.lock must fail release build");
    assert!(
        err_t.contains("E-COMPOSE-BOUNDARY-TAMPERED"),
        "expected E-COMPOSE-BOUNDARY-TAMPERED in stderr: {err_t}"
    );

    let (trc, trout, terr) = run_r2r(&["report", compose_s, "--format", "json", "--no-cache"]);
    assert_eq!(trc, 0, "report must still emit failed trust ledger on tampered lock: stderr={terr}");
    let trep: EpistemicTrustReport = serde_json::from_str(&trout).unwrap();
    assert_eq!(trep.grade, TrustGrade::Failed);
    let tbl = trep.boundary_lock.as_ref().expect("boundary_lock summary");
    assert!(tbl.present);
    assert!(!tbl.self_digest_valid);
}

#[test]
fn report_global_json_envelope_wraps_output() {
    let dir = temp_dir("global-json");
    let spec = write_file(&dir, "pure_math.rbst", CORE_WITH_LAW);
    let (code, out, err) = run_r2r(&["--json", "report", spec.to_str().unwrap(), "--no-cache"]);
    assert_eq!(code, 0, "global --json report failed: stderr={err}");
    let env: serde_json::Value = serde_json::from_str(&out).expect("valid envelope json");
    assert_eq!(env["ok"], true);
    let text = env["output"].as_str().expect("string output");
    assert!(text.contains("Epistemic Trust Report"), "output={text}");
}

#[test]
fn report_fails_closed_on_failing_or_conflicting_ct_receipt() {
    let dir = temp_dir("ct-fail-closed");
    let spec = write_file(&dir, "pure_math.rbst", CORE_WITH_LAW);
    let spec_s = spec.to_str().unwrap();

    // 1) Valid digest but all_ct_passed = false -> TrustGrade::Failed
    let bad_ct = CtReceipt::new("pure_math", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu", Vec::new(), Vec::new(), vec![sample_dse_report()], BTreeMap::new(), false, true);
    write_file(&dir, "ct-receipt.json", &bad_ct.to_json_pretty().unwrap());
    let (c1, out1, err1) = run_r2r(&["report", spec_s, "--format", "json", "--no-cache"]);
    assert_eq!(c1, 0, "stderr={err1}");
    let r1: EpistemicTrustReport = serde_json::from_str(&out1).unwrap();
    assert_eq!(r1.grade, TrustGrade::Failed);
    assert!(r1.ct.receipt_present && r1.ct.receipt_valid && !r1.ct.binary_ct_verified);

    // 2) Valid digest but all_dse_passed = false -> TrustGrade::Failed
    let bad_dse = CtReceipt::new("pure_math", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu", Vec::new(), vec![sample_ct_report()], Vec::new(), BTreeMap::new(), true, false);
    write_file(&dir, "ct-receipt.json", &bad_dse.to_json_pretty().unwrap());
    let (c2, out2, err2) = run_r2r(&["report", spec_s, "--format", "json", "--no-cache"]);
    assert_eq!(c2, 0, "stderr={err2}");
    let r2: EpistemicTrustReport = serde_json::from_str(&out2).unwrap();
    assert_eq!(r2.grade, TrustGrade::Failed);
    assert!(r2.ct.receipt_present && r2.ct.receipt_valid && !r2.ct.anti_dse_verified);

    // 3) Passing CT receipt whose checksum conflicts with sibling Cargo.lock -> TrustGrade::Failed
    write_file(
        &dir,
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"subtle\"\nversion = \"2.6.1\"\nchecksum = \"1111aaaa\"\n",
    );
    let mut prims = BTreeMap::new();
    prims.insert("subtle@2.6.1".to_string(), "9999ffff".to_string());
    let conflict = CtReceipt::new("pure_math", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu", Vec::new(), vec![sample_ct_report()], vec![sample_dse_report()], prims, true, true);
    write_file(&dir, "ct-receipt.json", &conflict.to_json_pretty().unwrap());
    let (c3, out3, err3) = run_r2r(&["report", spec_s, "--format", "json", "--no-cache"]);
    assert_eq!(c3, 0, "stderr={err3}");
    let r3: EpistemicTrustReport = serde_json::from_str(&out3).unwrap();
    assert_eq!(r3.grade, TrustGrade::Failed);
    assert!(r3.ct.receipt_present && !r3.ct.receipt_valid);
}

#[test]
fn report_reads_vetted_cargo_lock_when_root_cargo_lock_absent() {
    let dir = temp_dir("vetted-lock-fallback");
    let spec = write_file(&dir, "pure_math.rbst", CORE_WITH_LAW);
    write_file(
        &dir,
        "vetted/Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"subtle\"\nversion = \"2.6.1\"\nchecksum = \"aaaa1111\"\n\n[[package]]\nname = \"zeroize\"\nversion = \"1.8.1\"\nchecksum = \"bbbb2222\"\n",
    );
    let (code, out, err) = run_r2r(&["report", spec.to_str().unwrap(), "--format", "json", "--no-cache"]);
    assert_eq!(code, 0, "report failed: stderr={err}");
    let rep: EpistemicTrustReport = serde_json::from_str(&out).expect("valid report json");
    assert_eq!(rep.ct.vetted_ct_primitives.get("subtle@2.6.1").map(String::as_str), Some("aaaa1111"));
    assert_eq!(rep.ct.vetted_ct_primitives.get("zeroize@1.8.1").map(String::as_str), Some("bbbb2222"));
}

#[test]
fn report_example_only_laws_stay_unverified_and_ct_summary_preserves_metadata() {
    let dir = temp_dir("example-only-ct-meta");
    let example_only = r#"core "example_only", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :double_u64, returns: :u64 do
    param :x, :u64
    body do |x|
      x.saturating_add(x)
    end
  end

  law :double_two, cases: 1 do
    body do
      double_u64(2) == 4
    end
  end
end
"#;
    let spec = write_file(&dir, "example_only.rbst", example_only);
    let bin_sha = "cd".repeat(32);
    let receipt = CtReceipt::new(
        "example_only",
        "x86_64",
        bin_sha.clone(),
        "x86_64-unknown-linux-gnu",
        vec!["ffi_shim".to_string()],
        vec![sample_ct_report()],
        vec![sample_dse_report()],
        BTreeMap::new(),
        true,
        true,
    );
    write_file(&dir, "ct-receipt.json", &receipt.to_json_pretty().unwrap());

    let (code, json_out, err) = run_r2r(&["report", spec.to_str().unwrap(), "--format", "json", "--no-cache"]);
    assert_eq!(code, 0, "report --format json failed: stderr={err}");
    let rep: EpistemicTrustReport = serde_json::from_str(&json_out).unwrap();
    assert_eq!(rep.laws.executed, 1);
    assert_eq!(rep.laws.property_laws_executed, 0);
    assert_eq!(rep.laws.example_tests_executed, 1);
    assert!(!rep.laws.non_vacuous);
    assert_eq!(rep.grade, TrustGrade::Unverified);
    assert!(
        rep.grade_reasons.iter().any(|r| r.contains("property_laws_executed == 0")),
        "reasons={:?}",
        rep.grade_reasons
    );
    assert_eq!(rep.ct.binary_sha256.as_deref(), Some(bin_sha.as_str()));
    assert_eq!(rep.ct.target_triple.as_deref(), Some("x86_64-unknown-linux-gnu"));
    assert_eq!(rep.ct.exclusions, vec!["ffi_shim".to_string()]);

    let (tcode, text_out, terr) = run_r2r(&["report", spec.to_str().unwrap(), "--no-cache"]);
    assert_eq!(tcode, 0, "report text failed: stderr={terr}");
    assert!(text_out.contains("Grade: unverified"), "out={text_out}");
    assert!(text_out.contains(&format!("binary_sha256={bin_sha}")), "out={text_out}");
    assert!(text_out.contains("target_triple=x86_64-unknown-linux-gnu"), "out={text_out}");
    assert!(
        text_out.contains("without local binary cross-check"),
        "text report must note unchecked local binary: {text_out}"
    );
}

#[test]
fn report_rejects_unsealed_or_tampered_cached_manifest_vacuous_ct_and_missing_part() {
    // (a) Tampered/unsealed r2r-manifest.json rejected by load_cached_pcc
    let dir = temp_dir("tampered-cached-pcc");
    let spec = write_file(&dir, "pure_math.rbst", CORE_WITH_LAW);
    let spec_s = spec.to_str().unwrap();
    let out_dir = dir.join("build").join("pure_math");
    let (bc, _bout, berr) = run_r2r(&["build", spec_s, "--emit-only", "-o", out_dir.to_str().unwrap()]);
    assert_eq!(bc, 0, "build failed: {berr}");

    let manifest_path = out_dir.join("r2r-manifest.json");
    let mut manifest: BuildManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert!(manifest.verify_self_digest().is_ok(), "fresh manifest must have valid self-digest");
    let mut v: serde_json::Value = serde_json::to_value(&manifest).unwrap();
    v["pcc_ledger"] = serde_json::json!({
        "tier0": { "total_laws": 1, "property_laws": 1, "total_cases": 16, "non_vacuous": true, "invariants_passed": [] },
        "kani": { "harness_count": 1, "harness_names": ["fake"], "harness_sha256": "00".repeat(32), "status": "proved" },
        "anneal": {
            "schema_version": 3, "profile": "v1_scalar", "roots": ["x"], "status": "verified",
            "untainted": true, "elaboration_sandbox": "bwrap", "taint_reasons": [], "assumptions": [],
            "spec_closure_sha256": "11".repeat(32), "bundle_sha256": "22".repeat(32),
            "universal_proof": true, "emitted_source_sha256": "33".repeat(32)
        }
    });
    v.as_object_mut().unwrap().remove("manifest_sha256");
    fs::write(&manifest_path, serde_json::to_string_pretty(&v).unwrap()).unwrap();

    let (rc, rout, rerr) = run_r2r(&["report", spec_s, "--format", "json"]);
    assert_eq!(rc, 0, "report failed: {rerr}");
    let rep: EpistemicTrustReport = serde_json::from_str(&rout).unwrap();
    assert_eq!(rep.grade, TrustGrade::Tier0Checked, "unsealed cached PCC must not elevate grade: {rep:?}");
    assert_ne!(
        rep.pcc_ledger.kani.as_ref().map(|k| k.status.as_str()),
        Some("proved"),
        "tampered cached kani must be rejected"
    );
    assert!(rep.pcc_ledger.anneal.is_none(), "tampered cached anneal must be rejected");

    // Re-sealing manifest_sha256 with mismatched kani/anneal source digests must ALSO be rejected
    manifest = serde_json::from_value(v).unwrap();
    manifest = manifest.seal_digest();
    fs::write(&manifest_path, manifest.to_json_pretty().unwrap()).unwrap();
    let (rc2, rout2, rerr2) = run_r2r(&["report", spec_s, "--format", "json"]);
    assert_eq!(rc2, 0, "report failed: {rerr2}");
    let rep2: EpistemicTrustReport = serde_json::from_str(&rout2).unwrap();
    assert_eq!(rep2.grade, TrustGrade::Tier0Checked, "digest-mismatched cached PCC must be rejected: {rep2:?}");
    assert!(rep2.pcc_ledger.anneal.is_none());

    // (b) Vacuous empty-reports ct-receipt.json rejected -> TrustGrade::Failed
    let ct_dir = temp_dir("vacuous-ct-receipt");
    let ct_spec = write_file(&ct_dir, "pure_math.rbst", CORE_WITH_LAW);
    let vacuous = CtReceipt::new(
        "pure_math", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu",
        Vec::new(), Vec::new(), Vec::new(), BTreeMap::new(), true, true,
    );
    write_file(&ct_dir, "ct-receipt.json", &vacuous.to_json_pretty().unwrap());
    let (vc, vout, verr) = run_r2r(&["report", ct_spec.to_str().unwrap(), "--format", "json", "--no-cache"]);
    assert_eq!(vc, 0, "stderr={verr}");
    let vrep: EpistemicTrustReport = serde_json::from_str(&vout).unwrap();
    assert_eq!(vrep.grade, TrustGrade::Failed);
    assert!(vrep.ct.receipt_present && !vrep.ct.receipt_valid);

    // On-disk binary mismatch against receipt.binary_sha256 fails closed
    let real_ct = CtReceipt::new(
        "pure_math", "x86_64", "ab".repeat(32), "x86_64-unknown-linux-gnu",
        Vec::new(), vec![sample_ct_report()], vec![sample_dse_report()], BTreeMap::new(), true, true,
    );
    write_file(&ct_dir, "ct-receipt.json", &real_ct.to_json_pretty().unwrap());
    write_file(&ct_dir, "pure_math", "wrong-binary-bytes");
    let (mc, mout, merr) = run_r2r(&["report", ct_spec.to_str().unwrap(), "--format", "json", "--no-cache"]);
    assert_eq!(mc, 0, "stderr={merr}");
    let mrep: EpistemicTrustReport = serde_json::from_str(&mout).unwrap();
    assert_eq!(mrep.grade, TrustGrade::Failed);
    assert!(mrep.ct.receipt_present && !mrep.ct.receipt_valid);

    // (c) Unreadable/missing compose part fails closed
    let comp_dir = temp_dir("missing-compose-part");
    let comp = write_file(&comp_dir, "compose.rbst", COMPOSE_DIRECT);
    let (cc, _cout, cerr) = run_r2r(&["report", comp.to_str().unwrap(), "--no-cache"]);
    assert_ne!(cc, 0, "compose with missing part must fail closed");
    assert!(!cerr.is_empty(), "expected error message on stderr");
}
