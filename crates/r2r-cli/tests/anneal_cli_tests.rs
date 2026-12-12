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
        .join("r2r-cli-anneal-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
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

fn write_spec(dir: &Path, name: &str, src: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, src).expect("write spec");
    path
}

fn law<'a>(report: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    report["laws"]
        .as_array()
        .expect("laws array")
        .iter()
        .find(|l| l["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("missing law {name}: {report}"))
}

const VALID_DSP_SPEC: &str = r#"
dsp "anneal_full", version: "0.1.0" do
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

const FAILING_DSP_SPEC: &str = r#"
dsp "anneal_unbounded", version: "0.1.0" do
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

const LAW_NAMES: [&str; 6] = [
    "no_nan_output",
    "bounded_output",
    "param_clamp",
    "dc_safe",
    "cross_rate_stable",
    "bypass_identity",
];

#[test]
fn law_valid_dsp_reports_all_six_laws_passing() {
    let dir = temp_dir("law-valid");
    let spec = write_spec(&dir, "anneal_full.rbst", VALID_DSP_SPEC);
    let spec_s = spec.to_str().unwrap();

    let (code, out, err) = run_r2r(&["law", spec_s]);
    assert_eq!(code, 0, "law text failed: stderr={err}");
    assert!(out.contains("laws (6/6)"), "out={out}");
    assert!(out.contains("PASS"), "out={out}");

    let (code, out, err) = run_r2r(&["law", spec_s, "--format", "json"]);
    assert_eq!(code, 0, "law json failed: stderr={err}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("valid law json");
    assert_eq!(report["passed"].as_bool(), Some(true), "report={report}");
    assert_eq!(report["laws"].as_array().map(|l| l.len()), Some(6));
    for name in LAW_NAMES {
        assert_eq!(law(&report, name)["passed"].as_bool(), Some(true), "{name} failed: {}", law(&report, name));
    }
}

#[test]
fn law_failing_dsp_exits_non_zero_and_reports_bounded_output() {
    let dir = temp_dir("law-failing");
    let spec = write_spec(&dir, "anneal_unbounded.rbst", FAILING_DSP_SPEC);
    let (code, _out, err) = run_r2r(&["law", spec.to_str().unwrap(), "--format", "json"]);
    assert_ne!(code, 0, "failing dsp law must exit non-zero");
    assert!(err.contains("bounded_output"), "err={err}");
    assert!(err.contains("\"passed\": false"), "err={err}");
}

#[test]
fn verify_dsp_anneal_emits_preflighted_profile_v1_bundle() {
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal CLI E2E");
        return;
    }
    let dir = temp_dir("verify-anneal");
    let spec = write_spec(&dir, "anneal_full.rbst", VALID_DSP_SPEC);
    let spec_s = spec.to_str().unwrap();

    let (code, out, err) = run_r2r(&["verify", spec_s, "--anneal"]);
    assert_eq!(code, 0, "verify --anneal text failed: stderr={err}");
    assert!(out.contains("[anneal]"), "out={out}");
    assert!(out.contains("dsp_config_valid"), "out={out}");

    let (code, out, err) = run_r2r(&["verify", spec_s, "--anneal", "--format", "json"]);
    assert_eq!(code, 0, "verify --anneal json failed: stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid verify json");
    assert_eq!(v["verified"].as_bool(), Some(true), "v={v}");
    assert!(v["anneal_profile"].as_str().is_some_and(|p| !p.is_empty()), "anneal_profile missing: {v}");
    let roots = v["anneal_roots"].as_array().expect("anneal_roots array");
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].as_str(), Some("dsp_config_valid"));
    let status = v["anneal_status"].as_str().expect("anneal_status");
    assert!(matches!(status, "toolchain_missing" | "verified" | "setup_required"), "status={status}");
    assert!(v["anneal_note"].as_str().unwrap_or("").contains("[anneal]"), "anneal_note={}", v["anneal_note"]);
    if status == "verified" {
        let receipt = v.get("anneal_receipt").expect("verified must carry a Receipt v3");
        assert_eq!(receipt["schema_version"].as_u64(), Some(3), "receipt={receipt}");
    } else {
        assert!(v.get("anneal_receipt").is_none(), "non-verified status must not fabricate a receipt: {status}");
    }
    let bundle = v.get("anneal_bundle").expect("anneal_bundle");
    let req = bundle["request_json"].as_str().expect("request_json");
    let _: serde_json::Value = serde_json::from_str(req).expect("request.json must be valid JSON");
    let rust = bundle["rust_source"].as_str().expect("rust_source");
    assert!(rust.contains("#![no_std]"), "rust_source must be no_std");
    assert!(bundle["spec_lean"].as_str().is_some_and(|s| !s.is_empty()), "spec_lean missing");
    assert!(bundle["proof_lean"].as_str().is_some_and(|s| !s.is_empty()), "proof_lean missing");
}

#[test]
fn verify_non_dsp_anneal_fails_closed() {
    let cli = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("cli.rbst");
    let (code, _out, err) = run_r2r(&["verify", cli.to_str().unwrap(), "--anneal"]);
    assert_ne!(code, 0, "non-dsp --anneal must fail closed");
    assert!(err.contains("--anneal"), "err={err}");
    assert!(err.to_lowercase().contains("dsp"), "err={err}");
}

#[test]
fn verify_kani_path_still_works() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures");
    let calc = fixtures.join("clap_dsl/examples/calc.rbst");
    let (code, out, err) = run_r2r(&["verify", calc.to_str().unwrap(), "--kani"]);
    assert_eq!(code, 0, "verify --kani failed: stderr={err}");
    assert!(out.contains("[kani]"), "out={out}");
    assert!(out.contains("#[cfg(kani)]"), "out={out}");
}

const VALID_CORE_SPEC: &str = r#"
core "anneal_core_ledger", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  enum :Status, variants: [:idle, :active, :halted]

  bitflags :Scope do
    flag :read, 0
    flag :write, 1
    flag :admin, 3
  end

  state :Account do
    field :balance, :u64, default: 0, min: 0, max: 1_000_000
    field :status, :Status, default: :idle
  end

  step :credit, state: :Account, returns: :u64 do
    param :amount, :u64, min: 1, max: 100_000
    body do |state, amount|
      state.balance = state.balance.saturating_add(amount)
      state.balance
    end
  end

  law :credit_monotonic, cases: 16 do
    forall :amount, :u64, min: 1, max: 1_000
    body do |amount|
      acc = Account.new
      before = acc.balance
      after = acc.credit(amount)
      after >= before
    end
  end
end
"#;

fn run_r2r_with_path(args: &[&str], path: &str) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .env("PATH", path)
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn cargo_anneal_available() -> bool {
    Command::new("cargo")
        .args(["anneal", "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn assert_verified_receipt(v: &serde_json::Value) {
    assert_eq!(v["anneal_status"].as_str(), Some("verified"), "v={v}");
    let receipt = v.get("anneal_receipt").expect("verified must carry a Receipt v3");
    assert_eq!(receipt["schema_version"].as_u64(), Some(3), "receipt={receipt}");
    assert_eq!(receipt["taint_reasons"].as_array().map(|a| a.len()), Some(0), "receipt={receipt}");
    let sandbox = receipt["elaboration_sandbox"].as_str().unwrap_or("");
    assert!(!sandbox.is_empty() && !sandbox.eq_ignore_ascii_case("none"), "receipt={receipt}");
}

#[test]
fn verify_zero_core_anneal_e2e() {
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal CLI E2E");
        return;
    }
    let dir = temp_dir("verify-core-anneal");
    let spec = write_spec(&dir, "anneal_core_ledger.rbst", VALID_CORE_SPEC);
    let spec_s = spec.to_str().unwrap();
    let (code, out, err) = run_r2r(&["verify", spec_s, "--anneal", "--format", "json"]);
    assert_eq!(code, 0, "verify core --anneal failed: stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid core verify json");
    let roots = v["anneal_roots"].as_array().expect("anneal_roots");
    assert_eq!(roots, &vec![serde_json::json!("zero_core_scalar_valid")], "v={v}");
    let rust = v["anneal_bundle"]["rust_source"].as_str().expect("rust_source");
    assert!(rust.contains("#![no_std]"), "core rust_source must be no_std");
    if cargo_anneal_available() {
        assert_verified_receipt(&v);
    }
}

#[test]
fn verify_slm_anneal_e2e() {
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal CLI E2E");
        return;
    }
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/slm_compose_demo/tiny_lm.rbst");
    let (code, out, err) = run_r2r(&["verify", fixtures.to_str().unwrap(), "--anneal", "--format", "json"]);
    assert_eq!(code, 0, "verify slm --anneal failed: stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid slm verify json");
    let roots = v["anneal_roots"].as_array().expect("anneal_roots");
    assert_eq!(roots, &vec![serde_json::json!("slm_shape_valid")], "v={v}");
    let rust = v["anneal_bundle"]["rust_source"].as_str().expect("rust_source");
    assert!(rust.contains("#![no_std]"), "slm rust_source must be no_std");
    if cargo_anneal_available() {
        assert_verified_receipt(&v);
    }
}

#[test]
fn verify_anneal_strict_enforces_live_pass_and_fails_closed_when_missing() {
    let dir = temp_dir("verify-strict");
    let spec = write_spec(&dir, "anneal_full.rbst", VALID_DSP_SPEC);
    let spec_s = spec.to_str().unwrap();

    let empty = temp_dir("empty-path");
    let empty_s = empty.to_str().unwrap();
    let (code, out, _err) = run_r2r_with_path(&["verify", spec_s, "--anneal", "--format", "json"], empty_s);
    assert_eq!(code, 0, "non-strict --anneal must degrade gracefully without cargo");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid degrade json");
    assert_eq!(v["anneal_status"].as_str(), Some("toolchain_missing"), "v={v}");
    assert!(v.get("anneal_receipt").is_none(), "toolchain_missing must not fabricate a receipt: {v}");

    let (code, _out, err) = run_r2r_with_path(&["verify", spec_s, "--anneal", "--strict"], empty_s);
    assert_ne!(code, 0, "--anneal --strict must fail closed without cargo");
    assert!(err.contains("--strict"), "strict error must mention --strict: err={err}");

    let (code, _out, err) = run_r2r(&["verify", spec_s, "--strict"]);
    assert_ne!(code, 0, "--strict without --anneal must fail closed");
    assert!(err.contains("--strict"), "err={err}");

    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal CLI E2E");
        return;
    }
    if cargo_anneal_available() {
        let (code, out, err) = run_r2r(&["verify", spec_s, "--anneal", "--strict", "--format", "json"]);
        assert_eq!(code, 0, "live strict --anneal must pass: stderr={err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid strict json");
        assert_verified_receipt(&v);
    }
}

const VALID_CORE_FRAME_SPEC: &str = r#"
core "otp_frame" do
  set :version, "0.1.0"
  frame :PacketHeader, magic: "R2R1", version: 1, max_payload: 4096 do
    field :epoch_id, :u64
    field :offset, :u64
    field :payload_len, :u32, max: 4096
    field :flags, :u8
  end
end
"#;

#[test]
fn verify_zero_frame_anneal_profile_v2_and_auto_live_e2e() {
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal CLI E2E");
        return;
    }
    let dir = temp_dir("verify-frame-v2");
    let spec = write_spec(&dir, "otp_frame.rbst", VALID_CORE_FRAME_SPEC);
    let spec_s = spec.to_str().unwrap();

    let mut v2_args = vec!["verify", spec_s, "--anneal", "--anneal-profile", "v2", "--format", "json"];
    if cargo_anneal_available() {
        v2_args.push("--strict");
    }
    let (code, out, err) = run_r2r(&v2_args);
    assert_eq!(code, 0, "verify frame --anneal-profile v2 failed: stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid v2 verify json");
    assert_eq!(v["anneal_profile"].as_str(), Some("profile_v2_memory"), "v={v}");
    assert_eq!(v["anneal_roots"].as_array(), Some(&vec![serde_json::json!("zero_core_v2_valid")]), "v={v}");
    assert!(v["anneal_note"].as_str().unwrap_or("").contains("Profile v2"), "note={}", v["anneal_note"]);
    if cargo_anneal_available() {
        assert_verified_receipt(&v);
        let assumptions = v["anneal_receipt"]["assumptions"].as_array().expect("v2 assumptions");
        assert!(assumptions.iter().any(|a| a.as_str().unwrap_or("").to_ascii_lowercase().contains("profile v2")), "missing profile v2 disclosure: {assumptions:?}");
        let (tcode, tout, terr) = run_r2r(&["verify", spec_s, "--anneal", "--anneal-profile", "v2"]);
        assert_eq!(tcode, 0, "v2 text failed: stderr={terr}");
        assert!(tout.contains("Profile v2") && tout.contains("assumptions:"), "tout={tout}");
    }

    let (code, out, err) = run_r2r(&["verify", spec_s, "--anneal", "--anneal-profile", "auto", "--format", "json"]);
    assert_eq!(code, 0, "verify frame --anneal-profile auto failed: stderr={err}");
    let v_auto: serde_json::Value = serde_json::from_str(&out).expect("valid auto verify json");
    assert_eq!(v_auto["anneal_profile"].as_str(), Some("profile_v2_memory"), "v_auto={v_auto}");
    assert_eq!(v_auto["anneal_roots"].as_array(), Some(&vec![serde_json::json!("zero_core_v2_valid")]), "v_auto={v_auto}");

    let (code, out, err) = run_r2r(&["verify", spec_s, "--anneal", "--format", "json"]);
    assert_eq!(code, 0, "verify frame default v1 failed: stderr={err}");
    let v_def: serde_json::Value = serde_json::from_str(&out).expect("valid default v1 json");
    assert_eq!(v_def["anneal_profile"].as_str(), Some("profile_v1_scalar"), "v_def={v_def}");
    assert_eq!(v_def["anneal_roots"].as_array(), Some(&vec![serde_json::json!("zero_core_scalar_valid")]), "v_def={v_def}");
}

#[test]
fn verify_anneal_profile_fail_closed_cases() {
    let dir = temp_dir("verify-profile-fail-closed");
    let frame_spec = write_spec(&dir, "otp_frame.rbst", VALID_CORE_FRAME_SPEC);
    let dsp_spec = write_spec(&dir, "anneal_full.rbst", VALID_DSP_SPEC);
    let scalar_spec = write_spec(&dir, "anneal_core_ledger.rbst", VALID_CORE_SPEC);

    let (code, _out, err) = run_r2r(&["verify", frame_spec.to_str().unwrap(), "--anneal-profile", "v2"]);
    assert_ne!(code, 0, "--anneal-profile without --anneal must fail closed");
    assert!(err.contains("--anneal-profile") && err.contains("--anneal"), "err={err}");

    let (code, _out, err) = run_r2r(&["verify", dsp_spec.to_str().unwrap(), "--anneal", "--anneal-profile", "v2"]);
    assert_ne!(code, 0, "--anneal-profile v2 on dsp must fail closed");
    assert!(err.contains("dsp"), "err={err}");

    let (code, _out, err) = run_r2r(&["verify", scalar_spec.to_str().unwrap(), "--anneal", "--anneal-profile", "v2"]);
    assert_ne!(code, 0, "--anneal-profile v2 on scalar core must fail closed");
    assert!(err.contains("frame") || err.contains("--anneal-profile v2"), "err={err}");

    let (code, _out, _err) = run_r2r(&["verify", frame_spec.to_str().unwrap(), "--anneal", "--anneal-profile", "v99"]);
    assert_ne!(code, 0, "invalid --anneal-profile value must fail closed");
}

const LAWS_V1_SPEC: &str = r#"
laws "scalar_guard" do
  set :version, "0.1.0"
  set :rust, :none
  newtype :Limit, :i64, min: 1, max: 1000

  # : (i64, i64, i64) -> i64
  def clamp_bound(x, lo, hi)
    if x < lo
      lo
    elsif x > hi
      hi
    else
      x
    end
  end

  law :bound_order, forall: { x: { type: :i64, min: -500, max: 500 } }, cases: 64 do |x|
    v = clamp_bound(x, 0, 100)
    v >= 0 && v <= 100
  end
end
"#;

const LAWS_V2_SPEC: &str = r#"
laws "packet_guard" do
  set :version, "0.1.0"
  set :rust, :none
  struct :Header do
    field :version, :i32
    field :length, :i64
    field :ok, :bool
  end

  # : (Header) -> bool
  def valid_header?(h)
    h.ok && h.version >= 1 && h.length >= 0
  end

  law :header_law, forall: :Header, cases: 32 do |h|
    valid_header?(h) == (h.ok && h.version >= 1 && h.length >= 0)
  end
end
"#;

const LAWS_HEAP_ONLY_SPEC: &str = r#"
laws "heap_only" do
  set :rust, :none
  # : (String) -> String
  def shout(s)
    s.upcase
  end
  law :shout_len, forall: { s: :string }, cases: 16 do |s|
    shout(s).length == s.length
  end
end
"#;

#[test]
fn verify_laws_domain_check_build_kani_html_and_json_pcc_ledger() {
    let dir = temp_dir("laws-cli-fast");
    let v1 = write_spec(&dir, "scalar_guard.rbst", LAWS_V1_SPEC);
    let v1_s = v1.to_str().unwrap();
    let heap = write_spec(&dir, "heap_only.rbst", LAWS_HEAP_ONLY_SPEC);
    let out_dir = dir.join("emitted");

    let (code, out, err) = run_r2r(&["check", v1_s]);
    assert_eq!(code, 0, "laws check failed: stderr={err}");
    assert!(out.contains("r2r-laws"), "out={out}");

    let (code, _out, err) = run_r2r(&["build", v1_s, "-o", out_dir.to_str().unwrap(), "--emit-only"]);
    assert_eq!(code, 0, "laws build failed: stderr={err}");
    assert!(out_dir.join("Cargo.toml").is_file() && out_dir.join("src/lib.rs").is_file());
    assert!(out_dir.join("kani_proofs.rs").is_file() && out_dir.join("scalar_guard.rb").is_file());

    let (code, html, err) = run_r2r(&["verify", v1_s, "--kani", "--html"]);
    assert_eq!(code, 0, "laws verify --kani --html failed: stderr={err}");
    assert!(html.trim_start().starts_with("<!DOCTYPE html>"), "html={html}");
    assert!(html.trim_end().ends_with("</html>"), "trailing text after </html>: {html}");
    assert!(html.contains("pcc-block") && html.contains("Kani Bounded Harnesses"), "html={html}");
    assert!(html.contains("kani_law_bound_order"), "html={html}");

    let (code, rcpt, err) = run_r2r(&["verify", v1_s, "--kani", "--receipt"]);
    assert_eq!(code, 0, "laws verify --kani --receipt failed: stderr={err}");
    assert!(rcpt.contains("Proof-Carrying Code Ledger") && rcpt.contains("Kani Harnesses:"), "rcpt={rcpt}");

    let (code, json_out, err) = run_r2r(&["verify", v1_s, "--kani", "--format", "json"]);
    assert_eq!(code, 0, "laws verify --kani json failed: stderr={err}");
    let v: serde_json::Value = serde_json::from_str(&json_out).expect("valid json");
    assert!(v["pcc_ledger"]["kani"]["harness_count"].as_u64().unwrap_or(0) >= 1, "v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["total_laws"].as_u64(), Some(1), "v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["total_cases"].as_u64(), Some(0), "r2r verify must not fabricate Tier-0 execution: v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["non_vacuous"].as_bool(), Some(false), "v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["invariants_passed"].as_array().map(Vec::len), Some(0), "v={v}");

    let (code, _out, err) = run_r2r(&["verify", heap.to_str().unwrap(), "--anneal"]);
    assert_ne!(code, 0, "heap-only laws --anneal must fail closed");
    assert!(err.contains("Proptest + Kani only"), "err={err}");
}

#[test]
fn verify_laws_domain_anneal_receipt_html_and_strict_live_e2e() {
    if r2r_core::skip_live_anneal_requested() {
        eprintln!("R2R_SKIP_LIVE_ANNEAL=1; skipping live cargo-anneal CLI E2E");
        return;
    }
    let dir = temp_dir("laws-cli-live");
    let v1 = write_spec(&dir, "scalar_guard.rbst", LAWS_V1_SPEC);
    let v1_s = v1.to_str().unwrap();
    let v2 = write_spec(&dir, "packet_guard.rbst", LAWS_V2_SPEC);
    let v2_s = v2.to_str().unwrap();

    let (code, html, err) = run_r2r(&["verify", v1_s, "--anneal", "--strict", "--html"]);
    assert_eq!(code, 0, "v1 --anneal --strict --html failed: stderr={err}");
    assert!(html.trim_start().starts_with("<!DOCTYPE html>") && html.trim_end().ends_with("</html>"), "html={html}");
    assert!(html.contains("pcc-block") && html.contains("Anneal Formal Proof"), "html={html}");

    let (code, rcpt, err) = run_r2r(&["verify", v1_s, "--anneal", "--strict", "--receipt"]);
    assert_eq!(code, 0, "v1 --anneal --strict --receipt failed: stderr={err}");
    assert!(rcpt.contains("Proof-Carrying Code Ledger") && rcpt.contains("status=verified") && rcpt.contains("untainted=true"), "rcpt={rcpt}");

    let (code, j1, err) = run_r2r(&["verify", v1_s, "--anneal", "--strict", "--format", "json"]);
    assert_eq!(code, 0, "v1 --anneal --strict json failed: stderr={err}");
    let p1: serde_json::Value = serde_json::from_str(&j1).expect("valid v1 json");
    let a1 = &p1["pcc_ledger"]["anneal"];
    assert_eq!(a1["untainted"].as_bool(), Some(true), "a1={a1}");
    assert_eq!(a1["schema_version"].as_u64(), Some(3), "a1={a1}");
    assert_eq!(a1["profile"].as_str(), Some("v1_scalar"), "a1={a1}");

    let (code, html2, err) = run_r2r(&["verify", v2_s, "--anneal", "--anneal-profile", "auto", "--strict", "--html"]);
    assert_eq!(code, 0, "v2 auto --anneal --strict --html failed: stderr={err}");
    assert!(html2.trim_start().starts_with("<!DOCTYPE html>") && html2.trim_end().ends_with("</html>"), "html2={html2}");
    assert!(html2.contains("pcc-block") && html2.contains("v2_memory"), "html2={html2}");

    let (code, j2, err) = run_r2r(&["verify", v2_s, "--anneal", "--anneal-profile", "auto", "--strict", "--format", "json"]);
    assert_eq!(code, 0, "v2 auto --anneal --strict json failed: stderr={err}");
    let p2: serde_json::Value = serde_json::from_str(&j2).expect("valid v2 json");
    let a2 = &p2["pcc_ledger"]["anneal"];
    assert_eq!(a2["untainted"].as_bool(), Some(true), "a2={a2}");
    assert_eq!(a2["schema_version"].as_u64(), Some(3), "a2={a2}");
    assert_eq!(a2["profile"].as_str(), Some("v2_memory"), "a2={a2}");
}
