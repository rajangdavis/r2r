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

  state :Account do
    field :balance, :u64, default: 0, min: 0, max: 1_000_000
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

fn assert_anneal_removed_fail_closed(args: &[&str], label: &str) {
    let (code, _out, err) = run_r2r(args);
    assert_ne!(code, 0, "{label} must fail closed");
    assert!(err.contains("anti-theater"), "{label} missing anti-theater: err={err}");
    assert!(err.contains("removed in Wave 2A-0"), "{label} missing Wave 2A-0 note: err={err}");
}

#[test]
fn verify_anneal_fails_closed_anti_theater_across_all_domains() {
    let dir = temp_dir("anneal-anti-theater");
    let dsp_spec = write_spec(&dir, "anneal_full.rbst", VALID_DSP_SPEC);
    let core_spec = write_spec(&dir, "anneal_core_ledger.rbst", VALID_CORE_SPEC);
    let laws_spec = write_spec(&dir, "scalar_guard.rbst", LAWS_V1_SPEC);
    let slm_spec = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/fixtures/slm_compose_demo/tiny_lm.rbst");

    assert_anneal_removed_fail_closed(&["verify", dsp_spec.to_str().unwrap(), "--anneal"], "dsp");
    assert_anneal_removed_fail_closed(&["verify", dsp_spec.to_str().unwrap(), "--anneal", "--format", "json"], "dsp json");
    assert_anneal_removed_fail_closed(&["verify", core_spec.to_str().unwrap(), "--anneal"], "core");
    assert_anneal_removed_fail_closed(&["verify", core_spec.to_str().unwrap(), "--anneal", "--anneal-profile", "v2"], "core v2");
    assert_anneal_removed_fail_closed(&["verify", slm_spec.to_str().unwrap(), "--anneal"], "slm");
    assert_anneal_removed_fail_closed(&["verify", laws_spec.to_str().unwrap(), "--anneal", "--strict"], "laws strict");
}

#[test]
fn verify_anneal_flag_validation_still_fails_closed() {
    let dir = temp_dir("verify-flag-validation");
    let spec = write_spec(&dir, "anneal_core_ledger.rbst", VALID_CORE_SPEC);
    let spec_s = spec.to_str().unwrap();

    let (code, _out, err) = run_r2r(&["verify", spec_s, "--strict"]);
    assert_ne!(code, 0, "--strict without --anneal or --kani must fail closed");
    assert!(err.contains("--strict"), "err={err}");

    let (code, _out, err) = run_r2r(&["verify", spec_s, "--anneal-profile", "v2"]);
    assert_ne!(code, 0, "--anneal-profile without --anneal must fail closed");
    assert!(err.contains("--anneal-profile") && err.contains("--anneal"), "err={err}");

    let (code, _out, _err) = run_r2r(&["verify", spec_s, "--anneal", "--anneal-profile", "v99"]);
    assert_ne!(code, 0, "invalid --anneal-profile value must fail closed");
}

#[test]
fn verify_laws_domain_check_build_kani_html_and_json_pcc_ledger() {
    let dir = temp_dir("laws-cli-fast");
    let v1 = write_spec(&dir, "scalar_guard.rbst", LAWS_V1_SPEC);
    let v1_s = v1.to_str().unwrap();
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
    assert_eq!(v["verified"], false, "non-strict --kani must not claim verified=true: {v}");
    assert_eq!(v["kani_status"], "emitted_unproved", "v={v}");
    assert!(v["pcc_ledger"]["kani"]["harness_count"].as_u64().unwrap_or(0) >= 1, "v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["total_laws"].as_u64(), Some(1), "v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["total_cases"].as_u64(), Some(0), "r2r verify must not fabricate Tier-0 execution: v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["non_vacuous"].as_bool(), Some(false), "v={v}");
    assert_eq!(v["pcc_ledger"]["tier0"]["invariants_passed"].as_array().map(Vec::len), Some(0), "v={v}");
}
