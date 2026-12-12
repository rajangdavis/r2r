use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("r2r-cli-tier0-tests")
            .join(format!("{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create tier0 test temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

const LEDGER_SPEC: &str = r#"
core "ledger_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  const :MAX_BALANCE, :u64, 1_000_000

  enum :Status, variants: [:idle, :active, :halted]

  state :Account do
    field :balance, :u64, default: 0, min: 0, max: 1_000_000
    field :seq, :u64, default: 0
    field :status, :Status, default: :idle
    invariant :bounded_balance do |s|
      s.balance <= MAX_BALANCE
    end
  end

  step :credit, state: :Account, returns: :u64 do
    param :amount, :u64, min: 1, max: 100_000
    body do |state, amount|
      next_bal = state.balance.saturating_add(amount)
      if next_bal > MAX_BALANCE
        state.balance = MAX_BALANCE
      else
        state.balance = next_bal
      end
      state.seq = state.seq.saturating_add(1)
      state.status = Status::Active
      state.balance
    end
  end

  fn :clamp_u64, returns: :u64 do
    param :v, :u64
    param :hi, :u64
    body do |v, hi|
      if v > hi
        hi
      else
        v
      end
    end
  end

  law :credit_monotonic, cases: 64 do
    forall :amount, :u64, min: 1, max: 1000
    body do |amount|
      acc = Account.new
      before = acc.balance
      after = acc.credit(amount)
      after >= before && after <= MAX_BALANCE
    end
  end
end
"#;

const BUGGY_SPEC: &str = r#"
core "buggy_probe", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  const :LIMIT, :u64, 50

  law :must_be_small, cases: 128 do
    forall :x, :u64, min: 0, max: 1000
    body do |x|
      x < LIMIT
    end
  end
end
"#;

#[test]
fn law_passes_in_text_and_json_formats() {
    let tmp = TempDirGuard::new("law-pass");
    let ledger_path = tmp.0.join("ledger.rbst");
    fs::write(&ledger_path, LEDGER_SPEC).expect("write ledger.rbst");
    let p = ledger_path.to_str().unwrap();

    let (code, out, err) = run_r2r(&["law", p]);
    assert_eq!(code, 0, "r2r law text failed: stdout={out} stderr={err}");
    assert!(out.contains("[PASS]"), "stdout={out}");
    assert!(out.contains("ir_sha256:"), "stdout={out}");
    assert!(out.contains("credit_monotonic"), "stdout={out}");
    assert!(out.contains("64 cases"), "stdout={out}");

    let (code, out, err) = run_r2r(&["law", p, "--format", "json"]);
    assert_eq!(code, 0, "r2r law json failed: stdout={out} stderr={err}");
    let v: Value = serde_json::from_str(&out).expect("valid law JSON");
    assert_eq!(v["passed"], Value::Bool(true));
    assert!(v["ir_sha256"].as_str().unwrap().len() == 64);
    assert!(v["canonical_bytes"].as_u64().unwrap() > 0);
    assert_eq!(v["seed_hex"], "0x5a30c0de00000001");
    assert_eq!(v["report"]["laws"][0]["cases_tested"], 64);
    assert_eq!(v["report"]["laws"][0]["passed"], Value::Bool(true));
}

#[test]
fn law_fails_with_shrunk_counterexample_and_repro_seed() {
    let tmp = TempDirGuard::new("law-fail");
    let buggy_path = tmp.0.join("buggy.rbst");
    fs::write(&buggy_path, BUGGY_SPEC).expect("write buggy.rbst");
    let p = buggy_path.to_str().unwrap();

    let (code, _out, err) = run_r2r(&["law", p, "--seed", "0x1234"]);
    assert_ne!(code, 0, "buggy law must exit non-zero");
    assert!(err.contains("[FAIL]"), "stderr={err}");
    assert!(err.contains("shrunk"), "stderr={err}");
    assert!(err.contains("x = 50u64"), "expected minimal counterexample x=50u64 in stderr={err}");
    assert!(
        err.contains("--seed 0x0000000000001234"),
        "expected repro seed in stderr={err}"
    );
}

#[test]
fn law_rejects_zero_cases_vacuous_truth_guard() {
    let tmp = TempDirGuard::new("law-cases-zero");
    let ledger_path = tmp.0.join("ledger.rbst");
    fs::write(&ledger_path, LEDGER_SPEC).expect("write ledger.rbst");
    let p = ledger_path.to_str().unwrap();

    let (code, _out, err) = run_r2r(&["law", p, "--cases", "0"]);
    assert_ne!(code, 0, "--cases 0 must fail loudly");
    assert!(
        err.contains("vacuous-truth") || err.contains(">= 1"),
        "expected vacuous-truth error in stderr={err}"
    );
}

#[test]
fn verify_diff_reports_tier0_tier1_equivalence() {
    let tmp = TempDirGuard::new("verify-diff");
    let ledger_path = tmp.0.join("ledger.rbst");
    fs::write(&ledger_path, LEDGER_SPEC).expect("write ledger.rbst");
    let p = ledger_path.to_str().unwrap();

    let (code, out, err) = run_r2r(&["verify", p, "--diff", "--cases", "128", "--format", "json"]);
    assert_eq!(code, 0, "verify --diff json failed: stdout={out} stderr={err}");
    let v: Value = serde_json::from_str(&out).expect("valid verify --diff JSON");
    assert_eq!(v["equivalent"], Value::Bool(true));
    assert_eq!(v["all_laws_passed"], Value::Bool(true));
    assert_eq!(v["cases_checked"], 128);
    assert_eq!(v["ir_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(v["seed_hex"], "0x5a30c0de00000001");
    assert_eq!(v["states"][0]["matched"], Value::Bool(true));
    assert_eq!(v["laws"][0]["matched"], Value::Bool(true));

    let (code, out, err) = run_r2r(&["verify", p, "--diff", "--cases", "64"]);
    assert_eq!(code, 0, "verify --diff text failed: stdout={out} stderr={err}");
    assert!(out.contains("[EQUIVALENT]"), "stdout={out}");
    assert!(out.contains("[MATCH] law credit_monotonic"), "stdout={out}");

    // Failing law must also match exact first failing case index across Tier-0 and Tier-1.
    let buggy_path = tmp.0.join("buggy.rbst");
    fs::write(&buggy_path, BUGGY_SPEC).expect("write buggy.rbst");
    let bp = buggy_path.to_str().unwrap();
    let (code, out, err) = run_r2r(&[
        "verify",
        bp,
        "--diff",
        "--seed",
        "0x1234",
        "--cases",
        "128",
        "--format",
        "json",
    ]);
    assert_eq!(code, 0, "verify --diff buggy parity failed: stdout={out} stderr={err}");
    let bv: Value = serde_json::from_str(&out).expect("valid buggy verify --diff JSON");
    assert_eq!(bv["equivalent"], Value::Bool(true));
    assert_eq!(bv["all_laws_passed"], Value::Bool(false));
    assert_eq!(bv["laws"][0]["matched"], Value::Bool(true));
    assert_eq!(bv["laws"][0]["tier0_fail_case"], bv["laws"][0]["tier1_fail_case"]);
}

#[test]
fn inspect_catalog_compact_across_core_and_cli_domains() {
    let tmp = TempDirGuard::new("inspect-catalog");
    let ledger_path = tmp.0.join("ledger.rbst");
    fs::write(&ledger_path, LEDGER_SPEC).expect("write ledger.rbst");
    let p = ledger_path.to_str().unwrap();

    // 1. Core domain text & json
    let (code, out, err) = run_r2r(&["inspect", p, "--catalog"]);
    assert_eq!(code, 0, "inspect --catalog text failed: stderr={err}");
    assert!(out.len() < 2500, "catalog text too large: {} chars", out.len());
    assert!(out.contains("schema_fp:"), "stdout={out}");
    assert!(out.contains("ir_sha256:"), "stdout={out}");
    assert!(out.contains("credit"), "stdout={out}");
    assert!(out.contains("clamp_u64"), "stdout={out}");
    assert!(out.contains("credit_monotonic"), "stdout={out}");

    let (code, out, err) = run_r2r(&["inspect", p, "--catalog", "--format", "json"]);
    assert_eq!(code, 0, "inspect --catalog json failed: stderr={err}");
    assert!(out.len() < 2500, "catalog json too large: {} chars", out.len());
    let v: Value = serde_json::from_str(&out).expect("valid catalog JSON");
    assert_eq!(v["unit"], "ledger_core");
    assert_eq!(v["root_keyword"], "core");
    assert!(v["schema_fp"].as_str().unwrap().starts_with("r2r1:"));
    assert_eq!(v["ir_sha256"].as_str().unwrap().len(), 64);
    assert!(!v["entrypoints"].as_array().unwrap().is_empty());
    assert!(!v["helpers"].as_array().unwrap().is_empty());
    assert!(!v["laws"].as_array().unwrap().is_empty());

    // 2. Non-core domain (r2r-clap self-hosted cli.rbst)
    let cli_rbst = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("cli.rbst");
    let cli_p = cli_rbst.to_str().unwrap();

    let (code, out, err) = run_r2r(&["inspect", cli_p, "--catalog"]);
    assert_eq!(code, 0, "inspect cli.rbst --catalog text failed: stderr={err}");
    assert!(out.len() < 2500, "cli.rbst catalog text too large: {} chars", out.len());
    assert!(out.contains("schema_fp:"), "stdout={out}");
    assert!(out.contains("compiler=r2r-clap"), "stdout={out}");
    assert!(out.contains("entrypoints ("), "stdout={out}");
    assert!(out.contains("helpers ("), "stdout={out}");
    assert!(out.contains("laws ("), "stdout={out}");

    let (code, out, err) = run_r2r(&["inspect", cli_p, "--catalog", "--format", "json"]);
    assert_eq!(code, 0, "inspect cli.rbst --catalog json failed: stderr={err}");
    assert!(out.len() < 2500, "cli.rbst catalog json too large: {} chars", out.len());
    let cv: Value = serde_json::from_str(&out).expect("valid cli.rbst catalog JSON");
    assert_eq!(cv["root_keyword"], "cli");
    assert_eq!(cv["compiler"], "r2r-clap");
    assert!(cv.get("ir_sha256").is_none());
    assert!(!cv["entrypoints"].as_array().unwrap().is_empty());

    // 3. Non-core domain passed to r2r law fails clearly naming core pilot domain
    let (code, _out, err) = run_r2r(&["law", cli_p]);
    assert_ne!(code, 0, "r2r law on cli.rbst should error cleanly");
    assert!(err.contains("core") && err.contains("r2r-zero-dsl"), "stderr={err}");
}
